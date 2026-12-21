package io.syn443.health

import io.syn443.policy.Check
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.net.InetAddress
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.security.cert.X509Certificate
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/** No redirects, credentials, response body or unbounded header storage. Default platform TLS trust. */
class NetworkProbe(private val synthetic: Boolean = false,
    private val tls: SSLSocketFactory? = null,
    private val resolve: (String) -> List<InetAddress> = {InetAddress.getAllByName(it).toList()},
    private val socketFactory: () -> Socket = {Socket()},
    private val verifyPeer: ((String, X509Certificate) -> Boolean)? = null,
    private val retryClosedHandshake: Boolean = false) : Probe {
    private class Connection(val raw: Socket, val transport: Socket = raw)

    private fun connect(host: String, port: Int, scope: ProbeScope, secure: Boolean = false,
        requiredHttps: Boolean = false): Connection {
        scope.enter(Stage.RESOLVE)
        val answers=resolve(host).take(16).distinct()
        if(answers.isEmpty())throw UnknownHostException()
        val first=answers.first()
        // Give the other family a chance before spending the bounded budget on
        // several addresses from the unavailable family. No extra worker/thread.
        val addresses=(listOfNotNull(first,answers.firstOrNull {it.address.size!=first.address.size})+answers).distinct().take(4)
        var index = 0
        while (index < 4) {
            scope.requireActive()
            val address = addresses[minOf(index, addresses.lastIndex)]
            scope.enter(Stage.CONNECT)
            val socket = socketFactory()
            try { scope.attach(socket) } catch (error: Throwable) { runCatching { socket.close() }; throw error }
            try {
                socket.soTimeout = 3_000
                val last = index >= addresses.lastIndex || scope.handshakeRetried
                socket.connect(InetSocketAddress(address, port), if (last) 3_000 else 500)
                scope.requireActive()
                if (!secure) return Connection(socket)
                scope.enter(Stage.TLS)
                val factory = tls ?: SSLSocketFactory.getDefault() as SSLSocketFactory
                val sessionSocket = factory.createSocket(socket, host, port, true) as SSLSocket
                // The first two distinct families have already been ordered above.
                // CONNECT has a 500 ms slice. Reserve a second-family attempt
                // for a silent TLS peer too, before any application bytes.
                val firstHandshake = if (requiredHttps && retryClosedHandshake && index == 0 &&
                    addresses.size > 1 && addresses[1].address.size != address.address.size)
                    scope.dualStackHandshakeMillis() else null
                sessionSocket.soTimeout = firstHandshake ?: 3_000
                sessionSocket.sslParameters = sessionSocket.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
                scope.requireActive()
                try {
                    sessionSocket.startHandshake()
                } catch (error: java.io.IOException) {
                    scope.recordHandshakeFailure(error)
                    // A transport failure before request bytes. Never retry factory,
                    // certificate, pin, request or response errors. Preserve the same
                    // deadline, DNS snapshot, worker and total four-connection budget.
                    if (!retryClosedHandshake || scope.handshakeRetried || index >= 3) throw error
                    scope.release(socket)
                    val retry = if (firstHandshake != null && error is SocketTimeoutException)
                        scope.beforeFamilyFallback(error) else scope.beforeHandshakeRetry(error)
                    if (!retry) throw error
                    index++
                    continue
                }
                scope.requireActive()
                if (firstHandshake != null) sessionSocket.soTimeout = 3_000
                verifyPeer?.let { checkPeer ->
                    val leaf = sessionSocket.session.peerCertificates.firstOrNull() as? X509Certificate
                    if (leaf == null || !checkPeer(host, leaf)) throw SSLPeerUnverifiedException("peer_pin_mismatch")
                }
                return Connection(socket, sessionSocket)
            } catch (error: Throwable) {
                scope.release(socket)
                if (scope.stage != Stage.CONNECT || error !is java.io.IOException ||
                    scope.handshakeRetried || index >= addresses.lastIndex) throw error
                index++
            }
        }
        throw SocketTimeoutException()
    }
    override fun run(check: Check, scope: ProbeScope): Boolean {
        var socket:Socket?=null
        try {
            scope.requireActive()
            return when (check.type) {
                "tcp_banner" -> {
                    val transport=connect(check.target,check.port,scope).raw;socket=transport
                    scope.requireActive()
                    val expected = check.expected.toByteArray(Charsets.US_ASCII)
                    val received = ByteArray(expected.size)
                    var size = 0
                    scope.enter(Stage.RESPONSE)
                    while (size < received.size) {
                        scope.requireActive()
                        val n = transport.getInputStream().read(received, size, received.size - size)
                        if (n < 0) return false
                        size += n
                    }
                    received.contentEquals(expected)
                }
                "https_204" -> {
                    val fake = synthetic && check.target == "https://health.example.org/generate_204"
                    val uri = URI(if (fake) "http://203.0.113.10/generate_204" else check.target)
                    require(uri.scheme == "https" || fake)
                    val port = if (uri.port > 0) uri.port else if (fake) 80 else 443
                    val connected = connect(uri.host, port, scope, secure = !fake,
                        requiredHttps = check.required && !synthetic)
                    socket = connected.raw
                    val transport = connected.transport
                    scope.requireActive()
                    val path = (uri.rawPath.takeUnless { it.isNullOrEmpty() } ?: "/") + (uri.rawQuery?.let { "?$it" } ?: "")
                    val host = uri.host + if (uri.port > 0) ":${uri.port}" else ""
                    scope.enter(Stage.REQUEST)
                    transport.getOutputStream().write("GET $path HTTP/1.1\r\nHost: $host\r\nConnection: close\r\n\r\n".toByteArray(Charsets.US_ASCII))
                    scope.enter(Stage.RESPONSE)
                    status204(transport.getInputStream(), scope)
                }
                else -> false
            }
        } finally { socket?.let(scope::release) }
    }
}

internal fun status204(input: java.io.InputStream, scope: ProbeScope? = null): Boolean {
    var remaining = 16_384
    fun headerByte(): Int {
        require(remaining-- > 0) { "header_limit" }
        return input.read().also { if (it < 0) throw java.io.EOFException() }
    }
    fun line(): String {
        scope?.requireActive()
        val result = StringBuilder()
        while (true) {
            val value = headerByte()
            if (value == 13) {
                require(headerByte() == 10)
                return result.toString()
            }
            require(value in 32..126)
            result.append(value.toChar())
        }
    }
    val fieldName = Regex("[!#$%&'*+.^_`|~a-zA-Z0-9-]+")
    val final204 = Regex("HTTP/1\\.[01] 204(?: .*)?")
    val informational = Regex("HTTP/1\\.1 1[0-9]{2}(?: .*)?")
    var interimResponses = 0
    while (true) {
        val status = line()
        val isFinal204 = final204.matches(status)
        if (!isFinal204) {
            // RFC 9110 15.2: informational responses precede the final response.
            // No upgrade was requested, so 101 cannot prove this HTTPS check.
            if (!informational.matches(status) || status.startsWith("HTTP/1.1 101") || interimResponses == 4) {
                return false
            }
            interimResponses++
        }
        // One shared 16 KiB budget covers every block. Allow a single explicit
        // zero length for compatibility with existing probe endpoints.
        var hasLength = false
        var hasEncoding = false
        while (true) {
            val header = line()
            if (header.isEmpty()) break
            val colon = header.indexOf(':')
            require(colon > 0 && fieldName.matches(header.substring(0, colon)))
            val value = header.substring(colon + 1).trim(' ')
            when (header.substring(0, colon).lowercase(java.util.Locale.ROOT)) {
                "transfer-encoding", "trailer" -> return false
                "content-length" -> {
                    if (hasLength || value != "0") return false
                    hasLength = true
                }
                "content-encoding" -> {
                    if (hasEncoding || !value.equals("identity", ignoreCase = true)) return false
                    hasEncoding = true
                }
            }
        }
        if (isFinal204) {
            // We requested Connection: close. Require an actual EOF under the
            // same CheckJob deadline, even when the peer claims a zero length.
            scope?.requireActive()
            val eof = input.read() == -1
            scope?.requireActive()
            return eof
        }
    }
}
