package io.syn443.android

import android.net.ConnectivityManager
import android.net.InetAddresses
import android.net.Network
import android.net.NetworkCapabilities
import android.net.RouteInfo
import android.os.Build
import android.os.SystemClock
import androidx.test.platform.app.InstrumentationRegistry
import java.io.Closeable
import java.io.DataInputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.UUID
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/** Both listeners remain reserved across engine exits. Neither forwards a connection. */
internal class TrialFixtureProxies : Closeable {
    private val loopback = InetAddresses.parseNumericAddress("127.0.0.1")
    private val destination = InetAddresses.parseNumericAddress("203.0.113.43")
    private val baseline: ServerSocket
    private val trial: ServerSocket
    val baselinePort: Int get() = baseline.localPort
    val candidatePort: Int get() = trial.localPort
    private var completed = 0
    private var failed = false
    private var checkedRestoration = false

    init {
        val args = InstrumentationRegistry.getArguments()
        check(BuildConfig.DEBUG && Build.HARDWARE in setOf("ranchu", "goldfish") &&
            args.getString("syn443CiFixtureWifi") == "api29-open" &&
            args.getString("syn443CiTrialHost") == "disposable")
        baseline = listen()
        try {
            trial = listen()
        } catch (failure: Throwable) {
            baseline.close()
            throw failure
        }
    }

    private fun listen() = try {
        ServerSocket(0, 4, loopback)
    } catch (_: Exception) {
        error("trial proxy listener unavailable")
    }

    private fun requireTunnel(network: Network) {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val cm = checkNotNull(context.getSystemService(ConnectivityManager::class.java))
        check(cm.getNetworkCapabilities(network)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true)
        check(cm.getLinkProperties(network)?.routes?.any { route ->
            route.destination.address == destination && route.destination.prefixLength == 32 &&
                (Build.VERSION.SDK_INT < 33 || route.type == RouteInfo.RTN_UNICAST)
        } == true)
    }

    // Catch a second dial, a visit to the other proxy or a queued connection
    // from the previous engine, even if its initiating socket already closed.
    private fun quiet() {
        for (listener in listOf(baseline, trial)) {
            listener.soTimeout = 20
            val extra = try { listener.accept() } catch (_: SocketTimeoutException) { continue }
            extra.use { error("unexpected trial proxy connection") }
        }
    }

    private fun remaining(deadline: Long): Int =
        (deadline - SystemClock.elapsedRealtime()).also { check(it in 1L..3_000L) }.toInt()

    private fun respond(socket: Socket, request: ByteArray, response: ByteArray, deadline: Long) {
        check(socket.inetAddress == loopback)
        val input = DataInputStream(socket.getInputStream().buffered())
        val header = StringBuilder()
        while (!header.endsWith("\r\n\r\n")) {
            check(header.length < 2_048)
            socket.soTimeout = remaining(deadline)
            header.append(input.readUnsignedByte().toChar())
        }
        check(header.toString().substringBefore("\r\n") == "CONNECT 203.0.113.43:80 HTTP/1.1")
        val output = socket.getOutputStream()
        output.write("HTTP/1.1 200 Connection established\r\n\r\n".toByteArray())
        output.flush()
        for (byte in request) {
            socket.soTimeout = remaining(deadline)
            check(input.readUnsignedByte() == byte.toInt())
        }
        output.write(response)
        output.flush()
    }

    fun verify(network: Network, candidate: Boolean) {
        check(!failed)
        failed = true // No replacement attempt can complete a failed sequence.
        check(completed < 3 && candidate == (completed == 1))
        val deadline = SystemClock.elapsedRealtime() + 3_000L
        val listener = if (candidate) trial else baseline
        val nonce = UUID.randomUUID().toString()
        val request = "GET /ac31/$nonce HTTP/1.1\r\nHost: 203.0.113.43\r\nConnection: close\r\n\r\n".toByteArray()
        fun proof(label: String): ByteArray {
            val body = "$label/$nonce"
            return "HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n$body".toByteArray()
        }
        val worker = Executors.newSingleThreadExecutor()
        var stage = "admission"
        try {
            quiet()
            requireTunnel(network)
            network.socketFactory.createSocket().use { client ->
                val receipt = worker.submit<Boolean> {
                    client.connect(InetSocketAddress(destination, 80), remaining(deadline))
                    client.getOutputStream().apply {
                        write(request)
                        flush()
                    }
                    val expected = proof(if (candidate) "B" else "A")
                    client.soTimeout = remaining(deadline)
                    val received = ByteArray(expected.size)
                    DataInputStream(client.getInputStream()).readFully(received)
                    received.contentEquals(expected)
                }
                stage = "accept"
                listener.soTimeout = remaining(deadline)
                listener.accept().use { socket ->
                    stage = "connect"
                    val label = when (socket.localPort) {
                        baselinePort -> "A"
                        candidatePort -> "B"
                        else -> error("unknown trial proxy")
                    }
                    respond(socket, request, proof(label), deadline)
                }
                stage = "receipt"
                check(receipt.get(remaining(deadline).toLong(), TimeUnit.MILLISECONDS))
            }
            stage = "retirement"
            requireTunnel(network)
            quiet()
            remaining(deadline)
        } catch (_: Exception) {
            error("trial proxy step $completed failed at $stage")
        } finally {
            worker.shutdownNow()
            check(worker.awaitTermination(500, TimeUnit.MILLISECONDS))
        }
        completed++
        failed = false
    }

    /** Only the third owner can receive health traffic, once, on the signed A port. */
    fun <T> onRestoredBaseline(network: Network, block: (ServerSocket) -> T): T {
        check(!failed && completed == 3 && !checkedRestoration)
        failed = true
        quiet()
        requireTunnel(network)
        val result = block(baseline)
        requireTunnel(network)
        quiet()
        checkedRestoration = true
        failed = false
        return result
    }

    fun requireComplete() {
        check(!failed && completed == 3 && checkedRestoration)
        failed = true
        quiet()
        failed = false
    }

    override fun close() {
        try { baseline.close() } finally { trial.close() }
    }
}
