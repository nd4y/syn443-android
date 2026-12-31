package io.syn443.android

import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import androidx.test.platform.app.InstrumentationRegistry
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.util.Base64
import java.util.UUID
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import mockwebserver3.MockWebServer
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import org.json.JSONObject

/** Disposable Actions AVD, API 29, 35 or 37. The local VLESS entry has exactly one permitted upstream. */
internal class PackagedSshFixture {
    var stage: String = "setup"
        private set

    private val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
    private val runner = InetAddress.getByAddress(byteArrayOf(10, 0, 2, 2))
    private val keyHeader = byteArrayOf(0, 0, 0, 11) + "ssh-ed25519".toByteArray(Charsets.US_ASCII) +
        byteArrayOf(0, 0, 0, 32)

    private fun pin(args: Bundle, name: String): String {
        val encoded = checkNotNull(args.getString(name))
        check(encoded.length == 68)
        val wire = Base64.getDecoder().decode(encoded)
        check(wire.size == 51 && wire.copyOfRange(0, keyHeader.size).contentEquals(keyHeader))
        check((keyHeader.size until wire.size).any { wire[it].toInt() != 0 })
        check(Base64.getEncoder().encodeToString(wire) == encoded)
        return encoded
    }

    private class Peer(val port: Int, val host: String, val other: String)

    private fun peer(args: Bundle, prefix: String): Peer {
        check(BuildConfig.DEBUG && Build.VERSION.SDK_INT in setOf(29, 35, 37) &&
            Build.HARDWARE in setOf("ranchu", "goldfish"))
        val rawPort = checkNotNull(args.getString("${prefix}Port"))
        val port = rawPort.toInt()
        check(port in 1024..65535 && rawPort == port.toString())
        val host = pin(args, "${prefix}Host")
        val other = pin(args, "${prefix}Other")
        check(other != host)
        return Peer(port, host, other)
    }

    fun run(args: Bundle): Int {
        check(args.keySet() == setOf("packagedSshPort", "packagedSshHost", "packagedSshOther"))
        val peer = peer(args, "packagedSsh")
        if (Build.VERSION.SDK_INT >= 37) {
            stage = "permission"
            val target = InstrumentationRegistry.getInstrumentation().targetContext
            check(target.packageName == "io.syn443.android" && target.applicationInfo.uid == android.os.Process.myUid())
            check(target.checkSelfPermission(android.Manifest.permission.ACCESS_LOCAL_NETWORK) ==
                android.content.pm.PackageManager.PERMISSION_GRANTED)
            stage = "setup"
        }
        val port = peer.port
        val host = peer.host
        val other = peer.other

        // Reserve both apparent destinations for the entire trial. A direct dial
        // to either one remains queued even if the native caller closes it.
        ServerSocket(0, 2, loopback).use { entry ->
            ServerSocket(0, 2, loopback).use { ssh ->
                ServerSocket(0, 2, loopback).use { target ->
                    check(target.localPort in 1024..65535)
                    val workers = Executors.newFixedThreadPool(3)
                    try {
                        for (expected in listOf(host, other)) {
                            attempt(workers, entry, ssh.localPort, target.localPort, port, host, expected)
                            stage = if (expected == host) "valid-traps" else "invalid-traps"
                            for (listener in listOf(entry, ssh, target)) {
                                listener.soTimeout = 150
                                try {
                                    listener.accept().use { error("unexpected connection") }
                                } catch (_: SocketTimeoutException) {
                                    // The completed runtime must not have made a second or a direct dial.
                                }
                            }
                        }
                    } finally {
                        workers.shutdownNow()
                        check(workers.awaitTermination(1, TimeUnit.SECONDS))
                    }
                    return target.localPort
                }
            }
        }
    }

    enum class Trial { CONTROL, ALLOWED, DENIED }

    fun verifyTunDns(
        args: Bundle, health: Int, start: (String) -> Unit,
        question: (String, Trial) -> Unit, stop: () -> Unit,
    ) {
        // EnrollmentDriver reserves packagedSsh* for its standalone diagnostic.
        check(args.keySet().filter { it.startsWith("tunSsh") || it.startsWith("packagedSsh") }.toSet() ==
            setOf("tunSshPort", "tunSshHost", "tunSshOther"))
        val peer = peer(args, "tunSsh")
        val name = "wire.example.invalid"
        val identity = HeldCertificate.Builder().addSubjectAlternativeName(name).build()
        val tls = HandshakeCertificates.Builder().heldCertificate(identity).build()
        val uuid = UUID.randomUUID()
        ServerSocket(0, 2, loopback).use { trap ->
            MockWebServer().use { server ->
                server.useHttps(tls.sslSocketFactory())
                server.start(loopback, 0)
                check(trap.localPort >= 1024 && setOf(trap.localPort, server.port, peer.port, health).size == 4)
                val cert = JSONObject.quote(identity.certificatePem())
                // Both SSH entries use the same test password and fixed loopback
                // peer. No part of the client config contains the real h2 port.
                fun entry(tag: String, key: String) = """{"type":"ssh","tag":"$tag",
                    "server":"127.0.0.1","server_port":${peer.port},"user":"fixture",
                    "password":"${peer.host}","host_key":["ssh-ed25519 $key"]}"""
                val raw = """{"outbounds":[
                    {"type":"http","tag":"health","server":"127.0.0.1","server_port":$health},
                    {"type":"vless","tag":"exit","server":"127.0.0.1","server_port":${trap.localPort},
                     "uuid":"$uuid","detour":"pinned",
                     "tls":{"enabled":true,"server_name":"$name","certificate":[$cert],"alpn":["h2"]},
                     "transport":{"type":"xhttp","mode":"stream-one","path":"/fixture"}},
                    ${entry("pinned", peer.host)},${entry("other", peer.other)}],
                    "route":{"final":"health"}}"""
                XhttpDnsWitness(trapDirectDns = true).use { dns ->
                    start(dns.configure(raw, server, uuid, rejectedSshEntry = "other"))
                    question(dns.before, Trial.CONTROL)
                    withReturnLink(peer.port, trap.localPort, server.port) { retiring ->
                        question(dns.allowed, Trial.ALLOWED)
                        dns.verifySshAnswer(server)
                        barrier(peer.port, "PIN2")
                        question(dns.rejected, Trial.DENIED)
                        // A timeout alone cannot pass. The peer must have sent a signed
                        // handshake and seen a disconnect before any authentication.
                        barrier(peer.port, "BAD2")
                        question(dns.after, Trial.CONTROL)
                        retiring.set(true)
                        stop()
                        dns.verify()
                        barrier(peer.port, "STOP")
                    }
                    check(server.requestCount == 1)
                    trap.soTimeout = 150
                    try {
                        trap.accept().use { error("unexpected direct XHTTP connection") }
                    } catch (_: SocketTimeoutException) {
                        // A bypass would remain queued even after the engine stopped.
                    }
                }
            }
        }
    }

    private fun barrier(port: Int, marker: String) {
        Socket().use { socket ->
            socket.connect(InetSocketAddress(loopback, port), 2_000)
            socket.soTimeout = 5_000
            DataOutputStream(socket.getOutputStream()).writeBytes(marker)
            val input = socket.getInputStream()
            check(input.read() == 1 && input.read() == -1) { "SSH barrier $marker" }
        }
    }

    // The host accepts an opaque TLS stream only on this link. Its other end
    // is always the MockWebServer just created in this process, never an address
    // supplied by the SSH client. The proxy destination remains a passive trap.
    private fun withReturnLink(port: Int, trap: Int, tls: Int, exercise: (AtomicBoolean) -> Unit) {
        val workers = Executors.newFixedThreadPool(2)
        val retiring = AtomicBoolean()
        try {
            Socket().use { back ->
                back.connect(InetSocketAddress(loopback, port), 2_000)
                back.soTimeout = 5_000
                DataOutputStream(back.getOutputStream()).apply {
                    writeBytes("DNS1")
                    writeShort(trap)
                }
                check(back.getInputStream().read() == 1)
                back.soTimeout = 75_000
                Socket().use { endpoint ->
                    endpoint.connect(InetSocketAddress(loopback, tls), 2_000)
                    endpoint.soTimeout = 75_000
                    val upload = workers.submit { relayTls(back, endpoint, retiring) }
                    val download = workers.submit { relayTls(endpoint, back, retiring) }
                    exercise(retiring)
                    back.close()
                    endpoint.close()
                    upload.get(2, TimeUnit.SECONDS)
                    download.get(2, TimeUnit.SECONDS)
                }
            }
        } finally {
            workers.shutdownNow()
            check(workers.awaitTermination(2, TimeUnit.SECONDS))
        }
    }

    private fun relayTls(source: Socket, destination: Socket, retiring: AtomicBoolean) {
        val buffer = ByteArray(8192)
        var total = 0
        try {
            val input = source.getInputStream()
            val out = destination.getOutputStream()
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                total += count
                check(total <= 256 * 1024)
                out.write(buffer, 0, count)
            }
        } catch (e: SocketException) {
            if (!retiring.get()) throw e
        }
        check(total > 0)
    }

    private fun attempt(workers: ExecutorService, entry: ServerSocket, ssh: Int, target: Int,
                        port: Int, host: String, pin: String) {
        val correct = pin == host
        val side = if (correct) "valid" else "invalid"
        stage = "$side-entry"
        val chain = PackagedProxyChainTest()
        // The password is the public synthetic host pin, unchanged even in the negative trial.
        val config = """{"log":{"disabled":true},"inbounds":[],"outbounds":[
            {"type":"vless","tag":"entry","server":"127.0.0.1","server_port":${entry.localPort},"uuid":"${chain.uuid}"},
            {"type":"ssh","tag":"exit","server":"127.0.0.1","server_port":$ssh,"detour":"entry",
             "user":"fixture","password":"$host","host_key":["ssh-ed25519 $pin"]}],"route":{"final":"exit"}}"""
        val request = """{"request":"packaged-proxy","routes":[{"id":"server","outbound":"exit",
            "checks":[{"method":"ssh_banner","target":"127.0.0.1:$target"}]}]}"""
        val deadline = SystemClock.elapsedRealtime() + 14_000L
        fun remaining() = (deadline - SystemClock.elapsedRealtime()).also { check(it > 0) }
        // Only the instrumentation thread publishes a stage. Relay exceptions
        // can arrive directly or through the successful check's close barrier.
        fun <T> await(future: Future<T>): T = try {
            future.get(remaining(), TimeUnit.MILLISECONDS)
        } catch (failure: ExecutionException) {
            val inner = failure.cause
            val cause = if (inner is ExecutionException) inner.cause else inner
            if (cause is RelayFailure) stage = "$side-${cause.step}"
            throw failure
        }
        val inbound = CompletableFuture<Unit>()
        val result = workers.submit<JSONObject> {
            chain.completedCheck(config, request, listOf("route-2", "route-1")) { row ->
                // The valid peer closes its SSH transport after the banner
                // independently of the client. Keep the runtime alive until
                // that EOF has reached the client. Never wait here for upload
                // or for a rejected pin: those can need the client to close.
                if (correct && row.opt("ok") == true && row.opt("code") == "ok" && !row.has("cause")) {
                    inbound.get(remaining(), TimeUnit.MILLISECONDS)
                }
            }
        }
        entry.soTimeout = 8_000
        entry.accept().use { client ->
            stage = "$side-header-options"
            client.tcpNoDelay = true
            Socket().use { server ->
                // Keep one deadline across all partial reads and writes. The
                // worker only records fixed steps, including on assertion errors.
                val header = AtomicReference("vless")
                try {
                    workers.submit {
                        chain.expectVless(client, ssh)
                        header.set("options")
                        server.tcpNoDelay = true
                        header.set("connect")
                        server.connect(InetSocketAddress(runner, port), minOf(2_000L, remaining()).toInt())
                        header.set("marker")
                        server.getOutputStream().write((if (correct) "SYN1" else "SYN2").toByteArray(Charsets.US_ASCII))
                        header.set("response")
                        client.getOutputStream().write(byteArrayOf(0, 0))
                    }.get(minOf(5_000L, remaining()), TimeUnit.MILLISECONDS)
                } catch (failure: Exception) {
                    stage = "$side-header-${header.get()}"
                    throw failure
                }
                client.soTimeout = remaining().toInt()
                server.soTimeout = remaining().toInt()
                stage = "$side-check"
                val outbound = workers.submit { relay(client, server, "outbound", frameRefusal = !correct) }
                workers.execute {
                    try {
                        relay(server, client, "inbound")
                        inbound.complete(Unit)
                    } catch (failure: Throwable) {
                        inbound.completeExceptionally(failure)
                    }
                }
                fun requireResult() {
                    stage = "$side-check"
                    val status = await(result)
                    stage = "$side-outcome"
                    check(status.opt("ok") == correct)
                    check(status.opt("code") == if (correct) "ok" else "dial_failed")
                    check(!status.has("cause")) // A timeout or connection refusal does not establish a pin rejection.
                }
                if (correct) requireResult()
                stage = "$side-outbound"
                await(outbound)
                stage = "$side-inbound"
                await(inbound)
                stage = "$side-close"
                // The raw server FIN crossed the emulator. Only now let the
                // runner observe our physical EOF. Never accept a reset here.
                if (!correct) {
                    remaining()
                    server.shutdownOutput()
                    remaining()
                    // The peer has a shorter deadline than Android. A slow
                    // core.close must not postpone the physical EOF. Still
                    // require the finished runtime and its exact rejection.
                    requireResult()
                    stage = "$side-close"
                }
            }
        }
    }

    private class RelayFailure(val step: String, cause: Exception) : Exception(cause)

    private inline fun <T> relayStep(direction: String, step: String, transfer: () -> T): T = try {
        transfer()
    } catch (failure: Exception) {
        throw RelayFailure("$direction-$step", failure)
    }

    // Both endpoints must exchange an SSH identification and key exchange bytes.
    // On the refused upload only, frame each chunk and signal the local
    // client's EOF without half-closing the emulator socket ahead of the
    // server. The server requires both the terminal frame and real EOF.
    private fun relay(source: Socket, sink: Socket, direction: String, frameRefusal: Boolean = false) {
        val prefix = ByteArray(8)
        val input = relayStep(direction, "prefix") {
            DataInputStream(source.getInputStream()).also {
                it.readFully(prefix)
                check(prefix.contentEquals("SSH-2.0-".toByteArray(Charsets.US_ASCII)))
            }
        }
        val output = relayStep(direction, "write") {
            DataOutputStream(sink.getOutputStream()).also {
                if (frameRefusal) it.writeShort(prefix.size)
                it.write(prefix)
            }
        }
        val buffer = ByteArray(8192)
        var total = 0
        while (true) {
            val count = try {
                input.read(buffer)
            } catch (failure: IOException) {
                // Classify only typed causes. A reset is never a substitute for EOF.
                val kind = when {
                    failure is SocketTimeoutException -> "timeout"
                    (failure.cause as? android.system.ErrnoException)?.errno == android.system.OsConstants.ECONNRESET -> "reset"
                    failure is SocketException -> "socket"
                    else -> "io"
                }
                throw RelayFailure("$direction-read-$kind", failure)
            }
            if (count == -1) {
                relayStep(direction, "read-empty") { check(total > 0) }
                break
            }
            relayStep(direction, "read-progress") { check(count > 0) }
            relayStep(direction, "read-limit") { check(total + count <= 256 * 1024) }
            total += count
            relayStep(direction, "write") {
                if (frameRefusal) output.writeShort(count)
                output.write(buffer, 0, count)
            }
        }
        relayStep(direction, "shutdown") {
            if (frameRefusal) output.writeShort(0) else sink.shutdownOutput()
        }
    }
}
