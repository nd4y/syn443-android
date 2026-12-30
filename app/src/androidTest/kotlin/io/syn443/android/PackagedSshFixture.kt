package io.syn443.android

import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import java.io.DataInputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.Base64
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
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

    fun run(args: Bundle): Int {
        check(BuildConfig.DEBUG && Build.VERSION.SDK_INT in setOf(29, 35, 37) &&
            Build.HARDWARE in setOf("ranchu", "goldfish"))
        check(args.keySet() == setOf("packagedSshPort", "packagedSshHost", "packagedSshOther"))
        val rawPort = checkNotNull(args.getString("packagedSshPort"))
        val port = rawPort.toInt()
        check(port in 1024..65535 && rawPort == port.toString())
        val host = pin(args, "packagedSshHost")
        val other = pin(args, "packagedSshOther")
        check(other != host)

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
        val result = workers.submit<JSONObject> {
            chain.completedCheck(config, request, listOf("route-2", "route-1"))
        }
        entry.soTimeout = 8_000
        entry.accept().use { client ->
            client.tcpNoDelay = true
            Socket().use { server ->
                stage = "$side-header"
                // Bound the whole header exchange, including partial reads and writes.
                workers.submit {
                    chain.expectVless(client, ssh)
                    server.tcpNoDelay = true
                    server.connect(InetSocketAddress(runner, port), minOf(2_000L, remaining()).toInt())
                    server.getOutputStream().write((if (correct) "SYN1" else "SYN2").toByteArray(Charsets.US_ASCII))
                    client.getOutputStream().write(byteArrayOf(0, 0))
                }.get(minOf(5_000L, remaining()), TimeUnit.MILLISECONDS)
                client.soTimeout = remaining().toInt()
                server.soTimeout = remaining().toInt()
                stage = "$side-check"
                val outbound = workers.submit { relay(client, server) }
                val inbound = workers.submit { relay(server, client) }
                val status = result.get(remaining(), TimeUnit.MILLISECONDS)
                stage = "$side-outcome"
                check(status.opt("ok") == correct)
                check(status.opt("code") == if (correct) "ok" else "dial_failed")
                check(!status.has("cause")) // Timeouts and connection refusals do not prove a pin rejection.
                stage = "$side-outbound"
                outbound.get(remaining(), TimeUnit.MILLISECONDS)
                stage = "$side-inbound"
                inbound.get(remaining(), TimeUnit.MILLISECONDS)
            }
        }
    }

    // Both endpoints must exchange an SSH identification and key exchange bytes.
    // Forward EOF as a half-close so the server can distinguish rejection from a timeout.
    private fun relay(source: Socket, sink: Socket) {
        val input = DataInputStream(source.getInputStream())
        val output = sink.getOutputStream()
        val prefix = ByteArray(8)
        input.readFully(prefix)
        check(prefix.contentEquals("SSH-2.0-".toByteArray(Charsets.US_ASCII)))
        output.write(prefix)
        val buffer = ByteArray(8192)
        var total = 0
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            total += count
            check(total <= 256 * 1024)
            output.write(buffer, 0, count)
        }
        check(total > 0)
        sink.shutdownOutput()
    }
}
