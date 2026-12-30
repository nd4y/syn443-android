package io.syn443.android

import android.net.InetAddresses
import io.syn443.android.acceptance.TunnelTrafficProvider.SWITCH_FRAMES
import io.syn443.android.acceptance.TunnelTrafficProvider.SWITCH_V6_APP_PORT
import io.syn443.android.acceptance.TunnelTrafficProvider.SWITCH_V6_TARGET
import io.syn443.android.acceptance.TunnelTrafficProvider.SWITCH_V6_TEST_PORT
import java.io.Closeable
import java.io.DataInputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

// The native URLTest group selects the exit. Only the synthetic probe URL's
// availability changes. Neither SOCKS server ever forwards to a real address.
internal class SecondUidSwitchFixture : Closeable {
    private class Leg(val exit: Int) {
        val token = UUID.randomUUID().toString().replace("-", "").take(16)
        val pairs = Array(SWITCH_FRAMES) { CountDownLatch(2) }
        val received = ConcurrentHashMap.newKeySet<String>()
        val accepted = CountDownLatch(2)
        val refused = CountDownLatch(2)
    }

    private val legs = listOf(Leg(0), Leg(1), Leg(0))
    private val current = AtomicInteger()
    private val loopback = InetAddresses.parseNumericAddress("127.0.0.1")
    private val target = InetAddresses.parseNumericAddress("203.0.113.44")
    private val probe = InetAddresses.parseNumericAddress("192.0.2.80")
    private val workers = Executors.newFixedThreadPool(12)
    private val sockets = ConcurrentHashMap.newKeySet<Closeable>()
    private val failure = AtomicReference<Throwable?>()
    @Volatile private var closing = false

    fun config(healthPort: Int, testUid: Int, appUid: Int): String {
        require(testUid > 0 && appUid > 0 && testUid != appUid)
        val first = listen(0)
        val second = listen(1)
        return """{"outbounds":[
            {"type":"http","tag":"health","server":"127.0.0.1","server_port":$healthPort},
            {"type":"socks","tag":"first","version":"5","server":"127.0.0.1","server_port":$first},
            {"type":"socks","tag":"second","version":"5","server":"127.0.0.1","server_port":$second},
            {"type":"urltest","tag":"pool","outbounds":["first","second"],
             "url":"http://192.0.2.80/generate_204","interval":"1s","interrupt_exist_connections":false}],
            "route":{"final":"health","rules":[
                {"ip_cidr":["203.0.113.44/32"],"action":"route","outbound":"pool"},
                {"ip_cidr":["$SWITCH_V6_TARGET/128"],"network":["udp"],"port":[$SWITCH_V6_TEST_PORT],
                 "user_id":[$testUid],"action":"route","outbound":"pool"},
                {"ip_cidr":["$SWITCH_V6_TARGET/128"],"network":["udp"],"port":[$SWITCH_V6_APP_PORT],
                 "user_id":[$appUid],"action":"route","outbound":"pool"},
                {"ip_cidr":["$SWITCH_V6_TARGET/128"],"action":"reject","method":"drop"}]}}"""
    }

    fun token(leg: Int): String = legs[leg].token

    fun verify(leg: Int) {
        failure.get()?.let { throw AssertionError("SOCKS fixture failed", it) }
        check(current.get() == minOf(leg + 1, legs.lastIndex))
        if (leg < legs.lastIndex) {
            val next = legs[leg + 1]
            check(next.accepted.count == 0L && next.refused.count == 0L) { "Switch not witnessed by both proxies" }
        }
        val expected = (0 until SWITCH_FRAMES).flatMap { listOf("tcp$it", "udp$it") }.toMutableSet()
        if (leg == legs.lastIndex) expected.addAll(listOf("udp6a", "udp6b"))
        check(legs[leg].received == expected) { "Missing traffic at selected proxy" }
    }

    private fun serve(block: () -> Unit) {
        workers.execute {
            try {
                block()
            } catch (error: Throwable) {
                if (!closing) failure.compareAndSet(null, error)
            }
        }
    }

    private fun listen(exit: Int): Int {
        val server = ServerSocket(0, 16, loopback).also { sockets.add(it) }
        val relay = DatagramSocket(0, loopback).also { sockets.add(it) }
        serve {
            while (!closing) {
                val client = server.accept()
                sockets.add(client)
                if (closing) {
                    client.close()
                    break
                }
                serve {
                    try {
                        client.use { handle(exit, it, relay.localPort) }
                    } finally {
                        sockets.remove(client)
                    }
                }
            }
        }
        serve {
            val header = byteArrayOf(0, 0, 0, 1) + target.address + byteArrayOf(0x20, 0xfb.toByte())
            val header6 = byteArrayOf(0, 0, 0, 4) + InetAddresses.parseNumericAddress(SWITCH_V6_TARGET).address +
                byteArrayOf((SWITCH_V6_TEST_PORT ushr 8).toByte(), SWITCH_V6_TEST_PORT.toByte())
            while (!closing) {
                val packet = DatagramPacket(ByteArray(128), 128)
                relay.receive(packet)
                check(packet.address.isLoopbackAddress)
                if (packet.length >= 4 && packet.data[3] == 4.toByte()) {
                    // Neither relay may receive the app-only port, even if it never answers.
                    val leg = legs.last()
                    check(current.get() == legs.lastIndex && exit == leg.exit) { "Unexpected IPv6 exit" }
                    check(packet.length == header6.size + 17 && packet.data.copyOf(header6.size).contentEquals(header6)) {
                        "Unexpected IPv6 UDP destination"
                    }
                    val marker = if ("udp6a" in leg.received) "b" else "a"
                    check(String(packet.data, header6.size, 17, Charsets.US_ASCII) == leg.token + marker)
                    check(leg.received.add("udp6$marker")) { "Duplicate IPv6 datagram" }
                    relay.send(packet)
                    continue
                }
                check(packet.length == header.size + 17)
                check(packet.data.copyOf(header.size).contentEquals(header))
                if (echo(exit, "udp", packet.data.copyOfRange(header.size, packet.length))) relay.send(packet)
            }
        }
        return server.localPort
    }

    private fun handle(exit: Int, client: Socket, udpPort: Int) {
        val input = DataInputStream(client.getInputStream())
        val output = client.getOutputStream()
        client.soTimeout = 10_000
        check(input.readUnsignedByte() == 5)
        val methods = ByteArray(input.readUnsignedByte())
        input.readFully(methods)
        check(0.toByte() in methods)
        output.write(byteArrayOf(5, 0))
        check(input.readUnsignedByte() == 5)
        val command = input.readUnsignedByte()
        check(input.readUnsignedByte() == 0)
        val address = ByteArray(when (input.readUnsignedByte()) {
            1 -> 4
            4 -> 16
            else -> error("Expected numeric SOCKS address")
        })
        input.readFully(address)
        val host = InetAddress.getByAddress(address)
        val port = input.readUnsignedShort()
        val reply = byteArrayOf(5, 0, 0, 1, 127, 0, 0, 1, (udpPort ushr 8).toByte(), udpPort.toByte())
        if (command == 3) {
            check((host.isAnyLocalAddress || host.isLoopbackAddress) && port == 0)
            output.write(reply)
            client.soTimeout = 0
            input.read() // Keep the UDP association alive until peer or fixture close.
            return
        }
        check(command == 1)
        if (host == probe && port == 80) {
            val leg = legs[current.get()]
            if (exit != leg.exit) {
                reply[1] = 5
                output.write(reply)
                leg.refused.countDown()
                return
            }
            output.write(reply)
            val reader = input.bufferedReader()
            val request = checkNotNull(reader.readLine())
            check(request == "HEAD /generate_204 HTTP/1.1" || request == "GET /generate_204 HTTP/1.1")
            while (!reader.readLine().isNullOrEmpty()) { }
            output.write("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".toByteArray())
            leg.accepted.countDown()
            return
        }
        check(host == target && port == 8443)
        output.write(reply)
        repeat(SWITCH_FRAMES) {
            val frame = ByteArray(17)
            input.readFully(frame)
            if (!echo(exit, "tcp", frame)) return
            output.write(frame)
        }
    }

    private fun echo(exit: Int, protocol: String, frame: ByteArray): Boolean {
        val index = current.get()
        val leg = legs[index]
        val seq = frame.last().toInt() - '0'.code
        check(exit == leg.exit && seq in leg.pairs.indices && String(frame, Charsets.US_ASCII) == leg.token + seq)
        check(leg.received.add(protocol + seq)) { "Duplicate switch frame" }
        val pair = leg.pairs[seq]
        pair.countDown()
        check(pair.await(8, TimeUnit.SECONDS)) { "TCP and UDP did not overlap" }
        if (seq != leg.pairs.lastIndex || index == legs.lastIndex) return true
        // Both requests are outstanding. Withhold exactly the last pair and
        // wait for another scan after the first success/refusal so that the
        // worker has published its selection before the next fresh sockets.
        if (protocol == "tcp") {
            check(current.compareAndSet(index, index + 1))
            val next = legs[index + 1]
            check(next.accepted.await(10, TimeUnit.SECONDS) && next.refused.await(5, TimeUnit.SECONDS))
        }
        return false
    }

    override fun close() {
        closing = true
        sockets.forEach { socket ->
            runCatching { socket.close() }.onFailure { failure.compareAndSet(null, it) }
        }
        workers.shutdownNow()
        check(workers.awaitTermination(5, TimeUnit.SECONDS))
        failure.get()?.let { throw AssertionError("SOCKS fixture failed", it) }
    }
}
