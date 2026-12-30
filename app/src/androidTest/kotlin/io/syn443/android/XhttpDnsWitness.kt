package io.syn443.android

import io.syn443.android.acceptance.TunnelTrafficProvider
import java.io.Closeable
import java.io.DataInputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketException
import java.net.SocketTimeoutException
import java.util.UUID
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import mockwebserver3.SocketHandler
import okio.buffer
import org.json.JSONArray
import org.json.JSONObject

// Exact AAAA questions go to an IPv6 resolver inside VLESS.
// An independent loopback resolver handles all other traffic. Two different
// controls bracket the tunnel probes and prove that the observer was live.
internal class XhttpDnsWitness(trapDirectDns: Boolean = false) : Closeable {
    private fun token() = UUID.randomUUID().toString().replace("-", "").take(16)
    val before = token()
    val allowed = token()
    val rejected = token()
    val after = token()
    private val wrong = UUID.randomUUID()
    private val resolver = if (trapDirectDns) "::1" else "2001:db8::53"
    private val direct = if (trapDirectDns) DatagramSocket(0, android.net.InetAddresses.parseNumericAddress(resolver)) else null
    private val resolverPort = direct?.localPort ?: 53
    private val backup = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
    private val worker = Executors.newSingleThreadExecutor()
    private val fallbackHits = AtomicInteger()
    private val answerMask = AtomicInteger()
    private val sent = CompletableFuture<Boolean>()
    private val refused = CompletableFuture<Boolean>()
    private val release = CountDownLatch(1)
    private val refusedClosed = CompletableFuture<Boolean>()
    private val phase = AtomicReference("waiting")
    private val listen = worker.submit {
        try {
            while (!backup.isClosed) {
                val packet = DatagramPacket(ByteArray(4096), 4096)
                backup.receive(packet)
                if (TunnelTrafficProvider.fixtureQuestion(packet, allowed) != 0 ||
                    TunnelTrafficProvider.fixtureQuestion(packet, rejected) != 0) {
                    fallbackHits.incrementAndGet()
                    continue
                }
                val bit = when {
                    TunnelTrafficProvider.prepareReply(packet, before) == 28 -> 1
                    TunnelTrafficProvider.prepareReply(packet, after) == 28 -> 2
                    else -> continue
                }
                check(answerMask.get() and bit == 0)
                answerMask.set(answerMask.get() or bit)
                backup.send(packet)
            }
        } catch (e: SocketException) {
            if (!backup.isClosed) throw e
        }
    }

    private fun response(expected: UUID, question: String, permit: Boolean): MockResponse {
        val result = if (permit) sent else refused
        return MockResponse.Builder().removeHeader("Content-Length").socketHandler(object : SocketHandler {
            override fun handle(socket: okio.Socket) {
                try {
                    phase.set("udp_header")
                    socket.source.timeout().timeout(5, TimeUnit.SECONDS)
                    socket.sink.timeout().timeout(5, TimeUnit.SECONDS)
                    val input = DataInputStream(socket.source.buffer().inputStream())
                    check(input.readUnsignedByte() == 0)
                    check(UUID(input.readLong(), input.readLong()) == expected)
                    check(input.readUnsignedByte() == 0 && input.readUnsignedByte() == 2) // No flow, UDP.
                    check(input.readUnsignedShort() == resolverPort && input.readUnsignedByte() == 3)
                    val address = android.net.InetAddresses.parseNumericAddress(resolver).address
                    check(ByteArray(16).also(input::readFully).contentEquals(address))
                    phase.set("udp_aaaa")
                    val length = input.readUnsignedShort()
                    check(length in 12..4096)
                    val bytes = ByteArray(length).also(input::readFully)
                    check(bytes[2].toInt() and 0x80 == 0 && (6..9).all { bytes[it].toInt() == 0 })
                    val packet = DatagramPacket(bytes, length)
                    check(TunnelTrafficProvider.prepareReply(packet, question) == 28)
                    if (permit) {
                        phase.set("udp_reply")
                        socket.sink.buffer().use { out ->
                            out.writeShort(0) // VLESS response version and option length.
                            out.writeShort(packet.length)
                            out.write(packet.data, packet.offset, packet.length)
                        }
                        phase.set("udp_answered")
                        result.complete(true)
                    } else {
                        // This UUID can never obtain an answer, even on a retry.
                        // Hold the stream to distinguish the UID's timeout from a
                        // refusal before the resolver ever saw the real request.
                        phase.set("udp_refused")
                        result.complete(true)
                        val observed = release.await(8, TimeUnit.SECONDS)
                        socket.cancel()
                        refusedClosed.complete(observed)
                    }
                } catch (_: Throwable) {
                    result.complete(false)
                    if (!permit) refusedClosed.complete(false)
                    socket.cancel()
                }
            }
        }).build()
    }

    fun configure(raw: String, server: MockWebServer, identity: UUID, rejectedSshEntry: String? = null): String {
        check(wrong != identity && setOf(before, allowed, rejected, after).size == 4)
        check((rejectedSshEntry != null) == (direct != null))
        val root = JSONObject(raw)
        val exits = root.getJSONArray("outbounds")
        val exit = exits.getJSONObject(1)
        check(exit.getString("tag") == "exit" && exit.getString("uuid") == identity.toString())
        // An omitted encoding defaults to XUDP. Select VLESS UDP framing.
        exit.put("packet_encoding", "")
        val rejectedExit = JSONObject(exit.toString()).put("tag", "refused")
        if (rejectedSshEntry == null) {
            rejectedExit.put("uuid", wrong.toString())
        } else {
            // Keep the VLESS identity, endpoint and TLS options identical. Only
            // the entry's expected host key is different in the SSH trial.
            check(exit.getString("detour") != rejectedSshEntry)
            rejectedExit.put("detour", rejectedSshEntry)
        }
        exits.put(rejectedExit)
        fun udp(tag: String) = JSONObject().put("type", "udp").put("tag", "dns-$tag").put("server", resolver)
            .put("server_port", resolverPort).put("detour", tag)
        fun route(label: String, tag: String) = JSONObject()
            .put("domain", JSONArray().put("${label}.example.invalid")).put("action", "route").put("server", "dns-$tag")
        val fallback = JSONObject().put("type", "udp").put("tag", "fallback").put("server", "127.0.0.1")
            .put("server_port", backup.localPort)
        root.put("dns", JSONObject().put("servers", JSONArray().put(fallback).put(udp("exit")).put(udp("refused")))
            .put("rules", JSONArray().put(route(allowed, "exit")).put(route(rejected, "refused")))
            .put("final", "fallback"))
        server.enqueue(response(identity, allowed, true))
        if (rejectedSshEntry == null) server.enqueue(response(wrong, rejected, false))
        server.enqueue(MockResponse(code = 403))
        return root.toString()
    }

    fun stage(): String = phase.get()

    fun verifySshAnswer(server: MockWebServer) {
        check(sent.get(2, TimeUnit.SECONDS) && !refused.isDone)
        val request = checkNotNull(server.takeRequest(2, TimeUnit.SECONDS))
        check(request.version == "HTTP/2" && request.method == "POST" && request.handshake != null)
        check(request.url.encodedPath.trimEnd('/') == "/fixture" && server.requestCount == 1)
    }

    fun finishRejection() {
        // Both HTTP/2 streams must have carried the expected question.
        // Do not infer rejection from a timeout on a disconnected client.
        check(sent.get(2, TimeUnit.SECONDS) && refused.get(2, TimeUnit.SECONDS))
        release.countDown()
        check(refusedClosed.get(2, TimeUnit.SECONDS))
    }

    fun verify() {
        check(answerMask.get() == 3 && fallbackHits.get() == 0)
        direct?.let { trap ->
            // The authorized answer was constructed inside VLESS. A packet to
            // the actual IPv6 socket, even one received at shutdown, is a leak.
            trap.soTimeout = 150
            try {
                trap.receive(DatagramPacket(ByteArray(1), 1))
                error("unexpected direct DNS datagram")
            } catch (_: SocketTimeoutException) {
                // No datagram queued during the VPN session.
            }
        }
    }

    override fun close() {
        release.countDown()
        direct?.close()
        backup.close()
        worker.shutdown()
        listen.get(2, TimeUnit.SECONDS)
        check(fallbackHits.get() == 0)
    }
}
