package io.syn443.identity

import java.io.EOFException
import java.io.IOException
import java.io.OutputStream
import java.net.InetAddress
import java.net.Socket
import java.net.SocketException
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import kotlinx.serialization.json.jsonPrimitive
import org.junit.AfterClass
import org.junit.Assert.*
import org.junit.BeforeClass
import org.junit.Test

class SupportArchiveHttpTest {
    companion object {
        private const val upload = "/v1/device/support-archive/upload"
        private const val type = "application/vnd.syn443.support-archive.v1"
        private const val maximum = 541_720
        private val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        private val directory = Files.createTempDirectory("syn443-archive-tls")
        private val file = directory.resolve("local.p12")
        private lateinit var serverContext: SSLContext
        private lateinit var trusted: SSLSocketFactory

        @BeforeClass @JvmStatic fun prepare() {
            val password = "synthetic-fixture".toCharArray()
            val process = ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
                "-genkeypair", "-alias", "fixture", "-keyalg", "EC", "-groupname", "secp256r1", "-storetype", "PKCS12",
                "-keystore", file.toString(), "-storepass", String(password), "-dname", "CN=localhost",
                "-ext", "SAN=dns:localhost", "-validity", "1", "-noprompt")
                .redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.DISCARD).start()
            if (!process.waitFor(15, TimeUnit.SECONDS)) {
                process.destroyForcibly()
                process.waitFor(5, TimeUnit.SECONDS)
                fail("TLS fixture timed out")
            }
            assertEquals(0, process.exitValue())
            val store = KeyStore.getInstance("PKCS12").apply { Files.newInputStream(file).use { load(it, password) } }
            val km = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(store, password) }
            val tm = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(store) }
            serverContext = SSLContext.getInstance("TLS").apply { init(km.keyManagers, null, null) }
            trusted = SSLContext.getInstance("TLS").apply { init(null, tm.trustManagers, null) }.socketFactory
        }

        @AfterClass @JvmStatic fun clean() {
            Files.deleteIfExists(file)
            Files.deleteIfExists(directory)
        }
    }

    @Test fun archiveProofBindsBinaryOnlyToAuthenticatedExactPost() {
        val pair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val origin = "https://api.example.invalid"
        val body = ByteArray(maximum) { it.toByte() }
        var signed = 0
        fun proof(path: String = upload, method: String = "POST", bytes: ByteArray? = body,
                  limit: Int = maximum, token: String = "fixture", nonce: String = "challenge"): String =
            Identity.proof(pair.public as ECPublicKey, { input ->
                signed++
                Signature.getInstance("SHA256withECDSA").run { initSign(pair.private); update(input); sign() }
            }, method, origin + path, 100L, token, nonce, bytes, limit)
        val doc = Identity.objectJSON(String(Base64.getUrlDecoder().decode(proof().split('.')[1]), Charsets.UTF_8))
        assertEquals("POST", doc.getValue("htm").jsonPrimitive.content)
        assertEquals(origin + upload, doc.getValue("htu").jsonPrimitive.content)
        assertEquals(Identity.hash(body), doc.getValue("req_hash").jsonPrimitive.content)
        assertEquals("challenge", doc.getValue("nonce").jsonPrimitive.content)
        assertEquals(Identity.hash("fixture".toByteArray()), doc.getValue("ath").jsonPrimitive.content)
        proof(bytes = ByteArray(48))
        for (path in listOf(SupportArchiveDelivery.OFFER_PATH, SupportArchiveDelivery.AUTHORITY_PATH)) {
            proof(path, bytes = "{}".toByteArray(), limit = 2)
            assertThrows(IllegalArgumentException::class.java) { proof(path, bytes = "[]".toByteArray(), limit = 2) }
            assertThrows(IllegalArgumentException::class.java) { proof(path, bytes = "{}".toByteArray(), limit = 3) }
        }
        assertThrows(IllegalArgumentException::class.java) { proof(method = "GET", bytes = null) }
        assertThrows(IllegalArgumentException::class.java) { proof(token = "") }
        assertThrows(IllegalArgumentException::class.java) { proof(nonce = "") }
        assertThrows(IllegalArgumentException::class.java) { proof(bytes = null) }
        assertThrows(IllegalArgumentException::class.java) { proof(bytes = ByteArray(47)) }
        assertThrows(IllegalArgumentException::class.java) { proof(bytes = ByteArray(maximum + 1)) }
        assertThrows(IllegalArgumentException::class.java) { proof(limit = maximum + 1) }
        assertThrows(IllegalArgumentException::class.java) { proof(limit = maximum - 1) }
        for (path in listOf("$upload/", "$upload?x", "$upload#x", upload.replace("upload", "%75pload"),
                SupportArchiveDelivery.OFFER_PATH, "/v1/chat/uploads/part", "/v1/device/session/refresh")) {
            assertThrows(IllegalArgumentException::class.java) { proof(path) }
        }
        assertEquals(4, signed)
        proof("/v1/chat/uploads/part", bytes = ByteArray(360_448), limit = 360_448)
        assertThrows(IllegalArgumentException::class.java) {
            proof("/v1/chat/uploads/part", bytes = ByteArray(360_449), limit = 360_449)
        }
        proof(DeviceSubscription.RESULT_PATH, limit = DeviceSubscription.MAX_FRAME)
        assertEquals(6, signed)
    }

    @Test fun archiveTransportRejectsInvalidScopeTypeAndBoundsBeforeDns() {
        val starts = AtomicInteger()
        val route = object : HttpRoute {
            override fun resolve(host: String): List<InetAddress> { starts.incrementAndGet(); return emptyList() }
            override fun bind(socket: Socket) = error("unexpected connection")
            override fun check() = Unit
        }
        BoundedHttp().use { http ->
            fun send(path: String = upload, method: String = "POST", body: ByteArray? = ByteArray(48),
                     headers: Map<String, String> = mapOf("Content-Type" to type), limit: Int = maximum,
                     reply: Int = 1024, captured: HttpRoute? = route, scope: BoundedHttp.Scope = BoundedHttp.Scope {}) =
                http.exchange(method, "https://api.example.invalid$path", headers, body, scope,
                    maxBody = reply, route = captured, maxRequestBody = limit) { _, _, _ -> error("unbound dial") }
            fun invalid(block: () -> Unit) { assertThrows(IllegalArgumentException::class.java) { block() } }
            invalid { send(captured = null, limit = 48) }
            invalid { send(scope = BoundedHttp.Scope()) }
            invalid { send(scope = BoundedHttp.Scope(null) {}) }
            invalid { send(method = "GET", body = null, limit = 48) }
            invalid { send(body = null) }
            invalid { send(body = ByteArray(47)) }
            invalid { send(body = ByteArray(maximum + 1)) }
            invalid { send(limit = maximum + 1) }
            invalid { send(reply = 1025) }
            invalid { send("$upload?arg=1", limit = 48) }
            invalid { send("$upload/", limit = 48) }
            invalid { send(headers = emptyMap()) }
            invalid { send(headers = mapOf("Content-Type" to type, "content-type" to type)) }
            invalid { send(headers = mapOf("Content-Type" to type, "Content-Encoding" to "gzip")) }
            for (other in listOf("application/json", "application/octet-stream", "$type; charset=utf-8", type.uppercase())) {
                invalid { send(headers = mapOf("Content-Type" to other)) }
            }
            for (other in listOf("/v1/chat/uploads/part", DeviceSubscription.RESULT_PATH)) {
                invalid { send(other, limit = 48) }
                invalid { send(other, headers = mapOf("content-type" to "$type; charset=UTF-8"), limit = 48) }
                invalid { send(other, headers = mapOf("content-type" to "application/json, $type"), limit = 48) }
            }
            invalid { send("/v1/device/other", headers = mapOf("Content-Type" to "application/json")) }
            val timed = BoundedHttp.Scope {}
            assertEquals(10_000L, timed.archiveTimeout(20_000L))
            timed.archiveRemainingMs = { 901L }
            assertEquals(901L, timed.archiveTimeout(20_000L))
            assertEquals(100L, timed.archiveTimeout(100L))
            for (expired in listOf(0L, -1L)) {
                timed.archiveRemainingMs = { expired }
                assertEquals(DeliveryFailure.DEADLINE, assertThrows(DeliveryException::class.java) {
                    send(scope = timed)
                }.reason)
            }
            val json = mapOf("Content-Type" to "application/json")
            for ((path, max) in listOf(SupportArchiveDelivery.AUTHORITY_PATH to 1024, SupportArchiveDelivery.OFFER_PATH to 4096)) {
                invalid { send(path, body = "{}".toByteArray(), limit = 2) }
                invalid { send(path, body = "{}".toByteArray(), headers = json, limit = 2, reply = max + 1) }
            }
            assertEquals(0, starts.get())
            for ((path, max) in listOf(SupportArchiveDelivery.AUTHORITY_PATH to 1024, SupportArchiveDelivery.OFFER_PATH to 4096)) {
                assertEquals(DeliveryFailure.DNS, assertThrows(DeliveryException::class.java) {
                    send(path, body = "{}".toByteArray(), headers = json, limit = 2, reply = max)
                }.reason)
            }
            assertEquals(2, starts.get())
        }
    }

    @Test fun archivePrivateCopyHasOneWriterAndIsErasedEvenOnFailure() {
        val caller = ByteArray(48) { 7 }
        for (failWrite in listOf(false, true)) {
            val pending = PendingArchiveBody(caller)
            lateinit var held: ByteArray
            val sink = object : OutputStream() {
                override fun write(b: Int) = error("unexpected partial write")
                override fun write(bytes: ByteArray, offset: Int, length: Int) {
                    held = bytes
                    assertNotSame(caller, held)
                    pending.clear() // A cancellation cannot overwrite bytes being written.
                    assertArrayEquals(caller, held)
                    if (failWrite) throw IOException()
                }
            }
            if (failWrite) assertThrows(IOException::class.java) { pending.write(sink) } else pending.write(sink)
            assertArrayEquals(ByteArray(caller.size), held)
            assertArrayEquals(ByteArray(48) { 7 }, caller)
            assertEquals(DeliveryFailure.CANCELLED, assertThrows(DeliveryException::class.java) { pending.write(sink) }.reason)
        }
        val queued = PendingArchiveBody(caller)
        queued.clear()
        assertEquals(DeliveryFailure.CANCELLED, assertThrows(DeliveryException::class.java) {
            queued.write(OutputStream.nullOutputStream())
        }.reason)
    }

    @Test fun archiveTlsPreservesMaximumUploadAndBoundsTheReceipt() {
        exerciseTls("allow")
        exerciseTls("oversize")
    }

    @Test fun archiveTlsCancellationAndLostRoutePreventDispatch() {
        exerciseTls("expired")
        exerciseTls("cancel")
        exerciseTls("lost-route")
    }

    private fun exerciseTls(mode: String) {
        val body = ByteArray(maximum) { it.toByte() }
        val original = body.copyOf()
        val checks = AtomicInteger()
        val binds = AtomicInteger()
        val route = object : HttpRoute {
            override fun resolve(host: String): List<InetAddress> {
                kotlin.check(host == "localhost")
                return listOf(loopback)
            }
            override fun bind(socket: Socket) { binds.incrementAndGet() }
            override fun check() {
                if (mode == "lost-route" && checks.get() == 2) throw DeliveryException(DeliveryFailure.CANCELLED)
            }
        }
        lateinit var scope: BoundedHttp.Scope
        scope = BoundedHttp.Scope {
            val step = checks.incrementAndGet()
            if (mode == "expired") throw AuthException(AuthFailure.CANCELLED)
            if (step == 2 && mode == "cancel") scope.cancel()
        }
        val worker = Executors.newSingleThreadExecutor()
        try {
            serverContext.serverSocketFactory.createServerSocket(0, 1, loopback).use { server ->
                server.soTimeout = 8_000
                val seen = worker.submit<Unit> {
                    server.accept().use { socket ->
                        socket.soTimeout = 8_000
                        (socket as SSLSocket).startHandshake()
                        val input = socket.inputStream.buffered()
                        fun next() = try { input.read() } catch (_: EOFException) { -1 }
                            catch (_: SSLException) { -1 } catch (_: SocketException) { -1 }
                        if (mode == "expired") {
                            assertEquals(-1, next())
                        } else {
                            val head = StringBuilder()
                            while (!head.endsWith("\r\n\r\n")) {
                                val b = next()
                                check(b >= 0 && head.length < 4096)
                                head.append(b.toChar())
                            }
                            assertTrue(head.startsWith("POST $upload HTTP/1.1\r\n"))
                            assertTrue(head.contains("\r\nContent-Type: $type\r\n"))
                            assertTrue(head.contains("\r\nContent-Length: $maximum\r\n"))
                            if (mode in setOf("cancel", "lost-route")) {
                                assertEquals(-1, next())
                            } else {
                                assertArrayEquals(original, input.readNBytes(maximum))
                                val count = if (mode == "allow") 1024 else 1025
                                socket.outputStream.write("HTTP/1.1 200 OK\r\nContent-Length: $count\r\n\r\n".toByteArray())
                                if (mode == "allow") socket.outputStream.write(ByteArray(count) { 42 })
                            }
                        }
                    }
                }
                BoundedHttp().use { http ->
                    fun send() = http.exchange("POST", "https://localhost:${server.localPort}$upload",
                        mapOf("Content-Type" to type), body, scope, timeoutMs = 8_000,
                        maxBody = 1024, factory = trusted, route = route, maxRequestBody = maximum)
                    when (mode) {
                        "allow" -> assertArrayEquals(ByteArray(1024) { 42 }, send().body)
                        "expired" -> assertEquals(AuthFailure.CANCELLED, assertThrows(AuthException::class.java) { send() }.reason)
                        else -> assertEquals(if (mode == "oversize") DeliveryFailure.PROTOCOL else DeliveryFailure.CANCELLED,
                            assertThrows(DeliveryException::class.java) { send() }.reason)
                    }
                    seen.get(9, TimeUnit.SECONDS)
                    assertEquals(1, binds.get())
                    assertEquals(if (mode == "expired") 1 else 2, checks.get())
                    assertArrayEquals(original, body)
                }
            }
        } finally { worker.shutdownNow() }
    }
}
