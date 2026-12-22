package io.syn443.health

import io.syn443.policy.Check
import org.junit.Assert.*
import org.junit.Test
import org.junit.BeforeClass
import org.junit.AfterClass
import java.io.EOFException
import java.net.InetAddress
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.util.concurrent.atomic.AtomicInteger
import java.nio.file.Files
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.CertPathValidatorException
import java.security.cert.PKIXReason
import java.security.cert.X509Certificate
import java.util.concurrent.*
import javax.net.ssl.*

class TlsTest {
    companion object {
        private val directory = Files.createTempDirectory("syn443-health-tls")
        private val file = directory.resolve("fixture.p12")
        private val password = "synthetic-test-fixture".toCharArray()
        private lateinit var serverContext: SSLContext
        private lateinit var trustedFactory: SSLSocketFactory
        private lateinit var publicKeyDigest: ByteArray
        @BeforeClass @JvmStatic fun generateEphemeralFixture() {
            val keytool = java.nio.file.Path.of(System.getProperty("java.home"), "bin", "keytool").toString()
            val process = ProcessBuilder(keytool, "-genkeypair", "-alias", "fixture", "-keyalg", "EC",
                "-groupname", "secp256r1", "-storetype", "PKCS12", "-keystore", file.toString(),
                "-storepass", String(password), "-dname", "CN=localhost", "-ext", "SAN=dns:localhost",
                "-validity", "1", "-noprompt").redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .redirectError(ProcessBuilder.Redirect.DISCARD).start()
            assertTrue(process.waitFor(15, TimeUnit.SECONDS)); assertEquals(0, process.exitValue())
            val store = KeyStore.getInstance("PKCS12").apply { Files.newInputStream(file).use { load(it, password) } }
            publicKeyDigest = MessageDigest.getInstance("SHA-256").digest(store.getCertificate("fixture").publicKey.encoded)
            val keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(store, password) }
            val trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(store) }
            serverContext = SSLContext.getInstance("TLS").apply { init(keys.keyManagers, null, null) }
            trustedFactory = SSLContext.getInstance("TLS").apply { init(null, trust.trustManagers, null) }.socketFactory
        }
        @AfterClass @JvmStatic fun deleteFixture() { Files.deleteIfExists(file); Files.deleteIfExists(directory) }
    }
    private fun request(host: String = "localhost", trusted: Boolean = true,
        response: String = "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n",
        addresses: List<InetAddress>? = null, created: AtomicInteger? = null,
        verifyPeer: ((String, X509Certificate) -> Boolean)? = null, requests: AtomicInteger? = null,
        retryClosedHandshake: Boolean = false, requestTarget: String = "/?check=1",
        observe: (CheckObservation) -> Unit = {}): Outcome {
        val server = serverContext.serverSocketFactory.createServerSocket(0, 4, InetAddress.getByName("127.0.0.1")) as SSLServerSocket
        val worker = Executors.newSingleThreadExecutor { r -> Thread(r).apply { isDaemon = true } }
        val serving = worker.submit { runCatching {
            server.accept().use { socket ->
                socket.soTimeout = 2_000
                val input = socket.getInputStream().bufferedReader(Charsets.US_ASCII)
                val requestLine = input.readLine()
                if (requestLine.isNullOrEmpty()) return@use
                requests?.incrementAndGet()
                if (requestLine != "GET $requestTarget HTTP/1.1") return@use
                if (input.readLine() != "Host: $host:${server.localPort}") return@use
                while (!input.readLine().isNullOrEmpty()) { /* bounded by socket timeout */ }
                socket.getOutputStream().write(response.toByteArray(Charsets.US_ASCII))
            }
        } }
        return try {
            ProbePool().use { pool ->
                val probe = NetworkProbe(tls=if(trusted)trustedFactory else null,
                    resolve={addresses ?: InetAddress.getAllByName(it).toList()},socketFactory={created?.incrementAndGet();Socket()},
                    verifyPeer = verifyPeer, retryClosedHandshake = retryClosedHandshake)
                CheckJob(pool, probe).run(listOf(Check("tls", "https_204", "https://$host:${server.localPort}$requestTarget"))).observations.single().also(observe).outcome
            }
        } finally {
            server.close(); serving.get(4, TimeUnit.SECONDS); worker.shutdownNow()
        }
    }
    @Test fun validTlsAndComplete204HeadersPass() { assertEquals(Outcome.PASS, request()) }
    @Test fun activationPreservesExplicitAuthorityAndEscapedPathAndQuery() {
        assertEquals(Outcome.PASS, request(requestTarget = "/probe%2Fraw?check=a%2Bb&check=two+values"))
    }
    @Test fun invalidActivationPortsNeverReachDnsOrSocketCreation() {
        val probe = NetworkProbe(resolve = { error("unexpected DNS") }, socketFactory = { error("unexpected socket") })
        for (host in listOf("probe.example.invalid", "[2001:db8::7]")) {
            for (suffix in listOf(":", ":0", ":00000", ":65536", ":9999999999", ":-1", ":80:443")) {
                val scope = ProbeScope()
                val check = Check("tls", "https_204", "https://$host$suffix/check")
                assertThrows(IllegalArgumentException::class.java) { probe.run(check, scope) }
                assertEquals(Stage.QUEUED, scope.stage)
            }
        }
    }
    @Test fun tls204RequiresEmptyClosedResponseWithoutRetry() {
        val headers = "HTTP/1.1 204 No Content\r\nConnection: close\r\nContent-Length: 0\r\n"
        val addresses = listOf(InetAddress.getByName("127.0.0.1"), InetAddress.getByName("::1"))
        for ((suffix, expected) in listOf(
            "Content-Encoding: identity\r\n\r\n" to Outcome.PASS,
            "\r\nx" to Outcome.FAIL,
            "Transfer-Encoding: chunked\r\n\r\n" to Outcome.FAIL,
            "Trailer: X-End\r\n\r\n" to Outcome.FAIL,
        )) {
            val sockets = AtomicInteger()
            val requests = AtomicInteger()
            assertEquals(expected, request(response = headers + suffix, addresses = addresses, created = sockets,
                requests = requests, retryClosedHandshake = true, observe = {
                    assertEquals(Stage.RESPONSE, it.stage)
                    assertFalse(it.handshakeRetried)
                }))
            assertEquals(1, sockets.get())
            assertEquals(1, requests.get())
        }
    }
    @Test fun informationalTlsHeadersBeforeFinal204Pass() {
        assertEquals(Outcome.PASS, request(response = "HTTP/1.1 103 Early Hints\r\nLink: </health>; rel=preload\r\n\r\n" +
            "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"))
    }
    @Test fun certificateTrustIsRequired() { assertEquals(Outcome.FAIL, request(trusted = false)) }
    @Test fun certificateHostnameIsRequired() { assertEquals(Outcome.FAIL, request(host = "127.0.0.1")) }
    @Test fun certificateFailureDoesNotTryAnotherAddressOrWeakenTrust() {
        val created=AtomicInteger()
        assertEquals(Outcome.FAIL,request(trusted=false,addresses=listOf(InetAddress.getByName("127.0.0.1"),InetAddress.getByName("127.0.0.2")),created=created))
        assertEquals(1,created.get())
    }

    // Read a real ClientHello before sending FIN. Keep the read half open
    // for the client's fatal alert so JSSE sees EOF, not a reset or a
    // suppressed broken pipe caused by closing with unread data.
    private fun closeDuringHello(peer: Socket, silent: Boolean = false) {
        peer.soTimeout = if (silent) 4_000 else 2_000
        val input = java.io.DataInputStream(peer.getInputStream())
        assertEquals(22, input.readUnsignedByte()) // handshake record
        input.readUnsignedShort() // legacy record version
        val size = input.readUnsignedShort()
        assertTrue(size in 4..16_384)
        val hello = ByteArray(size)
        input.readFully(hello)
        assertEquals(1, hello.first().toInt()) // ClientHello
        // The silent peer waits for the client's TLS read timeout and close.
        if (!silent) peer.shutdownOutput()
        val tail = input.readNBytes(1_024)
        assertTrue(tail.isEmpty() || (tail.first().toInt() == 21 && tail.size < 1_024))
    }

    private fun exerciseClosure(
        answerCount: Int, expectedAttempts: List<Int>, closedPeers: Int, success: Boolean,
        tcpFailures: Int = 0, useDefault: Boolean = false,
        dualStack: Boolean = false, silentFirst: Boolean = false,
    ) {
        val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        val answers = (1..answerCount).map { index ->
            // The first two DNS answers are deliberately from the same
            // family. Simulate both orderings using a single local listener.
            if (dualStack && (index <= 2) == silentFirst)
                InetAddress.getByAddress(ByteArray(16).apply { this[15] = index.toByte() })
            else InetAddress.getByAddress(byteArrayOf(127, 0, 0, index.toByte()))
        }
        val server = java.net.ServerSocket(0, 4, loopback).apply { soTimeout = 3_000 }
        val worker = Executors.newSingleThreadExecutor { r -> Thread(r).apply { isDaemon = true } }
        val http = AtomicInteger()
        val serving = worker.submit<Unit> {
            repeat(closedPeers) { server.accept().use { closeDuringHello(it, silentFirst) } }
            if (success) server.accept().use { peer ->
                val tls = serverContext.socketFactory.createSocket(peer, "localhost", peer.port, false) as SSLSocket
                tls.use {
                    tls.useClientMode = false
                    tls.soTimeout = 2_000
                    tls.startHandshake()
                    val input = tls.inputStream.bufferedReader(Charsets.US_ASCII)
                    assertEquals("GET /?check=1 HTTP/1.1", input.readLine())
                    http.incrementAndGet()
                    assertEquals("Host: localhost:${server.localPort}", input.readLine())
                    assertEquals("Connection: close", input.readLine())
                    assertEquals("", input.readLine())
                    tls.outputStream.write("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".toByteArray(Charsets.US_ASCII))
                    tls.outputStream.flush()
                }
            }
        }
        val resolutions = AtomicInteger()
        val pins = AtomicInteger()
        val attempts = mutableListOf<InetAddress>()
        val sockets = mutableListOf<Socket>()
        val resolve: (String) -> List<InetAddress> = { host ->
            assertEquals("localhost", host)
            resolutions.incrementAndGet()
            answers
        }
        val makeSocket: () -> Socket = {
            check(sockets.all { it.isClosed })
            object : Socket() {
                override fun connect(endpoint: java.net.SocketAddress, timeout: Int) {
                    val target = endpoint as java.net.InetSocketAddress
                    attempts.add(target.address)
                    if (attempts.size <= tcpFailures) {
                        if (dualStack) {
                            assertEquals(500, timeout)
                            throw SocketTimeoutException()
                        }
                        throw java.net.ConnectException()
                    }
                    // Record the chosen address but keep traffic on one loopback listener.
                    super.connect(java.net.InetSocketAddress(loopback, target.port), timeout)
                }
            }.also { sockets.add(it) }
        }
        val pin: (String, X509Certificate) -> Boolean = { host, leaf ->
            pins.incrementAndGet()
            host == "localhost" && MessageDigest.isEqual(publicKeyDigest,
                MessageDigest.getInstance("SHA-256").digest(leaf.publicKey.encoded))
        }
        val probe = if (useDefault) NetworkProbe(tls = trustedFactory, resolve = resolve,
            socketFactory = makeSocket, verifyPeer = pin)
        else NetworkProbe(tls = trustedFactory, resolve = resolve, socketFactory = makeSocket,
            verifyPeer = pin, retryClosedHandshake = true)
        val result = try {
            val target = Check("tls", "https_204", "https://localhost:${server.localPort}/?check=1")
            ProbePool().use { CheckJob(it, probe).run(listOf(target)).observations.single() }
        } finally {
            server.close()
            try { serving.get(4, TimeUnit.SECONDS) } finally { worker.shutdownNow() }
        }
        assertEquals(1, resolutions.get())
        assertEquals(expectedAttempts.map { answers[it - 1] }, attempts)
        assertEquals(expectedAttempts.size, sockets.size)
        assertTrue(sockets.all { it.isClosed })
        assertEquals(if (success) 1 else 0, pins.get())
        assertEquals(if (success) 1 else 0, http.get())
        assertEquals(if (success) Outcome.PASS else Outcome.FAIL, result.outcome)
        assertEquals(expectedAttempts.size > tcpFailures + 1, result.handshakeRetried)
        assertEquals(when {
            !success || closedPeers == 0 -> null
            silentFirst -> HandshakeFailure.TIMEOUT
            else -> HandshakeFailure.EOF
        }, result.firstHandshakeFailure)
        assertEquals(closedPeers == 2 && !silentFirst, result.repeatedTlsEof)
        if (!success) {
            assertEquals(Stage.TLS, result.stage)
            assertTrue(result.transientTlsTransport)
        }
    }

    // Only the first peer receives a ClientHello. An EOF before the second
    // startHandshake() must not authorize a comparison of the reserve.
    private fun retryFactoryEof(duringWrap: Boolean) {
        val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        val server = java.net.ServerSocket(0, 2, loopback).apply { soTimeout = 3_000 }
        val worker = Executors.newSingleThreadExecutor { r -> Thread(r).apply { isDaemon = true } }
        val serving = worker.submit<Unit> {
            server.accept().use { closeDuringHello(it) }
            if (duringWrap) server.accept().use { peer ->
                peer.soTimeout = 2_000
                assertEquals(-1, peer.getInputStream().read())
            }
        }
        val created = AtomicInteger()
        val wrapped = AtomicInteger()
        val sockets = mutableListOf<Socket>()
        val factory = object : SSLSocketFactory() {
            override fun getDefaultCipherSuites() = trustedFactory.defaultCipherSuites
            override fun getSupportedCipherSuites() = trustedFactory.supportedCipherSuites
            override fun createSocket(socket: Socket, host: String, port: Int, autoClose: Boolean): Socket {
                if (wrapped.incrementAndGet() == 2) throw SSLHandshakeException("TLS wrapper").apply {
                    initCause(EOFException())
                }
                return trustedFactory.createSocket(socket, host, port, autoClose)
            }
            override fun createSocket(host: String, port: Int): Socket = error("expected a connected socket")
            override fun createSocket(host: InetAddress, port: Int): Socket = error("expected a connected socket")
            override fun createSocket(host: String, port: Int, local: InetAddress, localPort: Int): Socket =
                error("expected a connected socket")
            override fun createSocket(host: InetAddress, port: Int, local: InetAddress, localPort: Int): Socket =
                error("expected a connected socket")
        }
        val probe = NetworkProbe(tls = factory, resolve = { listOf(loopback) }, socketFactory = {
            check(sockets.all { it.isClosed })
            if (created.incrementAndGet() == 2 && !duringWrap) throw EOFException()
            Socket().also { sockets.add(it) }
        }, retryClosedHandshake = true)
        val result = try {
            val target = Check("tls", "https_204", "https://localhost:${server.localPort}/generate_204")
            ProbePool().use { CheckJob(it, probe).run(listOf(target)).observations.single() }
        } finally {
            // The client can fail while the second connection is still in the accept queue.
            try { serving.get(4, TimeUnit.SECONDS) } finally {
                server.close()
                worker.shutdownNow()
            }
        }
        assertEquals(2, created.get())
        assertEquals(if (duringWrap) 2 else 1, wrapped.get())
        assertEquals(wrapped.get(), sockets.size)
        assertTrue(sockets.all { it.isClosed })
        assertEquals(Outcome.FAIL, result.outcome)
        assertEquals(if (duringWrap) Stage.TLS else Stage.CONNECT, result.stage)
        assertEquals(if (duringWrap) Failure.TLS else Failure.EOF, result.failure)
        assertEquals(if (duringWrap) TlsFailureDetail.EOF else null, result.tlsDetail)
        assertTrue(result.handshakeRetried)
        assertNull(result.firstHandshakeFailure)
        assertFalse(result.repeatedTlsEof)
    }

    @Test fun rawSocketCreationEofIsNotASecondHandshake() = retryFactoryEof(duringWrap = false)
    @Test fun tlsSocketWrappingEofIsNotASecondHandshake() = retryFactoryEof(duringWrap = true)

    @Test fun dualStackTlsTimeoutFallsBackWithinTheOriginalCheck() {
        // The first peer reads ClientHello, then sends nothing. The other
        // family must complete a real pinned handshake and exactly one GET.
        exerciseClosure(3, listOf(1, 3), closedPeers = 1, success = true,
            dualStack = true, silentFirst = true)
    }

    @Test fun dualStackConnectTimeoutKeepsTheSingleLookupAndSocketBudget() {
        exerciseClosure(3, listOf(1, 3), closedPeers = 0, success = true,
            tcpFailures = 1, dualStack = true)
    }

    @Test fun timedOutHandshakeFallbackRequiresBudgetAndPlainTransportTimeout() {
        var now = 0L
        fun attempt() = ProbeScope(3_000L) { now }.also { it.enter(Stage.TLS) }
        val scope = attempt()
        assertEquals(1_500, scope.dualStackHandshakeMillis())
        now = 1_000L
        assertEquals(1_000, scope.dualStackHandshakeMillis())
        now++
        assertNull(scope.dualStackHandshakeMillis())
        for (error in listOf(
            SocketTimeoutException().apply { initCause(CertificateException()) },
            SocketTimeoutException().apply { addSuppressed(SSLPeerUnverifiedException("pin")) },
            object : SocketTimeoutException() {},
        )) {
            assertFalse(scope.beforeFamilyFallback(error))
            assertFalse(scope.handshakeRetried)
            assertNull(scope.firstHandshakeFailure)
        }
        assertTrue(scope.beforeFamilyFallback(SocketTimeoutException()))
        assertTrue(scope.handshakeRetried)
        assertEquals(HandshakeFailure.TIMEOUT, scope.firstHandshakeFailure)
        assertFalse(scope.beforeFamilyFallback(SocketTimeoutException()))
        assertFalse(attempt().apply { cancel() }.beforeFamilyFallback(SocketTimeoutException()))
        assertFalse(attempt().apply { enter(Stage.RESPONSE) }.beforeFamilyFallback(SocketTimeoutException()))
        now = 3_000L
        assertFalse(attempt().beforeFamilyFallback(SocketTimeoutException()))
    }

    @Test fun onlyProvenHandshakeEofDelaysTheSingleRetry() {
        val waits = mutableListOf<Long>()
        fun admit(cause: java.io.IOException): Boolean {
            val scope = ProbeScope(3_000L) { 0L }
            scope.enter(Stage.TLS)
            val admitted = scope.beforeHandshakeRetry(cause) { _, ms -> waits.add(ms) }
            assertEquals(admitted, scope.handshakeRetried)
            return admitted
        }
        assertTrue(admit(EOFException()))
        assertTrue(admit(SSLHandshakeException("fixture").apply { initCause(EOFException()) }))
        assertTrue(admit(SocketException()))
        assertFalse(admit(SSLHandshakeException("EOF")))
        assertFalse(admit(EOFException().apply { addSuppressed(CertificateException()) }))
        assertFalse(admit(SSLProtocolException("fixture").apply { initCause(EOFException()) }))
        assertEquals(listOf(250L, 250L), waits)

        // Classify the typed socket failure, never its message or the TLS wrapper text.
        val target = Check("tls", "https_204", "https://fixture.example.invalid/generate_204")
        ProbePool().use { pool ->
            val probe = Probe { _, scope ->
                scope.enter(Stage.TLS)
                val error = SSLHandshakeException("EOF").apply { initCause(SocketException("private fixture")) }
                check(scope.beforeHandshakeRetry(error))
                scope.enter(Stage.RESPONSE)
                true
            }
            val job = CheckJob(pool, probe)
            val batch = job.run(listOf(target))
            assertEquals(listOf(true), batch.values())
            assertNull(job.failure)
            assertEquals(CheckObservation(Outcome.PASS, stage = Stage.RESPONSE, handshakeRetried = true,
                firstHandshakeFailure = HandshakeFailure.TRANSPORT), batch.observations.single())
        }
    }

    @Test fun repeatedTlsEofRequiresTwoProvenClosuresInOneMandatoryCheck() {
        val target = Check("tls", "https_204", "https://fixture.example.invalid/generate_204")
        fun handshake(cause: Throwable) = SSLHandshakeException("fixture").apply { initCause(cause) }
        val trust = CertPathValidatorException(null, null, null, -1, PKIXReason.NO_TRUST_ANCHOR)
        ProbePool().use { pool ->
            fun observe(first: java.io.IOException, last: java.io.IOException, stage: Stage = Stage.TLS,
                        check: Check = target): CheckObservation {
                val probe = Probe { _, scope ->
                    scope.enter(Stage.TLS)
                    scope.recordHandshakeFailure(first)
                    val admitted = if (first is SocketTimeoutException) scope.beforeFamilyFallback(first)
                        else scope.beforeHandshakeRetry(first) { _, _ -> }
                    if (!admitted) throw first
                    scope.enter(Stage.CONNECT)
                    scope.enter(stage)
                    if (stage == Stage.TLS) scope.recordHandshakeFailure(last)
                    throw last
                }
                return CheckJob(pool, probe).run(listOf(check)).observations.single()
            }
            assertTrue(observe(EOFException(), handshake(EOFException())).repeatedTlsEof)
            assertTrue(observe(handshake(EOFException()), EOFException()).repeatedTlsEof)
            for (first in listOf(SocketTimeoutException(), SocketException(), handshake(SocketException()))) {
                val result = observe(first, EOFException())
                assertTrue(result.handshakeRetried)
                assertNull(result.firstHandshakeFailure)
                assertTrue(result.transientTlsTransport)
                assertFalse(result.repeatedTlsEof)
            }
            val mixed = listOf(
                EOFException().apply { addSuppressed(CertificateException()) },
                handshake(EOFException().apply { initCause(CertificateException(trust)) }),
                handshake(CertificateException(trust)),
                SSLPeerUnverifiedException("fixture"),
                SSLProtocolException("fixture").apply { initCause(EOFException()) },
                SSLHandshakeException("EOF"),
            )
            for (error in mixed) {
                assertFalse(observe(error, EOFException()).repeatedTlsEof)
                assertFalse(observe(EOFException(), error).repeatedTlsEof)
            }
            for (last in listOf(SocketTimeoutException(), SocketException(), handshake(SocketException()))) {
                assertFalse(observe(EOFException(), last).repeatedTlsEof)
            }
            for (stage in listOf(Stage.CONNECT, Stage.REQUEST, Stage.RESPONSE)) {
                assertFalse(observe(EOFException(), EOFException(), stage).repeatedTlsEof)
            }
            assertFalse(observe(EOFException(), EOFException(), check = target.copy(required = false)).repeatedTlsEof)
            assertFalse(observe(EOFException(), EOFException(), check = target.copy(type = "tcp_banner")).repeatedTlsEof)
        }
    }

    @Test fun repeatedTlsEofCannotDescribeAnUnrelatedObservation() {
        val proof = CheckObservation(Outcome.FAIL, Failure.TLS, Stage.TLS, tlsDetail = TlsFailureDetail.EOF,
            transientTlsTransport = true, handshakeRetried = true, repeatedTlsEof = true)
        assertThrows(IllegalArgumentException::class.java) { proof.copy(handshakeRetried = false) }
        assertThrows(IllegalArgumentException::class.java) { proof.copy(transientTlsTransport = false) }
        assertThrows(IllegalArgumentException::class.java) { proof.copy(failure = Failure.TRANSPORT) }
        assertThrows(IllegalArgumentException::class.java) { proof.copy(tlsDetail = TlsFailureDetail.TRANSPORT) }
        assertThrows(IllegalArgumentException::class.java) { proof.copy(stage = Stage.RESPONSE) }
        assertThrows(IllegalArgumentException::class.java) { proof.copy(outcome = Outcome.PASS) }
        assertThrows(IllegalArgumentException::class.java) { proof.copy(outcome = Outcome.CANCELLED) }
        assertThrows(IllegalArgumentException::class.java) { proof.copy(firstHandshakeFailure = HandshakeFailure.EOF) }
        val recovered = CheckObservation(Outcome.PASS, stage = Stage.RESPONSE, handshakeRetried = true,
            firstHandshakeFailure = HandshakeFailure.EOF)
        assertThrows(IllegalArgumentException::class.java) { recovered.copy(handshakeRetried = false) }
        assertThrows(IllegalArgumentException::class.java) { recovered.copy(outcome = Outcome.FAIL) }
        assertThrows(IllegalArgumentException::class.java) { recovered.copy(failure = Failure.TIMEOUT) }
        assertThrows(IllegalArgumentException::class.java) { recovered.copy(stage = Stage.CONNECT) }
    }

    @Test fun handshakePauseCannotExtendTheOriginalDeadline() {
        var now = 750L
        val scope = ProbeScope(1_000L) { now }
        scope.enter(Stage.TLS)
        assertFalse(scope.beforeHandshakeRetry(EOFException()) { _, _ -> fail("no budget for a retry") })
        assertFalse(scope.handshakeRetried)

        now = 500L
        val delayed = ProbeScope(1_000L) { now }
        delayed.enter(Stage.TLS)
        assertFalse(delayed.beforeHandshakeRetry(EOFException()) { _, ms ->
            assertEquals(250L, ms)
            now = 1_000L // The worker resumed late.
        })
        assertEquals(1_000L, now)
        assertFalse(delayed.handshakeRetried)
        assertNull(delayed.firstHandshakeFailure)
    }

    @Test fun cancellingTheHandshakePauseWakesTheWorkerWithoutAdmittingAnotherSocket() {
        val scope = ProbeScope(3_000L) { 0L }
        scope.enter(Stage.TLS)
        val waiting = CountDownLatch(1)
        val worker = Executors.newSingleThreadExecutor()
        try {
            val admitted = worker.submit<Boolean> {
                scope.beforeHandshakeRetry(EOFException()) { signal, ms ->
                    assertEquals(250L, ms)
                    waiting.countDown()
                    // Synchronize on cancellation, never on wall-clock latency.
                    assertTrue(signal.await(2, TimeUnit.SECONDS))
                }
            }
            assertTrue(waiting.await(2, TimeUnit.SECONDS))
            scope.cancel()
            assertFalse(admitted.get(2, TimeUnit.SECONDS))
            assertFalse(scope.handshakeRetried)
        } finally {
            scope.cancel()
            worker.shutdownNow()
        }
    }

    @Test fun closedHandshakeRetriesOnceOnTheSameAddressBeforeOneHttpRequest() {
        exerciseClosure(1, listOf(1, 1), closedPeers = 1, success = true)
    }

    @Test fun closedHandshakeUsesTheNextAddressFromOneLookupAndHonorsTheSocketLimit() {
        exerciseClosure(3, listOf(1, 2), closedPeers = 1, success = true)
        exerciseClosure(5, listOf(1, 2, 3, 4), closedPeers = 1, success = false, tcpFailures = 3)
    }

    @Test fun repeatedOrDisabledHandshakeClosureCannotOpenAnotherSocket() {
        exerciseClosure(3, listOf(1, 2), closedPeers = 2, success = false)
        exerciseClosure(2, listOf(1), closedPeers = 1, success = false, useDefault = true)
    }

    @Test fun optInNeverRetriesTrustHostnamePinOrResponseFailures() {
        val answers = listOf(InetAddress.getByName("127.0.0.1"), InetAddress.getByName("::1"))
        fun denied(trust: Boolean = true, host: String = "localhost", responseEof: Boolean = false,
                   pin: (String, X509Certificate) -> Boolean = { _, _ -> true }) {
            val sockets = AtomicInteger()
            val requests = AtomicInteger()
            val pins = AtomicInteger()
            assertEquals(Outcome.FAIL, request(host = host, trusted = trust, addresses = answers, created = sockets,
                requests = requests, response = "", retryClosedHandshake = true, verifyPeer = { name, leaf ->
                    pins.incrementAndGet()
                    pin(name, leaf)
                }, observe = {
                    assertFalse(it.handshakeRetried)
                    assertEquals(if (responseEof) Stage.RESPONSE else Stage.TLS, it.stage)
                    if (responseEof) assertEquals(Failure.EOF, it.failure)
                }))
            assertEquals(1, sockets.get())
            assertEquals(if (trust && host == "localhost") 1 else 0, pins.get())
            assertEquals(if (responseEof) 1 else 0, requests.get())
        }
        denied(trust = false)
        denied(host = "127.0.0.1")
        denied { _, _ -> false }
        // A typed closure in the pin callback happens after the TLS handshake.
        denied { _, _ -> throw SSLHandshakeException("pin callback").apply { initCause(EOFException()) } }
        denied(responseEof = true)
    }

    @Test fun tlsFailureDetailUsesOnlyBoundedTypedCauses() {
        fun handshake(cause: Throwable) = SSLHandshakeException("synthetic wrapper").apply { initCause(cause) }
        val noAnchor = CertPathValidatorException(null, null, null, -1, PKIXReason.NO_TRUST_ANCHOR)
        var longChain: Throwable = CertificateException()
        repeat(8) { longChain = handshake(longChain) }
        val examples = listOf(
            Triple(handshake(CertificateException(noAnchor)), Failure.TLS, TlsFailureDetail.TRUST),
            Triple(SocketException().apply { initCause(CertificateException(noAnchor)) },
                Failure.TRANSPORT, TlsFailureDetail.TRUST),
            Triple(handshake(CertificateException()), Failure.TLS, TlsFailureDetail.CERTIFICATE),
            Triple(SSLPeerUnverifiedException("synthetic peer"), Failure.TLS, TlsFailureDetail.CERTIFICATE),
            Triple(handshake(EOFException()), Failure.TLS, TlsFailureDetail.EOF),
            Triple(handshake(SocketException()), Failure.TLS, TlsFailureDetail.TRANSPORT),
            Triple(SSLHandshakeException("NO_TRUST_ANCHOR or EOF"), Failure.TLS, TlsFailureDetail.HANDSHAKE),
            Triple(longChain, Failure.TLS, TlsFailureDetail.HANDSHAKE),
            Triple(EOFException(), Failure.EOF, TlsFailureDetail.EOF),
            Triple(SocketException(), Failure.TRANSPORT, TlsFailureDetail.TRANSPORT),
            Triple(SocketTimeoutException(), Failure.TIMEOUT, null),
        )
        val target = Check("tls", "https_204", "https://fixture.example.invalid/generate_204")
        ProbePool().use { pool ->
            for ((error, failure, detail) in examples) {
                val observed = CheckJob(pool, Probe { _, scope ->
                    scope.enter(Stage.TLS)
                    throw error
                }).run(listOf(target)).observations.single()
                assertEquals(CheckObservation(Outcome.FAIL, failure, Stage.TLS, tlsDetail = detail),
                    observed.copy(transientTlsTransport = false))
            }
            val responseFailure = CheckJob(pool, Probe { _, scope ->
                scope.enter(Stage.RESPONSE)
                throw handshake(CertificateException(noAnchor))
            }).run(listOf(target)).observations.single()
            assertEquals(CheckObservation(Outcome.FAIL, Failure.TLS, Stage.RESPONSE), responseFailure)
        }
    }
    @Test fun transientTlsProofRejectsIncompleteUnknownAndTrustCauses() {
        fun handshake(cause: Throwable) = SSLHandshakeException("fixture").apply { initCause(cause) }
        fun wrap(cause: Throwable, times: Int) = (1..times).fold(cause) { wrapped, _ -> handshake(wrapped) }
        val loop = SSLHandshakeException("loop")
        loop.initCause(handshake(loop))
        val noAnchor = CertPathValidatorException(null, null, null, -1, PKIXReason.NO_TRUST_ANCHOR)
        val transportFailures = listOf(
            EOFException(), SocketException(), handshake(EOFException()), SSLException("wrapper", SocketException()),
            wrap(EOFException(), 7),
        )
        val otherFailures = listOf(
            loop, wrap(EOFException(), 8), wrap(CertificateException(noAnchor), 8),
            handshake(EOFException().apply { initCause(CertificateException(noAnchor)) }),
            handshake(SocketException().apply { addSuppressed(SSLPeerUnverifiedException("fixture pin")) }),
            handshake(SSLPeerUnverifiedException("fixture name")), handshake(CertificateException(noAnchor)),
            handshake(java.io.IOException("fixture transport")), handshake(SocketTimeoutException()),
            handshake(java.net.ConnectException()), handshake(IllegalStateException(EOFException())),
            javax.net.ssl.SSLProtocolException("protocol").apply { initCause(EOFException()) },
            SSLHandshakeException("EOF or socket reset"),
        )
        val target = Check("tls", "https_204", "https://fixture.example.invalid/generate_204")
        ProbePool().use { pool ->
            fun observe(stage: Stage, error: Throwable) = CheckJob(pool, Probe { _, scope ->
                scope.enter(stage)
                throw error
            }).run(listOf(target)).observations.single()
            for (error in transportFailures) {
                assertTrue(observe(Stage.TLS, error).transientTlsTransport)
            }
            for (error in otherFailures) {
                assertFalse(observe(Stage.TLS, error).transientTlsTransport)
            }
            assertFalse(observe(Stage.RESPONSE, EOFException()).transientTlsTransport)
        }
    }
    @Test fun optionalPeerPinFollowsTrustAndPrecedesTheHttpRequest() {
        val requests = AtomicInteger()
        val pins = AtomicInteger()
        val check: (String, X509Certificate) -> Boolean = { host, leaf ->
            pins.incrementAndGet()
            host == "localhost" && MessageDigest.isEqual(publicKeyDigest,
                MessageDigest.getInstance("SHA-256").digest(leaf.publicKey.encoded))
        }
        assertEquals(Outcome.FAIL, request(trusted = false, verifyPeer = check, requests = requests))
        assertEquals(Outcome.FAIL, request(host = "127.0.0.1", verifyPeer = check, requests = requests))
        assertEquals(0, pins.get())
        assertEquals(Outcome.FAIL, request(verifyPeer = { _, _ -> false }, requests = requests))
        assertEquals(0, requests.get())
        assertEquals(Outcome.PASS, request(verifyPeer = check, requests = requests))
        assertEquals(1, pins.get())
        assertEquals(1, requests.get())
    }
    @Test fun redirectIsNotFollowed() { assertEquals(Outcome.FAIL, request(response = "HTTP/1.1 302 Found\r\nLocation: https://example.org/\r\n\r\n")) }
    @Test fun incompleteHeadersAreNotSuccess() { assertEquals(Outcome.FAIL, request(response = "HTTP/1.1 204 No Content\r\n")) }
}
