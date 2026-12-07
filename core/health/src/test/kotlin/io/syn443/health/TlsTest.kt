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
        verifyPeer: ((String, X509Certificate) -> Boolean)? = null, requests: AtomicInteger? = null): Outcome {
        val server = serverContext.serverSocketFactory.createServerSocket(0, 4, InetAddress.getByName("127.0.0.1")) as SSLServerSocket
        val worker = Executors.newSingleThreadExecutor { r -> Thread(r).apply { isDaemon = true } }
        val serving = worker.submit { runCatching {
            server.accept().use { socket ->
                socket.soTimeout = 2_000
                val input = socket.getInputStream().bufferedReader(Charsets.US_ASCII)
                if (input.readLine().isNullOrEmpty()) return@use
                requests?.incrementAndGet()
                while (!input.readLine().isNullOrEmpty()) { /* bounded by socket timeout */ }
                socket.getOutputStream().write(response.toByteArray(Charsets.US_ASCII))
            }
        } }
        return try {
            ProbePool().use { pool ->
                val probe = NetworkProbe(tls=if(trusted)trustedFactory else null,
                    resolve={addresses ?: InetAddress.getAllByName(it).toList()},socketFactory={created?.incrementAndGet();Socket()},
                    verifyPeer = verifyPeer)
                CheckJob(pool, probe).run(listOf(Check("tls", "https_204", "https://$host:${server.localPort}/?check=1"))).outcomes.single()
            }
        } finally {
            server.close(); serving.get(4, TimeUnit.SECONDS); worker.shutdownNow()
        }
    }
    @Test fun validTlsAndComplete204HeadersPass() { assertEquals(Outcome.PASS, request()) }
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
