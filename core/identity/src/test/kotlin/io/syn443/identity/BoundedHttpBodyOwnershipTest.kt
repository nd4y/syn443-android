package io.syn443.identity

import org.junit.Assert.*
import org.junit.Test
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.Socket
import java.util.concurrent.*
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.*

/** Byte ownership and scheduling only. Fake TLS sockets never connect to any network. */
class BoundedHttpBodyOwnershipTest {
    private fun stored(owner: OwnedHttpBody): ByteArray = owner.javaClass.getDeclaredField("bytes").run {
        isAccessible = true
        get(owner) as ByteArray
    }

    private fun awaitUninterruptibly(latch: CountDownLatch) {
        while (true) try { latch.await(); return } catch (_: InterruptedException) { }
    }

    private fun awaitWorkerExit(http: BoundedHttp) {
        val workers = http.javaClass.getDeclaredField("workers").run {
            isAccessible = true
            get(http) as ThreadPoolExecutor
        }
        http.close()
        assertTrue(workers.awaitTermination(2, TimeUnit.SECONDS))
    }

    @Test fun callerCancellationNeverClearsAClaimedWorkerCopy() {
        val source = byteArrayOf(11, 22, 33)
        val owner = OwnedHttpBody(source)
        val workerCopy = checkNotNull(owner.start())
        source.fill(44)
        owner.discardBeforeStart()
        assertArrayEquals(byteArrayOf(11, 22, 33), workerCopy)
        owner.finish()
        assertArrayEquals(ByteArray(3), workerCopy)
        assertArrayEquals(byteArrayOf(44, 44, 44), source)
        assertEquals(DeliveryFailure.CANCELLED, assertThrows(DeliveryException::class.java) { owner.start() }.reason)
    }

    @Test fun queuedCancellationAndRejectedWorkClearWithoutCallingWorker() {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val executor = ThreadPoolExecutor(1, 1, 0, TimeUnit.SECONDS, ArrayBlockingQueue(1))
        val source = byteArrayOf(11, 22, 33)
        try {
            executor.execute { entered.countDown(); awaitUninterruptibly(release) }
            assertTrue(entered.await(2, TimeUnit.SECONDS))
            val queuedOwner = OwnedHttpBody(source)
            val queued = executor.submit { queuedOwner.start(); fail("cancelled worker entered") }
            val rejectedOwner = OwnedHttpBody(source)
            assertThrows(RejectedExecutionException::class.java) { executor.submit { rejectedOwner.start() } }
            rejectedOwner.discardBeforeStart()
            assertArrayEquals(ByteArray(3), stored(rejectedOwner))
            queued.cancel(true)
            queuedOwner.discardBeforeStart()
            queuedOwner.discardBeforeStart()
            assertArrayEquals(ByteArray(3), stored(queuedOwner))
            assertThrows(DeliveryException::class.java) { queuedOwner.start() }
            assertArrayEquals(byteArrayOf(11, 22, 33), source)
        } finally {
            release.countDown()
            executor.shutdown()
            assertTrue(executor.awaitTermination(2, TimeUnit.SECONDS))
        }
    }

    @Test fun cancellationBeforeEntryAndAfterClaimHaveSeparateCleanupOwners() {
        for (cancelFirst in listOf(true, false)) {
            val owner = OwnedHttpBody(byteArrayOf(11, 22, 33))
            val enter = CountDownLatch(if (cancelFirst) 1 else 0)
            val claimed = CountDownLatch(1)
            val finish = CountDownLatch(1)
            val executor = Executors.newSingleThreadExecutor()
            try {
                val task = executor.submit {
                    awaitUninterruptibly(enter)
                    if (cancelFirst) {
                        assertThrows(DeliveryException::class.java) { owner.start() }
                    } else {
                        val bytes = checkNotNull(owner.start())
                        claimed.countDown()
                        awaitUninterruptibly(finish)
                        assertArrayEquals(byteArrayOf(11, 22, 33), bytes)
                        owner.finish()
                    }
                }
                if (!cancelFirst) assertTrue(claimed.await(2, TimeUnit.SECONDS))
                owner.discardBeforeStart()
                if (cancelFirst) assertArrayEquals(ByteArray(3), stored(owner))
                else assertArrayEquals(byteArrayOf(11, 22, 33), stored(owner))
                enter.countDown(); finish.countDown()
                task.get(2, TimeUnit.SECONDS)
                assertArrayEquals(ByteArray(3), stored(owner))
            } finally {
                enter.countDown(); finish.countDown(); executor.shutdownNow()
            }
        }
    }

    @Test fun cancelledActualWriteRetainsItsCopyUntilTheWorkerReallyExits() {
        val source = byteArrayOf(11, 22, 33)
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val seen = AtomicReference<ByteArray>()
        val caller = Executors.newSingleThreadExecutor()
        val scope = BoundedHttp.Scope()
        val output = object : OutputStream() {
            override fun write(value: Int) = error("unexpected scalar write")
            override fun write(bytes: ByteArray, offset: Int, length: Int) {
                if (length == source.size) {
                    seen.set(bytes)
                    entered.countDown()
                    awaitUninterruptibly(release)
                    assertArrayEquals(source, bytes)
                }
            }
        }
        try {
            BoundedHttp().use { http ->
                val result = caller.submit<DeliveryFailure> {
                    try { exchange(http, source, scope, output); error("cancelled request succeeded") }
                    catch (failure: DeliveryException) { failure.reason }
                }
                assertTrue(entered.await(2, TimeUnit.SECONDS))
                scope.cancel()
                assertEquals(DeliveryFailure.CANCELLED, result.get(2, TimeUnit.SECONDS))
                val transportCopy = checkNotNull(seen.get())
                assertNotSame(source, transportCopy)
                assertArrayEquals(source, transportCopy)
                release.countDown()
                awaitWorkerExit(http)
                assertArrayEquals(ByteArray(transportCopy.size), transportCopy)
                assertArrayEquals(byteArrayOf(11, 22, 33), source)
            }
        } finally { scope.cancel(); release.countDown(); caller.shutdownNow() }
    }

    @Test fun completedAndFailedExchangesClearCopiesWithoutChangingCallerBytes() {
        for (success in listOf(true, false)) {
            val source = byteArrayOf(11, 22, 33)
            val seen = AtomicReference<ByteArray>()
            val output = object : OutputStream() {
                override fun write(value: Int) = error("unexpected scalar write")
                override fun write(bytes: ByteArray, offset: Int, length: Int) {
                    if (length == source.size) { assertArrayEquals(source, bytes); seen.set(bytes) }
                }
            }
            BoundedHttp().use { http ->
                if (success) assertEquals(200, exchange(http, source, BoundedHttp.Scope(), output).status)
                else assertThrows(DeliveryException::class.java) {
                    exchange(http, source, BoundedHttp.Scope(), output, ByteArray(0))
                }
            }
            assertArrayEquals(ByteArray(3), checkNotNull(seen.get()))
            assertArrayEquals(byteArrayOf(11, 22, 33), source)
        }
    }

    private fun exchange(http: BoundedHttp, bytes: ByteArray, scope: BoundedHttp.Scope, output: OutputStream,
                         response: ByteArray = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".toByteArray()): Reply =
        http.exchange("POST", "https://transport.example.invalid/test", body = bytes, scope = scope,
            timeoutMs = 5_000, factory = FakeFactory(output, response), connect = { _, _, _ -> })

    private class FakeFactory(private val output: OutputStream, private val response: ByteArray) : SSLSocketFactory() {
        override fun createSocket(socket: Socket, host: String, port: Int, close: Boolean): Socket = object : SSLSocket() {
            override fun getInputStream(): InputStream = response.inputStream()
            override fun getOutputStream(): OutputStream = output
            override fun startHandshake() = Unit
            override fun getSupportedCipherSuites() = emptyArray<String>()
            override fun getEnabledCipherSuites() = emptyArray<String>()
            override fun setEnabledCipherSuites(value: Array<out String>?) = Unit
            override fun getSupportedProtocols() = emptyArray<String>()
            override fun getEnabledProtocols() = emptyArray<String>()
            override fun setEnabledProtocols(value: Array<out String>?) = Unit
            override fun getSession(): SSLSession = SSLContext.getDefault().createSSLEngine().session
            override fun addHandshakeCompletedListener(value: HandshakeCompletedListener?) = Unit
            override fun removeHandshakeCompletedListener(value: HandshakeCompletedListener?) = Unit
            override fun setUseClientMode(value: Boolean) = Unit
            override fun getUseClientMode() = true
            override fun setNeedClientAuth(value: Boolean) = Unit
            override fun getNeedClientAuth() = false
            override fun setWantClientAuth(value: Boolean) = Unit
            override fun getWantClientAuth() = false
            override fun setEnableSessionCreation(value: Boolean) = Unit
            override fun getEnableSessionCreation() = true
        }
        override fun getDefaultCipherSuites() = emptyArray<String>()
        override fun getSupportedCipherSuites() = emptyArray<String>()
        override fun createSocket(host: String, port: Int): Socket = error("unexpected socket")
        override fun createSocket(host: String, port: Int, local: InetAddress, localPort: Int): Socket = error("unexpected socket")
        override fun createSocket(host: InetAddress, port: Int): Socket = error("unexpected socket")
        override fun createSocket(host: InetAddress, port: Int, local: InetAddress, localPort: Int): Socket = error("unexpected socket")
    }
}
