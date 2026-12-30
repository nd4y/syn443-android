package io.syn443.android

import io.syn443.android.vpn.LocalTrialBytes
import org.junit.Assert.*
import org.junit.Test
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class LocalTrialBytesTest {
    private fun digest(source: ByteArray) = MessageDigest.getInstance("SHA-256").digest(source)
        .joinToString("") { "%02x".format(Locale.ROOT, it.toInt() and 255) }

    private fun unavailable(owner: LocalTrialBytes) {
        assertNull(owner.borrow<Boolean> { throw AssertionError("Unexpected borrow") })
    }

    @Test fun trialBytesAcceptOnlyBoundedCopiesAndCanonicalDigests() {
        for (size in listOf(1, 262_144)) {
            val source = ByteArray(size) { (it * 31 + 1).toByte() }
            val owner = requireNotNull(LocalTrialBytes.copyOf(source, digest(source)))
            val count = owner.borrow {
                assertArrayEquals(source, it)
                it.size
            }
            assertEquals(size, requireNotNull(count))
            owner.close()
        }
        for (size in listOf(0, 262_145)) {
            val source = ByteArray(size)
            assertNull(LocalTrialBytes.copyOf(source, digest(source)))
        }
        val source = byteArrayOf(1, 2, 3)
        val hash = digest(source)
        for (invalid in listOf(
            hash.uppercase(Locale.ROOT), hash.drop(1), hash + "0", "g" + hash.drop(1),
            hash.dropLast(1) + " ", digest(byteArrayOf(1, 2, 4))
        )) {
            assertNull(LocalTrialBytes.copyOf(source, invalid))
            assertArrayEquals(byteArrayOf(1, 2, 3), source)
        }
    }

    @Test fun trialBytesBorrowOnceFromAnIndependentRedactedCopy() {
        val expected = byteArrayOf(9, -1, 8)
        val source = expected.copyOf()
        val owner = requireNotNull(LocalTrialBytes.copyOf(source, digest(source)))
        assertEquals("LocalTrialBytes([redacted])", owner.toString())
        source.fill(7)
        lateinit var observed: ByteArray
        val result = owner.borrow { bytes ->
            assertNotSame(source, bytes)
            assertArrayEquals(expected, bytes)
            observed = bytes
            unavailable(owner)
            "returned"
        }
        assertEquals("returned", result)
        assertArrayEquals(ByteArray(expected.size), observed)
        unavailable(owner)
        owner.close()
        assertArrayEquals(byteArrayOf(7, 7, 7), source)
        assertEquals("LocalTrialBytes([redacted])", owner.toString())
    }

    @Test fun trialBytesCloseBeforeUseAndReentrantCloseAreTerminal() {
        val source = byteArrayOf(5, 6, 7)
        val closed = requireNotNull(LocalTrialBytes.copyOf(source, digest(source)))
        closed.close()
        closed.close()
        unavailable(closed)

        val owner = requireNotNull(LocalTrialBytes.copyOf(source, digest(source)))
        lateinit var observed: ByteArray
        val result = owner.borrow { bytes ->
            observed = bytes
            owner.close()
            unavailable(owner)
            assertArrayEquals(source, bytes)
            true
        }
        assertNull(result)
        assertArrayEquals(ByteArray(source.size), observed)
        assertArrayEquals(byteArrayOf(5, 6, 7), source)
        unavailable(owner)
    }

    @Test fun trialBytesPropagateCallbackFailureAndEraseItsBuffer() {
        val source = byteArrayOf(4, 3, 2)
        for (cancel in listOf(false, true)) {
            val owner = requireNotNull(LocalTrialBytes.copyOf(source, digest(source)))
            lateinit var observed: ByteArray
            val failure = IllegalStateException("synthetic")
            val thrown = assertThrows(IllegalStateException::class.java) {
                owner.borrow<Boolean> {
                    observed = it
                    if (cancel) owner.close()
                    throw failure
                }
            }
            assertSame(failure, thrown)
            assertArrayEquals(ByteArray(source.size), observed)
            assertArrayEquals(byteArrayOf(4, 3, 2), source)
            unavailable(owner)
            owner.close()
        }
    }

    @Test fun trialBytesConcurrentCloseSuppressesResultWithoutTouchingActiveCopy() {
        val source = byteArrayOf(1, -3, 8, 4)
        val owner = requireNotNull(LocalTrialBytes.copyOf(source, digest(source)))
        val workers = Executors.newFixedThreadPool(2)
        val entered = CountDownLatch(1)
        val resume = CountDownLatch(1)
        lateinit var observed: ByteArray
        try {
            val first = workers.submit<Boolean?> {
                owner.borrow { bytes ->
                    observed = bytes
                    entered.countDown()
                    assertTrue(resume.await(10, TimeUnit.SECONDS))
                    assertArrayEquals(source, bytes)
                    true
                }
            }
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            workers.submit {
                unavailable(owner)
                owner.close()
                owner.close()
            }.get(5, TimeUnit.SECONDS)
            assertArrayEquals(source, observed)
            resume.countDown()
            assertNull(first.get(5, TimeUnit.SECONDS))
            assertArrayEquals(ByteArray(source.size), observed)
            assertArrayEquals(byteArrayOf(1, -3, 8, 4), source)
            unavailable(owner)
        } finally {
            resume.countDown()
            workers.shutdownNow()
            owner.close()
            assertTrue(workers.awaitTermination(5, TimeUnit.SECONDS))
        }
    }
}
