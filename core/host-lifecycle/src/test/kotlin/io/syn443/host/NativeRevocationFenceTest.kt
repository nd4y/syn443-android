package io.syn443.host

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

class NativeRevocationFenceTest {
    private val direct = Executor { it.run() }

    @Test fun requiresBothAcknowledgementsWithinOneBudget() {
        var clock = 4_000L
        val fence = NativeRevocationFence(direct, { clock })
        val order = mutableListOf<String>()
        fun peer(): Boolean { order += "peer"; clock += 249; return true }
        fun invalidate(): Long { order += "invalidate"; clock += 250; return 12L }
        assertEquals(12L, fence.revoke(::peer, ::invalidate))
        assertEquals(listOf("peer", "invalidate"), order)
        assertEquals(-1L, fence.revoke({ clock += 250; true }, ::invalidate))
        assertEquals(-1L, fence.revoke({ false }, ::invalidate))
        assertEquals(3, order.size)
        assertEquals(0L, fence.revoke({ true }, null))
        assertEquals(0L, fence.revoke(null) { 0L })
        assertEquals(-1L, fence.revoke(null) { -99L })
    }

    @Test fun deadlineDuringPeerCallCannotStartInvalidation() {
        var clock = 2L
        val fence = NativeRevocationFence(direct, { clock })
        var entered = false
        assertEquals(-1L, fence.revoke({ clock += 500; true }) { entered = true; 7L })
        assertFalse(entered)
        assertEquals(10L, fence.revoke(null) { 10L })
    }

    @Test fun expiryAndClockReversalCannotAdmitDelayedWork() {
        for (delay in listOf(-1L, 500L, 501L)) {
            var clock = 100L
            val fence = NativeRevocationFence(Executor { clock += delay; it.run() }, { clock })
            var calls = 0
            assertEquals(-1L, fence.revoke({ calls++; true }) { calls++; 5L })
            assertEquals(0, calls)
        }
        var step = 0
        val times = longArrayOf(0, 0, 0, 0, 500)
        val late = NativeRevocationFence(direct, { times[step++] })
        assertEquals(-1L, late.revoke(null) { 123L })
    }

    @Test fun deadlineRetainsSlotUntilActualWorkerExit() {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val competing = AtomicBoolean(false)
        val workers = Executors.newFixedThreadPool(2)
        val returned = CountDownLatch(1)
        val pool = Executor { task -> workers.execute { task.run(); returned.countDown() } }
        val fence = NativeRevocationFence(pool, { 100L }, 250L)
        try {
            assertEquals(-1L, fence.revoke(null) {
                entered.countDown()
                release.await(10, TimeUnit.SECONDS)
                19L
            })
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            assertEquals(-1L, fence.revoke(null) { competing.set(true); 20L })
            assertFalse(competing.get())
            release.countDown()
            assertTrue(returned.await(5, TimeUnit.SECONDS))
            assertEquals(21L, fence.revoke(null) { 21L })
        } finally {
            release.countDown()
            workers.shutdownNow()
        }
    }

    @Test fun failureRejectionAndInterruptionStayClosed() {
        var reject = true
        val fence = NativeRevocationFence(Executor {
            if (reject) throw RejectedExecutionException()
            it.run()
        }, { 0L })
        assertEquals(-1L, fence.revoke(null) { 1L })
        reject = false
        assertEquals(-1L, fence.revoke(null) { error("dead service") })
        assertEquals(2L, fence.revoke(null) { 2L })
        lateinit var queued: Runnable
        var late = false
        val stopped = NativeRevocationFence(Executor { queued = it }, { 0L })
        try {
            Thread.currentThread().interrupt()
            assertEquals(-1L, stopped.revoke(null) { late = true; 42L })
            assertTrue(Thread.currentThread().isInterrupted)
            assertEquals(-1L, stopped.revoke(null) { 43L })
        } finally {
            Thread.interrupted()
        }
        queued.run()
        assertFalse(late)
    }
}
