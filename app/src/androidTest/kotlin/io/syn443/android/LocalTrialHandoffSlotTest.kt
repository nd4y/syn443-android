package io.syn443.android

import io.syn443.android.vpn.LocalTrialHandoffSlot
import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class LocalTrialHandoffSlotTest {
    private class Resource(private val cleanup: () -> Unit = {}) : AutoCloseable {
        val calls = AtomicInteger()

        override fun close() {
            if (calls.incrementAndGet() == 1) cleanup()
        }

        // Two different resources can describe the same candidate.
        override fun equals(other: Any?) = other is Resource
        override fun hashCode() = 1
        override fun toString() = "synthetic-private-value"
    }

    private fun workers(count: Int, block: (ExecutorService) -> Unit) {
        val pool = Executors.newFixedThreadPool(count)
        try {
            block(pool)
        } finally {
            pool.shutdownNow()
            assertTrue(pool.awaitTermination(10, TimeUnit.SECONDS))
        }
    }

    @Test fun handoffSlotTransfersOnlyTheFirstInstance() {
        val slot = LocalTrialHandoffSlot<Resource>()
        val first = Resource()
        val second = Resource()
        assertTrue(slot.put(first))
        assertEquals("LocalTrialHandoffSlot([redacted])", slot.toString())
        assertFalse(slot.put(first))
        assertFalse(slot.put(second))
        assertEquals(1, second.calls.get())
        assertEquals(0, first.calls.get())
        val received = checkNotNull(slot.take())
        assertSame(first, received)
        assertNull(slot.take())
        slot.close()
        assertEquals(0, first.calls.get())
        received.close()
        assertEquals(1, first.calls.get())
    }

    @Test fun handoffSlotRetiresLateDeliveriesAfterEmptyTakeOrClose() {
        for (emptyTake in listOf(false, true)) {
            val slot = LocalTrialHandoffSlot<Resource>()
            if (emptyTake) assertNull(slot.take()) else slot.close()
            val late = Resource()
            assertFalse(slot.put(late))
            slot.close()
            assertNull(slot.take())
            assertEquals(1, late.calls.get())
        }
        val slot = LocalTrialHandoffSlot<Resource>()
        val held = Resource()
        assertTrue(slot.put(held))
        slot.close()
        slot.close()
        assertNull(slot.take())
        assertEquals(1, held.calls.get())
    }

    @Test fun handoffSlotChoosesOneConsumerAgainstConcurrentClose() = workers(3) { pool ->
        for (cancel in listOf(false, true)) {
            val slot = LocalTrialHandoffSlot<Resource>()
            val held = Resource()
            assertTrue(slot.put(held))
            val start = CyclicBarrier(if (cancel) 3 else 2)
            val consumers = List(2) {
                pool.submit<Resource?> {
                    start.await(10, TimeUnit.SECONDS)
                    slot.take()
                }
            }
            val closer = if (cancel) pool.submit {
                start.await(10, TimeUnit.SECONDS)
                slot.close()
            } else null
            val received = consumers.mapNotNull { it.get(10, TimeUnit.SECONDS) }
            closer?.get(10, TimeUnit.SECONDS)
            assertEquals(1, received.size + held.calls.get())
            if (!cancel) assertEquals(1, received.size)
            received.singleOrNull()?.let {
                assertSame(held, it)
                it.close()
            }
            slot.close()
            assertEquals(1, held.calls.get())
            assertNull(slot.take())
        }
    }

    @Test fun handoffSlotCancellationClosesTheDelayedWorkerDelivery() = workers(2) { pool ->
        val slot = LocalTrialHandoffSlot<Resource>()
        val value = Resource()
        val started = CountDownLatch(2)
        val deliver = CountDownLatch(1)
        val retired = CountDownLatch(1)
        val producer = pool.submit<Boolean> {
            started.countDown()
            assertTrue(deliver.await(10, TimeUnit.SECONDS))
            slot.put(value)
        }
        val waiter = pool.submit {
            try {
                started.countDown()
                deliver.await(10, TimeUnit.SECONDS)
            } finally {
                slot.close()
                retired.countDown()
            }
        }
        try {
            assertTrue(started.await(10, TimeUnit.SECONDS))
            assertTrue(waiter.cancel(true))
            assertTrue(retired.await(10, TimeUnit.SECONDS))
        } finally {
            deliver.countDown()
        }
        assertFalse(producer.get(10, TimeUnit.SECONDS))
        assertNull(slot.take())
        assertEquals(1, value.calls.get())
    }

    @Test fun handoffSlotCleansOutsideTheLockAndRedactsFailures() = workers(2) { pool ->
        for (closing in listOf(false, true)) {
            val slot = LocalTrialHandoffSlot<Resource>()
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val slow = Resource {
                entered.countDown()
                assertTrue(release.await(10, TimeUnit.SECONDS))
                throw IllegalStateException("synthetic-private-failure")
            }
            val accepted = if (closing) slow else Resource()
            assertTrue(slot.put(accepted))
            val cleanup = pool.submit {
                if (closing) slot.close() else assertFalse(slot.put(slow))
            }
            try {
                assertTrue(entered.await(10, TimeUnit.SECONDS))
                // A different worker must make progress while cleanup is blocked.
                val received = pool.submit<Resource?> { slot.take() }.get(5, TimeUnit.SECONDS)
                if (closing) assertNull(received) else {
                    assertSame(accepted, received)
                    assertEquals(0, accepted.calls.get())
                    accepted.close()
                }
            } finally {
                release.countDown()
            }
            cleanup.get(10, TimeUnit.SECONDS)
            slot.close()
            assertEquals(1, slow.calls.get())
            assertEquals(1, accepted.calls.get())
            assertEquals("LocalTrialHandoffSlot([redacted])", slot.toString())
        }
        val interrupted = pool.submit<Boolean> {
            val slot = LocalTrialHandoffSlot<Resource>()
            slot.close()
            assertFalse(slot.put(Resource { throw InterruptedException() }))
            Thread.interrupted()
        }
        assertTrue(interrupted.get(10, TimeUnit.SECONDS))
    }
}
