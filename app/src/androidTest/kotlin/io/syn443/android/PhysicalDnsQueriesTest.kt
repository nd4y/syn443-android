package io.syn443.android

import io.syn443.android.vpn.PhysicalDnsQueries
import java.util.concurrent.CancellationException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Synthetic resolver callbacks only. No device DNS, networking or enrollment is touched. */
class PhysicalDnsQueriesTest {
    private inline fun <reified T : Throwable> expect(block: () -> Unit) {
        val failure = runCatching(block).exceptionOrNull()
        assertTrue("Expected ${T::class.java.simpleName}, got ${failure?.javaClass?.simpleName}", failure is T)
    }

    private fun success(queries: PhysicalDnsQueries) {
        val data = byteArrayOf(1, 2, 3)
        val actual = queries.exchange({ true }) { signal, answer ->
            queries.cancelStale()
            assertFalse(signal.isCanceled)
            assertTrue(answer.complete(data))
        }
        assertArrayEquals(data, actual)
    }

    @Test fun handoverReleasesBothStaleWaitersAndKeepsTheNewOwner() {
        val queries = PhysicalDnsQueries()
        val epoch = AtomicInteger(1)
        val started = CountDownLatch(2)
        val cancelled = AtomicInteger()
        val callbacks = ConcurrentLinkedQueue<CompletableFuture<ByteArray>>()
        val pool = Executors.newFixedThreadPool(2)
        try {
            val jobs = List(2) {
                pool.submit {
                    expect<CancellationException> {
                        queries.exchange({ epoch.get() == 1 }) { signal, answer ->
                            callbacks.add(answer)
                            signal.setOnCancelListener {
                                assertTrue(answer.isCancelled)
                                cancelled.incrementAndGet()
                            }
                            started.countDown()
                        }
                    }
                }
            }
            assertTrue(started.await(5, TimeUnit.SECONDS))
            epoch.incrementAndGet()
            queries.cancelStale()
            jobs.forEach { it.get(2, TimeUnit.SECONDS) }
            assertEquals(2, cancelled.get())
            for (answer in callbacks) assertFalse(answer.complete(byteArrayOf(0)))
            // Hold both new slots across an extra cancellation pass for the retired network.
            queries.exchange({ epoch.get() == 2 }) { _, answer ->
                success(queries)
                assertTrue(answer.complete(byteArrayOf(1)))
            }
        } finally {
            queries.cancelAll()
            pool.shutdownNow()
        }
    }

    @Test fun stopKeepsSlotsBoundedUntilPlatformCancellationReturns() {
        val queries = PhysicalDnsQueries()
        val started = CountDownLatch(2)
        val draining = CountDownLatch(2)
        val release = CountDownLatch(1)
        val pool = Executors.newFixedThreadPool(2)
        try {
            val jobs = List(2) {
                pool.submit {
                    expect<CancellationException> {
                        queries.exchange({ true }) { signal, answer ->
                            signal.setOnCancelListener {
                                assertTrue(answer.isCancelled)
                                draining.countDown()
                                assertTrue(release.await(5, TimeUnit.SECONDS))
                            }
                            started.countDown()
                        }
                    }
                }
            }
            assertTrue(started.await(5, TimeUnit.SECONDS))
            queries.cancelAll()
            assertTrue(draining.await(2, TimeUnit.SECONDS))
            queries.cancelAll()
            expect<IllegalStateException> {
                queries.exchange({ true }) { _, _ -> throw AssertionError("Exceeded the two-query budget") }
            }
            release.countDown()
            jobs.forEach { it.get(5, TimeUnit.SECONDS) }
            success(queries)
        } finally {
            release.countDown()
            queries.cancelAll()
            pool.shutdownNow()
        }
    }

    @Test fun staleRegistrationAndCompletedRepliesCannotCrossOwnership() {
        val queries = PhysicalDnsQueries()
        expect<IllegalStateException> {
            queries.exchange({ false }) { _, _ -> throw AssertionError("Stale query dispatched") }
        }
        var cancelled = false
        expect<CancellationException> {
            queries.exchange({ true }) { signal, answer ->
                queries.cancelAll()
                signal.setOnCancelListener { cancelled = true }
                assertFalse(answer.complete(byteArrayOf(1)))
            }
        }
        assertTrue(cancelled)
        expect<IllegalStateException> {
            queries.exchange({ true }) { _, answer ->
                assertTrue(answer.complete(byteArrayOf(1)))
                queries.cancelAll()
            }
        }
        expect<IllegalStateException> {
            queries.exchange({ true }) { signal, answer ->
                signal.setOnCancelListener { queries.cancelAll() }
                assertTrue(answer.complete(byteArrayOf(1)))
            }
        }
        var current = true
        expect<IllegalStateException> {
            queries.exchange({ current }) { _, answer ->
                assertTrue(answer.complete(byteArrayOf(1)))
                current = false
            }
        }
        success(queries)
    }

    @Test fun timeoutAndPlatformErrorsAlwaysReturnCapacity() {
        val queries = PhysicalDnsQueries(10L)
        lateinit var delayed: CompletableFuture<ByteArray>
        expect<TimeoutException> {
            queries.exchange({ true }) { _, answer -> delayed = answer }
        }
        assertTrue(delayed.isCancelled)
        assertFalse(delayed.complete(byteArrayOf(0)))
        expect<IllegalArgumentException> {
            queries.exchange({ true }) { _, _ -> throw IllegalArgumentException() }
        }
        expect<ExecutionException> {
            queries.exchange({ true }) { _, answer -> answer.completeExceptionally(IllegalStateException()) }
        }
        expect<IllegalArgumentException> {
            queries.exchange({ true }) { signal, answer ->
                signal.setOnCancelListener { throw IllegalArgumentException() }
                answer.complete(byteArrayOf(0))
            }
        }
        queries.exchange({ true }) { _, answer ->
            success(queries)
            answer.complete(byteArrayOf(1))
        }
    }

    @Test fun burstWaitsInOrderWithoutExceedingTheActiveOrWaitingBudget() {
        val clock = AtomicLong()
        val queries = PhysicalDnsQueries(elapsedMillis = clock::get)
        val order = ConcurrentLinkedQueue<Int>()
        val pool = Executors.newFixedThreadPool(2)
        fun queued(n: Int): Future<ByteArray> {
            val registered = CountDownLatch(1)
            val job = pool.submit<ByteArray> {
                queries.exchange({ registered.countDown(); true }) { _, answer ->
                    order.add(n)
                    answer.complete(byteArrayOf(n.toByte()))
                }
            }
            assertTrue(registered.await(5, TimeUnit.SECONDS))
            return job
        }
        try {
            queries.exchange({ true }) { _, outer ->
                lateinit var jobs: List<Future<ByteArray>>
                queries.exchange({ true }) { _, inner ->
                    jobs = listOf(queued(1), queued(2))
                    expect<IllegalStateException> {
                        queries.exchange({ true }) { _, _ -> throw AssertionError("Unbounded waiting room") }
                    }
                    assertTrue(order.isEmpty())
                    clock.set(119)
                    inner.complete(byteArrayOf(1))
                }
                // Keep the other slot occupied until both callers have shared the released one.
                jobs.forEachIndexed { index, job ->
                    assertArrayEquals(byteArrayOf((index + 1).toByte()), job.get(5, TimeUnit.SECONDS))
                }
                assertEquals(listOf(1, 2), order.toList())
                outer.complete(byteArrayOf(1))
            }
            success(queries)
        } finally {
            queries.cancelAll()
            pool.shutdownNow()
        }
    }

    @Test fun queuedQueriesExpireBeforeDispatchAtTheAdmissionDeadline() {
        val clock = AtomicLong()
        val queries = PhysicalDnsQueries(elapsedMillis = clock::get)
        val pool = Executors.newSingleThreadExecutor()
        val registered = CountDownLatch(1)
        try {
            queries.exchange({ true }) { _, outer ->
                queries.exchange({ true }) { _, inner ->
                    val job = pool.submit {
                        expect<TimeoutException> {
                            queries.exchange({ registered.countDown(); true }) { _, _ ->
                                throw AssertionError("Expired waiter registered")
                            }
                        }
                    }
                    assertTrue(registered.await(5, TimeUnit.SECONDS))
                    clock.set(120)
                    queries.cancelStale() // Wake without retiring any owner.
                    job.get(5, TimeUnit.SECONDS)
                    inner.complete(byteArrayOf(1))
                }
                outer.complete(byteArrayOf(1))
            }
            success(queries)
        } finally {
            queries.cancelAll()
            pool.shutdownNow()
        }
    }

    @Test fun handoverAndStopWakeQueuedCallersWithoutRegisteringThem() {
        val queries = PhysicalDnsQueries(elapsedMillis = { 0L })
        val epoch = AtomicInteger(1)
        val pool = Executors.newSingleThreadExecutor()
        fun queueThenCancel(stop: Boolean) {
            val owner = epoch.get()
            val registered = CountDownLatch(1)
            val job = pool.submit {
                expect<CancellationException> {
                    queries.exchange({ registered.countDown(); epoch.get() == owner }) { _, _ ->
                        throw AssertionError("Retired waiter registered")
                    }
                }
            }
            assertTrue(registered.await(5, TimeUnit.SECONDS))
            if (stop) {
                queries.cancelAll()
            } else {
                epoch.incrementAndGet()
                queries.cancelStale()
            }
            // No platform slot has been released. Cancellation itself must wake this caller.
            job.get(5, TimeUnit.SECONDS)
        }
        try {
            expect<CancellationException> {
                queries.exchange({ true }) { _, _ ->
                    expect<CancellationException> {
                        queries.exchange({ true }) { _, _ ->
                            queueThenCancel(stop = false)
                            queueThenCancel(stop = true)
                        }
                    }
                }
            }
            success(queries)
        } finally {
            queries.cancelAll()
            pool.shutdownNow()
        }
    }

    @Test fun registrationAndCleanupShareTheOriginalMonotonicDeadline() {
        val clock = AtomicLong()
        val queries = PhysicalDnsQueries(elapsedMillis = clock::get)
        expect<TimeoutException> {
            queries.exchange({ true }) { _, answer ->
                clock.addAndGet(3_000)
                assertTrue(answer.complete(byteArrayOf(1)))
            }
        }
        expect<TimeoutException> {
            queries.exchange({ true }) { signal, answer ->
                clock.addAndGet(2_999)
                signal.setOnCancelListener { clock.incrementAndGet() }
                assertTrue(answer.complete(byteArrayOf(1)))
            }
        }
        success(queries)
    }
}
