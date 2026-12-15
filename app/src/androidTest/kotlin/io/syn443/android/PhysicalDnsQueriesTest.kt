package io.syn443.android

import io.syn443.android.vpn.PhysicalDnsQueries
import java.util.concurrent.CancellationException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicInteger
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
}
