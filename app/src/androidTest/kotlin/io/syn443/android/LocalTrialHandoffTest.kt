package io.syn443.android

import android.os.SystemClock
import io.syn443.android.vpn.LocalTrialHandoff
import org.junit.Assert.*
import org.junit.Test
import java.io.Closeable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

class LocalTrialHandoffTest {
    private class Fixture : Closeable {
        private val admin = Executors.newSingleThreadExecutor()
        private val login = Executors.newSingleThreadExecutor()
        private val borrowed = Any()
        private val submitted = CountDownLatch(1)
        private lateinit var work: (Any) -> Unit
        lateinit var waiter: Thread
        lateinit var present: () -> Boolean
        lateinit var finished: () -> Unit
        lateinit var current: () -> Boolean
        val visible = AtomicBoolean(true)
        val interrupted = AtomicBoolean()
        val calls = AtomicInteger()
        val time = AtomicLong(1000L)
        val handoff = LocalTrialHandoff<Any>(time::get)
        val controllerLock = Any()

        fun begin(attempt: (() -> Boolean) -> Boolean = { it() }): Future<Boolean> {
            val result = admin.submit<Boolean> {
                waiter = Thread.currentThread()
                try {
                    handoff.run({
                        assertFalse(Thread.holdsLock(controllerLock))
                        visible.get()
                    }, { guard, release, run ->
                        present = guard
                        finished = release
                        work = run
                        submitted.countDown()
                        true
                    }) { value, live ->
                        assertNotSame(waiter, Thread.currentThread())
                        assertSame(borrowed, value)
                        calls.incrementAndGet()
                        current = live
                        attempt(live)
                    }
                } finally {
                    interrupted.set(Thread.currentThread().isInterrupted)
                }
            }
            assertTrue(submitted.await(10, TimeUnit.SECONDS))
            return result
        }

        fun dispatch(): Future<*> = login.submit { work(borrowed) }

        override fun close() {
            admin.shutdownNow()
            login.shutdownNow()
            assertTrue(admin.awaitTermination(10, TimeUnit.SECONDS))
            assertTrue(login.awaitTermination(10, TimeUnit.SECONDS))
        }
    }

    @Test fun handoffWaitsForReleaseAndRetiresEveryCallback() {
        Fixture().use { f ->
            val result = f.begin()
            assertTrue(f.present())
            f.dispatch().get(10, TimeUnit.SECONDS)
            assertFalse(result.isDone)
            assertFalse(f.current())
            assertFalse(f.present())
            synchronized(f.controllerLock) { f.finished() }
            assertTrue(result.get(10, TimeUnit.SECONDS))
            f.dispatch().get(10, TimeUnit.SECONDS)
            f.finished()
            assertEquals(1, f.calls.get())
            assertFalse(f.current())
            assertFalse(f.handoff.run({ true }, { _, _, _ -> throw AssertionError("second submit") }) { _, _ -> true })
        }
    }

    @Test fun handoffRejectsRefusedEmptyDuplicateAndFailedWork() {
        assertFalse(LocalTrialHandoff<Any> { 0L }.run({ true }, { _, _, _ -> false }) { _, _ -> true })
        Fixture().use { f ->
            val result = f.begin()
            f.finished()
            f.dispatch().get(10, TimeUnit.SECONDS)
            assertFalse(result.get(10, TimeUnit.SECONDS))
            assertEquals(0, f.calls.get())
        }
        Fixture().use { f ->
            val result = f.begin()
            f.dispatch().get(10, TimeUnit.SECONDS)
            f.dispatch().get(10, TimeUnit.SECONDS)
            f.finished()
            assertFalse(result.get(10, TimeUnit.SECONDS))
            assertEquals(1, f.calls.get())
        }
        Fixture().use { f ->
            val result = f.begin { current ->
                f.finished()
                assertFalse(current())
                true
            }
            f.dispatch().get(10, TimeUnit.SECONDS)
            assertFalse(result.get(10, TimeUnit.SECONDS))
        }
        for (throws in listOf(false, true)) Fixture().use { f ->
            val result = f.begin { if (throws) throw IllegalStateException() else false }
            f.dispatch().get(10, TimeUnit.SECONDS)
            f.finished()
            assertFalse(result.get(10, TimeUnit.SECONDS))
            assertFalse(f.current())
        }
    }

    @Test fun handoffBoundsStartAndWholeAttemptWithoutRenewal() {
        Fixture().use { f ->
            val result = f.begin()
            f.time.addAndGet(2500L)
            f.dispatch().get(10, TimeUnit.SECONDS)
            assertFalse(result.get(10, TimeUnit.SECONDS))
            assertEquals(0, f.calls.get())
        }
        Fixture().use { f ->
            val result = f.begin { current ->
                f.time.set(1000L + 49_999L)
                assertTrue(current())
                true
            }
            f.time.addAndGet(2499L)
            f.dispatch().get(10, TimeUnit.SECONDS)
            assertFalse(result.isDone)
            f.time.incrementAndGet()
            f.finished()
            assertFalse(result.get(10, TimeUnit.SECONDS))
        }
        Fixture().use { f ->
            val result = f.begin { current ->
                f.time.addAndGet(50_000L)
                assertFalse(current())
                true
            }
            f.dispatch().get(10, TimeUnit.SECONDS)
            f.finished()
            assertFalse(result.get(10, TimeUnit.SECONDS))
        }
        Fixture().use { f ->
            val result = f.begin { current ->
                f.time.set(1500L)
                assertTrue(current())
                f.time.decrementAndGet()
                assertFalse(current())
                f.time.incrementAndGet()
                true
            }
            f.dispatch().get(10, TimeUnit.SECONDS)
            f.finished()
            assertFalse(result.get(10, TimeUnit.SECONDS))
        }
    }

    @Test fun handoffLossOfForegroundOrInterruptFencesLateResults() {
        for (interrupt in listOf(false, true)) Fixture().use { f ->
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val result = f.begin { current ->
                assertTrue(current())
                entered.countDown()
                assertTrue(release.await(15, TimeUnit.SECONDS))
                assertFalse(current())
                true
            }
            val task = f.dispatch()
            assertTrue(entered.await(10, TimeUnit.SECONDS))
            if (interrupt) f.waiter.interrupt() else f.visible.set(false)
            assertFalse(result.get(10, TimeUnit.SECONDS))
            assertEquals(interrupt, f.interrupted.get())
            f.visible.set(true)
            assertFalse(f.present())
            assertFalse(f.current())
            release.countDown()
            task.get(10, TimeUnit.SECONDS)
            f.finished()
            assertFalse(f.current())
        }
    }

    @Test fun handoffFrozenClockDropsUnstartedWork() {
        Fixture().use { f ->
            val start = SystemClock.elapsedRealtime()
            val result = f.begin()
            // Simulate a queue that accepts, then discards a task without its release callback.
            assertFalse(result.get(10, TimeUnit.SECONDS))
            assertTrue(SystemClock.elapsedRealtime() - start >= 2500L)
            assertFalse(f.present())
            f.dispatch().get(10, TimeUnit.SECONDS)
            assertEquals(0, f.calls.get())
        }
    }
}
