package io.syn443.android

import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import android.os.Message
import android.os.SystemClock
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.vpn.LocalTrialControllerCall
import io.syn443.android.vpn.LocalTrialServiceView.Point
import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

class LocalTrialControllerCallTest {
    private val main = Looper.getMainLooper()
    private val handler = Handler(main)
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val point = Point(7L, 3L, true, Any(), "synthetic")

    // Keep an already handed-off callback outside the queue so that removing
    // pending messages alone cannot pass the late-delivery checks. No UI wait.
    private class Held(private val accept: Boolean = true) : Handler(Looper.getMainLooper()) {
        val posted = CountDownLatch(1)
        lateinit var retained: Runnable

        override fun sendMessageAtTime(msg: Message, uptimeMillis: Long): Boolean {
            check(!::retained.isInitialized)
            retained = checkNotNull(msg.callback)
            msg.recycle()
            posted.countDown()
            return accept
        }
    }

    private fun <T> worker(
        name: String = "trial-sample-test",
        started: (Thread) -> Unit = {},
        block: () -> T,
    ): T {
        val job = FutureTask<T> { block() }
        val thread = Thread(job, name)
        thread.start()
        return try {
            started(thread)
            job.get(5, TimeUnit.SECONDS)
        } finally {
            if (!job.isDone) thread.interrupt()
            thread.join(5_000)
            assertFalse(thread.isAlive)
        }
    }

    @Test fun controllerPointRunsOnlyOnMainAndReturnsToWorker() {
        val sequence = CopyOnWriteArrayList<String>()
        val sampled = worker {
            val caller = Thread.currentThread()
            LocalTrialControllerCall.sample(handler, Long.MAX_VALUE, {
                sequence += when (Thread.currentThread()) {
                    caller -> "worker"
                    main.thread -> "main"
                    else -> "unexpected"
                }
                true
            }) {
                sequence += if (Looper.myLooper() === main) "read" else "wrong"
                point
            }
        }
        assertSame(point, sampled)
        assertEquals(listOf("worker", "main", "read", "main", "worker"), sequence.toList())
    }

    @Test fun controllerPointRefusesMainBinderAndWrongLooper() {
        val held = Held(accept = false)
        val calls = AtomicInteger()
        fun attempt(target: Handler) = LocalTrialControllerCall.sample(target, Long.MAX_VALUE, {
            calls.incrementAndGet()
            true
        }) { calls.incrementAndGet(); point }
        val result = AtomicReference<Point<Any>?>(point)
        instrumentation.runOnMainSync { result.set(attempt(held)) }
        assertNull(result.get())
        assertNull(worker("Binder:fixture") { attempt(held) })
        assertEquals(1L, held.posted.count)
        val other = HandlerThread("trial-wrong-looper").apply { start() }
        try {
            val wrong = Handler(other.looper)
            assertNull(worker { attempt(wrong) })
        } finally {
            other.quitSafely()
            other.join(5_000)
            assertFalse(other.isAlive)
        }
        assertEquals(0, calls.get())
    }

    @Test fun controllerPointRejectsLostOwnersAndExceptions() {
        val reads = AtomicInteger()
        val attached = AtomicBoolean(true)
        val returned = AtomicBoolean(false)
        worker {
            val held = Held(accept = false)
            assertNull(LocalTrialControllerCall.sample(held, Long.MAX_VALUE, { false }) { reads.incrementAndGet() })
            assertEquals(1L, held.posted.count)
            assertNull(LocalTrialControllerCall.sample(handler, Long.MAX_VALUE, {
                Looper.myLooper() !== main
            }) { reads.incrementAndGet() })
            assertEquals(0, reads.get())
            assertNull(LocalTrialControllerCall.sample(handler, Long.MAX_VALUE, attached::get) {
                reads.incrementAndGet()
                attached.set(false)
                point
            })
            assertNull(LocalTrialControllerCall.sample(handler, Long.MAX_VALUE, {
                Looper.myLooper() === main || !returned.get()
            }) {
                reads.incrementAndGet()
                returned.set(true)
                point
            })
            assertNull(LocalTrialControllerCall.sample(handler, Long.MAX_VALUE, { error("detached") }) { point })
            assertNull(LocalTrialControllerCall.sample<Any>(handler, Long.MAX_VALUE, { true }) {
                reads.incrementAndGet()
                error("read failed")
            })
            assertNull(LocalTrialControllerCall.sample<Any>(handler, Long.MAX_VALUE, { true }) { null })
        }
        assertEquals(3, reads.get())
    }

    @Test fun controllerPointExpiresBeforeDispatchAndDropsLateCallbacks() {
        val reads = AtomicInteger()
        val expired = Held()
        assertNull(worker {
            LocalTrialControllerCall.sample(expired, SystemClock.elapsedRealtime(), { true }) { reads.incrementAndGet() }
        })
        assertEquals(1L, expired.posted.count)
        // The case with no earlier cutoff must still return without a callback.
        for (accept in listOf(false, true)) {
            val held = Held(accept)
            val attached = AtomicInteger()
            assertNull(worker {
                LocalTrialControllerCall.sample(held, Long.MAX_VALUE, {
                    attached.incrementAndGet()
                    true
                }) { reads.incrementAndGet() }
            })
            assertEquals(0L, held.posted.count)
            instrumentation.runOnMainSync(held.retained)
            assertEquals(1, attached.get())
            assertEquals(0, reads.get())
        }
    }

    @Test fun controllerPointPreservesInterruptAndRejectsLateDispatch() {
        val held = Held()
        val reads = AtomicInteger()
        val interrupted = worker(started = { thread ->
            assertTrue(held.posted.await(5, TimeUnit.SECONDS))
            thread.interrupt()
        }) {
            val result = LocalTrialControllerCall.sample(held, Long.MAX_VALUE, { true }) { reads.incrementAndGet() }
            (result == null) && Thread.currentThread().isInterrupted
        }
        assertTrue(interrupted)
        instrumentation.runOnMainSync(held.retained)
        val before = Held(accept = false)
        assertTrue(worker {
            Thread.currentThread().interrupt()
            val result = LocalTrialControllerCall.sample(before, Long.MAX_VALUE, { true }) { reads.incrementAndGet() }
            (result == null) && Thread.currentThread().isInterrupted
        })
        assertEquals(1L, before.posted.count)
        assertEquals(0, reads.get())
    }
}
