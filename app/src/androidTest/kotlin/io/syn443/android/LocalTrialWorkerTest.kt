package io.syn443.android

import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import android.os.Message
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.vpn.LocalTrialWorker
import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

class LocalTrialWorkerTest {
    private val main = Looper.getMainLooper()
    private val handler = Handler(main)
    private val instrumentation = InstrumentationRegistry.getInstrumentation()

    private fun <T> onMain(action: () -> T): T {
        val task = FutureTask<T> { action() }
        instrumentation.runOnMainSync(task)
        return task.get(10, TimeUnit.SECONDS)
    }

    // Retain already handed-off callbacks independently of removeCallbacks.
    private class Held(count: Int, val accept: () -> Boolean = { true }) : Handler(Looper.getMainLooper()) {
        val posted = CountDownLatch(count)
        val callbacks = CopyOnWriteArrayList<Runnable>()

        override fun sendMessageAtTime(msg: Message, uptimeMillis: Long): Boolean {
            callbacks.add(checkNotNull(msg.callback))
            msg.recycle()
            posted.countDown()
            return accept()
        }
    }

    @Test fun lifecycleWorkRunsSeriallyAndDeliversOnMain() {
        val worker = LocalTrialWorker(handler)
        val work = CopyOnWriteArrayList<Int>()
        val delivered = CopyOnWriteArrayList<Int?>()
        val workers = CopyOnWriteArrayList<Thread>()
        val receivers = CopyOnWriteArrayList<Thread>()
        val discards = AtomicInteger()
        val done = CountDownLatch(5)
        try {
            onMain {
                repeat(5) { number ->
                    assertTrue(worker.submit({
                        workers.add(Thread.currentThread())
                        work.add(number)
                        number
                    }, { discards.incrementAndGet() }) {
                        receivers.add(Thread.currentThread())
                        delivered.add(it)
                        done.countDown()
                    })
                }
            }
            assertTrue(done.await(10, TimeUnit.SECONDS))
            assertEquals((0..4).toList(), work.toList())
            assertEquals(work.toList(), delivered.toList())
            assertTrue(workers.all { it === workers.first() && it !== main.thread })
            assertTrue(receivers.all { it === main.thread })
            assertEquals(0, discards.get())
        } finally {
            onMain { worker.close() }
        }
    }

    @Test fun lifecycleWorkerRefusesWrongThreadLooperAndOverflow() {
        val worker = LocalTrialWorker(handler)
        val other = HandlerThread("trial-wrong-looper").apply { start() }
        val wrong = LocalTrialWorker(Handler(other.looper))
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val complete = CountDownLatch(9)
        val unexpected = AtomicInteger()
        val delivered = CopyOnWriteArrayList<Int?>()
        fun forbidden(target: LocalTrialWorker) = target.submit({ unexpected.incrementAndGet() },
            { unexpected.incrementAndGet() }, { unexpected.incrementAndGet() })
        fun submit(number: Int) = worker.submit({
            if (number == 0) {
                entered.countDown()
                check(Looper.myLooper() !== main && release.await(10, TimeUnit.SECONDS))
            }
            number
        }, { unexpected.incrementAndGet() }) {
            delivered.add(it)
            complete.countDown()
        }
        try {
            assertFalse(forbidden(worker))
            onMain {
                assertFalse(forbidden(wrong))
                assertTrue(submit(0))
            }
            assertTrue(entered.await(10, TimeUnit.SECONDS))
            onMain {
                for (number in 1..8) assertTrue(submit(number))
                assertFalse(forbidden(worker))
            }
            release.countDown()
            assertTrue(complete.await(10, TimeUnit.SECONDS))
            assertEquals((0..8).toList(), delivered.toList())
            assertEquals(0, unexpected.get())
        } finally {
            release.countDown()
            onMain { worker.close(); wrong.close() }
            other.quitSafely()
            other.join(5_000)
            assertFalse(other.isAlive)
        }
    }

    @Test fun lifecycleWorkerRecoversFromWorkAndCallbackExceptions() {
        val worker = LocalTrialWorker(handler)
        val values = CopyOnWriteArrayList<String?>()
        val discards = AtomicInteger()
        val finished = CountDownLatch(4)
        try {
            onMain {
                repeat(4) { number ->
                    assertTrue(worker.submit<String>({
                        when (number) {
                            0 -> error("synthetic work failure")
                            1 -> null
                            2 -> "owned"
                            else -> "last"
                        }
                    }, { discards.incrementAndGet() }) { value ->
                        values.add(value)
                        finished.countDown()
                        if (number == 2) error("synthetic receiver failure")
                    })
                }
            }
            assertTrue(finished.await(10, TimeUnit.SECONDS))
            assertEquals(listOf(null, null, "owned", "last"), values.toList())
        } finally {
            onMain { worker.close() }
        }
        assertEquals(0, discards.get())
    }

    @Test fun closeFencesQueuedWorkWithoutInterruptingTheJournal() {
        val worker = LocalTrialWorker(handler)
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val discarded = CountDownLatch(1)
        val finished = AtomicBoolean()
        val thread = AtomicReference<Thread>()
        val unexpected = AtomicInteger()
        val removed = CopyOnWriteArrayList<Any>()
        val value = Any()
        fun late() = worker.submit({ unexpected.incrementAndGet() },
            { unexpected.incrementAndGet() }, { unexpected.incrementAndGet() })
        try {
            assertTrue(onMain {
                worker.submit({
                    thread.set(Thread.currentThread())
                    entered.countDown()
                    check(Looper.myLooper() !== main && release.await(10, TimeUnit.SECONDS))
                    finished.set(!Thread.currentThread().isInterrupted)
                    value
                }, {
                    removed.add(it)
                    discarded.countDown()
                }) { unexpected.incrementAndGet() }
            })
            assertTrue(entered.await(10, TimeUnit.SECONDS))
            onMain {
                assertTrue(late())
                assertTrue(late())
                worker.close()
                worker.close()
                assertFalse(late())
            }
            assertFalse(finished.get())
            release.countDown()
            assertTrue(discarded.await(10, TimeUnit.SECONDS))
            thread.get().join(5_000)
            assertFalse(thread.get().isAlive)
            assertTrue(finished.get())
            assertSame(value, removed.single())
            assertEquals(0, unexpected.get())
        } finally {
            release.countDown()
            onMain { worker.close() }
        }
    }

    @Test fun closeDiscardsAPostedResultEvenAfterCallbackRemoval() {
        val held = Held(3)
        val worker = LocalTrialWorker(held)
        val discarded = CopyOnWriteArrayList<Int>()
        val delivered = CopyOnWriteArrayList<Int?>()
        try {
            onMain {
                repeat(3) { number ->
                    assertTrue(worker.submit({ number }, {
                        discarded.add(it)
                        if (it == 1) error("synthetic discard failure")
                    }) { delivered.add(it) })
                }
            }
            assertTrue(held.posted.await(10, TimeUnit.SECONDS))
            onMain {
                held.callbacks.first().run()
                held.callbacks.first().run()
                held.removeCallbacksAndMessages(null)
                worker.close()
                worker.close()
                held.callbacks.forEach { it.run() }
            }
            assertEquals(listOf(0), delivered.toList())
            assertEquals(listOf(1, 2), discarded.toList())
        } finally {
            onMain { worker.close() }
        }
    }

    @Test fun rejectedOrMisdeliveredHandlerDiscardsOnlyOnce() {
        for (mode in listOf("decline", "throw", "foreign-thread")) {
            val release = CountDownLatch(if (mode == "foreign-thread") 0 else 1)
            val queued = AtomicInteger()
            val held = Held(1) {
                check(Looper.myLooper() !== main && release.await(10, TimeUnit.SECONDS))
                if (mode == "throw") error("synthetic post failure")
                mode == "foreign-thread"
            }
            val worker = LocalTrialWorker(held)
            val discarded = CountDownLatch(1)
            val calls = AtomicInteger()
            val delivered = AtomicInteger()
            try {
                assertTrue(onMain {
                    worker.submit({ Any() }, {
                        calls.incrementAndGet()
                        discarded.countDown()
                    }) { delivered.incrementAndGet() }
                })
                assertTrue(held.posted.await(10, TimeUnit.SECONDS))
                if (mode == "foreign-thread") {
                    held.callbacks.single().run()
                } else {
                    assertTrue(onMain {
                        worker.submit({ queued.incrementAndGet() }, { calls.incrementAndGet() }) { delivered.incrementAndGet() }
                    })
                    release.countDown()
                }
                assertTrue(discarded.await(10, TimeUnit.SECONDS))
                onMain {
                    if (mode != "foreign-thread") {
                        assertFalse(worker.submit({ Any() }, { calls.incrementAndGet() }) { delivered.incrementAndGet() })
                    }
                    held.callbacks.single().run()
                    worker.close()
                    held.callbacks.single().run()
                }
                assertEquals(1, calls.get())
                assertEquals(0, delivered.get())
                assertEquals(0, queued.get())
            } finally {
                release.countDown()
                onMain { worker.close() }
            }
        }
    }
}
