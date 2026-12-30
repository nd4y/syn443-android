package io.syn443.android.vpn

import android.os.SystemClock
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/** One bounded admin-worker wait. The login worker owns the borrowed value
 * and never sends it, or a request for more work, back to the waiting queue. */
internal class LocalTrialHandoff<T : Any>(private val elapsed: () -> Long) {
    private enum class Phase { NEW, QUEUED, RUNNING, RETURNED, FINISHED, CLOSED }

    private val phase = AtomicReference(Phase.NEW)
    private val done = CountDownLatch(1)

    private fun close() {
        phase.set(Phase.CLOSED)
        done.countDown()
    }

    /** May run under the login controller lock. No clock, owner or user callback. */
    private fun finished() {
        if (!phase.compareAndSet(Phase.RETURNED, Phase.FINISHED)) phase.set(Phase.CLOSED)
        done.countDown()
    }

    fun run(
        attached: () -> Boolean,
        submit: (attached: () -> Boolean, finished: () -> Unit, work: (T) -> Unit) -> Boolean,
        attempt: (T, current: () -> Boolean) -> Boolean,
    ): Boolean {
        if (!phase.compareAndSet(Phase.NEW, Phase.QUEUED)) return false
        val waiter = Thread.currentThread()
        try {
            val hardStart = SystemClock.elapsedRealtime()
            val start = elapsed()
            if (start < 0 || waiter.isInterrupted) return false
            val latest = AtomicLong(start)

            fun remaining(): Long {
                if (phase.get() == Phase.CLOSED || waiter.isInterrupted || Thread.currentThread().isInterrupted)
                    return 0L
                return try {
                    if (!attached()) return 0L
                    val prior = latest.get()
                    val now = elapsed()
                    val hardNow = SystemClock.elapsedRealtime()
                    if (now < prior || hardNow < hardStart || waiter.isInterrupted || Thread.currentThread().isInterrupted)
                        return 0L
                    // A concurrent guard may have published an older sample
                    // while this clock read was in progress. Keep the maximum.
                    var seen = prior
                    while (now > seen && !latest.compareAndSet(seen, now)) seen = latest.get()
                    val limit = if (phase.get() == Phase.QUEUED) 2_500L else 50_000L
                    limit - maxOf(now - start, hardNow - hardStart)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    0L
                } catch (_: Exception) {
                    0L
                }
            }

            fun current(): Boolean {
                fun active() = when (phase.get()) {
                    Phase.QUEUED, Phase.RUNNING -> true
                    else -> false
                }
                if (!active()) return false
                if (remaining() <= 0L) close()
                return active()
            }

            fun work(value: T) {
                if (Thread.currentThread() === waiter || !current() ||
                    !phase.compareAndSet(Phase.QUEUED, Phase.RUNNING)) {
                    close()
                    return
                }
                try {
                    if (!current() || !attempt(value, ::current) || !current() ||
                        !phase.compareAndSet(Phase.RUNNING, Phase.RETURNED)) close()
                } catch (_: InterruptedException) {
                    close()
                    Thread.currentThread().interrupt()
                } catch (_: Exception) {
                    close()
                }
            }

            if (!current() || !submit(::current, ::finished, ::work)) return false
            while (true) {
                val observed = phase.get()
                val left = remaining()
                if (left <= 0L) return false
                // Success only after the login worker has relinquished its scope.
                if (observed == Phase.FINISHED) return phase.compareAndSet(Phase.FINISHED, Phase.CLOSED)
                done.await(minOf(left, 50L), TimeUnit.MILLISECONDS)
            }
        } catch (_: InterruptedException) {
            waiter.interrupt()
            return false
        } catch (_: Exception) {
            return false
        } finally {
            close()
        }
    }
}
