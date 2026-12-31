package io.syn443.android.vpn

import android.os.Binder
import android.os.Handler
import android.os.Looper
import android.os.Process
import android.os.SystemClock
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/** A single worker may borrow a controller snapshot. Both callbacks must be
 * non-blocking and side-effect free. No journal or transport work on main. */
internal object LocalTrialControllerCall {
    fun <T : Any> sample(
        handler: Handler,
        deadlineMs: Long,
        attached: () -> Boolean,
        read: () -> T?,
    ): T? {
        val started = SystemClock.elapsedRealtime()
        val worker = Thread.currentThread()
        val main = Looper.getMainLooper()
        if (deadlineMs <= started || handler.looper !== main || Looper.myLooper() === main ||
            worker.name.startsWith("Binder:") || Binder.getCallingPid() != Process.myPid() || worker.isInterrupted)
            return null

        val budget = minOf(1_000L, deadlineMs - started)
        val open = AtomicBoolean(true)
        fun remaining(): Long {
            val elapsed = SystemClock.elapsedRealtime() - started
            if (elapsed !in 0L until budget || worker.isInterrupted ||
                Thread.currentThread().isInterrupted || !open.get()) return 0L
            return budget - elapsed
        }
        fun current() = remaining() > 0L && attached() && remaining() > 0L

        val task = FutureTask<T?> {
            if (Looper.myLooper() !== main || !current()) null
            else read().takeIf { current() }
        }
        return try {
            if (!current() || !handler.post(task)) return null
            val left = remaining()
            if (left <= 0L) return null
            val value = task.get(left, TimeUnit.MILLISECONDS) ?: return null
            value.takeIf { current() }
        } catch (_: InterruptedException) {
            worker.interrupt()
            null
        } catch (_: Exception) {
            null
        } finally {
            // A dequeued callback can race removal. Cancel its one-shot slot
            // and revoke any observation in progress without interrupting main.
            open.set(false)
            task.cancel(false)
            handler.removeCallbacks(task)
        }
    }
}
