package io.syn443.android.vpn

import android.os.Handler
import android.os.Looper
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

/** Service-local serial journal worker. Submit and receive on main. A successful
 * delivery transfers ownership at entry to done, even if the callback throws.
 * Discard may run on either thread and must not wait for the other one. */
internal class LocalTrialWorker(private val handler: Handler) : AutoCloseable {
    private val gate = Any()
    private val limit = 8
    private val executor = ThreadPoolExecutor(1, 1, 30, TimeUnit.SECONDS, ArrayBlockingQueue<Runnable>(limit),
        { task -> Thread(task, "syn443-trial-lifecycle").apply { isDaemon = true } },
        ThreadPoolExecutor.AbortPolicy()).apply { allowCoreThreadTimeOut(true) }

    private var closed = false
    private var outstanding = 0
    private val posted = linkedMapOf<Delivery, (Boolean) -> Unit>()

    // Keep ownership outside the Handler queue. A removed or already dequeued
    // Runnable has no reference to a result after the one-way ownership change.
    private inner class Delivery : Runnable {
        override fun run() {
            val complete = synchronized(gate) {
                val callback = posted.remove(this) ?: return
                outstanding--
                callback
            }
            runCatching { complete(Looper.myLooper() === Looper.getMainLooper()) }
        }
    }

    fun <T : Any> submit(work: () -> T?, discard: (T) -> Unit, done: (T?) -> Unit): Boolean {
        val main = Looper.getMainLooper()
        if (Looper.myLooper() !== main || handler.looper !== main) return false
        synchronized(gate) {
            // Include replies waiting for main in the one-active-plus-eight limit.
            if (closed || outstanding >= limit + 1) return false
            outstanding++
        }
        return try {
            executor.execute {
                // A dequeued task which lost to close must not start a transaction.
                if (synchronized(gate) { closed }) return@execute
                val value = runCatching(work).getOrNull()
                post { deliver ->
                    if (deliver) done(value) else if (value != null) discard(value)
                }
            }
            true
        } catch (_: Exception) {
            synchronized(gate) { outstanding-- }
            false
        }
    }

    private fun post(complete: (Boolean) -> Unit) {
        val delivery = Delivery()
        val accepted = synchronized(gate) {
            if (closed) false else {
                posted[delivery] = complete
                true
            }
        }
        if (!accepted) {
            runCatching { complete(false) }
        } else if (!runCatching { handler.post(delivery) }.getOrDefault(false)) {
            // Without a controller queue there can be no further safe journal work.
            close()
        }
    }

    override fun close() {
        val stale = synchronized(gate) {
            if (closed) return
            closed = true
            posted.toList().also { posted.clear() }
        }
        // Never interrupt an in-progress transaction or wait for it on main.
        executor.queue.clear()
        executor.shutdown()
        for ((delivery, complete) in stale) {
            runCatching { handler.removeCallbacks(delivery) }
            runCatching { complete(false) }
        }
    }
}
