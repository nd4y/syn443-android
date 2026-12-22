package io.syn443.host

import java.util.concurrent.Executor
import java.util.concurrent.FutureTask
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Serialized controller boundary for revoking a native path. No service state
 * is changed on the worker. One deadline covers both calls and the queue.
 * A timeout denies the transition, never proves that a worker or host exited.
 */
class NativeRevocationFence(
    private val executor: Executor,
    private val elapsedMs: () -> Long,
    private val timeoutMs: Long = 500L,
) {
    private val occupied = AtomicBoolean()

    /** Returns -1 on failure, 0 for no engine epoch, or a native epoch. */
    fun revoke(peerFence: (() -> Boolean)?, invalidate: (() -> Long)?): Long {
        if (!occupied.compareAndSet(false, true)) return -1L
        val abandoned = AtomicBoolean()
        val start = elapsedMs()
        fun remaining() = timeoutMs - (elapsedMs() - start)
        fun timely() = !abandoned.get() && remaining() in 1L..timeoutMs
        val result = FutureTask<Long> {
            try {
                if (!timely() || peerFence?.invoke() == false || !timely()) -1L
                else invalidate?.invoke() ?: 0L
            } finally {
                // A Binder call can outlive its caller, even after interrupt.
                // Only the actual worker return may release this slot.
                occupied.set(false)
            }
        }
        return try {
            executor.execute(result)
            val wait = remaining()
            if (wait !in 1L..timeoutMs) return -1L
            val epoch = result.get(wait, TimeUnit.MILLISECONDS)
            if (timely() && epoch >= 0L) epoch else -1L
        } catch (_: RejectedExecutionException) {
            occupied.set(false)
            -1L
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            -1L
        } catch (_: java.util.concurrent.TimeoutException) {
            -1L
        } catch (_: java.util.concurrent.ExecutionException) {
            -1L
        } finally {
            abandoned.set(true)
        }
    }
}
