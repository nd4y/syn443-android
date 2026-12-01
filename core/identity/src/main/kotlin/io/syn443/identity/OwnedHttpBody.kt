package io.syn443.identity

import java.util.concurrent.atomic.AtomicInteger

/** One transport copy. Future cancellation is not evidence that its worker has stopped reading. */
internal class OwnedHttpBody(source: ByteArray?) {
    private val bytes = source?.copyOf()
    private val state = AtomicInteger(NEW)

    fun start(): ByteArray? {
        if (!state.compareAndSet(NEW, RUNNING)) throw DeliveryException(DeliveryFailure.CANCELLED)
        return bytes
    }

    /** Called only by the actual worker, after its last possible use of the copy. */
    fun finish() {
        check(state.compareAndSet(RUNNING, RELEASED))
        bytes?.fill(0)
    }

    /** Handles rejected, queued/cancelled and never-submitted work; never modifies an active copy. */
    fun discardBeforeStart() {
        if (state.compareAndSet(NEW, RELEASED)) bytes?.fill(0)
    }

    companion object {
        private const val NEW = 0
        private const val RUNNING = 1
        private const val RELEASED = 2
    }
}
