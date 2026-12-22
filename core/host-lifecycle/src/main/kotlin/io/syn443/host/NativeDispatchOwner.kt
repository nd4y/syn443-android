package io.syn443.host

/** Owns pending dispatch as well as an eventual host. No timer, PID observation,
 * durable budget charge or native READY can release this ownership.
 * The trusted serialized dispatcher supplies abort/exit acknowledgments. It must
 * fence every queued callback before acknowledging abort, and prove owned host
 * exit plus identity release before acknowledging exit. No effects run here. */
class NativeDispatchOwner {
    class DispatchReceipt internal constructor(
        internal val owner: NativeDispatchOwner,
        val generation: Long,
        val reservedEpoch: Long,
    ) {
        internal var host: HostFence.Token? = null
        internal var dispatched = false
        internal var ready = false
        internal var revoked = false
        internal var aborted = false
        internal var exited = false
        internal var closed = false
        override fun toString() = "DispatchReceipt([redacted])"
    }

    private var active: DispatchReceipt? = null
    // A replacement reservation invalidates this witness permanently, even if
    // it aborts before bind. Only one previously ready exit can be observed.
    private var lastReadyExit: DispatchReceipt? = null

    @Synchronized fun running(receipt: DispatchReceipt, host: HostFence.Token): Boolean =
        owns(receipt) && receipt.host === host && receipt.ready && !receipt.revoked

    @Synchronized fun releasedAfterReady(receipt: DispatchReceipt, host: HostFence.Token): Boolean =
        active == null && lastReadyExit === receipt && receipt.host === host

    @Synchronized fun reserve(generation: Long, epoch: Long): DispatchReceipt? {
        if (generation < 0 || epoch < 0 || active != null) return null
        lastReadyExit = null
        return DispatchReceipt(this, generation, epoch).also { active = it }
    }

    private fun owns(receipt: DispatchReceipt) = active === receipt

    @Synchronized fun current(receipt: DispatchReceipt, generation: Long): Boolean =
        owns(receipt) && !receipt.revoked && receipt.generation == generation

    /** Called before bindService, not after a possibly late connection callback. */
    @Synchronized fun bind(receipt: DispatchReceipt, host: HostFence.Token): Boolean {
        if (!current(receipt, receipt.generation) || receipt.host != null) return false
        receipt.host = host
        return true
    }

    /** An ordinary bind may select a newer network. An old captured epoch cannot
     * authorize the actual dispatch. Mark transfer before invoking oneway Binder:
     * an exception cannot prove that the receiving process did not get it. */
    @Synchronized fun dispatch(receipt: DispatchReceipt, host: HostFence.Token,
                               generation: Long, observedEpoch: Long, currentEpoch: Long): Boolean {
        if (!current(receipt, generation) || receipt.host != host || receipt.dispatched ||
            observedEpoch != currentEpoch || currentEpoch < receipt.reservedEpoch) return false
        receipt.dispatched = true
        return true
    }

    @Synchronized fun ready(receipt: DispatchReceipt, host: HostFence.Token): Boolean {
        if (!current(receipt, receipt.generation) || receipt.host != host || !receipt.dispatched || receipt.ready) return false
        receipt.ready = true
        return true
    }

    /** Revocation invalidates work immediately but is not quiescence. */
    @Synchronized fun revoke(receipt: DispatchReceipt): Boolean {
        if (!owns(receipt)) return false
        receipt.revoked = true
        return true
    }

    /** The dispatcher has removed or permanently fenced all pending start work.
     * A transferred/possibly delivered Binder start still needs confirmedExit. */
    @Synchronized fun dispatcherAborted(receipt: DispatchReceipt): Boolean {
        if (!owns(receipt) || !receipt.revoked) return false
        receipt.aborted = true
        return true
    }

    @Synchronized fun confirmedExit(receipt: DispatchReceipt, host: HostFence.Token,
                                    identityReleased: Boolean): Boolean {
        if (!owns(receipt) || !receipt.revoked || receipt.host != host || !identityReleased) return false
        receipt.exited = true
        return true
    }

    /** Idempotent proof consumption cannot release a newer owner's receipt. */
    @Synchronized fun release(receipt: DispatchReceipt): Boolean {
        if (receipt.owner !== this) return false
        if (receipt.closed) return true
        if (!owns(receipt) || !receipt.aborted || receipt.host != null && !receipt.exited) return false
        lastReadyExit = receipt.takeIf { it.ready && it.exited }
        receipt.closed = true
        active = null
        return true
    }
}
