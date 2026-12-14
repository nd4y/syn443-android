package io.syn443.android.vpn

/**
 * One pending native network change, confined to the VPN service handler.
 * IPC enqueue alone cannot establish that the old native sockets have closed.
 * Diagnostic consent, sampling and wall time play no part in this decision.
 */
internal class NetworkApplyBarrier {
    private var owner: NetworkApplyTiming.Owner? = null
    private var active: NetworkApplyTiming.Owner? = null
    private var sentAt = 0L

    fun sent(expected: NetworkApplyTiming.Owner, uptimeMs: Long) {
        owner = expected
        active = expected
        sentAt = uptimeMs
    }

    // The caller independently verifies an unchanged Network and link properties.
    // A capability change alone cannot require a second reset or extend the deadline.
    fun advanceCapabilities(previous: NetworkApplyTiming.Owner?, nextEpoch: Long): Boolean {
        if (previous == null || active != previous || nextEpoch <= previous.epoch) return false
        active = previous.copy(epoch = nextEpoch)
        return true
    }

    fun cancel() {
        owner = null
        active = null
        sentAt = 0L
    }

    fun accept(reported: NetworkApplyTiming.Owner, current: NetworkApplyTiming.Owner?, uptimeMs: Long): Boolean {
        if (owner != reported || current != active || uptimeMs - sentAt !in 0L until TIMEOUT_MS) return false
        cancel()
        return true
    }

    fun expired(current: NetworkApplyTiming.Owner?, uptimeMs: Long): Boolean =
        owner != null && active == current && uptimeMs - sentAt >= TIMEOUT_MS

    companion object {
        const val TIMEOUT_MS = 15_000L
    }
}
