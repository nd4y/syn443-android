package io.syn443.android.vpn

import io.syn443.recovery.PhysicalCandidate
import io.syn443.recovery.PhysicalTransport

/**
 * One registration on the network callback handler. Only delay dispatch, never
 * carry a probe result or grant permission to send. Elapsed time includes sleep.
 */
internal class InitialWifiProbeDelay(private val registeredAt: Long, liveOwner: Boolean) {
    private enum class State { REGISTERED, WAITING, CLOSED }

    private var state = if (liveOwner && registeredAt >= 0 && registeredAt <= Long.MAX_VALUE - LIMIT_MS)
        State.REGISTERED else State.CLOSED
    private var lastElapsed = registeredAt

    fun observe(candidate: PhysicalCandidate?) {
        if (state == State.CLOSED) return
        state = if (candidate != null && candidate.handle > 0 && candidate.transport == PhysicalTransport.WIFI &&
            !candidate.captive && !candidate.validated) State.WAITING else State.CLOSED
    }

    fun cancel() {
        state = State.CLOSED
    }

    /** The delay overlaps an existing uptime gap. A validation event never reduces that gap. */
    fun remaining(nowElapsed: Long, minimumGap: Long): Long {
        val floor = minimumGap.coerceAtLeast(0L)
        if (state != State.WAITING) return floor
        if (nowElapsed < lastElapsed || nowElapsed >= registeredAt + LIMIT_MS) {
            cancel()
            return floor
        }
        lastElapsed = nowElapsed
        return maxOf(floor, registeredAt + LIMIT_MS - nowElapsed)
    }

    private companion object {
        const val LIMIT_MS = 1_500L
    }
}
