package io.syn443.recovery

/** Backoff for validating a live path, using its owner's monotonic clock. */
class RequiredHealthBackoff {
    private var attempt = 0
    private var retryAtMs = 0L

    fun ready(nowMs: Long): Boolean = nowMs >= retryAtMs

    /**
     * Requeue an interrupted Wi-Fi confirmation as an ordinary check. The old
     * result cannot authorize an early dispatch in a different network epoch.
     * All arguments and the returned handler deadline are on the uptime clock.
     */
    fun capabilityWakeAt(
        scope: HandoverRecoveryProbe.Scope?, validated: Boolean, previousStart: Long, nowMs: Long,
    ): Long? {
        if (scope?.transport != PhysicalTransport.WIFI || !validated || ready(nowMs)) return null
        return interruptedWakeAt(previousStart, nowMs)
    }

    internal fun interruptedWakeAt(previousStart: Long, nowMs: Long): Long? {
        if (previousStart <= 0 || nowMs < previousStart) return null
        val age = nowMs - previousStart
        if (age >= HandoverRecoveryProbe.PERIODIC_MS) return null
        val wait = maxOf(0L, MIN_PROBE_GAP_MS - age, retryAtMs - nowMs)
        // The normal tick already owns a later retry. Do not reserve another wake.
        if (wait >= HandoverRecoveryProbe.PERIODIC_MS - age || nowMs > Long.MAX_VALUE - wait) return null
        return nowMs + wait
    }

    /**
     * Advance one ordinary check after the native reserve comparison has had
     * its four-second window. A pending backoff and the minimum start gap
     * still apply. Never book a second wake at or after the periodic tick.
     */
    fun reserveWakeAt(previousStart: Long, nowMs: Long): Long? {
        if (previousStart <= 0L || nowMs < previousStart) return null
        val age = nowMs - previousStart
        if (age >= HandoverRecoveryProbe.PERIODIC_MS) return null
        val wait = maxOf(RESERVE_WINDOW_MS, MIN_PROBE_GAP_MS - age, retryAtMs - nowMs)
        if (wait >= HandoverRecoveryProbe.PERIODIC_MS - age || nowMs > Long.MAX_VALUE - wait) return null
        return nowMs + wait
    }

    fun failed(nowMs: Long, jitter: Double) {
        val delayMs = Recovery.delay(attempt, jitter)
        retryAtMs = if (nowMs > Long.MAX_VALUE - delayMs) Long.MAX_VALUE else nowMs + delayMs
        attempt = (attempt + 1).coerceAtMost(30)
    }

    fun stable(durationMs: Long, successfulChecks: Int) {
        if (Recovery.hasStableHealth(durationMs, successfulChecks)) reset()
    }

    fun reset() {
        attempt = 0
        retryAtMs = 0
    }

    companion object {
        private const val RESERVE_WINDOW_MS = 4_000L
        const val MIN_PROBE_GAP_MS = 5_000L
    }
}
