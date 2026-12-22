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

    /** Reuse an existing controller tick. Never wake the device or compete with a due ordinary probe. */
    fun cellularConfirmationDue(previousStart: Long, nowMs: Long): Boolean =
        interruptedWakeAt(previousStart, nowMs) == nowMs

    /**
     * The one-way IPC can reach the native worker at the end of its delivery
     * window. Only then does the four-second comparison clock start. Anchor
     * both budgets to issuance so handler work cannot renew the wait.
     * All times here are uptime. Suspend ages the IPC receipt separately but
     * cannot count as time spent running the native comparison.
     */
    @JvmOverloads
    fun reserveWakeAt(previousStart: Long, nowMs: Long, issuedUptimeMs: Long = nowMs): Long? {
        if (previousStart <= 0L || issuedUptimeMs < previousStart || nowMs < issuedUptimeMs) return null
        val age = nowMs - previousStart
        if (age >= HandoverRecoveryProbe.PERIODIC_MS) return null
        val remaining = RESERVE_DELIVERY_MS + RESERVE_WINDOW_MS - (nowMs - issuedUptimeMs)
        val wait = maxOf(remaining.coerceAtLeast(0L), MIN_PROBE_GAP_MS - age, retryAtMs - nowMs)
        if (wait >= HandoverRecoveryProbe.PERIODIC_MS - age || nowMs > Long.MAX_VALUE - wait) return null
        return nowMs + wait
    }

    /**
     * Keep an already authorized Wi-Fi confirmation behind the native comparison,
     * even when a capability update replaces its callback with an ordinary check.
     * The original periodic tick wins if there is no earlier slot. Never shorten
     * a longer backoff or charge a second delay on replacement. All times are uptime.
     */
    fun protectWifiReserve(previousStart: Long, nowMs: Long, issuedUptimeMs: Long): Long? {
        if (previousStart <= 0L || previousStart > Long.MAX_VALUE - HandoverRecoveryProbe.PERIODIC_MS ||
            issuedUptimeMs < previousStart || nowMs < issuedUptimeMs ||
            nowMs - previousStart >= HandoverRecoveryProbe.PERIODIC_MS) return null
        val wake = reserveWakeAt(previousStart, nowMs, issuedUptimeMs)
        retryAtMs = maxOf(retryAtMs, wake ?: (previousStart + HandoverRecoveryProbe.PERIODIC_MS))
        return wake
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
        const val RESERVE_DELIVERY_MS = 2_000L
        private const val RESERVE_WINDOW_MS = 4_000L
        const val MIN_PROBE_GAP_MS = 5_000L
    }
}
