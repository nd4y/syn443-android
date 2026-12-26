package io.syn443.recovery

/** Backoff for validating a live path, using its owner's monotonic clock. */
class RequiredHealthBackoff {
    private var attempt = 0
    private var retryAtMs = 0L
    private class PendingReserve(
        val transport: PhysicalTransport,
        val start: Long, val issued: Long, val wake: Long?, val independentRetry: Long,
        var tickAt: Long? = null,
    )
    private var reserve: PendingReserve? = null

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

    // Called only when replacing an already posted ordinary confirmation.
    // Do not carry its admission or edit its deadline on a capability change.
    fun cellularReserveWakeAt(
        before: PhysicalProbeContext?, after: PhysicalProbeContext?, previousStart: Long, nowMs: Long,
    ): Long? {
        if (before == null || after == null || before == after ||
            before.network.transport != PhysicalTransport.CELLULAR || after.network.transport != PhysicalTransport.CELLULAR ||
            before.network.captive || after.network.captive || PhysicalProbeContext.pathChanged(before, after) ||
            ready(nowMs)) return null
        return interruptedWakeAt(previousStart, nowMs)
    }

    /** Reuse an existing controller tick. Never wake the device or compete with a due ordinary probe. */
    fun cellularConfirmationDue(previousStart: Long, nowMs: Long): Boolean {
        val pending = reserve
        val tickAt = pending?.tickAt ?: return interruptedWakeAt(previousStart, nowMs) == nowMs
        return pending.start == previousStart && nowMs >= tickAt && nowMs - previousStart < HandoverRecoveryProbe.PERIODIC_MS
    }

    // A positive ACK permits only this owned tick. Retain the full delivery
    // fence for every other caller, even if the owner disappears before dispatch.
    fun consumeCellularConfirmation(previousStart: Long, nowMs: Long, claim: () -> Boolean): Boolean {
        if (!cellularConfirmationDue(previousStart, nowMs)) return false
        if (reserve?.tickAt != null) reserve = null
        return claim()
    }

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
     * Keep an already authorized confirmation behind the native comparison,
     * even when a capability update replaces its callback with an ordinary check.
     * The original periodic tick wins if there is no earlier slot. Never shorten
     * a longer backoff or charge a second delay on replacement. All times are uptime.
     */
    fun scheduleReserve(
        previousStart: Long, nowMs: Long, issuedUptimeMs: Long, transport: PhysicalTransport = PhysicalTransport.WIFI,
    ): Long? {
        reserve = null
        if (previousStart <= 0L || previousStart > Long.MAX_VALUE - HandoverRecoveryProbe.PERIODIC_MS ||
            issuedUptimeMs < previousStart || nowMs < issuedUptimeMs) return null
        val window = RESERVE_DELIVERY_MS + RESERVE_WINDOW_MS
        val until = if (issuedUptimeMs > Long.MAX_VALUE - window) Long.MAX_VALUE else issuedUptimeMs + window
        if (nowMs - previousStart >= HandoverRecoveryProbe.PERIODIC_MS) {
            // A delayed handler can outlive the tick but not the comparison.
            if (until > nowMs) retryAtMs = maxOf(retryAtMs, until)
            return null
        }
        val wake = reserveWakeAt(previousStart, nowMs, issuedUptimeMs)
        // A late cellular comparison may cover the periodic tick solely
        // because of the delivery allowance. Retain the fence, not a timer.
        val periodic = previousStart + HandoverRecoveryProbe.PERIODIC_MS
        val tickOnly = transport == PhysicalTransport.CELLULAR && retryAtMs < periodic &&
            issuedUptimeMs - previousStart <= MIN_PROBE_GAP_MS && until >= periodic && until < Long.MAX_VALUE
        if (wake != null || tickOnly) reserve = PendingReserve(transport, previousStart, issuedUptimeMs, wake, retryAtMs)
        // A change in capabilities can replace the callback on the same
        // physical path. A late issuance can also outlast the periodic tick.
        // Neither event proves that the comparison finished.
        retryAtMs = maxOf(retryAtMs, until, wake ?: (previousStart + HandoverRecoveryProbe.PERIODIC_MS))
        return wake
    }

    /**
     * The native deadline was already set before admission was acknowledged.
     * Replace only the unused delivery allowance of this existing wake or
     * cellular tick fence (null wake). A tick fence never posts a callback. Keep
     * the full comparison window plus one millisecond for uptime rounding.
     */
    fun confirmReserveDelivery(
        previousStart: Long, issuedUptimeMs: Long, previousWakeMs: Long?, nowMs: Long,
        transport: PhysicalTransport = PhysicalTransport.WIFI,
    ): Long? {
        val pending = reserve ?: return null
        if (pending.tickAt != null || pending.start != previousStart || pending.issued != issuedUptimeMs ||
            pending.wake != previousWakeMs || pending.transport != transport) return null
        val limit = previousWakeMs ?: (previousStart + HandoverRecoveryProbe.PERIODIC_MS)
        if (retryAtMs != (previousWakeMs ?: (issuedUptimeMs + RESERVE_DELIVERY_MS + RESERVE_WINDOW_MS))) return null
        reserve = null
        if (nowMs < issuedUptimeMs || nowMs - issuedUptimeMs > RESERVE_DELIVERY_MS ||
            nowMs >= limit || limit - nowMs <= RESERVE_WINDOW_MS + 1L) return null
        // Both additions fit. The wake bounds the first, and protection
        // required room for a complete periodic interval after the start.
        val wake = maxOf(nowMs + RESERVE_WINDOW_MS + 1L, previousStart + MIN_PROBE_GAP_MS, pending.independentRetry)
        if (wake >= limit) return null
        if (previousWakeMs == null) {
            pending.tickAt = wake
            reserve = pending
        } else retryAtMs = wake
        return wake
    }

    /**
     * Earliest existing tick after an acknowledged comparison on the Wi-Fi
     * handover retry. This never changes the general backoff, posts a callback
     * or spends a delivery allowance on an unacknowledged request.
     */
    fun confirmedWifiTickAt(previousStart: Long, issuedUptimeMs: Long, nowMs: Long): Long? {
        if (reserve != null || previousStart <= 0L || issuedUptimeMs < previousStart || nowMs < issuedUptimeMs ||
            nowMs - issuedUptimeMs > RESERVE_DELIVERY_MS ||
            previousStart > Long.MAX_VALUE - HandoverRecoveryProbe.PERIODIC_MS) return null
        val limit = previousStart + HandoverRecoveryProbe.PERIODIC_MS
        if (nowMs >= limit || limit - nowMs <= RESERVE_WINDOW_MS + 1L) return null
        return maxOf(nowMs + RESERVE_WINDOW_MS + 1L, previousStart + MIN_PROBE_GAP_MS, retryAtMs)
            .takeIf { it < limit }
    }

    fun failed(nowMs: Long, jitter: Double) {
        reserve = null
        val delayMs = Recovery.delay(attempt, jitter)
        retryAtMs = if (nowMs > Long.MAX_VALUE - delayMs) Long.MAX_VALUE else nowMs + delayMs
        attempt = (attempt + 1).coerceAtMost(30)
    }

    fun stable(durationMs: Long, successfulChecks: Int) {
        if (Recovery.hasStableHealth(durationMs, successfulChecks)) reset()
    }

    fun reset() {
        reserve = null
        attempt = 0
        retryAtMs = 0
    }

    companion object {
        const val RESERVE_DELIVERY_MS = 2_000L
        private const val RESERVE_WINDOW_MS = 4_000L
        const val MIN_PROBE_GAP_MS = 5_000L
    }
}
