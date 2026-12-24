package io.syn443.recovery

import java.util.EnumMap

/** One early health confirmation for a new, already owned physical path. */
class HandoverRecoveryProbe {
    data class Scope(val generation: Long, val epoch: Long, val transport: PhysicalTransport)

    // Keep an unused allowance only for the current transport's first success.
    // This time is measured on the monotonic elapsed clock, including suspend.
    private var firstSuccessMs: Long? = null
    private var armed: Scope? = null
    private var pending: Scope? = null
    private val lastDispatchedAt = EnumMap<PhysicalTransport, Long>(PhysicalTransport::class.java)

    fun pathChanged(scope: Scope?) {
        clearPending()
        firstSuccessMs = null
        armed = scope
    }

    fun succeeded(scope: Scope?, validated: Boolean, elapsedMs: Long, recoveredFirstTls: Boolean = false) {
        if (scope != null && scope == armed && firstSuccessMs == null &&
            (scope.transport == PhysicalTransport.WIFI && validated ||
                scope.transport == PhysicalTransport.CELLULAR && recoveredFirstTls && elapsedMs >= 0)) {
            firstSuccessMs = elapsedMs
        } else {
            pathChanged(null)
        }
    }

    fun discardAfterSuccess() {
        if (firstSuccessMs != null) pathChanged(null)
    }

    private fun withinWindow(elapsedMs: Long): Boolean =
        firstSuccessMs?.let { elapsedMs - it in 0L..FOLLOW_UP_MS } ?: true

    /**
     * Align the existing tick with the next ordinary probe after a validated Wi-Fi success.
     * Uptime drives the handler. Elapsed time, including suspend, bounds the allowance.
     * Never expedite a tick that already checked a due probe, even if admission declined it.
     */
    fun nextTickDelay(
        scope: Scope?, previousStart: Long, checkedAt: Long, nowMs: Long, elapsedMs: Long, normalDelay: Long,
    ): Long {
        val first = firstSuccessMs ?: return normalDelay
        if (scope == null || scope != armed || scope.transport != PhysicalTransport.WIFI ||
            previousStart < 0 || checkedAt < previousStart || nowMs < checkedAt ||
            first < 0 || elapsedMs < first || normalDelay <= 1L) return normalDelay
        if (checkedAt - previousStart >= PERIODIC_MS) return normalDelay
        val last = lastDispatchedAt[scope.transport]
        if (last != null && (last < 0 || nowMs - last < MIN_INTERVAL_MS)) return normalDelay

        // Work on this tick may have crossed the deadline without checking a due probe.
        val delay = (PERIODIC_MS - (nowMs - previousStart)).coerceAtLeast(1L)
        if (delay >= normalDelay || elapsedMs - first > FOLLOW_UP_MS - delay ||
            nowMs > Long.MAX_VALUE - delay || elapsedMs > Long.MAX_VALUE - delay) return normalDelay
        return delay
    }

    /** A capability update on the same physical path may carry one unused allowance forward. */
    fun advanceEpoch(scope: Scope) {
        discardAfterSuccess()
        val previous = armed ?: pending
        clearPending()
        armed = scope.takeIf {
            previous != null && previous.generation == scope.generation &&
                previous.transport == scope.transport && previous.epoch < scope.epoch
        }
    }

    private fun intervalReady(scope: Scope, nowMs: Long): Boolean {
        val last = lastDispatchedAt[scope.transport] ?: return true
        return nowMs >= last && nowMs - last >= MIN_INTERVAL_MS
    }

    // A cold start may spend the same Wi-Fi allowance, never arm a handover
    // or create the follow-up window reserved for a successful new path.
    fun claimInitialWifi(scope: Scope, nowMs: Long): Boolean {
        if (scope.transport != PhysicalTransport.WIFI || scope.generation <= 0 || scope.epoch <= 0 ||
            nowMs < 0 || armed != null || pending != null || firstSuccessMs != null ||
            !intervalReady(scope, nowMs)) return false
        lastDispatchedAt[scope.transport] = nowMs
        return true
    }

    /** A read-only preflight. The ordinary tick must still claim and spend the same allowance. */
    fun canConfirmFirstCellularResponse(scope: Scope, nowMs: Long): Boolean =
        scope.transport == PhysicalTransport.CELLULAR && armed == scope && firstSuccessMs == null &&
            pending == null && intervalReady(scope, nowMs)

    fun claimFirstCellularResponse(scope: Scope, nowMs: Long, elapsedMs: Long, recoveredFirstTls: Boolean = false): Boolean {
        if (recoveredFirstTls) {
            val first = firstSuccessMs ?: return false
            if (scope != armed || scope.transport != PhysicalTransport.CELLULAR) return false
            if (nowMs < 0 || !intervalReady(scope, nowMs) || elapsedMs < first || elapsedMs - first >= PERIODIC_MS) {
                discardAfterSuccess()
                return false
            }
            // Spend the same handover allowance as a first response timeout.
            firstSuccessMs = null
        }
        return canConfirmFirstCellularResponse(scope, nowMs) && request(scope, nowMs, elapsedMs = elapsedMs) &&
            dispatched(scope, nowMs, elapsedMs)
    }

    fun request(scope: Scope, nowMs: Long, closedHandshake: Boolean = false, elapsedMs: Long = nowMs): Boolean {
        if (armed != scope) return false
        armed = null
        if (firstSuccessMs != null && (scope.transport != PhysicalTransport.WIFI || !closedHandshake || !withinWindow(elapsedMs))) {
            discardAfterSuccess()
            return false
        }
        if (!intervalReady(scope, nowMs)) return false
        pending = scope
        return true
    }

    fun isPending(scope: Scope): Boolean = pending == scope

    /** Replace a scheduled confirmation only on the same cellular link. Never
     * carry an observation, create a new allowance or restart the probe clock. */
    fun resumeCellularAt(
        next: Scope, before: PhysicalProbeContext?, after: PhysicalProbeContext?,
        backoff: RequiredHealthBackoff, previousStart: Long, nowMs: Long,
    ): Long? {
        val old = pending ?: return null
        if (old.transport != PhysicalTransport.CELLULAR || next.transport != old.transport ||
            old.generation != next.generation || next.epoch <= old.epoch || next.epoch - old.epoch != 1L ||
            before == null || after == null || before == after || before.network.transport != old.transport ||
            after.network.transport != old.transport || before.network.captive || after.network.captive ||
            PhysicalProbeContext.pathChanged(before, after)) return null
        val wake = backoff.interruptedWakeAt(previousStart, nowMs) ?: return null
        pending = next
        return wake
    }

    fun dispatched(scope: Scope, nowMs: Long, elapsedMs: Long = nowMs): Boolean {
        if (!isPending(scope)) return false
        val fresh = withinWindow(elapsedMs)
        clearPending()
        if (!fresh) return false
        lastDispatchedAt[scope.transport] = nowMs
        return true
    }

    fun clearPending() {
        if (pending != null) firstSuccessMs = null
        pending = null
    }

    companion object {
        const val PERIODIC_MS = 10_000L
        private const val FOLLOW_UP_MS = 15_000L
        const val MIN_INTERVAL_MS = 30_000L
    }
}
