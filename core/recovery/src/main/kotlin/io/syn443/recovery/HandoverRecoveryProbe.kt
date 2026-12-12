package io.syn443.recovery

import java.util.EnumMap

/** One early health confirmation for a new, already owned physical path. */
class HandoverRecoveryProbe {
    data class Scope(val generation: Long, val epoch: Long, val transport: PhysicalTransport)

    // Preserve only an unused Wi-Fi allowance through the first successful check.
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

    fun succeeded(scope: Scope?, validated: Boolean, elapsedMs: Long) {
        if (scope != null && scope == armed && scope.transport == PhysicalTransport.WIFI &&
            validated && firstSuccessMs == null) {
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

    fun request(scope: Scope, nowMs: Long, closedHandshake: Boolean = false, elapsedMs: Long = nowMs): Boolean {
        if (armed != scope) return false
        armed = null
        if (firstSuccessMs != null && (!closedHandshake || !withinWindow(elapsedMs))) {
            discardAfterSuccess()
            return false
        }
        val last = lastDispatchedAt[scope.transport]
        if (last != null && nowMs - last < MIN_INTERVAL_MS) return false
        pending = scope
        return true
    }

    fun isPending(scope: Scope): Boolean = pending == scope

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

    private companion object {
        const val FOLLOW_UP_MS = 15_000L
        const val MIN_INTERVAL_MS = 30_000L
    }
}
