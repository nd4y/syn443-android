package io.syn443.recovery

import java.util.EnumMap

/** One early health confirmation for a new, already owned physical path. */
class HandoverRecoveryProbe {
    data class Scope(val generation: Long, val epoch: Long, val transport: PhysicalTransport)

    private var armed: Scope? = null
    private var pending: Scope? = null
    private val lastDispatchedAt = EnumMap<PhysicalTransport, Long>(PhysicalTransport::class.java)

    fun pathChanged(scope: Scope?) {
        clearPending()
        armed = scope
    }

    /** A capability update on the same physical path may carry one unused allowance forward. */
    fun advanceEpoch(scope: Scope) {
        val previous = armed ?: pending
        clearPending()
        armed = scope.takeIf {
            previous != null && previous.generation == scope.generation &&
                previous.transport == scope.transport && previous.epoch < scope.epoch
        }
    }

    fun request(scope: Scope, nowMs: Long): Boolean {
        if (armed != scope) return false
        armed = null
        val last = lastDispatchedAt[scope.transport]
        if (last != null && nowMs - last < MIN_INTERVAL_MS) return false
        pending = scope
        return true
    }

    fun isPending(scope: Scope): Boolean = pending == scope

    fun dispatched(scope: Scope, nowMs: Long): Boolean {
        if (!isPending(scope)) return false
        clearPending()
        lastDispatchedAt[scope.transport] = nowMs
        return true
    }

    fun clearPending() {
        pending = null
    }

    private companion object {
        const val MIN_INTERVAL_MS = 30_000L
    }
}
