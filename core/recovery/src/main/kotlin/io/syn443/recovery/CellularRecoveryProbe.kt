package io.syn443.recovery

/** One early health confirmation for a new, already owned cellular path. */
class CellularRecoveryProbe {
    data class Scope(val generation: Long, val epoch: Long)

    private var armed: Scope? = null
    private var pending: Scope? = null
    private var lastDispatchedAt: Long? = null

    fun pathChanged(scope: Scope?) {
        clearPending()
        armed = scope
    }

    fun request(scope: Scope, nowMs: Long): Boolean {
        if (armed != scope) return false
        armed = null
        val last = lastDispatchedAt
        if (last != null && nowMs - last < MIN_INTERVAL_MS) return false
        pending = scope
        return true
    }

    fun isPending(scope: Scope): Boolean = pending == scope

    fun dispatched(scope: Scope, nowMs: Long): Boolean {
        if (!isPending(scope)) return false
        clearPending()
        lastDispatchedAt = nowMs
        return true
    }

    fun clearPending() {
        pending = null
    }

    private companion object {
        const val MIN_INTERVAL_MS = 30_000L
    }
}
