package io.syn443.android.vpn

import io.syn443.decision.Decision
import io.syn443.decision.NetworkMode
import io.syn443.recovery.PhysicalTransport

/** Handler-owned evidence from mandatory Wi-Fi health checks. The worker
 * reads a single immutable snapshot. This never selects a routing mode. */
internal class WifiReturnEvidence : CellularHandoffEvidence {
    private class Bound(val scope: CellularModeScope, val at: Long, val proof: CellularModeEvidence.Proof)

    @Volatile private var bound: Bound? = null
    private var active: CellularModeScope? = null
    private var frozenAt = -1L
    private var lastStarted = -1L
    private var lastCompleted = -1L
    // Changing networks or resetting an owner cannot refund a grant.
    private var lastIssued = -MIN_INTERVAL_MS

    fun observe(scope: CellularModeScope?) {
        if (scope == null) frozenAt = -1L
        if (scope == active) return
        bound = null
        active = if (frozenAt >= 0L) null else scope?.takeIf {
            it.transport == PhysicalTransport.WIFI && it.requireHandoffConfirmation && it.handle > 0 &&
                it.route.intent > 0 && it.route.network > 0 && it.route.activation > 0 &&
                it.route.engine.isNotBlank() && it.route.config.isNotBlank() &&
                it.policyRevision > 0 && it.policyAuthority.isNotBlank() && it.grantHash.isNotBlank() &&
                it.boot >= 0 && it.lease in 1L..Decision.MAX_TIME && it.homeUntil in 0L..it.lease
        }
    }

    override fun handoffProof(scope: CellularModeScope?, now: Long): CellularModeEvidence.Proof? =
        bound?.takeIf { it.scope == scope && now >= it.at && now < it.proof.until }?.proof

    fun record(scope: CellularModeScope, mode: NetworkMode, started: Long, now: Long, verified: Boolean) {
        // A queued completion cannot replace the proof pinned for engine exit.
        if (scope != active || frozenAt >= 0L) return
        if (started < 0L || now < started || now < lastCompleted || now >= scope.lease) {
            bound = null
            return
        }
        val replay = started <= lastStarted
        lastStarted = maxOf(started, lastStarted)
        lastCompleted = now
        val matches = when (mode) {
            NetworkMode.WIFI -> scope.homeUntil == 0L
            NetworkMode.HOME_WIFI -> scope.homeUntil - now in 1L..HomeWiFiMonitor.VALID_MS
            else -> false
        }
        if (!verified || !matches || now - started >= LIFETIME_MS) {
            bound = null
            return
        }
        // Periodic successes neither renew the proof nor move the next slot.
        if (replay || now - lastIssued < MIN_INTERVAL_MS) return
        val deadline = if (mode == NetworkMode.HOME_WIFI) scope.homeUntil else scope.lease
        val proof = CellularModeEvidence.Proof(mode, minOf(started + LIFETIME_MS, deadline))
        lastIssued = now
        bound = Bound(scope, now, proof)
    }

    fun freezeForHandoff(scope: CellularModeScope, expected: CellularModeEvidence.Proof, now: Long): Boolean {
        if (frozenAt >= 0L || now < lastCompleted || handoffProof(scope, now) !== expected) return false
        frozenAt = now
        return true
    }

    /** Only the engine can change. Its first check must earn a new proof. */
    fun resumeRouting(previous: CellularModeScope, expected: CellularModeEvidence.Proof,
                      next: CellularModeScope, now: Long): Boolean {
        val engine = next.route.engine
        if (frozenAt < 0L || now < frozenAt || active != previous || engine.isBlank() ||
            engine == previous.route.engine || next.physical !== previous.physical ||
            next != previous.copy(route = previous.route.copy(engine = engine)) ||
            handoffProof(previous, now) !== expected) return false
        bound = null
        active = next
        frozenAt = -1L
        lastStarted = maxOf(lastStarted, now - 1L)
        lastCompleted = now
        return true
    }

    private companion object {
        const val LIFETIME_MS = 30_000L
        const val MIN_INTERVAL_MS = 60_000L
    }
}
