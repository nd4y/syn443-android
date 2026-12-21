package io.syn443.android.vpn

import io.syn443.health.Batch
import io.syn443.health.CheckObservation
import io.syn443.health.Failure
import io.syn443.health.Outcome
import io.syn443.health.Stage
import io.syn443.health.TlsFailureDetail
import io.syn443.recovery.PhysicalCandidate
import io.syn443.recovery.PhysicalTransport
import io.syn443.recovery.RequiredHealthBackoff
import io.syn443.recovery.RouteScope

/** Handler-confined hint for the native owner. A symptom is never a route verdict. */
internal class FinalTcpRecheck {
    internal data class Owner(
        val applied: NetworkApplyTiming.Owner,
        val scope: RouteScope,
        val assignment: AssignedPolicyRuntime.Ticket,
        val transport: PhysicalTransport,
        val checks: Int,
    ) {
        override fun toString() = "FinalTcpRecheck.Owner([redacted])"
    }

    companion object {
        // A digest is a comparison against the existing signed URL. It never
        // supplies a host, a proxy, a request payload or an alternative URL.
        fun reserveProof(targets: List<io.syn443.policy.Check>): String {
            val check = targets.singleOrNull() ?: return ""
            if (!check.required || check.type != "https_204" || check.port != 0 || check.expected.isNotEmpty()) return ""
            val url = runCatching { java.net.URI(check.target) }.getOrNull() ?: return ""
            if (url.scheme != "https" || url.host.isNullOrEmpty() || url.userInfo != null ||
                url.fragment != null || url.query != null || url.port !in listOf(-1, 443)) return ""
            return java.security.MessageDigest.getInstance("SHA-256").digest(check.target.toByteArray(Charsets.UTF_8))
                .joinToString("") { (it.toInt() and 255).toString(16).padStart(2, '0') }
        }

        fun freshResponse(completedAt: Long, now: Long) =
            completedAt >= 0L && now >= completedAt && now - completedAt <= RequiredHealthBackoff.RESERVE_DELIVERY_MS

        fun isDigest(value: String) = value.length == 64 && value.all { it in '0'..'9' || it in 'a'..'f' }
    }

    fun started(session: String, generation: Long, startEpoch: Long, epoch: Long, connected: Boolean) {
        if (!connected || session.isEmpty() || generation <= 0 || startEpoch <= 0 || startEpoch != epoch || applied != null) return
        pathApplied(NetworkApplyTiming.Owner(session, generation, epoch))
    }

    private var applied: NetworkApplyTiming.Owner? = null
    private var previous: Owner? = null
    private var previousStart = -1L
    private var observedEpoch = -1L
    private var issuedEpoch = -1L
    private var issuedAt = -1L

    // A capability-only change may advance Android's epoch without a native
    // reset. Break the series but retain the actual acknowledged IPC owner.
    fun resetSeries() {
        previous = null
        previousStart = -1L
    }

    fun pathChanged() {
        applied = null
        resetSeries()
    }

    fun pathApplied(owner: NetworkApplyTiming.Owner) {
        applied = owner
        resetSeries()
    }

    fun capture(
        scope: RouteScope, policy: RuntimePolicies.Snapshot, path: PhysicalCandidate,
        checks: Int, synthetic: Boolean, activating: Boolean,
    ): Owner? {
        val native = applied ?: return null
        val ticket = policy.ticket ?: return null
        val journal = policy.journal
        if (synthetic || activating || !policy.managed || !policy.enrolled || journal.phase != "committed" ||
            journal.active.isNullOrEmpty() || journal.candidate != null || ticket.activation != scope.activation ||
            journal.activationGeneration != scope.activation || checks !in 1..8 ||
            scope.intent != native.generation || scope.engine != native.session || scope.engine.isEmpty() ||
            scope.config.isEmpty() || native.epoch <= 0 || scope.network < native.epoch || path.captive ||
            !(path.transport == PhysicalTransport.CELLULAR ||
                path.transport == PhysicalTransport.WIFI && path.validated)) return null
        return Owner(native, scope, ticket, path.transport, checks)
    }

    // A successful required HTTPS check is the only authority to observe
    // the first streams. A capability update without a new native owner
    // cannot extend that window. Keep the ordinary failure hint independent.
    fun arm(
        before: Owner?, after: Owner?, batch: Batch, proof: String,
    ): NetworkApplyTiming.Owner? {
        if (before == null || before != after || before.applied != applied ||
            before.applied.epoch <= observedEpoch || before.checks != 1 || !isDigest(proof)) return null
        val row = batch.observations.singleOrNull() ?: return null
        if (row.outcome != Outcome.PASS || row.stage != Stage.RESPONSE || row.failure != null) return null
        observedEpoch = before.applied.epoch
        return before.applied
    }

    fun admit(
        before: Owner?, after: Owner?, startedAt: Long, batch: Batch, elapsedMs: Long,
        reserveProof: String = "",
    ): NetworkApplyTiming.Owner? {
        val first = batch.observations.firstOrNull()
        if (before == null || before != after || before.applied != applied || startedAt < 0 ||
            elapsedMs < startedAt || !batch.complete || first == null || batch.observations.size != before.checks ||
            !batch.observations.all { transportFailure(it) && it.stage == first.stage &&
                it.failure == first.failure && it.tlsDetail == first.tlsDetail }) {
            resetSeries()
            return null
        }
        if (startedAt <= previousStart) return null
        val consecutive = previous == before
        previous = before
        previousStart = startedAt
        // Two independent sockets can both end with a proven TLS EOF
        // inside a single bounded check. Only the digest-matched reserve
        // path may use this evidence. The group must still verify its 204.
        val paired = before.checks == 1 && first.repeatedTlsEof &&
            elapsedMs - startedAt <= 5_000L && isDigest(reserveProof)
        if ((!consecutive && !paired) || before.applied.epoch <= issuedEpoch ||
            issuedAt >= 0 && elapsedMs - issuedAt < 30_000L) return null
        // Charge the attempt even if IPC fails. Never retry an uncertain delivery.
        issuedEpoch = before.applied.epoch
        issuedAt = elapsedMs
        resetSeries()
        return before.applied
    }

    private fun transportFailure(row: CheckObservation): Boolean {
        if (row.outcome != Outcome.FAIL) return false
        if (row.failure == Failure.TIMEOUT) {
            return row.stage == Stage.CONNECT || row.stage == Stage.TLS || row.stage == Stage.RESPONSE
        }
        if (row.stage != Stage.TLS || !row.transientTlsTransport) return false
        return when (row.tlsDetail) {
            TlsFailureDetail.EOF -> row.failure == Failure.EOF || row.failure == Failure.TLS
            TlsFailureDetail.TRANSPORT -> row.failure == Failure.TRANSPORT || row.failure == Failure.TLS
            else -> false
        }
    }
}
