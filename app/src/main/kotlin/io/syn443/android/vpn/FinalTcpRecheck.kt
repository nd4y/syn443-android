package io.syn443.android.vpn

import io.syn443.health.Batch
import io.syn443.health.CheckObservation
import io.syn443.health.Failure
import io.syn443.health.HandshakeFailure
import io.syn443.health.Outcome
import io.syn443.health.Stage
import io.syn443.health.TlsFailureDetail
import io.syn443.recovery.HandoverRecoveryProbe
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

    // A reserve admission only acknowledges delivery. It can shorten the IPC
    // allowance of an existing reserve wake or tick fence, never mark
    // the route healthy. The original request object belongs to one batch.
    class ReserveWake(
        private val request: PolicyCheckSnapshot.ReserveRequest,
        private val owner: Owner,
        private val handover: HandoverRecoveryProbe.Scope,
        private val started: Long,
        private val issuedUptime: Long,
        private val scheduled: Long?,
        val isHandover: Boolean = true,
    ) {
        val tickOnly: Boolean get() = scheduled == null

        fun earlier(
            accepted: PolicyCheckSnapshot.ReserveRequest, live: Owner?,
            pending: HandoverRecoveryProbe.Scope?, lastStart: Long, elapsed: Long,
            uptime: Long, backoff: RequiredHealthBackoff, handoverPending: Boolean = true,
            gate: FinalTcpRecheck? = null,
        ): Long? {
            if (request !== accepted || request.owner != owner.applied || live != owner ||
                handoverPending != isHandover || owner.checks != 1 ||
                owner.transport != PhysicalTransport.WIFI && (isHandover || owner.transport != PhysicalTransport.CELLULAR) ||
                pending != handover || handover.transport != owner.transport ||
                handover.generation != owner.scope.intent || handover.epoch != owner.scope.network ||
                started != lastStart || !freshResponse(request.issuedAt, elapsed)) return null
            if (!tickOnly) return backoff.confirmReserveDelivery(started, issuedUptime, scheduled, uptime, owner.transport)
            // Only a previously verified cellular target may use an existing
            // tick. Neither an unacknowledged one-way IPC nor an earlier
            // admission can set this flag or spend the confirmation budget.
            if (isHandover || owner.transport != PhysicalTransport.CELLULAR || gate == null ||
                gate.issuedAt != request.issuedAt) return null
            val evidence = gate.awaitingAdmission ?: return null
            if (evidence.owner != owner || !gate.cellularDue(evidence, elapsed)) return null
            return backoff.confirmReserveDelivery(started, issuedUptime, null, uptime, owner.transport)?.also {
                gate.awaitingAdmission = null
                gate.confirmation = evidence
            }
        }
    }

    companion object {
        private const val MIN_INTERVAL_MS = 30_000L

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
    private class CellularEvidence(
        val owner: Owner, val proof: String, val at: Long, val firstResponse: Boolean = false,
        val verifiedAt: Long? = null, val recoveredFirstTls: Boolean = false,
    )
    private var verified: CellularEvidence? = null
    private var awaitingAdmission: CellularEvidence? = null
    private var confirmation: CellularEvidence? = null
    private var lastConfirmationAt = -1L

    // A capability-only change may advance Android's epoch without a native
    // reset. Break the series but retain the actual acknowledged IPC owner.
    fun resetSeries() {
        previous = null
        previousStart = -1L
        verified = null
        awaitingAdmission = null
        confirmation = null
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
        before: Owner?, after: Owner?, batch: Batch, proof: String, completedAt: Long = -1L,
        firstResponseProof: String = "", startedAt: Long = -1L, observedAt: Long = -1L,
    ): NetworkApplyTiming.Owner? {
        verified = null
        awaitingAdmission = null
        confirmation = null
        if (before == null || before != after || before.applied != applied ||
            before.checks != 1 || !isDigest(proof)) return null
        val row = batch.observations.singleOrNull() ?: return null
        if (row.outcome != Outcome.PASS || row.stage != Stage.RESPONSE || row.failure != null) return null
        // A later 204 can verify the current cellular target without rearming native observation.
        if (before.transport == PhysicalTransport.CELLULAR && completedAt >= 0L) {
            verified = CellularEvidence(before, proof, completedAt)
        }
        if (before.applied.epoch <= observedEpoch) return null
        observedEpoch = before.applied.epoch
        // A 204 obtained only on the replacement socket is a real success.
        // A new cellular owner may use its unspent handover tick to check
        // another fresh connection. This is not a request to change members.
        if (before.transport == PhysicalTransport.CELLULAR && before.applied.epoch > issuedEpoch &&
            firstResponseProof == proof && row.firstHandshakeFailure == HandshakeFailure.EOF &&
            startedAt >= 0 && completedAt >= startedAt && freshResponse(completedAt, observedAt) &&
            observedAt - startedAt <= 5_000L) {
            confirmation = CellularEvidence(before, proof, startedAt, firstResponse = true, recoveredFirstTls = true)
        }
        return before.applied
    }

    fun admit(
        before: Owner?, after: Owner?, startedAt: Long, batch: Batch, elapsedMs: Long,
        reserveProof: String = "", previouslyHealthy: Boolean = false, firstResponseProof: String = "",
        initialWifiRetry: Boolean = false,
    ): NetworkApplyTiming.Owner? {
        // The early startup retry can restore HTTPS, but cannot accelerate a
        // native comparison. Keep the original failure for the ordinary tick.
        if (initialWifiRetry && batch.observations.any { it.outcome == Outcome.FAIL }) return null
        val success = verified
        verified = null
        awaitingAdmission = null
        confirmation = null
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
        if (!consecutive && !paired) {
            // The GET was a mandatory probe. Only its own first response timeout
            // can spend an unused handover allowance, never a native comparison.
            if (before.transport == PhysicalTransport.CELLULAR && before.checks == 1 &&
                first.failure == Failure.TIMEOUT && first.stage == Stage.RESPONSE &&
                !previouslyHealthy && success == null && before.applied.epoch > observedEpoch &&
                before.applied.epoch > issuedEpoch && elapsedMs - startedAt <= 5_000L &&
                firstResponseProof == reserveProof && isDigest(reserveProof)) {
                confirmation = CellularEvidence(before, reserveProof, startedAt, firstResponse = true)
            }
            return null
        }
        val matching = success?.takeIf {
            paired && previouslyHealthy && before == it.owner && reserveProof == it.proof &&
                startedAt > it.at && elapsedMs - it.at <= MIN_INTERVAL_MS
        }
        if (before.applied.epoch <= issuedEpoch || issuedAt >= 0 && elapsedMs - issuedAt < MIN_INTERVAL_MS) {
            // Only an exhausted comparison budget can offer a normal check.
            // Never race an admitted comparison, even if its Binder call throws.
            if (matching != null) {
                confirmation = CellularEvidence(before, reserveProof, startedAt)
            }
            return null
        }
        // Charge the attempt even if IPC fails. Never retry an uncertain delivery.
        issuedEpoch = before.applied.epoch
        issuedAt = elapsedMs
        resetSeries()
        if (matching != null) awaitingAdmission = CellularEvidence(before, reserveProof, startedAt, verifiedAt = matching.at)
        return before.applied
    }

    val cellularPending: Boolean get() = confirmation != null
    val recoveredFirstTls: Boolean get() = confirmation?.recoveredFirstTls == true

    // Elapsed time includes suspend. Uptime spacing and backoff are checked by the ordinary probe.
    fun cellularDue(now: Long): Boolean = confirmation?.let { cellularDue(it, now) } == true

    private fun cellularDue(pending: CellularEvidence, now: Long): Boolean =
        now >= pending.at && now - pending.at < HandoverRecoveryProbe.PERIODIC_MS &&
            (pending.verifiedAt == null || now - pending.verifiedAt <= MIN_INTERVAL_MS) &&
            (lastConfirmationAt < 0 || now - lastConfirmationAt >= MIN_INTERVAL_MS)

    fun consumeCellular(owner: Owner?, proof: String, now: Long, claimFirstResponse: () -> Boolean = { false }): Boolean {
        val pending = confirmation ?: return false
        val current = cellularDue(now) && pending.owner == owner && pending.owner.applied == applied &&
            pending.proof == proof
        confirmation = null
        if (!current || pending.firstResponse && !claimFirstResponse()) return false
        lastConfirmationAt = now
        return true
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
