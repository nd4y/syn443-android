package io.syn443.android.vpn

import io.syn443.identity.AssignmentState
import io.syn443.identity.DeviceActivationReport
import io.syn443.identity.Identity
import io.syn443.identity.LoginIntent
import io.syn443.identity.LoginPhase
import io.syn443.identity.TimeWindow
import io.syn443.identity.TrustedTime
import io.syn443.policy.Policy
import io.syn443.recovery.Checkpoint
import io.syn443.recovery.Recovery

/** Reopen the ordinary authorization independently of the trial and the
 * previous engine. No token, assignment document or caller closure escapes.
 * A snapshot is evidence for one transition, never permission to start. */
internal object LocalTrialBaselineReader {
    class Snapshot internal constructor(
        val baseline: LocalTrialSession.Baseline,
        val leaseDeadlineMs: Long,
        val ticket: AssignedPolicyRuntime.Ticket,
        val checkpoint: Checkpoint,
        val boot: Int,
        val elapsedMs: Long,
        val time: TimeWindow,
    ) {
        override fun toString() = "LocalTrialBaseline([redacted])"
    }

    fun read(
        saved: LocalTrialJournal.Binding,
        assigned: AssignedPolicyRuntime,
        login: () -> LoginIntent?,
        binding: (LoginIntent) -> String,
        durable: (LoginIntent) -> AssignmentState?,
        checkpoint: () -> Checkpoint?,
        boot: () -> Int,
        elapsed: () -> Long,
        observed: TrustedTime? = null,
    ): Snapshot? = runCatching {
        LocalTrialPreflight.worker()
        val window = saved.verifiedWindow
        val started = elapsed()
        require(started in window.observedElapsedMs until window.restoreDeadlineMs && boot() == window.boot)
        val owner = requireNotNull(login())
        require(owner.phase == LoginPhase.POLICY_CACHED && owner.maybeRegistered &&
            owner.policyHash == saved.baselineEnvelopeHash)
        val context = binding(owner)
        val view = assigned.read(owner)
        val ticket = assigned.ticket(owner)
        val permit = requireNotNull(view.permit)
        val lease = permit.deadlineElapsed
        require(!permit.offlineOnly && view.candidate == null && lease > window.restoreDeadlineMs)
        val state = view.state
        val journal = state.journal
        val active = requireNotNull(journal.active)
        val clock = requireNotNull(state.time)
        require(state.applyBoot == -1 && state.applyDeadlineElapsed == 0L && journal.phase == "committed" &&
            journal.candidate == null && active == journal.desired && active == journal.lastGood &&
            journal.activationGeneration > 0 && active.length in 1..524_288 &&
            Identity.hash(active.toByteArray(Charsets.UTF_8)) == saved.baselineEnvelopeHash)
        val verified = permit.authorized(owner, state, window.boot, started)
        val policy = verified.payload
        val required = window.baselineRequiredCount
        require(verified.envelope == active && policy.schemaVersion == 2 && policy.operation == "configure" &&
            policy.algorithmRevision == Policy.BASELINE_ALGORITHM &&
            policy.revision == journal.maxRevision && policy.revision == saved.baselinePolicyRevision &&
            policy.securityEpoch == journal.epoch && policy.revocationFloor == journal.floor &&
            policy.targetDevice == owner.deviceId && policy.keyThumbprint == owner.thumbprint &&
            policy.contentHash == saved.baselineContentHash && policy.offlineUntilMs > saved.restoreUntilMs &&
            required in 1..8 && policy.activation.checks.count { it.required } == required &&
            Policy.internetChecks(true, verified, policy.contentHash).size == required)
        require(state.activationReport == DeviceActivationReport(1, policy.revision, owner.policyHash,
            journal.activationGeneration, "committed", policy.revision))

        fun intent(cp: Checkpoint) =
            LocalTrialDeviceIntent.hash(context, journal.activationGeneration, window.boot, cp, owner.policyHash)
        val before = requireNotNull(checkpoint())
        require(intent(before) == saved.intentHash)
        // The protected assignment and OS permission reads may outlive Stop,
        // reauthentication, a replacement publication or a new Connect.
        require(durable(owner) == state)
        val current = requireNotNull(checkpoint())
        require(Recovery.current(current, before.generation) && intent(current) == saved.intentHash)
        require(boot() == window.boot && assigned.allowed(owner, active) === verified &&
            assigned.leaseDeadline(owner, policy.contentHash) == lease)
        require(login() == owner && binding(owner) == context && assigned.read(owner) === view &&
            assigned.ticket(owner) == ticket)
        val at = elapsed()
        require(at in started until lease)
        val trusted = requireNotNull(LocalTrialBaselineTime.project(saved, clock, observed, window.boot, at))
        val remaining = window.restoreDeadlineMs - at
        // The signed upper bound may be later than the original permit's
        // estimate. Leave the full restore budget, including clock drift.
        val drift = (remaining + 4_999L) / 5_000L
        require(trusted.lowerMs >= policy.notBeforeMs && trusted.upperMs < policy.offlineUntilMs &&
            policy.offlineUntilMs - trusted.upperMs > remaining + drift)
        require(permit.authorized(owner, state, window.boot, at) === verified &&
            assigned.hasDiagnosticPermit(permit) && login() == owner && assigned.read(owner) === view)
        Snapshot(LocalTrialSession.Baseline(owner.policyHash, policy.contentHash, policy.revision,
            required, saved.intentHash), lease, ticket, current.copy(heavyWallMs = current.heavyWallMs.toList()),
            window.boot, at, trusted)
    }.getOrNull()
}
