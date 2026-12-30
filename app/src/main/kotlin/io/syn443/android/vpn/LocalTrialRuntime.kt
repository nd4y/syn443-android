package io.syn443.android.vpn

import io.syn443.health.Batch
import io.syn443.health.Outcome
import io.syn443.health.Stage
import io.syn443.host.NativeDispatchOwner.DispatchReceipt
import io.syn443.identity.LoginIntent
import io.syn443.identity.LoginPhase
import io.syn443.policy.Journal
import io.syn443.policy.Policy
import io.syn443.recovery.Checkpoint
import io.syn443.recovery.Recovery
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/** Only the existing mandatory HTTPS job may make an observation usable. Invalidation
 * can race its completion on another thread. Never put a detached observation back. */
internal class LocalTrialHealth {
    class Observation(
        val owner: DispatchReceipt, val applied: NetworkApplyTiming.Owner,
        val ticket: AssignedPolicyRuntime.Ticket, val requiredCount: Int,
    ) {
        @Volatile var passed = false
            private set

        fun accept(result: Batch, synthetic: Boolean, samePath: Boolean,
                   started: Long, completed: Long, now: Long): Boolean {
            if (synthetic || !samePath || started < 0 || completed < started ||
                !FinalTcpRecheck.freshResponse(completed, now) || requiredCount !in 1..8 ||
                result.observations.size != requiredCount ||
                result.observations.any { it.outcome != Outcome.PASS || it.stage != Stage.RESPONSE || it.failure != null })
                return false
            passed = true
            return true
        }
        override fun toString() = "TrialObservation([redacted])"
    }

    private val latest = AtomicReference<Observation?>()

    fun clear() { latest.set(null) }

    fun begin(owner: DispatchReceipt, applied: NetworkApplyTiming.Owner,
              ticket: AssignedPolicyRuntime.Ticket, count: Int): Observation? {
        val prior = latest.get()
        if (prior != null && prior.owner === owner && prior.applied === applied &&
            prior.ticket == ticket && prior.requiredCount == count) return prior
        val next = Observation(owner, applied, ticket, count)
        return if (latest.compareAndSet(prior, next)) next else null
    }

    fun complete(observation: Observation, result: Batch, synthetic: Boolean, samePath: Boolean,
                 started: Long, completed: Long, now: Long) {
        if (!observation.accept(result, synthetic, samePath, started, completed, now))
            latest.compareAndSet(observation, null)
    }

    fun read(owner: DispatchReceipt, applied: NetworkApplyTiming.Owner): Observation? =
        latest.get()?.takeIf { it.passed && it.owner === owner && it.applied === applied }
}

/** A read-only view of one already running static assignment. It cannot start,
 * renew or stop the tunnel. A lost owner cannot be restored by reusing its IDs. */
internal class LocalTrialRuntime private constructor(
    val owner: DispatchReceipt, val networkEpoch: Long, val baselineHash: String,
    val boot: Int, val leaseDeadlineMs: Long, val journal: Journal, val requiredCount: Int,
    private val live: () -> Boolean, private val verify: () -> Boolean,
) {
    val generation = owner.generation
    val activation = journal.activationGeneration
    private val retired = AtomicBoolean()

    /** HTTP pre-write path. Only in-process identities, elapsed time and cancellation. */
    fun current(): Boolean {
        if (retired.get()) return false
        if (!runCatching(live).getOrDefault(false)) retired.set(true)
        return !retired.get()
    }

    /** Recheck both sides of the potentially blocking controller reads. */
    fun confirmed(): Boolean {
        if (!current()) return false
        if (!runCatching(verify).getOrDefault(false)) retired.set(true)
        return current()
    }

    override fun toString() = "LocalTrialRuntime([redacted])"

    companion object {
        fun capture(
            owner: DispatchReceipt, applied: NetworkApplyTiming.Owner, hash: String, lease: Long,
            health: LocalTrialHealth, assigned: AssignedPolicyRuntime, login: () -> LoginIntent,
            checkpoint: () -> Checkpoint, elapsed: () -> Long, wall: () -> Long,
            current: () -> Boolean, confirmPath: () -> Boolean,
        ): LocalTrialRuntime? = runCatching {
            val observed = requireNotNull(health.read(owner, applied))
            require(owner.generation == applied.generation && applied.epoch >= 0 && current())
            val intent = login()
            require(intent.phase == LoginPhase.POLICY_CACHED)
            val view = assigned.read(intent)
            val permit = requireNotNull(view.permit)
            val state = view.state
            val journal = state.journal
            val active = requireNotNull(journal.active)
            val boot = requireNotNull(state.time).boot
            val started = elapsed()
            require(boot >= 0 && started >= 0 && started < lease && !permit.offlineOnly &&
                permit.deadlineElapsed == lease && view.candidate == null &&
                state.applyBoot == -1 && state.applyDeadlineElapsed == 0L &&
                journal.phase == "committed" && journal.candidate == null &&
                journal.active == journal.desired && journal.lastGood == active &&
                journal.activationGeneration > 0 && assigned.ticket(intent) == observed.ticket)
            val verified = permit.authorized(intent, state, boot, started)
            val policy = verified.payload
            require(verified.envelope == active && policy.schemaVersion == 2 && policy.operation == "configure" &&
                policy.algorithmRevision == Policy.BASELINE_ALGORITHM && policy.revision == journal.maxRevision &&
                policy.securityEpoch == journal.epoch && policy.revocationFloor == journal.floor &&
                policy.contentHash == hash && policy.activation.checks.count { it.required } == observed.requiredCount &&
                Policy.internetChecks(true, verified, hash).size == observed.requiredCount)

            fun live() = current() && health.read(owner, applied) === observed &&
                assigned.hasDiagnosticPermit(permit) && elapsed() in started until lease

            fun verify(): Boolean {
                // The live link lookup can block. Read the login and recovery
                // state after it, with no controller lock held across the lookup.
                if (!confirmPath() || !live()) return false
                val latest = login()
                if (latest != intent || assigned.read(latest) !== view || assigned.allowed(latest, active) !== verified)
                    return false
                val cp = checkpoint()
                return Recovery.current(cp, owner.generation) && Recovery.replacementReady(cp, wall(), slots = 2)
            }

            LocalTrialRuntime(owner, applied.epoch, hash, boot, lease, journal, observed.requiredCount,
                ::live, ::verify).takeIf { it.confirmed() }
        }.getOrNull()
    }
}
