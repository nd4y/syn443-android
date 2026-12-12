package io.syn443.recovery

/**
 * Serialized decisions for one already verified local trial. This object owns no
 * engine, scheduler, credential, policy bytes, signing key or publication path.
 * The ordinary controller owns all effects and rechecks authority at each effect.
 *
 * The adapter holds the verified permit, exact candidate and independently
 * authorized baseline. It issues one in-memory binding per immutable verified
 * identity, including the account, key, policy, intent and authority. Pass null
 * when that identity cannot be revalidated. An owner is a single ordinary
 * NativeDispatchOwner receipt, never a PID or an engine/configuration name.
 *
 * Before retiring the original owner, atomically persist CANDIDATE_CLAIMED in
 * the protected one-shot journal keyed by the exact trial hash. Before baseline
 * dispatch, advance that record to RESTORE_CLAIMED by compare-and-set. Only an
 * original successful write and readback can satisfy a claim. A replay, lost
 * reply or concurrent consumer never reports success. Persist the original boot,
 * conservative deadlines and exact bindings with the first claim. Keep the
 * consumed marker after completion. Do not serialize this class or its tickets.
 *
 * After process loss, independently revalidate the saved ordinary baseline and
 * call interrupted with the original window. Only CANDIDATE_CLAIMED can lead to
 * one restoration, after a fresh fence/exit proof. A missing or unreadable
 * journal, a reboot or an uncertain restoration cannot authorize a launch.
 * Stop, logout, revocation and policy replacement must also fence all external
 * work and prevent journal recovery under the previous intent. Bound native
 * execution independently to the absolute cutoffs and pump tick while waiting.
 */
class LocalTrialLifecycle<Owner : Any> private constructor(
    private val window: VerifiedWindow,
    private val baseline: BaselineBinding,
    private val trial: TrialBinding?,
    private val original: Owner?,
) {
    class TrialBinding
    class BaselineBinding

    /** Map signed ends once from the verified upper clock bound, including
     * suspend. Shorten for any stricter limits. Never rebase at dispatch. */
    class VerifiedWindow(
        val boot: Int, val networkEpoch: Long, val observedElapsedMs: Long,
        val trialDeadlineMs: Long, val restoreDeadlineMs: Long, val baselineRequiredCount: Int,
    ) {
        init {
            require(boot >= 0 && networkEpoch >= 0 && observedElapsedMs >= 0 && baselineRequiredCount in 1..8)
            require(trialDeadlineMs > observedElapsedMs && trialDeadlineMs - observedElapsedMs <= 120_000L)
            require(restoreDeadlineMs > trialDeadlineMs && restoreDeadlineMs - trialDeadlineMs <= 120_000L)
        }
    }

    class Current<Owner : Any>(
        val boot: Int, val networkEpoch: Long, val elapsedMs: Long, val desiredOn: Boolean,
        val baseline: BaselineBinding?, val trial: TrialBinding?, val owner: Owner?,
    )

    enum class Record { CANDIDATE_CLAIMED, RESTORE_CLAIMED, CLOSED }
    class Claim internal constructor(val record: Record)

    enum class Phase {
        REVIEW, CLAIMING_TRIAL, RETIRING, CANDIDATE_ARMED, TESTING,
        RESTORE_PENDING, CLAIMING_RESTORE, RESTORE_ARMED, VERIFYING,
        RESTORED, FAILED, UNVERIFIED, ABANDONED, STOPPED
    }
    enum class End {
        CANCELLED, PREFLIGHT_FAILED, CLAIM_FAILED, MANAGEMENT_LOST, CANDIDATE_FAILED,
        DEADLINE, COMPLETED, NETWORK_CHANGED, AUTHORITY_LOST, INTERRUPTED, STOPPED
    }
    enum class Report { MANAGEMENT_REACHABLE, MANAGEMENT_LOST, CANDIDATE_FAILED }

    companion object {
        fun <Owner : Any> review(
            window: VerifiedWindow, baseline: BaselineBinding, trial: TrialBinding, original: Owner,
        ) = LocalTrialLifecycle(window, baseline, trial, original)

        /** No constructor from disk ever returns REVIEW, CANDIDATE_ARMED or TESTING. */
        fun <Owner : Any> interrupted(
            window: VerifiedWindow, baseline: BaselineBinding, record: Record, current: Current<Owner>,
        ): LocalTrialLifecycle<Owner> = LocalTrialLifecycle<Owner>(window, baseline, null, null).apply {
            end = End.INTERRUPTED
            phase = if (record == Record.CANDIDATE_CLAIMED) Phase.RETIRING else Phase.ABANDONED
            tick(current)
        }
    }

    @get:Synchronized var phase = Phase.REVIEW
        private set
    @get:Synchronized var end: End? = null
        private set

    /** The original reason for leaving the candidate and the later failure
     * of an attempted restore are independent diagnostic outcomes. */
    @get:Synchronized var restoreFailure: End? = null
        private set

    private var latest = window.observedElapsedMs
    private var latestEpoch = window.networkEpoch
    private var pending: Claim? = null
    private var retiring = original
    private var candidate: Owner? = null
    private var managementConfirmed = false
    private var observation: LocalTrialRestoreCheck<Owner>? = null

    private fun terminal() = when (phase) {
        Phase.RESTORED, Phase.FAILED, Phase.UNVERIFIED, Phase.ABANDONED, Phase.STOPPED -> true
        else -> false
    }

    private fun finish(result: Phase, why: End) {
        observation?.cancel()
        pending = null
        if (end == null) end = why
        else if (phase != Phase.REVIEW && phase != Phase.CLAIMING_TRIAL) restoreFailure = why
        phase = result
    }

    /** Leaving TESTING always requires fencing and releasing that specific
     * candidate, even if dispatch threw or no READY was ever received. */
    private fun endCandidate(why: End) {
        if (end != null || terminal()) return
        end = why
        when (phase) {
            Phase.REVIEW, Phase.CLAIMING_TRIAL -> finish(Phase.ABANDONED, why)
            Phase.TESTING -> {
                retiring = candidate
                phase = Phase.RETIRING
            }
            Phase.CANDIDATE_ARMED -> phase = Phase.RESTORE_PENDING
            else -> Unit // Keep waiting for the original owner's exit.
        }
    }

    @Synchronized fun tick(now: Current<Owner>): Phase {
        if (terminal()) return phase
        when {
            !now.desiredOn -> stop()
            now.boot != window.boot || now.elapsedMs < latest || now.networkEpoch < latestEpoch ->
                finish(Phase.ABANDONED, End.INTERRUPTED)
            now.baseline !== baseline -> finish(Phase.ABANDONED, End.AUTHORITY_LOST)
            now.elapsedMs >= window.restoreDeadlineMs -> finish(Phase.UNVERIFIED, End.DEADLINE)
            phase == Phase.VERIFYING -> {
                if (checkNotNull(observation).abandonIfInvalid(now.owner, now.boot, now.networkEpoch, now.elapsedMs))
                    finish(Phase.UNVERIFIED, End.INTERRUPTED)
            }
            end == null -> when {
                now.networkEpoch != window.networkEpoch -> endCandidate(End.NETWORK_CHANGED)
                phase == Phase.TESTING && now.owner !== candidate -> endCandidate(End.CANDIDATE_FAILED)
                (phase == Phase.REVIEW || phase == Phase.CLAIMING_TRIAL) && now.owner !== original ->
                    endCandidate(End.AUTHORITY_LOST)
                now.elapsedMs >= window.trialDeadlineMs ->
                    endCandidate(if (managementConfirmed) End.COMPLETED else End.DEADLINE)
                now.trial !== trial -> endCandidate(End.AUTHORITY_LOST)
                else -> Unit
            }
        }
        latest = now.elapsedMs
        latestEpoch = now.networkEpoch
        return phase
    }

    /** Explicit local action after the user sees the candidate path and the
     * rollback plan. The preflight must be specific to that candidate. */
    @Synchronized fun confirm(now: Current<Owner>, localConsent: Boolean, preflightPassed: Boolean): Claim? {
        if (tick(now) != Phase.REVIEW) return null
        if (!localConsent || !preflightPassed) {
            endCandidate(if (localConsent) End.PREFLIGHT_FAILED else End.CANCELLED)
            return null
        }
        phase = Phase.CLAIMING_TRIAL
        return Claim(Record.CANDIDATE_CLAIMED).also { pending = it }
    }

    @Synchronized fun requestRestore(now: Current<Owner>): Claim? {
        if (tick(now) != Phase.RESTORE_PENDING || now.owner != null) return null
        phase = Phase.CLAIMING_RESTORE
        return Claim(Record.RESTORE_CLAIMED).also { pending = it }
    }

    @Synchronized fun recorded(claim: Claim, now: Current<Owner>, committedOnce: Boolean): Boolean {
        if (claim !== pending) return false
        tick(now)
        if (claim !== pending) return false
        pending = null
        if (!committedOnce || phase == Phase.CLAIMING_RESTORE && now.owner != null) {
            finish(Phase.ABANDONED, End.CLAIM_FAILED)
            return false
        }
        phase = if (claim.record == Record.CANDIDATE_CLAIMED) Phase.RETIRING else Phase.RESTORE_ARMED
        return true
    }

    /** Supply the exact former receipt, or null only after process recovery.
     * Proof requires fenced pending dispatch, confirmed exit and native identity
     * release. A timeout, absence of PID or a free lock alone is insufficient. */
    @Synchronized fun released(
        receipt: Owner?, now: Current<Owner>, dispatchFenced: Boolean, exitConfirmed: Boolean, identityReleased: Boolean,
    ): Boolean {
        if (phase != Phase.RETIRING || receipt !== retiring || tick(now) != Phase.RETIRING ||
            now.owner != null || !dispatchFenced || !exitConfirmed || !identityReleased) return false
        retiring = null
        phase = if (end == null) Phase.CANDIDATE_ARMED else Phase.RESTORE_PENDING
        return true
    }

    /** Consume before the sole native handoff, never after its reply. */
    @Synchronized fun dispatchCandidate(receipt: Owner, now: Current<Owner>): Boolean {
        if (tick(now) != Phase.CANDIDATE_ARMED || receipt === original || now.owner !== receipt) return false
        candidate = receipt
        phase = Phase.TESTING
        return true
    }

    /** A management success must be a fresh check through the candidate. */
    @Synchronized fun report(receipt: Owner, now: Current<Owner>, result: Report): Boolean {
        if (phase != Phase.TESTING || receipt !== candidate || tick(now) != Phase.TESTING) return false
        when (result) {
            Report.MANAGEMENT_REACHABLE -> managementConfirmed = true
            Report.MANAGEMENT_LOST -> endCandidate(End.MANAGEMENT_LOST)
            Report.CANDIDATE_FAILED -> endCandidate(End.CANDIDATE_FAILED)
        }
        return true
    }

    @Synchronized fun cancel(now: Current<Owner>) {
        tick(now)
        endCandidate(End.CANCELLED)
    }

    @Synchronized fun stop() {
        if (!terminal()) finish(Phase.STOPPED, End.STOPPED)
    }

    @Synchronized fun dispatchBaseline(receipt: Owner, now: Current<Owner>): Boolean {
        if (tick(now) != Phase.RESTORE_ARMED || receipt === original || receipt === candidate ||
            now.owner !== receipt) return false
        observation = LocalTrialRestoreCheck(receipt, now.boot, now.networkEpoch, now.elapsedMs,
            window.restoreDeadlineMs, window.baselineRequiredCount)
        phase = Phase.VERIFYING
        return true
    }

    @Synchronized fun ready(receipt: Owner, now: Current<Owner>): LocalTrialRestoreCheck.BatchReceipt? {
        if (tick(now) != Phase.VERIFYING) return null
        return observation?.ready(receipt, now.owner, now.boot, now.networkEpoch, now.elapsedMs)
    }

    @Synchronized fun complete(
        batch: LocalTrialRestoreCheck.BatchReceipt, now: Current<Owner>, requiredResults: BooleanArray?,
    ): LocalTrialRestoreCheck.Result {
        if (phase != Phase.VERIFYING) return LocalTrialRestoreCheck.Result.STALE
        if (tick(now) != Phase.VERIFYING) return LocalTrialRestoreCheck.Result.UNVERIFIED
        val result = checkNotNull(observation).complete(
            batch, now.owner, now.boot, now.networkEpoch, now.elapsedMs, requiredResults,
        )
        phase = when (result) {
            LocalTrialRestoreCheck.Result.PASSED -> Phase.RESTORED
            LocalTrialRestoreCheck.Result.FAILED -> Phase.FAILED
            LocalTrialRestoreCheck.Result.UNVERIFIED -> Phase.UNVERIFIED
            LocalTrialRestoreCheck.Result.STALE -> Phase.VERIFYING
        }
        return result
    }
}
