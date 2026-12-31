package io.syn443.android.vpn

import io.syn443.host.NativeDispatchOwner.DispatchReceipt
import io.syn443.policy.LocalTrialBinding
import io.syn443.policy.TrustedTime
import io.syn443.policy.VerifiedLocalTrialPermit
import io.syn443.recovery.LocalTrialLifecycle
import io.syn443.recovery.LocalTrialLifecycle.BaselineBinding
import io.syn443.recovery.LocalTrialLifecycle.Claim
import io.syn443.recovery.LocalTrialLifecycle.Current
import io.syn443.recovery.LocalTrialLifecycle.Phase
import io.syn443.recovery.LocalTrialLifecycle.Record
import io.syn443.recovery.LocalTrialLifecycle.TrialBinding
import io.syn443.recovery.LocalTrialLifecycle.VerifiedWindow
import io.syn443.recovery.LocalTrialRestoreCheck

/**
 * Run serially on the controller worker. Supply a fresh, independently
 * authorized ordinary baseline (or null) and the controller's current intent
 * on every call. Neither is derived from the reviewed trial. Fence external
 * work on any journal error. Never log input, store engine bytes or block
 * a native callback on this object. The caller owns scheduling and timeouts.
 */
internal class LocalTrialSession<O : Any> private constructor(
    private val journal: LocalTrialJournal,
    private val saved: LocalTrialJournal.Binding,
    private val fresh: () -> Frame<O>,
    private val permit: VerifiedLocalTrialPermit?,
    private val trial: TrialBinding?,
    private val baseline: BaselineBinding,
    private val life: LocalTrialLifecycle<O>,
    private val preflight: LocalTrialPreflight?,
    private var held: Record?,
    private var lower: Long,
    private var upper: Long,
) {
    class Baseline(
        val envelopeHash: String, val contentHash: String, val revision: Long,
        val requiredCount: Int, val intentHash: String,
    )

    class Frame<O : Any>(
        val boot: Int, val networkEpoch: Long, val elapsedMs: Long, val desiredOn: Boolean,
        val owner: O?, val baseline: Baseline?, val binding: LocalTrialBinding?,
        val lowerMs: Long, val upperMs: Long,
        val evidence: LocalTrialPreflight.Evidence? = null,
    )

    val phase get() = life.phase
    val end get() = life.end
    val restoreFailure get() = life.restoreFailure
    internal val trialWindow: VerifiedWindow get() = saved.verifiedWindow
    internal val journalBinding: LocalTrialJournal.Binding get() = saved
    internal var lastObservationMs: Long = saved.verifiedWindow.observedElapsedMs
        private set

    internal fun copyCandidate(bytes: ByteArray): LocalTrialBytes? {
        LocalTrialPreflight.worker()
        val authority = permit ?: return null
        return LocalTrialBytes.copyOf(bytes, authority.candidateContentHash)
    }

    companion object {
        internal fun checkRunning(receipt: DispatchReceipt, run: LocalTrialServiceRun): Boolean =
            run.session.checkRunningOnce(receipt, run::live, run::runningFrame) { request ->
                run.controller.service.prepareRunningTrialService(request, run.session.trialWindow.trialDeadlineMs, run::live)
            }

        private fun Frame<*>.hasBaseline(saved: LocalTrialJournal.Binding): Boolean =
            baseline != null && baseline.envelopeHash == saved.baselineEnvelopeHash &&
                baseline.contentHash == saved.baselineContentHash &&
                baseline.revision == saved.baselinePolicyRevision &&
                baseline.requiredCount == saved.verifiedWindow.baselineRequiredCount &&
                baseline.intentHash == saved.intentHash && lowerMs in saved.createdAtMs..TrustedTime.MAX &&
                upperMs in lowerMs until saved.restoreUntilMs

        fun <O : Any> review(
            journal: LocalTrialJournal, permit: VerifiedLocalTrialPermit, candidate: ByteArray,
            fresh: () -> Frame<O>,
        ): LocalTrialSession<O>? = prepare(journal, permit, candidate, null, fresh)

        /** Re-reading the permit is not a new grant. No earlier preflight
         * proof, owner or candidate is borrowed from the previous review. */
        fun <O : Any> reviewAgain(
            journal: LocalTrialJournal, permit: VerifiedLocalTrialPermit, candidate: ByteArray,
            original: LocalTrialJournal.Binding, fresh: () -> Frame<O>,
        ): LocalTrialSession<O>? = prepare(journal, permit, candidate, original, fresh)

        private fun <O : Any> prepare(
            journal: LocalTrialJournal, permit: VerifiedLocalTrialPermit, candidate: ByteArray,
            original: LocalTrialJournal.Binding?, fresh: () -> Frame<O>,
        ): LocalTrialSession<O>? {
            LocalTrialPreflight.worker()
            if (!permit.matchesCandidate(candidate)) return null
            val f = fresh()
            val base = f.baseline ?: return null
            val owner = f.owner ?: return null
            val binding = f.binding ?: return null
            if (!f.desiredOn || !permit.current(binding, f.lowerMs, f.upperMs) ||
                f.boot < 0 || f.networkEpoch < 0 || f.elapsedMs !in 0L..(TrustedTime.MAX - 240_000L) ||
                base.requiredCount !in 1..8) return null
            if (original != null) {
                val prior = original.verifiedWindow
                // hasBaseline also compares the activation-bound Connect intent
                // and required count supplied by the independent ordinary owner.
                if (!f.hasBaseline(original) || f.boot != prior.boot || f.networkEpoch != prior.networkEpoch ||
                    f.elapsedMs !in prior.observedElapsedMs until prior.trialDeadlineMs ||
                    permit.trialHash != original.trialHash || permit.permitHash != original.permitHash ||
                    permit.createdAtMs != original.createdAtMs || permit.trialUntilMs != original.trialUntilMs ||
                    permit.restoreUntilMs != original.restoreUntilMs) return null
                // Both signed ends were projected from one upper clock bound.
                // Recover it at this elapsed instant. A later bound can only
                // shorten both cutoffs by the same amount, preserving reserve.
                val projected = original.trialUntilMs - (prior.trialDeadlineMs - f.elapsedMs)
                if (projected != original.restoreUntilMs - (prior.restoreDeadlineMs - f.elapsedMs) ||
                    f.upperMs < projected) return null
            }
            // Sample elapsed and upper together exactly once. Verification,
            // consent, I/O and restart all consume the same signed interval.
            val window = VerifiedWindow(f.boot, f.networkEpoch, f.elapsedMs,
                f.elapsedMs + (permit.trialUntilMs - f.upperMs),
                f.elapsedMs + (permit.restoreUntilMs - f.upperMs), base.requiredCount)
            val saved = LocalTrialJournal.Binding(permit.trialHash, permit.permitHash,
                permit.baselineEnvelopeHash, permit.baselineContentHash, permit.baselinePolicyRevision,
                base.intentHash, window, permit.createdAtMs, permit.trialUntilMs, permit.restoreUntilMs)
            if (!f.hasBaseline(saved)) return null
            val trial = TrialBinding()
            val baseline = BaselineBinding()
            val life = LocalTrialLifecycle.review(window, baseline, trial, owner)
            return LocalTrialSession(journal, saved, fresh, permit, trial, baseline, life,
                LocalTrialPreflight(owner, permit, saved), null, f.lowerMs, f.upperMs)
        }

        /** A durable candidate record only permits a guarded rollback. */
        fun <O : Any> interrupted(journal: LocalTrialJournal, fresh: () -> Frame<O>): LocalTrialSession<O>? {
            val entry = journal.read() ?: return null
            if (entry.record != Record.CANDIDATE_CLAIMED) return null
            val saved = entry.binding
            val w = saved.verifiedWindow
            val f = fresh()
            if (!f.desiredOn || f.boot != w.boot || f.networkEpoch < w.networkEpoch ||
                f.elapsedMs !in entry.lastElapsedMs until w.restoreDeadlineMs || !f.hasBaseline(saved)) return null
            val baseline = BaselineBinding()
            val life = LocalTrialLifecycle.interrupted(w, baseline, entry.record,
                Current(f.boot, f.networkEpoch, f.elapsedMs, true, baseline, null, f.owner))
            return LocalTrialSession(journal, saved, fresh, null, null, baseline, life, null, entry.record,
                f.lowerMs, f.upperMs)
        }
    }

    private fun sample(): Frame<O> {
        LocalTrialPreflight.worker()
        return fresh()
    }

    private fun current(f: Frame<O> = sample()): Current<O> {
        lastObservationMs = maxOf(lastObservationMs, f.elapsedMs)
        val live = f.hasBaseline(saved) && lower <= f.lowerMs && upper <= f.upperMs
        val active = live && permit != null && f.binding != null &&
            permit.current(f.binding, f.lowerMs, f.upperMs)
        lower = maxOf(lower, f.lowerMs)
        upper = maxOf(upper, f.upperMs)
        return Current(f.boot, f.networkEpoch, f.elapsedMs, f.desiredOn,
            baseline.takeIf { live }, trial.takeIf { active }, f.owner)
    }

    private fun commit(claim: Claim, now: Current<O>): Boolean {
        val ok = try {
            when (claim.record) {
                Record.CANDIDATE_CLAIMED -> journal.claimCandidate(saved, now.boot, now.elapsedMs)
                Record.RESTORE_CLAIMED -> journal.claimRestore(saved, now.boot, now.elapsedMs)
                Record.CLOSED -> false
            }
        } catch (failure: LocalTrialJournalException) {
            life.stop()
            throw failure
        }
        if (ok) held = claim.record
        // A failed CAS gives no ownership of the other consumer's record.
        else held = null
        val frame = sample()
        val after = current(frame)
        if (ok && claim.record == Record.CANDIDATE_CLAIMED && preflight?.current(frame) != true) {
            life.cancel(after)
            return false
        }
        return life.recorded(claim, after, ok)
    }

    private fun owned(): Boolean {
        val expected = held ?: return false
        val entry = journal.read() ?: return false
        return entry.binding == saved && entry.record == expected
    }

    private fun retireIfTerminal(): Boolean {
        if (held == null) return true
        when (phase) {
            Phase.RESTORED, Phase.UNVERIFIED, Phase.FAILED, Phase.STOPPED, Phase.ABANDONED -> {
                if (!journal.close(saved, held)) return false
                held = null
            }
            else -> Unit
        }
        return true
    }

    // A callback may be the last event before the process exits. Persist a
    // terminal transition immediately, even if admission was refused.
    private inline fun <T> transition(effect: () -> T): T = try {
        effect()
    } finally {
        retireIfTerminal()
    }

    /** Read-only. A verified path is evidence for a later explicit confirmation,
     * never permission to claim the journal or replace the running VPN. */
    fun runPreflight(
        candidate: ByteArray, service: TunnelService, attached: () -> Boolean,
    ): LocalTrialPreflight.Proof? = runOnCandidate(candidate) { request, bytes ->
        LocalTrialPreflight.Response.fromEngine(request, bytes, service, attached)
    }

    internal fun runPreflightForTest(
        candidate: ByteArray, dispatch: TrialServiceDispatch, attached: () -> Boolean = { true },
        elapsed: () -> Long, pause: (Long) -> Unit = { Thread.sleep(it) },
    ): LocalTrialPreflight.Proof? = runOnCandidate(candidate) { request, bytes ->
        LocalTrialPreflight.Response.exchangeForTest(request, bytes, dispatch, attached, elapsed, pause)
    }

    private fun runOnCandidate(
        candidate: ByteArray, send: (LocalTrialPreflight.Request, ByteArray) -> LocalTrialPreflight.Response?,
    ): LocalTrialPreflight.Proof? {
        LocalTrialPreflight.worker()
        if (permit == null || candidate.size !in 1..262_144) return null
        val copy = candidate.copyOf()
        try {
            if (!permit.matchesCandidate(copy)) return null
            val request = beginPreflight() ?: return null
            val response = send(request, copy) ?: return null
            return try { verifyPreflight(response) } finally { response.reply.body.fill(0) }
        } finally {
            copy.fill(0)
        }
    }

    fun beginPreflight(): LocalTrialPreflight.Request? = transition {
        if (phase != Phase.REVIEW) return@transition null
        val frame = sample()
        if (life.tick(current(frame)) != Phase.REVIEW) return@transition null
        preflight?.begin(frame)
    }

    fun verifyPreflight(response: LocalTrialPreflight.Response): LocalTrialPreflight.Proof? = transition {
        if (phase != Phase.REVIEW) return@transition null
        val frame = sample()
        if (life.tick(current(frame)) != Phase.REVIEW) return@transition null
        preflight?.verify(response, frame)
    }

    fun confirm(consent: Boolean, proof: LocalTrialPreflight.Proof?): Boolean = transition {
        if (phase != Phase.REVIEW) return@transition false
        val frame = sample()
        val now = current(frame)
        val confirmed = consent && preflight?.consume(proof, frame) == true
        val claim = life.confirm(now, consent, confirmed) ?: return@transition false
        commit(claim, now)
    }

    fun released(receipt: O?, dispatchFenced: Boolean, exitConfirmed: Boolean, identityReleased: Boolean) =
        transition { life.released(receipt, current(), dispatchFenced, exitConfirmed, identityReleased) }

    /** The owner must hand these same immutable bytes to the native host
     * immediately after admission. The trial can never replace primary policy. */
    fun dispatchCandidate(receipt: O, candidate: ByteArray): Boolean = transition {
        if (phase != Phase.CANDIDATE_ARMED || permit == null || !owned()) return@transition false
        val frame = sample()
        val now = current(frame)
        if (preflight?.withinAttempt(frame) != true || !permit.matchesCandidate(candidate)) {
            life.cancel(now)
            return@transition false
        }
        life.dispatchCandidate(receipt, now).also { if (it) runningReceipt = receipt }
    }

    // A health report can stop the attempt. Only the engine exchange below
    // can confirm it. Never let a callback manufacture a successful proof.
    fun report(receipt: O, result: LocalTrialLifecycle.Report): Boolean = transition {
        if (phase != Phase.TESTING || runningReceipt !== receipt) return@transition false
        val now = current()
        if (result == LocalTrialLifecycle.Report.MANAGEMENT_REACHABLE) {
            // A rejected assertion still has to observe Stop, loss of authority
            // and the original deadline. Never turn it into positive evidence.
            life.tick(now)
            return@transition false
        }
        life.report(receipt, now, result)
    }

    private var runningReceipt: O? = null
    internal val wasTrialDispatched: Boolean get() = runningReceipt != null
    private var restoreTransitionTaken = false

    /** Serial worker only. Duplicate exit notifications must not queue
     * another reservation, even before the durable restore claim. */
    internal fun takeRestoreTransition(): Boolean {
        LocalTrialPreflight.worker()
        if (phase != Phase.RESTORE_PENDING || restoreTransitionTaken) return false
        restoreTransitionTaken = true
        return true
    }
    private var runningAttempted = false

    internal fun checkRunningForTest(
        receipt: O, observation: ((RunningTrialDispatch) -> Frame<O>)? = null,
        dispatch: (LocalTrialPreflight.Request) -> RunningTrialDispatch?,
    ): Boolean {
        require(io.syn443.android.BuildConfig.DEBUG && android.os.Build.HARDWARE in setOf("ranchu", "goldfish"))
        return checkRunningOnce(receipt, { true }, observation ?: { _ -> sample() }, dispatch)
    }

    private fun checkRunningOnce(
        receipt: O, attached: () -> Boolean, observation: (RunningTrialDispatch) -> Frame<O>,
        dispatch: (LocalTrialPreflight.Request) -> RunningTrialDispatch?,
    ): Boolean = transition {
        LocalTrialPreflight.worker()
        val verifier = preflight ?: return@transition false
        if (phase != Phase.TESTING || runningAttempted || runningReceipt !== receipt) return@transition false
        runningAttempted = true
        fun lost(): Boolean {
            life.report(receipt, current(), LocalTrialLifecycle.Report.MANAGEMENT_LOST)
            return false
        }
        if (!owned() || !attached()) return@transition lost()
        val first = sample()
        if (life.tick(current(first)) != Phase.TESTING) return@transition false
        val request = verifier.running(receipt, first) ?: return@transition lost()
        val transport = try { dispatch(request) } catch (_: Exception) { null } ?: return@transition lost()
        // The budget request can block. Read protected state again before handing
        // control to the single-use Binder. Only the two live platform points
        // can use the captured path. Trust, credentials, policy and the device
        // key still come from the full protected read, including after reply.
        val before = observation(transport)
        if (life.tick(current(before)) != Phase.TESTING) return@transition false
        if (!verifier.runningCurrent(request, before) || !owned() || !attached()) return@transition lost()
        val response = LocalTrialPreflight.Response.running(request, transport, attached) ?: return@transition lost()
        try {
            val after = sample()
            if (life.tick(current(after)) != Phase.TESTING) return@transition false
            if (!verifier.verifyRunning(request, response, after) || !owned() || !attached()) return@transition lost()
            val latestFrame = sample()
            val observation = current(latestFrame)
            if (life.tick(observation) != Phase.TESTING) return@transition false
            if (!verifier.runningCurrent(request, latestFrame) || !attached()) return@transition lost()
            life.report(receipt, observation, LocalTrialLifecycle.Report.MANAGEMENT_REACHABLE)
        } finally {
            response.reply.body.fill(0)
        }
    }

    enum class RestoreDecision { WAIT, BLOCKED, CLAIMED }

    fun claimRestore() = claimRestoreWhen { true } == RestoreDecision.CLAIMED

    /** The baseline read can block. A path that disappeared in the meantime
     * is not a reason to burn the single durable restore or to replay it. */
    fun claimRestoreWhen(ready: (Long) -> Boolean): RestoreDecision = transition {
        val now = current()
        if (life.tick(now) != Phase.RESTORE_PENDING || now.owner != null)
            return@transition RestoreDecision.BLOCKED
        if (!ready(now.networkEpoch)) return@transition RestoreDecision.WAIT
        val claim = life.requestRestore(now) ?: return@transition RestoreDecision.BLOCKED
        if (commit(claim, now)) RestoreDecision.CLAIMED else RestoreDecision.BLOCKED
    }

    fun dispatchBaseline(receipt: O) =
        transition { phase == Phase.RESTORE_ARMED && owned() && life.dispatchBaseline(receipt, current()) }

    fun ready(receipt: O) = transition { life.ready(receipt, current()) }

    fun complete(batch: LocalTrialRestoreCheck.BatchReceipt, results: BooleanArray?): LocalTrialRestoreCheck.Result {
        if (!owned()) return LocalTrialRestoreCheck.Result.STALE
        val result = life.complete(batch, current(), results)
        return if (retireIfTerminal()) result else LocalTrialRestoreCheck.Result.UNVERIFIED
    }

    fun tick(): Phase = life.tick(current()).also { retireIfTerminal() }

    fun cancel() {
        life.cancel(current())
        retireIfTerminal()
    }

    /** Fence any in-flight external effects before acknowledging Stop. */
    fun stop(): Boolean {
        life.stop()
        return retireIfTerminal()
    }
}
