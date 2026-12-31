package io.syn443.android.vpn

import io.syn443.identity.Bootstrap
import io.syn443.identity.TimeWindow
import io.syn443.identity.TrustedTime
import io.syn443.policy.Journal
import io.syn443.policy.LocalTrialBinding
import io.syn443.recovery.Recovery

/** One worker observation. Do not retain the evidence or reuse a Frame across
 * a journal write, owner retirement, network switch or callback. */
internal object LocalTrialServiceView {
    class Point<O : Any>(
        val generation: Long, val networkEpoch: Long, val desiredOn: Boolean,
        val owner: O?, val runningHash: String,
    ) {
        override fun toString() = "LocalTrialServiceView.Point([redacted])"
    }

    /** Transient, freshly authenticated input for the trial only. */
    class Witness(
        val binding: LocalTrialBinding, val bootstrap: Bootstrap,
        val installed: BootstrapTrustStore.TrialBootstrap, val journal: Journal,
        val time: TrustedTime, val untilMs: Long,
    ) {
        override fun toString() = "LocalTrialServiceView.Witness([redacted])"
    }

    /** The caller reads the controller on its handler. Both privileged reads
     * occur outside the handler. A lost foreground never supplies a binding,
     * but also never becomes permission to skip an ordinary rollback. */
    fun <O : Any> read(
        saved: LocalTrialJournal.Binding,
        generation: Long,
        assignment: TrustedTime,
        observed: TrustedTime?,
        point: () -> Point<O>?,
        trial: () -> Witness?,
        recheck: (Witness) -> Boolean,
        baseline: () -> LocalTrialBaselineReader.Snapshot?,
        ordinaryCurrent: () -> Boolean,
        trialCurrent: () -> Boolean,
        boot: () -> Int,
        elapsed: () -> Long,
        wall: () -> Long,
    ): LocalTrialSession.Frame<O> {
        LocalTrialPreflight.worker()
        val window = saved.verifiedWindow
        var latest: Point<O>? = null
        var last = window.observedElapsedMs
        fun rejected() = LocalTrialSession.Frame(window.boot, latest?.networkEpoch ?: window.networkEpoch, last,
            latest?.let { it.generation == generation && it.desiredOn } ?: true, latest?.owner, null, null, 0L, 0L)
        return try {
            val first = point() ?: return rejected()
            latest = first
            if (first.generation != generation || !first.desiredOn || first.networkEpoch < window.networkEpoch ||
                !ordinaryCurrent()) return rejected()
            val started = elapsed()
            if (started !in window.observedElapsedMs until window.restoreDeadlineMs || boot() != window.boot)
                return rejected()
            last = started
            val witness = runCatching {
                if (first.networkEpoch == window.networkEpoch && started < window.trialDeadlineMs && trialCurrent())
                    trial() else null
            }.getOrNull()
            val base = baseline() ?: return rejected()
            if (base.boot != window.boot || base.elapsedMs < started ||
                !Recovery.current(base.checkpoint, generation) || base.leaseDeadlineMs <= window.restoreDeadlineMs ||
                base.baseline.intentHash != saved.intentHash || base.baseline.envelopeHash != saved.baselineEnvelopeHash ||
                base.baseline.contentHash != saved.baselineContentHash ||
                base.baseline.revision != saved.baselinePolicyRevision ||
                base.baseline.requiredCount != window.baselineRequiredCount) return rejected()
            val atRead = LocalTrialBaselineTime.project(saved, assignment, observed, window.boot, base.elapsedMs)
            if (atRead != base.time || boot() != window.boot) return rejected()
            val same = witness != null && runCatching { recheck(witness) }.getOrDefault(false)
            val end = point() ?: return rejected()
            latest = end
            val clock = wall()
            val live = same && runCatching(trialCurrent).getOrDefault(false)
            val at = elapsed()
            // Revocation during the independent read can keep the baseline.
            // A missing receipt neither authorizes a trial nor proves native exit.
            val ownerLost = first.owner != null && end.owner == null
            if (!ordinaryCurrent() || end.generation != generation || !end.desiredOn ||
                end.networkEpoch < first.networkEpoch || (end.owner !== first.owner && !ownerLost) ||
                end.runningHash != first.runningHash || at !in base.elapsedMs until base.leaseDeadlineMs)
                return rejected()
            last = at
            val time = LocalTrialBaselineTime.project(saved, assignment, observed, window.boot, at)
                ?: return rejected()
            if (time.lowerMs < base.time.lowerMs || time.upperMs < base.time.upperMs) return rejected()

            val active = witness?.takeIf {
                !ownerLost && live && end.networkEpoch == window.networkEpoch && at < window.trialDeadlineMs &&
                    time.upperMs < saved.trialUntilMs && matches(it, saved, base, time, at)
            }
            val evidence = active?.let {
                LocalTrialPreflight.Evidence(it.bootstrap, it.installed.anchor, it.installed.floor,
                    it.installed.descriptor, it.journal, base.checkpoint, generation, clock,
                    base.leaseDeadlineMs, end.runningHash)
            }
            LocalTrialSession.Frame(window.boot, end.networkEpoch, at, true, end.owner,
                base.baseline, active?.binding, time.lowerMs, time.upperMs, evidence)
        } catch (_: Exception) {
            rejected()
        }
    }

    private fun matches(
        w: Witness, saved: LocalTrialJournal.Binding, base: LocalTrialBaselineReader.Snapshot, time: TimeWindow, at: Long,
    ): Boolean = runCatching {
        val session = w.time.window(base.boot, at)
        val grant = w.binding
        val ordinary = w.journal
        maxOf(session.lowerMs, time.lowerMs) <= minOf(session.upperMs, time.upperMs) &&
            maxOf(session.upperMs, time.upperMs) < minOf(w.untilMs, saved.trialUntilMs) &&
            grant.baselineEnvelopeHash == base.baseline.envelopeHash &&
            grant.baselineContentHash == base.baseline.contentHash && grant.baselinePolicyRevision == base.baseline.revision &&
            grant.serviceAuthority == w.installed.serviceAuthority && grant.securityEpoch == ordinary.epoch &&
            grant.revocationFloor == ordinary.floor && ordinary.activationGeneration == base.ticket.activation &&
            ordinary.maxRevision == base.baseline.revision && ordinary.phase == "committed" &&
            ordinary.active != null && ordinary.active == ordinary.lastGood && ordinary.active == ordinary.desired &&
            ordinary.candidate == null
    }.getOrDefault(false)
}
