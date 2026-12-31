package io.syn443.android

import io.syn443.android.vpn.AssignedPolicyRuntime
import io.syn443.android.vpn.BootstrapTrustStore
import io.syn443.android.vpn.LocalTrialBaselineReader.Snapshot
import io.syn443.android.vpn.LocalTrialBaselineTime
import io.syn443.android.vpn.LocalTrialDeviceIntent
import io.syn443.android.vpn.LocalTrialJournal
import io.syn443.android.vpn.LocalTrialServiceView
import io.syn443.android.vpn.LocalTrialServiceView.Point
import io.syn443.android.vpn.LocalTrialServiceView.Witness
import io.syn443.android.vpn.LocalTrialSession.Baseline
import io.syn443.android.vpn.LocalTrialSession.Frame
import io.syn443.identity.Identity
import io.syn443.identity.TimeWindow
import io.syn443.identity.TrustedTime
import io.syn443.policy.Canonical
import io.syn443.policy.Journal
import io.syn443.policy.LocalTrialBinding
import io.syn443.policy.Policy
import io.syn443.recovery.Checkpoint
import io.syn443.recovery.LocalTrialLifecycle
import io.syn443.recovery.LocalTrialLifecycle.VerifiedWindow
import io.syn443.recovery.LocalTrialRestoreCheck
import kotlinx.serialization.encodeToString
import org.junit.Test

/** The instrumentation worker samples two controller points around an in-memory
 * assignment read. No session, host, clock delay or persistent journal is needed. */
class LocalTrialServiceViewTest {
    private companion object {
        const val CREATED = 1_700_000_000_000L
        const val BOOT = 3
        const val GENERATION = 7L
        const val EPOCH = 4L
        const val START = 10_000L
        const val AT_READ = START + 25L
        const val END = START + 100L
        const val WALL = CREATED + 2_000L
    }

    private data class Owner(val generation: Long = GENERATION)

    private class Fixture {
        private val service = TrialService(CREATED, TrialService.API, TrialService.API)
        val source = service.snapshot()
        val window = VerifiedWindow(BOOT, EPOCH, START, 37_500L, 97_500L, 2)
        val assignment = TrustedTime(BOOT, START, CREATED + 1_500L, CREATED + 2_500L)
        private val envelope = Identity.hash(service.envelope.toByteArray())
        private val intent = LocalTrialDeviceIntent.hash(Identity.hash("context".toByteArray()),
            source.assignment.activationGeneration, BOOT, source.checkpoint, envelope)
        val saved = LocalTrialJournal.Binding(
            Identity.hash("trial".toByteArray()), Identity.hash("permit".toByteArray()), envelope,
            source.runningContentHash, source.assignment.maxRevision, intent, window,
            CREATED, CREATED + 30_000L, CREATED + 90_000L,
        )
        val ordinary = Baseline(envelope, source.runningContentHash, saved.baselinePolicyRevision, 2, intent)
        val grant = LocalTrialBinding(
            Identity.random(), "fixture-device", service.thumbprint, Identity.bootstrapAuthority(source.bootstrap),
            Identity.random(), source.assignment.epoch, source.assignment.floor, ordinary.revision,
            envelope, ordinary.contentHash, Policy.hash("trial-candidate"), Identity.random(),
            CREATED - 1_000L, CREATED + 120_000L, CREATED - 1_000L, CREATED + 120_000L, CREATED + 120_000L,
        )
        private val anchorHash = Identity.hash(Canonical.encode(Canonical.parse(
            Canonical.json.encodeToString(source.anchor))).toByteArray())
        private val installed = BootstrapTrustStore.TrialBootstrap(
            source.anchor, source.floor, source.descriptor, anchorHash, grant.serviceAuthority,
        )
        val original = Owner()
        val initial = point()

        fun point(
            owner: Owner? = original, epoch: Long = EPOCH, generation: Long = GENERATION,
            desired: Boolean = true, hash: String = source.runningContentHash,
        ) = Point(generation, epoch, desired, owner, hash)

        fun witness(
            binding: LocalTrialBinding = grant,
            journal: Journal = source.assignment,
            clock: TrustedTime = assignment, until: Long = saved.trialUntilMs,
        ) = Witness(binding, source.bootstrap, installed, journal, clock, until)

        fun projected(at: Long) = checkNotNull(LocalTrialBaselineTime.project(saved, assignment, null, BOOT, at))

        fun snapshot(
            at: Long = AT_READ, time: TimeWindow = projected(at), boot: Int = BOOT,
            lease: Long = source.leaseDeadlineMs, checkpoint: Checkpoint = source.checkpoint,
            baseline: Baseline = ordinary,
        ) = Snapshot(baseline, lease, AssignedPolicyRuntime.Ticket(1L, envelope,
            source.assignment.activationGeneration, 0L), checkpoint, boot, at, time)

        fun read(
            first: Point<Owner>? = initial, last: Point<Owner>? = first,
            start: Long = START, end: Long = END,
            observed: TrustedTime? = assignment,
            trial: () -> Witness? = { witness() },
            recheck: (Witness) -> Boolean = { true },
            baseline: () -> Snapshot? = { snapshot() },
            ordinaryCurrent: () -> Boolean = { true }, trialCurrent: () -> Boolean = { true },
            boot: () -> Int = { BOOT }, wall: () -> Long = { WALL },
        ): Frame<Owner> {
            var points = 0
            var times = 0
            return LocalTrialServiceView.read(
                saved, GENERATION, assignment, observed,
                point = { if (points++ == 0) first else last },
                trial = trial, recheck = recheck, baseline = baseline, ordinaryCurrent = ordinaryCurrent,
                trialCurrent = trialCurrent, boot = boot,
                elapsed = { if (times++ == 0) start else end }, wall = wall,
            )
        }

        fun onlyBaseline(frame: Frame<Owner>) {
            check(frame.baseline === ordinary && frame.binding == null && frame.evidence == null)
            check(frame.desiredOn && frame.boot == BOOT)
            val now = projected(frame.elapsedMs)
            check(frame.lowerMs == now.lowerMs && frame.upperMs == now.upperMs)
        }

        fun rejected(frame: Frame<Owner>) {
            check(frame.baseline == null && frame.binding == null && frame.evidence == null)
            check(frame.lowerMs == 0L && frame.upperMs == 0L)
        }
    }

    @Test fun signedWitnessBuildsFreshEvidenceBeforeAndAfterRetirement() {
        val f = Fixture()
        val original = f.read()
        val evidence = checkNotNull(original.evidence)
        check(original.owner === f.original && original.binding === f.grant && original.baseline === f.ordinary)
        check(original.boot == BOOT && original.networkEpoch == EPOCH && original.elapsedMs == END && original.desiredOn)
        check(original.lowerMs == CREATED + 1_599L && original.upperMs == CREATED + 2_601L)
        check(evidence.bootstrap === f.source.bootstrap && evidence.anchor === f.source.anchor &&
            evidence.floor === f.source.floor && evidence.descriptor == f.source.descriptor &&
            evidence.assignment === f.source.assignment && evidence.checkpoint === f.source.checkpoint)
        check(evidence.generation == GENERATION && evidence.wallMs == WALL &&
            evidence.leaseDeadlineMs == f.source.leaseDeadlineMs && evidence.runningContentHash == f.ordinary.contentHash)

        // No running engine during release. The receipt for handoff exists before the candidate starts.
        val released = f.read(first = f.point(owner = null, hash = ""))
        check(released.owner == null && released.baseline === f.ordinary && released.binding === f.grant)
        val next = Owner()
        val armed = f.read(first = f.point(owner = next, hash = ""))
        check(armed.owner === next && armed.binding === f.grant && armed.baseline === f.ordinary)
        val fresh = checkNotNull(armed.evidence)
        check(fresh !== evidence && fresh.runningContentHash.isEmpty() && fresh.assignment === f.source.assignment)
    }

    @Test fun ordinaryRecoveryNeedsNoSessionOrRunningOwner() {
        val f = Fixture()
        var calls = 0
        f.onlyBaseline(f.read(first = f.point(owner = null, hash = ""), observed = null, trial = { null }))
        val at = f.window.trialDeadlineMs + 1_000L
        val frame = f.read(first = f.point(owner = null, hash = ""), observed = null,
            start = at, end = at + 50L, trial = { calls++; null }, baseline = { f.snapshot(at = at + 25L) })
        f.onlyBaseline(frame)
        check(calls == 0 && frame.owner == null && frame.lowerMs >= f.saved.trialUntilMs)
        val restored = Owner()
        val verified = f.read(first = f.point(owner = restored), observed = null,
            start = at + 100L, end = at + 200L, baseline = { f.snapshot(at = at + 120L) })
        f.onlyBaseline(verified)
        check(verified.owner === restored)
    }

    @Test fun trialLossOrExceptionKeepsOnlyOrdinaryAuthority() {
        val f = Fixture()
        var calls = 0
        f.onlyBaseline(f.read(trialCurrent = { false }, trial = { calls++; f.witness() }))
        check(calls == 0)
        f.onlyBaseline(f.read(trial = { null }))
        f.onlyBaseline(f.read(trial = { error("trial read unavailable") }))
        f.onlyBaseline(f.read(trialCurrent = { error("lost foreground") }))
        var current = true
        f.onlyBaseline(f.read(trialCurrent = { current }, trial = { calls++; f.witness() },
            baseline = { current = false; f.snapshot() }))
        check(calls == 1)
        var reads = 0
        f.onlyBaseline(f.read(trialCurrent = { if (++reads == 1) true else error("retired") }))
        check(reads == 2)
    }

    @Test fun descriptorReplacedDuringBaselineReadCannotAuthorizeAPreviousTrial() {
        val f = Fixture()
        var installed = f.witness()
        val before = installed
        var checks = 0
        f.onlyBaseline(f.read(
            trial = { installed },
            baseline = { installed = f.witness(); f.snapshot() },
            recheck = { checks++; check(it === before); installed === it },
        ))
        check(checks == 1)
        f.onlyBaseline(f.read(recheck = { error("descriptor no longer readable") }))
        var current = true
        f.rejected(f.read(ordinaryCurrent = { current }, recheck = { current = false; true }))
    }

    @Test fun mismatchedWitnessCannotBorrowTheBaseline() {
        val f = Fixture()
        val journal = f.source.assignment
        for (binding in listOf(
            f.grant.copy(serviceAuthority = Identity.random()),
            f.grant.copy(securityEpoch = journal.epoch + 1),
            f.grant.copy(revocationFloor = journal.floor + 1),
            f.grant.copy(baselinePolicyRevision = journal.maxRevision + 1),
            f.grant.copy(baselineContentHash = f.grant.candidateContentHash),
            f.grant.copy(baselineEnvelopeHash = f.saved.trialHash),
        )) f.onlyBaseline(f.read(trial = { f.witness(binding = binding) }))
        for (changed in listOf(
            journal.copy(activationGeneration = journal.activationGeneration + 1),
            journal.copy(phase = "degraded"), journal.copy(lastGood = null),
            journal.copy(desired = null), journal.copy(candidate = journal.active),
        )) f.onlyBaseline(f.read(trial = { f.witness(journal = changed) }))
        f.onlyBaseline(f.read(trial = { f.witness(clock = f.assignment.copy(boot = BOOT + 1)) }))
        f.onlyBaseline(f.read(trial = { f.witness(clock = TrustedTime(BOOT, START, CREATED + 4_000L, CREATED + 5_000L)) }))
        val upper = f.projected(END).upperMs
        f.onlyBaseline(f.read(trial = { f.witness(until = upper) }))
        check(f.read(trial = { f.witness(until = upper + 1) }).binding === f.grant)
    }

    @Test fun networkSwitchKeepsOnlyAStableOrdinaryOwner() {
        val f = Fixture()
        val switched = f.point(epoch = EPOCH + 1)
        val frame = f.read(last = switched)
        f.onlyBaseline(frame)
        check(frame.networkEpoch == EPOCH + 1 && frame.owner === f.original)
        var calls = 0
        f.onlyBaseline(f.read(first = switched, trial = { calls++; f.witness() }))
        check(calls == 0)
        f.rejected(f.read(last = f.point(epoch = EPOCH + 1, owner = f.original.copy())))
        f.rejected(f.read(first = switched, last = f.initial))
        f.rejected(f.read(first = f.point(epoch = EPOCH - 1)))
    }

    @Test fun equivalentOwnerOrChangedRunningHashRejectsTheRead() {
        val f = Fixture()
        val replacement = f.original.copy()
        check(replacement == f.original && replacement !== f.original)
        f.rejected(f.read(last = f.point(owner = replacement)))
        f.rejected(f.read(last = f.point(owner = null, hash = f.grant.candidateContentHash)))
        f.rejected(f.read(first = f.point(owner = null), last = f.initial))
        f.rejected(f.read(last = f.point(hash = f.grant.candidateContentHash)))
        f.rejected(f.read(first = null))
        f.rejected(f.read(last = null))
    }

    @Test fun retiredOwnerKeepsOnlyTheIndependentBaseline() {
        val f = Fixture()
        f.onlyBaseline(f.read(last = f.point(owner = null)))
        val candidate = f.point(hash = f.grant.candidateContentHash)
        check(f.read(first = candidate).binding === f.grant)
        for (epoch in listOf(EPOCH, EPOCH + 1)) {
            val retired = f.point(owner = null, epoch = epoch, hash = candidate.runningHash)
            val frame = f.read(first = candidate, last = retired)
            f.onlyBaseline(frame)
            check(frame.owner == null && frame.networkEpoch == epoch && frame.elapsedMs == END)
        }
    }

    @Test fun ownerLossCannotBypassBaselineOrIntentChecks() {
        val f = Fixture()
        val retired = f.point(owner = null)
        f.rejected(f.read(last = f.point(owner = null, generation = GENERATION + 1)))
        f.rejected(f.read(last = f.point(owner = null, desired = false)))
        f.rejected(f.read(first = f.point(epoch = EPOCH + 1), last = retired))
        f.rejected(f.read(last = retired, baseline = { null }))
        f.rejected(f.read(last = retired, baseline = { f.snapshot(lease = f.window.restoreDeadlineMs) }))
        f.rejected(f.read(last = retired, end = f.window.restoreDeadlineMs))
        var current = true
        f.rejected(f.read(last = retired, ordinaryCurrent = { current },
            baseline = { current = false; f.snapshot() }))
        check(!current)
    }

    @Test fun retiredOwnerCannotConfirmAnOldRestoreBatch() {
        val f = Fixture()
        val base = LocalTrialLifecycle.BaselineBinding()
        val idle = LocalTrialLifecycle.Current<Owner>(BOOT, EPOCH, START, true, base, null, null)
        val life = LocalTrialLifecycle.interrupted(f.window, base, LocalTrialLifecycle.Record.CANDIDATE_CLAIMED, idle)
        check(life.released(null, idle, true, true, true))
        val claim = checkNotNull(life.requestRestore(idle))
        check(life.recorded(claim, idle, true))
        val running = LocalTrialLifecycle.Current(BOOT, EPOCH, START, true, base, null, f.original)
        check(life.dispatchBaseline(f.original, running))
        val batch = checkNotNull(life.ready(f.original, running))
        check(life.phase == LocalTrialLifecycle.Phase.VERIFYING)

        val frame = f.read(last = f.point(owner = null), observed = null, trial = { null })
        f.onlyBaseline(frame)
        val retired = LocalTrialLifecycle.Current(frame.boot, frame.networkEpoch, frame.elapsedMs,
            frame.desiredOn, base, null, frame.owner)
        val passed = booleanArrayOf(true, true)
        check(life.complete(batch, retired, passed) == LocalTrialRestoreCheck.Result.UNVERIFIED)
        check(life.phase == LocalTrialLifecycle.Phase.UNVERIFIED)
        check(life.complete(batch, running, passed) == LocalTrialRestoreCheck.Result.STALE)
    }

    @Test fun stopReconnectAndRevocationFenceBothReads() {
        val f = Fixture()
        var reads = 0
        for (point in listOf(f.point(desired = false), f.point(generation = GENERATION + 1))) {
            val stopped = f.read(first = point, baseline = { reads++; f.snapshot() })
            f.rejected(stopped)
            check(!stopped.desiredOn && reads == 0)
            val during = f.read(last = point)
            f.rejected(during)
            check(!during.desiredOn)
        }
        f.rejected(f.read(ordinaryCurrent = { false }, baseline = { reads++; f.snapshot() }))
        check(reads == 0)
        var current = true
        f.rejected(f.read(ordinaryCurrent = { current }, baseline = { current = false; reads++; f.snapshot() }))
        check(reads == 1)
        for (cp in listOf(f.source.checkpoint.copy(desiredOn = false),
            f.source.checkpoint.copy(generation = GENERATION + 1))) {
            f.rejected(f.read(baseline = { f.snapshot(checkpoint = cp) }))
        }
    }

    @Test fun missingLoginOrReadFailureReturnsNoAuthority() {
        val f = Fixture()
        check(f.read().binding === f.grant)
        f.rejected(f.read(baseline = { null }))
        f.rejected(f.read(baseline = { error("login disappeared") }))
        f.rejected(f.read(ordinaryCurrent = { error("ordinary owner unavailable") }))
        f.rejected(f.read(wall = { error("wall clock unavailable") }))
        val old = f.ordinary
        for (foreign in listOf(
            Baseline(old.envelopeHash, old.contentHash, old.revision, old.requiredCount, f.saved.trialHash),
            Baseline(f.saved.trialHash, old.contentHash, old.revision, old.requiredCount, old.intentHash),
            Baseline(old.envelopeHash, f.grant.candidateContentHash, old.revision, old.requiredCount, old.intentHash),
            Baseline(old.envelopeHash, old.contentHash, old.revision + 1, old.requiredCount, old.intentHash),
            Baseline(old.envelopeHash, old.contentHash, old.revision, old.requiredCount + 1, old.intentHash),
        )) f.rejected(f.read(baseline = { f.snapshot(baseline = foreign) }))
    }

    @Test fun wrongClockOrInsufficientLeaseRejectsTheFrame() {
        val f = Fixture()
        f.rejected(f.read(start = START - 1))
        f.rejected(f.read(start = AT_READ + 1))
        f.rejected(f.read(end = AT_READ - 1))
        f.rejected(f.read(end = f.window.restoreDeadlineMs))
        f.rejected(f.read(boot = { BOOT + 1 }))
        f.rejected(f.read(baseline = { f.snapshot(boot = BOOT + 1) }))
        var boot = BOOT
        f.rejected(f.read(boot = { boot }, baseline = { boot++; f.snapshot() }))
        val atRead = f.projected(AT_READ)
        f.rejected(f.read(baseline = { f.snapshot(time = atRead.copy(upperMs = atRead.upperMs - 1)) }))
        f.rejected(f.read(observed = f.assignment.copy(boot = BOOT + 1)))
        f.rejected(f.read(baseline = { f.snapshot(lease = f.window.restoreDeadlineMs) }))
        check(f.read(baseline = { f.snapshot(lease = f.window.restoreDeadlineMs + 1) }).binding === f.grant)
        f.onlyBaseline(f.read(end = f.window.trialDeadlineMs))
    }
}
