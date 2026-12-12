package io.syn443.recovery

import io.syn443.recovery.LocalTrialLifecycle.BaselineBinding
import io.syn443.recovery.LocalTrialLifecycle.Current
import io.syn443.recovery.LocalTrialLifecycle.End
import io.syn443.recovery.LocalTrialLifecycle.Phase
import io.syn443.recovery.LocalTrialLifecycle.Record
import io.syn443.recovery.LocalTrialLifecycle.Report
import io.syn443.recovery.LocalTrialLifecycle.TrialBinding
import io.syn443.recovery.LocalTrialLifecycle.VerifiedWindow
import io.syn443.recovery.LocalTrialRestoreCheck.Result
import org.junit.Assert.*
import org.junit.Test

class LocalTrialLifecycleTest {
    // Deliberately value-equal. No handoff may compare generation alone.
    private data class Owner(val generation: Long = 7)

    private class Fixture {
        val original = Owner()
        val candidate = Owner()
        val restored = Owner()
        val baseline = BaselineBinding()
        val trial = TrialBinding()
        val window = VerifiedWindow(3, 4, 10, 30_010, 40_010, 2)
        val life = LocalTrialLifecycle.review(window, baseline, trial, original)
        val pass = booleanArrayOf(true, true)

        fun now(
            owner: Owner? = null, at: Long = 100, boot: Int = 3, epoch: Long = 4, desired: Boolean = true,
            base: BaselineBinding? = baseline, grant: TrialBinding? = trial,
        ) = Current(boot, epoch, at, desired, base, grant, owner)

        fun claim() = checkNotNull(life.confirm(now(original), true, true))

        fun retireOriginal() {
            assertTrue(life.recorded(claim(), now(original), true))
            assertEquals(Phase.RETIRING, life.phase)
        }

        fun armCandidate() {
            retireOriginal()
            assertTrue(life.released(original, now(), true, true, true))
            assertEquals(Phase.CANDIDATE_ARMED, life.phase)
        }

        fun testCandidate() {
            armCandidate()
            assertTrue(life.dispatchCandidate(candidate, now(candidate)))
            assertEquals(Phase.TESTING, life.phase)
        }

        fun requestRollback() {
            testCandidate()
            assertTrue(life.report(candidate, now(candidate), Report.MANAGEMENT_LOST))
            assertTrue(life.released(candidate, now(), true, true, true))
            assertEquals(Phase.RESTORE_PENDING, life.phase)
        }

        fun armRestore() {
            requestRollback()
            val claim = checkNotNull(life.requestRestore(now()))
            assertEquals(Record.RESTORE_CLAIMED, claim.record)
            assertTrue(life.recorded(claim, now(), true))
            assertEquals(Phase.RESTORE_ARMED, life.phase)
        }

        fun observe(): LocalTrialRestoreCheck.BatchReceipt {
            armRestore()
            assertTrue(life.dispatchBaseline(restored, now(restored)))
            return checkNotNull(life.ready(restored, now(restored)))
        }
    }

    @Test fun consentAndPreflightBelongToOneCurrentTrial() {
        with(Fixture()) {
            assertNull(life.confirm(now(original), false, true))
            assertEquals(End.CANCELLED, life.end)
            assertNull(life.confirm(now(original), true, true))
        }
        with(Fixture()) {
            assertNull(life.confirm(now(original), true, false))
            assertEquals(End.PREFLIGHT_FAILED, life.end)
            assertEquals(Phase.ABANDONED, life.phase)
        }
        fun reject(snapshot: Fixture.() -> Current<Owner>) = with(Fixture()) {
            assertNull(life.confirm(snapshot(), true, true))
            assertFalse(life.dispatchCandidate(candidate, now(candidate)))
            assertNull(life.requestRestore(now()))
        }
        reject { now(original.copy()) }
        reject { now(original, grant = TrialBinding()) }
        reject { now(original, base = BaselineBinding()) }
        reject { now(original, epoch = 5) }
        reject { now(original, at = window.trialDeadlineMs) }
        reject { now(original, desired = false) }
    }

    @Test fun onlyOneDurableClaimCanRetireTheOriginal() {
        with(Fixture()) {
            val ticket = claim()
            assertEquals(Record.CANDIDATE_CLAIMED, ticket.record)
            assertNull(life.confirm(now(original), true, true))
            assertFalse(life.released(original, now(), true, true, true))
            assertFalse(life.recorded(Fixture().claim(), now(original), true))
            assertTrue(life.recorded(ticket, now(original), true))
            assertFalse(life.recorded(ticket, now(original), true))
            assertEquals(Phase.RETIRING, life.phase)
        }
        with(Fixture()) {
            val ticket = claim()
            assertFalse(life.recorded(ticket, now(original), false))
            assertEquals(End.CLAIM_FAILED, life.end)
            assertFalse(life.recorded(ticket, now(original), true))
            assertFalse(life.released(original, now(), true, true, true))
        }
        with(Fixture()) {
            val ticket = claim()
            assertFalse(life.recorded(ticket, now(original, grant = null), true))
            assertEquals(Phase.ABANDONED, life.phase)
        }
    }

    @Test fun handoffRequiresTheExactOwnerAndAllReleaseProofs() {
        with(Fixture()) {
            retireOriginal()
            assertFalse(life.released(null, now(), true, true, true))
            assertFalse(life.released(original.copy(), now(), true, true, true))
            assertFalse(life.released(original, now(original), true, true, true))
            assertFalse(life.released(original, now(), false, true, true))
            assertFalse(life.released(original, now(), true, false, true))
            assertFalse(life.released(original, now(), true, true, false))
            assertTrue(life.released(original, now(), true, true, true))
            assertFalse(life.released(original, now(), true, true, true))
            assertFalse(life.dispatchCandidate(original, now(original)))
            assertFalse(life.dispatchCandidate(candidate, now(candidate.copy())))
            assertTrue(life.dispatchCandidate(candidate, now(candidate)))
            assertFalse(life.dispatchCandidate(candidate, now(candidate)))
            assertFalse(life.report(original, now(candidate), Report.MANAGEMENT_LOST))
            assertTrue(life.report(candidate, now(candidate), Report.CANDIDATE_FAILED))
            assertEquals(End.CANDIDATE_FAILED, life.end)
            assertFalse(life.released(original, now(), true, true, true))
            assertNull(life.requestRestore(now()))
            assertTrue(life.released(candidate, now(), true, true, true))
            assertNull(life.requestRestore(now(candidate)))
            assertNotNull(life.requestRestore(now()))
        }
    }

    @Test fun managementLossRestoresOnlyAfterAFreshBaselineBatch() {
        with(Fixture()) {
            testCandidate()
            assertTrue(life.report(candidate, now(candidate), Report.MANAGEMENT_REACHABLE))
            assertTrue(life.report(candidate, now(candidate), Report.MANAGEMENT_LOST))
            assertFalse(life.report(candidate, now(candidate), Report.MANAGEMENT_REACHABLE))
            assertTrue(life.released(candidate, now(grant = null), true, true, true))
            val claim = checkNotNull(life.requestRestore(now(grant = null)))
            assertTrue(life.recorded(claim, now(grant = null), true))
            assertFalse(life.dispatchBaseline(original, now(original)))
            assertFalse(life.dispatchBaseline(candidate, now(candidate)))
            assertFalse(life.dispatchBaseline(restored, now(restored.copy())))
            assertTrue(life.dispatchBaseline(restored, now(restored, grant = null)))
            assertEquals(Phase.VERIFYING, life.phase)
            assertNull(life.ready(candidate, now(restored)))
            val batch = checkNotNull(life.ready(restored, now(restored)))
            assertNull(life.ready(restored, now(restored)))
            assertEquals(Phase.VERIFYING, life.phase)
            assertEquals(Result.PASSED, life.complete(batch, now(restored, at = 40_009, grant = null), pass))
            assertEquals(Phase.RESTORED, life.phase)
            assertEquals(End.MANAGEMENT_LOST, life.end)
            assertEquals(Result.STALE, life.complete(batch, now(restored), pass))
            assertNull(life.requestRestore(now()))
        }
    }

    @Test fun candidateSuccessAndTimeoutBothRequireRollback() {
        for (healthy in listOf(false, true)) with(Fixture()) {
            testCandidate()
            if (healthy) assertTrue(life.report(candidate, now(candidate), Report.MANAGEMENT_REACHABLE))
            val end = window.trialDeadlineMs
            assertEquals(Phase.TESTING, life.tick(now(candidate, at = end - 1)))
            assertEquals(Phase.RETIRING, life.tick(now(candidate, at = end, grant = null)))
            assertEquals(if (healthy) End.COMPLETED else End.DEADLINE, life.end)
            assertFalse(life.report(candidate, now(candidate, at = end), Report.MANAGEMENT_REACHABLE))
            assertTrue(life.released(candidate, now(at = end), true, true, true))
            assertEquals(Phase.RESTORE_PENDING, life.phase)
            assertFalse(life.dispatchCandidate(candidate, now(candidate, at = end)))
        }
        with(Fixture()) {
            armCandidate()
            assertFalse(life.dispatchCandidate(candidate, now(candidate, at = window.trialDeadlineMs)))
            assertEquals(Phase.RESTORE_PENDING, life.phase)
        }
    }

    @Test fun cancelRestoresButStopNeverDoes() {
        with(Fixture()) {
            retireOriginal()
            life.cancel(now(original))
            assertTrue(life.released(original, now(), true, true, true))
            assertEquals(Phase.RESTORE_PENDING, life.phase)
            assertEquals(End.CANCELLED, life.end)
        }
        with(Fixture()) {
            testCandidate()
            life.cancel(now(candidate))
            assertTrue(life.released(candidate, now(), true, true, true))
            val claim = checkNotNull(life.requestRestore(now()))
            life.stop()
            assertFalse(life.recorded(claim, now(), true))
            assertFalse(life.dispatchBaseline(restored, now(restored)))
            assertEquals(Phase.STOPPED, life.phase)
        }
        with(Fixture()) {
            testCandidate()
            assertEquals(Phase.STOPPED, life.tick(now(candidate, desired = false)))
            assertEquals(End.STOPPED, life.end)
            assertFalse(life.released(candidate, now(), true, true, true))
            assertNull(life.requestRestore(now()))
        }
        with(Fixture()) {
            val batch = observe()
            life.stop()
            assertEquals(Result.STALE, life.complete(batch, now(restored), pass))
            assertEquals(Phase.STOPPED, life.phase)
        }
    }

    @Test fun rebootAndProcessDeathNeverReplayTheCandidate() {
        with(Fixture()) {
            val after = now(at = 31_000, grant = null)
            val recovery = LocalTrialLifecycle.interrupted(window, baseline, Record.CANDIDATE_CLAIMED, after)
            assertEquals(End.INTERRUPTED, recovery.end)
            assertNull(recovery.confirm(after, true, true))
            assertFalse(recovery.dispatchCandidate(candidate, after))
            assertFalse(recovery.released(candidate, after, true, true, true))
            assertFalse(recovery.released(null, after, true, false, true))
            assertTrue(recovery.released(null, after, true, true, true))
            val ticket = checkNotNull(recovery.requestRestore(after))
            assertTrue(recovery.recorded(ticket, after, true))
            val current = now(restored, at = 31_001, grant = null)
            assertTrue(recovery.dispatchBaseline(restored, current))
            val batch = checkNotNull(recovery.ready(restored, current))
            assertEquals(Result.PASSED, recovery.complete(batch, current, pass))
            assertEquals(Phase.RESTORED, recovery.phase)
        }
        fun reject(snapshot: Fixture.() -> Current<Owner>) = with(Fixture()) {
            val recovery = LocalTrialLifecycle.interrupted(window, baseline, Record.CANDIDATE_CLAIMED, snapshot())
            assertFalse(recovery.released(null, now(), true, true, true))
            assertNull(recovery.requestRestore(now()))
            assertFalse(recovery.dispatchCandidate(candidate, now(candidate)))
        }
        reject { now(boot = 4) }
        reject { now(at = 9) }
        reject { now(at = window.restoreDeadlineMs) }
        reject { now(base = null) }
        reject { now(desired = false) }
    }

    @Test fun interruptedRestoreCannotBeDispatchedTwice() {
        for (record in listOf(Record.RESTORE_CLAIMED, Record.CLOSED)) with(Fixture()) {
            val recovery = LocalTrialLifecycle.interrupted(window, baseline, record, now())
            assertEquals(Phase.ABANDONED, recovery.phase)
            assertNull(recovery.confirm(now(original), true, true))
            assertNull(recovery.requestRestore(now()))
            assertFalse(recovery.dispatchBaseline(restored, now(restored)))
        }
        for (conflict in listOf(false, true)) with(Fixture()) {
            requestRollback()
            val ticket = checkNotNull(life.requestRestore(now()))
            assertNull(life.requestRestore(now()))
            val current = if (conflict) now(Owner()) else now()
            assertFalse(life.recorded(ticket, current, committedOnce = conflict))
            assertFalse(life.recorded(ticket, now(), true))
            assertEquals(Phase.ABANDONED, life.phase)
            assertNull(life.requestRestore(now()))
        }
        with(Fixture()) {
            armRestore()
            assertTrue(life.dispatchBaseline(restored, now(restored)))
            assertFalse(life.dispatchBaseline(restored, now(restored)))
            assertEquals(Phase.UNVERIFIED, life.tick(now(restored, at = window.restoreDeadlineMs)))
            assertNull(life.ready(restored, now(restored)))
            assertNull(life.requestRestore(now()))
        }
    }

    @Test fun restorationFailurePreservesBothCauseAndExit() {
        with(Fixture()) {
            requestRollback()
            val claim = checkNotNull(life.requestRestore(now()))
            assertFalse(life.recorded(claim, now(), false))
            assertEquals(End.MANAGEMENT_LOST, life.end)
            assertEquals(End.CLAIM_FAILED, life.restoreFailure)
            life.stop()
            assertEquals(End.CLAIM_FAILED, life.restoreFailure)
        }
        with(Fixture()) {
            armRestore()
            assertEquals(Phase.ABANDONED, life.tick(now(base = null)))
            assertEquals(End.MANAGEMENT_LOST, life.end)
            assertEquals(End.AUTHORITY_LOST, life.restoreFailure)
        }
        with(Fixture()) {
            val batch = observe()
            assertEquals(Result.PASSED, life.complete(batch, now(restored), pass))
            assertEquals(End.MANAGEMENT_LOST, life.end)
            assertNull(life.restoreFailure)
        }
    }

    @Test fun independentAuthorityAndOriginalCutoffsWin() {
        with(Fixture()) {
            testCandidate()
            assertEquals(Phase.RETIRING, life.tick(now(candidate, grant = null)))
            assertEquals(End.AUTHORITY_LOST, life.end)
            assertTrue(life.released(candidate, now(), true, true, true))
            assertNull(life.requestRestore(now(base = BaselineBinding())))
            assertEquals(Phase.ABANDONED, life.phase)
        }
        with(Fixture()) {
            armRestore()
            assertFalse(life.dispatchBaseline(restored, now(restored, base = null)))
            assertFalse(life.dispatchBaseline(restored, now(restored)))
        }
        with(Fixture()) {
            armRestore()
            assertFalse(life.dispatchBaseline(restored, now(restored, at = window.restoreDeadlineMs)))
            assertEquals(Phase.UNVERIFIED, life.phase)
        }
        with(Fixture()) {
            val batch = observe()
            val expired = now(restored, at = window.restoreDeadlineMs)
            assertEquals(Result.UNVERIFIED, life.complete(batch, expired, pass))
            assertEquals(Phase.UNVERIFIED, life.phase)
        }
        with(Fixture()) {
            val batch = observe()
            assertEquals(Result.UNVERIFIED, life.complete(batch, now(restored, base = null), pass))
            assertEquals(Phase.ABANDONED, life.phase)
        }
    }

    @Test fun networkChangesAndOwnerLossInvalidateTheRightPhase() {
        with(Fixture()) {
            testCandidate()
            assertEquals(Phase.RETIRING, life.tick(now(candidate, epoch = 5)))
            assertEquals(End.NETWORK_CHANGED, life.end)
            assertTrue(life.released(candidate, now(epoch = 5), true, true, true))
            val ticket = checkNotNull(life.requestRestore(now(epoch = 5)))
            assertTrue(life.recorded(ticket, now(epoch = 5), true))
            assertTrue(life.dispatchBaseline(restored, now(restored, epoch = 5)))
            val batch = checkNotNull(life.ready(restored, now(restored, epoch = 5)))
            assertEquals(Result.UNVERIFIED, life.complete(batch, now(restored, epoch = 6), pass))
        }
        with(Fixture()) {
            testCandidate()
            assertEquals(Phase.RETIRING, life.tick(now(candidate.copy())))
            assertEquals(End.CANDIDATE_FAILED, life.end)
            assertEquals(Phase.ABANDONED, life.tick(now(at = 99)))
        }
        with(Fixture()) {
            testCandidate()
            assertEquals(Phase.RETIRING, life.tick(now(epoch = 5)))
            assertEquals(Phase.ABANDONED, life.tick(now(epoch = 4)))
        }
        with(Fixture()) {
            val batch = observe()
            assertEquals(Result.UNVERIFIED, life.complete(batch, now(restored.copy()), pass))
            assertEquals(Phase.UNVERIFIED, life.phase)
        }
    }

    @Test fun failedIncompleteAndStaleBatchesCannotClaimSuccess() {
        val stale = Fixture().observe()
        for (results in listOf(null, booleanArrayOf(true), booleanArrayOf(true, false))) with(Fixture()) {
            val batch = observe()
            assertEquals(Result.STALE, life.complete(stale, now(restored), pass))
            assertEquals(Phase.VERIFYING, life.phase)
            val failed = results?.size == 2
            val result = if (failed) Result.FAILED else Result.UNVERIFIED
            assertEquals(result, life.complete(batch, now(restored), results))
            assertEquals(if (failed) Phase.FAILED else Phase.UNVERIFIED, life.phase)
            assertEquals(Result.STALE, life.complete(batch, now(restored), pass))
            assertNull(life.requestRestore(now()))
        }
    }

    @Test fun windowsAreBoundedWithoutOverflow() {
        val max = Long.MAX_VALUE
        VerifiedWindow(0, 0, max - 240_000, max - 120_000, max, 8)
        VerifiedWindow(0, 0, 1, 2, 3, 1)
        fun reject(
            boot: Int = 0, epoch: Long = 0, start: Long = 1, trial: Long = 2,
            restore: Long = 3, count: Int = 1,
        ) {
            assertThrows(IllegalArgumentException::class.java) {
                VerifiedWindow(boot, epoch, start, trial, restore, count)
            }
        }
        reject(boot = -1)
        reject(epoch = -1)
        reject(start = -1)
        reject(trial = 1)
        reject(trial = 120_002, restore = 120_003)
        reject(restore = 2)
        reject(restore = 120_003)
        reject(restore = max)
        reject(count = 0)
        reject(count = 9)
    }
}
