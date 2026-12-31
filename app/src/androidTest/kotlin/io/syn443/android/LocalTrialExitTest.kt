package io.syn443.android

import io.syn443.android.LocalTrialSessionTest.Fixture
import io.syn443.android.LocalTrialSessionTest.Owner
import io.syn443.android.vpn.LocalTrialExit
import io.syn443.android.vpn.LocalTrialExit.Next
import io.syn443.android.vpn.LocalTrialSession
import io.syn443.recovery.LocalTrialLifecycle.End
import io.syn443.recovery.LocalTrialLifecycle.Phase
import io.syn443.recovery.LocalTrialLifecycle.Record
import io.syn443.recovery.LocalTrialLifecycle.Report
import org.junit.Assert.*
import org.junit.Test

class LocalTrialExitTest {
    private fun Fixture.retiring(): LocalTrialSession<Owner> {
        val session = checkNotNull(review())
        assertTrue(session.confirm(true, proof(session)))
        assertEquals(Phase.RETIRING, session.phase)
        assertEquals(Record.CANDIDATE_CLAIMED, journal().read()?.record)
        return session
    }

    private fun LocalTrialSession<Owner>.exit(
        receipt: Owner?, original: Boolean, dispatched: Boolean = false,
    ) = LocalTrialExit.after(this, receipt, original, dispatched, fenced = true, exited = true, released = true)

    private fun LocalTrialSession<Owner>.rejectIncomplete(
        receipt: Owner?, original: Boolean, dispatched: Boolean = false,
    ) {
        val before = phase
        val reason = end
        for (flags in 0..6) {
            assertEquals(Next.BLOCK, LocalTrialExit.after(this, receipt, original, dispatched,
                fenced = (flags and 1) != 0, exited = (flags and 2) != 0, released = (flags and 4) != 0))
            assertEquals(before, phase)
            assertEquals(reason, end)
        }
    }

    private fun Fixture.restoreOnce(session: LocalTrialSession<Owner>, attempt: () -> Next) {
        // A speculative claimRestore() would itself tick TESTING and hide the pre-READY case.
        assertEquals(Next.RESTORE, attempt())
        assertEquals(Phase.RESTORE_PENDING, session.phase)
        assertEquals(Next.BLOCK, attempt())
        assertEquals(Next.BLOCK, session.exit(testing, original = false))
        assertEquals(Record.CANDIDATE_CLAIMED, journal().read()?.record)
        assertFalse(session.dispatchCandidate(testing, candidate))
        assertTrue(session.claimRestore())
        assertFalse(session.claimRestore())
        assertEquals(Next.BLOCK, attempt())
        assertEquals(Record.RESTORE_CLAIMED, journal().read()?.record)
        assertTrue(session.stop())
        assertClosed()
    }

    @Test fun originalExitNeedsAllProofsAndExactReceiptBeforeOneCandidate() {
        Fixture().use { f ->
            val session = f.retiring()
            assertEquals(Next.BLOCK, session.exit(f.original, original = true)) // Still owned.
            f.owner = null
            session.rejectIncomplete(f.original, original = true)
            assertEquals(Next.BLOCK, session.exit(null, original = true))
            assertEquals(Next.BLOCK, session.exit(f.original.copy(), original = true))
            assertEquals(Next.BLOCK, session.exit(f.original, original = true, dispatched = true))
            assertEquals(Next.BLOCK, session.exit(f.original, original = false, dispatched = true))
            assertEquals(Phase.RETIRING, session.phase)
            assertEquals(Next.CANDIDATE, session.exit(f.original, original = true))
            assertEquals(Phase.CANDIDATE_ARMED, session.phase)
            assertEquals(Next.BLOCK, session.exit(f.original, original = true))
            assertFalse(session.claimRestore())
            f.owner = f.testing
            assertTrue(session.dispatchCandidate(f.testing, f.candidate))
            assertEquals(Next.BLOCK, session.exit(f.original, original = true))
            assertEquals(Phase.TESTING, session.phase)
            assertTrue(session.stop())
            f.assertClosed()
        }
    }

    @Test fun originalExitHonorsTrialAndRestoreCutoffsAndLostBaseline() {
        Fixture().use { f ->
            val session = f.retiring()
            f.owner = null
            f.elapsed = session.trialWindow.trialDeadlineMs
            f.restoreOnce(session) {
                session.exit(f.original, original = true).also { assertEquals(End.DEADLINE, session.end) }
            }
        }
        for (expired in listOf(false, true)) Fixture().use { f ->
            val session = f.retiring()
            f.owner = null
            if (expired) {
                f.elapsed = session.trialWindow.restoreDeadlineMs
                // Keep the wall-clock baseline valid to isolate the original elapsed cutoff.
                f.clockOffset = -1
            } else f.baseline = null
            assertEquals(Next.BLOCK, session.exit(f.original, original = true))
            assertEquals(if (expired) Phase.UNVERIFIED else Phase.ABANDONED, session.phase)
            assertEquals(if (expired) End.DEADLINE else End.AUTHORITY_LOST, session.end)
            assertFalse(session.claimRestore())
            f.assertClosed()
        }
    }

    @Test fun interruptedExitRequiresNullReceiptAndOnlyRestores() {
        Fixture().use { f ->
            f.start()
            f.owner = null
            f.binding = null
            val session = checkNotNull(f.resume())
            assertEquals(End.INTERRUPTED, session.end)
            session.rejectIncomplete(null, original = true)
            assertEquals(Next.BLOCK, session.exit(null, original = false))
            assertEquals(Next.BLOCK, session.exit(f.original, original = true))
            assertEquals(Next.BLOCK, session.exit(f.testing, original = true))
            assertEquals(Phase.RETIRING, session.phase)
            f.restoreOnce(session) { session.exit(null, original = true) }
        }
    }

    @Test fun dispatchedExitUsesExactCandidateBeforeReadyOrAfterManagementLoss() {
        for (afterReady in listOf(false, true)) Fixture().use { f ->
            val session = f.start()
            if (afterReady) {
                assertTrue(f.confirmRunning(session))
                assertTrue(session.report(f.testing, Report.MANAGEMENT_LOST))
            }
            f.owner = null
            val before = if (afterReady) Phase.RETIRING else Phase.TESTING
            session.rejectIncomplete(f.testing, original = false, dispatched = true)
            assertEquals(Next.BLOCK, session.exit(null, original = false, dispatched = true))
            assertEquals(Next.BLOCK, session.exit(f.testing.copy(), original = false, dispatched = true))
            assertEquals(Next.BLOCK, session.exit(f.testing, original = false, dispatched = false))
            assertEquals(Next.BLOCK, session.exit(f.testing, original = true))
            assertEquals(before, session.phase)
            f.restoreOnce(session) {
                session.exit(f.testing, original = false, dispatched = true).also {
                    assertEquals(if (afterReady) End.MANAGEMENT_LOST else End.CANDIDATE_FAILED, session.end)
                }
            }
        }
    }

    @Test fun undispatchedCandidateRestoresOnlyOnceAfterConfirmedExit() {
        for (cancelled in listOf(false, true)) Fixture().use { f ->
            val session = f.arm()
            if (cancelled) session.cancel()
            f.owner = null
            session.rejectIncomplete(f.testing, original = false)
            assertEquals(Next.BLOCK, session.exit(null, original = false))
            assertEquals(Next.BLOCK, session.exit(f.testing, original = false, dispatched = true))
            assertEquals(if (cancelled) Phase.RESTORE_PENDING else Phase.CANDIDATE_ARMED, session.phase)
            assertEquals(Next.RESTORE, session.exit(f.testing, original = false))
            assertEquals(End.CANCELLED, session.end)
            assertEquals(Next.BLOCK, session.exit(f.testing, original = false))
            assertEquals(Next.BLOCK, session.exit(f.testing.copy(), original = false))
            assertEquals(Phase.RESTORE_PENDING, session.phase)
            assertTrue(session.claimRestore())
            assertEquals(Next.BLOCK, session.exit(f.testing, original = false))
            assertEquals(Record.RESTORE_CLAIMED, f.journal().read()?.record)
            assertTrue(session.stop())
            f.assertClosed()
        }
    }

    @Test fun stoppedSessionRejectsLateOriginalAndCandidateExits() {
        for (original in listOf(false, true)) Fixture().use { f ->
            val session = if (original) f.retiring() else f.start()
            assertTrue(session.stop())
            f.owner = null
            assertEquals(Next.BLOCK, session.exit(f.original, original = true))
            assertEquals(Next.BLOCK, session.exit(null, original = true))
            assertEquals(Next.BLOCK, session.exit(f.testing, original = false, dispatched = true))
            assertEquals(Next.BLOCK, session.exit(f.testing, original = false))
            assertFalse(session.claimRestore())
            assertFalse(session.dispatchCandidate(f.testing, f.candidate))
            assertEquals(Phase.STOPPED, session.phase)
            f.assertClosed()
        }
    }
}
