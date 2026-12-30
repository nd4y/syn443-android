package io.syn443.android

import io.syn443.android.vpn.LocalTrialBytes
import io.syn443.android.vpn.LocalTrialHandoffSlot
import io.syn443.android.vpn.LocalTrialJournal
import io.syn443.android.vpn.atHandoff
import io.syn443.identity.TrustedTime
import io.syn443.recovery.LocalTrialLifecycle.VerifiedWindow
import org.junit.Assert.*
import org.junit.Test

class LocalTrialHandoffWindowTest {
    private fun observed(b: LocalTrialJournal.Binding, after: Long = 1L, cost: Long = 0L): TrustedTime {
        val window = b.verifiedWindow
        val at = window.observedElapsedMs + after
        val upper = b.trialUntilMs - (window.trialDeadlineMs - at) + cost
        return TrustedTime(window.boot, at, upper - 1_000L, upper)
    }

    @Test fun handoffUsesBothOriginalDeadlinesAfterLoginWorkerReturns() {
        LocalTrialSessionTest.Fixture().use { f ->
            val review = checkNotNull(f.review())
            val before = review.journalBinding
            assertTrue(review.stop())
            val at = observed(before, 2_500L)
            val after = checkNotNull(before.atHandoff(at))
            assertEquals(at.elapsedMs, after.verifiedWindow.observedElapsedMs)
            assertEquals(before.verifiedWindow.trialDeadlineMs, after.verifiedWindow.trialDeadlineMs)
            assertEquals(before.verifiedWindow.restoreDeadlineMs, after.verifiedWindow.restoreDeadlineMs)
            f.elapsed = at.elapsedMs
            val again = checkNotNull(f.reviewAgain(after))
            assertEquals(after, again.journalBinding)
            assertTrue(again.stop())
            assertNull(f.journal().read())
        }
    }

    @Test fun handoffChargesEveryIncreaseInTheConservativeClockBound() {
        LocalTrialSessionTest.Fixture().use { f ->
            val session = checkNotNull(f.review())
            val original = session.journalBinding
            val first = checkNotNull(original.atHandoff(observed(original, 100L, 300L)))
            val second = checkNotNull(first.atHandoff(observed(first, 1_800L, 400L)))
            assertEquals(original.verifiedWindow.trialDeadlineMs - 700L, second.verifiedWindow.trialDeadlineMs)
            assertEquals(original.verifiedWindow.restoreDeadlineMs - 700L, second.verifiedWindow.restoreDeadlineMs)
            assertNull(second.atHandoff(observed(second, 2L, -1L)))
            assertTrue(session.stop())
            assertNull(f.journal().read())
        }
    }

    @Test fun handoffRejectsExpiryRegressionRebootAndDifferentReserve() {
        LocalTrialSessionTest.Fixture().use { f ->
            val session = checkNotNull(f.review())
            val b = session.journalBinding
            val w = b.verifiedWindow
            val sample = observed(b)
            assertNull(b.atHandoff(sample.copy(boot = w.boot + 1)))
            assertNull(b.atHandoff(observed(b, -1L)))
            assertNull(b.atHandoff(observed(b, w.trialDeadlineMs - w.observedElapsedMs)))
            assertNull(b.atHandoff(sample.copy(lowerMs = b.createdAtMs - 1L)))
            val changed = b.copy(verifiedWindow = VerifiedWindow(w.boot, w.networkEpoch, w.observedElapsedMs,
                w.trialDeadlineMs, w.restoreDeadlineMs - 1L, w.baselineRequiredCount))
            assertNull(changed.atHandoff(observed(changed, 1L, 1L)))
            assertTrue(session.stop())
            assertNull(f.journal().read())
        }
    }

    @Test fun handoffDropsVerifiedBytesOnLateRetirementWithoutClaimingJournal() {
        LocalTrialSessionTest.Fixture().use { f ->
            val session = checkNotNull(f.review())
            val slot = LocalTrialHandoffSlot<LocalTrialBytes>()
            val copy = checkNotNull(LocalTrialBytes.copyOf(f.candidate, f.permit.candidateContentHash))
            assertTrue(slot.put(copy))
            assertTrue(session.stop())
            slot.close()
            assertNull(slot.take())
            assertNull(copy.borrow { fail("retired candidate"); true })
            assertTrue(f.permit.matchesCandidate(f.candidate))
            assertNull(f.journal().read())
        }
    }
}
