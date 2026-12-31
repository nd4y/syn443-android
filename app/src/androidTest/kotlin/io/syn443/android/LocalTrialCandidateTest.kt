package io.syn443.android

import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.LocalTrialSessionTest.Fixture
import io.syn443.android.LocalTrialSessionTest.Owner
import io.syn443.android.vpn.LocalTrialCandidate
import io.syn443.android.vpn.LocalTrialJournalException
import io.syn443.android.vpn.LocalTrialJournalFailure
import io.syn443.android.vpn.LocalTrialSession
import io.syn443.recovery.LocalTrialLifecycle.Phase
import io.syn443.recovery.LocalTrialLifecycle.Record
import org.junit.Assert.*
import org.junit.Test

/** Real signed reviews and isolated claims. Only the final engine sender is synthetic. */
class LocalTrialCandidateTest {
    private fun workerOnly(action: () -> Unit) {
        var failure: Throwable? = null
        InstrumentationRegistry.getInstrumentation().runOnMainSync {
            failure = runCatching(action).exceptionOrNull()
        }
        assertEquals(LocalTrialJournalFailure.WRONG_THREAD, (failure as? LocalTrialJournalException)?.reason)
    }

    private fun withClaim(
        nearDeadline: Boolean = false, current: () -> Boolean = { true },
        verify: Fixture.(LocalTrialSession<Owner>, LocalTrialCandidate<Owner>) -> Unit,
    ) {
        Fixture().use { f ->
            val session = checkNotNull(f.review())
            if (nearDeadline) f.elapsed = session.trialWindow.trialDeadlineMs - 500
            val bytes = f.candidate.copyOf()
            val candidate = checkNotNull(LocalTrialCandidate.claim(session, f.proof(session), bytes, true, current))
            candidate.use {
                assertEquals(Phase.RETIRING, session.phase)
                assertSame(f.original, f.owner)
                val entry = checkNotNull(f.journal().read())
                assertEquals(Record.CANDIDATE_CLAIMED, entry.record)
                assertEquals(session.journalBinding, entry.binding)
                assertEquals(f.elapsed, entry.lastElapsedMs)
                assertTrue(bytes.contentEquals(f.candidate))
                bytes.fill(0) // The source is gone before prepare or send.
                f.verify(session, candidate)
                assertTrue(bytes.all { it == 0.toByte() })
            }
            assertTrue(session.stop())
            f.assertClosed()
        }
    }

    private fun Fixture.releaseOriginal(session: LocalTrialSession<Owner>) {
        owner = null
        assertFalse(session.released(original.copy(), true, true, true))
        assertFalse(session.released(original, true, true, false))
        assertEquals(Phase.RETIRING, session.phase)
        assertTrue(session.released(original, true, true, true))
        assertEquals(Phase.CANDIDATE_ARMED, session.phase)
        owner = testing
    }

    @Test fun candidateClaimsOnlyCurrentConsentBytesAndFreshProof() {
        Fixture().use { f ->
            val session = checkNotNull(f.review())
            val proof = f.proof(session)
            val bytes = f.candidate.copyOf()
            workerOnly { LocalTrialCandidate.claim(session, proof, bytes, true) { true } }
            assertNull(LocalTrialCandidate.claim(session, proof, bytes, false) { true })
            assertNull(LocalTrialCandidate.claim(session, proof, bytes, true) { false })
            val changed = bytes.copyOf().apply { this[0] = 32 }
            val snapshot = changed.copyOf()
            assertNull(LocalTrialCandidate.claim(session, proof, changed, true) { true })
            assertTrue(changed.contentEquals(snapshot))
            assertTrue(bytes.contentEquals(f.candidate))
            assertEquals(Phase.REVIEW, session.phase)
            assertNull(f.journal().read())
            assertTrue(session.stop())

            val next = checkNotNull(f.reviewAgain(session.journalBinding))
            val fresh = f.proof(next)
            assertNotSame(proof, fresh)
            assertNull(LocalTrialCandidate.claim(next, proof, bytes, true) { true })
            assertEquals(Phase.ABANDONED, next.phase)
            val replaced = checkNotNull(f.review())
            val beforeChange = f.proof(replaced)
            f.owner = f.original.copy()
            assertNull(LocalTrialCandidate.claim(replaced, beforeChange, bytes, true) { true })
            assertNull(f.journal().read())
            assertTrue(bytes.contentEquals(f.candidate))
        }
    }

    @Test fun candidateRevocationClosesOnlyItsOwnClaim() {
        Fixture().use { f ->
            val session = checkNotNull(f.review())
            val journal = f.journal()
            var before = false
            var after = false
            assertNull(LocalTrialCandidate.claim(session, f.proof(session), f.candidate, true) {
                val committed = journal.read()?.record == Record.CANDIDATE_CLAIMED
                if (committed) after = true else before = true
                !committed
            })
            assertTrue(before && after)
            assertEquals(Phase.STOPPED, session.phase)
            assertSame(f.original, f.owner)
            f.assertClosed()
        }
        withClaim { session, candidate ->
            val entry = checkNotNull(journal().read())
            val rival = checkNotNull(review())
            assertNull(LocalTrialCandidate.claim(rival, proof(rival), this.candidate, true) { true })
            assertEquals(Phase.ABANDONED, rival.phase)
            assertEquals(entry, journal().read())
            candidate.close()
            releaseOriginal(session)
            assertNull(candidate.prepare(testing))
            assertEquals(Phase.CANDIDATE_ARMED, session.phase)
            assertEquals(entry, journal().read())
        }
    }

    @Test fun candidateDispatchesOneVerifiedCopyAndErasesIt() {
        withClaim { session, candidate ->
            releaseOriginal(session)
            elapsed += 250
            workerOnly { candidate.prepare(testing) }
            val start = checkNotNull(candidate.prepare(testing))
            assertEquals(Phase.TESTING, session.phase)
            assertEquals(elapsed, session.lastObservationMs)
            assertEquals(session.trialWindow.trialDeadlineMs, start.deadlineMs)
            assertNull(candidate.prepare(testing))
            var calls = 0
            var sent: ByteArray? = null
            assertTrue(start.send(testing, elapsed + 1_000) {
                calls++
                sent = it
                assertNotSame(this.candidate, it)
                assertTrue(it.contentEquals(this.candidate))
                assertFalse(start.send(testing, elapsed + 1_000) { calls++ })
            })
            assertTrue(checkNotNull(sent).all { it == 0.toByte() })
            assertFalse(start.send(testing, elapsed + 1_000) { calls++ })
            assertEquals(1, calls)
            assertEquals(Phase.TESTING, session.phase)
            assertEquals(Record.CANDIDATE_CLAIMED, journal().read()?.record)
        }
    }

    @Test fun candidateCannotPrepareAcrossOwnerChangeOrCancellation() {
        withClaim { session, candidate ->
            assertNull(candidate.prepare(testing))
            releaseOriginal(session)
            assertNull(candidate.prepare(testing))
        }
        withClaim { session, candidate ->
            releaseOriginal(session)
            assertNull(candidate.prepare(testing.copy()))
            assertNull(candidate.prepare(testing))
            assertEquals(Phase.CANDIDATE_ARMED, session.phase)
        }
        withClaim { session, candidate ->
            releaseOriginal(session)
            owner = null
            session.cancel()
            assertEquals(Phase.RESTORE_PENDING, session.phase)
            assertNull(candidate.prepare(testing))
            assertTrue(session.claimRestore())
            assertEquals(Record.RESTORE_CLAIMED, journal().read()?.record)
        }
    }

    private enum class Refusal { OTHER_RECEIPT, REGRESSED, TOO_LATE, EXPIRED, CANDIDATE_CLOSED, START_CLOSED }

    private enum class DuringSend { DETACH, CANCEL, THROW }

    @Test fun candidateStartRejectsReplaysLateEventsAndClosedOwners() {
        for (reason in Refusal.entries) {
            withClaim(nearDeadline = reason == Refusal.EXPIRED) { session, candidate ->
                releaseOriginal(session)
                elapsed += 100
                val start = checkNotNull(candidate.prepare(testing))
                val last = session.lastObservationMs
                assertEquals(elapsed, last)
                var at = last
                var receipt = testing
                when (reason) {
                    Refusal.OTHER_RECEIPT -> receipt = testing.copy()
                    Refusal.REGRESSED -> {
                        at = last - 1
                        assertTrue(at > session.trialWindow.observedElapsedMs)
                    }
                    Refusal.TOO_LATE -> {
                        at = last + 1_001
                        assertTrue(at < session.trialWindow.trialDeadlineMs)
                    }
                    Refusal.EXPIRED -> {
                        at = session.trialWindow.trialDeadlineMs
                        assertTrue(at - last in 1L..1_000L)
                    }
                    Refusal.CANDIDATE_CLOSED -> candidate.close()
                    Refusal.START_CLOSED -> start.close()
                }
                var calls = 0
                assertFalse(reason.name, start.send(receipt, at) { calls++ })
                assertFalse(reason.name, start.send(testing, last) { calls++ })
                assertEquals(reason.name, 0, calls)
                assertEquals(Phase.TESTING, session.phase)
                assertEquals(Record.CANDIDATE_CLAIMED, journal().read()?.record)
            }
        }

        for (event in DuringSend.entries) {
            var attached = true
            withClaim(current = { attached }) { session, candidate ->
                releaseOriginal(session)
                val start = checkNotNull(candidate.prepare(testing))
                var calls = 0
                var sent: ByteArray? = null
                assertFalse(start.send(testing, elapsed) {
                    calls++
                    sent = it
                    assertTrue(it.contentEquals(this.candidate))
                    when (event) {
                        DuringSend.DETACH -> attached = false
                        DuringSend.CANCEL -> session.cancel()
                        DuringSend.THROW -> throw IllegalStateException()
                    }
                })
                assertEquals(if (event == DuringSend.CANCEL) Phase.RETIRING else Phase.TESTING, session.phase)
                assertTrue(checkNotNull(sent).all { it == 0.toByte() })
                attached = true
                assertFalse(start.send(testing, elapsed) { calls++ })
                assertEquals(1, calls)
            }
        }
    }
}
