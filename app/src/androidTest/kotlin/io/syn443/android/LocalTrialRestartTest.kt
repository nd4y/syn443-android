package io.syn443.android

import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.LocalTrialSessionTest.Fixture
import io.syn443.android.LocalTrialSessionTest.Owner
import io.syn443.android.vpn.LocalTrialJournal
import io.syn443.android.vpn.LocalTrialRestart
import io.syn443.android.vpn.LocalTrialRestorePath
import io.syn443.android.vpn.LocalTrialSession
import io.syn443.identity.Identity
import io.syn443.recovery.LocalTrialLifecycle.End
import io.syn443.recovery.LocalTrialLifecycle.Phase
import io.syn443.recovery.LocalTrialLifecycle.Record
import io.syn443.recovery.LocalTrialRestoreCheck
import io.syn443.recovery.PhysicalCandidate
import io.syn443.recovery.PhysicalTransport
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class LocalTrialRestartTest {
    private fun noSample(journal: LocalTrialJournal) = LocalTrialRestart.inspect<Owner>(journal) {
        throw AssertionError("unexpected baseline read")
    }

    private fun Fixture.interruption(): LocalTrialJournal.Entry {
        start()
        owner = null
        binding = null
        return checkNotNull(journal().read())
    }

    private fun Fixture.pending(entry: LocalTrialJournal.Entry): LocalTrialSession<Owner> {
        val result = LocalTrialRestart.inspect(journal()) { saved ->
            assertEquals(entry.binding, saved)
            fresh()
        }
        val session = (result as LocalTrialRestart.Pending<Owner>).session
        assertEquals(End.INTERRUPTED, session.end)
        assertEquals(Phase.RETIRING, session.phase)
        assertEquals(entry.binding, session.journalBinding)
        assertEquals(entry, journal().read())
        return session
    }

    @Test fun startupWaitsForPublicationAndChecksTheSavedBindingAgain() {
        var submissions = 0
        val startup = LocalTrialRestart.Startup { submissions++ }
        // START_STICKY arrives without a prior provider call. The later
        // provider must join the same command even if it is still running.
        assertFalse(startup.await(1L))
        assertEquals(1, submissions)
        startup.begin()
        startup.settled()
        assertTrue(startup.await(1L))
        startup.begin()
        assertEquals(1, submissions)
        Fixture().use { f ->
            val entry = f.interruption()
            val calls = mutableListOf<Long>()
            val recovered = LocalTrialRestart.inspect(f.journal(), { saved ->
                assertEquals(entry, saved)
                LocalTrialRestart.awaitAssignment(saved, { f.desired }, { f.boot }, { f.elapsed }) { delay ->
                    assertEquals(entry, f.journal().read())
                    calls.add(delay)
                    f.elapsed += delay
                    calls.size == 3
                }
            }) { binding ->
                assertEquals(listOf(200L, 200L, 200L), calls)
                assertEquals(entry.binding, binding)
                f.fresh()
            } as LocalTrialRestart.Pending<Owner>
            val result = recovered.session
            assertEquals(entry, f.journal().read())
            assertTrue(result.released(null, true, true, true))
            assertTrue(result.claimRestore())
            assertFalse(result.claimRestore())
            assertEquals(Record.RESTORE_CLAIMED, f.journal().read()?.record)
        }
    }

    @Test fun startupReadinessNeverReplacesTheIndependentAssignmentRead() {
        var submissions = 0
        val startup = LocalTrialRestart.Startup { submissions++ }
        startup.begin()
        assertFalse(startup.await(1L))
        startup.settled()
        assertTrue(startup.await(1L))
        assertEquals(1, submissions)
        Fixture().use { f ->
            val entry = f.interruption()
            f.baseline = null
            val result = LocalTrialRestart.inspect(f.journal(), { saved ->
                LocalTrialRestart.awaitAssignment(saved, { true }, { f.boot }, { f.elapsed }) { true }
            }) { f.fresh() }
            assertSame(LocalTrialRestart.Blocked, result)
            assertEquals(entry, f.journal().read())
        }
    }

    @Test fun startupPublicationAtDeadlineOrAfterStopCannotGrantRestore() {
        Fixture().use { f ->
            val entry = f.interruption()
            val deadline = entry.binding.verifiedWindow.restoreDeadlineMs
            var at = deadline - 19L
            fun waitFor(action: (Long) -> Boolean) = LocalTrialRestart.awaitAssignment(
                entry, { f.desired }, { f.boot }, { at }, action)
            assertFalse(waitFor { delay ->
                assertEquals(19L, delay)
                at += delay
                true
            })
            assertFalse(waitFor { throw AssertionError("late wait") })
            at = entry.lastElapsedMs
            assertFalse(waitFor { f.desired = false; true })
            f.desired = true
            assertFalse(waitFor { at--; true })
            at = entry.lastElapsedMs
            assertFalse(waitFor { f.boot++; true })
            assertEquals(entry, f.journal().read())
        }
    }

    @Test fun startupDoesNotSampleAnAlreadySpentClaimAfterWaiting() {
        Fixture().use { f ->
            val entry = f.interruption()
            val other = f.pending(entry)
            assertTrue(other.released(null, true, true, true))
            val result = LocalTrialRestart.inspect<Owner>(f.journal(), { before ->
                assertEquals(entry, before)
                other.claimRestore()
            }) { throw AssertionError("spent claim") }
            assertSame(LocalTrialRestart.Blocked, result)
            assertEquals(Record.RESTORE_CLAIMED, f.journal().read()?.record)
        }
    }

    @Test fun newWifiWaitsForValidationBeforeSpendingTheRestore() {
        Fixture().use { f ->
            val entry = f.interruption()
            val path = LocalTrialRestorePath()
            val early = PhysicalCandidate(10L, PhysicalTransport.WIFI, false, false, false)
            val usable = early.copy(validated = true)
            val until = entry.binding.verifiedWindow.restoreDeadlineMs
            val session = f.pending(entry)
            assertTrue(session.released(null, true, true, true))
            f.epoch++
            assertFalse(path.ready(null, null, null, f.epoch, f.elapsed, until))
            f.epoch++
            assertFalse(path.ready(10L, early, early, f.epoch, f.elapsed, until))
            f.elapsed += 200L
            assertFalse(path.ready(10L, early, usable, f.epoch, f.elapsed, until))
            assertEquals(entry, f.journal().read())
            f.epoch++
            assertTrue(path.ready(10L, usable, usable, f.epoch, f.elapsed, until))
            // The loss arrives on main while the worker is reading the assignment.
            val selected = f.epoch
            assertEquals(LocalTrialSession.RestoreDecision.WAIT, session.claimRestoreWhen { observed ->
                assertEquals(selected, observed)
                f.epoch++
                path.ready(null, null, null, f.epoch, f.elapsed, until)
            })
            assertEquals(Phase.RESTORE_PENDING, session.phase)
            assertEquals(entry, f.journal().read())
            assertTrue(f.pending(entry).released(null, true, true, true))
            f.epoch++
            assertEquals(LocalTrialSession.RestoreDecision.CLAIMED, session.claimRestoreWhen { observed ->
                observed == f.epoch && path.ready(10L, usable, usable, observed, f.elapsed, until)
            })
            f.owner = f.restored
            assertTrue(session.dispatchBaseline(f.restored))
            val batch = checkNotNull(session.ready(f.restored))
            assertEquals(LocalTrialRestoreCheck.Result.PASSED, session.complete(batch, booleanArrayOf(true, true)))
            f.assertClosed()
        }
    }

    @Test fun restrictedUnderlayMustRemainStableAndCannotExtendTheDeadline() {
        val path = LocalTrialRestorePath()
        val link = PhysicalCandidate(10L, PhysicalTransport.CELLULAR, false, false, true)
        val portal = link.copy(captive = true)
        val valid = link.copy(validated = true)
        assertFalse(path.ready(10L, link, link, 2, 1_000L, 12_000L))
        assertFalse(path.ready(10L, link, link, 2, 3_999L, 12_000L))
        assertFalse(path.ready(10L, link, link, 3, 4_000L, 12_000L))
        assertFalse(path.ready(10L, portal, portal, 3, 7_000L, 12_000L))
        assertFalse(path.ready(10L, link, link, 3, 7_001L, 12_000L))
        assertTrue(path.ready(10L, link, link, 3, 10_001L, 12_000L))
        assertFalse(path.ready(10L, link, null, 3, 10_002L, 12_000L))
        assertFalse(path.ready(10L, link, link, 3, 10_003L, 12_000L))
        assertFalse(path.ready(11L, valid, valid, 4, 10_004L, 12_000L))
        assertFalse(path.ready(10L, valid, valid, 4, 9_999L, 12_000L))
        assertFalse(path.ready(10L, valid, valid, 4, 12_000L, 12_000L))
    }

    @Test fun restartSkipsFreshForEmptyClosedAndSpentRecords() {
        Fixture().use { f ->
            assertSame(LocalTrialRestart.Empty, noSample(f.journal()))
            val saved = f.arm().journalBinding
            assertTrue(f.journal().close(saved, Record.CANDIDATE_CLAIMED))
            val closed = checkNotNull(f.journal().read())
            assertSame(LocalTrialRestart.Empty, noSample(f.journal()))
            assertEquals(closed, f.journal().read())
        }
        Fixture().use { f ->
            assertTrue(f.pendingRestore().claimRestore())
            val spent = checkNotNull(f.journal().read())
            assertEquals(Record.RESTORE_CLAIMED, spent.record)
            assertSame(LocalTrialRestart.Blocked, noSample(f.journal()))
            assertEquals(spent, f.journal().read())
        }
    }

    @Test fun restartRequiresFencedExitAfterTrialExpiryAndNewerEpoch() {
        Fixture().use { f ->
            val entry = f.interruption()
            f.elapsed = entry.binding.verifiedWindow.trialDeadlineMs + 1
            f.epoch++
            val resumed = f.pending(entry)
            assertFalse(resumed.confirm(true, null))
            assertFalse(resumed.dispatchCandidate(f.testing, f.candidate))
            assertFalse(resumed.claimRestore())
            assertFalse(resumed.released(f.testing, true, true, true))
            assertFalse(resumed.released(null, false, true, true))
            assertFalse(resumed.released(null, true, false, true))
            assertFalse(resumed.released(null, true, true, false))
            assertEquals(entry, f.journal().read())
            assertTrue(resumed.released(null, true, true, true))
            assertEquals(Phase.RESTORE_PENDING, resumed.phase)
            assertEquals(entry, f.journal().read())
            assertTrue(resumed.claimRestore())
            f.owner = f.restored
            assertTrue(resumed.dispatchBaseline(f.restored))
            val batch = checkNotNull(resumed.ready(f.restored))
            assertEquals(LocalTrialRestoreCheck.Result.PASSED, resumed.complete(batch, booleanArrayOf(true, true)))
            f.assertClosed()
        }
    }

    @Test fun restartBlocksLostBaselineOwnerStopAndRegressingBounds() {
        Fixture().use { f ->
            val entry = f.interruption()
            val frame = f.fresh()
            fun blocked(
                boot: Int = frame.boot, epoch: Long = frame.networkEpoch, at: Long = frame.elapsedMs,
                desired: Boolean = true, owner: Owner? = null, baseline: LocalTrialSession.Baseline? = frame.baseline,
                upper: Long = frame.upperMs,
            ) {
                val result = LocalTrialRestart.inspect(f.journal()) {
                    LocalTrialSession.Frame(boot, epoch, at, desired, owner, baseline, null, frame.lowerMs, upper)
                }
                assertSame(LocalTrialRestart.Blocked, result)
                assertEquals(entry, f.journal().read())
            }
            blocked(desired = false)
            blocked(boot = frame.boot + 1)
            blocked(epoch = frame.networkEpoch - 1)
            blocked(at = entry.lastElapsedMs - 1)
            blocked(at = entry.binding.verifiedWindow.restoreDeadlineMs)
            blocked(upper = entry.binding.restoreUntilMs)
            blocked(upper = frame.upperMs - 1)
            blocked(owner = f.testing)
            blocked(baseline = null)
            blocked(baseline = f.ordinary(Identity.random()))
            // The trial grant is gone, but the original ordinary owner may still restore.
            f.pending(entry)
        }
    }

    @Test fun restartReturnsNoAuthorityOnReadOrWorkerFailure() {
        Fixture().use { f ->
            val entry = f.interruption()
            val journal = f.journal()
            fun rejected() = assertSame(LocalTrialRestart.Blocked, noSample(journal))
            InstrumentationRegistry.getInstrumentation().runOnMainSync { rejected() }
            val worker = Thread.currentThread()
            val name = worker.name
            try {
                worker.name = "Binder:trial-restart"
                rejected()
            } finally {
                worker.name = name
            }
            assertSame(LocalTrialRestart.Blocked, LocalTrialRestart.inspect<Owner>(journal) { error("unavailable") })
            try {
                assertSame(LocalTrialRestart.Blocked, LocalTrialRestart.inspect<Owner>(journal) { throw InterruptedException() })
                assertTrue(worker.isInterrupted)
                rejected()
            } finally {
                Thread.interrupted()
            }
            assertEquals(entry, journal.read())
            val directory = File(f.context.noBackupFilesDir, f.namespace)
            val frame = File(directory, "claim.bin")
            val original = frame.readBytes()
            val partial = File(directory, "claim.bin.new")
            check(partial.createNewFile())
            rejected()
            assertTrue(partial.exists())
            assertArrayEquals(original, frame.readBytes())
        }
    }

    @Test fun restartAllowsOnlyOneOfTwoPendingRestorations() {
        Fixture().use { f ->
            val entry = f.interruption()
            val first = f.pending(entry)
            val second = f.pending(entry)
            assertTrue(first.released(null, true, true, true))
            assertTrue(second.released(null, true, true, true))
            assertEquals(entry, f.journal().read())
            assertTrue(first.claimRestore())
            val spent = checkNotNull(f.journal().read())
            assertEquals(Record.RESTORE_CLAIMED, spent.record)
            assertFalse(first.claimRestore())
            assertFalse(second.claimRestore())
            assertFalse(second.dispatchBaseline(f.restored))
            assertSame(LocalTrialRestart.Blocked, noSample(f.journal()))
            assertEquals(spent, f.journal().read())
        }
    }

    @Test fun restartDropsPendingWhenAnotherReaderConsumesDuringInspection() {
        Fixture().use { f ->
            val entry = f.interruption()
            val winner = f.pending(entry)
            assertTrue(winner.released(null, true, true, true))
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val pool = Executors.newSingleThreadExecutor()
            try {
                val inspection = pool.submit<LocalTrialRestart.Result<Owner>> {
                    LocalTrialRestart.inspect(f.journal()) { saved ->
                        assertEquals(entry.binding, saved)
                        val frame = f.fresh()
                        entered.countDown()
                        assertTrue(release.await(20, TimeUnit.SECONDS))
                        frame
                    }
                }
                assertTrue(entered.await(20, TimeUnit.SECONDS))
                assertTrue(winner.claimRestore())
                val spent = checkNotNull(f.journal().read())
                assertEquals(Record.RESTORE_CLAIMED, spent.record)
                release.countDown()
                assertSame(LocalTrialRestart.Blocked, inspection.get(20, TimeUnit.SECONDS))
                assertEquals(spent, f.journal().read())
            } finally {
                release.countDown()
                pool.shutdownNow()
                check(pool.awaitTermination(20, TimeUnit.SECONDS))
            }
        }
    }
}
