package io.syn443.android

import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.LocalTrialSessionTest.Fixture
import io.syn443.android.vpn.LocalTrialJournal
import io.syn443.android.vpn.LocalTrialRestart
import io.syn443.android.vpn.LocalTrialResume
import io.syn443.android.vpn.StateStore
import io.syn443.identity.Identity
import io.syn443.recovery.LocalTrialLifecycle.Record
import io.syn443.recovery.LocalTrialLifecycle.VerifiedWindow
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.File

class LocalTrialResumeTest {
    private fun Fixture.inspect() = LocalTrialRestart.inspect(journal()) { fresh() }

    private fun Fixture.closed(entry: LocalTrialJournal.Entry) {
        assertEquals(entry.copy(record = Record.CLOSED), journal().read())
        assertSame(LocalTrialRestart.Empty, inspect())
        assertNull(resume())
        assertFalse(LocalTrialResume.closeBlocked(journal(), entry) { true })
        assertFalse(LocalTrialResume.closeBlocked(journal(), journal().read()) {
            throw AssertionError("closed record must not consult the guard")
        })
    }

    @Test fun blockedRestoreNeedsPersistedManualResumeAndConfirmedExit() {
        Fixture().use { f ->
            assertTrue(f.pendingRestore().claimRestore())
            val journal = f.journal()
            val entry = checkNotNull(journal.read())
            assertEquals(Record.RESTORE_CLAIMED, entry.record)
            assertSame(LocalTrialRestart.Blocked, f.inspect())

            // Exercise the real marker on a private intent, never the application's store.
            val generation = f.original.generation
            val intent = JSONObject().put("generation", generation).put("desiredOn", true)
            var saved = intent.toString()
            var exited = true
            var idle = true
            fun close() = LocalTrialResume.closeBlocked(journal, entry) {
                val state = JSONObject(saved)
                state.getLong("generation") == generation && state.getBoolean("desiredOn") &&
                    state.optBoolean("resumeRequired") && exited && idle
            }
            assertFalse(StateStore.markResumeRequired(intent, generation + 1))
            assertTrue(StateStore.markResumeRequired(intent, generation))
            assertFalse(close()) // In-memory changes alone are not confirmation.
            saved = intent.toString()
            exited = false
            assertFalse(close())
            exited = true
            idle = false
            assertFalse(close())
            assertEquals(entry, journal.read())
            idle = true
            assertTrue(close())
            assertTrue(JSONObject(saved).getBoolean("resumeRequired"))
            f.closed(entry)
        }
    }

    private enum class Loss { EXPIRED, REBOOTED, BASELINE_GONE }

    @Test fun blockedCandidateClosesAfterExpiryRebootOrBaselineLoss() {
        for (loss in Loss.entries) Fixture().use { f ->
            f.start()
            f.owner = null
            f.binding = null
            val journal = f.journal()
            val entry = checkNotNull(journal.read())
            assertEquals(Record.CANDIDATE_CLAIMED, entry.record)
            assertTrue(f.inspect() is LocalTrialRestart.Pending<*>)
            assertFalse(LocalTrialResume.closeBlocked(journal, entry) { false })
            when (loss) {
                Loss.EXPIRED -> f.elapsed = entry.binding.verifiedWindow.restoreDeadlineMs
                Loss.REBOOTED -> f.boot++
                Loss.BASELINE_GONE -> f.baseline = null
            }
            assertSame(LocalTrialRestart.Blocked, f.inspect())
            assertEquals(entry, journal.read())
            assertTrue(LocalTrialResume.closeBlocked(journal, entry) { true })
            f.closed(entry)
            assertFalse(journal.claimCandidate(entry.binding, entry.binding.verifiedWindow.boot, entry.lastElapsedMs))
        }
    }

    @Test fun absentAndStaleSnapshotsCannotCloseReplacementClaims() {
        Fixture().use { f ->
            val journal = f.journal()
            val marker = File(f.context.noBackupFilesDir, f.namespace + ".lock")
            fun missing() = assertFalse(LocalTrialResume.closeBlocked(journal, null) {
                throw AssertionError("absent snapshot must not consult the guard")
            })
            missing()
            assertFalse(marker.exists()) // Even journal.read() would create the lock file.
            val session = f.pendingRestore()
            val entry = checkNotNull(journal.read())
            missing()
            assertFalse(LocalTrialResume.closeBlocked(journal, entry.copy(lastElapsedMs = entry.lastElapsedMs + 1)) { true })
            assertFalse(LocalTrialResume.closeBlocked(journal, entry.copy(record = Record.RESTORE_CLAIMED)) { true })
            assertEquals(entry, journal.read())

            // A competing reader takes the restore after the comparison and before the CAS.
            var reads = 0
            assertFalse(LocalTrialResume.closeBlocked(journal, entry) {
                if (++reads == 2) assertTrue(session.claimRestore())
                true
            })
            val restore = checkNotNull(journal.read())
            assertEquals(entry.copy(record = Record.RESTORE_CLAIMED), restore)
            assertFalse(LocalTrialResume.closeBlocked(journal, entry) { true })
            assertEquals(restore, journal.read())

            // A different claim may have the original record kind after a restart.
            val old = entry.binding
            val w = old.verifiedWindow
            val nextWindow = VerifiedWindow(w.boot + 1, w.networkEpoch, w.observedElapsedMs,
                w.trialDeadlineMs, w.restoreDeadlineMs, w.baselineRequiredCount)
            val delta = old.restoreUntilMs - old.createdAtMs
            val next = old.copy(trialHash = Identity.random(), permitHash = Identity.random(),
                verifiedWindow = nextWindow, createdAtMs = old.restoreUntilMs,
                trialUntilMs = old.trialUntilMs + delta, restoreUntilMs = old.restoreUntilMs + delta)
            assertTrue(session.stop())
            assertTrue(journal.claimCandidate(next, nextWindow.boot, nextWindow.observedElapsedMs))
            missing()
            assertFalse(LocalTrialResume.closeBlocked(journal, entry) { true })
            assertFalse(LocalTrialResume.closeBlocked(journal, restore) { true })
            assertEquals(LocalTrialJournal.Entry(next, Record.CANDIDATE_CLAIMED, nextWindow.observedElapsedMs), journal.read())
        }
    }

    @Test fun blockedResumeRechecksOwnershipBeforeAndAfterCommit() {
        Fixture().use { f ->
            assertTrue(f.pendingRestore().claimRestore())
            val journal = f.journal()
            val entry = checkNotNull(journal.read())
            var calls = 0
            assertFalse(LocalTrialResume.closeBlocked(journal, entry) { ++calls == 1 })
            assertEquals(2, calls)
            assertEquals(entry, journal.read())
            assertFalse(LocalTrialResume.closeBlocked(journal, entry) { error("unavailable") })
            assertEquals(entry, journal.read())

            // A late owner change cannot undo a durable close or report success to the old owner.
            assertFalse(LocalTrialResume.closeBlocked(journal, entry) {
                journal.read()?.record != Record.CLOSED
            })
            f.closed(entry)
        }
    }

    @Test fun blockedResumeRejectsWrongThreadInterruptAndDamagedStorage() {
        Fixture().use { f ->
            assertTrue(f.pendingRestore().claimRestore())
            val journal = f.journal()
            val entry = checkNotNull(journal.read())
            var consulted = false
            fun refused() = assertFalse(LocalTrialResume.closeBlocked(journal, entry) {
                consulted = true
                true
            })
            InstrumentationRegistry.getInstrumentation().runOnMainSync { refused() }
            val worker = Thread.currentThread()
            val name = worker.name
            try {
                worker.name = "Binder:trial-resume"
                refused()
            } finally {
                worker.name = name
            }
            try {
                assertFalse(LocalTrialResume.closeBlocked(journal, entry) { throw InterruptedException() })
                assertTrue(worker.isInterrupted)
                refused()
                assertTrue(worker.isInterrupted)
            } finally {
                Thread.interrupted()
            }
            assertFalse(consulted)
            assertEquals(entry, journal.read())
            val directory = File(f.context.noBackupFilesDir, f.namespace)
            val frame = File(directory, "claim.bin")
            val original = frame.readBytes()
            val partial = File(directory, "claim.bin.new")
            check(partial.createNewFile())
            assertFalse(LocalTrialResume.closeBlocked(journal, entry) { true })
            assertTrue(partial.exists())
            assertTrue(original.contentEquals(frame.readBytes()))
        }
    }
}
