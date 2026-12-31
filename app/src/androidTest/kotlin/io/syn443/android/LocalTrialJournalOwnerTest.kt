package io.syn443.android

import android.app.Application
import android.content.Context
import android.content.ContextWrapper
import android.content.pm.ApplicationInfo
import android.os.Build
import androidx.test.core.app.ApplicationProvider
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.LocalTrialSessionTest.Fixture
import io.syn443.android.vpn.LocalTrialJournal
import io.syn443.android.vpn.LocalTrialJournalException
import io.syn443.android.vpn.LocalTrialJournalFailure
import io.syn443.android.vpn.LocalTrialSession
import io.syn443.recovery.LocalTrialLifecycle.Record
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.io.RandomAccessFile

/** All reads, transitions and file faults use the fixture's random namespace.
 * The production entry point is exercised only from the wrong process. */
class LocalTrialJournalOwnerTest {
    init { check(BuildConfig.DEBUG && Build.HARDWARE in setOf("ranchu", "goldfish")) }

    private fun expect(reason: LocalTrialJournalFailure, action: () -> Unit) {
        val failure = assertThrows(LocalTrialJournalException::class.java) { action() }
        assertEquals(reason, failure.reason)
        assertNull(failure.cause)
    }

    @Test fun onlyControllerCanOpenTheApplicationJournal() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        assertNotEquals(BuildConfig.APPLICATION_ID + ":controller", Application.getProcessName())
        val guarded = object : ContextWrapper(context) {
            override fun getApplicationContext(): Context = throw AssertionError("access before process check")
            override fun getNoBackupFilesDir(): File = throw AssertionError("unexpected storage access")
        }
        assertNull(LocalTrialJournal.open(guarded))
        assertThrows(IllegalArgumentException::class.java) {
            LocalTrialJournal.isolatedForTest(guarded, "local-trial-v1")
        }
    }

    @Test fun isolatedOpenRequiresLocalWorkerAndCredentialStorage() {
        Fixture().use { f ->
            val foreignApp = object : ContextWrapper(f.context) {
                override fun getPackageName() = BuildConfig.APPLICATION_ID + ".other"
            }
            val foreignUid = object : ContextWrapper(f.context) {
                override fun getApplicationInfo() = ApplicationInfo(f.context.applicationInfo).apply { uid = -1 }
            }
            val missingApp = object : ContextWrapper(f.context) {
                override fun getApplicationContext(): Context = this
            }
            for (context in listOf(foreignApp, foreignUid, missingApp, f.context.createDeviceProtectedStorageContext())) {
                assertThrows(IllegalArgumentException::class.java) {
                    LocalTrialJournal.isolatedForTest(context, f.namespace)
                }
            }
            fun reject() = expect(LocalTrialJournalFailure.WRONG_THREAD) { f.journal() }
            InstrumentationRegistry.getInstrumentation().runOnMainSync { reject() }
            val worker = Thread.currentThread()
            val name = worker.name
            try {
                worker.name = "Binder:trial-journal-owner"
                reject()
            } finally {
                worker.name = name
            }
            assertFalse(File(f.context.noBackupFilesDir, f.namespace).exists())
            assertFalse(File(f.context.noBackupFilesDir, f.namespace + ".lock").exists())
        }
    }

    @Test fun coldOpenUsesApplicationRootAndResumesOnlyAnUnspentClaim() {
        Fixture().use { f ->
            val wrapped = object : ContextWrapper(f.context) {
                override fun getNoBackupFilesDir(): File = throw AssertionError("wrapper selected journal root")
            }
            fun open() = LocalTrialJournal.isolatedForTest(wrapped, f.namespace)
            val before = open()
            assertFalse(File(f.context.noBackupFilesDir, f.namespace + ".lock").exists())
            assertNull(before.read())
            val saved = f.arm().journalBinding
            f.owner = null
            f.binding = null
            val reopened = open()
            assertNotSame(before, reopened)
            val claim = checkNotNull(reopened.read())
            assertEquals(Record.CANDIDATE_CLAIMED, claim.record)
            assertEquals(saved, claim.binding)
            assertEquals(claim, before.read())
            val recovery = checkNotNull(LocalTrialSession.interrupted(reopened, f::fresh))
            assertTrue(recovery.released(null, true, true, true))
            assertTrue(recovery.claimRestore())
            assertEquals(Record.RESTORE_CLAIMED, open().read()?.record)
            assertNull(f.resume())
            assertFalse(before.close(saved, Record.CANDIDATE_CLAIMED))
            assertTrue(open().close(saved, Record.RESTORE_CLAIMED))
            assertEquals(Record.CLOSED, before.read()?.record)
            assertFalse(open().claimCandidate(saved, f.boot, f.elapsed))
        }
    }

    @Test fun coldOpenPreservesBusyOrUnconfirmedStorage() {
        Fixture().use { f ->
            val saved = f.arm().journalBinding
            val directory = File(f.context.noBackupFilesDir, f.namespace)
            val frame = File(directory, "claim.bin")
            val original = frame.readBytes()
            val marker = File(f.context.noBackupFilesDir, f.namespace + ".lock")
            RandomAccessFile(marker, "rw").use { guard ->
                guard.channel.lock().use {
                    val reopened = f.journal()
                    expect(LocalTrialJournalFailure.UNAVAILABLE) { reopened.read() }
                }
            }
            assertEquals(saved, f.journal().read()?.binding)
            val partial = File(directory, "claim.bin.new")
            check(partial.createNewFile())
            partial.writeBytes(byteArrayOf(1))
            val reopened = f.journal()
            expect(LocalTrialJournalFailure.CORRUPT) { reopened.read() }
            expect(LocalTrialJournalFailure.CORRUPT) { reopened.claimRestore(saved, f.boot, f.elapsed) }
            expect(LocalTrialJournalFailure.CORRUPT) { reopened.close(saved, Record.CANDIDATE_CLAIMED) }
            assertArrayEquals(original, frame.readBytes())
            assertArrayEquals(byteArrayOf(1), partial.readBytes())
            assertArrayEquals(byteArrayOf(1), marker.readBytes())
        }
    }
}
