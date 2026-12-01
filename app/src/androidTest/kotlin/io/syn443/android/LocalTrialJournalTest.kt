package io.syn443.android

import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.vpn.LocalTrialJournal
import io.syn443.identity.*
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.security.KeyStore
import java.security.MessageDigest
import java.util.Base64
import java.util.UUID
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/** Actual AtomicFile/AndroidKeyStore fixtures, only in their owned emulator
 * namespace. No runtime, ordinary policy files, network or device settings. */
class LocalTrialJournalTest {
    private val context get()=InstrumentationRegistry.getInstrumentation().targetContext
    private val now=1_800_000_000_000L
    private fun hash(value:String)=Base64.getUrlEncoder().withoutPadding().encodeToString(
        MessageDigest.getInstance("SHA-256").digest(value.toByteArray()))
    private fun entry(index:Int=0,until:Long=now+120_000,boot:Int=1,elapsed:Long=51_000)=
        LocalTrialEntry(hash("trial-$index"),hash("subject-$index"),hash("permit-$index"),hash("synthetic-authority"),
            "synthetic-device",hash("synthetic-key"),until,until+90_000,boot,elapsed)
    private fun finish(j:LocalTrialJournal,e:LocalTrialEntry)=j.update(e,e.copy(revision=e.revision+1,
        phase=LocalTrialPhase.FINISHED,cause=LocalTrialEnd.STOP))
    private fun invalid(block:()->Unit){assertThrows(IllegalStateException::class.java,block)}
    private fun <T> fixture(block:(LocalTrialJournal,String,String)->T):T {
        val id=UUID.randomUUID().toString().replace("-","")
        val namespace="local-trial-test-$id";val alias="syn443-local-trial-test-$id"
        val worker=Executors.newSingleThreadExecutor()
        try {
            return worker.submit<T> {block(LocalTrialJournal.isolatedForTest(context,namespace,alias),namespace,alias)}.get(30,TimeUnit.SECONDS)
        }finally {
            worker.shutdownNow();check(worker.awaitTermination(5,TimeUnit.SECONDS))
            val directory=File(context.noBackupFilesDir,namespace)
            check(directory.canonicalFile.parentFile==context.noBackupFilesDir.canonicalFile)
            directory.deleteRecursively()
            KeyStore.getInstance("AndroidKeyStore").apply {load(null);deleteEntry(alias)}
        }
    }
    @Test fun encryptedConsumedIdSurvivesNewStoreAndCannotBeReplayedOrBorrowed()=fixture {j,namespace,alias->
        val first=j.consume(entry(),now)
        val frame=File(context.noBackupFilesDir,"$namespace/spent.bin").readBytes()
        assertFalse(frame.toString(Charsets.UTF_8).contains(first.device));frame.fill(0)
        val after=finish(j,first)
        val reopened=LocalTrialJournal.isolatedForTest(context,namespace,alias)
        assertTrue(reopened.abandonInterrupted().isEmpty())
        invalid {reopened.consume(entry(),now)}
        invalid {reopened.update(first,first.copy(revision=2,phase=LocalTrialPhase.PREPARING))}
        invalid {reopened.update(after,after.copy(revision=after.revision+1))}
        assertEquals(LocalTrialPhase.FINISHED,after.phase)
    }
    @Test fun everyInterruptedPhaseIsAbandonedOnceWithoutCandidateOrRestorationAuthority() {
        val path=listOf(LocalTrialPhase.CONSUMED,LocalTrialPhase.PREPARING,LocalTrialPhase.STARTING,
            LocalTrialPhase.TESTING,LocalTrialPhase.DRAINING,LocalTrialPhase.RESTORING)
        for(last in path.indices)fixture {j,namespace,alias->
            var value=j.consume(entry(last),now)
            for(phase in path.drop(1).take(last))value=j.update(value,value.copy(revision=value.revision+1,phase=phase,cause=LocalTrialEnd.FAILED))
            val reopened=LocalTrialJournal.isolatedForTest(context,namespace,alias)
            val abandoned=reopened.abandonInterrupted().single()
            assertEquals(LocalTrialPhase.FINISHED,abandoned.phase);assertEquals(LocalTrialEnd.PROCESS_DIED,abandoned.cause)
            assertFalse(abandoned.restored);assertTrue(reopened.abandonInterrupted().isEmpty())
            invalid {reopened.consume(entry(last),now)}
        }
    }
    @Test fun liveSpentCapacityAndClockFloorAreNeverEvictedToAdmitAnotherTrial()=fixture {j,_,_->
        for(i in 0 until LocalTrialJournal.MAX_ENTRIES)finish(j,j.consume(entry(i),now))
        invalid {j.consume(entry(99),now)}
        invalid {j.consume(entry(99),now-1)}
        invalid {j.consume(entry(99,boot=0),now)}
        invalid {j.consume(entry(99,elapsed=50_999),now)}
        val future=now+120_001
        val next=j.consume(entry(100,until=future+120_000,elapsed=200_000),future)
        assertEquals(LocalTrialPhase.CONSUMED,next.phase)
        invalid {j.consume(entry(101,until=future+120_000,elapsed=200_000),future)}
        assertEquals(LocalTrialEnd.PROCESS_DIED,j.abandonInterrupted().single().cause)
    }
    @Test fun corruptMissingOrWrongKeyJournalCannotRecreateAUsableEmptyLedger()=fixture {j,namespace,alias->
        j.consume(entry(),now)
        val file=File(context.noBackupFilesDir,"$namespace/spent.bin");val original=file.readBytes()
        val altered=original.copyOf();altered[altered.lastIndex]=(altered.last().toInt() xor 1).toByte();file.writeBytes(altered);altered.fill(0)
        invalid {j.abandonInterrupted()};invalid {j.consume(entry(2),now)}
        file.writeBytes(original);original.fill(0)
        val shadow=File(file.parentFile,"synthetic-shadow.bin");shadow.writeBytes(file.readBytes())
        check(file.delete());android.system.Os.symlink(shadow.absolutePath,file.absolutePath)
        invalid {j.abandonInterrupted()};check(file.delete());shadow.renameTo(file)
        val other="syn443-local-trial-test-"+UUID.randomUUID().toString().replace("-","")
        try {invalid {LocalTrialJournal.isolatedForTest(context,namespace,other).abandonInterrupted()}}
        finally {KeyStore.getInstance("AndroidKeyStore").apply {load(null);deleteEntry(other)}}
        assertEquals(1,j.abandonInterrupted().size)
        check(file.delete())
        invalid {LocalTrialJournal.isolatedForTest(context,namespace,alias).consume(entry(3),now)}
    }
    @Test fun illegalMetadataTransitionsAndMainThreadStorageNeverCreateExecutionAuthority()=fixture {j,_,_->
        val first=j.consume(entry(),now)
        invalid {j.update(first,first.copy(revision=2,phase=LocalTrialPhase.TESTING))}
        invalid {j.update(first,first.copy(revision=2,phase=LocalTrialPhase.FINISHED,cause=LocalTrialEnd.STOP,restored=true))}
        invalid {j.update(first,first.copy(revision=2,phase=LocalTrialPhase.FINISHED,cause=LocalTrialEnd.COMPLETED,restored=true))}
        invalid {j.update(first,first.copy(revision=2,phase=LocalTrialPhase.PREPARING,permitHash=hash("different")))}
        invalid {j.update(first,first.copy(revision=2,phase=LocalTrialPhase.FINISHED))}
        invalid {j.consume(entry(2).copy(device="../foreign"),now)}
        InstrumentationRegistry.getInstrumentation().runOnMainSync {invalid {j.abandonInterrupted()}}
        assertEquals(LocalTrialEnd.PROCESS_DIED,j.abandonInterrupted().single().cause)
    }
}
