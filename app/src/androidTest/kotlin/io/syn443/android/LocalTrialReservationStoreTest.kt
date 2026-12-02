package io.syn443.android

import android.app.Application
import android.content.Context
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.vpn.LocalTrialReservationStore
import io.syn443.android.vpn.StateStore
import io.syn443.identity.LocalTrialReservation
import io.syn443.recovery.Checkpoint
import io.syn443.recovery.Recovery
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/** Actual StateStore/AtomicFile budget tests, not signed trial admission tests.
 * Reflection enters the private already-validated numeric storage operation;
 * no test admission factory or storage override is added to production code.
 */
class LocalTrialReservationStoreTest {
    private val context=InstrumentationRegistry.getInstrumentation().targetContext
    private class IsolatedApplication(private val parent:Context,private val directory:File):Application() {
        init {attachBaseContext(parent)}
        override fun getNoBackupFilesDir()=directory
        // RuntimePolicies construction keeps its existing process singleton on
        // the real app context; these tests never read or mutate that policy.
        override fun getApplicationContext():Context=parent.applicationContext
    }
    private class Fixture(val store:StateStore,val directory:File) {
        var now=LocalTrialReservationStore.Clock(3,50_000,1_000_000)
        var exited=true
        val adapter=adapter("process-one")
        fun adapter(process:String)=LocalTrialReservationStore(store,process,{now},{exited})
        fun seed(starts:List<Long> = listOf(999_000)):Checkpoint {
            val cp=Checkpoint(true,7,heavyWallMs=starts)
            store.update {store.put(it,cp);it.put("baselineMarker","synthetic-original").put("engineActive",true)}
            return cp
        }
        fun reserve(owner:LocalTrialReservationStore=adapter,generation:Long=7):LocalTrialReservation.Lease {
            val method=LocalTrialReservationStore::class.java.getDeclaredMethod("reserveCaptured",java.lang.Long.TYPE,
                java.lang.Integer.TYPE,java.lang.Long.TYPE,java.lang.Long.TYPE).apply {isAccessible=true}
            return method.invoke(owner,generation,now.boot,now.elapsed,now.elapsed+180_000) as LocalTrialReservation.Lease
        }
        fun advance(delta:Long){now=now.copy(elapsed=now.elapsed+delta,wall=now.wall+delta)}
    }
    private fun fixture(block:(Fixture)->Unit) {
        val directory=File(context.noBackupFilesDir,"trial-budget-test-"+UUID.randomUUID())
        check(directory.canonicalFile.parentFile==context.noBackupFilesDir.canonicalFile);check(directory.mkdir())
        val worker=Executors.newSingleThreadExecutor()
        try {
            worker.submit {
                val constructor=StateStore::class.java.getDeclaredConstructor(Application::class.java).apply {isAccessible=true}
                block(Fixture(constructor.newInstance(IsolatedApplication(context,directory)),directory))
            }.get(30,TimeUnit.SECONDS)
        }finally {
            worker.shutdownNow();check(worker.awaitTermination(5,TimeUnit.SECONDS))
            check(directory.canonicalFile.parentFile==context.noBackupFilesDir.canonicalFile)
            directory.deleteRecursively()
        }
    }
    private fun invalid(block:()->Unit) {
        val error=runCatching(block).exceptionOrNull()
        assertNotNull(error);assertFalse(error is AssertionError)
    }
    @Test fun reservationAndUnusedReleaseDoNotChargeHistoryOrCreateOrdinaryState()=fixture {f->
        assertFalse(File(f.directory,"vpn-intent.json").exists())
        assertFalse(f.adapter.abandonInterrupted());assertFalse(File(f.directory,"vpn-intent.json").exists())
        val cp=f.seed();val before=f.store.read().toString();val ticket=f.reserve()
        assertEquals(cp,f.store.checkpoint());assertTrue(ticket.current());invalid {f.reserve()}
        ticket.release();ticket.release();assertEquals(before,f.store.read().toString())
        assertFalse(ticket.current());assertFalse(ticket.candidate({true},{true}))
    }
    @Test fun eachOwnedCandidateAndRestorationDispatchChargesExactlyOnce()=fixture {f->
        val initial=f.seed();val ticket=f.reserve()
        assertFalse(ticket.restoration {true});assertFalse(ticket.candidate({false},{true}))
        assertEquals(initial,f.store.checkpoint())
        assertTrue(ticket.candidate({true},{true}));val first=f.store.checkpoint()
        assertEquals(initial.heavyWallMs+f.now.wall,first.heavyWallMs)
        assertTrue(ticket.candidate({false},{true}));assertEquals(first,f.store.checkpoint())
        f.advance(10_000);assertTrue(ticket.restoration {true});val second=f.store.checkpoint()
        assertEquals(first.heavyWallMs+f.now.wall,second.heavyWallMs)
        assertTrue(ticket.restoration {true});assertEquals(second,f.store.checkpoint())
        assertFalse(ticket.candidate({true},{true}));ticket.release();assertEquals(second,f.store.checkpoint())
        assertEquals("synthetic-original",f.store.read().getString("baselineMarker"))
        assertTrue(f.store.read().getBoolean("engineActive"))
    }
    @Test fun outsideOrdinaryChargesInvalidateTrialWithoutOverspendOrRefund()=fixture {f->
        f.seed();val ticket=f.reserve()
        val ordinary=f.store.adjustCheckpoint {Recovery.heavyAdmission(it,f.now.wall).first}
        assertEquals(2,ordinary.heavyWallMs.size);assertFalse(ticket.current())
        assertFalse(ticket.candidate({true},{true}));assertFalse(ticket.restoration {true})
        assertEquals(ordinary,f.store.checkpoint());ticket.release();assertEquals(ordinary,f.store.checkpoint())
        invalid {f.reserve()};assertFalse(f.store.read().has(LocalTrialReservationStore.KEY))
    }
    @Test fun processAndBootAbandonRequireOwnerExitAndKeepPreviouslyChargedStarts() {
      fixture {f->
        f.seed();val ticket=f.reserve();assertTrue(ticket.candidate({true},{true}))
        val charged=f.store.checkpoint();val next=f.adapter("process-two")
        f.exited=false;assertFalse(next.abandonInterrupted());assertTrue(f.store.read().has(LocalTrialReservationStore.KEY))
        f.exited=true;assertTrue(next.abandonInterrupted());assertFalse(next.abandonInterrupted())
        assertEquals(charged,f.store.checkpoint());assertFalse(ticket.current());assertFalse(ticket.restoration {true})
        invalid {f.reserve(next)}
      }
      fixture {f->
        // Separate disposable state: an unspent owner is dropped on boot change.
        val initial=f.seed();val unspent=f.reserve();f.now=f.now.copy(boot=4)
        assertFalse(unspent.current());assertTrue(f.adapter.abandonInterrupted());assertEquals(initial,f.store.checkpoint())
      }
    }
    @Test fun stopDeadlinesClockChangesAndMalformedHoldsNeverMintStartAuthority() {
        val changes:List<(Fixture)->Unit> = listOf(
            {f->f.store.adjustCheckpoint {Recovery.command(it,false)}},
            {f->f.now=f.now.copy(elapsed=f.now.elapsed+180_000,wall=f.now.wall+180_000)},
            {f->f.now=f.now.copy(elapsed=f.now.elapsed-1)},
            {f->f.now=f.now.copy(wall=f.now.wall-1)},
            {f->f.now=f.now.copy(wall=f.now.wall+600_000)},
            {f->f.store.update {it.getJSONObject(LocalTrialReservationStore.KEY).put("phase",3)}},
            {f->f.store.update {it.getJSONObject(LocalTrialReservationStore.KEY).getJSONObject("expected").put("attempt",4_294_967_296L)}},
            {f->f.store.update {it.getJSONObject(LocalTrialReservationStore.KEY).put("extra",true)}},
        )
        for(change in changes)fixture {f->
            f.seed();val ticket=f.reserve();change(f);val history=f.store.checkpoint().heavyWallMs
            assertFalse(ticket.current());assertFalse(ticket.candidate({true},{true}));assertFalse(ticket.restoration {true})
            assertEquals(history,f.store.checkpoint().heavyWallMs)
        }
    }
    @Test fun simultaneousReservationsHaveOneWinnerAndStaleReleaseCannotClearNewOwner()=fixture {f->
        val initial=f.seed();val start=CountDownLatch(1);val pool=Executors.newFixedThreadPool(2)
        val results=try {
            val tasks=(0..1).map {pool.submit<LocalTrialReservation.Lease?> {check(start.await(5,TimeUnit.SECONDS));runCatching {f.reserve()}.getOrNull()}}
            start.countDown();tasks.map {it.get(10,TimeUnit.SECONDS)}
        }finally {pool.shutdownNow();check(pool.awaitTermination(5,TimeUnit.SECONDS))}
        val first=results.filterNotNull().single();assertEquals(initial,f.store.checkpoint())
        first.release();val second=f.reserve();first.release();assertTrue(second.current());second.release()
        val before=f.store.read().toString()
        InstrumentationRegistry.getInstrumentation().runOnMainSync {invalid {f.reserve()}}
        assertEquals(before,f.store.read().toString())
    }
}
