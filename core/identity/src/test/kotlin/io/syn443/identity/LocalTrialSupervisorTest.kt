package io.syn443.identity

import org.junit.Assert.*
import org.junit.Test
import java.util.ArrayDeque
import java.util.concurrent.Executor

class LocalTrialSupervisorTest {
    private class Serial:Executor {
        val tasks=ArrayDeque<Runnable>()
        override fun execute(command:Runnable){tasks.add(command)}
        fun drain(){var n=0;while(tasks.isNotEmpty()){check(n++<100);tasks.removeFirst().run()}}
    }
    private class Ledger:LocalTrialJournalPort {
        val entries=mutableListOf<LocalTrialEntry>();var rejectConsume=false;var rejectPhase:LocalTrialPhase?=null
        override fun consume(entry:LocalTrialEntry,lowerMs:Long):LocalTrialEntry {
            check(!rejectConsume && entries.none {it.trialId==entry.trialId});entries.add(entry);return entry
        }
        override fun update(expected:LocalTrialEntry,next:LocalTrialEntry):LocalTrialEntry {
            check(next.phase!=rejectPhase);val index=entries.indexOf(expected);check(index>=0);entries[index]=next;return next
        }
    }
    private class Engine:LocalTrialExecutor {
        var preparations=0;var starts=0;var retires=0;var restores=0;var cancelledRestore=0
        var prepared:((LocalTrialExecutor.Prepared?)->Unit)?=null
        var ready:((Boolean)->Unit)?=null;var exited:(()->Unit)?=null;var restored:((Boolean)->Unit)?=null;var cancelled:(()->Unit)?=null
        var startFence:(()->Boolean)?=null;var restoreFence:(()->Boolean)?=null
        var throwPrepare=false;var throwStart=false;var throwRetire=false;var throwRestore=false
        var throwRestoreStart=false;var throwRestoreCancel=false
        var skipStartGuard=false;var skipRestoreGuard=false
        val handle=object:LocalTrialExecutor.Prepared {
            override fun start(deadlineElapsed:Long,current:()->Boolean,completed:(Boolean)->Unit) {
                check(deadlineElapsed>0);if(!skipStartGuard)check(current());if(throwStart)error("synthetic_start")
                starts++;startFence=current;ready=completed
            }
            override fun retire(completed:()->Unit) {retires++;if(throwRetire)error("synthetic_retire");exited=completed}
        }
        override fun prepare(plan:LocalTrialPlan,completed:(LocalTrialExecutor.Prepared?)->Unit) {
            preparations++;if(throwPrepare)error("synthetic_prepare");prepared=completed
        }
        override fun prepareRestoration(authority:LocalTrialBaselineAuthority):LocalTrialExecutor.Restoration {
            restores++;if(throwRestore)error("synthetic_restore")
            return object:LocalTrialExecutor.Restoration {
                override fun start(current:()->Boolean,completed:(Boolean)->Unit) {
                    if(throwRestoreStart)error("synthetic_restore_start");if(!skipRestoreGuard)check(current());restoreFence=current;restored=completed
                }
                override fun cancel(completed:()->Unit) {
                    cancelledRestore++;if(throwRestoreCancel)error("synthetic_restore_cancel");cancelled=completed
                }
            }
        }
    }
    private class Budget:LocalTrialReservation {
        var held=false;var charges=0;var valid=true;var rejectReserve=false;var rejectRelease=false
        override fun reserve(plan:LocalTrialPlan,context:LocalTrialContext):LocalTrialReservation.Lease {
            check(!held && valid && !rejectReserve);held=true
            return object:LocalTrialReservation.Lease {
                var phase=0
                override fun current()=held && valid
                override fun candidate(beforeDispatch:()->Boolean,ongoing:()->Boolean):Boolean {
                    if(!current() || phase>1 || !(if(phase==0)beforeDispatch() else ongoing()))return false
                    if(phase==0){phase=1;charges++};return ongoing() && current()
                }
                override fun restoration(currentAuthority:()->Boolean):Boolean {
                    if(!current() || phase<1 || !currentAuthority())return false
                    if(phase==1){phase=2;charges++};return currentAuthority() && current()
                }
                override fun release(){check(!rejectRelease);held=false}
            }
        }
    }
    private class F {
        val f=LocalTrialFixture();val plan=f.plan();var current:LocalTrialContext?=f.context();var contextFailure=false
        val serial=Serial();val journal=Ledger();val engine=Engine();val budget=Budget()
        val owner=LocalTrialSupervisor(serial,journal,engine,budget){if(contextFailure)error("synthetic_snapshot");current}
        fun start(){owner.start(plan);serial.drain()}
        fun running(){start();checkNotNull(engine.prepared)(engine.handle);serial.drain();checkNotNull(engine.ready)(true);serial.drain()}
        fun end(reason:LocalTrialEnd){owner.end(plan.trialId,reason);serial.drain()}
        fun exit(){checkNotNull(engine.exited)();serial.drain()}
    }
    @Test fun reservationPrecedesPreparationAndDispatchChargesAreSeparateFromOngoingAuthority() {
        val f=F();f.start();assertTrue(f.budget.held);assertEquals(0,f.budget.charges)
        checkNotNull(f.engine.prepared)(f.engine.handle);f.serial.drain();assertEquals(1,f.budget.charges)
        f.current=f.f.context(readiness=f.f.readiness(slots=1))
        assertFalse(f.plan.canStart(checkNotNull(f.current)))
        assertTrue(checkNotNull(f.engine.startFence)());assertEquals(1,f.budget.charges)
        checkNotNull(f.engine.ready)(true);f.serial.drain();assertEquals(LocalTrialPhase.TESTING,f.owner.view.phase)
        f.end(LocalTrialEnd.COMPLETED);assertTrue(f.budget.held);f.exit()
        assertEquals(2,f.budget.charges);assertTrue(checkNotNull(f.engine.restoreFence)());assertEquals(2,f.budget.charges)
        checkNotNull(f.engine.restored)(true);f.serial.drain();assertTrue(f.owner.view.restored)
        assertFalse(f.budget.held);assertEquals(f.f.state.journal,checkNotNull(f.current).assignment.journal)
    }
    @Test fun reservationDriftAndUnknownReleaseNeverAdmitAnotherOwnedExecution() {
        val denied=F();denied.budget.rejectReserve=true;denied.start()
        assertEquals(0,denied.engine.preparations);assertEquals(1,denied.journal.entries.size)
        val drift=F();drift.start();drift.budget.valid=false
        checkNotNull(drift.engine.prepared)(drift.engine.handle);drift.serial.drain();assertEquals(0,drift.engine.starts)
        drift.exit();assertEquals(0,drift.budget.charges);assertFalse(drift.budget.held)
        val unknown=F();unknown.start();unknown.budget.rejectRelease=true;unknown.end(LocalTrialEnd.STOP)
        checkNotNull(unknown.engine.prepared)(unknown.engine.handle);unknown.serial.drain();unknown.exit()
        assertEquals(LocalTrialEnd.STOP, unknown.owner.view.cause)
        assertFalse(unknown.owner.view.restored)
        assertTrue(unknown.budget.held)
        val next=LocalTrialFixture();unknown.current=next.context();unknown.owner.start(next.plan());unknown.serial.drain()
        assertEquals(1,unknown.engine.preparations);assertEquals(0,unknown.budget.charges)

        val storageFailure = F()
        storageFailure.start()
        storageFailure.budget.rejectRelease = true
        storageFailure.end(LocalTrialEnd.FAILED)
        checkNotNull(storageFailure.engine.prepared)(storageFailure.engine.handle)
        storageFailure.serial.drain()
        storageFailure.exit()
        assertEquals(LocalTrialEnd.STORAGE_FAILED, storageFailure.owner.view.cause)
        assertFalse(storageFailure.owner.view.restored)
        assertTrue(storageFailure.budget.held)
    }
    @Test fun unadmittedExecutorCallbacksCannotClaimNativeStartOrRestoration() {
        val candidate=F();candidate.engine.skipStartGuard=true;candidate.running()
        assertEquals(0,candidate.budget.charges);assertEquals(LocalTrialPhase.DRAINING,candidate.owner.view.phase)
        candidate.exit();assertFalse(candidate.owner.view.restored);assertEquals(0,candidate.engine.restores)
        val restored=F();restored.running();restored.engine.skipRestoreGuard=true
        restored.end(LocalTrialEnd.COMPLETED);restored.exit();checkNotNull(restored.engine.restored)(true);restored.serial.drain()
        assertFalse(restored.owner.view.restored);assertEquals(LocalTrialEnd.RESTORE_FAILED,restored.owner.view.cause)
        assertEquals(1,restored.budget.charges);assertFalse(restored.budget.held)
    }
    @Test fun explicitSuccessRetiresCandidateBeforeOneFreshBaselineRestoreAndNeverPublishes() {
        val f=F();f.running();assertEquals(LocalTrialPhase.TESTING,f.owner.view.phase)
        checkNotNull(f.engine.prepared)(f.engine.handle);checkNotNull(f.engine.ready)(true);f.serial.drain()
        assertEquals(1,f.engine.starts);assertEquals(0,f.engine.retires)
        f.end(LocalTrialEnd.COMPLETED);assertEquals(1,f.engine.retires);assertEquals(0,f.engine.restores)
        assertTrue(f.owner.view.busy);f.exit();assertEquals(1,f.engine.restores);assertTrue(checkNotNull(f.engine.restoreFence)())
        checkNotNull(f.engine.restored)(true);f.serial.drain()
        assertFalse(f.owner.view.busy);assertTrue(f.owner.view.restored);assertEquals(LocalTrialEnd.COMPLETED,f.owner.view.cause)
        assertEquals("committed",f.f.state.journal.phase);assertEquals(1L,f.f.state.journal.maxRevision)
        assertFalse(f.owner.view.toString().contains(f.plan.trialId));assertFalse(f.journal.entries.single().toString().contains(f.plan.trialId))
    }
    @Test fun delayedPreparationRetainsItsSlotAndStopClosesLateHandleWithoutStartOrRestore() {
        val f=F();f.start();f.end(LocalTrialEnd.STOP);f.owner.start(f.plan);f.serial.drain()
        assertTrue(f.owner.view.busy);assertEquals(1,f.engine.preparations);assertEquals(0,f.engine.starts)
        checkNotNull(f.engine.prepared)(f.engine.handle);f.serial.drain();assertEquals(1,f.engine.retires)
        f.exit();assertFalse(f.owner.view.busy);assertEquals(LocalTrialEnd.STOP,f.owner.view.cause)
        assertFalse(f.owner.view.restored);assertEquals(0,f.engine.restores)
        checkNotNull(f.engine.prepared)(null);f.serial.drain();assertEquals(LocalTrialEnd.STOP,f.owner.view.cause)
    }
    @Test fun stopImmediatelyRevokesPendingStartAndRestoreBeforeTheirQueuedCallbacks() {
        val f=F();f.running();f.end(LocalTrialEnd.COMPLETED);f.exit()
        assertTrue(checkNotNull(f.engine.restoreFence)())
        f.owner.end(f.plan.trialId,LocalTrialEnd.STOP)
        assertFalse(checkNotNull(f.engine.restoreFence)());f.owner.start(f.plan);f.serial.drain()
        assertTrue(f.owner.view.busy);assertEquals(1,f.engine.preparations);assertEquals(1,f.engine.cancelledRestore)
        checkNotNull(f.engine.restored)(true);f.serial.drain()
        assertTrue(f.owner.view.busy);checkNotNull(f.engine.cancelled)();f.serial.drain()
        assertEquals(LocalTrialEnd.STOP,f.owner.view.cause);assertFalse(f.owner.view.restored)
        val g=F();g.start();checkNotNull(g.engine.prepared)(g.engine.handle);g.serial.drain()
        g.owner.end(g.plan.trialId,LocalTrialEnd.STOP);assertFalse(checkNotNull(g.engine.startFence)())
        checkNotNull(g.engine.ready)(true);g.serial.drain();g.exit();assertEquals(0,g.engine.restores)
    }
    @Test fun deadlineAndBackgroundUseOrdinaryRestoreAuthorityWithoutRenewingExpiredTrial() {
        for(reason in listOf(LocalTrialEnd.DEADLINE,LocalTrialEnd.OWNER_LOST)) {
            val f=F();f.running();val at=f.plan.trialDeadlineElapsed+1
            f.current=f.f.context(at=at,readiness=f.f.readiness(at,foreground=false),adminUntil=0)
            assertFalse(f.plan.current(checkNotNull(f.current)))
            if(reason==LocalTrialEnd.DEADLINE){f.owner.tick();f.serial.drain()}else f.end(reason)
            f.exit();assertEquals(1,f.engine.restores);checkNotNull(f.engine.restored)(true);f.serial.drain()
            assertTrue(f.owner.view.restored);assertEquals(reason,f.owner.view.cause)
        }
    }
    @Test fun networkPolicyDeviceAndProcessChangesHaveDistinctOwnedOutcomes() {
        val network=F();network.running()
        network.current=network.f.context(readiness=network.f.readiness(network=2,physical=Any(),engine=Any()))
        network.end(LocalTrialEnd.NETWORK_CHANGED);network.exit();assertEquals(1,network.engine.restores)
        checkNotNull(network.engine.restored)(true);network.serial.drain();assertTrue(network.owner.view.restored)
        assertEquals(LocalTrialEnd.NETWORK_CHANGED,network.owner.view.cause)
        for(reason in listOf(LocalTrialEnd.POLICY_CHANGED,LocalTrialEnd.DEVICE_REVOKED,LocalTrialEnd.PROCESS_DIED)) {
            val f=F();f.running();f.end(reason);f.exit();assertEquals(0,f.engine.restores)
            assertEquals(reason,f.owner.view.cause);assertFalse(f.owner.view.restored)
        }
        val offline=F();offline.running();offline.current=offline.f.context(readiness=offline.f.readiness(wifi=false))
        offline.end(LocalTrialEnd.NETWORK_CHANGED);offline.exit();assertEquals(0,offline.engine.restores)
        assertFalse(offline.owner.view.restored)
    }
    @Test fun queuedTerminalSignalsKeepTheStrongestReason() {
        val priorities = listOf(
            LocalTrialEnd.PROCESS_DIED to LocalTrialEnd.COMPLETED,
            LocalTrialEnd.POLICY_CHANGED to LocalTrialEnd.PROCESS_DIED,
            LocalTrialEnd.DEVICE_REVOKED to LocalTrialEnd.POLICY_CHANGED,
            LocalTrialEnd.STOP to LocalTrialEnd.DEVICE_REVOKED,
        )
        for ((stronger, weaker) in priorities) {
            for (order in listOf(listOf(stronger, weaker), listOf(weaker, stronger))) {
                val fixture = F()
                fixture.running()
                order.forEach { reason -> fixture.owner.end(fixture.plan.trialId, reason) }
                assertFalse(checkNotNull(fixture.engine.startFence)())
                fixture.serial.drain()
                assertTrue(fixture.owner.view.busy)
                assertEquals(1, fixture.engine.retires)
                fixture.exit()
                assertEquals(stronger, fixture.owner.view.cause)
                assertFalse(fixture.owner.view.restored)
                assertEquals(0, fixture.engine.restores)
            }
        }
    }

    @Test fun frozenCleanupAndLateCallbacksNeverFreeOrClearAnotherOwnedOperation() {
        val f=F();f.running();val oldPreparation=checkNotNull(f.engine.prepared);f.end(LocalTrialEnd.FAILED)
        f.current=f.f.context(at=f.plan.restoreDeadlineElapsed+1)
        f.owner.tick();f.owner.start(f.plan);f.serial.drain();assertTrue(f.owner.view.busy)
        assertEquals(0,f.engine.restores);assertEquals(1,f.engine.preparations)
        f.exit();assertFalse(f.owner.view.restored);assertFalse(f.owner.view.busy)
        val next=LocalTrialFixture();val nextPlan=next.plan();f.current=next.context()
        f.owner.start(nextPlan);f.serial.drain();assertTrue(f.owner.view.busy)
        var orphanClosed=false
        oldPreparation(object:LocalTrialExecutor.Prepared {
            override fun start(deadlineElapsed:Long,current:()->Boolean,completed:(Boolean)->Unit){fail("stale start")}
            override fun retire(completed:()->Unit){orphanClosed=true;completed()}
        });f.serial.drain();assertTrue(orphanClosed)
        checkNotNull(f.engine.ready)(true);f.serial.drain();assertEquals(LocalTrialPhase.PREPARING,f.owner.view.phase)
        f.owner.end(f.plan.trialId,LocalTrialEnd.STOP);f.serial.drain();assertEquals(LocalTrialPhase.PREPARING,f.owner.view.phase)
    }
    @Test fun storageAndExecutorFailuresNeverCreateAnUnrecordedNativeStartOrFalseRestore() {
        val denied=F();denied.journal.rejectConsume=true;denied.start();assertEquals(0,denied.engine.preparations)
        assertEquals(LocalTrialEnd.STORAGE_FAILED,denied.owner.view.cause)
        val initial=F();initial.journal.rejectPhase=LocalTrialPhase.PREPARING;initial.start();assertEquals(0,initial.engine.preparations)
        val prepare=F();prepare.engine.throwPrepare=true;prepare.start();assertFalse(prepare.owner.view.busy)
        val empty=F();empty.start();checkNotNull(empty.engine.prepared)(null);empty.serial.drain();assertFalse(empty.owner.view.busy)
        val start=F();start.engine.throwStart=true;start.start();checkNotNull(start.engine.prepared)(start.engine.handle);start.serial.drain()
        assertEquals(1,start.engine.retires);start.exit();checkNotNull(start.engine.restored)(false);start.serial.drain();assertFalse(start.owner.view.restored)
        val restore=F();restore.engine.throwRestore=true;restore.running();restore.end(LocalTrialEnd.COMPLETED);restore.exit()
        assertEquals(LocalTrialEnd.RESTORE_FAILED,restore.owner.view.cause)
        assertFalse(restore.owner.view.restored)
        val frozen=F();frozen.engine.throwRetire=true;frozen.running();frozen.end(LocalTrialEnd.FAILED);assertTrue(frozen.owner.view.busy)
        assertEquals(0,frozen.engine.restores)
        val spent=F();spent.start();spent.current=spent.f.context(readiness=spent.f.readiness(slots=1))
        checkNotNull(spent.engine.prepared)(spent.engine.handle);spent.serial.drain();assertEquals(0,spent.engine.starts)
        spent.exit();assertFalse(spent.owner.view.restored)
        val stale=F();stale.contextFailure=true;stale.start();assertEquals(0,stale.engine.preparations)
        val missing=F();missing.current=null;missing.start();assertEquals(0,missing.engine.preparations)
        val startRecord=F();startRecord.start();startRecord.journal.rejectPhase=LocalTrialPhase.STARTING
        checkNotNull(startRecord.engine.prepared)(startRecord.engine.handle);startRecord.serial.drain();startRecord.exit()
        assertEquals(0,startRecord.engine.starts);assertEquals(0,startRecord.engine.restores)
        val restoreStart=F();restoreStart.engine.throwRestoreStart=true;restoreStart.running();restoreStart.end(LocalTrialEnd.FAILED);restoreStart.exit()
        assertTrue(restoreStart.owner.view.busy);checkNotNull(restoreStart.engine.cancelled)();restoreStart.serial.drain()
        assertFalse(restoreStart.owner.view.restored)
        val cancel=F();cancel.running();cancel.end(LocalTrialEnd.COMPLETED);cancel.exit();cancel.engine.throwRestoreCancel=true
        cancel.end(LocalTrialEnd.STOP);assertTrue(cancel.owner.view.busy);assertFalse(checkNotNull(cancel.engine.restoreFence)())
        cancel.current=null;cancel.owner.tick();cancel.serial.drain();assertTrue(cancel.owner.view.busy)
        assertThrows(IllegalArgumentException::class.java){cancel.owner.end(cancel.plan.trialId,LocalTrialEnd.STORAGE_FAILED)}
    }
}
