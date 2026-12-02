package io.syn443.identity

import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.atomic.AtomicLong

enum class LocalTrialPhase { CONSUMED, PREPARING, STARTING, TESTING, DRAINING, RESTORING, FINISHED }
enum class LocalTrialEnd { COMPLETED, FAILED, STOP, OWNER_LOST, NETWORK_CHANGED, POLICY_CHANGED,
    DEVICE_REVOKED, PROCESS_DIED, DEADLINE, AUTHORITY_LOST, RESTORE_FAILED, STORAGE_FAILED }

/** Metadata, not authority or retained executable configuration. */
data class LocalTrialEntry(val trialId:String,val trialHash:String,val permitHash:String,
    val authority:String,val device:String,val keyThumbprint:String,val trialUntilMs:Long,val restoreUntilMs:Long,
    val boot:Int,val issuedElapsed:Long,val revision:Long=1,val phase:LocalTrialPhase=LocalTrialPhase.CONSUMED,
    val cause:LocalTrialEnd?=null,val restored:Boolean=false) {
    override fun toString()="LocalTrialEntry([redacted])"
    companion object {
        fun from(plan:LocalTrialPlan)=LocalTrialEntry(plan.trialId,plan.trialHash,plan.permitHash,plan.authority,
            plan.device,plan.keyThumbprint,plan.trial.trialUntilMs,plan.trial.restoreUntilMs,plan.boot,plan.issuedElapsed)
    }
}

/** The sole controller worker owns this port. consume must commit the spent
 * trial ID before returning; a failed/unknown write cannot admit an executor. */
interface LocalTrialJournalPort {
    fun consume(entry:LocalTrialEntry,lowerMs:Long):LocalTrialEntry
    fun update(expected:LocalTrialEntry,next:LocalTrialEntry):LocalTrialEntry
}

/** No transport, configuration string or arbitrary command dispatch. A future
 * implementation must own cleanup, invoke final dispatch guards on the owning
 * worker outside engine/Binder locks, obey the native deadline, and cancel
 * restoration without reviving a stopped VPN. */
interface LocalTrialExecutor {
    interface Prepared {
        fun start(deadlineElapsed:Long,current:()->Boolean,completed:(Boolean)->Unit)
        fun retire(completed:()->Unit)
    }
    interface Restoration {
        fun start(current:()->Boolean,completed:(Boolean)->Unit)
        /** Complete only once all untransferred ownership has actually exited. */
        fun cancel(completed:()->Unit)
    }
    /** Preparation must not retire the baseline or dispatch a replacement.
     * A synchronous exception is allowed only before any resource/effect;
     * otherwise completion must return the owned Prepared, even after cancel. */
    fun prepare(plan:LocalTrialPlan,completed:(Prepared?)->Unit)
    /** Effect-free factory. Ownership is installed before start is scheduled. */
    fun prepareRestoration(authority:LocalTrialBaselineAuthority):Restoration
}

/** Standalone serial component, intentionally uninstalled. No thread, timer or
 * scope is created here. The injected FIFO serial worker owns all state/IO;
 * the future host must pump tick and enforce native timeout independently. */
class LocalTrialSupervisor(private val serial:Executor,private val journal:LocalTrialJournalPort,
    private val executor:LocalTrialExecutor,private val reservation:LocalTrialReservation,
    private val context:()->LocalTrialContext?) {
    data class View(val phase:LocalTrialPhase?,val cause:LocalTrialEnd?,val restored:Boolean,val busy:Boolean) {
        override fun toString()="LocalTrialView(phase=$phase, cause=$cause, restored=$restored, busy=$busy)"
    }
    private class Run(val plan:LocalTrialPlan,var entry:LocalTrialEntry) {
        val revoked=AtomicBoolean()
        val requested=AtomicReference<LocalTrialEnd?>()
        val invalidation=AtomicLong()
        var preparing=false;var preparationSeen=false;var retiring=false;var restoring=false;var cancellingRestore=false
        val dispatched=AtomicBoolean()
        val restoreDispatched=AtomicBoolean()
        var budget:LocalTrialReservation.Lease?=null
        var handle:LocalTrialExecutor.Prepared?=null
        @Volatile var restoreAuthority:LocalTrialBaselineAuthority?=null
        var restoreWork:LocalTrialExecutor.Restoration?=null
        var cause:LocalTrialEnd?=null
    }
    @Volatile private var owner:Run?=null
    @Volatile var view=View(null,null,false,false)
        private set
    private fun publish(r:Run)=run {view=View(r.entry.phase,r.cause,r.entry.restored,true)}
    private fun snapshot()=runCatching {context()}.getOrNull()
    private fun current(r:Run)=owner===r && !r.revoked.get() &&
        runCatching {r.budget?.current()==true}.getOrDefault(false) && snapshot()?.let(r.plan::current)==true
    private fun canStart(r:Run)=current(r) && snapshot()?.let(r.plan::canStart)==true
    private fun record(r:Run,phase:LocalTrialPhase,restored:Boolean=false):Boolean=try {
        r.entry=journal.update(r.entry,r.entry.copy(revision=Math.addExact(r.entry.revision,1),phase=phase,
            cause=r.cause,restored=restored));publish(r);true
    } catch(_:Exception) {r.cause=LocalTrialEnd.STORAGE_FAILED;r.revoked.set(true);publish(r);false}

    fun start(plan:LocalTrialPlan) {serial.execute {
        if(owner!=null)return@execute
        val c=snapshot()?.takeIf(plan::canStart) ?:return@execute
        val r=Run(plan,LocalTrialEntry.from(plan));owner=r;publish(r)
        try {r.entry=journal.consume(r.entry,checkNotNull(c.assignment.time).window(c.boot,c.elapsed).lowerMs)}
        catch(_:Exception) {r.cause=LocalTrialEnd.STORAGE_FAILED;finish(r,false);return@execute}
        try {r.budget=reservation.reserve(plan,c)}
        catch(_:Exception) {r.cause=LocalTrialEnd.STORAGE_FAILED;finish(r,false);return@execute}
        if(!canStart(r) || !record(r,LocalTrialPhase.PREPARING)) {r.cause=r.cause?:LocalTrialEnd.AUTHORITY_LOST;finish(r,false);return@execute}
        r.preparing=true
        try {executor.prepare(plan) {handle->serial.execute {prepared(r,handle)}}}
        catch(_:Exception) {r.preparing=false;r.cause=LocalTrialEnd.FAILED;drain(r)}
    }}

    private fun prepared(r:Run,handle:LocalTrialExecutor.Prepared?) {
        if(owner!==r || r.preparationSeen) {
            if(handle!=null && handle!==r.handle)runCatching {handle.retire {}}
            return
        }
        r.preparationSeen=true;r.preparing=false;r.handle=handle
        if(handle==null) {r.cause=r.cause?:LocalTrialEnd.FAILED;drain(r);return}
        if(!canStart(r) || !record(r,LocalTrialPhase.STARTING)) {
            r.cause=r.requested.get()?:r.cause?:LocalTrialEnd.AUTHORITY_LOST;drain(r);return
        }
        try {handle.start(r.plan.trialDeadlineElapsed,{
            runCatching {checkNotNull(r.budget).candidate({canStart(r)},{current(r)})}
                .getOrDefault(false).also {if(it)r.dispatched.set(true)}
        }) {ready->serial.execute {
            if(owner!==r || r.handle!==handle || r.retiring || r.restoring || r.entry.phase!=LocalTrialPhase.STARTING)return@execute
            if(!ready || !r.dispatched.get() || !current(r)) {r.cause=r.requested.get()?:r.cause?:LocalTrialEnd.FAILED;drain(r)}
            else if(!record(r,LocalTrialPhase.TESTING))drain(r)
        }}} catch(_:Exception) {r.cause=LocalTrialEnd.FAILED;drain(r)}
    }

    /** STOP/POLICY/DEVICE/PROCESS are never converted into a baseline restart.
     * Revoke the dispatch capability immediately, before queued cleanup. */
    fun end(trialId:String,cause:LocalTrialEnd) {
        require(cause !in setOf(LocalTrialEnd.STORAGE_FAILED,LocalTrialEnd.RESTORE_FAILED))
        val r=owner?.takeIf {it.plan.trialId==trialId} ?:return
        r.requested.updateAndGet {previous->if(previous==null || priority(cause)>=priority(previous))cause else previous}
        r.invalidation.incrementAndGet()
        r.revoked.set(true)
        r.restoreAuthority?.revoke()
        serial.execute {
            if(owner!==r)return@execute
            // A later Stop/revocation overrides a queued successful completion.
            r.cause=r.requested.get()?:cause
            if(r.restoring)cancelRestore(r) else drain(r)
        }
    }

    fun tick() {serial.execute {
        val r=owner ?:return@execute
        if(r.retiring || r.restoring) {
            val c=snapshot()
            if(c==null || c.elapsed>=r.plan.restoreDeadlineElapsed) {
                r.restoreAuthority?.revoke()
                // Keep the slot until actual outstanding cleanup completes.
                if(r.cause !in NO_RESTORE)r.cause=LocalTrialEnd.DEADLINE
                if(r.restoring)cancelRestore(r)
                publish(r)
            }
        } else if(!current(r)) {
            r.revoked.set(true)
            r.cause=r.requested.get()?:if(snapshot()?.elapsed?.let {it>=r.plan.trialDeadlineElapsed}==true)LocalTrialEnd.DEADLINE else LocalTrialEnd.AUTHORITY_LOST
            drain(r)
        }
    }}

    private fun drain(r:Run) {
        if(owner!==r || r.retiring || r.restoring)return
        r.cause=r.requested.get()?:r.cause?:LocalTrialEnd.FAILED
        r.revoked.set(true)
        if(r.preparing)return // Late preparation still owns the busy slot.
        val handle=r.handle
        if(handle==null) {restore(r);return}
        r.retiring=true;record(r,LocalTrialPhase.DRAINING)
        try {handle.retire {serial.execute {
            if(owner!==r || !r.retiring)return@execute
            r.retiring=false;r.handle=null;restore(r)
        }}} catch(_:Exception) {
            // Unknown native ownership must not free the slot or start baseline.
            r.cause=LocalTrialEnd.FAILED;publish(r)
        }
    }

    private fun restore(r:Run) {
        if(owner!==r)return
        r.cause=r.requested.get()?:r.cause
        if(!r.dispatched.get() || r.cause in NO_RESTORE || r.cause==LocalTrialEnd.STORAGE_FAILED) {finish(r,false);return}
        val authority=snapshot()?.let(r.plan::authorizeBaseline)
        if(authority==null) {r.cause=r.cause?:LocalTrialEnd.AUTHORITY_LOST;finish(r,false);return}
        r.restoreAuthority=authority
        if(!record(r,LocalTrialPhase.RESTORING)) {finish(r,false);return}
        r.restoring=true
        val restoreFence=r.invalidation.get()
        try {
            val work=executor.prepareRestoration(authority)
            r.restoreWork=work
            work.start({runCatching {checkNotNull(r.budget).restoration {
                owner===r && restoreFence>=0 && r.invalidation.get()==restoreFence &&
                    snapshot()?.let(authority::current)==true
            }}.getOrDefault(false).also {if(it)r.restoreDispatched.set(true)}}) {restored->serial.execute {
                if(owner!==r || !r.restoring || r.cancellingRestore)return@execute
                r.restoring=false
                r.cause=r.requested.get()?:r.cause
                val valid=restored && r.restoreDispatched.get() && r.cause !in NO_RESTORE && r.invalidation.get()==restoreFence &&
                    runCatching {r.budget?.current()==true}.getOrDefault(false) &&
                    snapshot()?.let(authority::current)==true
                authority.revoke()
                if(!valid && r.cause !in NO_RESTORE)r.cause=LocalTrialEnd.RESTORE_FAILED
                finish(r,valid)
            }}
        } catch(_:Exception) {
            r.cause=LocalTrialEnd.RESTORE_FAILED;authority.revoke()
            if(r.restoreWork!=null)cancelRestore(r) else {r.restoring=false;finish(r,false)}
        }
    }

    private fun cancelRestore(r:Run) {
        if(owner!==r || !r.restoring || r.cancellingRestore)return
        val work=r.restoreWork ?:return
        r.cancellingRestore=true;r.restoreAuthority?.revoke()
        try {work.cancel {serial.execute {
            if(owner!==r || !r.restoring || !r.cancellingRestore)return@execute
            r.restoring=false;finish(r,false)
        }}}catch(_:Exception) {r.cause=LocalTrialEnd.RESTORE_FAILED;publish(r)}
    }

    private fun finish(r:Run,restored:Boolean) {
        if(owner!==r)return
        val released = runCatching { r.budget?.release(); true }.getOrDefault(false)
        val requested = r.requested.get()
        r.cause = when {
            requested in NO_RESTORE -> requested
            !released -> LocalTrialEnd.STORAGE_FAILED
            r.cause == LocalTrialEnd.RESTORE_FAILED || r.cause == LocalTrialEnd.STORAGE_FAILED -> r.cause
            else -> requested ?: r.cause ?: LocalTrialEnd.FAILED
        }
        val confirmed = restored && r.cause !in NO_RESTORE &&
            r.cause != LocalTrialEnd.RESTORE_FAILED && r.cause != LocalTrialEnd.STORAGE_FAILED
        val saved = record(r, LocalTrialPhase.FINISHED, confirmed)
        view = View(LocalTrialPhase.FINISHED, r.cause, confirmed && saved, false)
        owner=null
    }
    companion object {
        private val NO_RESTORE=setOf(LocalTrialEnd.STOP,LocalTrialEnd.POLICY_CHANGED,LocalTrialEnd.DEVICE_REVOKED,LocalTrialEnd.PROCESS_DIED)
        private fun priority(reason:LocalTrialEnd)=when(reason) {
            LocalTrialEnd.STOP->4
            LocalTrialEnd.DEVICE_REVOKED->3
            LocalTrialEnd.POLICY_CHANGED->2
            LocalTrialEnd.PROCESS_DIED->1
            else->0
        }
    }
}
