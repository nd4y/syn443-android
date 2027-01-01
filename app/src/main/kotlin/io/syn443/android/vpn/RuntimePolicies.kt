package io.syn443.android.vpn

import io.syn443.android.support.EffectiveConfig

import android.content.Context
import android.os.SystemClock
import android.provider.Settings
import io.syn443.policy.Journal
import io.syn443.policy.Verified
import org.json.JSONObject

/** Both public coordinates come from the same still-authorized committed envelope. */
internal fun Verified?.lastGoodPair(): JSONObject? = this?.payload?.takeIf { it.operation == "configure" }?.let {
    JSONObject().put("configRevision", it.revision).put("algorithmRevision", it.algorithmRevision)
}

/** The legacy operator journal and enrolled journal are exclusive authorities, never mirrors. */
internal class RuntimePolicies(private val context:Context,
    private val controller:()->LoginController={LoginController.get(context)}) {
    internal data class Snapshot(val managed:Boolean,val enrolled:Boolean,val journal:Journal,
        val applyDeadlineElapsed:Long=0,val binding:PolicyBinding?=null,
        val legacy:PolicyDisk?=null,val ticket:AssignedPolicyRuntime.Ticket?=null) {
        override fun toString()="RuntimePolicySnapshot([redacted])"
    }
    private val legacy=ManagedPolicyStore.get(context)
    private val login get()=controller()
    fun managed()=login.ownsPolicy() || legacy.managed()
    fun read():Snapshot {
        if(!login.ownsPolicy()) {
            val d=legacy.read()
            return Snapshot(d.binding!=null,false,d.journal,d.applyDeadlineElapsed,d.binding,d)
        }
        return runCatching {login.assignedRead {s->
            val view=login.assignedRuntime.read(s)
            Snapshot(true,true,view.state.journal,view.state.applyDeadlineElapsed,ticket=login.assignedRuntime.ticket(s))
        }}.getOrElse {Snapshot(true,true,Journal(phase="blocked",reason="assigned_policy_unavailable"))}
    }
    fun awaitingInitialPermit(): Boolean {
        val state = read()
        return state.enrolled && state.journal.phase == "prepared" && state.journal.active == null &&
            allowed(state.journal.candidate, state) != null
    }

    fun config(original:()->String?):String? = if(login.ownsPolicy())login.assignedRead {login.assignedRuntime.config(it)} else legacy.config(original())
    fun internetChecks(hash:String,synthetic:Boolean=false):List<io.syn443.policy.Check> {
        val d=read()
        // Only the legacy operator path may measure an unsigned first baseline.
        val baseline=!d.enrolled && d.journal.phase=="prepared" && d.journal.active==null
        // Release retains the old envelope for revision history but drops its binding.
        if(!d.managed || baseline)return io.syn443.policy.Policy.internetChecks(false,null,hash,synthetic)
        val raw=if(d.journal.phase=="applying")d.journal.candidate else d.journal.active
        return io.syn443.policy.Policy.internetChecks(true,allowed(raw,d),hash,synthetic)
    }
    fun leaseDeadline(hash:String):Long = if(login.ownsPolicy())login.assignedRead {login.assignedRuntime.leaseDeadline(it,hash)} else legacy.leaseDeadline(hash)
    /** Capture before the existing owned health request, never from its later result.
     * The ticket includes the exact envelope receipt even across same-content renewals. */
    fun pendingActivationReport(hash:String):AssignedPolicyRuntime.Ticket? = runCatching {
        login.pendingActivationReport(hash)
    }.getOrNull()
    fun confirmActive(ticket:AssignedPolicyRuntime.Ticket,hash:String,canCommit:()->Boolean):Boolean = runCatching {
        if(pendingActivationReport(hash)!=ticket)return@runCatching false
        login.confirmActiveAssignment(ticket,hash,canCommit)
    }.getOrDefault(false)
    fun render(raw: String?, root: java.io.File, routes: (NetBirdWifiRoutes?) -> Unit,
               launched: (OverlayRuntimeMaterial.Stamp) -> Unit, held: () -> Unit = {},
               observe: (EffectiveConfig) -> Unit): String {
        if (!login.ownsPolicy()) return EngineConfig.renderObserved(raw, root, routes, observe)
        val config = checkNotNull(raw)
        val state = read()
        val envelope = if (state.journal.phase == "applying") state.journal.candidate else state.journal.active
        val binding = adaptiveBinding(envelope, state)
        val plan = binding?.restrictedNetBird
        if (plan != null) {
            check(binding.contentHash == io.syn443.policy.Policy.hash(config) && plan.directReturnIPv4 != null)
        }
        val result = login.renderAssigned(config, root, routes, observe, launched, plan)
        if (plan != null) {
            // The same execution permit and enrolled account must still own
            // this held launch. No raw configuration can choose this branch.
            if (adaptiveBinding(envelope, state) !== binding) throw OverlayLaunchPending()
            held()
        }
        return result
    }
    fun overlayHasSetup(hash:String)=login.ownsPolicy() && login.overlayHasSetup(hash)
    fun overlayLaunchMode(hash:String)=if(login.ownsPolicy())login.overlayLaunchMode(hash) else ""
    fun overlayNeedsRotation(hash:String)=login.ownsPolicy() && login.overlayNeedsRotation(hash)
    fun allowed(raw:String?,d:Snapshot=read()):Verified? {
        if(!d.enrolled)return if(login.ownsPolicy())null else legacy.allowed(raw,checkNotNull(d.legacy))
        return runCatching {login.assignedRead {s->
            require(login.assignedRuntime.ticket(s)==d.ticket)
            require(login.assignedRuntime.read(s).state.journal==d.journal)
            login.assignedRuntime.allowed(s,raw)
        }}.getOrNull()
    }
    /** No parsing, hashing, key access or disk on the VPN handler. The worker
     * prepared this metadata; current parent permission/time checks still run. */
    fun adaptiveBinding(raw:String?,d:Snapshot=read()):AdaptivePolicyBinding? {
        if(!d.enrolled || raw==null || raw!=(if(d.journal.phase=="applying")d.journal.candidate else d.journal.active))return null
        return runCatching {login.assignedRead {s->
            require(login.assignedRuntime.ticket(s)==d.ticket)
            require(login.assignedRuntime.read(s).state.journal==d.journal)
            login.assignedRuntime.adaptiveBinding(s,raw,checkNotNull(d.ticket))
        }}.getOrNull()
    }
    fun failoverMeasurementBinding(raw: String, d: Snapshot): FailoverMeasurementBinding? {
        if (!d.enrolled || d.journal.phase != "committed" || raw != d.journal.active) return null
        return runCatching { login.assignedRead { s ->
            require(login.assignedRuntime.ticket(s) == d.ticket)
            require(login.assignedRuntime.read(s).state.journal == d.journal)
            login.assignedRuntime.failoverMeasurementBinding(s, raw, checkNotNull(d.ticket))
        } }.getOrNull()
    }
    fun now(d:Snapshot):Long {
        if(!d.enrolled)return legacy.now(checkNotNull(d.legacy))
        return login.assignedRead {s->require(login.assignedRuntime.ticket(s)==d.ticket)
        checkNotNull(login.assignedRuntime.read(s).state.time).window(
            Settings.Global.getInt(context.contentResolver,Settings.Global.BOOT_COUNT,-1),SystemClock.elapsedRealtime()).upperMs
        }
    }
    fun begin(values:List<Boolean>):Boolean = runCatching {
        val d=read()
        if(d.enrolled)login.beginAssignment(checkNotNull(d.ticket),values) else {legacy.begin(values);true}
    }.getOrDefault(false)
    fun finish(values:List<Boolean>,started:Boolean,canCommit:()->Boolean={true}):Boolean = runCatching {
        val d=read()
        if(d.enrolled)login.finishAssignment(checkNotNull(d.ticket),values,started,canCommit) else {require(canCommit());legacy.finish(values,started);true}
    }.getOrDefault(false)
    fun rollback(reason:String):Boolean = runCatching {
        val d=read();if(d.journal.phase!="applying")return@runCatching false
        if(d.enrolled)login.abortAssignment(checkNotNull(d.ticket),
            if(reason=="native_configuration_rejected")"native_activation_failed" else reason)
        else {legacy.rollback(reason);true}
    }.getOrDefault(false)
    fun discardPrepared(reason:String) {if(!login.ownsPolicy())legacy.discardPrepared(reason)}
    fun recover() {if(!login.ownsPolicy())legacy.recover()}
    fun admitFetch(force:Boolean)=!login.ownsPolicy() && legacy.admitFetch(force)
    fun deliveryConnection(network:android.net.Network,binding:PolicyBinding)=legacy.deliveryConnection(network,binding)
    fun received(raw:String,time:Long,original:String?) {require(!login.ownsPolicy());legacy.received(raw,time,original)}
    fun refreshAssigned(
        force: Boolean, networkHandle: Long? = null, vpnGeneration: Long? = null,
        initialTelemetryReady: Boolean = true,
    ) = runCatching {
        login.refreshAssignment(force, networkHandle = networkHandle, vpnGeneration = vpnGeneration,
            initialTelemetryReady = initialTelemetryReady)
    }.getOrDefault(false)
    fun status(includeRollbackPreflight:Boolean=false, includeHistory:Boolean=false, retryHistory:Boolean=false):JSONObject {
        if(!login.ownsPolicy())return legacy.status()
        val d=read();val j=d.journal
        val showPreflight=includeRollbackPreflight && j.phase=="prepared"
        val (lastGood,rollbackLeaseConfirmed,history)=runCatching {login.assignedRead { s ->
            require(login.assignedRuntime.ticket(s)==d.ticket)
            val state=login.assignedRuntime.read(s).state
            require(state.journal==j)
            val lastWorking=login.assignedRuntime.lastWorkingPolicy(s,state)
            Triple(lastWorking, showPreflight && login.assignedRuntime.rollbackLeaseCoversCandidate(s),
                if (includeHistory) login.historicalRouteFailures(s, retryHistory) else null)
        }}.getOrDefault(Triple(null, false, null))
        // Revision metadata is read only from worker-verified values. No envelope parsing here.
        return JSONObject().put("managed",true).put("source","account").put("phase",j.phase).put("reason",j.reason)
            .put("desiredRevision",j.maxRevision).put("activeRevision",allowed(j.active,d)?.payload?.revision)
            .put("lastKnownGoodRevision",lastGood?.configRevision).put("lastKnownGoodPair",lastGood?.let {
                JSONObject().put("configRevision",it.configRevision).put("algorithmRevision",it.algorithmRevision) })
            .put("candidateRevision",allowed(j.candidate,d)?.payload?.revision)
            .put("rollbackLeaseConfirmed",if(showPreflight) rollbackLeaseConfirmed else null)
            .put("historicalRouteFailures", history)
            .put("activationGeneration",j.activationGeneration).put("securityEpoch",j.epoch).put("revocationFloor",j.floor)
            .put("maxRevision",j.maxRevision)
    }
}
