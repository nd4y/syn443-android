package io.syn443.android.vpn

import io.syn443.android.support.EffectiveConfig

import android.content.Context
import android.os.SystemClock
import android.provider.Settings
import io.syn443.identity.LoginIntent
import io.syn443.identity.LoginPhase
import io.syn443.policy.Check
import io.syn443.policy.Journal
import io.syn443.policy.Policy
import io.syn443.policy.Verified
import org.json.JSONObject

/** Both public coordinates come from the same still-authorized committed envelope. */
internal fun Verified?.lastGoodPair(): JSONObject? = this?.payload?.takeIf { it.operation == "configure" }?.let {
    JSONObject().put("configRevision", it.revision).put("algorithmRevision", it.algorithmRevision)
}

internal data class InternetCheckAuthority(
    val activation: Long,
    val checks: List<Check>,
    private val runningHash: String,
    private val ticket: AssignedPolicyRuntime.Ticket?,
    private val policyRevision: Long?,
    private val signedOutGeneration: Long? = null,
) {
    val enrolled get() = ticket != null
    override fun toString() = "InternetCheckAuthority([redacted])"
}

internal data class InternetCheckPolicyRead(
    val activation: Long?,
    val authority: InternetCheckAuthority?,
    val policyPhase: String = "blocked",
    val settlementLock: Any? = null,
    val stillAuthorized: () -> Boolean = { true },
)
internal enum class InternetCheckReview { CURRENT, OBSOLETE, SUPERSEDED_ACTIVATION, DENIED }

internal class InternetCheckDecision(val verdict: InternetCheckReview, val policyPhase: String = "blocked",
    private val settlementLock: Any? = null, private val stillAuthorized: () -> Boolean = { false }) {
    fun isCurrent(): Boolean = verdict == InternetCheckReview.CURRENT && stillAuthorized()

    /** Settle only in the already-owned VPN store. The callback performs local writes and must avoid policy reads. */
    fun applyIfCurrent(owner: StateStore, apply: () -> Unit): Boolean {
        check(Thread.holdsLock(owner))
        return if (settlementLock == null) applyCurrent(apply) else synchronized(settlementLock) { applyCurrent(apply) }
    }

    private fun applyCurrent(apply: () -> Unit): Boolean {
        if (!isCurrent()) return false
        apply()
        return true
    }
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
    private fun readInternetCheckPolicy(hash: String, synthetic: Boolean, enrolledOnly: Boolean): InternetCheckPolicyRead {
        val controller = login
        val boot = runCatching { controller.assignedRuntime.readBootForInternetCheck() }.getOrDefault(-1)
        var signedOut: LoginIntent? = null
        val account = controller.assignedRead { session ->
            when {
                session.phase != LoginPhase.SIGNED_OUT -> controller.assignedRuntime.internetCheckPolicy(session, hash, boot)
                // An already enrolled probe cannot cross into the fallback authority on logout.
                enrolledOnly -> InternetCheckPolicyRead(null, null)
                else -> {
                    signedOut = session
                    null
                }
            }
        }
        if (account != null) return account

        // Read legacy storage without the account command lock. Reject the
        // selection if the signed-out session changed while it was being read.
        val d = legacy.read()
        val baseline = d.journal.phase == "prepared" && d.journal.active == null
        val signed = d.binding != null && !baseline
        val raw = if (d.journal.phase == "applying") d.journal.candidate else d.journal.active
        val activation = d.journal.activationGeneration
        val authority = runCatching {
            val verified = if (signed) legacy.allowed(raw, d) else null
            InternetCheckAuthority(activation, Policy.internetChecks(signed, verified, hash, synthetic), hash,
                null, verified?.payload?.revision, checkNotNull(signedOut).generation)
        }.getOrNull()
        return controller.assignedRead { session ->
            if (session == signedOut) InternetCheckPolicyRead(activation, authority, d.journal.phase) else InternetCheckPolicyRead(null, null)
        }
    }
    fun internetCheckAuthority(hash: String, synthetic: Boolean = false): InternetCheckAuthority? =
        runCatching { readInternetCheckPolicy(hash, synthetic, enrolledOnly = false).authority }.getOrNull()

    fun internetChecks(hash: String, synthetic: Boolean = false): List<Check> =
        checkNotNull(internetCheckAuthority(hash, synthetic)).checks

    /** Return the authorization decision before the caller takes any VPN state lock. */
    fun reviewInternetCheck(expected: InternetCheckAuthority, hash: String, synthetic: Boolean = false): InternetCheckDecision = runCatching {
        val (activation, current, policyPhase, settlementLock, stillAuthorized) =
            readInternetCheckPolicy(hash, synthetic, enrolledOnly = expected.enrolled)
        val verdict = when {
            activation != null && activation != expected.activation -> InternetCheckReview.SUPERSEDED_ACTIVATION
            current == null -> InternetCheckReview.DENIED
            current != expected -> InternetCheckReview.OBSOLETE
            else -> InternetCheckReview.CURRENT
        }
        InternetCheckDecision(verdict, policyPhase, settlementLock, stillAuthorized)
    }.getOrElse { InternetCheckDecision(InternetCheckReview.DENIED) }

    fun leaseDeadline(hash:String):Long = if(login.ownsPolicy())login.assignedRead {login.assignedRuntime.leaseDeadline(it,hash)} else legacy.leaseDeadline(hash)
    fun render(raw: String?, root: java.io.File, observe: (EffectiveConfig) -> Unit): String =
        if (login.ownsPolicy()) login.renderAssigned(checkNotNull(raw), root, observe) else EngineConfig.renderObserved(raw, root, observe)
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
    fun refreshAssigned(force:Boolean)=runCatching {login.refreshAssignment(force)}.getOrDefault(false)
    fun status():JSONObject {
        if(!login.ownsPolicy())return legacy.status()
        val d=read();val j=d.journal
        val lastGood=runCatching {login.assignedRead { s ->
            require(login.assignedRuntime.ticket(s)==d.ticket)
            val state=login.assignedRuntime.read(s).state
            require(state.journal==j)
            login.assignedRuntime.lastWorkingPolicy(s,state)
        }}.getOrNull()
        // Revision metadata is read only from worker-verified values. No envelope parsing here.
        return JSONObject().put("managed",true).put("source","account").put("phase",j.phase).put("reason",j.reason)
            .put("desiredRevision",j.maxRevision).put("activeRevision",allowed(j.active,d)?.payload?.revision)
            .put("lastKnownGoodRevision",lastGood?.configRevision).put("lastKnownGoodPair",lastGood?.let {
                JSONObject().put("configRevision",it.configRevision).put("algorithmRevision",it.algorithmRevision) })
            .put("candidateRevision",allowed(j.candidate,d)?.payload?.revision)
            .put("activationGeneration",j.activationGeneration).put("securityEpoch",j.epoch).put("revocationFloor",j.floor)
            .put("maxRevision",j.maxRevision)
    }
}
