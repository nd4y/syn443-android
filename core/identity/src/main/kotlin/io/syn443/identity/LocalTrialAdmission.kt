package io.syn443.identity

import io.syn443.policy.Canonical
import io.syn443.policy.LocalTrialBinding
import io.syn443.policy.Policy
import io.syn443.policy.VerifiedLocalTrialPermit
import kotlinx.serialization.json.*

/** Observations supplied by a future worker/controller adapter, not permission
 * from the UI. Object identities are deliberately RAM-only and nonserializable. */
class LocalTrialReadiness(val intent:Long,val network:Long,val physical:Any,val engine:Any,val screen:Any,
    val desiredOn:Boolean,val ready:Boolean,val validatedWiFi:Boolean,val foreground:Boolean,
    val stableSince:Long,val successfulChecks:Int,val restartSlots:Int) {
    override fun toString()="LocalTrialReadiness([redacted])"
}

class LocalTrialContext(val login:LoginIntent,val assignment:AssignmentState,val baseline:AssignmentPermit,
    val binding:LocalTrialBinding,val readiness:LocalTrialReadiness,val adminUntilElapsed:Long,
    val boot:Int,val elapsed:Long) {
    override fun toString()="LocalTrialContext([redacted])"
}

/** Admission metadata only. There is no engine configuration getter, native
 * permission or automatic effect. A future runner must recheck exact bytes and
 * current authority at dispatch and implement independent native expiry. */
class LocalTrialPlan internal constructor(val trial:VerifiedLocalTrialPermit,private val captured:LocalTrialContext,
    val trialDeadlineElapsed:Long,val restoreDeadlineElapsed:Long) {
    val trialId get()=trial.trialId
    val trialHash get()=trial.trialHash
    val permitHash get()=trial.permitHash
    val boot get()=captured.boot
    val issuedElapsed get()=captured.elapsed
    val device get()=captured.login.deviceId
    val authority get()=captured.login.authority
    val keyThumbprint get()=captured.login.thumbprint

    private fun sameBaseline(c:LocalTrialContext):Boolean =
        c.login==captured.login && c.assignment.identity==captured.assignment.identity &&
            c.assignment.journal==captured.assignment.journal && c.boot==boot &&
            c.readiness.intent==captured.readiness.intent && c.readiness.desiredOn

    fun current(c:LocalTrialContext):Boolean=runCatching {
        require(sameBaseline(c) && c.elapsed in issuedElapsed until trialDeadlineElapsed)
        val old=captured.readiness;val now=c.readiness
        require(now.network==old.network && now.physical===old.physical && now.engine===old.engine && now.screen===old.screen)
        require(now.ready && now.validatedWiFi && now.foreground && c.adminUntilElapsed==captured.adminUntilElapsed &&
            c.elapsed<c.adminUntilElapsed && c.binding==captured.binding)
        val window=checkNotNull(c.assignment.time).window(c.boot,c.elapsed)
        require(trial.current(c.binding,window.lowerMs,window.upperMs))
        LocalTrialAdmission.baseline(c)
    }.isSuccess

    /** Recheck unspent capacity before candidate dispatch; an already running
     * candidate has legitimately consumed one slot and uses current() instead. */
    fun canStart(c:LocalTrialContext):Boolean=runCatching {
        require(current(c) && c.readiness.restartSlots in 2..3 && c.readiness.successfulChecks>=3 &&
            c.readiness.stableSince>=0 && c.elapsed>=c.readiness.stableSince &&
            c.elapsed-c.readiness.stableSince>=LocalTrialAdmission.MIN_STABLE_MS &&
            trialDeadlineElapsed-c.elapsed>=LocalTrialAdmission.MIN_RUN_MS)
        LocalTrialAdmission.restoreLease(c,restoreDeadlineElapsed)
    }.isSuccess

    /** Expired trial authority is intentionally NOT checked here. Restoration
     * needs a fresh ordinary permit for the exact baseline and current intent. */
    fun authorizeBaseline(c:LocalTrialContext):LocalTrialBaselineAuthority?=runCatching {
        require(sameBaseline(c) && c.elapsed in issuedElapsed until restoreDeadlineElapsed)
        require(c.readiness.validatedWiFi)
        require(restoreDeadlineElapsed-c.elapsed>=LocalTrialAdmission.MIN_RESTORE_MS)
        LocalTrialAdmission.restoreLease(c,restoreDeadlineElapsed)
        LocalTrialBaselineAuthority(this,c)
    }.getOrNull()

    internal fun sameRestoreBaseline(c:LocalTrialContext)=sameBaseline(c)
    override fun toString()="LocalTrialPlan([redacted])"
}

/** A new snapshot of ordinary authority, never a renewal of the trial. The
 * injected executor must check this at its own final dispatch fence. */
class LocalTrialBaselineAuthority internal constructor(private val plan:LocalTrialPlan,private val admitted:LocalTrialContext) {
    @Volatile private var revoked=false
    val deadlineElapsed get()=minOf(plan.restoreDeadlineElapsed,admitted.baseline.deadlineElapsed)
    fun revoke(){revoked=true}
    fun current(c:LocalTrialContext):Boolean=runCatching {
        require(!revoked && plan.sameRestoreBaseline(c) && c.boot==admitted.boot &&
            c.elapsed>=admitted.elapsed && c.elapsed<deadlineElapsed && c.readiness.validatedWiFi &&
            c.readiness.network==admitted.readiness.network && c.readiness.physical===admitted.readiness.physical)
        LocalTrialAdmission.restoreLease(c,deadlineElapsed)
    }.isSuccess
    override fun toString()="LocalTrialBaselineAuthority([redacted])"
}

object LocalTrialAdmission {
    const val MIN_STABLE_MS=30_000L
    // Existing host start15s, checks12s and3s scheduling allowance.
    const val MIN_RUN_MS=30_000L
    // Existing stop3s + start15s + checks12s +5s scheduling allowance.
    const val MIN_RESTORE_MS=35_000L

    internal fun baseline(c:LocalTrialContext) {
        val j=c.assignment.journal;val b=c.binding
        require(c.boot>=0 && c.elapsed>=0 && c.login.phase==LoginPhase.POLICY_CACHED)
        require(j.phase=="committed" && j.candidate==null && j.active!=null && j.active==j.desired && j.active==j.lastGood)
        val v=c.baseline.authorized(c.login,c.assignment,c.boot,c.elapsed);val p=v.payload
        require(p.operation=="configure" && "overlay.credentials.v1" !in p.requiredCapabilities)
        require(c.login.deviceId==b.ownDevice && c.login.thumbprint==b.keyThumbprint && c.login.authority==b.serviceAuthority)
        require(p.targetDevice==b.ownDevice && p.keyThumbprint==b.keyThumbprint &&
            p.revision==b.baselinePolicyRevision && p.contentHash==b.baselineContentHash &&
            Identity.hash(v.envelope.toByteArray(Charsets.UTF_8))==b.baselineEnvelopeHash &&
            j.epoch==b.securityEpoch && j.floor==b.revocationFloor && p.revision>=j.floor && p.securityEpoch>=j.epoch)
        require(p.notBeforeMs==b.baselineNotBeforeMs && p.offlineUntilMs==b.baselineOfflineUntilMs)
        val w=checkNotNull(c.assignment.time).window(c.boot,c.elapsed)
        require(w.lowerMs>=p.notBeforeMs && w.upperMs<minOf(p.offlineUntilMs,b.baselineAuthorityUntilMs))
    }

    internal fun restoreLease(c:LocalTrialContext,deadline:Long) {
        baseline(c)
        c.baseline.authorized(c.login,c.assignment,c.boot,deadline)
        val future=checkNotNull(c.assignment.time).window(c.boot,deadline)
        require(future.upperMs<minOf(c.binding.baselineOfflineUntilMs,c.binding.baselineAuthorityUntilMs))
    }

    /** All future cutoff checks include TrustedTime's oscillator drift. No
     * wall-time subtraction or later poll slides the signed end forward. */
    private fun deadline(time:TrustedTime,boot:Int,now:Long,cutoff:Long):Long {
        val remaining=cutoff-time.window(boot,now).upperMs-1
        require(remaining in 1L..240_000L)
        var low=now;var high=Math.addExact(now,remaining)
        while(low<high) {
            val middle=low+(high-low+1)/2
            if(time.window(boot,middle).upperMs<cutoff)low=middle else high=middle-1
        }
        require(low>now);return low
    }

    fun prepare(trial:VerifiedLocalTrialPermit,c:LocalTrialContext,candidate:ByteArray):LocalTrialPlan {
        baseline(c)
        val r=c.readiness
        require(r.intent>=0 && r.network>0 && r.desiredOn && r.ready && r.validatedWiFi && r.foreground &&
            r.stableSince>=0 && c.elapsed>=r.stableSince && c.elapsed-r.stableSince>=MIN_STABLE_MS &&
            r.successfulChecks>=3 && r.restartSlots in 2..3)
        val time=checkNotNull(c.assignment.time);val w=time.window(c.boot,c.elapsed)
        require(trial.current(c.binding,w.lowerMs,w.upperMs) && trial.matchesCompiledCandidate(candidate))
        // This intentionally does not replace EngineConfig.validateAssigned.
        // The first runner must not touch any overlay identity/credential state.
        val config = requireNotNull(Canonical.parse(Policy.utf8(candidate)) as? JsonObject)
        val outbounds = requireNotNull(config["outbounds"] as? JsonArray)
        require(outbounds.isNotEmpty() && outbounds.size <= 128 && outbounds.all { outbound ->
            val item = outbound as? JsonObject ?: return@all false
            val type = (item["type"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            !type.isNullOrEmpty() && type != "netbird" &&
                item.keys.none { it in setOf("setup_key", "managed_namespace", "credential_pending", "recover_existing") }
        })
        val end=deadline(time,c.boot,c.elapsed,trial.trialUntilMs)
        val restore=deadline(time,c.boot,c.elapsed,trial.restoreUntilMs)
        require(end-c.elapsed>=MIN_RUN_MS && restore-end>=MIN_RESTORE_MS && c.adminUntilElapsed>end)
        require(c.baseline.authorized(c.login,c.assignment,c.boot,restore).payload.contentHash==c.binding.baselineContentHash)
        val future=time.window(c.boot,restore)
        require(future.upperMs<minOf(c.binding.baselineOfflineUntilMs,c.binding.baselineAuthorityUntilMs))
        return LocalTrialPlan(trial,c,end,restore)
    }
}
