package io.syn443.identity

import io.syn443.policy.Journal
import io.syn443.policy.Policy
import io.syn443.policy.PolicyLeaseSemantics
import io.syn443.policy.Verified
import kotlinx.serialization.Serializable
import kotlinx.serialization.EncodeDefault
import kotlinx.serialization.ExperimentalSerializationApi

/** No token/key is duplicated into the separately encrypted activation journal. */
@Serializable data class AssignmentIdentity(val authority:String,val loginGeneration:Long,
    val deviceId:String,val keyThumbprint:String) {
    override fun toString()="AssignmentIdentity([redacted])"
}
@OptIn(ExperimentalSerializationApi::class)
@Serializable data class AssignmentState(val identity:AssignmentIdentity?=null,
    val journal:Journal=Journal(),val time:TrustedTime?=null,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val applyDeadlineElapsed:Long=0,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val applyBoot:Int=-1,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val activationReport:DeviceActivationReport?=null) {
    override fun toString()="AssignmentState(phase=${journal.phase}, [redacted])"
}

/** Disk/CAS and native-owner retirement are supplied by the controller. No unsigned fallback. */
object Assignments {
    private fun identity(login:LoginIntent,payload:LoginPayload):AssignmentIdentity {
        payload.requireBound(login);require(payload.session!=null)
        require(login.phase in setOf(LoginPhase.PROVISIONING,LoginPhase.POLICY_CACHED,LoginPhase.REFRESHING))
        return AssignmentIdentity(login.authority,login.generation,login.deviceId,login.thumbprint)
    }
    private fun bound(state:AssignmentState,login:LoginIntent,payload:LoginPayload) {
        require(state.identity==identity(login,payload) && state.time!=null)
    }
    private fun verifyEnvelope(raw:String,login:LoginIntent,payload:LoginPayload,now:Long):Verified =
        if(CapabilityNegotiation.hasRestrictedAvailability(payload.advertisedCapabilities))
            Policy.verifyRestrictedBound(raw,payload.bootstrap.roots,login.deviceId,login.thumbprint,now)
        else Policy.verifyBound(raw,payload.bootstrap.roots,login.deviceId,login.thumbprint,now)

    private fun verify(raw:String,login:LoginIntent,payload:LoginPayload,time:TrustedTime,boot:Int,elapsed:Long):Verified {
        val window=time.window(boot,elapsed)
        return verifyEnvelope(raw,login,payload,window.upperMs).also {
            require(it.payload.notBeforeMs<=window.lowerMs)
            val restricted=CapabilityNegotiation.hasRestrictedAvailability(payload.advertisedCapabilities)
            val detector=CapabilityNegotiation.CELLULAR_DETECTION
            // Only the verified restricted plan may require both native transports.
            if(it.restrictedNetBird!=null)
                require(restricted && CapabilityNegotiation.restrictedInventory.containsAll(it.payload.requiredCapabilities))
            else require(IdentityOperation.supportedCapabilities.containsAll(it.payload.requiredCapabilities.filterNot {name->name==detector}))
            if(detector in it.payload.requiredCapabilities)
                require(restricted || CapabilityNegotiation.hasDetectorAvailability(payload.advertisedCapabilities))
            if (Policy.ROUTE_XHTTP_XMUX in it.payload.requiredCapabilities)
                require(Policy.ROUTE_XHTTP_XMUX in payload.advertisedCapabilities.orEmpty())
            if (Policy.ROUTE_HTTPS_BODY in it.payload.requiredCapabilities)
                require(Policy.ROUTE_HTTPS_BODY in payload.advertisedCapabilities.orEmpty())
            require(it.payload.operation=="configure")
        }
    }
    /** Persist this journal first; then record its receipt in the login intent. */
    fun receive(state:AssignmentState,login:LoginIntent,payload:LoginPayload,reply:PolicyReply,
                boot:Int,elapsed:Long):AssignmentState {
        val expected=identity(login,payload)
        if(state.identity==null)require(state==AssignmentState()) else bound(state,login,payload)
        val window=reply.time.window(boot,elapsed)
        val freshRegistration=login.phase==LoginPhase.PROVISIONING && login.reauthRevision>0
        state.time?.let {
            if(it.boot==boot) {
                if(freshRegistration && elapsed>=it.elapsedMs && !it.isCurrent(boot,elapsed)) {
                    // Fresh OIDC and the new device session reanchor expired time.
                    // Keep the durable lower bound, as well as every policy floor.
                    val delta=elapsed-it.elapsedMs
                    require(window.upperMs>=Math.addExact(it.lowerMs,delta-(delta/5000+1)))
                } else {
                    val previous=it.window(boot,elapsed)
                    require(window.upperMs>=previous.lowerMs && window.lowerMs<=Math.addExact(previous.upperMs,30_000))
                }
            } else if(freshRegistration)require(window.upperMs>=it.lowerMs)
        }
        val verified=verify(reply.envelope,login,payload,reply.time,boot,elapsed)
        val j=state.journal
        require(verified.payload.revision>=j.floor && verified.payload.securityEpoch>=j.epoch)
        if(reply.envelope==j.desired || reply.envelope==j.active || reply.envelope==j.candidate)
            return state.copy(time=reply.time)
        require(j.phase!="applying") // Finish/retire an activation before admitting another candidate.
        if(leaseRenewal(state,login,payload,verified))return state.copy(time=reply.time,activationReport=null,journal=j.copy(
            desired=reply.envelope,active=reply.envelope,
            lastGood=if(j.lastGood==j.active)reply.envelope else j.lastGood,
            maxRevision=verified.payload.revision))
        val base=if(j.phase=="prepared")j.copy(phase="rejected",candidate=null) else j
        return AssignmentState(expected,Policy.stage(base,verified),reply.time)
    }
    /** Renew only an already activated execution. A new signed lease supplies all current
     * authority; the old signature is checked at its own start solely to identify historical
     * execution, never to authorize an expired reader. Epoch/floor/config/gate changes stage
     * normally. Quarantine, activation generation and rollback evidence remain untouched. */
    private fun leaseRenewal(state:AssignmentState,login:LoginIntent,payload:LoginPayload,next:Verified):Boolean {
        val j=state.journal;val raw=j.active
        if(j.phase !in setOf("committed","degraded","rolled_back") || raw==null || j.candidate!=null ||
            state.applyDeadlineElapsed!=0L || state.applyBoot!=-1 || next.payload.revision<=j.maxRevision ||
            next.payload.securityEpoch!=j.epoch || next.payload.revocationFloor!=j.floor ||
            j.phase=="rolled_back" && raw!=j.lastGood)return false
        val oldPayload=Policy.json.decodeFromString<io.syn443.policy.Payload>(Policy.utf8(Policy.decode64(raw.split('.')[1])))
        val old=verifyEnvelope(raw,login,payload,oldPayload.notBeforeMs)
        return PolicyLeaseSemantics.sameContent(old,next)
    }
    /** Repeating this after a crash completes a same-generation journal/intent handoff. */
    fun receipt(state:AssignmentState,login:LoginIntent,payload:LoginPayload,boot:Int,elapsed:Long,
                validateDesired:(Verified)->Unit={}):String {
        bound(state,login,payload)
        val desired=checkNotNull(state.journal.desired)
        validateDesired(verify(desired,login,payload,checkNotNull(state.time),boot,elapsed))
        return Identity.hash(desired.toByteArray(Charsets.UTF_8))
    }
    /** No configuration can be consumed until the matching durable receipt was acknowledged. */
    fun authorized(state:AssignmentState,login:LoginIntent,payload:LoginPayload,boot:Int,elapsed:Long,
                   candidate:Boolean=false):Verified {
        val raw=if(candidate) {
            require(state.journal.phase in setOf("prepared","applying"));state.journal.candidate
        } else state.journal.active
        return verifiedJournalEntry(state,login,payload,boot,elapsed,raw)
    }

    /** Historical metadata cannot serve engine bytes or create a runtime permit. */
    data class LastWorkingPolicy(val configRevision:Long,val algorithmRevision:String,val offlineUntilMs:Long)

    fun lastWorkingPolicy(state:AssignmentState,login:LoginIntent,payload:LoginPayload,boot:Int,elapsed:Long):LastWorkingPolicy {
        val value=verifiedJournalEntry(state,login,payload,boot,elapsed,state.journal.lastGood).payload
        return LastWorkingPolicy(value.revision,value.algorithmRevision,value.offlineUntilMs)
    }

    private fun verifiedJournalEntry(state:AssignmentState,login:LoginIntent,payload:LoginPayload,boot:Int,elapsed:Long,raw:String?):Verified {
        bound(state,login,payload)
        require(login.phase==LoginPhase.POLICY_CACHED || login.phase==LoginPhase.REFRESHING && login.refreshReturnPhase==LoginPhase.POLICY_CACHED)
        require(login.policyHash==Identity.hash(checkNotNull(state.journal.desired).toByteArray(Charsets.UTF_8)))
        val value=verify(checkNotNull(raw),login,payload,checkNotNull(state.time),boot,elapsed)
        require(value.payload.revision>=state.journal.floor && value.payload.securityEpoch>=state.journal.epoch)
        return value
    }
    /** Compile on the identity worker only after the durable journal/receipt handoff. */
    fun permit(state:AssignmentState,login:LoginIntent,payload:LoginPayload,boot:Int,elapsed:Long):AssignmentPermit {
        val candidate=state.journal.phase=="applying"
        // A prepared first candidate is not a usable VPN configuration before begin is durable.
        val verified=authorized(state,login,payload,boot,elapsed,candidate)
        val window=checkNotNull(state.time).window(boot,elapsed)
        val lease=Math.addExact(elapsed,verified.payload.offlineUntilMs-window.upperMs)
        if(candidate)require(state.applyBoot==boot && state.applyDeadlineElapsed>elapsed)
        val deadline=if(candidate)minOf(lease,state.applyDeadlineElapsed) else lease
        require(deadline>elapsed)
        return AssignmentPermit(checkNotNull(state.identity),login.policyHash,state.journal.activationGeneration,
            login.reauthRevision,candidate,boot,elapsed,deadline,verified)
    }
    fun begin(state:AssignmentState,login:LoginIntent,payload:LoginPayload,baseline:List<Boolean>,boot:Int,elapsed:Long):AssignmentState {
        val candidate=authorized(state,login,payload,boot,elapsed,true)
        require(baseline.isEmpty() || baseline.size==candidate.payload.activation.checks.size)
        // The previous lease can expire between the probe and this durable transition.
        val measured=if(baseline.isNotEmpty() && state.journal.active!=null &&
            runCatching { authorized(state,login,payload,boot,elapsed) }.isSuccess) baseline else emptyList()
        return state.copy(journal=Policy.begin(state.journal,measured),applyBoot=boot,
            applyDeadlineElapsed=Math.addExact(elapsed,candidate.payload.activation.timeoutSeconds*1000L))
    }
    fun finish(state:AssignmentState,login:LoginIntent,payload:LoginPayload,actual:List<Boolean>,
               engineStarted:Boolean,boot:Int,elapsed:Long):AssignmentState {
        bound(state,login,payload);require(state.journal.phase=="applying")
        if(state.applyBoot!=boot || elapsed>=state.applyDeadlineElapsed)
            return abort(state,login,payload,"activation_deadline")
        val candidate=authorized(state,login,payload,boot,elapsed,true)
        return observe(state.copy(journal=Policy.finish(state.journal,candidate,actual,engineStarted),applyDeadlineElapsed=0,applyBoot=-1),candidate.payload.revision)
    }
    /** An interrupted/failed activation is poisoned without depending on a trustworthy wall clock. */
    fun abort(state:AssignmentState,login:LoginIntent,payload:LoginPayload,reason:String):AssignmentState {
        bound(state,login,payload)
        require(reason in setOf("activation_deadline","interrupted_activation","native_activation_failed","candidate_expired_or_revoked","required_route_failed"))
        if(state.journal.phase!="applying")return state
        val raw=checkNotNull(state.journal.candidate)
        val candidate=Policy.json.decodeFromString<io.syn443.policy.Payload>(Policy.utf8(Policy.decode64(raw.split('.')[1])))
        return observe(state.copy(journal=Policy.rollback(state.journal,candidate.revision,reason),applyDeadlineElapsed=0,applyBoot=-1),candidate.revision)
    }
    /** The native owner supplies a fresh, completed health observation for this exact receipt.
     * Receiving a renewal alone is never evidence. This changes no execution or lease state. */
    fun confirmActive(state:AssignmentState,login:LoginIntent,payload:LoginPayload,receipt:String,
                      activation:Long,contentHash:String,boot:Int,elapsed:Long):AssignmentState {
        val journal=state.journal
        require(journal.phase in setOf("committed","degraded") && journal.candidate==null &&
            journal.active==journal.desired && state.applyDeadlineElapsed==0L && state.applyBoot==-1)
        require(login.phase==LoginPhase.POLICY_CACHED && login.policyHash==receipt && journal.activationGeneration==activation)
        val value=authorized(state,login,payload,boot,elapsed)
        require(value.envelope==journal.desired && value.payload.revision==journal.maxRevision &&
            value.payload.contentHash==contentHash)
        val report=DeviceActivationReport(1,value.payload.revision,receipt,activation,journal.phase,value.payload.revision)
        require(state.activationReport==null || state.activationReport==report)
        return if(state.activationReport==report)state else state.copy(activationReport=report)
    }
    private fun observe(state:AssignmentState,revision:Long):AssignmentState {
        // Reporting must never prevent a commit or a safety rollback.
        val report=runCatching {
            val journal=state.journal
            val desired=checkNotNull(journal.desired)
            val selected=journal.active?.let {Policy.json.decodeFromString<io.syn443.policy.Payload>(Policy.utf8(Policy.decode64(it.split('.')[1]))).revision} ?: 0L
            DeviceActivationReport(1,revision,Identity.hash(desired.toByteArray(Charsets.UTF_8)),journal.activationGeneration,journal.phase,selected)
        }.getOrNull()
        return state.copy(activationReport=report)
    }
    fun report(state:AssignmentState,login:LoginIntent,payload:LoginPayload,boot:Int,elapsed:Long):DeviceActivationReport? {
        val report=state.activationReport ?: return null
        require(login.phase==LoginPhase.POLICY_CACHED && state.journal.phase==report.outcome &&
            state.journal.activationGeneration==report.activationGeneration && state.journal.maxRevision==report.policyRevision)
        require(receipt(state,login,payload,boot,elapsed)==report.envelopeHash && login.policyHash==report.envelopeHash)
        return report
    }
    /** Called only after the native owner is gone and namespace credential erasure is confirmed. */
    fun retire(state:AssignmentState,login:LoginIntent,nativeOwnerGone:Boolean,namespaceErased:Boolean):AssignmentState {
        LoginRecovery.validate(login)
        require(login.phase==LoginPhase.RETIRING && nativeOwnerGone && namespaceErased)
        state.identity?.let {require(it.loginGeneration<login.generation)}
        return AssignmentState()
    }
}
