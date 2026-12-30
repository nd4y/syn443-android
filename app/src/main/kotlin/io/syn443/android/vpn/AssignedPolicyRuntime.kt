package io.syn443.android.vpn

import android.os.Looper
import io.syn443.identity.*
import io.syn443.policy.Verified
import io.syn443.policy.VerifiedMeasurementScope
import io.syn443.policy.Policy
import io.syn443.policy.PolicyLeaseSemantics
import io.syn443.policy.Canonical
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.json.JSONObject

/** Independent clocks. Four-minute admission leaves room for an ordinary
 * nonce retry and the existing visible-client polling cadence; it grants no lease. */
internal fun assignmentRefreshDue(sinceLastMs:Long,untilSignedDeadlineMs:Long?,force:Boolean):Boolean {
    if(force)return sinceLastMs>=5_000
    return sinceLastMs>=240_000 || sinceLastMs>=30_000 && (untilSignedDeadlineMs==null || untilSignedDeadlineMs<=0)
}

/** The visible, stopped screen already polls a usable policy. Keep that same
 * schedule if a cached-session refresh lost its response on another network. */
internal fun pollUsablePolicy(phase: String, reason: String, assignment: JSONObject?): Boolean {
    if (assignment == null || assignment.opt("runtimeAuthorized") != true) return false
    return phase == "POLICY_CACHED" || (phase == "REFRESHING" && reason in setOf("TRANSPORT", "UNAVAILABLE") &&
        assignment.optString("phase") in setOf("committed", "rolled_back", "degraded") &&
        assignment.opt("candidateValidated") == false)
}

/** An already accepted policy can lose its permit while the VPN is off. */
internal fun needsForegroundRenewal(phase:String,reason:String,assignment:JSONObject?):Boolean =
    (phase=="POLICY_CACHED" || phase=="REFRESHING") && policyRenewalRetryable(reason) &&
        assignment!=null && assignment.optString("phase") in setOf("committed","rolled_back","degraded") &&
        assignment.opt("runtimeAuthorized")==false && assignment.opt("candidateValidated")==false

/** Only a refresh of an already assigned session owns the cached policy. */
internal fun LoginIntent.hasCachedPolicyPhase(): Boolean =
    phase == LoginPhase.POLICY_CACHED || phase == LoginPhase.REFRESHING && refreshReturnPhase == LoginPhase.POLICY_CACHED

internal fun policyRenewalRetryable(reason: String): Boolean =
    reason in setOf("", "TRANSPORT", "THROTTLED", "UNAVAILABLE", "PENDING")

internal class MeasurementContinuity {
    @Volatile var valid: Boolean = true
        private set

    fun invalidate() { valid = false }
    override fun toString() = "MeasurementContinuity([redacted])"
}

internal data class FailoverMeasurementBinding(
    val revision: Long,
    val activation: Long,
    val contentHash: String,
    val authority: String,
    val scope: String,
    val continuity: MeasurementContinuity,
    val programRevision: Long,
    val confirmations: Int,
    val boot: Int,
    val leaseDeadlineElapsed: Long,
) {
    override fun toString() = "FailoverMeasurementBinding([redacted])"
}

/** Immutable worker-built view. Binder/native reads never decrypt or verify signatures. */
internal class AssignedPolicyRuntime(private val boot:()->Int,private val elapsed:()->Long,
    private val anchorFingerprint:()->String?={null},
    private val overlay:(String)->OverlayRuntimeMaterial?={null}) {
    private fun usable(v:Verified)= "overlay.credentials.v1" !in v.payload.requiredCapabilities || overlay(v.payload.contentHash)?.authorized()==true
    private fun launchable(v:Verified)= "overlay.credentials.v1" !in v.payload.requiredCapabilities || overlay(v.payload.contentHash)?.available()==true
    internal data class Ticket(val loginGeneration:Long,val receipt:String,val activation:Long,val reauthRevision:Long) {
        override fun toString()="AssignmentTicket([redacted])"
    }
    internal class HistoryAdmission(val scope: RouteFailureHistory.Scope, val ticket: Ticket,
                                    val contentHash: String, val issuedAt: Long, val deadline: Long,
                                    private val time: TrustedTime? = null, private val notBefore: Long = 0,
                                    private val offlineUntil: Long = 0) {
        @Volatile private var live = true
        fun current(now: Long) = live && now in issuedAt until deadline
        fun windowAt(elapsed: Long): TimeWindow? = runCatching {
            time?.window(scope.boot, elapsed)?.takeIf { it.lowerMs >= notBefore && it.upperMs < offlineUntil }
        }.getOrNull()
        fun invalidate() { live = false }
        override fun toString() = "HistoryAdmission([redacted])"
    }
    internal class Prepared internal constructor(val login:LoginIntent,val state:AssignmentState,val candidate:Verified?,
        val candidateDeadline:Long,val permit:AssignmentPermit?,
        val candidateBinding:AdaptivePolicyBinding?,val permitBinding:AdaptivePolicyBinding?,
        val lastWorking:Assignments.LastWorkingPolicy?=null,
        val failoverMeasurements: FailoverMeasurementBinding? = null,
        val measurementScopes: Map<String, VerifiedMeasurementScope> = emptyMap(),
        val measurementContinuity: MeasurementContinuity = MeasurementContinuity(),
        val history: HistoryAdmission? = null,
        val subscriptionUntilMs: Long? = null) {
        override fun toString()="AssignedPolicyView([redacted])"
    }
    @Volatile private var value:Prepared?=null
    fun clear() {
        value?.measurementContinuity?.invalidate()
        revokeHistoryAdmission()
        value=null
    }
    fun revokeHistoryAdmission() { value?.history?.invalidate() }
    private fun bindingFor(value: Verified?, deadline: Long, login: LoginIntent, roots: Map<String, String>,
        currentBoot: Int, anchor: String?): AdaptivePolicyBinding? {
        if(value==null || value.payload.algorithmRevision!=Policy.ADAPTIVE_ALGORITHM ||
            Policy.ROUTE_ADAPTIVE_TCP !in value.payload.requiredCapabilities)return null
        // Without a verified anchor the binding cannot be reused across envelopes.
        val authority=if(anchor!=null) {
            runCatching {PolicyLeaseSemantics.authority(value,roots,login.authority,anchor)}.getOrNull() ?: return null
        } else {
            val encoded=Canonical.encode(JsonObject(roots.mapValues {JsonPrimitive(it.value)}))
            Policy.hash("syn443/adaptive-strict-envelope/v1\n"+value.envelope+"\n"+login.authority+"\n"+encoded)
        }
        return AdaptivePolicyBinding.fromVerified(value,authority,deadline,currentBoot)
    }

    private fun validateLaunch(value: Verified) {
        val material = overlay(value.payload.contentHash)
        val plan = value.restrictedNetBird
        if (plan == null) EngineConfig.validateAssigned(value.engineConfig, material)
        else {
            require(Policy.NETBIRD_RESTRICTED in value.payload.requiredCapabilities &&
                value.cellularDetection != null && plan.directReturnIPv4 != null)
            EngineConfig.validateHeld(value.engineConfig, requireNotNull(material), plan)
        }
    }

    fun prepare(login:LoginIntent,payload:LoginPayload,state:AssignmentState,delivery:PolicyReply?=null,
                subscriptionUntilMs:Long?=null):Prepared {
        check(Looper.myLooper()!=Looper.getMainLooper() && !Thread.currentThread().name.startsWith("Binder:"))
        payload.requireBound(login)
        val currentBoot=boot();val now=elapsed()
        val candidate=runCatching {Assignments.authorized(state,login,payload,currentBoot,now,true).also {
            validateLaunch(it)
        }}.getOrNull()
        val candidateDeadline=if(candidate==null)0 else Math.addExact(now,candidate.payload.offlineUntilMs-checkNotNull(state.time).window(currentBoot,now).upperMs)
        val permit=runCatching {Assignments.permit(state,login,payload,currentBoot,now).also {
            val v=it.authorized(login,state,currentBoot,now)
            validateLaunch(v)
        }}.getOrNull()
        val anchor=if(candidate!=null || permit!=null) {
            runCatching {anchorFingerprint()}.getOrNull()?.takeIf { value ->
                value.matches(Regex("[a-f0-9]{64}")) || value.matches(Regex("[A-Za-z0-9_-]{43}")) &&
                    runCatching {Policy.decode64(value).size==32}.getOrDefault(false)
            }
        } else null
        val candidateBinding=bindingFor(candidate,candidateDeadline,login,payload.bootstrap.roots,currentBoot,anchor)
        val active=permit?.authorized(login,state,currentBoot,now)
        val permitBinding=permit?.let {bindingFor(active,it.deadlineElapsed,login,payload.bootstrap.roots,currentBoot,anchor)}
        val previous = value?.takeIf { sameIdentity(login, it.login) }
        val entries = setOfNotNull(state.journal.active, state.journal.candidate)
        val scopes = previous?.measurementScopes.orEmpty().filterKeys { it in entries }.toMutableMap()
        val received = delivery?.let { reply ->
            reply.measurementScope?.takeIf { it.envelope == reply.envelope && it.envelope in entries }
        }
        if (delivery != null) {
            if (received == null) scopes.remove(delivery.envelope) else scopes[received.envelope] = received
        }
        // An omitted or replaced witness revokes reuse of an already detached
        // history, even if no probe callback has observed this delivery yet.
        val priorScope = previous?.let { view -> view.state.journal.desired?.let { view.measurementScopes[it] } }
        val continuity = previous?.measurementContinuity?.takeIf {
            delivery == null || received != null && received.scope == priorScope?.scope && received.signer == priorScope?.signer
        } ?: MeasurementContinuity()
        val activeScope = active?.let { scopes[it.envelope] }
        val failoverMeasurements=if (anchor != null && permit != null && active != null && activeScope != null &&
            state.journal.phase == "committed" && active.envelope == state.journal.active) {
            active.decisionProgram?.let { program ->
                runCatching {
                    FailoverMeasurementBinding(active.payload.revision, state.journal.activationGeneration, active.payload.contentHash,
                        PolicyLeaseSemantics.failoverMeasurementAuthority(active,payload.bootstrap.roots,login.authority,anchor),
                        activeScope.scope, continuity, program.revision, program.confirmations, currentBoot, permit.deadlineElapsed)
                }.getOrNull()
            }
        } else null
        val lastWorking = state.journal.lastGood?.let { raw ->
            val known = candidate?.takeIf { it.envelope == raw }
                ?: permit?.authorized(login,state,currentBoot,now)?.takeIf { it.envelope == raw }
            if (known != null) known.payload.let { Assignments.LastWorkingPolicy(it.revision,it.algorithmRevision,it.offlineUntilMs) }
            else runCatching { Assignments.lastWorkingPolicy(state,login,payload,currentBoot,now) }.getOrNull()
        }
        val history = if (state.journal.phase == "committed" && active != null && permit != null) {
            val binding = listOf("syn443-route-failure-owner-v1", login.authority, login.ownerTag, login.deviceId,
                login.thumbprint, login.generation.toString(), login.reauthRevision.toString()).joinToString("\u0000")
            HistoryAdmission(RouteFailureHistory.Scope(Policy.hash(binding), currentBoot),
                Ticket(login.generation, login.policyHash, state.journal.activationGeneration, login.reauthRevision),
                active.payload.contentHash, now, permit.deadlineElapsed,
                state.time, active.payload.notBeforeMs, active.payload.offlineUntilMs)
        } else null
        // A private label is admitted from the exact selected journal record.
        // Never derive a provider deadline from an ordinary lease timeout.
        val expiry = subscriptionUntilMs?.takeIf { until ->
            val j = state.journal
            until > 0L && until % 1000L == 0L && login.hasCachedPolicyPhase() &&
                j.desired != null && j.active == j.desired && j.candidate == null &&
                (j.phase == "committed" || j.phase == "degraded") &&
                state.applyBoot == -1 && state.applyDeadlineElapsed == 0L &&
                (active == null || active.payload.offlineUntilMs == until) &&
                (delivery == null || delivery.envelope == j.desired && delivery.subscriptionUntilMs == until) &&
                login.policyHash == Identity.hash(checkNotNull(j.desired).toByteArray(Charsets.UTF_8))
        }
        return Prepared(login,state,candidate,candidateDeadline,permit,candidateBinding,permitBinding,lastWorking,
            failoverMeasurements,scopes,continuity,history,expiry)
    }
    fun prepareOffline(login: LoginIntent, state: AssignmentState, permit: AssignmentPermit, roots: Map<String, String>): Prepared {
        check(Looper.myLooper()!=Looper.getMainLooper() && !Thread.currentThread().name.startsWith("Binder:"))
        require(permit.offlineOnly)
        val currentBoot = boot()
        val active = permit.authorized(login, state, currentBoot, elapsed())
        require(usable(active))
        validateLaunch(active)
        val binding = bindingFor(active, permit.deadlineElapsed, login, roots, currentBoot, null)
        val policy = active.payload
        return Prepared(login, state, null, 0, permit, null, binding,
            Assignments.LastWorkingPolicy(policy.revision, policy.algorithmRevision, policy.offlineUntilMs))
    }
    /** Caller must hold its current-generation fence; preparation never holds that lock. */
    fun publish(prepared:Prepared) {
        value?.measurementContinuity?.takeUnless { it === prepared.measurementContinuity }?.invalidate()
        if (value !== prepared) revokeHistoryAdmission()
        value=prepared
    }
    private fun sameIdentity(a: LoginIntent, b: LoginIntent): Boolean =
        a.generation == b.generation && a.authority == b.authority && a.deviceId == b.deviceId &&
            a.thumbprint == b.thumbprint && a.ownerTag == b.ownerTag && a.reauthRevision == b.reauthRevision

    private fun current(login:LoginIntent):Prepared {
        LoginRecovery.validate(login)
        val view=checkNotNull(value)
        if (view.permit?.offlineOnly == true) view.permit.authorized(login, view.state, boot(), elapsed())
        else require(login.hasCachedPolicyPhase())
        require(sameIdentity(login, view.login) && login.policyHash==view.login.policyHash)
        return view
    }
    fun ticket(login:LoginIntent):Ticket {
        val view=current(login)
        return Ticket(login.generation,login.policyHash,view.state.journal.activationGeneration,login.reauthRevision)
    }
    /** RAM-only observation fence. Preparation already checked actual BOOT_COUNT on
     * the worker; this process cannot survive reboot. Keep current overlay authority. */
    fun pendingActivationReport(login:LoginIntent,hash:String):Ticket? = runCatching {
        val view=current(login);val state=view.state;val journal=state.journal
        require(login.phase==LoginPhase.POLICY_CACHED && state.activationReport==null &&
            journal.phase in setOf("committed","degraded") && journal.candidate==null && journal.active==journal.desired)
        val time=checkNotNull(state.time);val now=elapsed()
        val active=checkNotNull(view.permit).authorized(login,state,time.boot,now)
        val window=time.window(time.boot,now)
        require(active.envelope==journal.active && active.payload.contentHash==hash && usable(active) &&
            active.payload.notBeforeMs<=window.lowerMs && window.upperMs<active.payload.offlineUntilMs && value===view)
        Ticket(login.generation,login.policyHash,journal.activationGeneration,login.reauthRevision)
    }.getOrNull()
    fun contains(login:LoginIntent,state:AssignmentState):Boolean = runCatching {current(login).state==state}.getOrDefault(false)
    fun read(login:LoginIntent):Prepared = current(login)
    fun historyPermit(login: LoginIntent, now: Long): HistoryAdmission? = runCatching {
        require(login.phase == LoginPhase.POLICY_CACHED)
        current(login).history?.takeIf { it.current(now) }
    }.getOrNull()
    fun historyAdmission(ticket: Ticket, contentHash: String, now: Long): HistoryAdmission? =
        value?.history?.takeIf { it.ticket == ticket && it.contentHash == contentHash && it.current(now) }
    fun hasDiagnosticPermit(permit:AssignmentPermit):Boolean = value?.permit===permit
    /** Worker-only capture; subsequent authority gates use this exact prepared
     * object and the caller's revocable login fence, never a staged candidate. */
    fun assignedRouteDiagnostic(login: LoginIntent, command: io.syn443.policy.VerifiedAssignedRouteDiagnosticPermit,
                                currentBoot: Int, identityCurrent: () -> Boolean): AssignedRouteDiagnosticAuthority? = runCatching {
        require(login.phase == LoginPhase.POLICY_CACHED)
        val view = current(login)
        require(view.state.journal.phase == "committed")
        val lease = checkNotNull(view.permit)
        val now = elapsed()
        val active = lease.authorized(login, view.state, currentBoot, now)
        require(active.envelope == view.state.journal.active && usable(active))
        AssignedRouteDiagnosticAuthority.capture(command, active, view.state.journal.activationGeneration,
            login.deviceId, login.thumbprint, currentBoot, checkNotNull(view.state.time), now, lease.deadlineElapsed) {
            value === view && identityCurrent() && usable(active)
        }
    }.getOrNull()
    fun advisoryAssignment(login: LoginIntent, hash: String): AdvisoryAssignment? = runCatching {
        val view = current(login)
        val journal = view.state.journal
        require(journal.phase == "committed")
        val permit = checkNotNull(view.permit)
        val currentBoot = boot()
        val verified = permit.authorized(login, view.state, currentBoot, elapsed())
        val payload = verified.payload
        require(value === view && usable(verified) && payload.operation == "configure" &&
            payload.contentHash == hash && payload.targetDevice == login.deviceId &&
            payload.keyThumbprint == login.thumbprint && payload.securityEpoch >= journal.epoch &&
            payload.revision >= journal.floor && Policy.ROUTE_ADAPTIVE_TCP in payload.requiredCapabilities)
        AdvisoryAssignment(permit, login.deviceId, login.thumbprint, currentBoot, journal.activationGeneration,
            payload.revision, payload.securityEpoch, payload.revocationFloor)
    }.getOrNull()
    fun lastWorkingPolicy(login:LoginIntent,expected:AssignmentState):Assignments.LastWorkingPolicy? = runCatching {
        val view=current(login)
        require(view.state==expected)
        val pair=checkNotNull(view.lastWorking)
        val window=checkNotNull(view.state.time).window(boot(),elapsed())
        require(window.upperMs < pair.offlineUntilMs)
        pair
    }.getOrNull()
    /** Advisory only. Revision history and a staged candidate are not permits. */
    fun rollbackLeaseCoversCandidate(login: LoginIntent): Boolean = runCatching {
        val view = current(login)
        val state = view.state
        require(state.journal.phase == "prepared")
        val candidate = checkNotNull(view.candidate)
        require(candidate.envelope == state.journal.candidate && usable(candidate))
        val now = elapsed()
        val currentBoot = boot()
        val time = checkNotNull(state.time)
        require(time.isCurrent(currentBoot, now))
        val deadline = Math.addExact(now, candidate.payload.activation.timeoutSeconds * 1000L)
        require(deadline < view.candidateDeadline)
        val permit = checkNotNull(view.permit)
        val fallback = permit.authorized(login, state, currentBoot, deadline)
        require(fallback.envelope == state.journal.lastGood)
        // Managed overlays have independently changing credential authority.
        require("overlay.credentials.v1" !in fallback.payload.requiredCapabilities)
        val upper = time.window(currentBoot, deadline).upperMs
        upper < minOf(candidate.payload.offlineUntilMs, fallback.payload.offlineUntilMs) && value === view
    }.getOrDefault(false)

    fun allowed(login:LoginIntent,raw:String?):Verified? = runCatching {
        val view=current(login);require(raw!=null)
        val now=elapsed();val currentBoot=boot()
        if(raw==view.candidate?.envelope) {
            require(!LoginRecovery.refreshReplayExpired(login,currentBoot,now))
            require(view.state.time?.boot==currentBoot && now>=checkNotNull(view.state.time).elapsedMs && now<view.candidateDeadline)
            checkNotNull(view.candidate).also{require(usable(it))}
        } else checkNotNull(view.permit).authorized(login,view.state,currentBoot,now).also {require(it.envelope==raw && usable(it))}
    }.getOrNull()
    fun adaptiveBinding(login:LoginIntent,raw:String?,expected:Ticket):AdaptivePolicyBinding? = runCatching {
        val view=current(login)
        require(ticket(login)==expected)
        // A validated staged candidate is not a running permission. Applying
        // executions use the parent's shorter activation deadline, not merely
        // the candidate's signed offline lease.
        val verified=checkNotNull(view.permit).authorized(login,view.state,boot(),elapsed())
        require(raw==verified.envelope && usable(verified))
        val binding=checkNotNull(view.permitBinding)
        val now=elapsed();val currentBoot=boot()
        require(value===view && binding.revision==verified.payload.revision && binding.contentHash==verified.payload.contentHash &&
            view.state.time?.boot==currentBoot && binding.boot==currentBoot && now>=checkNotNull(view.state.time).elapsedMs && now<binding.leaseDeadlineElapsed)
        binding
    }.getOrNull()
    fun failoverMeasurementBinding(login: LoginIntent, raw: String, expected: Ticket): FailoverMeasurementBinding? = runCatching {
        val view = current(login)
        require(ticket(login) == expected && view.state.journal.phase == "committed" && view.state.journal.active == raw)
        val now = elapsed()
        val currentBoot = boot()
        val verified = checkNotNull(view.permit).authorized(login, view.state, currentBoot, now)
        val binding = checkNotNull(view.failoverMeasurements)
        require(value === view && verified.envelope == raw && binding.revision == verified.payload.revision &&
            binding.activation == expected.activation &&
            binding.contentHash == verified.payload.contentHash && binding.boot == currentBoot && now < binding.leaseDeadlineElapsed)
        binding
    }.getOrNull()
    fun config(login:LoginIntent):String {
        val view=current(login)
        return checkNotNull(view.permit).authorized(login,view.state,boot(),elapsed()).also{require(usable(it))}.engineConfig
    }
    fun leaseDeadline(login:LoginIntent,hash:String):Long {
        val view=current(login);val permit=checkNotNull(view.permit)
        require(permit.authorized(login,view.state,boot(),elapsed()).let{it.payload.contentHash==hash && usable(it)})
        return permit.deadlineElapsed
    }
    // Only the private account view asks this question. The upper clock
    // bound retires VPN authority first. The lower bound proves expiry later.
    internal fun subscriptionExpired(login: LoginIntent): Boolean = runCatching {
        val view = current(login)
        val until = view.subscriptionUntilMs ?: return false
        val currentBoot = boot()
        val now = elapsed()
        if (!login.hasCachedPolicyPhase() || LoginRecovery.refreshReplayExpired(login, currentBoot, now) ||
            view.permit?.offlineOnly == true || view.candidate != null) return false
        val window = checkNotNull(view.state.time).window(currentBoot, now)
        window.lowerMs >= until && (view.permit == null || now >= view.permit.deadlineElapsed) && value === view
    }.getOrDefault(false)

    fun status(login:LoginIntent):JSONObject = runCatching {
        val view=current(login);val now=elapsed()
        val currentBoot=boot()
        val candidateValid=view.candidate!=null && !LoginRecovery.refreshReplayExpired(login,currentBoot,now) &&
            view.state.time?.boot==currentBoot && now>=checkNotNull(view.state.time).elapsedMs && now<view.candidateDeadline && launchable(view.candidate)
        val runtimeValid=runCatching {checkNotNull(view.permit).authorized(login,view.state,boot(),now).also{require(usable(it))}}.isSuccess
        JSONObject().put("phase",view.state.journal.phase).put("revision",view.state.journal.maxRevision)
            .put("candidateValidated",candidateValid).put("runtimeAuthorized",runtimeValid)
    }.getOrElse {JSONObject().put("phase","unavailable").put("candidateValidated",false).put("runtimeAuthorized",false)}
}
