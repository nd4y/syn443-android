package io.syn443.android.vpn

import io.syn443.decision.AdaptiveRuntime
import io.syn443.decision.AdaptiveProbeBudget
import io.syn443.decision.Context
import io.syn443.decision.Decision
import io.syn443.decision.NetworkMode
import io.syn443.decision.PathHealthKey
import io.syn443.decision.PathStabilityHistory
import io.syn443.decision.PathReadiness
import io.syn443.decision.PlannedPath
import io.syn443.decision.ProbeVerdict
import io.syn443.decision.RouteFrontier
import io.syn443.decision.RouteHealthMemory
import io.syn443.policy.Policy
import io.syn443.recovery.PhysicalTransport
import io.syn443.recovery.RouteFailureCause
import io.syn443.recovery.RouteScope
import kotlinx.serialization.json.jsonObject
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

/** Handler-confined policy coordinator. A plan/score never authorizes packets;
 * only the actual native worker's one-use receipt can commit a path. */
internal class ManagedAdaptiveRoutes private constructor(private val wire:AdaptiveRuntime,private val priorityTag:String,
    private val budget:AdaptiveStartAdmission) {
    private data class CurrentFailure(val path:PlannedPath,val attempt:Long,val completedAt:Long,val nativeEpoch:Long,val nativeScope:String,
        val pathAttributable:Boolean,val checkCode:String,val target:RouteSnapshot.AdaptiveTarget?)
    private class ManualCheck(val ticket:String,val group:String,val pathId:String,val expiresAt:Long,
        val revision:Long?=null,val onFinish:((String)->Unit)?=null,
        val latestStart:Long=Decision.MAX_TIME)
    // A hint only orders a future probe. Its timestamp is the original native measurement.
    private data class WarmPath(val hops: List<String>, val measuredAt: Long) {
        fun fresh(now: Long) = now - measuredAt in 0L until 120_000L
    }
    private data class FrontierCandidate(val path: PlannedPath, val exhausted: Boolean) {
        var rejectedTrialUntil: Long? = null
    }

    private data class Group(var frontier:RouteFrontier?=null,var current:PlannedPath?=null,
        var frontierCandidate:FrontierCandidate?=null,
        var emptyPages:Int=0,var onlyFenced:Boolean=true,var firstRetryAt:Long?=null,
        var measuredAt:Long=0,var latency:Long=0,var nextAt:Long=0,var exploreAt:Long=0,
        var selectedAt:Long=0,var improvementPath:PlannedPath?=null,var improvementCount:Int=0,
        var improvementAt:Long=0,var recheckFailed:Boolean=false,
        var failure:CurrentFailure?=null,var selectionToken:Long=0,var hintSequence:Long=0,var urgentRecheck:Boolean=false,var forceCheck:Boolean=false,
        var activationStarted:Long=0,
        var diagnosticIngress:IngressKey?=null,
        var search:AdaptiveSearchState=AdaptiveSearchState.WAITING_CONTEXT) {
        // Native selection advances even when committing the same path. A
        // stale acknowledgement cannot renew a selector's measured dial.
        private var highestSelection = 0L
        fun recordSelection(token: Long) {
            selectionToken = if (token > highestSelection) token else 0L
            highestSelection = maxOf(highestSelection, selectionToken)
            hintSequence = 0L
        }
        fun resetSelection() {
            highestSelection = 0L
            recordSelection(0L)
        }
        private var nextHint: WarmPath? = null
        private var improvingConfidence = false
        var frontierHints: List<List<String>> = emptyList()
            private set

        fun prepareRecheck(now: Long, compatible: Boolean) {
            val path = current
            nextHint = when {
                !compatible || recheckFailed || urgentRecheck || failure != null -> null
                path != null -> WarmPath(path.hops.toList(), measuredAt).takeIf { it.fresh(now) }
                else -> nextHint?.takeIf { it.fresh(now) }
            }
            frontierHints = emptyList()
            frontierCandidate = null
        }

        fun beginFrontier(now: Long) {
            frontierHints = listOfNotNull(nextHint?.takeIf { it.fresh(now) }?.hops)
            nextHint = null
        }

        fun clearImprovement() {
            improvementPath=null
            improvementCount=0
            improvementAt=0
            improvingConfidence=false
        }

        fun improved(path:PlannedPath,now:Long,byConfidence:Boolean=false):Boolean {
            val consecutive=improvementPath?.id==path.id && improvingConfidence==byConfidence && now-improvementAt in 1..30_000
            improvementCount=if(consecutive) (improvementCount+1).coerceAtMost(3) else 1
            improvementPath=path
            improvementAt=now
            improvingConfidence=byConfidence
            return improvementCount==3 && now-selectedAt>=60_000
        }
    }
    private class OptionalProbe(val allowed: () -> Boolean) {
        var interrupted = false
        fun eligible() = !interrupted && runCatching { allowed() }.getOrDefault(false)
    }
    private data class Pending(val request:String,val group:String,val path:PlannedPath,val attempt:Long,val startedAt:Long,
        val nativeEpoch:Long,val nativeScope:String,val frontierCandidate:FrontierCandidate?,
        val manual:ManualCheck?=null, val optional:OptionalProbe?=null,
        var action:String="probe",var latency:Long=0,var receipt:String="",var retries:Int=0,
         var recovery:CurrentFailure?=null,var ingressRecovery:IngressReplacement?=null,
         var checkPlan:JSONObject?=null,var retryUntil:Long?=null,var measuredAt:Long=startedAt)
    private data class PendingAdmission(val request:String,val group:String,val path:PlannedPath,val attempt:Long,
        val startedAt:Long,val context:Context,val scope:RouteScope?,val mode:NetworkMode,
        val nativeEpoch:Long,val nativeScope:String,val leaseDeadlineElapsed:Long?,val explore:Boolean,
        val frontierCandidate:FrontierCandidate?,val manual:ManualCheck?,
        val optional:OptionalProbe?,val isCurrent:()->Boolean,val handoff:(JSONObject,Long)->Boolean)
    private data class GroupChoice(val routine:Boolean,val manual:ManualCheck?,val explore:Boolean,
        val preferred:PlannedPath?,val incumbentRecheck:Boolean) {
        val priority get() = when {
            !routine -> ProbePriority.RECOVERY
            incumbentRecheck -> ProbePriority.ACTIVE
            manual != null -> ProbePriority.MANUAL
            else -> ProbePriority.EXPLORATION
        }
    }

    internal enum class ProbePriority { RECOVERY, ACTIVE, MANUAL, EXPLORATION }

    /** One handler turn only. Equal priorities retain the mixed route's first
     * opportunity, throttled by the service to at most one start per 10s. */
    internal class MixedTurn(candidate: RouteSnapshot.MixedCandidate, manual: String?, private val submit: () -> Boolean) {
        private val priority = when {
            !candidate.routine -> ProbePriority.RECOVERY
            candidate.id == manual -> ProbePriority.MANUAL
            candidate.required -> ProbePriority.ACTIVE
            else -> ProbePriority.EXPLORATION
        }
        private var waiting = true
        fun offerBefore(other: ProbePriority): Boolean {
            if (!waiting || priority > other) return false
            waiting = false
            return submit()
        }
        fun defer() { waiting = false }
    }
    private val groups=wire.graph.groupIDs().associateWith {Group()}
    private val order=groups.keys.sortedWith(compareBy<String>({wire.groupTags()[it]!=priorityTag},{it}))
    private var context:Context?=null
    private var routeScope:RouteScope?=null
    private val stability = PathStabilityHistory()
    private var memory:RouteHealthMemory?=null
    // Ephemeral dependency evidence, never a verdict about a downstream exit.
    // The exact wire/profile identity is part of Context.dependencyHash.
    private data class IngressKey(val context:Context,val route:RouteScope,val mode:NetworkMode,
        val nativeEpoch:Long,val nativeScope:String,val policyScope:String,val firstHop:String)
    private data class IngressReplacement(val key:IngressKey,val incumbent:String,val selectionToken:Long,
        val selectedAt:Long,val until:Long)
    private val ingressFences=HashMap<IngressKey,Long>()
    var homeProofUntil=0L
        set(value) {
            if (value != field) restrictedAckAt = -1L
            field = value
        }
    var modeOverrideUntil=0L
        set(value) {
            if (value != field) restrictedAckAt = -1L
            field = value
        }
    internal data class RestrictedProbeOwner(
        val nativeEpoch: Long, val nativeScope: String, val modeUntilBootMs: Long,
        val homeProofUntilBootMs: Long = 0L,
    ) {
        override fun toString() = "RestrictedProbeOwner([redacted])"
    }
    private var restrictedOwner: RestrictedProbeOwner? = null
    private var restrictedAckAt = -1L
    private class CompletedProbe(val request: String, val group: String, val hops: List<String>, val code: String)
    private var completedProbe: CompletedProbe? = null
    private var mode=NetworkMode.WIFI
    private var policyScope=""
    private var nativeEpoch=0L
    private var expectedResetEpoch=0L
    private var nativeScope=""
    private var observedNativeScope=""
    private var drainingSince:Long?=null
    private var nativeRunning=false
    private var nativeReady=false
    private var pending:Pending?=null
    private var pendingAdmission:PendingAdmission?=null
    private var manualCheck:ManualCheck?=null
    private var attempt=0L
    private var groupCursor=0
    private val cpuYields=HashSet<String>()
    private var policyRevision=0L
    private var boundPolicy:AdaptivePolicyBinding?=null
    private var boundPhysicalPathToken:PhysicalPathToken?=null
    private var boundModeStamp:String?=null
    private var previousPolicyScope=""
    private var retireOwner=false
    private var lastCommandAt=Long.MIN_VALUE/2
    private var lastNow=0L
    private val maintenanceCadence=budget.routineCadence(groups.size)

    fun bind(scope:RouteScope,networkMode:NetworkMode,revision:Long) {
        require(revision>0)
        if(boundPolicy==null && routeScope==scope && mode==networkMode && policyRevision==revision)return
        boundPolicy=null;boundPhysicalPathToken=null;boundModeStamp=null
        reset(scope,networkMode,revision,null)
    }
    /** Pure lease renewal labels the same live execution; it is not a native
     * lease acknowledgement, receipt or permission to revive an expired box. */
    fun bind(scope:RouteScope,networkMode:NetworkMode,binding:AdaptivePolicyBinding,now:Long) {
        bind(scope,networkMode,binding,now,null)
    }
    /** The opaque token proves only continuity of the observed OS path inside
     * this live service. It carries no selection, route or network authority. */
    fun bind(scope:RouteScope,networkMode:NetworkMode,binding:AdaptivePolicyBinding,now:Long,
        physicalPathToken:PhysicalPathToken?, modeStamp:String?=null) {
        if(!advanceClock(now)) {publishSearch();return}
        if(now>=binding.leaseDeadlineElapsed) {retireOwner=true;publishSearch();return}
        val previous=boundPolicy
        if(previous!=null && routeScope?.engine==scope.engine &&
            (previous.boot!=binding.boot || now>=previous.leaseDeadlineElapsed || binding.revision<policyRevision)) {
            retireOwner=true;publishSearch();return
        }
        if(previous!=null && routeScope==scope && mode==networkMode &&
            physicalPathToken===boundPhysicalPathToken &&
            binding.revision>=policyRevision && binding.contentHash==previous.contentHash &&
            binding.semanticAuthority==previous.semanticAuthority) {
            if (modeStamp != boundModeStamp || binding.revision != previous.revision ||
                binding.leaseDeadlineElapsed != previous.leaseDeadlineElapsed ||
                binding.cellularDetection?.contentHash != previous.cellularDetection?.contentHash ||
                binding.restrictedNetBird?.restrictedDetour != previous.restrictedNetBird?.restrictedDetour ||
                binding.restrictedNetBird?.managementOrigin != previous.restrictedNetBird?.managementOrigin ||
                binding.restrictedNetBird?.directReturnIPv4 != previous.restrictedNetBird?.directReturnIPv4 ||
                binding.restrictedNetBird?.overlayTag != previous.restrictedNetBird?.overlayTag) restrictedAckAt = -1L
            boundPolicy=binding;policyRevision=binding.revision;boundModeStamp=modeStamp
            if(manualCheck?.revision?.let {it!=policyRevision}==true)publishSearch()
            return
        }
        val oldScope=routeScope
        val compatibleFailures=previous!=null && oldScope!=null && physicalPathToken!=null &&
            physicalPathToken===boundPhysicalPathToken && mode==networkMode &&
            oldScope.intent==scope.intent && oldScope.activation==scope.activation &&
            oldScope.config==scope.config && oldScope.engine==scope.engine &&
            binding.boot==previous.boot && binding.revision>=policyRevision &&
            binding.contentHash==previous.contentHash && binding.semanticAuthority==previous.semanticAuthority &&
            now<previous.leaseDeadlineElapsed && now<binding.leaseDeadlineElapsed
        if(compatibleFailures && oldScope!=null && scope.network<oldScope.network) {
            // A delayed metadata bind must not replace current cooldown with
            // either an older context or a fresh empty history.
            publishSearch();return
        }
        val preserveFailures=compatibleFailures && oldScope!=null && scope.network>oldScope.network
        if(reset(scope,networkMode,binding.revision,binding.semanticAuthority,preserveFailures)) {
            boundPolicy=binding;boundPhysicalPathToken=physicalPathToken;boundModeStamp=modeStamp
        }
    }
    private fun reset(scope:RouteScope,networkMode:NetworkMode,revision:Long,authority:String?,preserveFailures:Boolean=false):Boolean {
        val semantic=authority?.let {"|$it"} ?: ""
        val next=Context(scope.network,scope.activation,"r-$revision",Policy.ADAPTIVE_ALGORITHM,
            scope.intent,Policy.hash("${scope.intent}|${scope.network}|${scope.activation}|${scope.engine}|${scope.config}|${wire.hash}|$networkMode|$revision$semantic"))
        require(Decision.validContext(next))
        val nextMemory=if(preserveFailures) {
            val carried=memory?.forkFailureFences(checkNotNull(context),next,lastNow)
            if(carried==null) {
                // Failure to transfer an eligible fence must not silently
                // create an empty history. Keep the old owner retired.
                retireOwner=true;RouteSnapshot.adaptiveOwnerChanged(scope,wire.groupTags().values.toSet());publishSearch();return false
            }
            carried
        } else RouteHealthMemory(next)
        val sameEngine=routeScope?.engine==scope.engine
        previousPolicyScope=if(sameEngine)policyScope else ""
        if(!sameEngine) {nativeEpoch=0;expectedResetEpoch=0;retireOwner=false}
        context=next;routeScope=scope;mode=networkMode;policyRevision=revision;policyScope=next.dependencyHash
        stability.clear()
        ingressFences.clear()
        memory=nextMemory;pending=null;pendingAdmission=null;nativeReady=false;nativeScope="";observedNativeScope="";drainingSince=null
        restrictedOwner=null;restrictedAckAt=-1L;completedProbe=null
        finishManual(manualCheck)
        groupCursor=0;cpuYields.clear()
        groups.values.forEach { it.prepareRecheck(lastNow, preserveFailures) }
        groups.values.forEach {it.frontier=null;it.current=null;it.measuredAt=0;it.nextAt=0;it.clearImprovement();it.recheckFailed=false;it.failure=null;it.resetSelection();it.urgentRecheck=false;it.forceCheck=false}
        groups.values.forEach {it.search=AdaptiveSearchState.WAITING_CONTEXT;it.diagnosticIngress=null}
        RouteSnapshot.adaptiveOwnerChanged(scope,wire.groupTags().values.toSet())
        publishSearch()
        return true
    }
    private fun markSearch(id:String,state:AdaptiveSearchState) {
        val group=groups.getValue(id)
        if(group.search!=AdaptiveSearchState.VERIFIED || lastNow-group.measuredAt !in 0..120_000)group.search=state
    }

    /** Called only by the service handler. An observed incumbent must still be native-owned. */
    fun advisoryCandidates(scope: RouteScope, revision: Long, now: Long): List<AdvisoryRouteCandidate> {
        if (routeScope != scope || !nativeReady || retireOwner || drainingSince != null ||
            nativeEpoch <= 0 || nativeScope.isEmpty() || nativeScope != observedNativeScope ||
            expectedResetEpoch != 0L || revision != policyRevision || now < lastNow ||
            now >= (boundPolicy?.leaseDeadlineElapsed ?: 0L) ||
            mode == NetworkMode.HOME_WIFI && now >= homeProofUntil ||
            mode != NetworkMode.HOME_WIFI && modeOverrideUntil > 0 && now >= modeOverrideUntil) return emptyList()
        return order.mapNotNull { id -> advisoryCandidate(scope, id) }
    }

    fun resetAdvisory(expected: AdvisoryRouteCandidate, now: Long, authorize: (() -> Boolean) -> Boolean): Boolean {
        if (expected !in advisoryCandidates(expected.scope, expected.policyRevision, now)) return false
        val key = PathHealthKey(expected.path, checkNotNull(wire.graph.groupInfo(expected.group)).intent, expected.group)
        // The admin owner must consume the receipt and execute this callback on
        // this turn while its foreground/session fence is still held.
        return authorize {
            val reset = stability.resetAdvisory(key, now)
            if (reset) RouteSnapshot.clearStability(expected.scope, wire.groupTags().getValue(expected.group))
            reset
        }
    }

    private fun advisoryCandidate(scope: RouteScope, id: String): AdvisoryRouteCandidate? {
        val group = groups.getValue(id)
        val path = group.current ?: return null
        if (group.selectionToken <= 0) return null
        return AdvisoryRouteCandidate(scope, id, path.id, wire.groupTags().getValue(id).take(80),
            path.hops.joinToString(" → ").take(160), group.selectionToken, nativeEpoch, nativeScope, policyScope, policyRevision)
    }
    /** Publish owned diagnostics and retire stale tickets without starting checks. */
    private fun publishSearch(heartbeat: JSONObject? = null) {
        expireAddressedManual()
        val scope=routeScope ?: return
        val waiting=retireOwner || !nativeReady || nativeScope.isEmpty() || drainingSince!=null
        val dependencies = if (waiting) emptyMap() else order.mapNotNull { id ->
            val key = groups.getValue(id).diagnosticIngress ?: return@mapNotNull null
            if (key != IngressKey(checkNotNull(context), scope, mode, nativeEpoch, nativeScope, policyScope, key.firstHop)) return@mapNotNull null
            val until = ingressFences[key] ?: return@mapNotNull null
            IngressDependencyCooldown.create(lastNow, until)?.let { wire.groupTags().getValue(id) to it }
        }.toMap()
        val selected = if (waiting) emptyMap() else order.mapNotNull { id ->
            val group = groups.getValue(id)
            val current = group.current ?: return@mapNotNull null
            if (group.search != AdaptiveSearchState.VERIFIED) return@mapNotNull null
            AdaptiveDialCommit.from(id, nativeScope, group.selectionToken, current.hops)?.let {
                wire.groupTags().getValue(id) to it
            }
        }.toMap()
        // A selected ACK and its first TCP reply may arrive in the same heartbeat.
        val replies = heartbeat?.let { AdaptiveTcpReply.read(it, wire.groupTags(), selected, lastNow) }
        RouteSnapshot.adaptiveSearch(scope,order.associate {id->wire.groupTags().getValue(id) to
            if(waiting)AdaptiveSearchState.WAITING_CONTEXT else groups.getValue(id).search}, dependencies, selected, replies)
        // A callback-owned ticket can be cancelled only through its addressed job.
        val request=manualCheck?.takeUnless {waiting || it.onFinish!=null}
        val work=pending?.takeIf {request!=null && it.manual===request}
        RouteSnapshot.adaptiveManual(scope,request?.let {wire.groupTags().getValue(it.group)},
            request?.ticket,work?.action=="cancel",work==null || work.action in setOf("probe","cancel"))
    }
    fun controlFrame():String {check(policyScope.isNotEmpty());return JSONObject().put("schemaVersion",1).put("scope",policyScope).put("mode",mode.name).toString()}
    private fun send(command:JSONObject,now:Long,dispatch:(String)->Unit) {
        lastCommandAt=now
        dispatch(JSONObject().put("kind","adaptive").put("commandJson",command.toString()).toString())
    }
    private fun frame(command:String)=JSONObject().put("command",command).put("nativeEpoch",nativeEpoch).put("scope",nativeScope)
    private fun advanceClock(now:Long):Boolean {
        if(now !in lastNow..(Decision.MAX_TIME-600_000)) {
            retireOwner=true
            expireAddressedManual()
            return false
        }
        lastNow=now
        return true
    }
    private fun recoveryFailure(group:Group,work:Pending,now:Long):CurrentFailure?=group.failure?.takeIf {
        group.current?.id==it.path.id && work.path.id!=it.path.id && work.startedAt>=it.completedAt &&
            now-it.completedAt in 0..30_000 && nativeEpoch==it.nativeEpoch && nativeScope==it.nativeScope &&
            work.nativeEpoch==it.nativeEpoch && work.nativeScope==it.nativeScope
    }
    private fun safeInteger(raw:JSONObject,name:String):Long? {
        val value=raw.opt(name)
        if(value !is Int && value !is Long)return null
        return (value as Number).toLong().takeIf {it in 1..9_007_199_254_740_991L}
    }
    /** A passive symptom requests a fresh check, never a route verdict. The
     * outer report already binds the current native and policy scopes. */
    private fun recheckHints(raw:JSONObject,now:Long) {
        if(!raw.has("recheckHints"))return
        val values=raw.optJSONArray("recheckHints") ?: return
        if(values.length()>16)return
        data class Hint(val group:String,val token:Long,val sequence:Long,val completed:Long)
        val hints=ArrayList<Hint>(values.length())
        val seen=HashSet<String>()
        for(index in 0 until values.length()) {
            val value=values.optJSONObject(index) ?: return
            if(value.keys().asSequence().toSet()!=setOf("group","selectionToken","sequence","completedBootMs","code"))return
            val group=value.opt("group") as? String ?: return
            if(group !in groups || !seen.add(group) || value.opt("code")!="traffic_network_failure")return
            hints+=Hint(group,safeInteger(value,"selectionToken") ?: return,safeInteger(value,"sequence") ?: return,
                safeInteger(value,"completedBootMs") ?: return)
        }
        for(hint in hints) {
            val group=groups.getValue(hint.group)
            if(group.current==null || group.selectionToken!=hint.token || hint.sequence<=group.hintSequence ||
                hint.completed>now || now-hint.completed>30_000)continue
            group.hintSequence=hint.sequence
            group.urgentRecheck=true
            group.nextAt=minOf(group.nextAt,now)
            group.clearImprovement()
        }
    }
    fun report(raw:JSONObject,now:Long,dispatch:(String)->Unit) {
        report(raw, now, dispatch) { _, _ -> }
    }

    fun report(raw: JSONObject, now: Long, dispatch: (String) -> Unit,
               onConfirmedFailure: (Long) -> Unit = {}, onReselection: (Long, NetworkMode) -> Unit) {
        // A rejected frame must not leave an earlier acknowledgement usable.
        restrictedAckAt = -1L
        var currentOwner = false
        try {
            reportCurrent(raw, now, dispatch, onConfirmedFailure, onReselection) { currentOwner = true }
        } finally {
            // Every heartbeat replaces the evidence, including absent or rejected frames.
            publishSearch(if (currentOwner) raw else JSONObject())
        }
    }
    /** A native scope change revokes selected paths even when Android's route
     * scope did not change. Negative evidence and admission debt stay owned.
     * An old pending command remains a tombstone until a current idle report
     * proves the actual native probe-worker has exited; configure is not ACK. */
    fun awaitInvalidatedOwner(epoch: Long, now: Long): Boolean {
        if (routeScope == null || retireOwner || epoch <= nativeEpoch || epoch <= expectedResetEpoch || !advanceClock(now)) return false
        expectedResetEpoch = epoch
        nativeReady = false
        nativeScope = ""
        nativeOwnerChanged(now)
        publishSearch()
        return !retireOwner
    }

    private fun nativeOwnerChanged(now:Long) {
        restrictedAckAt = -1L
        completedProbe = null
        stability.clear()
        ingressFences.clear()
        drainingSince=pending?.startedAt ?: drainingSince ?: now
        pendingAdmission=null
        finishManual(manualCheck)
        val mayRecheck = boundPhysicalPathToken != null && boundPolicy?.let { now < it.leaseDeadlineElapsed } == true
        groups.values.forEach {
            it.prepareRecheck(now, mayRecheck)
            it.frontier=null;it.current=null;it.measuredAt=0;it.latency=0;it.nextAt=now;it.exploreAt=0
            it.clearImprovement();it.recheckFailed=false;it.failure=null
            it.resetSelection();it.urgentRecheck=false;it.forceCheck=false
            it.search=AdaptiveSearchState.WAITING_CONTEXT
            it.diagnosticIngress=null
        }
        RouteSnapshot.adaptiveOwnerChanged(checkNotNull(routeScope),wire.groupTags().values.toSet())
        if(!checkNotNull(memory).revokeVerified(checkNotNull(context),now))retireOwner=true
    }
    /** invalidate/configure reset the native report before exposing a new
     * owner. An old result or traffic hint cannot establish that transition. */
    private fun nativeResetReport(raw:JSONObject):Boolean {
        if(listOf("request","group","receipt").any {raw.opt(it)!=""})return false
        if(raw.opt("code") !in setOf("idle","not_ready"))return false
        val hops=raw.optJSONArray("hops") ?: return false
        if(hops.length()!=0)return false
        return !raw.has("recheckHints") || raw.optJSONArray("recheckHints")?.length()==0
    }

    /** Native heartbeats repeat the last completed route command until the
     * next start. Match that command without retaining its receipt or callbacks.
     * Neither a selected route nor the local configure request proves ownership. */
    private fun acknowledgeRestrictedOwner(raw: JSONObject, now: Long, completed: Pending? = null) {
        val policy = boundPolicy ?: return
        val plan = policy.restrictedNetBird ?: return
        if (mode == NetworkMode.UNKNOWN) return
        val code = raw.opt("code") as? String ?: return
        if (completed != null) completedProbe = CompletedProbe(completed.request, completed.group, completed.path.hops, code)
        val age = raw.opt("workAgeMs")
        if (nativeRunning || !addressedOwnerLive(now) || raw.opt("policyScope") != policyScope ||
            (age != 0 && age != 0L) || raw.opt("groupSelected") !is Boolean) return
        // The native snapshot omits zero deadlines. Only HOME_WIFI carries
        // homeProofUntilBootMs, and it must acknowledge this exact proof.
        if (mode == NetworkMode.HOME_WIFI) {
            if (policy.homeProof == null || homeProofUntil <= now || homeProofUntil > policy.leaseDeadlineElapsed ||
                homeProofUntil - now > HomeWiFiMonitor.VALID_MS ||
                safeInteger(raw, "homeProofUntilBootMs") != homeProofUntil) return
        } else if (homeProofUntil != 0L || raw.has("homeProofUntilBootMs")) return
        if (mode != NetworkMode.CELLULAR_RESTRICTED) {
            if (plan.directReturnIPv4 == null || boundModeStamp.isNullOrBlank() ||
                modeOverrideUntil != 0L || raw.has("modeUntilBootMs")) return
        } else if (safeInteger(raw, "modeUntilBootMs") != modeOverrideUntil) return
        val prior = restrictedOwner
        // With the same policy and mode, Go derives the scope from the
        // runtime nonce and epoch. Changing only one cannot identify an owner.
        if (prior != null && (prior.nativeEpoch == nativeEpoch) != (prior.nativeScope == nativeScope)) return
        val last = completedProbe
        if (last == null) {
            if (code != "idle" || !nativeResetReport(raw) || raw.opt("groupSelected") != false ||
                raw.has("selectionToken") || raw.has("checkCompletedBootMs") || raw.has("checkCause")) return
        } else {
            // Go expires an old check_failed into probe_unavailable without a new request.
            if (code != last.code && !(last.code == "check_failed" && code == "probe_unavailable")) return
            val hops = raw.optJSONArray("hops") ?: return
            if (raw.opt("request") != last.request || raw.opt("group") != last.group ||
                hops.length() != last.hops.size || last.hops.indices.any { hops.opt(it) != last.hops[it] }) return
            when (code) {
                "selected" -> if (raw.opt("groupSelected") != true ||
                    (raw.opt("receipt") as? String)?.matches(Regex("[a-f0-9]{64}")) != true) return
                "cancelled", "discarded", "commit_rejected", "probe_unavailable", "check_failed", "exit_mismatch" ->
                    if (raw.opt("receipt") != "") return
                else -> return
            }
        }
        restrictedOwner = RestrictedProbeOwner(nativeEpoch, nativeScope, modeOverrideUntil, homeProofUntil)
        restrictedAckAt = now
    }

    /** Handler only. Return the native coordinates, never a config hash or
     * policy scope. The caller separately rechecks the actual detector proof. */
    internal fun restrictedProbeOwner(fence: OverlayHandoff.Fence, now: Long, viaVless: Boolean = false): RestrictedProbeOwner? {
        val owner = restrictedOwner ?: return null
        val policy = boundPolicy ?: return null
        val plan = policy.restrictedNetBird ?: return null
        val (scope, choice) = fence
        val route = scope.route
        val transport = when (mode) {
            NetworkMode.CELLULAR, NetworkMode.CELLULAR_RESTRICTED -> PhysicalTransport.CELLULAR
            NetworkMode.WIFI, NetworkMode.HOME_WIFI -> PhysicalTransport.WIFI
            else -> return null
        }
        if (scope.transport != transport || scope.homeUntil != homeProofUntil ||
            owner.homeProofUntilBootMs != homeProofUntil) return null
        val validUntil = if (viaVless) {
            if (mode == NetworkMode.CELLULAR_RESTRICTED || plan.directReturnIPv4 == null || modeOverrideUntil != 0L ||
                choice.stamp != boundModeStamp) return null
            if (mode == NetworkMode.HOME_WIFI && (policy.homeProof == null || homeProofUntil <= now)) return null
            policy.leaseDeadlineElapsed
        } else {
            if (mode != NetworkMode.CELLULAR_RESTRICTED || modeOverrideUntil <= 0L) return null
            modeOverrideUntil
        }
        if (restrictedAckAt < 0 || now !in lastNow..Decision.MAX_TIME || now - restrictedAckAt >= 30_000L ||
            !addressedOwnerLive(now) || nativeRunning || pending != null || pendingAdmission != null || manualCheck != null ||
            owner.nativeEpoch != nativeEpoch || owner.nativeScope != nativeScope ||
            owner.modeUntilBootMs != modeOverrideUntil || modeOverrideUntil > policy.leaseDeadlineElapsed) return null
        if (!scope.requireHandoffConfirmation || scope.physical !== boundPhysicalPathToken || scope.handle <= 0 ||
            scope.policyAuthority != policy.semanticAuthority || scope.policyRevision != policy.revision ||
            scope.lease != policy.leaseDeadlineElapsed || scope.boot != policy.boot ||
            scope.grantHash != policy.cellularDetection?.contentHash || route != routeScope ||
            route.config != policy.contentHash || route.intent <= 0 || route.network <= 0 ||
            route.activation <= 0 || route.engine.isBlank()) return null
        if (choice.effective != mode || choice.source != "automatic" || choice.stamp.isBlank() ||
            choice.until != 0L || choice.validUntil != validUntil || !choice.validAt(now) ||
            choice.scope != ManagedNetworkMode.Scope(route.intent, route.network, route.engine, route.config,
                policy.semanticAuthority, policy.boot)) return null
        return owner
    }

    // Only paths of the same live group reach here: one bound selector and check
    // plan. Beyond a shared suffix, compare cold session counts only for uniform
    // transports against a steady incumbent. Unknown costs keep latency hysteresis.
    private fun preferSetupOrLatency(candidate: PlannedPath, active: PlannedPath, faster: Boolean, steady: Boolean): Boolean {
        val candidateHops = candidate.hops
        val activeHops = active.hops
        return when {
            candidateHops.size < activeHops.size && activeHops.takeLast(candidateHops.size) == candidateHops -> true
            activeHops.size < candidateHops.size && candidateHops.takeLast(activeHops.size) == activeHops -> false
            steady && candidateHops.size != activeHops.size && wire.comparableSetup(candidateHops, activeHops) ->
                candidateHops.size < activeHops.size
            else -> faster
        }
    }

    private fun reportCurrent(raw:JSONObject,now:Long,dispatch:(String)->Unit,
                              onConfirmedFailure:(Long)->Unit, onReselection:(Long, NetworkMode)->Unit,
                              onCurrentOwner: () -> Unit) {
        if(retireOwner || context==null)return
        if(!advanceClock(now) || raw.toString().length>32768)return
        val epoch=safeInteger(raw,"nativeEpoch") ?: return
        val scope=raw.opt("scope") as? String ?: return
        if(epoch<nativeEpoch || !scope.matches(Regex("[a-f0-9]{64}")))return
        val reportedPolicy=raw.optString("policyScope")
        if(reportedPolicy!=policyScope && reportedPolicy!=previousPolicyScope)return
        val ownerChanged=nativeEpoch>0 && observedNativeScope.isNotEmpty() && (epoch!=nativeEpoch || scope!=observedNativeScope)
        val locallyRevoked = expectedResetEpoch > 0
        if (locallyRevoked && epoch < expectedResetEpoch) return
        if ((locallyRevoked || ownerChanged) && !nativeResetReport(raw)) return
        if (ownerChanged && !locallyRevoked) nativeOwnerChanged(now)
        expectedResetEpoch = 0
        nativeEpoch=epoch;observedNativeScope=scope
        if(retireOwner)return
        if(drainingSince?.let {now-it>35_000}==true) {retireOwner=true;return}
        // JSONObject.optBoolean also accepts strings and defaults missing data
        // to false. Neither proves completion of the retained native worker.
        val running=raw.opt("running") as? Boolean
        val ready=raw.opt("ready") as? Boolean
        if(running==null || ready==null) {nativeRunning=true;nativeReady=false;nativeScope="";return}
        nativeRunning=running
        if(nativeRunning && raw.optLong("workAgeMs",0)>35_000) {retireOwner=true;return}
        val home = mode == NetworkMode.HOME_WIFI
        val refreshHome = home && (homeProofUntil <= now || safeInteger(raw,"homeProofUntilBootMs") != homeProofUntil)
        val refreshOverride=!home && modeOverrideUntil>0 && (modeOverrideUntil<=now || safeInteger(raw,"modeUntilBootMs")!=modeOverrideUntil)
        if(reportedPolicy!=policyScope || !ready || refreshHome || refreshOverride) {
            nativeReady=false;nativeScope=""
            groups.values.forEach {it.search=AdaptiveSearchState.WAITING_CONTEXT}
            if(now-lastCommandAt>=1000) {
                val command = JSONObject().put("command","configure").put("schemaVersion",1)
                    .put("nativeEpoch",epoch).put("scope",policyScope).put("mode",mode.name)
                if(mode==NetworkMode.HOME_WIFI) {
                    if(homeProofUntil<=now)return
                    command.put("homeProofUntilBootMs",homeProofUntil)
                } else if(modeOverrideUntil>0) {
                    if(modeOverrideUntil<=now)return
                    command.put("modeUntilBootMs",modeOverrideUntil)
                }
                send(command,now,dispatch)
            }
            return
        }
        nativeReady=true;nativeScope=scope
        if(drainingSince!=null) {
            if(nativeRunning || !nativeResetReport(raw) || raw.opt("code")!="idle")return
            // snapshot.running is the real busy owner, cleared only after
            // workerDone closes following cleanup and admission release.
            pending=null;drainingSince=null
        }
        groups.values.filter {it.search==AdaptiveSearchState.WAITING_CONTEXT}.forEach {it.search=AdaptiveSearchState.SEARCH_INCOMPLETE}
        onCurrentOwner()
        recheckHints(raw,now)
        expireAddressedManual()
        val work=pending ?: run { acknowledgeRestrictedOwner(raw,now);return }
        if(now-work.startedAt>35_000) {retireOwner=true;return}
        if(epoch!=work.nativeEpoch || scope!=work.nativeScope)return
        if(nativeRunning)return
        if(raw.optString("request")!=work.request) {
            // A rejected/lost command is not evidence of a bad path. A still
            // running native owner above retains admission indefinitely.
            return
        }
        val group=groups.getValue(work.group);val code=raw.optString("code")
        val hops=raw.optJSONArray("hops") ?: return
        if(raw.optString("group")!=work.group || (0 until hops.length()).map {hops.optString(it)}!=work.path.hops)return
        val dnsCause=if(raw.has("checkCause")) {
            if(code!="check_failed" || raw.opt("checkCode")!="dial_failed" || raw.opt("receipt")!="" || raw.has("ingressFailure"))return
            val value=raw.opt("checkCause") as? String ?: return
            RouteFailureCause.fromWire("dial_failed",value)?.takeIf {it in dnsCauses} ?: return
        } else null
        val currentScope=checkNotNull(routeScope)
        if(work.action=="cancel") {
            if(code=="cancelled" && raw.opt("receipt")=="" && raw.opt("checkCode")=="") {
                pending=null
                acknowledgeRestrictedOwner(raw,now,work)
                finishManual(work.manual,"cancelled")
                markSearch(work.group,AdaptiveSearchState.SEARCH_INCOMPLETE)
            } else if(code in setOf("verified","check_failed","exit_mismatch","probe_unavailable") &&
                now-lastCommandAt>=1000 && work.retries<2) {
                work.retries++
                send(frame("cancel").put("request",work.request),now,dispatch)
            }
            return
        }
        // A delayed native frame must not revive a half-open attempt or its earlier selection.
        val retryExpired=work.retryUntil?.let {now>=it} == true
        val staleManual=work.manual?.onFinish!=null && manualCheck!==work.manual
        if(retryExpired && code=="selected" && raw.optBoolean("groupSelected") &&
            work.receipt.isNotEmpty() && raw.optString("receipt")==work.receipt) {
            retireOwner=true
            RouteSnapshot.adaptiveOwnerChanged(currentScope,wire.groupTags().values.toSet())
            return
        }
        if(code=="verified" && work.action!="probe") {
            if(raw.optString("receipt")!=work.receipt)return
            // A previous commit may already have reached native. Expiry stops
            // new sends, not a matching selected ACK for that earlier send.
            if(work.action=="commit" && work.ingressRecovery!=null &&
                work.ingressRecovery!=ingressReplacement(group,work,now))return
            if(now-lastCommandAt>=1000) {
                if(staleManual || retryExpired || work.retries>=3)work.action="discard"
                if(work.retries>=6) {retireOwner=true;return}
                work.retries++
                send(frame(work.action).put("request",work.request).put("receipt",work.receipt),now,dispatch)
            }
            return
        }
        if(code=="verified" && work.action=="probe") {
            val receipt=raw.optString("receipt")
            if(!receipt.matches(Regex("[a-f0-9]{64}")))return
            // optLong coerces text and truncates fractions, including negative
            // values near zero. Only integer timings can enter path history.
            val elapsed = when (val timing = raw.opt("probeMs")) {
                is Int -> timing.toLong()
                is Long -> timing
                else -> return
            }
            if (elapsed !in 0..11_999L) return
            work.latency=elapsed
            work.receipt=receipt
            // Earlier native reports have no completion stamp. Starting the request
            // gives a conservative upper bound on their age.
            val completedAt = if (raw.has("checkCompletedBootMs")) safeInteger(raw, "checkCompletedBootMs") else work.startedAt
            if (staleManual || retryExpired || completedAt == null || completedAt !in work.startedAt..now) {
                work.action="discard"
                send(frame("discard").put("request",work.request).put("receipt",receipt),now,dispatch)
                return
            }
            work.measuredAt = completedAt
            work.checkPlan=RouteSnapshot.adaptiveDiagnostic(currentScope,wire.groupTags().getValue(work.group),raw.optJSONObject("checkPlan"),"TRUE")
            val active = group.current
            val same = active?.id == work.path.id
            if(same) {group.failure=null;group.recheckFailed=false}
            work.recovery=recoveryFailure(group,work,now)
            work.ingressRecovery=ingressReplacement(group,work,now)
            if(work.ingressRecovery!=null)work.recovery=null
            val candidateKey = key(work.group, work.path)
            val recovering = work.recovery != null || work.ingressRecovery != null
            val comparing = active != null && !same && !recovering
            val interrupted = comparing && work.optional?.eligible() == false
            val activeFresh=now-group.measuredAt in 0..120_000
            // Only a current automatic probe can count towards a confidence tie-break.
            val comparable = work.startedAt >= group.activationStarted && work.manual == null &&
                !interrupted && (!comparing || activeFresh && !group.recheckFailed && !group.urgentRecheck)
            val sampled = if (comparable) stability.observeVerified(candidateKey, work.attempt, work.measuredAt, now, elapsed)
                else stability.observe(candidateKey, work.attempt, work.measuredAt, now, ProbeVerdict.VERIFIED)
            val incumbent = active?.let { stability.quality(key(work.group, it), now) }
            val faster = activeFresh && Decision.improvesLatency(elapsed, group.latency)
            val commit=when {
                active == null || same || recovering -> true
                interrupted -> {
                    // The report can arrive before the next controller tick.
                    group.clearImprovement()
                    group.forceCheck = true
                    false
                }
                !activeFresh || group.recheckFailed || group.urgentRecheck -> {
                    // A stale baseline or an expired failure can only request a new
                    // measurement of the incumbent. It cannot select a reserve.
                    group.clearImprovement()
                    group.forceCheck=true
                    false
                }
                sampled && (incumbent == PathStabilityHistory.Quality.DEGRADED ||
                    preferSetupOrLatency(work.path, active, faster, incumbent == PathStabilityHistory.Quality.STEADY)) -> {
                    val confirmed = group.improved(work.path, now)
                    confirmed && stability.quality(candidateKey, now) == PathStabilityHistory.Quality.STEADY
                }
                sampled && comparable && work.optional != null && incumbent == PathStabilityHistory.Quality.STEADY &&
                    work.path.hops.size == active.hops.size && wire.comparableSetup(work.path.hops, active.hops) &&
                    stability.strongerConfidence(candidateKey, work.attempt, key(work.group, active), group.measuredAt, now) ->
                    group.improved(work.path, now, byConfidence = true)
                else -> {
                    group.clearImprovement()
                    false
                }
            }
            work.action=if(commit)"commit" else "discard"
            if(work.action=="commit" && work.ingressRecovery!=null &&
                work.ingressRecovery!=ingressReplacement(group,work,now))work.action="discard"
            send(frame(work.action).put("request",work.request).put("receipt",receipt),now,dispatch)
            return
        }
        // A native reply can arrive after activation starts even though its
        // request belongs to the preceding measurement window.
        val freshForActivation = work.startedAt >= group.activationStarted
        var replacedSelectedPath = false
        if(work.action=="commit" && code=="selected") {
            if(!raw.optBoolean("groupSelected") || raw.optString("receipt")!=work.receipt)return
            if(staleManual) {
                // A manual recheck never changes the incumbent. A delayed commit
                // can rotate its token but cannot refresh the old measurement.
                pending=null
                acknowledgeRestrictedOwner(raw,now,work)
                group.recordSelection(safeInteger(raw,"selectionToken") ?: 0)
                return
            }
            // Only an independently verified replacement with a successful
            // previous-selection-bound native commit attributes the old failure.
            work.recovery?.takeIf {it.pathAttributable && it==recoveryFailure(group,work,now)}?.let {
                if (recordFailure(work.group, it.path, it.attempt, it.completedAt, now))
                    runCatching { onConfirmedFailure(it.completedAt) }
            }
            val changed=group.current?.id!=work.path.id
            replacedSelectedPath = changed && group.current != null
            group.current=work.path
            group.measuredAt=work.measuredAt
            group.latency=work.latency
            group.nextAt=work.measuredAt+maintenanceCadence
            group.recordSelection(safeInteger(raw,"selectionToken") ?: 0)
            group.urgentRecheck=false;group.forceCheck=false
            if(changed)group.selectedAt=now
            if(changed || group.exploreAt==0L)group.exploreAt=now+300_000
            group.clearImprovement();group.recheckFailed=false;group.failure=null
            memory?.record(checkNotNull(context),key(work.group,work.path),work.attempt,now,ProbeVerdict.VERIFIED)
            group.search=AdaptiveSearchState.VERIFIED
            if (freshForActivation) {
                val history = stability.selectedSnapshot(key(work.group, work.path), work.attempt, now)
                RouteSnapshot.adaptive(currentScope,wire.groupTags().getValue(work.group),true,"ok",work.latency,
                    work.path.hops,work.checkPlan,work.receipt,work.measuredAt,history)
            }
        } else if(work.action=="probe" && code in setOf("probe_unavailable","exit_mismatch","check_failed")) {
            val checkedAt=if(code=="check_failed") {
                if((raw.opt("checkCode") as? String ?: return) !in checkedFailures)return
                // Native CLOCK_BOOTTIME and elapsedRealtime share the Android
                // boot epoch. Delivery/cleanup delay cannot refresh an old check.
                val stamp=raw.opt("checkCompletedBootMs")
                if(stamp !is Long && stamp !is Int)return
                val value=(stamp as Number).toLong()
                if(value<=0 || value !in work.startedAt..now || now-value>30_000)return
                value
            } else 0L
            if(staleManual) {pending=null;acknowledgeRestrictedOwner(raw,now,work);return}
            val ingressFailure=code=="check_failed" && raw.opt("checkCode")=="dial_failed" &&
                raw.opt("receipt")=="" && !retryExpired && freshForActivation && now-checkedAt<30_000 &&
                exactIngressFailure(raw.optJSONObject("ingressFailure"))
            val freshDnsCause=dnsCause?.takeIf {!retryExpired && freshForActivation}
            if(ingressFailure) {
                // The completion stamp, not a later status poll, owns cooldown.
                val observedIngress=ingressKey(work.path)
                observedIngress?.let {key->
                    if(key in ingressFences || ingressFences.size<500)
                        ingressFences[key]=maxOf(ingressFences[key] ?: 0L,checkedAt+30_000)
                }
                // A sibling may have left an uncommitted generic suspicion.
                // Do not turn that suspicion into an exit/path penalty after
                // independently locating this shared dependency failure.
                groups.values.forEach {affected->
                    if (observedIngress != null && ingressFences[observedIngress] != null &&
                        (affected === group || affected.current?.hops?.firstOrNull() == work.path.hops.first()))
                        affected.diagnosticIngress=observedIngress
                    affected.failure?.takeIf {it.nativeEpoch==nativeEpoch && it.nativeScope==nativeScope &&
                        it.path.hops.firstOrNull()==work.path.hops.firstOrNull()}?.let {affected.failure=null}
                    recoverIngress(affected,work.path.hops.first(),now)
                }
            }
            if(code=="exit_mismatch")recordFailure(work.group, work.path, work.attempt, work.startedAt, now)
            if(group.improvementPath?.id==work.path.id)group.clearImprovement()
            if(group.current?.id==work.path.id && !raw.optBoolean("groupSelected"))group.current=null
            val target=if(code=="check_failed" && !retryExpired && freshForActivation && dnsCause==null &&
                raw.opt("receipt")=="" && raw.opt("groupSelected")==true && !raw.has("ingressFailure"))
                RouteSnapshot.adaptiveFailureTarget(currentScope,wire.groupTags().getValue(work.group),raw) else null
            if(group.current?.id==work.path.id) {
                group.urgentRecheck=false
                group.recheckFailed=code!="probe_unavailable"
                // A DNS observation may justify trying and committing a verified
                // alternative but does not locate a failed proxy or resolver.
                group.failure=if(code=="check_failed" && !ingressFailure && (dnsCause==null || freshDnsCause!=null))
                    CurrentFailure(work.path,work.attempt,checkedAt,nativeEpoch,nativeScope,
                        dnsCause==null,raw.getString("checkCode"),target) else null
                if(code=="check_failed") {group.clearImprovement()}
            } else if(group.current==null) {group.failure=null;group.recheckFailed=false}
            else if(target!=null) {
                // Two paths failed the same mandatory endpoint. Keep the original
                // recovery window, but a later success cannot single out the first
                // path. A fresh incumbent measurement starts its own comparison.
                recoveryFailure(group,work,now)?.takeIf {
                    it.pathAttributable && it.target===target && it.checkCode==raw.opt("checkCode") &&
                        it.completedAt>=group.activationStarted && it.path.hops!=work.path.hops
                }?.let { group.failure=it.copy(pathAttributable=false) }
            }
            group.nextAt=now+5000
            if(freshForActivation && (group.current==null || group.current?.id==work.path.id)) {
                group.search=AdaptiveSearchState.SEARCH_INCOMPLETE
                RouteSnapshot.adaptive(currentScope,wire.groupTags().getValue(work.group),false,code,null,emptyList(),
                    RouteSnapshot.adaptiveDiagnostic(currentScope,wire.groupTags().getValue(work.group),raw.optJSONObject("checkPlan"),if(code=="probe_unavailable")"UNKNOWN" else "FALSE"),
                    measuredAt=when (code) {
                        "check_failed" -> checkedAt
                        "exit_mismatch" -> work.startedAt
                        else -> now
                    },cause=freshDnsCause,checkCode=if(code=="check_failed" && !retryExpired)raw.getString("checkCode") else null)
            }
        } else if(work.action=="discard" && code=="discarded") {
            group.nextAt=when {
                group.forceCheck -> now
                group.improvementPath?.id==work.path.id -> now+5000
                else -> minOf(now+maintenanceCadence,group.measuredAt+maintenanceCadence)
            }
        } else if(code !in setOf("commit_rejected","discarded"))return
        if (!freshForActivation) {
            group.forceCheck = group.current != null
            group.nextAt = 0
            group.search = AdaptiveSearchState.SEARCH_INCOMPLETE
        }
        // Only a matching native outcome advances an admitted frontier candidate.
        // Denial or a known pre-JNI rejection never measured the retained path.
        if(work.frontierCandidate!=null && group.frontierCandidate===work.frontierCandidate)
            group.frontierCandidate=null
        pending=null
        acknowledgeRestrictedOwner(raw,now,work)
        val checked=work.action=="commit" && code=="selected" ||
            work.action=="probe" && code in setOf("probe_unavailable","exit_mismatch","check_failed")
        finishManual(work.manual,if(checked && freshForActivation && !retryExpired)"finished" else "stale")
        markSearch(work.group,AdaptiveSearchState.SEARCH_INCOMPLETE)
        val binding = boundPolicy
        if (replacedSelectedPath && binding != null && now < binding.leaseDeadlineElapsed) {
            onReselection(binding.revision, mode)
        }
    }
    private fun recordFailure(group: String, path: PlannedPath, attempt: Long, sampledAt: Long, now: Long): Boolean {
        val pathKey = key(group, path)
        if (memory?.record(checkNotNull(context), pathKey, attempt, now, ProbeVerdict.CONFIRMED_PATH_FAILURE) != true) return false
        stability.observe(pathKey, attempt, sampledAt, now, ProbeVerdict.CONFIRMED_PATH_FAILURE)
        return true
    }

    private fun key(group:String,path:PlannedPath)=PathHealthKey(path.id,checkNotNull(wire.graph.groupInfo(group)).intent,group)
    private fun ingressKey(path:PlannedPath):IngressKey? {
        val owner=context ?: return null
        val route=routeScope ?: return null
        val first=path.hops.firstOrNull() ?: return null
        if(nativeEpoch<=0 || nativeScope.isEmpty())return null
        return IngressKey(owner,route,mode,nativeEpoch,nativeScope,policyScope,first)
    }
    private fun ingressBlockedUntil(path:PlannedPath,now:Long):Long? =
        ingressKey(path)?.let {ingressFences[it]}?.takeIf {now<it}
    private fun ingressReplacement(group:Group,work:Pending,now:Long):IngressReplacement? {
        val active=group.current ?: return null
        if(active.id==work.path.id || active.hops.firstOrNull()==work.path.hops.firstOrNull() ||
            work.nativeEpoch!=nativeEpoch || work.nativeScope!=nativeScope || work.startedAt<group.activationStarted)return null
        val key=ingressKey(active) ?: return null
        val until=ingressFences[key] ?: return null
        val observed=until-30_000
        if(now<observed || now>=until || work.startedAt<observed)return null
        return IngressReplacement(key,active.id,group.selectionToken,group.selectedAt,until)
    }
    private fun recoverIngress(group:Group,firstHop:String,now:Long):Boolean {
        if(group.current?.hops?.firstOrNull()!=firstHop)return false
        // Keep the native selection/flows, but search for a fresh replacement
        // rather than repeatedly preferring this unavailable dependency.
        group.recheckFailed=true
        group.urgentRecheck=false;group.forceCheck=false;group.clearImprovement()
        group.nextAt=minOf(group.nextAt,now)
        return true
    }
    private fun deferIngress(group:Group,path:PlannedPath,now:Long,frontier:FrontierCandidate?,manual:ManualCheck?):Boolean {
        val until=ingressBlockedUntil(path,now) ?: return false
        group.diagnosticIngress=ingressKey(path)
        val recovering=recoverIngress(group,path.hops.first(),now)
        group.firstRetryAt=minOf(group.firstRetryAt ?: until,until)
        if(frontier!=null && group.frontierCandidate===frontier)group.frontierCandidate=null
        group.nextAt=if(frontier!=null && !frontier.exhausted || frontier==null && recovering)now+1000 else until
        finishManual(manual)
        return true
    }
    fun tick(now:Long,unmetered:Boolean,allowExplore:Boolean,dispatch:(String)->Unit) {
        tickGuarded(now,unmetered,allowExplore,{true},dispatch)
    }
    fun tickGuarded(now:Long,unmetered:Boolean,allowExplore:Boolean,isCurrent:()->Boolean,dispatch:(String)->Unit) {
        // Existing virtual fixtures retain their two-field Unit dispatcher.
        try {tickCurrent(now,unmetered,allowExplore,isCurrent) {command,_->
            dispatch(JSONObject().put("kind","adaptive").put("commandJson",command.toString()).toString());true
        }} finally {publishSearch()}
    }
    fun tickBudgeted(now:Long,unmetered:Boolean,allowExplore:Boolean,isCurrent:()->Boolean,
        handoff:(String,Long)->Boolean) =
        tickBudgeted(now,unmetered,allowExplore,isCurrent,{unmetered && allowExplore},handoff=handoff)
    fun tickBudgeted(now:Long,unmetered:Boolean,allowExplore:Boolean,isCurrent:()->Boolean,
        stillAllowed:()->Boolean,mixed:MixedTurn?=null,handoff:(String,Long)->Boolean) {
        try {
            tickCurrent(now,unmetered,allowExplore,isCurrent,stillAllowed,mixed) {command,latest->
                handoff(AdaptiveHandoff.frame(command,latest),latest)
            }
            // No queued adaptive start (e.g. a CPU-only frontier page). Leave
            // the shared slot usable, but never retry a failed offer this tick.
            if (!retireOwner) mixed?.offerBefore(ProbePriority.EXPLORATION)
        } finally {publishSearch()}
    }
    /** One local choice for both fair-round ranking and the eventual candidate.
     * This calculation cannot start work, advance a cursor or spend admission. */
    private fun groupChoice(id:String,now:Long,unmetered:Boolean,allowExplore:Boolean):GroupChoice {
        val group=groups.getValue(id)
        val routine=group.current!=null && !group.recheckFailed && !group.urgentRecheck
        val manual=manualCheck?.takeIf {routine && it.group==id}
        val explore=manual==null && routine && now-group.measuredAt<=120_000 && !group.forceCheck && unmetered && allowExplore && now>=group.exploreAt
        val recheck=group.current?.takeIf {group.forceCheck || !explore && !group.recheckFailed && (group.urgentRecheck || now-group.measuredAt>=maintenanceCadence)}
        val comparison=group.improvementPath?.takeIf {unmetered && allowExplore && !group.urgentRecheck && !group.forceCheck && now-group.measuredAt<=120_000}
        val preferred=if(manual!=null)group.current else comparison ?: recheck
        return GroupChoice(routine,manual,explore,preferred,manual==null && comparison==null && recheck!=null)
    }

    private fun tickCurrent(now:Long,unmetered:Boolean,allowExplore:Boolean,isCurrent:()->Boolean,
        stillAllowed:()->Boolean={unmetered && allowExplore}, mixed:MixedTurn?=null, handoff:(JSONObject,Long)->Boolean) {
        val current= context ?: return
        if(retireOwner || !advanceClock(now))return
        expireAddressedManual()
        // Follow-up samples of a faster reserve are optional too. A constrained
        // interval must not carry a promotion streak into the next free window.
        val optional = unmetered && allowExplore
        if (!optional) {
            groups.values.forEach { it.clearImprovement() }
            pendingAdmission?.optional?.interrupted = true
            pending?.optional?.interrupted = true
        }
        if(drainingSince?.let {now-it>35_000}==true) {retireOwner=true;return}
        if(mode == NetworkMode.HOME_WIFI && homeProofUntil <= now)return
        if(!nativeReady || nativeScope.isEmpty() || nativeRunning || drainingSince!=null || pending!=null || now-lastCommandAt<1000)return
        pendingAdmission?.let {
            if(now-it.startedAt<=12_000)return
            // A timed-out reservation cannot dispatch later. The storage owner
            // still retains its real busy slot until its I/O actually exits.
            pendingAdmission=null
            finishManual(it.manual)
        }
        manualCheck?.takeIf {now>=it.expiresAt || !manualPathCurrent(it,now)}?.let {finishManual(it)}
        if(!runCatching {isCurrent()}.getOrDefault(false)) {
            finishManual(manualCheck?.takeIf {it.onFinish!=null})
            return
        }
        if(!budget.canStart(now,routine=false)) {
            if(budget.invalidated())retireOwner=true
            order.forEach {markSearch(it,AdaptiveSearchState.BUDGET_WAIT)}
            return
        }
        val rotated=order.drop(groupCursor)+order.take(groupCursor)
        val due=rotated.filter {id->val g=groups.getValue(id)
            val recovery=g.current==null || g.recheckFailed || g.urgentRecheck
            val manual=manualCheck?.group==id
            (manual || now>=g.nextAt) && (recovery || budget.canStart(now,routine=true)) &&
            (manual || recovery || g.forceCheck || now-g.measuredAt>=maintenanceCadence || optional && (now>=g.exploreAt || g.improvementPath!=null))}
        if(due.isEmpty())return
        // Recovery I/O precedes routine I/O, but a group that consumed only a
        // CPU quantum must let every other due group try before competing
        // again. Force cannot erase this bounded fair-round debt.
        val unserved=due.filter {it !in cpuYields}
        val round=unserved.ifEmpty { due }
        val groupID=round.firstOrNull {id->val g=groups.getValue(id);g.current==null || g.recheckFailed || g.urgentRecheck}
            ?: round.firstOrNull {groupChoice(it,now,unmetered,allowExplore).incumbentRecheck}
            ?: round.firstOrNull {manualCheck?.group==it}
            ?: round.first()
        val choice=groupChoice(groupID,now,unmetered,allowExplore)
        if (mixed?.offerBefore(choice.priority) == true) return
        if (unserved.isEmpty()) cpuYields.clear()
        val group=groups.getValue(groupID)
        markSearch(groupID,AdaptiveSearchState.SEARCH_INCOMPLETE)
        // A bounded CPU quantum must yield even when it cannot emit/dispatch
        // a candidate. Only rotating on I/O can starve other due groups.
        groupCursor=(order.indexOf(groupID)+1)%order.size
        cpuYields.add(groupID)
        val routine=choice.routine
        val manual=choice.manual
        val explore=choice.explore
        val preferred=choice.preferred
        if(preferred==null && group.frontierCandidate==null) {
            if(group.frontier==null) {
                group.beginFrontier(now)
                group.frontier=wire.graph.frontier(groupID,current,mode,group.frontierHints,now,600_000)
                group.emptyPages=0;group.onlyFenced=true;group.firstRetryAt=null
            }
            var frontier=checkNotNull(group.frontier)
            var batch=frontier.next(current,now,1,64)
            if(batch.invalidated) {
                // Only a TTL-expired, identically owned metadata cursor can
                // resume. Context/clock changes discard the hint, never borrow
                // native proofs or reset admissions, memory or selected paths.
                val position=frontier.checkpoint(current,now)
                val resumed=position?.let {wire.graph.resumeFrontier(groupID,current,mode,group.frontierHints,now,600_000,it)}
                if(resumed==null) {
                    group.frontier=null
                    group.nextAt=if(group.current==null)now+60_000 else afterScan(group,now)
                    return
                }
                frontier=resumed;group.frontier=frontier
                // The invalidated call scanned nothing. This is still one
                // ordinary64-slot CPU quantum and at most one I/O attempt.
                batch=frontier.next(current,now,1,64)
            }
            val exhausted=batch.exhausted
            if(exhausted)group.frontier=null
            val path=batch.paths.firstOrNull()
            if(path==null) {
                if(!exhausted && group.current==null) {
                    // There are unvisited signed positions. Yield one bounded CPU
                    // page and back off while no eligible path has been found.
                    val delay=1000L shl group.emptyPages
                    group.emptyPages=(group.emptyPages+1).coerceAtMost(4)
                    group.nextAt=now+delay
                } else {
                    group.nextAt=afterScan(group,now)
                }
                return
            }
            group.frontierCandidate=FrontierCandidate(path,exhausted)
            group.emptyPages=0
        }
        val frontierCandidate=group.frontierCandidate.takeIf {preferred==null}
        val candidate=preferred ?: checkNotNull(frontierCandidate).path
        if(deferIngress(group,candidate,now,frontierCandidate,manual))return
        val rejectedTrial=group.frontierCandidate?.takeIf {it.path.id==candidate.id}?.rejectedTrialUntil
        if(rejectedTrial!=null && now<rejectedTrial) {
            // Force can request a fair turn, but cannot release this path's existing trial.
            group.nextAt=rejectedTrial
            return
        }
        val health=checkNotNull(memory).view(current,key(groupID,candidate),now)
        if(health.readiness in setOf(PathReadiness.QUARANTINED,PathReadiness.HALF_OPEN,PathReadiness.CONFIG_CHANGE_REQUIRED)) {
            if(manual!=null) {
                finishManual(manual)
                return
            }
            if(frontierCandidate!=null)group.frontierCandidate=null
            health.retryAtMs?.let {retry->group.firstRetryAt=minOf(group.firstRetryAt ?: retry,retry)}
            group.nextAt=if(frontierCandidate?.exhausted==true && group.current==null && group.onlyFenced)afterScan(group,now) else now+1000
            return
        }
        group.onlyFenced=false
        attempt++
        val request=UUID.randomUUID().toString()
        // Storage may grant a start after the network or power budget changes.
        val window = if (routine && manual == null && !choice.incumbentRecheck) OptionalProbe(stillAllowed) else null
        val admission=PendingAdmission(request,groupID,candidate,attempt,now,current,routeScope,mode,nativeEpoch,nativeScope,
            boundPolicy?.leaseDeadlineElapsed,explore,frontierCandidate,manual,
            window,isCurrent,handoff)
        pendingAdmission=admission
        markSearch(groupID,AdaptiveSearchState.BUDGET_WAIT)
        val queued=try {budget.request(now,routine) {result->
            try {admitted(admission,result)} finally {
                if(pendingAdmission!==admission && pending?.manual!==manual)finishManual(manual)
                publishSearch()
            }
        }} catch(_:Exception) {false}
        if(queued) mixed?.defer()
        if(!queued && pendingAdmission===admission) {
            pendingAdmission=null
            finishManual(manual)
        }
    }
    private fun afterScan(group:Group,now:Long):Long {
        if(group.current!=null) {
            // Only optional exploration backs off. The selected path still
            // needs its independently paced health check.
            group.exploreAt=now+300_000
            return minOf(group.exploreAt,maxOf(now,group.measuredAt+maintenanceCadence))
        }
        val retry=group.firstRetryAt
        return if(group.onlyFenced && retry!=null)maxOf(now+1000,retry) else now+60_000
    }
    private fun admissionTime(work:PendingAdmission,result:AdaptiveStartAdmission.Result,after:Long):Long? {
        val now=try {budget.currentTimeMs()}catch(_:Exception) {return null}
        if(now !in after..Decision.MAX_TIME || now<work.startedAt || now-work.startedAt>12_000 || now>result.latestStartMs ||
            result.latestStartMs-now>AdaptiveProbeBudget.MAX_HANDOFF_MS || !advanceClock(now))return null
        if(boundPolicy?.let {now>=it.leaseDeadlineElapsed}==true) {retireOwner=true;return null}
        if(work.leaseDeadlineElapsed?.let {now>=it}==true)return null
        return now
    }
    private fun admitted(work:PendingAdmission,result:AdaptiveStartAdmission.Result) {
        if(pendingAdmission!==work)return
        pendingAdmission=null
        if(!result.allowed || retireOwner || context!=work.context || routeScope!=work.scope || mode!=work.mode ||
            !nativeReady || nativeRunning || nativeEpoch!=work.nativeEpoch || nativeScope!=work.nativeScope || pending!=null) return
        // Refresh current authority before taking half-open ownership or
        // creating native pending state, not only in the final Unit dispatch.
        if(!runCatching {work.isCurrent()}.getOrDefault(false))return
        // Policy guards may read or suspend. A pre-guard timestamp cannot
        // authorize a later effect after the original handoff/lease expired.
        val now=admissionTime(work,result,result.observedAtMs) ?: return
        if(work.manual?.let {manualCheck!==it || now>=it.expiresAt || !manualPathCurrent(it,now)}==true)return
        val group=groups.getValue(work.group)
        if (work.optional?.eligible() == false) {
            group.clearImprovement()
            group.forceCheck = group.current != null
            return
        }
        // Admission may complete later; revalidate the dependency before any
        // half-open ownership or native handoff. No extra probe is created.
        if(deferIngress(group,work.path,now,work.frontierCandidate,work.manual))return
        val health=checkNotNull(memory).view(work.context,key(work.group,work.path),now)
        if(health.readiness in setOf(PathReadiness.QUARANTINED,PathReadiness.HALF_OPEN,PathReadiness.CONFIG_CHANGE_REQUIRED))return
        val command=frame("start").put("request",work.request).put("group",work.group).put("hops",JSONArray(work.path.hops))
        val next=Pending(work.request,work.group,work.path,work.attempt,work.startedAt,work.nativeEpoch,work.nativeScope,
            work.frontierCandidate,work.manual,work.optional)
        val latest=minOf(result.latestStartMs,work.startedAt+11_999,work.leaseDeadlineElapsed?.minus(1) ?: Decision.MAX_TIME,
            work.manual?.latestStart ?: Decision.MAX_TIME)
        val at=admissionTime(work,result,now) ?: return
        expireAddressedManual()
        if(work.manual?.onFinish!=null && manualCheck!==work.manual)return
        if(at>latest)return
        // Take retry ownership only after durable admission and local fences.
        if(health.readiness==PathReadiness.REVALIDATE && health.retryAtMs!=null) {
            val until=checkNotNull(memory).acquireRetry(work.context,key(work.group,work.path),work.attempt,at) ?: return
            next.retryUntil=until
            command.put("retryUntilBootMs",until)
        }
        restrictedAckAt = -1L
        pending=next
        val handedOff=try {work.handoff(command,latest)}catch(_:Exception) {false}
        if(!handedOff) {
            if(pending===next)deferRejectedHandoff(next,at)
            return
        }
        cpuYields.remove(work.group)
        group.forceCheck=false
        lastCommandAt=at
        markSearch(work.group,AdaptiveSearchState.SEARCHING)
        if(work.explore)group.exploreAt=at+300_000
    }
    private fun deferRejectedHandoff(work:Pending, now:Long) {
        pending=null
        finishManual(work.manual)
        val group=groups.getValue(work.group)
        val held=work.frontierCandidate
        val trial=work.retryUntil
        var nextAt=now+5_000
        if(held!=null && held===group.frontierCandidate && trial!=null) {
            held.rejectedTrialUntil=trial
            nextAt=maxOf(nextAt,trial)
        }
        group.nextAt=nextAt
        markSearch(work.group,AdaptiveSearchState.BUDGET_WAIT)
    }
    /** A closed host rejection proves only that this request owns no native
     * worker. It never supplies a route measurement, selection or bad-proxy fact. */
    fun rejectAdmission(rejection:AdaptiveHandoff.Rejection,now:Long) {
        try {
            val work=pending ?: return
            if(work.action !in setOf("probe","cancel") || rejection.request!=work.request || rejection.nativeEpoch!=work.nativeEpoch ||
                rejection.scope!=work.nativeScope || nativeEpoch!=work.nativeEpoch || nativeScope!=work.nativeScope ||
                now<work.startedAt || !advanceClock(now))return
            // An already acquired retry keeps its existing bounded 15s fence;
            // local cancellation must not erase its cooldown or invent failure.
            if(work.action=="cancel") {
                pending=null
                finishManual(work.manual)
                markSearch(work.group,AdaptiveSearchState.SEARCH_INCOMPLETE)
            } else deferRejectedHandoff(work,now)
        } finally {publishSearch()}
    }
    fun force() {groups.values.forEach {it.nextAt=0;it.forceCheck=it.current!=null}}
    /** Enqueue only the selected path. A rejected request never asks for
     * recovery or ordinary maintenance and never acquires another job's work. */
    internal fun requestAddressedManual(scope:RouteScope,tag:String,ticket:String,now:Long,
                                       issuedAt:Long=now,onFinish:(String)->Unit):Boolean {
        if(scope!=routeScope || manualCheck!=null || pending!=null || pendingAdmission!=null || nativeRunning ||
            issuedAt !in 0L..now || now-issuedAt>5_000 ||
            now !in lastNow..(Decision.MAX_TIME-600_000) || now-lastCommandAt<1000 || !addressedOwnerLive(now) ||
            ticket.length!=36 || runCatching {UUID.fromString(ticket).toString()}.getOrNull()!=ticket)return false
        val id=wire.groupTags().entries.singleOrNull {it.value==tag}?.key ?: return false
        val group=groups.getValue(id)
        val path=group.current ?: return false
        if(group.search!=AdaptiveSearchState.VERIFIED || group.measuredAt<group.activationStarted ||
            now-group.measuredAt>120_000 || !manualPathEligible(group,now) || ingressBlockedUntil(path,now)!=null ||
            !budget.canStart(now,routine=true))return false
        lastNow=now
        val deadline=minOf(now+30_000,boundPolicy?.leaseDeadlineElapsed ?: Decision.MAX_TIME)
        manualCheck=ManualCheck(ticket,id,path.id,deadline,policyRevision,onFinish,issuedAt+5_000)
        publishSearch()
        return true
    }
    private fun addressedOwnerLive(now:Long):Boolean =
        !retireOwner && nativeReady && nativeEpoch>0 && nativeScope.isNotEmpty() && nativeScope==observedNativeScope &&
            expectedResetEpoch==0L && drainingSince==null && now<(boundPolicy?.leaseDeadlineElapsed ?: Decision.MAX_TIME) &&
            (if(mode==NetworkMode.HOME_WIFI)now<homeProofUntil else modeOverrideUntil<=0 || now<modeOverrideUntil)
    private fun expireAddressedManual() {
        val request=manualCheck?.takeIf {it.onFinish!=null} ?: return
        if(lastNow>=request.expiresAt || request.revision!=policyRevision || !addressedOwnerLive(lastNow) ||
            (lastNow>request.latestStart && pending?.manual!==request) ||
            !manualPathCurrent(request,lastNow))finishManual(request)
    }
    fun requestGroupCheck(scope:RouteScope, tag:String, activationStarted:Long?=null, manual:Boolean=false):Boolean {
        if(scope!=routeScope || retireOwner) return false
        val id=wire.groupTags().entries.singleOrNull {it.value==tag}?.key ?: return false
        val group=groups.getValue(id)
        if(manual && group.current!=null && !group.recheckFailed && !group.urgentRecheck) {
            if(manualCheck==null && pending?.group!=id && pendingAdmission?.group!=id && manualPathEligible(group,lastNow)) {
                manualCheck=ManualCheck(UUID.randomUUID().toString(),id,checkNotNull(group.current).id,lastNow+30_000)
                publishSearch()
            }
            return true
        }
        if (activationStarted != null) group.activationStarted = activationStarted
        group.nextAt=0
        group.forceCheck=group.current!=null
        return true
    }
    private fun manualPathEligible(group:Group,now:Long):Boolean =
        !group.recheckFailed && !group.urgentRecheck && !group.forceCheck &&
            now-group.measuredAt in 0L until maintenanceCadence
    private fun manualPathCurrent(request:ManualCheck,now:Long):Boolean = groups.getValue(request.group).let {
        it.current?.id==request.pathId && manualPathEligible(it,now)
    }
    private fun finishManual(request:ManualCheck?,outcome:String="stale") {
        if(request==null || manualCheck!==request)return
        manualCheck=null
        request.onFinish?.let {callback->runCatching {callback(outcome)}}
    }
    fun cancelManual(scope:RouteScope,ticket:String,now:Long,dispatch:(String)->Unit):Boolean {
        val request=manualCheck ?: return false
        if(scope!=routeScope || ticket!=request.ticket || retireOwner || !advanceClock(now))return false
        expireAddressedManual()
        if(manualCheck!==request) {publishSearch();return false}
        val work=pending?.takeIf {it.manual===request}
        if(work==null) {
            if(pendingAdmission?.manual===request)pendingAdmission=null
            finishManual(request,"cancelled")
        } else {
            if(work.action!="probe" || work.nativeEpoch!=nativeEpoch || work.nativeScope!=nativeScope)return false
            work.action="cancel"
            send(frame("cancel").put("request",work.request),now,dispatch)
        }
        publishSearch()
        return true
    }
    fun requiresRetirement()=retireOwner
    override fun toString()="ManagedAdaptiveRoutes([redacted])"
    companion object {
        private fun exactIngressFailure(value:JSONObject?):Boolean {
            if(value==null || value.keys().asSequence().toSet()!=setOf("schemaVersion","hopIndex","kind"))return false
            fun exactNumber(name:String,expected:Long):Boolean = when(val number=value.opt(name)) {
                is Int -> number.toLong()==expected
                is Long -> number==expected
                else -> false
            }
            return exactNumber("schemaVersion",1) && exactNumber("hopIndex",0) && value.opt("kind")=="tcp_refused"
        }
        private val checkedFailures=setOf("dial_failed","check_timeout","tls_failed","ssh_banner_mismatch","request_failed","response_failed","exit_evidence_invalid","http_response_mismatch")
        private val dnsCauses=setOf(RouteFailureCause.DNS_TIMEOUT,RouteFailureCause.DNS_NOT_FOUND,RouteFailureCause.DNS_FAILED)
        fun read(raw:String?,budget:AdaptiveProbeBudget=AdaptiveProbeBudget()):ManagedAdaptiveRoutes? =
            read(raw) {ImmediateAdaptiveStartAdmission(budget)}
        fun read(raw:String?,admission:()->AdaptiveStartAdmission):ManagedAdaptiveRoutes? {
            if(raw==null)return null
            val root=Decision.json.parseToJsonElement(raw).jsonObject
            val adaptive=root["adaptive_routes"] ?: return null
            val wire=AdaptiveRuntime.decode(checkNotNull(protectedAdaptiveWire(raw)))
            val tag=runCatching {JSONObject(raw).getJSONObject("route").getString("final")}.getOrDefault("")
            return ManagedAdaptiveRoutes(wire,tag,admission())
        }
    }
}
