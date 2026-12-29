package io.syn443.android.vpn

import android.net.InetAddresses
import android.os.SystemClock
import io.syn443.decision.Context
import io.syn443.decision.FailoverAdmission
import io.syn443.decision.FailoverAlgorithm
import io.syn443.decision.PathReadiness
import io.syn443.decision.PathStabilityHistory
import io.syn443.decision.ProbeVerdict
import io.syn443.decision.VerifiedPathSample
import io.syn443.policy.AssignedRouteReference
import io.syn443.policy.Verified
import io.syn443.recovery.RouteEvidence
import io.syn443.recovery.RouteFailureCause
import io.syn443.recovery.RouteObservation
import io.syn443.recovery.RouteScope
import io.syn443.recovery.RouteState
import io.syn443.recovery.RouteActivation
import io.syn443.policy.RouteCheckProfile
import org.json.JSONArray
import org.json.JSONObject
import java.net.Inet6Address
import java.net.URI
import java.util.UUID

/** Equality is a receipt check. A new measurement cannot revive an earlier queued sample. */
internal class RuntimeRouteEvidence(
    val selectorTag: String, val memberTag: String, private val sample: RouteObservation,
) {
    val sampledElapsedMs: Long get() = sample.elapsedMs
    override fun equals(other: Any?) = other is RuntimeRouteEvidence &&
        sample === other.sample && selectorTag == other.selectorTag && memberTag == other.memberTag
    override fun hashCode() = System.identityHashCode(sample)
    override fun toString() = "RuntimeRouteEvidence([redacted])"
}

/** Controller RAM only. Labels/targets are never written to events or native output. */
object RouteSnapshot {
    internal data class FailoverCommand(val receipt:String,val checkId:String,val group:String,val previous:String,val candidate:String)
    internal class FailoverMeasurements(
        val scope: RouteScope,
        val binding: FailoverMeasurementBinding,
        val physical: PhysicalPathToken,
        val durations: Map<String, RouteProbeDurations>,
    ) {
        override fun toString() = "FailoverMeasurements([redacted])"
    }
    // Reference identity binds a comparison to one configured row without
    // copying targets, expected bodies or signed profiles into route memory.
    internal class AdaptiveTarget
    private data class Row(val id: String,val tag: String,val type: String,val required: Boolean,val checks: JSONArray,val profile: RouteCheckProfile?,
                           val chain: List<String>,val rules: Int,val assignedCheckEligible: Boolean,
                           val selectorMembers: Set<String>, val canConfirm: Boolean, val label: String) {
        val adaptiveTarget = if (required && type == "syn443-adaptive") AdaptiveTarget() else null
    }
    // The native runner stops at the first unsuccessful check. A route-level
    // failure alone cannot tell the user which resource was actually checked.
    private class OverlayProgress(val observation: RouteObservation, val attempted: Int)
    private var overlayProgress: OverlayProgress? = null

    private fun Row.progress(result: JSONObject, path: JSONArray, code: String, ok: Boolean,
                             observation: RouteObservation): OverlayProgress? {
        if (type != "netbird" || profile != null || checks.length() !in 2..4 ||
            result.opt("complete") != true || result.opt("ok") != ok || result.has("checkPlan") ||
            path.length() != chain.size || chain.indices.any { path.opt(it) != chain[it] }) return null
        val count = result.opt("attemptedChecks") as? Int ?: return null
        if (count !in 1..checks.length()) return null
        val method = checks.getJSONObject(count - 1).getString("method")
        val consistent = if (ok) code == "ok" && count == checks.length() else when (code) {
            "dial_failed", "check_timeout" -> true
            "tls_failed" -> method in tlsMethods
            "request_failed", "response_failed" -> method in tlsMethods && method != "tls"
            "http_response_mismatch" -> method in setOf("https_204", "https_status", "https_body")
            "ssh_banner_mismatch" -> method == "ssh_banner"
            "exit_ip_mismatch" -> method == "https_exit_ip"
            "exit_country_mismatch" -> method == "https_exit_country"
            "exit_evidence_invalid" -> method == "https_exit_ip" || method == "https_exit_country"
            else -> false
        }
        return if (consistent) OverlayProgress(observation, count) else null
    }

    private fun Row.resourceChecks(attempted: Int, passed: Boolean): JSONArray {
        val results = JSONArray()
        for (index in 0 until checks.length()) {
            val state = when {
                index >= attempted -> "skipped"
                !passed && index == attempted - 1 -> "failed"
                else -> "passed"
            }
            results.put(JSONObject().put("method", checks.getJSONObject(index).getString("method")).put("state", state))
        }
        return results
    }

    private fun Row.confirmedExitClass(): String? {
        if (profile != null) {
            val result = checkPlans[id] ?: return null
            if (result.optString("outcome") != "TRUE") return null
            val leaves = result.getJSONArray("leaves")
            val passed = (0 until leaves.length()).map { leaves.getJSONObject(it) }
                .filter { it.getString("outcome") == "TRUE" && it.getString("code") == "ok" }
                .map { it.getString("id") }.toSet()
            return profile.confirmedExitClass(passed)
        }
        // A successful legacy batch completed every configured check on the same path.
        return (0 until checks.length()).map { checks.getJSONObject(it) }
            .filter { it.getString("method") == "https_exit_country" }
            .map { it.getString("expected_exit_class") }.distinct().singleOrNull()
    }
    private fun Row.configured() = profile != null || checks.length() > 0
    private var rows = emptyList<Row>()
    private var observations = emptyMap<String,RouteObservation>()
    private var searchScope:RouteScope?=null
    private var searches=emptyMap<String,AdaptiveSearchState>()
    private var selectedHistory = emptyMap<String, PathStabilityHistory.Snapshot>()
    private var ingressDependencies=emptyMap<String,IngressDependencyCooldown>()
    private var codes = emptyMap<String,String>()
    private var timings = emptyMap<String,Long>()
    private var durations = emptyMap<String,RouteProbeDurations>()
    private val applicationMethods = setOf("https_204", "https_status", "https_body", "https_exit_ip", "https_exit_country", "ssh_banner")
    private fun Row.hasSingleApplicationCheck() =
        profile == null && checks.length() == 1 && checks.getJSONObject(0).getString("method") in applicationMethods
    private var receipts = emptyMap<String,String>()
    private var live: RouteScope? = null
    private var current: RouteScope? = null
    private var validatedBatch: RouteScope? = null
    private var pending = ""
    private var addressedKey: String? = null
    private var startedAt = 0L
    private var lastStarted = -60_000L
    private var queued = emptySet<String>()
    private var revision = ""
    private var mixedRows = emptyList<Row>()
    private var manualContext: String? = null
    private data class AdaptiveManual(val scope:RouteScope,val id:String,val ticket:String,val cancelling:Boolean)
    private var adaptiveManual:AdaptiveManual?=null
    private fun Row.individuallyCheckable() = configured()
    private var mixedStarts = emptyMap<String, Long>()
    internal data class MixedCandidate(val id: String, val routine: Boolean, val required: Boolean)

    @Synchronized internal fun isMixedRoute(scope: RouteScope, id: String) =
        live == scope && scope.config == revision && mixedRows.any { it.id == id }

    /** Only a due required route without current evidence may spend recovery capacity.
     * A manual check takes priority over routine maintenance within the routine budget. */
    @Synchronized internal fun nextMixedCheck(scope: RouteScope, manual: String?, now: Long): MixedCandidate? {
        if (mixedRows.isEmpty() || live != scope || scope.config != revision || now < 0) return null
        if (pending.isNotEmpty() && now - startedAt < 35_000) return null
        val candidates = mixedRows
        if (manual != null && candidates.none { it.id == manual }) return null
        val due = candidates.filter { row ->
            val last = mixedStarts[row.id]
            val interval = if (row.required) 60_000L else 300_000L
            last == null || now - last >= interval
        }
        fun urgent(row: Row) = row.required && observations[row.id]?.let {
            it.scope == scope && it.complete && now - it.elapsedMs in 0..RouteEvidence.DEFAULT_TTL_MS
        } != true
        val row = due.minWithOrNull(compareBy<Row> { !urgent(it) }.thenBy { mixedStarts[it.id] ?: -1L })
        if (row != null && urgent(row)) return MixedCandidate(row.id, routine = false, required = true)
        val selected = if (manual != null) candidates.first { it.id == manual } else row ?: return null
        return MixedCandidate(selected.id, routine = true, required = selected.required)
    }

    @Synchronized internal fun startMixedCheck(scope: RouteScope, candidate: MixedCandidate, now: Long): String? {
        // The asynchronous reservation is for this exact route and budget class.
        if (nextMixedCheck(scope, candidate.id, now) != candidate) return null
        val command = request(scope, candidate.id, force = true) ?: return null
        mixedStarts = mixedStarts + (candidate.id to now)
        return command
    }

    /** A mode change can replace a concrete outbound's downstream path without
     * replacing the native process. Late ordinary receipts must lose their request. */
    @Synchronized internal fun clearMixedChecks() {
        if (mixedRows.isEmpty()) return
        val static = mixedRows.map { it.id }.toSet()
        pending = ""; queued = emptySet(); completedReceipt = ""
        observations = observations - static
        receipts = receipts - static
        durations = durations - static
        timings = timings - static
        codes = codes - static
        measuredPaths = measuredPaths - static
        measuredDials = measuredDials - static
        checkPlans = checkPlans - static
        mixedStarts = emptyMap()
    }
    private var activationAttempt:Pair<RouteScope,Long>?=null
    private var failover:ManagedFailoverPlan?=null
    private data class ReserveRecoveryHint(val selected: String, val observedAt: Long)
    private var reserveRecovery: ReserveRecoveryHint? = null
    private val transientCauses = setOf(RouteFailureCause.CONNECTION_REFUSED, RouteFailureCause.DNS_TIMEOUT, RouteFailureCause.TIMEOUT)
    private fun transientDial(code:String?, observation:RouteObservation) =
        code=="dial_failed" && observation.cause in transientCauses
    private var failoverAdmission:Pair<FailoverAlgorithm,FailoverAdmission>?=null
    private var activeFailoverProgram: io.syn443.policy.VerifiedFailoverProgram? = null
    private var failoverShadow:FailoverShadow?=null
    private var batchSequence=0L
    private var completedReceipt=""
    private var runtimeTicket: AssignedPolicyRuntime.Ticket? = null
    private var requestedMeasurement: FailoverMeasurementBinding? = null
    private var confirmingFailure=false
    private var skippedMeteredReserves=false
    private val tlsMethods=setOf("tls","https_204","https_exit_ip","https_exit_country","https_status","https_body")
    private val methods=tlsMethods + setOf("tcp","ssh_banner")
    private val ipv4Literal=Regex("(?:0|[1-9][0-9]{0,2})(?:\\.(?:0|[1-9][0-9]{0,2})){3}")
    private val ipv6Literal=Regex("[0-9a-fA-F:.]{2,45}")
    private var measuredPaths=emptyMap<String,JSONArray>()
    private var selectedDials = emptyMap<String, AdaptiveDialCommit>()
    private var answeredDials = emptyMap<String, AdaptiveTcpReply>()
    private var measuredDials = emptyMap<String, Pair<String, AdaptiveDialCommit>>()
    private var checkPlans=emptyMap<String,JSONObject>()
    private val codesAllowed=setOf("ok","outbound_unavailable","cancelled","dial_failed","unsupported","ssh_banner_mismatch","tls_failed","request_failed","response_failed","http_response_mismatch","exit_evidence_invalid","exit_ip_mismatch","exit_country_mismatch","path_changed","check_timeout","probe_unavailable")
    private val completedProbeFailures=setOf("dial_failed","ssh_banner_mismatch","tls_failed","request_failed","response_failed","http_response_mismatch","check_timeout")

    private fun validExitIP(value: Any?): Boolean {
        if (value !is String) return false
        val ipv6 = ':' in value
        if (!(if (ipv6) ipv6Literal else ipv4Literal).matches(value)) return false
        return runCatching { (InetAddresses.parseNumericAddress(value) is Inet6Address) == ipv6 }.getOrDefault(false)
    }

    fun validate(config: JSONObject) = validate(config, null)
    internal fun validate(config: JSONObject, paths: TransportPaths.Capabilities?) {
        require(inspectRows(config, paths).isEmpty()) { "status_requires_independent_check" }
    }
    /** Keep old rows visible after an upgrade, without accepting them for activation. */
    private fun inspectRows(config: JSONObject, paths: TransportPaths.Capabilities?): Set<String> {
        if(!config.has("route_checks"))return emptySet()
        val unproven = mutableSetOf<String>()
        // configure() can restore a snapshot independently of EngineConfig.
        // Every current method opens a TCP stream, including TLS and SSH banner checks.
        val capabilities by lazy(LazyThreadSafetyMode.NONE) { paths ?: TransportPaths.validate(config) }
        val settings=config.getJSONArray("route_checks")
        require(settings.length()<=16)
        require(settings.toString().toByteArray(Charsets.UTF_8).size<=24_000)
        val outbounds=config.getJSONArray("outbounds")
        val tags=(0 until outbounds.length()).map {outbounds.getJSONObject(it).getString("tag")}.toSet()
        val seen=mutableSetOf<String>()
        for(i in 0 until settings.length()) {
            val item=settings.getJSONObject(i)
            require(item.keys().asSequence().all {it in setOf("outbound","required","checks","profile")})
            val tag = item.getString("outbound")
            require(tag in tags && seen.add(tag))
            require(tag in capabilities.tcpTags) { "check_tcp_unavailable" }
            if(item.has("required")) require(item.get("required") is Boolean)
            val required = item.optBoolean("required")
            val profile = RouteCheckPlans.profile(item)
            if (profile != null) {
                if (profile.hasIPv6Target()) require(tag in capabilities.ipv6Tags) { "check_ipv6_unavailable" }
                if (required && !profile.hasSelectionProof()) unproven += tag
                continue
            }
            val checks=item.getJSONArray("checks");require(checks.length() in 1..4)
            for(j in 0 until checks.length()) {
                val check=checks.getJSONObject(j)
                val method=check.getString("method");val target=check.getString("target")
                val fields=when(method) {
                    "https_exit_ip" -> setOf("method","target","expected_ip")
                    "https_exit_country" -> setOf("method","target","expected_exit_class")
                    "https_status" -> setOf("method","target","http_method","expected_status")
                    "https_body" -> setOf("method","target","expected_body_sha256")
                    else -> setOf("method","target")
                }
                require(check.keys().asSequence().toSet()==fields)
                if(method=="https_exit_ip")require(validExitIP(check.get("expected_ip")))
                if(method=="https_body") RouteCheckProfile.validateHTTPSBody(io.syn443.policy.Canonical.parse(check.toString()))
                if(method=="https_exit_country")require(check.get("expected_exit_class") in setOf("RU","NON_RU"))
                if(method=="https_status") {
                    require(check.get("http_method") in setOf("GET", "HEAD"))
                    val status = check.get("expected_status") as? Int
                    require(status != null && status in 200..599)
                }
                require(method in methods && target.length in 1..2048)
                val uri=if(method in tlsMethods) URI(target) else URI("tcp://$target")
                val host = requireNotNull(uri.host)
                require(uri.userInfo==null && uri.fragment==null)
                if (':' in host) require(tag in capabilities.ipv6Tags) { "check_ipv6_unavailable" }
                require(if(method in tlsMethods) uri.scheme=="https" && (uri.port==-1 || uri.port in 1..65535) else uri.port in 1..65535 && uri.rawPath.isNullOrEmpty() && uri.query==null)
                if(method=="https_exit_country")require((uri.rawPath.isNullOrEmpty() || uri.rawPath=="/") && uri.rawQuery==null &&
                    target.all {it.code in 33..126} && '\\' !in target && '#' !in target && !uri.rawAuthority.endsWith(":"))
            }
            if (required && !RouteCheckProfile.hasSelectionProof(
                    (0 until checks.length()).map { checks.getJSONObject(it).getString("method") })) unproven += tag
        }
        RouteCheckPlans.requireConcrete(config)
        return unproven
    }
    @Synchronized fun configure(raw:String?, hash:String) {
        val config=JSONObject(raw ?: """{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}""")
        if(raw!=null && RouteCheckPlans.requiresStrictInspection(config))io.syn443.policy.RouteCheckProfiles.inspectSnapshotStructure(raw)
        if(revision==hash && rows.isNotEmpty()) return
        val unproven = inspectRows(config, null)
        failover=ManagedFailoverPlan.read(config)
        val local = config.has("local_routes")
        val declared = config.getJSONArray("outbounds")
        val endpoints = if (local) config.optJSONArray("endpoints") else null
        // Keep the native route IDs stable. WireGuard is appended after the
        // ordinary outbounds and may appear in detours or as a rule target.
        val outbounds = if (endpoints == null || endpoints.length() == 0) declared else JSONArray().apply {
            require(endpoints.length() == 1)
            val endpoint = endpoints.getJSONObject(0)
            require(endpoint.getString("type") == "wireguard")
            for (i in 0 until declared.length()) put(declared.getJSONObject(i))
            put(endpoint)
        }
        val tags=(0 until outbounds.length()).associate {outbounds.getJSONObject(it).getString("tag") to "route-${it+1}"}
        val profiles=config.optJSONArray("route_checks") ?: JSONArray()
        val byTag=(0 until profiles.length()).associate {profiles.getJSONObject(it).getString("outbound") to profiles.getJSONObject(it)}
        val route=config.optJSONObject("route");val rules=route?.optJSONArray("rules") ?: JSONArray()
        val finalTag = if (local && route?.has("final") != true) declared.getJSONObject(0).getString("tag")
            else route?.optString("final")
        val staticAssignment = !local && outbounds.length() in 1..64 && tags.size == outbounds.length() &&
            !config.has("adaptive_routes") && !config.has("route_failover")
        rows=(0 until outbounds.length()).map {i->
            val o=outbounds.getJSONObject(i);val tag=o.getString("tag");val p=byTag[tag]
            val profile=p?.let {RouteCheckPlans.profile(it)}
            val checks=if(profile==null)p?.getJSONArray("checks") ?: JSONArray() else JSONArray()
            val seen=mutableSetOf<String>();val chain=mutableListOf<String>()
            var assignedCheckEligible = staticAssignment && profile != null
            var cursor:JSONObject?=o
            while(cursor!=null && seen.add(cursor.getString("tag")) && chain.size<8) {
                chain+=checkNotNull(tags[cursor.getString("tag")])
                if (assignedCheckEligible) {
                    val network = cursor.opt("network")
                    assignedCheckEligible = (network == null || network === JSONObject.NULL || network is String) &&
                        (cursor.getString("type") != "vless" || network != "udp")
                }
                val next=cursor.optString("detour");cursor=(0 until outbounds.length()).map {outbounds.getJSONObject(it)}.firstOrNull {it.optString("tag")==next}
            }
            val selectorMembers = if (config.has("adaptive_routes") && o.opt("type") == "selector" ||
                !local && profiles.length() > 0 && (o.opt("type") == "selector" || o.opt("type") == "urltest")) {
                val members = o.getJSONArray("outbounds")
                (0 until members.length()).map { checkNotNull(tags[members.getString(it)]) }.toSet()
            } else emptySet()
            // Only the private group picker receives a local profile's names.
            // The common report (including debug shell status) uses stable IDs.
            val id = checkNotNull(tags[tag])
            Row(id,tag,o.getString("type"),p?.optBoolean("required")==true,checks,profile,chain,
                (0 until rules.length()).count {rules.optJSONObject(it)?.optString("outbound")==tag} + if(finalTag==tag) 1 else 0,
                assignedCheckEligible, selectorMembers, tag !in unproven, if (local) id else tag.take(80))
        }
        mixedRows = if (config.has("adaptive_routes")) rows.filter { it.type != "syn443-adaptive" && it.configured() } else emptyList()
        revision=hash;invalidate()
    }
    /** Only the active configuration's concrete checks can authorize a native switch. */
    @Synchronized internal fun nativeSelectionPlan(configHash: String): String {
        val plan = failover?.takeIf { revision == configHash } ?: return ""
        val paths = rows.filter { it.tag in plan.members }.map { row ->
            RouteCheckPlans.wire(row.id,row.tag,row.checks,row.profile)
        }
        return JSONObject().put("selector", plan.selector).put("paths", JSONArray(paths)).toString().also {
            require(it.toByteArray(Charsets.UTF_8).size<=32768)
        }
    }

    @Synchronized fun invalidate() {
        runtimeTicket = null
        overlayProgress = null
        selectedDials = emptyMap()
        answeredDials = emptyMap()
        measuredDials = emptyMap()
        current=null;validatedBatch=null;pending="";queued=emptySet();observations=emptyMap();searchScope=null;searches=emptyMap();selectedHistory=emptyMap();ingressDependencies=emptyMap();codes=emptyMap();timings=emptyMap();durations=emptyMap();receipts=emptyMap();measuredPaths=emptyMap();checkPlans=emptyMap();lastStarted=-60_000;mixedStarts=emptyMap();activationAttempt=null
        completedReceipt="";requestedMeasurement=null;reserveRecovery=null;failoverAdmission=null;activeFailoverProgram=null;failoverShadow=null;batchSequence=0;confirmingFailure=false;skippedMeteredReserves=false;manualContext=null;adaptiveManual=null;addressedKey=null}
    @Synchronized fun due(intervalMs:Long=60_000):Boolean {
        require(intervalMs in 10_000..60_000)
        return rows.any {it.configured()} && SystemClock.elapsedRealtime()-lastStarted>=intervalMs
    }
    @Synchronized fun owner(scope:RouteScope?){if(live!=scope){invalidate();live=scope}}
    /** Coordinator-prepared diagnostics only; never route evidence. */
    @Synchronized internal fun adaptiveSearch(scope:RouteScope,states:Map<String,AdaptiveSearchState>,
        dependencies:Map<String,IngressDependencyCooldown> = emptyMap(),
        selected:Map<String,AdaptiveDialCommit> = emptyMap(),
        replies:Map<String,AdaptiveTcpReply>? = null) {
        if(scope!=live || states.size>16 || dependencies.size>16)return
        // Copy only configured adaptive rows. No graph IDs, paths, receipts or
        // native scopes are exposed by this additive diagnostic projection.
        searchScope=scope
        searches=rows.filter {it.type=="syn443-adaptive"}.mapNotNull {row->states[row.tag]?.let {row.id to it}}.toMap()
        selectedDials = rows.mapNotNull { row ->
            if (searches[row.id] != AdaptiveSearchState.VERIFIED) return@mapNotNull null
            selected[row.tag]?.let { row.id to it }
        }.toMap()
        // A scheduler tick republishes the search without a new heartbeat. Only
        // the same acknowledged selection may retain its original reply time.
        answeredDials = if (replies?.isEmpty() ?: answeredDials.isEmpty()) emptyMap() else rows.mapNotNull { row ->
            val reply = if (replies == null) answeredDials[row.id] else replies[row.tag]
            reply?.takeIf { it.matches(selectedDials[row.id]) }?.let { row.id to it }
        }.toMap()
        measuredDials = measuredDials.filterValues { (id, dial) -> selectedDials[id]?.matches(dial) == true }
        ingressDependencies=rows.filter {it.type=="syn443-adaptive"}.mapNotNull {row->dependencies[row.tag]?.let {row.id to it}}.toMap()
    }

    /** Native ownership revocation is not a failed route measurement. Retract
     * only these adaptive rows; ordinary/NetBird evidence and the Java owner
     * remain unchanged. Compatible negative cooldown lives in its own memory. */
    @Synchronized internal fun adaptiveOwnerChanged(scope:RouteScope,tags:Set<String>) {
        if(scope!=live || tags.size>16)return
        ingressDependencies=ingressDependencies.filterKeys { id -> rows.none { it.id==id && it.tag in tags } }
        val ids=rows.filter {it.type=="syn443-adaptive" && it.tag in tags}.map {it.id}.toSet()
        if(adaptiveManual?.id?.let { it in ids }==true)adaptiveManual=null
        selectedDials = selectedDials - ids
        answeredDials = answeredDials - ids
        measuredDials = measuredDials.filterValues { it.first !in ids }
        selectedHistory = selectedHistory - ids
        observations=observations-ids;codes=codes-ids;timings=timings-ids;receipts=receipts-ids
        measuredPaths=measuredPaths-ids;checkPlans=checkPlans-ids;durations=durations-ids
    }

    @Synchronized internal fun clearStability(scope: RouteScope, tag: String) {
        if (scope != live) return
        val row = rows.singleOrNull { it.type == "syn443-adaptive" && it.tag == tag } ?: return
        selectedHistory = selectedHistory - row.id
    }

    /** Negative evidence only. A batch or a branching plan can fail on different targets. */
    @Synchronized internal fun adaptiveFailureTarget(scope: RouteScope, tag: String, raw: JSONObject): AdaptiveTarget? {
        if (scope != live || scope.config != revision) return null
        val row = rows.singleOrNull { it.tag == tag } ?: return null
        val target = row.adaptiveTarget ?: return null
        val code = raw.opt("checkCode")
        val profile = row.profile
        val method = if (profile == null) {
            if (row.checks.length() != 1 || raw.has("checkPlan")) return null
            row.checks.getJSONObject(0).getString("method")
        } else {
            if (profile.leafIDs().size != 1) return null
            val report = RouteCheckPlans.projection(raw.optJSONObject("checkPlan"), profile, "FALSE") ?: return null
            val leaf = report.getJSONArray("leaves").getJSONObject(0)
            if (leaf.get("outcome") != "FALSE" || leaf.get("code") != code) return null
            profile.methods().single()
        }
        val exitCheck = method == "https_exit_ip" || method == "https_exit_country"
        val httpCheck = method == "https_204" || method == "https_status" || method == "https_body"
        val compatible = when (code) {
            "tls_failed" -> method in tlsMethods
            "ssh_banner_mismatch" -> method == "ssh_banner"
            "response_failed" -> httpCheck || exitCheck
            "http_response_mismatch" -> httpCheck
            // Invalid exit evidence can implicate the service. A valid but
            // different IP or country is a separate native exit_mismatch.
            "exit_evidence_invalid" -> exitCheck
            else -> false
        }
        return target.takeIf { compatible }
    }
    /** Called only after the bound native adaptive owner reports a real result. */
    @Synchronized internal fun adaptiveDiagnostic(scope:RouteScope,tag:String,value:JSONObject?,expected:String):JSONObject? {
        if(scope!=live)return null
        val profile=rows.singleOrNull {it.tag==tag && it.type=="syn443-adaptive"}?.profile ?: return null
        return RouteCheckPlans.projection(value,profile,expected)
    }
    @Synchronized internal fun adaptive(scope:RouteScope,tag:String,ok:Boolean,code:String,latency:Long?,hops:List<String>,checkPlan:JSONObject?=null,receipt:String?=null,
        measuredAt:Long=SystemClock.elapsedRealtime(),history:PathStabilityHistory.Snapshot?=null,cause:RouteFailureCause?=null,
        checkCode:String?=null) {
        if(scope!=live || code !in setOf("ok","probe_unavailable","exit_mismatch","check_failed"))return
        if(checkCode!=null && (ok || code!="check_failed" || (checkCode !in completedProbeFailures && checkCode!="exit_evidence_invalid")))return
        if(cause!=null && (checkCode!="dial_failed" || cause !in setOf(RouteFailureCause.DNS_TIMEOUT,RouteFailureCause.DNS_NOT_FOUND,RouteFailureCause.DNS_FAILED)))return
        val row=rows.singleOrNull {it.tag==tag && it.type=="syn443-adaptive"} ?: return
        // A new measurement may commit the same hops with a different token.
        // Do not expose the preceding count while the coordinator publishes that token.
        if (row.id in answeredDials) answeredDials = answeredDials - row.id
        val projection=row.profile?.let {RouteCheckPlans.projection(checkPlan,it,if(ok)"TRUE" else if(code=="probe_unavailable")"UNKNOWN" else "FALSE")}
        // A selected path alone cannot confirm the current signed V2 predicates.
        if (ok && (!row.canConfirm || row.profile != null && projection == null)) {
            selectedHistory = selectedHistory - row.id
            recordMissingResult(row.id, scope, measuredAt, "probe_unavailable")
            return
        }
        selectedHistory = if (ok && code == "ok" && history != null) selectedHistory + (row.id to history)
            else selectedHistory - row.id
        observations=observations+(row.id to RouteObservation(scope,measuredAt,ok || code=="exit_mismatch" || code=="check_failed",ok,cause))
        codes=codes+(row.id to (checkCode ?: code))
        timings = if (latency != null && latency in 0..30_000) timings + (row.id to latency) else timings - row.id
        durations = if (ok && code == "ok" && scope.config == revision && row.hasSingleApplicationCheck() &&
            !receipt.isNullOrEmpty() && hops.size in 1..4 && latency != null && latency in 0..30_000) {
            durations + (row.id to RouteProbeDurations.append(durations[row.id], hops, receipt, measuredAt, latency))
        } else durations - row.id
        measuredPaths=measuredPaths+(row.id to JSONArray(hops.take(4)))
        checkPlans=if(projection!=null)checkPlans+(row.id to projection) else checkPlans-row.id
    }
    @Synchronized fun prepareActivation(scope:RouteScope,startedElapsed:Long,recheckAdaptive:(String)->Unit = {}):Boolean {
        require(startedElapsed>=0)
        val attempt=scope to startedElapsed
        if(activationAttempt==attempt)return false
        invalidate();activationAttempt=attempt
        if (scope == live && scope.config == revision) {
            rows.filter { it.required && it.type == "syn443-adaptive" }.forEach { recheckAdaptive(it.tag) }
        }
        return true
    }
    @Synchronized internal fun activationStart(scope: RouteScope): Long? =
        activationAttempt?.takeIf { it.first == scope }?.second

    @Synchronized fun activation(scope:RouteScope,startedElapsed:Long=0):RouteActivation {
        require(startedElapsed>=0)
        if(revision!=scope.config || live!=scope)return RouteActivation.WAIT
        val values=read(true,true,scope).getJSONArray("routes")
        return RouteEvidence.activation((0 until values.length()).map {i->
            val row=values.getJSONObject(i)
            val state=if((observations[row.getString("id")]?.elapsedMs ?: -1)<startedElapsed)RouteState.UNVERIFIED
                else RouteState.valueOf(row.getString("state").uppercase(java.util.Locale.ROOT))
            row.getBoolean("required") to state
        })
    }
    @Synchronized fun accepts(only:String?)=rows.any {(only==null || it.id==only) && it.configured()}
    private fun checkContext() = manualContext ?: UUID.randomUUID().toString().also { manualContext=it }
    @Synchronized internal fun captureManualCheck(id:String, generation:Long, displayed:String?):String? {
        val scope=live ?: return null
        if(scope.intent!=generation || scope.config!=revision || rows.none {it.id==id && it.individuallyCheckable()}) return null
        return checkContext().takeIf { displayed==null || displayed==it }
    }
    @Synchronized internal fun resolveManualCheck(scope:RouteScope, id:String, stamp:String?):String? {
        if(scope!=live || scope.config!=revision || stamp==null || stamp!=manualContext) return null
        return rows.singleOrNull {it.id==id && it.individuallyCheckable()}?.tag
    }
    @Synchronized internal fun manualOwner(generation: Long): RouteScope? =
        live?.takeIf { it.intent == generation && it.config == revision }
    @Synchronized internal fun pendingManual(scope: RouteScope, key: String): Boolean =
        key.isNotEmpty() && scope == live && scope == current && key == pending && key == addressedKey
    @Synchronized internal fun withdrawAddressed(scope: RouteScope, key: String): Boolean {
        if (!pendingManual(scope, key)) return false
        pending = ""; queued = emptySet(); addressedKey = null
        return true
    }
    /** Read the current snapshot's opaque route ID without creating a manual
     * stamp, starting probes, or importing any health observation. */
    @Synchronized internal fun resolveAssignedRoute(
        scope: RouteScope, reference: AssignedRouteReference, active: Verified, device: String,
        thumbprint: String, lowerMs: Long, upperMs: Long,
    ): String? {
        if (live != scope || scope.config != revision || scope.config != reference.contentHash ||
            !reference.matchesActivePolicy(active, device, thumbprint, lowerMs, upperMs)) return null
        val row = rows.singleOrNull { it.tag == reference.outboundTag && it.assignedCheckEligible } ?: return null
        val profile = row.profile ?: return null
        return row.id.takeIf { profile.id == reference.profileId && profile.revision == reference.profileRevision }
    }
    @Synchronized internal fun adaptiveManual(scope:RouteScope,tag:String?,ticket:String?,cancelling:Boolean,visible:Boolean) {
        if(scope!=live || scope.config!=revision)return
        val row=rows.singleOrNull {it.type=="syn443-adaptive" && it.tag==tag && it.individuallyCheckable()}
        adaptiveManual=if(visible && row!=null && ticket!=null)AdaptiveManual(scope,row.id,ticket,cancelling) else null
    }
    @Synchronized internal fun canCancelAdaptiveManual(generation:Long,ticket:String):Boolean =
        adaptiveManual?.let {it.scope==live && it.scope.intent==generation && it.ticket==ticket && !it.cancelling}==true
    // A passive read must never retire a pending batch or update the admission state.
    @Synchronized internal fun overlayTarget(generation: Long, epoch: Long, config: String): OverlayTarget {
        val scope = live ?: return OverlayTarget.UNKNOWN
        if (scope.intent != generation || scope.network != epoch || scope.config != config || revision != config)
            return OverlayTarget.UNKNOWN
        val row = rows.singleOrNull { it.type == "netbird" } ?: return OverlayTarget.UNKNOWN
        if (!row.configured()) return OverlayTarget.UNASSIGNED
        if (row.id in queued) return OverlayTarget.PENDING
        return OverlayTarget.from(RouteEvidence.classify(true, true, scope, observations[row.id], false,
            SystemClock.elapsedRealtime()))
    }

    @Synchronized fun view(status:JSONObject,includeManual:Boolean=false,includeIngressDependencies:Boolean=false,
        includeStability:Boolean=false,includeTcpReplies:Boolean=false):JSONObject {
        val scope = live?.copy(intent=status.optLong("generation"),network=status.optLong("networkEpoch"))
        val on = status.optBoolean("desiredOn")
        val ready = status.optBoolean("engineActive") && live != null
        val sameConfig = live?.config == revision && status.optString("configRevision") == revision
        val now = SystemClock.elapsedRealtime()
        return readAt(on,ready,scope,now,sameConfig,includeIngressDependencies,includeStability,includeTcpReplies).also { report ->
            // Only the app's own UI receives the clock used to calculate ageMs.
            // A reserialized status must not renew an old route observation.
            if (includeManual && rows.any { it.type == "netbird" }) report.put("snapshotElapsedMs", now)
            if (on && ready && scope != null && scope == live && scope.config == revision &&
                 revision == status.optString("configRevision")) {
                report.put("measurementRevision", revision)
                if(includeManual)adaptiveManual?.takeIf {it.scope==scope}?.let {
                    report.put("adaptiveManual",JSONObject().put("route",it.id).put("ticket",it.ticket).put("cancelling",it.cancelling))
                }
            }
        }
    }
    private fun failoverContext(scope:RouteScope, algorithm:FailoverAlgorithm) =
        Context(scope.network,scope.activation,"active",algorithm.revision,scope.intent,scope.config)

    @Synchronized internal fun awaitingValidatedBatch(scope:RouteScope):Boolean =
        live==scope && failover!=null && validatedBatch!=scope

    @Synchronized internal fun request(scope:RouteScope, only:String?=null, force:Boolean=false, deferCoolingReserves:Boolean=false,
                              validatedManagedWifi:Boolean=false, meteredMaintenance:Boolean=false,
                              measurement:FailoverMeasurementBinding?=null, addressed:Boolean=false,
                              assignment:AssignedPolicyRuntime.Ticket?=null):String? {
        val now=SystemClock.elapsedRealtime()
        if(addressed && (only==null || !force || scope!=live || scope.config!=revision))return null
        if(pending.isNotEmpty() && now-startedAt<35_000) return null
        val firstValidated=only==null && validatedManagedWifi && awaitingValidatedBatch(scope)
        if(!force && !firstValidated && now-lastStarted<60_000) return null
        if(only!=null && rows.none {it.id==only})return null
        val admission=failoverAdmission?.takeIf {deferCoolingReserves && only==null && live==scope}
        val omittedReserves = if (meteredMaintenance && only==null && live==scope &&
            !force && !firstValidated && !confirmingFailure) failover?.members.orEmpty() else emptyList()
        val early = reserveRecovery?.takeIf { now-it.observedAt in 0L until 15_000 }?.let { hint ->
            admission?.let { (algorithm,state) ->
                state.beginEarlyReserve(failoverContext(scope,algorithm),hint.selected,batchSequence+1,now)
            }
        }
        if(!addressed)reserveRecovery=null
        val selected=rows.filter {row->
            (only==null || row.id==only) && row.configured() &&
                (row.required || row.tag==early || row.tag !in omittedReserves &&
                    admission?.let {(algorithm, state)->state.deferReserveProbe(failoverContext(scope,algorithm),row.tag,now)}!=true)
        }
        if(selected.isEmpty())return null
        val request=UUID.randomUUID().toString()
        val wire=JSONObject().put("request",request).put("routes",JSONArray(selected.map {row->RouteCheckPlans.wire(row.id,row.tag,row.checks,row.profile)})).toString()
        require(wire.toByteArray(Charsets.UTF_8).size<=32768)
        // A single operator measurement cannot postpone the next batch for
        // other routes or consume a reserve retry from an earlier batch.
        if(!addressed) {
            skippedMeteredReserves=omittedReserves.isNotEmpty()
            lastStarted=now
            batchSequence++
        }
        addressedKey=if(addressed)request else null
        // Never stamp a previous observation with this new scope.
        current=scope;pending=request;startedAt=now;queued=selected.map {it.id}.toSet()
        requestedMeasurement=measurement
        runtimeTicket = assignment?.takeIf { !addressed && scope == live && scope.config == revision && it.activation == scope.activation }
        if(firstValidated)validatedBatch=scope
        completedReceipt=""
        return wire
    }
    // Retain only the already acknowledged selection. Raw dial metadata never leaves this method.
    private fun witnessedDial(scope: RouteScope, id: String, path: JSONArray, result: JSONObject): Pair<String, AdaptiveDialCommit>? {
        if (scope != live || scope.config != revision || searchScope != scope || path.length() !in 2..64 ||
            path.opt(0) != id || mixedRows.none { it.id == id }) return null
        val ids = (0 until path.length()).map { path.opt(it) as? String ?: return null }
        // A valid terminal receipt cannot prove an edge missing from its parent selector.
        if (ids.distinct().size != ids.size || ids.zipWithNext().any { (parent, child) ->
            rows.none { it.id == parent && it.type == "selector" && child in it.selectorMembers }
        }) return null
        val terminal = ids.last()
        val commit = selectedDials[terminal] ?: return null
        if (!commit.witnessedBy(result.optJSONObject("adaptiveDial"))) return null
        return terminal to commit
    }

    @Synchronized fun update(scope:RouteScope,raw:String):Boolean {
        if(raw.length>16_384 || current!=scope || pending.isEmpty())return false
        val value=JSONObject(raw)
        if(value.optString("request")!=pending) return false
        val running=value.getBoolean("running")
        val results=value.getJSONArray("results");require(results.length()<=queued.size)
        val now=SystemClock.elapsedRealtime();val seen=mutableSetOf<String>()
        val addressed=pending==addressedKey
        if(addressed) {
            if(!AddressedRouteJobs.ownsBatch(scope,pending,now)) {
                withdrawAddressed(scope,pending)
                return false
            }
            // A partial report can still lose to cancellation. Only the
            // addressed terminal report may publish a measurement.
            if(running)return true
        }
        val measuredInRequest = mutableSetOf<String>()
        var nextObservations=observations;var nextCodes=codes;var nextTimings=timings;var nextReceipts=receipts;var nextPaths=measuredPaths;var nextPlans=checkPlans
        val nextDurations = durations.toMutableMap()
        val nextDials = measuredDials.toMutableMap()
        var nextProgress = overlayProgress
        var nextTicket = runtimeTicket?.takeIf { value.opt("running") is Boolean && value.opt("request") is String }
        for(i in 0 until results.length()) {
            val r=results.getJSONObject(i);val id=r.getString("id");val nativeCode=r.getString("code")
            require(id in queued && seen.add(id) && nativeCode in codesAllowed && r.getLong("elapsedMs") in 0..35_000)
            val nativeComplete=r.getBoolean("complete");val nativeOK=r.getBoolean("ok")
            require(!nativeOK || (nativeComplete && nativeCode=="ok"))
            val sampled=r.getLong("sampledElapsedMs");require(sampled in 0..now)
            // Android and the native runner use the same boot clock. A result
            // completed before this request cannot consume its route receipt.
            if (sampled < startedAt) continue
            val row=rows.single {it.id==id}
            val profile=row.profile
            val diagnostic=profile?.let {
                RouteCheckPlans.projection(r.optJSONObject("checkPlan"),it,
                    if(nativeOK)"TRUE" else if(nativeComplete)"FALSE" else "UNKNOWN")
            }
            // A pre-upgrade status-only row cannot promote a matching HTTP
            // code. A named profile must also prove its exact predicates.
            val inconsistentSuccess=nativeOK && (!row.canConfirm || profile!=null && diagnostic==null)
            val complete=nativeComplete && !inconsistentSuccess
            if(addressed && !complete)continue
            measuredInRequest += id
            val ok=nativeOK && !inconsistentSuccess
            val code=if(inconsistentSuccess)"probe_unavailable" else nativeCode
            val path=r.optJSONArray("path") ?: JSONArray()
            require(path.length()<=64 && (0 until path.length()).all {n->rows.any {it.id==path.getString(n)}})
            // First receipt time is retained across repeated heartbeat snapshots.
            if(receipts[id]!=pending) {
                val cause = if (complete && !ok) RouteFailureCause.fromWire(code, r.optString("cause")) else null
                nextObservations=nextObservations+(id to RouteObservation(scope,sampled,complete,ok,cause))
                nextCodes=nextCodes+(id to code)
                nextTimings=if(inconsistentSuccess)nextTimings-id else nextTimings+(id to r.getLong("elapsedMs"))
                nextReceipts=nextReceipts+(id to pending)
                if (ok && row.type != "syn443-adaptive" && scope == live && scope.config == revision &&
                    row.hasSingleApplicationCheck() && path.optString(0) == id) {
                    val measured = (0 until path.length()).map { path.getString(it) }
                    nextDurations[id] = RouteProbeDurations.append(durations[id], measured, pending, sampled, r.getLong("elapsedMs"))
                } else nextDurations.remove(id)
                nextDials.remove(id)
                nextPaths=if(complete)nextPaths+(id to path) else nextPaths-id
                nextPlans=if(diagnostic!=null && !inconsistentSuccess)nextPlans+(id to diagnostic) else nextPlans-id
            }
            // A repeated heartbeat must agree with the first observation. Never
            // promote a stale success over a changed path or a terminal failure.
            if (nextTicket != null && row.type == "selector") {
                val retained = nextObservations[id]
                if (r.opt("complete") !is Boolean || r.opt("ok") !is Boolean ||
                    r.opt("sampledElapsedMs").let { it !is Int && it !is Long } ||
                    retained == null || retained.elapsedMs != sampled || retained.complete != complete ||
                    retained.ok != ok || nextCodes[id] != code ||
                    complete && nextPaths[id]?.toString() != path.toString()) nextTicket = null
            }
            // The runner withholds socket attribution in partial heartbeats. Attach it only
            // on the final report and only to exactly the observation retained above.
            if (!running && ok && r.has("adaptiveDial")) {
                val retained = nextObservations[id]
                if (retained != null && retained.complete && retained.ok && retained.scope == scope &&
                    retained.elapsedMs == sampled && nextCodes[id] == code && nextReceipts[id] == pending &&
                    nextTimings[id] == r.getLong("elapsedMs") && nextPaths[id]?.toString() == path.toString()) {
                    witnessedDial(scope, id, path, r)?.let { nextDials[id] = it }
                }
            }
            if (row.type == "netbird" && !running) {
                // A repeated heartbeat cannot attribute a different terminal
                // result to the first observation retained for this request.
                val retained = nextObservations[id]
                nextProgress = if (complete && retained != null && retained.scope == scope &&
                    retained.elapsedMs == sampled && nextCodes[id] == code &&
                    nextPaths[id]?.toString() == path.toString())
                    row.progress(r, path, code, ok, retained) else null
            }
        }
        runtimeTicket = nextTicket
        durations=nextDurations
        measuredDials = nextDials
        overlayProgress=nextProgress
        observations=nextObservations;codes=nextCodes;timings=nextTimings;receipts=nextReceipts;measuredPaths=nextPaths;checkPlans=nextPlans
        if(addressed) {
            AddressedRouteJobs.completedBatch(scope,pending,now,empty=results.length()==0,measured=measuredInRequest==queued)
            withdrawAddressed(scope,pending)
        } else if(!running) {
            for (id in queued - measuredInRequest) recordMissingResult(id, scope, now)
            completedReceipt=pending
            pending="";queued=emptySet()
        }
        return true
    }
    /** A canceled or unconfirmed measurement has a timestamp but no path, duration or leaf results. */
    private fun recordMissingResult(id: String, scope: RouteScope, now: Long, reason: String = "cancelled") {
        observations = observations + (id to RouteObservation(scope, now, false, false))
        codes = codes + (id to reason)
        timings = timings - id
        durations = durations - id
        measuredPaths = measuredPaths - id
        measuredDials = measuredDials - id
        checkPlans = checkPlans - id
        receipts = receipts - id
    }
    @Synchronized fun cancelled(resetInterval:Boolean=false){pending="";queued=emptySet();addressedKey=null;current=null;completedReceipt="";requestedMeasurement=null;reserveRecovery=null;confirmingFailure=false;skippedMeteredReserves=false;if(resetInterval)lastStarted=-60_000}
    /** Read only an already completed native selector check. The native runner
     * requires a TCP choice witness for every group along the sampled path.
     * This is neither the configured default nor a claim about other traffic. */
    @Synchronized internal fun runtimeRouteSelection(
        scope: RouteScope, ticket: AssignedPolicyRuntime.Ticket, now: Long = SystemClock.elapsedRealtime(),
    ): RuntimeRouteEvidence? {
        if (scope != live || current != scope || revision != scope.config || ticket != runtimeTicket ||
            completedReceipt.isEmpty() || pending.isNotEmpty() || queued.isNotEmpty()) return null
        var latest: RuntimeRouteEvidence? = null
        for (row in rows) {
            if (row.type != "selector" || row.selectorMembers.isEmpty() || receipts[row.id] != completedReceipt) continue
            val sample = observations[row.id] ?: continue
            if (sample.scope != scope || !sample.complete || !sample.ok || codes[row.id] != "ok" ||
                sample.elapsedMs <= 0 || now < sample.elapsedMs || now - sample.elapsedMs >= 60_000L ||
                sample.elapsedMs <= (latest?.sampledElapsedMs ?: 0L)) continue
            val path = measuredPaths[row.id] ?: continue
            if (path.length() !in 2..64 || path.opt(0) != row.id) continue
            val visited = mutableSetOf<String>()
            var member: Row? = null
            for (index in 0 until path.length()) {
                val node = rows.singleOrNull { it.id == path.opt(index) } ?: return null
                if (!visited.add(node.id)) return null
                if (index == 1) member = node
                val next = path.opt(index + 1)
                if (node.type == "selector" || node.type == "urltest") {
                    if (next !is String || next !in node.selectorMembers) return null
                } else if (node.chain.getOrNull(1) != next) return null
            }
            latest = RuntimeRouteEvidence(row.tag, (member ?: return null).tag, sample)
        }
        return latest
    }

    @Synchronized internal fun failoverSelectionResult(
        scope: RouteScope, algorithm: FailoverAlgorithm, receipt: String, selected: Boolean,
    ): Boolean {
        if (live != scope || current != scope) return false
        val admission = failoverAdmission?.takeIf { it.first == algorithm }?.second ?: return false
        return admission.selectionResult(failoverContext(scope, algorithm), receipt, selected)
    }

    @Synchronized internal fun confirmingFailover(scope:RouteScope):Boolean=live==scope && confirmingFailure
    @Synchronized internal fun hasManagedFailover(scope:RouteScope):Boolean=live==scope && failover!=null && completedReceipt.isNotEmpty()
    /** Preserve only the displayed distribution. Route observations, receipt
     * ownership and failover admission remain entirely in the current scope. */
    @Synchronized internal fun recordFailoverMeasurements(
        scope: RouteScope,
        binding: FailoverMeasurementBinding?,
        physical: PhysicalPathToken?,
        previous: FailoverMeasurements?,
        now: Long,
    ): FailoverMeasurements? {
        val plan = failover ?: return null
        if (binding == null || !binding.continuity.valid || physical == null || live != scope || current != scope || binding.activation != scope.activation ||
            scope.config != revision || binding.contentHash != scope.config || now >= binding.leaseDeadlineElapsed) return null
        // An in-flight activation probe can finish after the commit. Only
        // probes requested under the committed witness can import old times.
        if (completedReceipt.isEmpty() || requestedMeasurement != binding) return previous
        val carry = previous?.takeIf {
            it.physical === physical && it.scope.intent == scope.intent && it.scope.network == scope.network &&
                it.scope.engine == scope.engine && it.scope.config == scope.config && scope.activation > it.scope.activation &&
                scope.activation - it.scope.activation == 1L && it.binding.boot == binding.boot &&
                it.binding.authority == binding.authority && it.binding.scope == binding.scope &&
                it.binding.continuity === binding.continuity && it.binding.revision < binding.revision &&
                binding.programRevision > it.binding.programRevision && binding.programRevision - it.binding.programRevision == 1L &&
                it.binding.confirmations != binding.confirmations && now < it.binding.leaseDeadlineElapsed
        }
        val currentDurations = rows.filter { it.tag in plan.members }.mapNotNull { row ->
            if (receipts[row.id] != completedReceipt) return@mapNotNull null
            val observation = observations[row.id] ?: return@mapNotNull null
            val path = measuredPaths[row.id] ?: return@mapNotNull null
            if (observation.scope != scope || !observation.complete || !observation.ok ||
                now - observation.elapsedMs !in 0L until RouteEvidence.DEFAULT_TTL_MS ||
                path.length() != row.chain.size || row.chain.indices.any { path.optString(it) != row.chain[it] }) return@mapNotNull null
            val fresh = durations[row.id] ?: return@mapNotNull null
            val combined = carry?.durations?.get(row.id)?.let { fresh.withPriorMeasurements(it, binding.continuity) } ?: fresh
            row.id to combined
        }.toMap()
        durations = durations + currentDurations
        return FailoverMeasurements(scope, binding, physical, currentDurations.mapValues { it.value.measurementsOnly() })
    }
    @Synchronized internal fun failoverAdvice(scope:RouteScope,trackReserveFailures:Boolean=false,
        algorithm:FailoverAlgorithm=FailoverAlgorithm.BASELINE, program:io.syn443.policy.VerifiedFailoverProgram?=null):FailoverCommand? {
        val plan=failover ?: return null
        val receipt=completedReceipt
        if(live!=scope || current!=scope || receipt.isEmpty())return null
        val group=rows.singleOrNull {it.tag==plan.selector} ?: return null
        if(receipts[group.id]!=receipt)return null
        val path=measuredPaths[group.id] ?: return null
        if(path.length()<2 || path.getString(0)!=group.id)return null
        val selected=rows.singleOrNull {it.id==path.getString(1) && it.tag in plan.members} ?: return null
        if(path.length()!=selected.chain.size+1 || selected.chain.indices.any {path.optString(it+1)!=selected.chain[it]})return null
        val groupSample=observations[group.id]?.takeIf {it.scope==scope} ?: return null
        val now=SystemClock.elapsedRealtime()
        val comparison="internal-check"
        val reserves=rows.filter {it.tag in plan.members && it.id!=selected.id && receipts[it.id]==receipt}.mapNotNull {row->
            val sample=observations[row.id]?.takeIf {it.scope==scope && it.complete && now-it.elapsedMs in 0L until 15_000} ?: return@mapNotNull null
            val measured=measuredPaths[row.id] ?: return@mapNotNull null
            if(measured.length()!=row.chain.size || row.chain.indices.any {measured.optString(it)!=row.chain[it]})return@mapNotNull null
            val verdict=when {
                sample.ok -> ProbeVerdict.VERIFIED
                trackReserveFailures && codes[row.id] in completedProbeFailures -> ProbeVerdict.CONFIRMED_PATH_FAILURE
                else -> return@mapNotNull null
            }
            VerifiedPathSample(row.tag,plan.intent,receipt,comparison,sample.elapsedMs,verdict,timings[row.id] ?: 0,
                transientTransportFailure=transientDial(codes[row.id],sample))
        }
        val measuredFailure=groupSample.complete && codes[group.id] in completedProbeFailures &&
            now-groupSample.elapsedMs in 0L until 15_000
        val verdict=when {
            groupSample.complete && groupSample.ok -> ProbeVerdict.VERIFIED
            measuredFailure && reserves.any {it.verdict==ProbeVerdict.VERIFIED} -> ProbeVerdict.CONFIRMED_PATH_FAILURE
            else -> ProbeVerdict.UNKNOWN
        }
        // A failed selector in a reduced survey needs one full comparison, but
        // does not itself count as an independent path failure.
        confirmingFailure=verdict==ProbeVerdict.CONFIRMED_PATH_FAILURE || measuredFailure && skippedMeteredReserves
        require(program == null || algorithm == FailoverAlgorithm.CONFIRMED)
        if (activeFailoverProgram != program) {
            activeFailoverProgram = program
            failoverAdmission = null
            failoverShadow = null
            reserveRecovery = null
        }
        val context=failoverContext(scope,algorithm)
        fun evaluator(version:FailoverAlgorithm, tuning:io.syn443.policy.VerifiedFailoverProgram? = null) = FailoverAdmission(failoverContext(scope,version),plan.intent,plan.members.toSet(),comparison,
            rows.filter {it.tag in plan.members}.associate {it.tag to (it.chain.size-1).coerceIn(0,2)},version,
            tuning?.confirmations ?: version.confirmations, tuning?.minSwitchIntervalMs ?: version.switchIntervalMs)
        val compare=algorithm==FailoverAlgorithm.CONFIRMED && !trackReserveFailures
        if (!compare) failoverShadow=null
        val admission=failoverAdmission?.takeIf {it.first==algorithm}?.second ?: evaluator(algorithm,program).also {
            failoverAdmission=algorithm to it
            if (compare) failoverShadow=FailoverShadow(failoverContext(scope,FailoverAlgorithm.BASELINE),
                evaluator(FailoverAlgorithm.BASELINE))
        }
        val active=VerifiedPathSample(selected.tag,plan.intent,receipt,comparison,groupSample.elapsedMs,verdict,timings[group.id] ?: 0)
        val choice=admission.decide(context,batchSequence,receipt,now,selected.tag,active,reserves)
        if (admission.consumed(batchSequence))
            failoverShadow?.observe(batchSequence,receipt,now,selected.tag,active,reserves,choice)
        reserveRecovery = if (trackReserveFailures && measuredFailure && transientDial(codes[group.id],groupSample) &&
            reserves.none { it.verdict==ProbeVerdict.VERIFIED } && admission.earlyReserve(context,selected.tag,now)!=null)
            ReserveRecoveryHint(selected.tag,groupSample.elapsedMs) else null
        if(reserveRecovery!=null)confirmingFailure=true
        if(choice==null)return null
        val candidate=rows.singleOrNull {it.tag==choice.candidate} ?: return null
        // The native decision can change the selection before its asynchronous acknowledgement.
        runtimeTicket = null
        return FailoverCommand(choice.receipt,candidate.id,group.tag,choice.previous,choice.candidate)
    }
    @Synchronized fun read(on:Boolean,ready:Boolean,scope:RouteScope?):JSONObject {
        return readAt(on,ready,scope,SystemClock.elapsedRealtime())
    }

    /** Read the fixed selector's owned cooldown without changing schedules or evidence. */
    @Synchronized internal fun cooldownRows(scope: RouteScope, now: Long = SystemClock.elapsedRealtime()): JSONArray? {
        if (live != scope || scope.config != revision || now < 0) return null
        val admission = failoverAdmission?.second ?: return null
        val result = JSONArray()
        rows.forEachIndexed { index, row ->
            val cooldown = admission.cooldown(row.tag, now) ?: return@forEachIndexed
            val state = when (cooldown.readiness) {
                PathReadiness.QUARANTINED -> "quarantined"
                PathReadiness.HALF_OPEN -> "half_open"
                PathReadiness.REVALIDATE -> "revalidate"
                else -> return@forEachIndexed
            }
            val remaining = (checkNotNull(cooldown.retryAtMs) - now).coerceAtLeast(0)
            if (remaining > 600_000) return@forEachIndexed
            val item = JSONObject().put("position", index + 1).put("state", state).put("retryInMs", remaining)
            val evidence = observations[row.id]?.takeIf { row.id !in queued && it.scope == scope && it.complete && !it.ok &&
                now - it.elapsedMs in 0..RouteEvidence.DEFAULT_TTL_MS }
            if (evidence != null) {
                item.put("evidenceAgeMs", now - evidence.elapsedMs)
                evidence.cause?.let { item.put("evidenceCause", it.wire) }
            }
            result.put(item)
        }
        return result
    }

    /** Internal deterministic test seam. Production callers cannot supply a clock. */
    @Synchronized internal fun readAt(on:Boolean,ready:Boolean,scope:RouteScope?,now:Long,sameConfig:Boolean=true,
        includeIngressDependencies:Boolean=false,includeStability:Boolean=false,includeTcpReplies:Boolean=false):JSONObject {
        require(now>=0)
        val sameOwner = sameConfig && scope != null && scope == live
        val activeOwner = on && ready && sameOwner
        val currentSnapshot = activeOwner && scope?.config == revision
        if(sameOwner && pending.isNotEmpty() && now-startedAt>=35_000) {
            if(pending!=addressedKey)current?.let { scope -> for (id in queued) if (receipts[id] != pending) recordMissingResult(id, scope, now) }
            pending="";queued=emptySet();addressedKey=null
        }
        val values=rows.map {row->
            val sample = observations[row.id]?.takeIf { sameOwner && it.scope == scope }
            val checking = activeOwner && row.id in queued
            val state=if(scope==null) {if(on) RouteState.UNAVAILABLE else RouteState.OFF} else RouteEvidence.classify(on,ready,scope,sample,checking,now)
            // Retain the measured hop IDs under this owner. Each reader gets its own mutable array.
            val path = JSONArray()
            if (sample != null) measuredPaths[row.id]?.let { retained ->
                for (i in 0 until retained.length()) path.put(retained.get(i))
            }
            JSONObject().put("id",row.id).put("label",row.label).put("type",row.type).put("required",row.required).put("state",state.name.lowercase(java.util.Locale.ROOT))
                .put("configured",row.configured()).put("chain",JSONArray(row.chain)).put("routingRules",row.rules)
                .put("individualCheck",currentSnapshot && row.individuallyCheckable())
                .put("checkPending",checking)
                .put("measuredPath",path)
                .put("reason",if(sample!=null)codes[row.id] ?: "not_checked" else "not_checked")
                .put("ageMs",if(sample!=null && now>=sample.elapsedMs)now-sample.elapsedMs else JSONObject.NULL)
                .put("latencyMs",if(sample!=null)timings[row.id] ?: JSONObject.NULL else JSONObject.NULL)
                .also {value->
                    if (row.type == "netbird" && currentSnapshot && !checking &&
                        (state == RouteState.WORKING || state == RouteState.FAILED)) {
                        overlayProgress?.takeIf { it.observation === sample }?.let {
                            value.put("resourceChecks", row.resourceChecks(it.attempted, state == RouteState.WORKING))
                        }
                    }
                    if (currentSnapshot && state == RouteState.WORKING && row.id !in queued) {
                        durations[row.id]?.summary(now)?.let { value.put("durationDistribution", it) }
                        if (scope != null && searchScope == scope) measuredDials[row.id]?.let { (terminal, dial) ->
                            if (searches[terminal] == AdaptiveSearchState.VERIFIED && terminal !in queued &&
                                selectedDials[terminal]?.matches(dial) == true && dial.sameHops(measuredPaths[terminal]) &&
                                RouteEvidence.classify(on, ready, scope, observations[terminal], false, now) == RouteState.WORKING) {
                                value.put("measuredAdaptiveHops", JSONArray(dial.hops))
                            }
                        }
                        if (sample != null && (measuredPaths[row.id]?.length() ?: 0) > 0) {
                            val remaining = RouteEvidence.DEFAULT_TTL_MS - (now - sample.elapsedMs)
                            if (remaining > 0) row.confirmedExitClass()?.let { exitClass ->
                                value.put("verifiedExit", JSONObject().put("class", exitClass)
                                    .put("source", "https_exit_country").put("validForMs", remaining))
                            }
                        }
                    }
                    if (state == RouteState.FAILED && scope == live && row.id !in queued) {
                        sample?.cause?.let { value.put("cause", it.wire) }
                    }
                    row.profile?.let {profile->value.put("checkPlan",if(activeOwner && sample!=null && !checking && state in setOf(RouteState.WORKING,RouteState.FAILED,RouteState.INCOMPLETE))
                        checkPlans[row.id]?.let {JSONObject(it.toString())} ?: RouteCheckPlans.unknown(profile) else RouteCheckPlans.unknown(profile))}
                    // Rules describe the current configured program, never a successful measurement.
                    if (currentSnapshot) row.profile?.let { profile ->
                        value.put("checkConditions", JSONObject(profile.conditionSummary()))
                    }
                    if(row.type=="syn443-adaptive") {
                        val search=if(!activeOwner || searchScope!=scope)
                            AdaptiveSearchState.WAITING_CONTEXT else searches[row.id] ?: AdaptiveSearchState.WAITING_CONTEXT
                        // A selected acknowledgement alone cannot keep a UI
                        // claim fresh across TTL, readiness or scope changes.
                        val visible=if(search==AdaptiveSearchState.VERIFIED && state!=RouteState.WORKING)
                            AdaptiveSearchState.SEARCH_INCOMPLETE else search
                        value.put("search",JSONObject().put("state",visible.name))
                        if (includeTcpReplies && currentSnapshot && visible == AdaptiveSearchState.VERIFIED &&
                            !checking && sample != null && codes[row.id] == "ok") {
                            answeredDials[row.id]?.count(path, sample.elapsedMs, now)?.let { value.put("tcpAnswered", it) }
                        }
                        if (includeStability && currentSnapshot && visible == AdaptiveSearchState.VERIFIED) {
                            val assessment = selectedHistory[row.id]?.at(now)
                            value.put("stability", RouteStabilityProjection.json(assessment))
                        }
                        if (includeIngressDependencies && currentSnapshot && searchScope==scope)
                            ingressDependencies[row.id]?.at(now)?.let { value.put("ingressDependency", it) }
                    }
                    if(currentSnapshot)failoverAdmission?.second?.cooldown(row.tag,now)?.let {cooldown->
                        value.put("selectionState",cooldown.readiness.name.lowercase(java.util.Locale.ROOT))
                            .put("retryInMs",(checkNotNull(cooldown.retryAtMs)-now).coerceAtLeast(0))
                    }
                }
        }
        return JSONObject().put("routes",JSONArray(values)).put("running",activeOwner && pending.isNotEmpty()).put("requiredReady",activeOwner && RouteEvidence.requiredReady(values.map {it.getBoolean("required") to RouteState.valueOf(it.getString("state").uppercase(java.util.Locale.ROOT))})).also { result ->
            if(currentSnapshot && rows.any {it.individuallyCheckable()})
                result.put("checkContext",checkContext())
            if (activeOwner) failoverShadow?.status()?.let {result.put("decisionShadow",it)}
        }
    }
}
/** Read-only search progress. These values never authorize a route or packets. */
internal enum class AdaptiveSearchState { WAITING_CONTEXT, SEARCHING, BUDGET_WAIT, SEARCH_INCOMPLETE, VERIFIED }
