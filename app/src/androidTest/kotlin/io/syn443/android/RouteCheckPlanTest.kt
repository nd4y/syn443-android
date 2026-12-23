package io.syn443.android

import android.os.SystemClock
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.assertTextEquals
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import io.syn443.android.vpn.*
import io.syn443.identity.IdentityOperation
import io.syn443.decision.NetworkMode
import io.syn443.policy.AssignedRouteReference
import io.syn443.policy.Canonical
import io.syn443.policy.Gate
import io.syn443.policy.Payload
import io.syn443.policy.Policy
import io.syn443.policy.RouteCheckProfile
import io.syn443.policy.Verified
import io.syn443.recovery.RouteActivation
import io.syn443.recovery.RouteScope
import kotlinx.serialization.json.Json
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import java.io.File
import java.util.Base64

/** Synthetic metadata/report checks only; no enrollment, network, SDK or device settings. */
class RouteCheckPlanTest {
    @get:Rule val compose=createComposeRule()
    @After fun clear() {RouteSnapshot.owner(null)}
    private fun profile()=JSONObject("""{"schemaVersion":2,"id":"connectivity","revision":1,"deadlineMs":12000,"leaves":[{"id":"a","check":{"method":"tcp","target":"a.example.invalid:443"}},{"id":"b","check":{"method":"tcp","target":"b.example.invalid:443"}}],"gates":[],"stages":[{"any":[{"leaf":"a"},{"leaf":"b"}]}]}""")
    private fun config()=JSONObject().put("outbounds",JSONArray().put(JSONObject().put("type","http").put("tag","entry").put("server","192.0.2.1").put("server_port",443)))
        .put("route",JSONObject().put("final","entry")).put("route_checks",JSONArray().put(JSONObject().put("outbound","entry").put("required",true).put("profile",profile())))
    private fun row(value:JSONObject)=value.getJSONArray("route_checks").getJSONObject(0)
    private fun configure(value:JSONObject=config()):RouteScope {
        RouteSnapshot.owner(null)
        val raw=value.toString();EngineConfig.validate(raw)
        val scope=RouteScope(1,2,3,"synthetic-composition",Policy.hash(raw))
        RouteSnapshot.configure(raw,scope.config);RouteSnapshot.owner(scope)
        return scope
    }
    private fun view(scope:RouteScope)=RouteSnapshot.read(true,true,scope).getJSONArray("routes").getJSONObject(0)
    private fun diagnostic(outcome:String="TRUE")=JSONObject().put("id","connectivity").put("revision",1).put("outcome",outcome)
        .put("leaves",JSONArray().put(JSONObject().put("id","a").put("outcome",if(outcome=="TRUE")"TRUE" else "UNKNOWN").put("code",if(outcome=="TRUE")"ok" else "cancelled"))
            .put(JSONObject().put("id","b").put("outcome","SKIPPED").put("code","not_checked")))
    private fun report(request:JSONObject,ok:Boolean=true,plan:JSONObject=diagnostic())=JSONObject().put("request",request.getString("request")).put("running",false)
        .put("results",JSONArray().put(JSONObject().put("id","route-1").put("complete",ok).put("ok",ok).put("code",if(ok)"ok" else "cancelled")
            .put("elapsedMs",5).put("sampledElapsedMs",SystemClock.elapsedRealtime()).put("path",JSONArray().put("route-1")).put("checkPlan",plan))).toString()

    private val assignedNow = 1_800_000_000_000L
    private val assignedKey = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32) { 5 })
    // The JVM fixtures verify real signatures. These fixtures isolate the
    // mapping from an already verified publication to the local snapshot.
    private fun assignedPublication(raw: String) = Verified("synthetic-verified-publication",
        Payload(2, 8, 2, 1, "assigned-device", "syn443-device",
            assignedNow, assignedNow, assignedNow + 60_000, assignedNow + 120_000,
            listOf("route.health.v1", Policy.ROUTE_CHECK_PLAN), Policy.BASELINE_ALGORITHM, "", Policy.hash(raw),
            Gate(30, false, emptyList()), keyThumbprint = assignedKey), raw)
    private fun assignedReference(hash: String, tag: String = "entry", profile: String = "connectivity", version: Long = 1) =
        requireNotNull(AssignedRouteReference.decode(
            """{"policyRevision":8,"contentHash":"$hash","outboundTag":"$tag","profileId":"$profile","profileRevision":$version}""",
        ))

    @Test fun assignedReferenceMapsOnlyCurrentOpaqueRouteWithoutMutatingHealth() {
        val value = config()
        val entry = value.getJSONArray("outbounds").getJSONObject(0)
        value.put("outbounds", JSONArray().put(JSONObject().put("type", "direct").put("tag", "direct")).put(entry))
        val scope = configure(value)
        val active = assignedPublication(value.toString())
        val hash = scope.config
        fun resolve(current: RouteScope = scope, ref: AssignedRouteReference = assignedReference(hash)) =
            RouteSnapshot.resolveAssignedRoute(current, ref, active, "assigned-device", assignedKey, assignedNow, assignedNow)

        val original = RouteSnapshot.readAt(true, true, scope, 5_000).toString()
        assertEquals("route-2", resolve())
        assertNull(resolve(ref = assignedReference(hash, tag = "route-2")))
        assertNull(resolve(ref = assignedReference(hash, tag = "direct")))
        assertNull(resolve(ref = assignedReference(hash, profile = "other-profile")))
        assertNull(resolve(ref = assignedReference(hash, version = 2)))
        assertNull(resolve(scope.copy(intent = scope.intent + 1)))
        assertNull(resolve(scope.copy(activation = scope.activation + 1)))
        assertNull(resolve(scope.copy(engine = "another-engine")))
        assertEquals(original, RouteSnapshot.readAt(true, true, scope, 5_000).toString())

        val changed = scope.copy(network = scope.network + 1)
        RouteSnapshot.owner(changed)
        assertNull(resolve())
        assertEquals("route-2", resolve(changed))
        RouteSnapshot.owner(null)
        assertNull(resolve(changed))
    }

    @Test fun assignedReferenceDeniesAdaptiveLegacyAndUdpOnlySnapshots() {
        val adaptive = config().put("adaptive_routes", JSONObject())
        val legacy = config().also { value ->
            row(value).remove("profile")
            row(value).put("checks", JSONArray().put(JSONObject().put("method", "tcp").put("target", "a.example.invalid:443")))
        }
        val udp = config().also { value ->
            value.getJSONArray("outbounds").getJSONObject(0).put("type", "vless").put("network", "udp")
        }
        for (value in listOf(adaptive, legacy)) {
            val raw = value.toString()
            val active = assignedPublication(raw)
            val scope = RouteScope(1, 2, 3, "synthetic-unsupported-assigned", active.payload.contentHash)
            RouteSnapshot.configure(raw, scope.config)
            RouteSnapshot.owner(scope)
            val ref = assignedReference(scope.config)
            assertTrue(ref.matchesActivePolicy(active, "assigned-device", assignedKey, assignedNow, assignedNow))
            assertNull(RouteSnapshot.resolveAssignedRoute(scope, ref, active, "assigned-device", assignedKey, assignedNow, assignedNow))
        }
        // A signed reference cannot install a TCP plan on a UDP-only exit.
        // Rejection now happens before the snapshot can acquire ownership.
        val previous = configure()
        val before = RouteSnapshot.readAt(true, true, previous, 5_000).toString()
        val raw = udp.toString()
        val active = assignedPublication(raw)
        val scope = previous.copy(config = active.payload.contentHash)
        val ref = assignedReference(scope.config)
        assertTrue(ref.matchesActivePolicy(active, "assigned-device", assignedKey, assignedNow, assignedNow))
        val rejected = assertThrows(IllegalArgumentException::class.java) {
            RouteSnapshot.configure(raw, scope.config)
        }
        assertEquals("check_tcp_unavailable", rejected.message)
        assertNull(RouteSnapshot.resolveAssignedRoute(scope, ref, active, "assigned-device", assignedKey, assignedNow, assignedNow))
        assertEquals(before, RouteSnapshot.readAt(true, true, previous, 5_000).toString())
    }

    @Test fun onlyFreshMatchedCountryEvidenceIsShownForTheCurrentMeasuredPath() {
        val value = config()
        val plan = row(value).getJSONObject("profile")
        plan.getJSONArray("leaves").getJSONObject(1).put("check", JSONObject()
            .put("method", "https_exit_country").put("target", "https://country.example.invalid/")
            .put("expected_exit_class", "NON_RU"))
        plan.put("gates", JSONArray().put("b")).put("stages", JSONArray().put(JSONObject().put("leaf", "a")))
        val scope = configure(value)
        // Match RouteSnapshot.view's owner-bound revision while advancing only the observation clock.
        fun snapshot(at: Long) = JSONObject().put("desiredOn", true).put("engineActive", true)
            .put("configRevision", scope.config)
            .put("routeHealth", RouteSnapshot.readAt(true, true, scope, at).put("measurementRevision", scope.config))
        val pending = JSONObject(requireNotNull(RouteSnapshot.request(scope)))
        val skipped = JSONObject(report(pending))
        assertTrue(RouteSnapshot.update(scope, skipped.toString()))
        assertFalse(view(scope).has("verifiedExit"))

        val request = JSONObject(requireNotNull(RouteSnapshot.request(scope, force = true)))
        val proof = diagnostic()
        proof.getJSONArray("leaves").getJSONObject(1).put("outcome", "TRUE").put("code", "ok")
        val response = JSONObject(report(request, plan = proof))
        val at = response.getJSONArray("results").getJSONObject(0).getLong("sampledElapsedMs")
        assertTrue(RouteSnapshot.update(scope, response.toString()))
        val current = snapshot(at)
        val observed = current.getJSONObject("routeHealth").getJSONArray("routes").getJSONObject(0).getJSONObject("verifiedExit")
        assertEquals(setOf("class", "source", "validForMs"), observed.keys().asSequence().toSet())
        assertEquals("NON_RU", observed.getString("class"))
        assertEquals("https_exit_country", observed.getString("source"))
        assertEquals(io.syn443.recovery.RouteEvidence.DEFAULT_TTL_MS, observed.getLong("validForMs"))
        assertFalse(current.toString().contains("country.example.invalid"))

        val model = mutableStateOf(current)
        compose.setContent { MaterialTheme { RouteControls(model.value) { _, _ -> error("read-only") } } }
        val label = compose.onNodeWithTag("route-1-verified-exit")
        label.assertTextEquals("Выход: вне России · подтверждён HTTPS-проверкой · ещё 120 с")
        compose.runOnIdle { model.value = snapshot(at + 119_500) }
        label.assertTextEquals("Выход: вне России · подтверждён HTTPS-проверкой · ещё 1 с")
        compose.runOnIdle { model.value = snapshot(at + 120_001) }
        label.assertDoesNotExist()
        assertFalse(RouteSnapshot.read(true, false, scope).getJSONArray("routes").getJSONObject(0).has("verifiedExit"))
        assertFalse(RouteSnapshot.read(true, true, scope.copy(network = 8)).getJSONArray("routes").getJSONObject(0).has("verifiedExit"))
    }

    private fun scopedCheckConfig(revision: Int, method: String, exitClass: String?): JSONObject {
        val value = config()
        val plan = row(value).getJSONObject("profile").put("revision", revision)
        val check = JSONObject().put("method", method).put("target", "https://egress.example.invalid/")
        if (exitClass != null) check.put("expected_exit_class", exitClass)
        plan.getJSONArray("leaves").getJSONObject(1).put("check", check)
        plan.put("gates", JSONArray().put("b")).put("stages", JSONArray().put(JSONObject().put("leaf", "a")))
        return value
    }

    private fun completedPlan(revision: Int) = diagnostic().put("revision", revision).also {
        it.getJSONArray("leaves").getJSONObject(1).put("outcome", "TRUE").put("code", "ok")
    }

    @Test fun replacementCheckOrNetworkRequiresFreshProofBeforeShowingReadinessOrExit() {
        val countryMethod = "https_exit_country"
        data class Change(val name: String, val revision: Int = 1, val method: String = countryMethod,
                          val exitClass: String? = "NON_RU", val networkChange: Boolean = false)
        val changes = listOf(Change("revision", revision = 2), Change("method", method = "https_204", exitClass = null),
            Change("predicate", exitClass = "RU"), Change("physical network", networkChange = true))
        for (change in changes) {
            val previous = configure(scopedCheckConfig(1, countryMethod, "NON_RU"))
            val initial = JSONObject(checkNotNull(RouteSnapshot.request(previous, force = true)))
            assertTrue(RouteSnapshot.update(previous, report(initial, plan = completedPlan(1))))
            assertTrue(RouteSnapshot.read(true, true, previous).getBoolean("requiredReady"))
            assertEquals("NON_RU", view(previous).getJSONObject("verifiedExit").getString("class"))
            val outstanding = JSONObject(checkNotNull(RouteSnapshot.request(previous, force = true)))
            val late = report(outstanding, plan = completedPlan(1))

            val raw = scopedCheckConfig(change.revision, change.method, change.exitClass).toString()
            EngineConfig.validate(raw)
            val next = previous.copy(config = Policy.hash(raw), network = previous.network + if (change.networkChange) 1 else 0)
            assertNotEquals(change.name, previous, next)
            RouteSnapshot.configure(raw, next.config)
            RouteSnapshot.owner(next)
            val request = JSONObject(checkNotNull(RouteSnapshot.request(next, force = true)))
            assertFalse(change.name, RouteSnapshot.update(previous, late))
            assertFalse(change.name, RouteSnapshot.update(next, late))
            assertFalse(change.name, RouteSnapshot.read(true, true, next).getBoolean("requiredReady"))
            assertFalse(change.name, view(next).has("verifiedExit"))
            assertEquals(change.name, "UNKNOWN", view(next).getJSONObject("checkPlan").getString("outcome"))

            assertTrue(change.name, RouteSnapshot.update(next, report(request, plan = completedPlan(change.revision))))
            assertTrue(change.name, RouteSnapshot.read(true, true, next).getBoolean("requiredReady"))
            val verifiedExit = view(next).optJSONObject("verifiedExit")?.getString("class")
            assertEquals(change.name, change.exitClass, verifiedExit)
        }
    }

    @Test fun unsupportedIcmpAndUdpAreRejectedOnAConcreteTcpProxyChain() {
        val value = config()
        val outbounds = value.getJSONArray("outbounds")
        outbounds.getJSONObject(0).put("detour", "upstream")
        outbounds.put(JSONObject().put("type", "http").put("tag", "upstream")
            .put("server", "192.0.2.2").put("server_port", 443))
        val scope = configure(value)
        for (method in listOf("icmp", "udp")) {
            val candidate = JSONObject(value.toString())
            row(candidate).getJSONObject("profile").getJSONArray("leaves").getJSONObject(0)
                .getJSONObject("check").put("method", method)
            assertThrows(Exception::class.java) { EngineConfig.validate(candidate.toString()) }
        }
        val admitted = JSONObject(checkNotNull(RouteSnapshot.request(scope, force = true)))
            .getJSONArray("routes").getJSONObject(0)
        assertEquals("entry", admitted.getString("outbound"))
        assertEquals("tcp", admitted.getJSONObject("profile").getJSONArray("leaves")
            .getJSONObject(0).getJSONObject("check").getString("method"))
        assertFalse(RouteSnapshot.read(true, true, scope).getBoolean("requiredReady"))
        ipv6TargetsMustFitEveryRunnableLeaf()
    }

    private fun ipv6TargetsMustFitEveryRunnableLeaf() {
        val value = config()
        val node = value.getJSONArray("outbounds").getJSONObject(0).put("type", "socks").put("version", "4a")
        val plan = row(value).put("required", false)
        val profile = plan.getJSONObject("profile")
        val second = profile.getJSONArray("leaves").getJSONObject(1).getJSONObject("check")
        fun rejected(reason: String = "check_ipv6_unavailable") {
            val raw = value.toString()
            val assigned = assertThrows(IllegalArgumentException::class.java) { EngineConfig.validateAssigned(raw) }
            assertEquals(reason, assigned.message)
            val restored = assertThrows(IllegalArgumentException::class.java) {
                RouteSnapshot.configure(raw, Policy.hash(raw))
            }
            assertEquals(reason, restored.message)
        }
        node.put("version", "5").put("network", "udp")
        rejected("check_tcp_unavailable")
        node.put("network", JSONArray().put("udp").put("tcp"))
        EngineConfig.validateAssigned(value.toString())
        node.remove("network")
        node.put("version", "4a")
        second.put("target", "[2001:db8::1]:443")
        rejected() // any with one IPv4-capable alternative
        profile.put("stages", JSONArray("""[{"quorum":{"k":1,"of":[{"leaf":"a"},{"leaf":"b"}]}}]"""))
        second.put("method", "ssh_banner").put("target", "[::ffff:192.0.2.1]:22")
        rejected()
        plan.put("required", true)
        profile.put("gates", JSONArray().put("b")).put("stages", JSONArray("""[{"leaf":"a"}]"""))
        second.put("method", "tls").put("target", "https://[2001:db8::1]/")
        rejected()
        second.put("method", "https_exit_ip").put("expected_ip", "2001:db8::2")
            .put("target", "https://a.example.invalid:443/ip:6?q=2001:db8::1")
        EngineConfig.validateAssigned(value.toString())
        second.put("target", "https://[2001:db8::1]/")
        node.put("version", "5")
        EngineConfig.validateAssigned(value.toString())
    }

    @Test fun requiredStatusCannotActivateOrRestoreWorkingWithoutApplicationProof() {
        val proof = JSONObject().put("method", "https_204").put("target", "https://proof.example.invalid/")
        for (code in listOf(200, 302)) for (named in listOf(false, true)) {
            val status = JSONObject().put("method", "https_status").put("target", "https://service.example.invalid/")
                .put("http_method", "GET").put("expected_status", code)
            for ((required, strong) in listOf(true to false, false to false, true to true)) {
                val value = config()
                val route = row(value).put("required", required)
                if (named) {
                    val profile = route.getJSONObject("profile")
                    val leaves = profile.getJSONArray("leaves")
                    leaves.getJSONObject(0).put("check", status)
                    leaves.getJSONObject(1).put("check", proof)
                    if (strong) profile.put("stages", JSONArray("""[{"all":[{"leaf":"a"},{"leaf":"b"}]}]"""))
                } else {
                    value.getJSONArray("outbounds").put(0, JSONObject().put("type", "direct").put("tag", "entry"))
                    route.remove("profile")
                    route.put("checks", JSONArray().put(status).also { if (strong) it.put(proof) })
                }
                val allowed = !required || strong
                val raw = value.toString()
                if (allowed) EngineConfig.validateAssigned(raw) else {
                    assertThrows(IllegalArgumentException::class.java) { EngineConfig.validate(raw) }
                    assertThrows(IllegalArgumentException::class.java) { EngineConfig.validateAssigned(raw) }
                }

                // A pre-upgrade snapshot can still receive a positive native diagnostic.
                val scope = RouteScope(1, 2, 3, "restored-static", Policy.hash(raw))
                RouteSnapshot.configure(raw, scope.config)
                RouteSnapshot.owner(scope)
                val request = JSONObject(checkNotNull(RouteSnapshot.request(scope, force = true)))
                val result = JSONObject(report(request, plan = if (strong) completedPlan(1) else diagnostic()))
                if (!named) result.getJSONArray("results").getJSONObject(0).remove("checkPlan")
                assertTrue(RouteSnapshot.update(scope, result.toString()))
                val snapshot = RouteSnapshot.read(true, true, scope)
                val entry = snapshot.getJSONArray("routes").getJSONObject(0)
                assertEquals(if (allowed) "working" else "incomplete", entry.getString("state"))
                assertEquals(allowed, snapshot.getBoolean("requiredReady"))
                assertEquals(if (allowed) RouteActivation.READY else RouteActivation.WAIT, RouteSnapshot.activation(scope))
                if (named) assertEquals(if (allowed) "TRUE" else "UNKNOWN", entry.getJSONObject("checkPlan").getString("outcome"))
                if (!allowed) {
                    assertEquals("probe_unavailable", entry.getString("reason"))
                    assertEquals(0, entry.getJSONArray("measuredPath").length())
                    assertTrue(entry.isNull("latencyMs"))
                }
            }
        }
    }

    @Test fun countrySuccessCannotValidateAReportWithAnUnmetRequiredStage() {
        val value = config()
        val profile = row(value).getJSONObject("profile")
        profile.getJSONArray("leaves").getJSONObject(1).put("check", JSONObject()
            .put("method", "https_exit_country").put("target", "https://country.example.invalid/")
            .put("expected_exit_class", "NON_RU"))
        profile.put("gates", JSONArray().put("b")).put("stages", JSONArray().put(JSONObject().put("leaf", "a")))
        val scope = configure(value)
        val contradictory = completedPlan(1)
        contradictory.getJSONArray("leaves").getJSONObject(0).put("outcome", "FALSE").put("code", "dial_failed")
        for (invalid in listOf(contradictory, completedPlan(2), null)) {
            val request = JSONObject(requireNotNull(RouteSnapshot.request(scope, force = true)))
            val response = JSONObject(report(request, plan = invalid ?: completedPlan(1)))
            if (invalid == null) response.getJSONArray("results").getJSONObject(0).remove("checkPlan")
            assertTrue(RouteSnapshot.update(scope, response.toString()))
            val view = view(scope)
            assertEquals("UNKNOWN", view.getJSONObject("checkPlan").getString("outcome"))
            assertEquals("incomplete", view.getString("state"))
            assertEquals("probe_unavailable", view.getString("reason"))
            assertEquals(0, view.getJSONArray("measuredPath").length())
            assertTrue(view.isNull("latencyMs"))
            assertFalse(view.has("verifiedExit"))
            assertFalse(RouteSnapshot.read(true, true, scope).getBoolean("requiredReady"))
        }

        val next = JSONObject(requireNotNull(RouteSnapshot.request(scope, force = true)))
        assertTrue(RouteSnapshot.update(scope, report(next, plan = completedPlan(1))))
        assertEquals("TRUE", view(scope).getJSONObject("checkPlan").getString("outcome"))
        assertEquals("NON_RU", view(scope).getJSONObject("verifiedExit").getString("class"))
        assertTrue(RouteSnapshot.read(true, true, scope).getBoolean("requiredReady"))
    }

    @Test fun canceledBatchClearsEarlierSuccessfulLeafOutcomes() {
        val scope = configure()
        val first = JSONObject(checkNotNull(RouteSnapshot.request(scope)))
        assertTrue(RouteSnapshot.update(scope, report(first)))
        assertEquals("TRUE", view(scope).getJSONObject("checkPlan").getString("outcome"))
        val retry = JSONObject(checkNotNull(RouteSnapshot.request(scope, force = true)))
        val terminal = JSONObject(report(retry)).put("results", JSONArray())
        assertTrue(RouteSnapshot.update(scope, terminal.toString()))
        val row = view(scope)
        assertEquals("incomplete", row.getString("state"))
        val plan = row.getJSONObject("checkPlan")
        assertEquals("UNKNOWN", plan.getString("outcome"))
        assertTrue((0 until plan.getJSONArray("leaves").length()).none {
            plan.getJSONArray("leaves").getJSONObject(it).getString("outcome") == "TRUE"
        })
        assertFalse(RouteSnapshot.read(true, true, scope).getBoolean("requiredReady"))
    }
    @Test fun ordinaryRequestOwnsWholeProfileAndNeverFlattensOrBorrowsMutatedInput() {
        val config=config();val scope=configure(config)
        row(config).getJSONObject("profile").put("revision",2)
        val request=JSONObject(checkNotNull(RouteSnapshot.request(scope,force=true)))
        val plan=request.getJSONArray("routes").getJSONObject(0)
        assertTrue(plan.has("profile"));assertFalse(plan.has("checks"))
        assertEquals(1,plan.getJSONObject("profile").getInt("revision"))
        assertEquals("any",plan.getJSONObject("profile").getJSONArray("stages").getJSONObject(0).keys().next())
        assertTrue(request.toString().toByteArray().size<=32768)
        assertTrue(RouteSnapshot.accepts("route-1"))
        assertTrue(row(JSONObject(EngineConfig.render(config.toString(),File("/synthetic/composition")))).has("profile"))
    }
    @Test fun originalDuplicateNumericNullAndMixedProfileFieldsFailBeforeActivation() {
        val raw=config().toString()
        for(invalid in listOf(raw.replace("\"revision\":1","\"revision\":1.0"),
            raw.replace("\"schemaVersion\":2","\"schemaVersion\":2e0"),
            raw.replace("\"revision\":1","\"revision\":1,\"\\u0072evision\":1"),
            raw.replace("\"profile\":","\"checks\":[],\"profile\":"),
            raw.replace("\"profile\":","\"Profile\":"),
            config().also {row(it).put("profile",JSONObject.NULL)}.toString(),raw.dropLast(1)+",\"unrelated\":tru}")) {
            assertThrows(Exception::class.java) {EngineConfig.validate(invalid)}
        }
        assertThrows(Exception::class.java) {EngineConfig.validate(raw.replace("\"route_checks\":[","\"route_checks\":["+" ".repeat(24001)))}
        for(value in listOf<Any>(JSONObject.NULL,1,"true")) assertThrows(Exception::class.java) {EngineConfig.validate(config().also {row(it).put("required",value)}.toString())}
        assertThrows(Exception::class.java) {EngineConfig.validate(config().also {row(it).remove("required")}.toString())}
        for(value in listOf<Any>(JSONObject.NULL,1,"")) assertThrows(Exception::class.java) {EngineConfig.validate(config().also {row(it).put("outbound",value)}.toString())}
        assertThrows(Exception::class.java) {EngineConfig.validate(raw.replace("\"required\":true","\"required\":true,\"\\u0072equired\":true"))}
    }
    @Test fun concretePathIncludesTerminalDirectButRejectsVariableOverlayCycleAndFailover() {
        val valid=config();valid.getJSONArray("outbounds").put(JSONObject().put("type","direct").put("tag","physical"))
        valid.getJSONArray("outbounds").getJSONObject(0).put("detour","physical")
        EngineConfig.validate(valid.toString())
        val direct=config();direct.put("outbounds",JSONArray().put(JSONObject().put("type","direct").put("tag","entry")))
        EngineConfig.validate(direct.toString())
        for(kind in listOf("selector","urltest","netbird","syn443-adaptive")) {
            val changed=JSONObject(valid.toString());changed.getJSONArray("outbounds").getJSONObject(1).put("type",kind)
            assertThrows(Exception::class.java) {EngineConfig.validate(changed.toString())}
        }
        val cycle=JSONObject(valid.toString());cycle.getJSONArray("outbounds").getJSONObject(1).put("detour","entry")
        assertThrows(Exception::class.java) {EngineConfig.validate(cycle.toString())}
        for(value in listOf(JSONObject.NULL,JSONObject())) assertThrows(Exception::class.java) {EngineConfig.validate(config().put("route_failover",value).toString())}
        val long=config();var current=long.getJSONArray("outbounds").getJSONObject(0)
        repeat(4) {i->current.put("detour","extra-$i");val next=JSONObject().put("type","http").put("tag","extra-$i").put("server","192.0.2.1").put("server_port",443);long.getJSONArray("outbounds").put(next);current=next}
        assertThrows(Exception::class.java) {EngineConfig.validate(long.toString())}
    }
    @Test fun adaptiveCountryMustBeUnconditionalMatchingGateAndWholeProfileReachesNativeRender() {
        val config=JSONObject(ManagedAdaptiveRoutesFairnessTest().config(choices=1,groupCount=1))
        val wire=config.getJSONObject("adaptive_routes")
        val graph=JSONObject(String(Base64.getUrlDecoder().decode(wire.getString("graphB64")),Charsets.UTF_8))
        graph.getJSONArray("groups").getJSONObject(0).put("intent","RU")
        graph.getJSONArray("hops").getJSONObject(0).put("exitClass","RU")
        wire.put("graphB64",Base64.getUrlEncoder().withoutPadding().encodeToString(Canonical.encode(Json.parseToJsonElement(graph.toString())).toByteArray()))
        val country=JSONObject("""{"schemaVersion":2,"id":"country","revision":1,"deadlineMs":12000,"leaves":[{"id":"country","check":{"method":"https_exit_country","target":"https://country.example.invalid/","expected_exit_class":"RU"}}],"gates":["country"],"stages":[]}""")
        val route=row(config);route.remove("checks");route.put("profile",country)
        EngineConfig.validate(config.toString())
        val rendered=JSONObject(EngineConfig.render(config.toString(),File("/synthetic/composition")))
        assertTrue(row(rendered).has("profile"));assertFalse(row(rendered).has("checks"))
        val wrong=JSONObject(config.toString());row(wrong).getJSONObject("profile").getJSONArray("leaves").getJSONObject(0).getJSONObject("check").put("expected_exit_class","NON_RU")
        assertThrows(Exception::class.java) {EngineConfig.validate(wrong.toString())}
        val missing=JSONObject(config.toString());row(missing).put("profile",profile())
        assertThrows(Exception::class.java) {EngineConfig.validate(missing.toString())}
    }
    @Test fun leafProjectionIsOwnedRedactedAndScopeBoundWithoutGrantingReadiness() {
        val scope=configure();val request=JSONObject(checkNotNull(RouteSnapshot.request(scope,force=true)))
        assertEquals("UNKNOWN",view(scope).getJSONObject("checkPlan").getString("outcome"))
        assertFalse(RouteSnapshot.read(true,true,scope).getBoolean("requiredReady"))
        val plan=diagnostic();val raw=report(request,plan=plan)
        assertFalse(RouteSnapshot.update(scope.copy(network=scope.network+1),raw))
        assertTrue(RouteSnapshot.update(scope,raw));plan.put("outcome","FALSE")
        val result=view(scope);assertEquals("TRUE",result.getJSONObject("checkPlan").getString("outcome"))
        assertFalse(result.toString().contains("example.invalid"));assertFalse(result.toString().contains("192.0.2"))
        result.getJSONObject("checkPlan").put("outcome","FALSE")
        assertEquals("TRUE",view(scope).getJSONObject("checkPlan").getString("outcome"))
        RouteSnapshot.owner(scope.copy(engine="next-synthetic-owner"))
        assertEquals("UNKNOWN",view(scope.copy(engine="next-synthetic-owner")).getJSONObject("checkPlan").getString("outcome"))
    }
    @Test fun unknownCancelledAndForeignDiagnosticNeverBecomeFailedProxyOrWorkingRoute() {
        val scope=configure();val request=JSONObject(checkNotNull(RouteSnapshot.request(scope,force=true)))
        assertTrue(RouteSnapshot.update(scope,report(request,ok=false,plan=diagnostic())))
        assertEquals("incomplete",view(scope).getString("state"))
        assertEquals("UNKNOWN",view(scope).getJSONObject("checkPlan").getString("outcome"))
        assertFalse(RouteSnapshot.read(true,true,scope).getBoolean("requiredReady"))
        val next=JSONObject(checkNotNull(RouteSnapshot.request(scope,force=true)))
        val foreign=diagnostic().put("target","https://private.example.invalid/")
        assertTrue(RouteSnapshot.update(scope,report(next,ok=false,plan=foreign)))
        assertEquals("UNKNOWN",view(scope).getJSONObject("checkPlan").getString("outcome"))
        assertFalse(view(scope).toString().contains("private.example"))
        val valid=JSONObject(checkNotNull(RouteSnapshot.request(scope,force=true)))
        assertTrue(RouteSnapshot.update(scope,report(valid,ok=false,plan=diagnostic("UNKNOWN"))))
        assertEquals("cancelled",view(scope).getJSONObject("checkPlan").getJSONArray("leaves").getJSONObject(0).getString("code"))
        assertFalse(RouteSnapshot.read(true,true,scope).getBoolean("requiredReady"))
    }
    @Test fun legacyArraysRemainCompatibleWhenNewEnrollmentsAdvertiseNamedChecks() {
        assertTrue(Policy.ROUTE_CHECK_PLAN in Policy.capabilities)
        assertTrue(Policy.ROUTE_CHECK_PLAN in IdentityOperation.supportedCapabilities)
        assertFalse(Policy.ROUTE_CHECK_PLAN in IdentityOperation.requiredCapabilities)
        val config=config();val row=row(config);row.remove("profile")
        val checks=JSONArray().put(JSONObject().put("method","tcp").put("target","a.example.invalid:443"))
        row.put("checks",checks)
        val scope=configure(config);val native=JSONObject(checkNotNull(RouteSnapshot.request(scope,force=true))).getJSONArray("routes").getJSONObject(0)
        assertEquals(checks.toString(),native.getJSONArray("checks").toString());assertFalse(native.has("profile"))
        assertFalse(JSONObject(EngineConfig.render(config.toString(),File("/synthetic/composition"))).has("route_checks"))
        // Existing unmanaged APP validation had no262KiB whole-engine cap.
        config.getJSONArray("outbounds").getJSONObject(0).put("password","synthetic-padding".repeat(20000))
        assertTrue(config.toString().toByteArray().size>262144)
        EngineConfig.validate(config.toString())
        RouteSnapshot.configure(config.toString(),Policy.hash(config.toString()))
        assertFalse(JSONObject(EngineConfig.render(config.toString(),File("/synthetic/composition"))).has("route_checks"))
    }
    @Test fun readOnlyPlanLabelsAreFiniteAndRecompositionDoesNotDispatch() {
        val scope=configure();val model=mutableStateOf(JSONObject().put("routeHealth",RouteSnapshot.read(true,true,scope)))
        val commands=mutableListOf<String>()
        compose.setContent {MaterialTheme {RouteControls(model.value) {command,_->commands+=command}}}
        compose.onNodeWithTag("route-1-check-plan").assertTextEquals("План проверки connectivity: результат не определён")
        compose.onNodeWithTag("route-1-check-leaf-1").assertTextEquals("1/2 a: проверка не выполнялась")
        for(outcome in listOf("TRUE","FALSE","UNKNOWN","SKIPPED","https://private.example.invalid/")) {
            assertFalse(checkPlanOutcomeLabel(outcome).contains("private"))
            compose.runOnIdle {model.value=JSONObject(model.value.toString())}
        }
        compose.waitForIdle();assertTrue(commands.isEmpty())
    }
    @Test fun currentRuleExplanationKeepsAnyResultsSeparateAndNeverDispatchesOrSurvivesForeignScope() {
        val scope = configure()
        val initial = view(scope)
        val chain = initial.getJSONArray("chain").toString()
        val model = mutableStateOf(JSONObject().put("routeHealth", RouteSnapshot.read(true, true, scope)))
        val commands = mutableListOf<String>()
        compose.setContent { MaterialTheme { RouteControls(model.value) { command, _ -> commands += command } } }
        compose.onNodeWithTag("route-1-check-condition-1")
            .assertTextEquals("Этап 1 - хотя бы одно из (проверка 1; проверка 2)")
        compose.onNodeWithTag("route-1-check-plan").assertTextEquals("План проверки connectivity: результат не определён")
        assertFalse(RouteSnapshot.read(true, true, scope).getBoolean("requiredReady"))

        val request = JSONObject(checkNotNull(RouteSnapshot.request(scope)))
        val measured = diagnostic().apply {
            getJSONArray("leaves").getJSONObject(0).put("outcome", "FALSE").put("code", "dial_failed")
            getJSONArray("leaves").getJSONObject(1).put("outcome", "TRUE").put("code", "ok")
        }
        assertTrue(RouteSnapshot.update(scope, report(request, plan = measured)))
        compose.runOnIdle { model.value = JSONObject().put("routeHealth", RouteSnapshot.read(true, true, scope)) }
        compose.onNodeWithTag("route-1-check-plan").assertTextEquals("План проверки connectivity: условие подтверждено")
        compose.onNodeWithTag("route-1-check-leaf-1").assertTextEquals("1/2 a: условие не выполнено · Не удалось установить соединение")
        compose.onNodeWithTag("route-1-check-leaf-2").assertTextEquals("2/2 b: условие подтверждено")
        assertEquals(chain, view(scope).getJSONArray("chain").toString())
        val rules = initial.getJSONObject("checkConditions")
        rules.put("stages", JSONArray())
        assertEquals(1, view(scope).getJSONObject("checkConditions").getJSONArray("stages").length())
        assertFalse(view(scope).getJSONObject("checkConditions").toString().contains("example.invalid"))

        fun labels(raw: String, count: Int) = routeCheckRuleLabels(JSONObject(raw), count)
        assertEquals(listOf("Сначала обязательны проверки 2", "Этап 1 - проверка 1"),
            labels("""{"gates":[2],"stages":[{"leaf":1}]}""", 2))
        assertEquals(listOf("Этап 1 - не менее 2 из 3 (проверка 1; проверка 2; проверка 3)"),
            labels("""{"gates":[],"stages":[{"required":2,"of":[{"leaf":1},{"leaf":2},{"leaf":3}]}]}""", 3))
        val all = profile().apply { getJSONArray("stages").getJSONObject(0).put("all", JSONArray("""[{"leaf":"a"},{"leaf":"b"}]""")).remove("any") }
        assertEquals(listOf("Этап 1 - все из (проверка 1; проверка 2)"),
            labels(RouteCheckProfile.decode(all.toString()).conditionSummary(), 2))
        for (bad in listOf("""{"gates":[],"stages":[]}""", """{"gates":[1,1],"stages":[]}""",
            """{"gates":[1.0],"stages":[{"leaf":2}]}""", """{"gates":[],"stages":[{"leaf":"https://private.example.invalid/"}]}""",
            """{"gates":[],"stages":[{"required":3,"of":[{"leaf":1},{"leaf":2}]}]}""",
            """{"gates":[],"stages":[{"leaf":1}],"target":"private"}""")) assertTrue(labels(bad, 2).isEmpty())
        assertTrue(routeCheckRuleLabels(null, 2).isEmpty())
        assertTrue(labels("""{"gates":[1],"stages":[]}""", 5).isEmpty())
        assertTrue(labels("""{"gates":[],"stages":[],"padding":"${"x".repeat(1025)}"}""", 2).isEmpty())
        for (foreign in listOf(scope.copy(config = "foreign"), scope.copy(network = scope.network + 1))) {
            assertFalse(RouteSnapshot.read(true, true, foreign).getJSONArray("routes").getJSONObject(0).has("checkConditions"))
        }
        assertFalse(RouteSnapshot.read(false, true, scope).getJSONArray("routes").getJSONObject(0).has("checkConditions"))
        assertFalse(RouteSnapshot.read(true, false, scope).getJSONArray("routes").getJSONObject(0).has("checkConditions"))
        compose.runOnIdle { model.value = JSONObject().put("routeHealth", RouteSnapshot.read(true, true, scope.copy(network = scope.network + 1))) }
        compose.onNodeWithTag("route-1-check-conditions").assertDoesNotExist()
        compose.waitForIdle()
        assertTrue(commands.isEmpty())
    }
    @Test fun currentFailedCheckShowsOnlyItsOwnFiniteCauseAndClearsWithStaleEvidence() {
        val scope=configure()
        val pending=JSONObject(requireNotNull(RouteSnapshot.request(scope)))
        val tested=diagnostic().apply {
            getJSONArray("leaves").getJSONObject(1).put("outcome","FALSE").put("code","dial_failed")
        }
        val response=JSONObject(report(pending,plan=tested))
        val at=response.getJSONArray("results").getJSONObject(0).getLong("sampledElapsedMs")
        assertTrue(RouteSnapshot.update(scope,response.toString()))
        fun snapshot(time:Long)=JSONObject().put("routeHealth",RouteSnapshot.readAt(true,true,scope,time))
        val model=mutableStateOf(snapshot(at))
        compose.setContent { MaterialTheme { RouteControls(model.value){ _,_ -> error("Read-only screen") } } }
        val successful=compose.onNodeWithTag("route-1-check-leaf-1")
        val failed=compose.onNodeWithTag("route-1-check-leaf-2")
        successful.assertTextEquals("1/2 a: условие подтверждено")
        failed.assertTextEquals("2/2 b: условие не выполнено · Не удалось установить соединение")

        compose.runOnIdle {
            model.value=snapshot(at).apply {
                getJSONObject("routeHealth").getJSONArray("routes").getJSONObject(0).getJSONObject("checkPlan")
                    .getJSONArray("leaves").getJSONObject(1).put("code","private-unexpected value")
            }
        }
        failed.assertTextEquals("2/2 b: условие не выполнено")

        compose.runOnIdle {model.value=snapshot(at + io.syn443.recovery.RouteEvidence.DEFAULT_TTL_MS + 1)}
        failed.assertTextEquals("2/2 b: проверка не выполнялась")
    }

    @Test fun adaptiveProjectionWaitsForExactSelectedReceiptOwnsValuesAndClearsOnRebind() {
        val config=JSONObject(ManagedAdaptiveRoutesFairnessTest().config(choices=1,groupCount=1))
        row(config).remove("checks");row(config).put("profile",profile())
        val scope=configure(config)
        fun snapshot(owner:RouteScope, now:Long) = RouteSnapshot.readAt(true,true,owner,now)
        fun currentPlan()=snapshot(scope,1000).getJSONArray("routes").getJSONObject(0).getJSONObject("checkPlan")
        val controller=checkNotNull(ManagedAdaptiveRoutes.read(config.toString()))
        controller.bind(scope,NetworkMode.WIFI,1)
        val policy=JSONObject(controller.controlFrame()).getString("scope")
        val native=Policy.hash("synthetic-composition-native")
        val commands=mutableListOf<JSONObject>()
        val dispatch:(String)->Unit={commands+=JSONObject(JSONObject(it).getString("commandJson"))}
        fun status()=JSONObject().put("nativeEpoch",1).put("scope",native).put("policyScope",policy)
            .put("ready",true).put("running",false).put("request","").put("code","idle").put("group","").put("hops",JSONArray())
        controller.report(status(),1000,dispatch)
        controller.tick(1000,true,true,dispatch)
        val start=commands.single {it.getString("command")=="start"}
        val receipt=Policy.hash(start.getString("request")+"-receipt")
        val report=status().put("request",start.getString("request")).put("group",start.getString("group"))
            .put("hops",JSONArray(start.getJSONArray("hops").toString())).put("code","verified")
            .put("probeMs",20).put("elapsedMs",100).put("receipt",receipt).put("groupSelected",false).put("checkPlan",diagnostic())
        controller.report(report,1000,dispatch)
        assertEquals("commit",commands.last().getString("command"))
        assertEquals("UNKNOWN",currentPlan().getString("outcome"))
        assertFalse(snapshot(scope,1000).getBoolean("requiredReady"))
        report.getJSONObject("checkPlan").getJSONArray("leaves").getJSONObject(0).put("id","foreign")
        controller.report(JSONObject(report.toString()).put("code","selected").put("groupSelected",true).put("receipt",Policy.hash("wrong")),1000,dispatch)
        assertEquals("UNKNOWN",currentPlan().getString("outcome"))
        controller.report(report.put("code","selected").put("groupSelected",true),1000,dispatch)
        assertEquals("TRUE",currentPlan().getString("outcome"))
        assertEquals("a",currentPlan().getJSONArray("leaves").getJSONObject(0).getString("id"))
        assertTrue(snapshot(scope,1000).getBoolean("requiredReady"))
        val tag = row(config).getString("outbound")
        val hops = start.getJSONArray("hops").let { list -> (0 until list.length()).map(list::getString) }
        val unmet = diagnostic("UNKNOWN").put("outcome", "TRUE")
        for (invalid in listOf(null, diagnostic().put("revision", 2), diagnostic("UNKNOWN"), unmet)) {
            RouteSnapshot.adaptive(scope, tag, true, "ok", 20L, hops, invalid, receipt, measuredAt = 1000L)
            val result = snapshot(scope, 1000)
            val route = result.getJSONArray("routes").getJSONObject(0)
            assertFalse(result.getBoolean("requiredReady"))
            assertEquals("incomplete", route.getString("state"))
            assertEquals("probe_unavailable", route.getString("reason"))
            assertEquals("UNKNOWN", route.getJSONObject("checkPlan").getString("outcome"))
            assertTrue(route.isNull("latencyMs"))
            assertEquals(0, route.getJSONArray("measuredPath").length())
            RouteSnapshot.adaptive(scope, tag, true, "ok", 20L, hops, diagnostic(), receipt, measuredAt = 1000L)
            assertTrue(snapshot(scope,1000).getBoolean("requiredReady"))
        }
        val next=scope.copy(network=scope.network+1)
        RouteSnapshot.owner(next);controller.bind(next,NetworkMode.WIFI,2)
        controller.report(report,1001,dispatch)
        assertEquals("UNKNOWN",snapshot(next,1001).getJSONArray("routes").getJSONObject(0).getJSONObject("checkPlan").getString("outcome"))
        assertFalse(snapshot(next,1001).getBoolean("requiredReady"))
    }
}
