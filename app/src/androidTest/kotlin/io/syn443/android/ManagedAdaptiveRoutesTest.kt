package io.syn443.android

import io.syn443.android.vpn.AdaptiveHandoff
import io.syn443.android.vpn.EngineConfig
import io.syn443.android.vpn.ManagedAdaptiveRoutes
import io.syn443.android.vpn.AdaptivePolicyBinding
import io.syn443.android.vpn.OverlayHandoff
import io.syn443.android.vpn.PhysicalPathToken
import io.syn443.android.vpn.RouteSnapshot
import io.syn443.android.vpn.adaptiveNetworkMode
import io.syn443.android.vpn.allowOptionalRouteProbe
import io.syn443.decision.Decision
import io.syn443.decision.NetworkMode
import io.syn443.policy.HomeWiFiProof
import io.syn443.policy.Policy
import io.syn443.recovery.RouteScope
import io.syn443.recovery.PhysicalTransport
import java.io.Closeable
import java.util.Base64
import kotlinx.serialization.json.*
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

/** Synthetic native-owner reports exercise the actual coordinator. No SDK,
 * network, radio, persisted configuration or physical owner retirement occurs. */
class ManagedAdaptiveRoutesTest {
    private fun canonical(value: JsonElement): String = when (value) {
        is JsonObject -> value.toSortedMap().entries.joinToString(",", "{", "}") { (key, child) -> JsonPrimitive(key).toString() + ":" + canonical(child) }
        is JsonArray -> value.joinToString(",", "[", "]", transform = ::canonical)
        else -> value.toString()
    }
    private fun canonical(value: JSONObject) = canonical(Json.parseToJsonElement(value.toString()))
    private fun b64(raw: String) = Base64.getUrlEncoder().withoutPadding().encodeToString(raw.toByteArray())
    private fun config(groupCount: Int = 1, choices: Int = 2): String {
        val ids = (0 until choices).map { "hop-%02d".format(it) }
        val modes = JSONArray(NetworkMode.policyModes.map { it.name })
        val catalogue = JSONObject()
        val hops = JSONArray()
        for ((i, id) in ids.withIndex()) {
            catalogue.put(id, JSONObject().put("server", "192.0.2.1").put("server_port", 2000 + i).put("tag", id).put("type", "http"))
            hops.put(JSONObject().put("id", id).put("entryModes", modes).put("exitClass", "INTERNAL").put("features", JSONArray().put("TCP").put("IPV4")))
        }
        val groups = JSONArray(); val tags = JSONObject(); val outbounds = JSONArray(); val checks = JSONArray()
        repeat(groupCount) { i ->
            val group = "group-%02d".format(i); val tag = "managed-%02d".format(i)
            groups.put(JSONObject().put("id", group).put("intent", "INTERNAL").put("features", JSONArray().put("TCP").put("IPV4")).put("templates", JSONArray().put("one")))
            tags.put(group, tag)
            outbounds.put(JSONObject().put("type", "syn443-adaptive").put("tag", tag).put("group", group))
            checks.put(JSONObject().put("outbound", tag).put("required", true).put("checks", JSONArray().put(JSONObject().put("method", "tcp").put("target", "192.0.2.7:22"))))
        }
        val graph = JSONObject().put("schemaVersion", 1).put("hops", hops).put("edges", JSONArray()).put("groups", groups)
            .put("templates", JSONArray().put(JSONObject().put("id", "one").put("slots", JSONArray().put(JSONArray(ids)))))
        val wire = JSONObject().put("schemaVersion", 1).put("graphB64", b64(canonical(graph))).put("catalogueB64", b64(canonical(catalogue))).put("groups", tags)
        return JSONObject().put("outbounds", outbounds).put("route", JSONObject().put("final", "managed-%02d".format(groupCount - 1)))
            .put("route_checks", checks).put("adaptive_routes", wire).toString()
    }


    private fun competingExitConfig(shared: Boolean, mixed: Boolean = false): String {
        val config = JSONObject(config(choices = if (shared) 2 else 3))
        val wire = config.getJSONObject("adaptive_routes")
        val graph = JSONObject(String(Base64.getUrlDecoder().decode(wire.getString("graphB64")), Charsets.UTF_8))
        val single = if (shared) "hop-01" else "hop-02"
        val direct = JSONObject().put("id", "one").put("slots", JSONArray().put(JSONArray().put(single)))
        if (mixed) {
            val catalogue = JSONObject(String(Base64.getUrlDecoder().decode(wire.getString("catalogueB64")), Charsets.UTF_8))
            catalogue.getJSONObject("hop-00").put("type", "socks").put("version", "5")
            wire.put("catalogueB64", b64(canonical(catalogue)))
        }
        val chain = JSONObject().put("id", "two").put("slots",
            JSONArray().put(JSONArray().put("hop-00")).put(JSONArray().put("hop-01")))
        val edge = JSONObject().put("from", "hop-00").put("to", "hop-01")
            .put("features", JSONArray().put("TCP").put("IPV4"))
        graph.put("edges", JSONArray().put(edge)).put("templates", JSONArray().put(direct).put(chain))
        graph.getJSONArray("groups").getJSONObject(0).put("templates", JSONArray().put("one").put("two"))
        wire.put("graphB64", b64(canonical(graph)))
        return config.toString()
    }

    private fun sharedIngressConfig(groupCount:Int=1):String {
        val config=JSONObject(config(groupCount=groupCount,choices=5))
        val wire=config.getJSONObject("adaptive_routes")
        val graph=JSONObject(String(Base64.getUrlDecoder().decode(wire.getString("graphB64")),Charsets.UTF_8))
        val features=JSONArray().put("TCP").put("IPV4")
        fun edge(from:String,to:String)=JSONObject().put("from",from).put("to",to).put("features",features)
        val a=JSONObject().put("id","a").put("slots",JSONArray().put(JSONArray().put("hop-00"))
            .put(JSONArray().put("hop-01").put("hop-02")))
        val b=JSONObject().put("id","b").put("slots",JSONArray().put(JSONArray().put("hop-03"))
            .put(JSONArray().put("hop-04")))
        graph.put("edges",JSONArray().put(edge("hop-00","hop-01")).put(edge("hop-00","hop-02")).put(edge("hop-03","hop-04")))
            .put("templates",JSONArray().put(a).put(b))
        repeat(groupCount) {graph.getJSONArray("groups").getJSONObject(it).put("templates",JSONArray().put("a").put("b"))}
        wire.put("graphB64",b64(canonical(graph)))
        return config.toString()
    }

    private fun ingressWitness():JSONObject=JSONObject().put("schemaVersion",1).put("hopIndex",0).put("kind","tcp_refused")
    private fun ingressFailure(h:Harness,probe:JSONObject,completed:Long,selected:Boolean=false):JSONObject =
        h.result(probe,"check_failed",selected=selected).put("checkCode","dial_failed")
            .put("checkCompletedBootMs",completed).put("ingressFailure",ingressWitness())

    @Test fun actualIngressFailureProjectionRequiresLocalOptInAndNeverRenewsItsDeadline() {
        Harness(sharedIngressConfig()).use { h ->
            h.ready(); h.selected(checkNotNull(h.tick(1000)),1000)
            val recheck=checkNotNull(h.tick(61000))
            h.report(ingressFailure(h,recheck,61000,selected=true),61000)
            val commands=h.commands.size
            assertFalse(h.view().toString().contains("ingressDependency"))
            val local=h.view(includeIngressDependencies=true).getJSONArray("routes").getJSONObject(0)
                .getJSONObject("ingressDependency")
            assertEquals(setOf("reason","retryInMs"),local.keys().asSequence().toSet())
            assertEquals("ingress_tcp_refused",local.getString("reason"))
            assertEquals(30000,local.getInt("retryInMs"))
            h.report(h.status(),70000)
            val later=h.view(includeIngressDependencies=true).getJSONArray("routes").getJSONObject(0)
            assertEquals(21000,later.getJSONObject("ingressDependency").getInt("retryInMs"))
            assertFalse(local.toString().contains("hop-"))
            assertEquals(commands,h.commands.size)
            assertTrue(h.historicalFailures.isEmpty())
            h.report(h.status(),91000)
            assertFalse(h.view(includeIngressDependencies=true).toString().contains("ingressDependency"))
        }
    }

    @Test fun genericMalformedOrExpiredFailureCannotPublishAnIngressDependency() {
        val mutations=listOf<(JSONObject)->Unit>(
            { it.remove("ingressFailure") },
            { it.getJSONObject("ingressFailure").put("hopIndex",1) },
            { it.getJSONObject("ingressFailure").put("target","synthetic-private-value") },
            { it.put("checkCode","tls_failed") },
            { it.put("checkCompletedBootMs",31000) },
        )
        for(mutate in mutations) Harness(sharedIngressConfig()).use { h ->
            h.ready();h.selected(checkNotNull(h.tick(1000)),1000)
            val recheck=checkNotNull(h.tick(61000))
            h.report(ingressFailure(h,recheck,61000,selected=true).also(mutate),61000)
            assertFalse(h.view(includeIngressDependencies=true).toString().contains("ingressDependency"))
        }
    }

    @Test fun rootRefusalDefersSharedIngressWithoutPenalizingItsExitsOrCurrentFlows() {
        Harness(sharedIngressConfig()).use {h->
            h.ready();val first=checkNotNull(h.tick(1_000));h.selected(first,1_000)
            assertEquals(listOf("hop-00","hop-01"),hopsOf(first))
            val current=checkNotNull(h.tick(61_000))
            h.report(ingressFailure(h,current,61_000,selected=true),61_000)
            assertTrue(h.historicalFailures.isEmpty())
            // No sibling I/O is dispatched; the existing native selection was
            // not withdrawn and only its independent B replacement can commit.
            assertNull(h.tick(66_000))
            val replacement=checkNotNull(h.tick(67_000))
            assertEquals(listOf("hop-03","hop-04"),hopsOf(replacement))
            h.selected(replacement,67_000)
            assertEquals(replacement.getJSONArray("hops").toString(),h.view().getJSONArray("routes").getJSONObject(0).getJSONArray("measuredPath").toString())
            assertTrue(h.historicalFailures.isEmpty())
            assertEquals(3,h.starts().size)
        }
        Harness(sharedIngressConfig()).use {h->
            h.ready();h.selected(checkNotNull(h.tick(1_000)),1_000)
            val current=checkNotNull(h.tick(61_000))
            h.report(h.result(current,"check_failed",selected=true).put("checkCode","dial_failed")
                .put("checkCompletedBootMs",61_000L),61_000)
            val sibling=checkNotNull(h.tick(66_000))
            assertEquals(listOf("hop-00","hop-02"),hopsOf(sibling))
            h.report(ingressFailure(h,sibling,66_000,selected=true),66_000)
            val replacement=checkNotNull(h.tick(71_000))
            assertEquals(listOf("hop-03","hop-04"),hopsOf(replacement))
            h.selected(replacement,71_000)
            assertTrue(h.historicalFailures.isEmpty())
        }
    }

    @Test fun sharedRootFailureRecoversAnotherSelectedGroupDespiteForcedCurrentPreference() {
        Harness(sharedIngressConfig(groupCount=2)).use {h->
            h.ready()
            val other=checkNotNull(h.tick(1_000));assertEquals("group-01",other.getString("group"));h.selected(other,1_000)
            val origin=checkNotNull(h.tick(6_000));assertEquals("group-00",origin.getString("group"));h.selected(origin,6_000)
            assertTrue(h.controller.requestGroupCheck(h.scope,"managed-00"))
            val recheck=checkNotNull(h.tick(11_000));assertEquals("group-00",recheck.getString("group"))
            h.report(ingressFailure(h,recheck,11_000,selected=true),11_000)
            // A subsequent force must not keep choosing the selected A path or
            // park the entire other group until A's 41-second retry boundary.
            h.controller.force()
            var replacement:JSONObject?=null
            var measuredAt=0L
            for(now in 16_000L..20_000L step 1_000L) {
                val next=h.tick(now)
                if(next!=null) {replacement=next;measuredAt=now;break}
            }
            val found=checkNotNull(replacement)
            assertEquals("group-01",found.getString("group"))
            assertEquals(listOf("hop-03","hop-04"),hopsOf(found))
            h.selected(found,measuredAt)
            val rows=h.view().getJSONArray("routes")
            val row=(0 until rows.length()).map {rows.getJSONObject(it)}.single {it.getString("label")=="managed-01"}
            assertEquals(found.getJSONArray("hops").toString(),row.getJSONArray("measuredPath").toString())
            assertTrue(h.historicalFailures.isEmpty())
            assertTrue(h.commands.none {it.optString("command")=="cancel"})
            assertEquals(4,h.starts().size)
        }
    }

    @Test fun sharedDnsFailureAcrossActiveGroupsDoesNotPoisonIndependentPathsAfterResolverRecovers() {
        val engine=JSONObject(config(groupCount=2,choices=2))
        val checks=engine.getJSONArray("route_checks")
        repeat(checks.length()) {index->
            checks.getJSONObject(index).getJSONArray("checks").getJSONObject(0).put("target","common-target.example.invalid:22")
        }
        for(cause in listOf("dns_timeout","dns_not_found","dns_failed")) Harness(engine.toString()).use {h->
            h.ready()
            val second=checkNotNull(h.tick(1_000));assertEquals("group-01",second.getString("group"));h.selected(second,1_000)
            val first=checkNotNull(h.tick(6_000));assertEquals("group-00",first.getString("group"));h.selected(first,6_000)
            fun row(group:String):JSONObject {
                val rows=h.view(includeIngressDependencies=true).getJSONArray("routes")
                return (0 until rows.length()).map {rows.getJSONObject(it)}.single {it.getString("label")==group.replace("group-","managed-")}
            }
            val selected=mutableMapOf("group-00" to hopsOf(first),"group-01" to hopsOf(second))
            fun failAndRecover(group:String,other:String,now:Long) {
                assertTrue(h.controller.requestGroupCheck(h.scope,group.replace("group-","managed-")))
                val probe=checkNotNull(h.tick(now,false,false))
                assertEquals(group,probe.getString("group"));assertEquals(selected[group],hopsOf(probe))
                val failed=h.result(probe,"check_failed",selected=true).put("checkCode","dial_failed")
                    .put("checkCompletedBootMs",now).put("checkCause",cause)
                // Private text, non-DNS causes and a conflicting ingress
                // attribution cannot consume this pending exact check.
                val before=h.commands.size
                for(invalid in listOf(
                    JSONObject(failed.toString()).put("checkCause","dns_timeout private-resolver"),
                    JSONObject(failed.toString()).put("checkCause","connection_refused"),
                    JSONObject(failed.toString()).put("ingressFailure",ingressWitness()),
                    JSONObject(failed.toString()).put("checkCompletedBootMs",now-1),
                    JSONObject(failed.toString()).put("group","foreign-group"),
                )) h.report(invalid,now)
                assertEquals(before,h.commands.size)
                assertFalse(row(group).has("cause"))
                h.report(failed,now)
                val unavailable=row(group)
                assertEquals("failed",unavailable.getString("state"))
                assertEquals("dial_failed",unavailable.getString("reason"))
                assertEquals(cause,unavailable.getString("cause"))
                assertFalse(unavailable.has("ingressDependency"))
                assertFalse(h.view().toString().contains("common-target.example.invalid"))
                assertTrue(h.historicalFailures.isEmpty())
                assertEquals("working",row(other).getString("state"))
                assertEquals(selected[other],hopsOf(JSONObject().put("hops",row(other).getJSONArray("measuredPath"))))

                // A subsequently verified alternative may restore service
                // after DNS has recovered, even if its latency is worse.
                // Its ACK cannot retroactively blame the failed route.
                val replacement=checkNotNull(h.tick(now+5_000,false,false))
                assertEquals(group,replacement.getString("group"))
                assertNotEquals(selected[group],hopsOf(replacement))
                h.selected(replacement,now+5_000,500)
                selected[group]=hopsOf(replacement)
                assertEquals("working",row(group).getString("state"))
                assertFalse(row(group).has("cause"))
                assertTrue(h.historicalFailures.isEmpty())
                assertEquals("working",row(other).getString("state"))
            }
            failAndRecover("group-00","group-01",11_000)
            failAndRecover("group-01","group-00",21_000)
            assertTrue(h.view().getBoolean("requiredReady"))
            assertEquals(6,h.starts().size)
            assertTrue(h.historicalFailures.isEmpty())
        }
    }

    @Test fun expiredIngressFenceCannotAuthorizeFirstReplacementCommit() {
        Harness(sharedIngressConfig()).use {h->
            h.ready();h.selected(checkNotNull(h.tick(1_000)),1_000)
            val current=checkNotNull(h.tick(61_000))
            h.report(ingressFailure(h,current,61_000,selected=true),61_000)
            assertNull(h.tick(66_000))
            val replacement=checkNotNull(h.tick(67_000))
            assertEquals(listOf("hop-03","hop-04"),hopsOf(replacement))
            // The independent payload was measured, but its delayed report
            // cannot borrow A's already expired dependency authority.
            assertEquals("discard",h.measured(replacement,91_000,500).getString("command"))
            h.report(h.result(replacement,"discarded",selected=true),91_001)
            assertEquals(1,h.commands.count {it.optString("command")=="commit"})
            assertEquals(listOf("hop-00","hop-01"),hopsOf(checkNotNull(h.tick(92_001))))
            assertTrue(h.historicalFailures.isEmpty())
        }
    }

    @Test fun expiredIngressFenceStopsCommitRetriesButAcceptsPriorSelectedAck() {
        Harness(sharedIngressConfig()).use {h->
            h.ready();h.selected(checkNotNull(h.tick(1_000)),1_000)
            val current=checkNotNull(h.tick(61_000))
            h.report(ingressFailure(h,current,61_000,selected=true),61_000)
            assertNull(h.tick(66_000))
            // Keep the first commit within native's 15-second proof window.
            val replacement=checkNotNull(h.tick(80_000))
            assertEquals("commit",h.measured(replacement,90_999,500).getString("command"))
            val sent=h.commands.size
            h.report(h.result(replacement,"verified",500),91_000)
            h.report(h.result(replacement,"verified",500),91_100)
            assertEquals(sent,h.commands.size)
            // Native may already have completed the authorized earlier commit.
            // Its exact receipt ACK is fact, not a renewed permission to send.
            h.report(h.result(replacement,"selected",500,selected=true),91_101)
            assertEquals(replacement.getJSONArray("hops").toString(),h.view().getJSONArray("routes").getJSONObject(0).getJSONArray("measuredPath").toString())
            assertEquals(2,h.commands.count {it.optString("command")=="commit"})
            assertTrue(h.commands.none {it.optString("command") in setOf("discard","cancel")})
            assertTrue(h.historicalFailures.isEmpty())
        }
    }

    @Test fun exactIngressExpiryBoundaryKeepsOtherHealthyGroupsOnGenericCadence() {
        Harness(sharedIngressConfig(groupCount=2)).use {h->
            h.ready()
            h.selected(checkNotNull(h.tick(1_000)),1_000)
            h.selected(checkNotNull(h.tick(6_000)),6_000)
            assertTrue(h.controller.requestGroupCheck(h.scope,"managed-00"))
            val origin=checkNotNull(h.tick(11_000))
            assertEquals("group-00",origin.getString("group"))
            // This is still a permissible generic observation, but its shared
            // dependency authority ends exactly at the 30-second boundary.
            h.report(ingressFailure(h,origin,11_000,selected=true),41_000)
            assertNull(h.tick(42_000))
            assertNull(h.tick(45_999))
            val genericSibling=checkNotNull(h.tick(46_000))
            assertEquals("group-00",genericSibling.getString("group"))
            assertEquals(listOf("hop-00","hop-02"),hopsOf(genericSibling))
            assertTrue(h.historicalFailures.isEmpty())
        }
    }

    @Test fun genericAndMalformedIngressMetadataPreserveGenericFailureSemantics() {
        val alternatives=listOf<Any?>(null,JSONObject.NULL,JSONArray().put(ingressWitness()),
            ingressWitness().put("schemaVersion","1"),ingressWitness().put("schemaVersion",1.0),
            ingressWitness().put("hopIndex","0"),ingressWitness().put("hopIndex",1),
            ingressWitness().put("kind","dial_failed"),ingressWitness().put("extra","opaque"))
        for(value in alternatives) Harness(sharedIngressConfig()).use {h->
            h.ready();val first=checkNotNull(h.tick(1_000))
            val failure=h.result(first,"check_failed").put("checkCode","dial_failed").put("checkCompletedBootMs",1_000L)
            if(value!=null)failure.put("ingressFailure",value)
            h.report(failure,1_000)
            assertEquals(listOf("hop-00","hop-02"),hopsOf(checkNotNull(h.tick(6_000))))
            assertTrue(h.historicalFailures.isEmpty())
        }
        for(code in listOf("probe_unavailable","check_failed")) Harness(sharedIngressConfig()).use {h->
            h.ready();val first=checkNotNull(h.tick(1_000))
            h.report(ingressFailure(h,first,1_000).put("code",code).put("checkCode","tls_failed"),1_000)
            assertEquals(listOf("hop-00","hop-02"),hopsOf(checkNotNull(h.tick(6_000))))
        }
    }

    @Test fun duplicateRootReportCannotExtendCooldownOrCreateAHalfOpenBatch() {
        Harness(sharedIngressConfig()).use {h->
            h.ready();val first=checkNotNull(h.tick(1_000))
            val failed=ingressFailure(h,first,1_000)
            h.report(failed,1_000)
            h.report(failed,20_000)
            assertNull(h.tick(20_000))
            val independent=checkNotNull(h.tick(21_000))
            assertEquals(listOf("hop-03","hop-04"),hopsOf(independent))
            h.report(h.result(independent,"probe_unavailable"),31_000)
            h.controller.force()
            val halfOpen=checkNotNull(h.tick(31_001))
            assertEquals(listOf("hop-00","hop-01"),hopsOf(halfOpen))
            h.controller.force()
            assertNull(h.tick(31_002));assertNull(h.tick(32_000))
            assertEquals(3,h.starts().size)
        }
    }

    @Test fun oldRequestAndChangedPhysicalContextCannotInstallAnIngressFence() {
        Harness(sharedIngressConfig()).use {h->
            h.ready();val old=checkNotNull(h.tick(1_000))
            val stale=ingressFailure(h,old,1_000)
            h.report(stale,1_000)
            h.rebind(h.scope.copy(network=h.scope.network+1))
            h.ready(6_000)
            val current=checkNotNull(h.tick(6_000))
            assertEquals(listOf("hop-00","hop-01"),hopsOf(current))
            h.report(stale,6_001)
            h.report(h.result(current,"check_failed").put("checkCode","dial_failed").put("checkCompletedBootMs",6_001L),6_001)
            assertEquals(listOf("hop-00","hop-02"),hopsOf(checkNotNull(h.tick(11_001))))
        }
        Harness(sharedIngressConfig()).use {h->
            h.ready();val old=checkNotNull(h.tick(1_000))
            val failed=ingressFailure(h,old,1_000)
            h.report(failed,1_000)
            assertTrue(h.controller.awaitInvalidatedOwner(2,2_000))
            h.epoch=2;h.nativeScope=Policy.hash("replacement-native-ingress-owner")
            h.ready(3_000)
            h.report(failed,3_001)
            assertEquals(listOf("hop-00","hop-01"),hopsOf(checkNotNull(h.tick(6_000))))
        }
    }

    @Test fun staleCompletionAndForeignWitnessBindingPreserveGenericFailure() {
        val mutations:List<(JSONObject)->Unit> = listOf(
            {it.put("request","foreign-request")},
            {it.put("group","foreign-group")},
            {it.put("hops",JSONArray().put("hop-00").put("hop-02"))},
            {it.put("policyScope",Policy.hash("foreign-policy"))},
            {it.put("nativeEpoch",2)},
            {it.put("scope",Policy.hash("foreign-native-scope"))},
            {it.put("checkCompletedBootMs",999L)},
        )
        for(mutate in mutations) Harness(sharedIngressConfig()).use {h->
            h.ready();val first=checkNotNull(h.tick(1_000))
            h.report(ingressFailure(h,first,1_000).also(mutate),1_000)
            h.report(h.result(first,"check_failed").put("checkCode","dial_failed").put("checkCompletedBootMs",1_001L),1_001)
            assertEquals(listOf("hop-00","hop-02"),hopsOf(checkNotNull(h.tick(6_001))))
        }
        Harness(sharedIngressConfig()).use {h->
            h.ready();val first=checkNotNull(h.tick(1_000))
            h.report(ingressFailure(h,first,1_000),32_000)
            h.report(h.result(first,"check_failed").put("checkCode","dial_failed").put("checkCompletedBootMs",32_000L),32_001)
            assertEquals(listOf("hop-00","hop-02"),hopsOf(checkNotNull(h.tick(37_001))))
        }
    }

    @Test fun cancelledAndLocallyRejectedRequestsCannotInstallAnIngressFence() {
        Harness(sharedIngressConfig()).use {h->
            h.ready();h.selected(checkNotNull(h.tick(1_000)),1_000)
            assertTrue(h.controller.requestGroupCheck(h.scope,"managed-00",manual=true))
            val ticket=checkNotNull(h.manualStatus()).getString("ticket")
            val manual=checkNotNull(h.tick(6_000,false,false))
            assertTrue(h.cancelManual(ticket,6_100))
            h.report(ingressFailure(h,manual,6_200,selected=true),6_200)
            h.report(h.result(manual,"cancelled",selected=true).put("checkCode",""),6_300)
            assertTrue(h.controller.requestGroupCheck(h.scope,"managed-00",manual=true))
            val rejected=checkNotNull(h.tick(11_000,false,false))
            h.controller.rejectAdmission(AdaptiveHandoff.Rejection(rejected.getString("request"),
                rejected.getLong("nativeEpoch"),rejected.getString("scope")),11_100)
            h.report(ingressFailure(h,rejected,11_100,selected=true),11_200)
            h.controller.force()
            val retry=checkNotNull(h.tick(16_100,false,false))
            assertEquals(listOf("hop-00","hop-01"),hopsOf(retry))
            assertTrue(h.historicalFailures.isEmpty())
        }
    }

    @Test fun advisoryResetRechecksLiveNativeSelectionAndLeaseWithoutDispatch() {
        Harness(config(choices = 1)).use { h ->
            val portablePolicy = AdaptivePolicyBinding(4, h.scope.config, Policy.hash("synthetic-policy-authority"), 150_000, 1)
            h.controller.bind(h.scope, NetworkMode.WIFI, portablePolicy, 1_000)
            h.ready(1_000)
            assertTrue(h.controller.advisoryCandidates(h.scope, 4, 1_000).isEmpty())
            val probe = checkNotNull(h.tick(1_000))
            assertEquals("commit", h.measured(probe, 1_000, 200).getString("command"))
            h.report(h.result(probe, "selected", selected = true).put("selectionToken", 71), 1_000)
            val preview = h.controller.advisoryCandidates(h.scope, 4, 1_000).single()
            assertEquals(71L, preview.selection)
            val frames = h.frames.toList()
            var permitted = true
            var consumed = 0
            val authorize: (() -> Boolean) -> Boolean = { mutate ->
                consumed++
                if (permitted) {
                    permitted = false
                    mutate()
                } else false
            }
            assertFalse(h.controller.resetAdvisory(preview.copy(selection = 70), 1_001, authorize))
            assertFalse(h.controller.resetAdvisory(preview.copy(nativeEpoch = preview.nativeEpoch + 1), 1_001, authorize))
            assertFalse(h.controller.resetAdvisory(preview.copy(scope = h.scope.copy(network = 7)), 1_001, authorize))
            assertEquals(0, consumed)
            h.expectStability("INSUFFICIENT", 1)
            assertTrue(h.controller.resetAdvisory(preview, 1_001, authorize))
            h.expectStability("INSUFFICIENT", 0)
            assertFalse(h.controller.resetAdvisory(preview, 1_001, authorize))
            assertEquals(preview, h.controller.advisoryCandidates(h.scope, 4, 1_001).single())
            assertTrue(h.controller.advisoryCandidates(h.scope, 4, 150_000).isEmpty())
            assertEquals(frames, h.frames)
            assertEquals("working", h.view().getJSONArray("routes").getJSONObject(0).getString("state"))
        }
    }

    @Test fun cheaperSingleHopCannotBypassEntryExitOrCapabilityFilters() {
        fun plan(change: (JSONObject) -> Unit): String {
            val root = JSONObject(competingExitConfig(shared = false))
            val wire = root.getJSONObject("adaptive_routes")
            val graph = JSONObject(String(Base64.getUrlDecoder().decode(wire.getString("graphB64")), Charsets.UTF_8))
            change(graph.getJSONArray("hops").getJSONObject(2))
            wire.put("graphB64", b64(canonical(graph)))
            return root.toString()
        }
        val single = listOf("hop-02")
        val chain = listOf("hop-00", "hop-01")
        for ((raw, permitted) in listOf(
            plan {} to single,
            plan { it.put("entryModes", JSONArray().put("CELLULAR")) } to chain,
            plan { it.put("exitClass", "RU") } to chain,
            plan { it.put("features", JSONArray().put("TCP")) } to chain,
        )) {
            Harness(raw).use { h ->
                val active = prepareHealthy(h)
                assertEquals(permitted, hopsOf(active))
                assertTrue(h.starts().all { hopsOf(it) == permitted })
                h.expectStability("STEADY", 5)
            }
        }
        // The graph has no authority to manufacture a price or quota exception.
        for (field in listOf("cost", "quota")) {
            val injected = plan { it.put("exitClass", "RU").put(field, 0) }
            assertThrows(IllegalArgumentException::class.java) { ManagedAdaptiveRoutes.read(injected) }
        }
    }

    @Test fun onlySameDialCommitCanIdentifyTheSelectedGroupExit() {
        val root = JSONObject(config(choices = 1))
        root.getJSONArray("outbounds").put(JSONObject().put("tag", "direct").put("type", "direct"))
            .put(JSONObject().put("tag", "chooser").put("type", "selector").put("default", "managed-00")
                .put("outbounds", JSONArray().put("managed-00").put("direct")))
        val checks = root.getJSONArray("route_checks")
        checks.put(JSONObject().put("outbound", "chooser").put("required", false)
            .put("checks", checks.getJSONObject(0).getJSONArray("checks")))
        val raw = root.toString()
        EngineConfig.validateAssigned(raw)
        Harness(raw).use { h ->
            val at = android.os.SystemClock.elapsedRealtime()
            h.ready(at)
            val probe = checkNotNull(h.tick(at))
            assertEquals("commit", h.measured(probe, at, 10).getString("command"))
            h.report(h.result(probe, "selected", 10, selected = true).put("selectionToken", 57L), at)
            val hops = hopsOf(probe)
            fun receipt() = JSONObject().put("schemaVersion", 1).put("scope", h.nativeScope)
                .put("group", probe.getString("group")).put("selectionToken", 57L).put("hops", JSONArray(hops))
            fun view(now: Long = android.os.SystemClock.elapsedRealtime()) =
                RouteSnapshot.readAt(true, true, h.scope, now).getJSONArray("routes").getJSONObject(2)
            fun sample(dial: JSONObject?, path: List<String> = listOf("route-3", "route-1"), divergent: Boolean = false): JSONObject {
                val frame = JSONObject(checkNotNull(RouteSnapshot.request(h.scope, only = "route-3", force = true)))
                val result = JSONObject().put("id", "route-3").put("complete", true).put("ok", true)
                    .put("code", "ok").put("elapsedMs", 1).put("sampledElapsedMs", android.os.SystemClock.elapsedRealtime())
                    .put("path", JSONArray(path))
                if (dial != null) result.put("adaptiveDial", dial)
                val partial = JSONObject(result.toString()).also { it.remove("adaptiveDial") }
                if (divergent) partial.put("elapsedMs", 2)
                val report = JSONObject().put("request", frame.getString("request")).put("running", true)
                    .put("results", JSONArray().put(partial))
                assertTrue(RouteSnapshot.update(h.scope, report.toString()))
                assertFalse(view().has("measuredAdaptiveHops"))
                report.put("running", false).put("results", JSONArray().put(result))
                assertTrue(RouteSnapshot.update(h.scope, report.toString()))
                return view().also {
                    assertEquals("working", it.getString("state"))
                    assertFalse(it.toString().contains(h.nativeScope))
                    assertFalse(it.has("adaptiveDial") || it.has("selectionToken"))
                }
            }
            assertFalse(sample(null).has("measuredAdaptiveHops"))
            assertFalse(sample(receipt(), divergent = true).has("measuredAdaptiveHops"))
            val shown = sample(receipt()).getJSONArray("measuredAdaptiveHops")
            assertEquals(hops, List(shown.length()) { shown.getString(it) })
            assertFalse(view(at + io.syn443.recovery.RouteEvidence.DEFAULT_TTL_MS + 1L).has("measuredAdaptiveHops"))
            for (bad in listOf(
                receipt().put("scope", Policy.hash("stale-owner")), receipt().put("group", "other"),
                receipt().put("selectionToken", 56), receipt().put("selectionToken", "57"),
                receipt().put("hops", JSONArray().put("foreign")), receipt().put("unapproved", "metadata"),
                receipt().put("schemaVersion", 2), null,
            )) assertFalse(sample(bad).has("measuredAdaptiveHops"))
            for (path in listOf(
                listOf("route-3", "route-2", "route-1"), listOf("route-3", "route-3", "route-1"),
                listOf("route-1"), listOf("route-3", "route-2"),
            )) assertFalse(sample(receipt(), path).has("measuredAdaptiveHops"))
            assertTrue(sample(receipt()).has("measuredAdaptiveHops"))
            RouteSnapshot.adaptiveOwnerChanged(h.scope, setOf("managed-00"))
            assertFalse(view().has("measuredAdaptiveHops"))
            assertEquals("working", view().getString("state"))
        }
    }

    @Test fun selectorDialWitnessRequiresEveryDeclaredMemberOfThePath() {
        val root = JSONObject(config(groupCount = 2, choices = 1))
        val outbounds = root.getJSONArray("outbounds")
        val checks = root.getJSONArray("route_checks")
        outbounds.put(JSONObject().put("tag", "direct").put("type", "direct"))
        fun selector(tag: String, child: String) {
            outbounds.put(JSONObject().put("tag", tag).put("type", "selector").put("default", child)
                .put("outbounds", JSONArray().put(child).put("direct")))
            checks.put(JSONObject().put("outbound", tag).put("required", false)
                .put("checks", checks.getJSONObject(0).getJSONArray("checks")))
        }
        selector("leaf", "managed-01")       // route-4 -> route-2
        selector("sibling", "managed-01")    // route-5 -> route-2
        selector("outer", "leaf")            // route-6 -> route-4
        selector("unrelated", "managed-00")  // route-7 -> route-1
        val raw = root.toString()
        EngineConfig.validateAssigned(raw)
        Harness(raw).use { h ->
            val at = android.os.SystemClock.elapsedRealtime()
            h.ready(at)
            val probe = checkNotNull(h.tick(at))
            assertEquals("group-01", probe.getString("group"))
            assertEquals("commit", h.measured(probe, at, 10).getString("command"))
            h.report(h.result(probe, "selected", 10, selected = true).put("selectionToken", 57L), at)
            val hops = JSONArray(hopsOf(probe))
            val receipt = JSONObject().put("schemaVersion", 1).put("scope", h.nativeScope)
                .put("group", probe.getString("group")).put("selectionToken", 57L).put("hops", hops)
            fun sample(vararg ids: Int): JSONObject {
                val path = ids.map { "route-$it" }
                val request = JSONObject(checkNotNull(RouteSnapshot.request(h.scope, only = path.first(), force = true)))
                val result = JSONObject().put("id", path.first()).put("complete", true).put("ok", true)
                    .put("code", "ok").put("elapsedMs", 1).put("sampledElapsedMs", android.os.SystemClock.elapsedRealtime())
                    .put("path", JSONArray(path)).put("adaptiveDial", receipt)
                val report = JSONObject().put("request", request.getString("request")).put("running", false)
                    .put("results", JSONArray().put(result))
                assertTrue(RouteSnapshot.update(h.scope, report.toString()))
                return RouteSnapshot.readAt(true, true, h.scope, android.os.SystemClock.elapsedRealtime())
                    .getJSONArray("routes").getJSONObject(ids.first() - 1).also {
                        assertEquals("working", it.getString("state"))
                        assertFalse(it.has("adaptiveDial") || it.has("selectionToken"))
                    }
            }
            assertEquals(hops.toString(), sample(4, 2).getJSONArray("measuredAdaptiveHops").toString())
            assertFalse(sample(7, 2).has("measuredAdaptiveHops")) // different adaptive group
            assertEquals(hops.toString(), sample(6, 4, 2).getJSONArray("measuredAdaptiveHops").toString())
            assertFalse(sample(6, 2).has("measuredAdaptiveHops")) // skipped selector
            assertFalse(sample(6, 5, 2).has("measuredAdaptiveHops")) // valid sibling with the same terminal
            assertFalse(sample(6, 4, 5, 2).has("measuredAdaptiveHops")) // only the middle edge is invalid
            assertEquals(hops.toString(), sample(6, 4, 2).getJSONArray("measuredAdaptiveHops").toString())
        }
    }

    @Test fun tcpRepliesRequireCurrentSelectionAndFreshOwner() {
        Harness(sharedIngressConfig()).use { h ->
            val at = android.os.SystemClock.elapsedRealtime()
            h.ready(at)
            val probe = checkNotNull(h.tick(at))
            val hops = hopsOf(probe)
            assertEquals(2, hops.size)
            fun dial() = JSONObject().put("schemaVersion", 1).put("group", probe.getString("group"))
                .put("scope", h.nativeScope).put("selectionToken", 57L).put("hops", JSONArray(hops))
            fun reply(count: Any = 1, completed: Any = at, path: JSONObject = dial()) =
                JSONObject().put("dial", path).put("answered", count).put("completedBootMs", completed)
            fun ack() = h.result(probe, "selected", 10, selected = true).put("selectionToken", 57L)
            fun frame(value: JSONObject = reply()) = ack().put("tcpReplies", JSONArray().put(value))
            fun row(now: Long = at, owner: RouteScope = h.scope, on: Boolean = true, ready: Boolean = true,
                    same: Boolean = true) = RouteSnapshot.readAt(on, ready, owner, now, sameConfig = same,
                includeTcpReplies = true).getJSONArray("routes").getJSONObject(0)

            h.report(h.result(probe, "verified", 10).put("tcpReplies", JSONArray().put(reply())), at)
            assertFalse(row().has("tcpAnswered"))
            assertFalse(h.view().getBoolean("requiredReady"))
            assertEquals("commit", h.commands.last().getString("command"))
            val commands = h.commands.size
            h.report(frame(), at)
            assertTrue(h.view().getBoolean("requiredReady"))
            assertEquals(1, row().opt("tcpAnswered"))
            val status = JSONObject().put("desiredOn", true).put("engineActive", true)
                .put("generation", h.scope.intent).put("networkEpoch", h.scope.network).put("configRevision", h.scope.config)
            val ordinary = RouteSnapshot.view(status, includeManual = true, includeIngressDependencies = true, includeStability = true)
            assertFalse(ordinary.toString().contains("tcpAnswered"))
            val local = RouteSnapshot.view(status, includeTcpReplies = true).getJSONArray("routes").getJSONObject(0)
            assertEquals(1, local.opt("tcpAnswered"))
            val before = h.view().getJSONArray("routes").getJSONObject(0)
            assertEquals(before.keys().asSequence().toSet() + "tcpAnswered", local.keys().asSequence().toSet())
            assertFalse(local.toString().contains(h.nativeScope))
            assertFalse(row(owner = h.scope.copy(network = h.scope.network + 1)).has("tcpAnswered"))
            assertFalse(row(owner = h.scope.copy(engine = "other-engine")).has("tcpAnswered"))
            assertFalse(row(on = false).has("tcpAnswered"))
            assertFalse(row(ready = false).has("tcpAnswered"))
            assertFalse(row(same = false).has("tcpAnswered"))
            assertNull(h.tick(at + 1))
            assertEquals(1, row(at + 1).opt("tcpAnswered"))

            // A reserve probe can describe a different path while the incumbent serves traffic.
            val reserve = frame().put("code", "verified").put("hops", JSONArray(listOf("hop-03", "hop-04")))
            reserve.remove("selectionToken")
            h.report(reserve, at + 1)
            assertEquals(1, row(at + 1).opt("tcpAnswered"))

            // A malformed frame replaces earlier observations without affecting route health.
            for (bad in listOf(
                ack(), ack().put("tcpReplies", JSONArray()), ack().put("tcpReplies", reply()),
                ack().put("tcpReplies", JSONArray().put(reply()).put(reply(2))),
                ack().put("tcpReplies", JSONArray().put(reply()).put(42)),
                frame().put("groupSelected", false), frame().put("selectionToken", 58),
                frame().put("hops", JSONArray(hops.reversed())),
                frame().put("policyScope", Policy.hash("other-policy")), frame().put("scope", Policy.hash("other-owner")),
                frame(reply(0)), frame(reply(-1)), frame(reply(2_147_483_648L)), frame(reply("1")), frame(reply(1.0)),
                frame(reply(completed = at - 1)), frame(reply(completed = at + 2)),
                frame(reply(completed = 0)), frame(reply(completed = Long.MIN_VALUE)),
                frame(reply(completed = at.toString())), frame(reply(completed = at.toDouble())),
                frame(reply().put("unapproved", true)), frame(reply().also { it.remove("completedBootMs") }),
                frame(reply(path = dial().put("selectionToken", 56))), frame(reply(path = dial().put("selectionToken", "57"))),
                frame(reply(path = dial().put("schemaVersion", 2))), frame(reply(path = dial().put("group", "other"))),
                frame(reply(path = dial().put("scope", Policy.hash("retired")))), frame(reply(path = dial().put("extra", 0))),
                frame(reply(path = dial().put("hops", JSONArray(hops.reversed())))),
            )) {
                h.report(frame(), at + 1)
                assertEquals(1, row(at + 1).opt("tcpAnswered"))
                h.report(bad, at + 1)
                assertFalse(row(at + 2).has("tcpAnswered"))
                assertTrue(h.view().getBoolean("requiredReady"))
            }
            assertEquals(commands, h.commands.size)
            assertTrue(h.historicalFailures.isEmpty())

            h.report(frame(), at + 60_000)
            assertEquals(1, row(at + 60_000).opt("tcpAnswered"))
            assertFalse(row(at + 60_001).has("tcpAnswered"))
            h.report(frame(), at + 60_001)
            assertFalse(row(at + 60_001).has("tcpAnswered"))
            assertEquals("working", row(at + 60_001).getString("state"))
            for (time in listOf(at + 60_001, at + 60_002)) {
                h.report(frame(reply(Int.MAX_VALUE.toLong(), time)), time)
                assertEquals(Int.MAX_VALUE, row(time).opt("tcpAnswered"))
            }
            assertFalse(row(at + 120_001).has("tcpAnswered")) // The signed check expired first.
            assertTrue(h.controller.awaitInvalidatedOwner(h.epoch + 1, at + 60_003))
            assertFalse(row(at + 60_003).has("tcpAnswered"))
            h.report(frame(reply(Int.MAX_VALUE, at + 60_003)), at + 60_003)
            assertFalse(row(at + 60_003).has("tcpAnswered"))
        }
    }

    @Test fun aRepeatedOrOlderSelectionCannotConfirmTheSamePathAgain() {
        Harness(config(choices = 1)).use { h ->
            val policy = AdaptivePolicyBinding(4, h.scope.config, Policy.hash("synthetic-policy-authority"), 150_000, 1)
            h.controller.bind(h.scope, NetworkMode.WIFI, policy, 1_000)
            h.ready(1_000)
            fun commit(at: Long, token: Long, expected: Long?) {
                if (at > 1_000) assertTrue(h.controller.requestGroupCheck(h.scope, "managed-00"))
                val probe = checkNotNull(h.tick(at))
                assertEquals("commit", h.measured(probe, at, 10).getString("command"))
                fun selected(receipt: Long): JSONObject {
                    val dial = JSONObject().put("schemaVersion", 1).put("scope", h.nativeScope)
                        .put("group", probe.getString("group")).put("selectionToken", receipt).put("hops", JSONArray(hopsOf(probe)))
                    val reply = JSONObject().put("dial", dial).put("answered", 1).put("completedBootMs", at)
                    return h.result(probe, "selected", 10, selected = true).put("selectionToken", token)
                        .put("tcpReplies", JSONArray().put(reply))
                }
                fun answered() = RouteSnapshot.readAt(true, true, h.scope, at, includeTcpReplies = true)
                    .getJSONArray("routes").getJSONObject(0).has("tcpAnswered")
                if (token == 58L) {
                    h.report(selected(57L), at)
                    assertFalse(answered())
                }
                h.report(selected(token), at)
                assertEquals(expected != null, answered())
                assertEquals(listOfNotNull(expected), h.controller.advisoryCandidates(h.scope, 4, at).map { it.selection })
                // Losing correlation does not reject the newly verified route.
                assertTrue(h.view().getBoolean("requiredReady"))
            }
            commit(1_000, 57, 57)
            commit(11_000, 57, null)
            commit(21_000, 56, null)
            commit(31_000, 57, null)
            commit(41_000, 58, 58)
        }
    }

    @Test fun adaptiveDialIdentityRequiresBoundedDistinctHopsAndExactSelection() {
        val scope = Policy.hash("owner")
        fun dial(hops: List<String>, token: Long = 19L) =
            io.syn443.android.vpn.AdaptiveDialCommit.from("group", scope, token, hops)
        val ids = mutableListOf("a", "b", "c", "d")
        val commit = checkNotNull(dial(ids))
        ids.clear()
        assertEquals(listOf("a", "b", "c", "d"), commit.hops)
        assertTrue(commit.matches(checkNotNull(dial(commit.hops))))
        assertFalse(commit.matches(checkNotNull(dial(commit.hops, 20L))))
        assertFalse(commit.matches(checkNotNull(dial(commit.hops.reversed()))))
        for (bad in listOf(emptyList(), listOf("a", "a"), listOf("https://example.invalid"), commit.hops + "e"))
            assertNull(dial(bad))
        for (token in listOf(0L, -1L, 9_007_199_254_740_992L)) assertNull(dial(commit.hops, token))
        assertFalse(commit.toString().contains(scope))

        val tags = (0 until 16).associate { "group-$it" to "managed-$it" }
        val selections = tags.entries.associate { (group, tag) -> tag to
            checkNotNull(io.syn443.android.vpn.AdaptiveDialCommit.from(group, scope, 19, commit.hops)) }
        val values = JSONArray(tags.keys.map { group ->
            val witness = JSONObject().put("schemaVersion", 1).put("group", group).put("scope", scope)
                .put("selectionToken", 19).put("hops", JSONArray(commit.hops))
            JSONObject().put("dial", witness).put("answered", 1).put("completedBootMs", 2_000)
        })
        val report = JSONObject().put("tcpReplies", values)
        fun projected() = io.syn443.android.vpn.AdaptiveTcpReply.read(report, tags, selections, 62_000)
        val replies = projected()
        assertEquals(selections.keys, replies.keys)
        val last = replies.getValue("managed-15")
        assertFalse(last.toString().contains(scope))
        assertEquals(1, last.count(JSONArray(commit.hops), 2_000, 62_000))
        assertNull(last.count(JSONArray(commit.hops.reversed()), 2_000, 62_000))
        assertNull(last.count(JSONArray(commit.hops), 2_000, 61_999))
        values.getJSONObject(0).put("completedBootMs", 1_999)
        assertEquals(selections.keys - "managed-0", projected().keys)
        values.put(values.getJSONObject(0))
        assertTrue(projected().isEmpty())
    }

    @Test fun healthyStaticDirectCannotReplaceAnUnavailableManagedProxyOrChain() {
        val root = JSONObject(competingExitConfig(shared = false))
        root.getJSONArray("outbounds").put(JSONObject().put("type", "direct").put("tag", "static"))
        val checks = root.getJSONArray("route_checks")
        checks.put(JSONObject().put("outbound", "static").put("required", true)
            .put("checks", checks.getJSONObject(0).getJSONArray("checks")))
        val raw = root.toString()
        EngineConfig.validateAssigned(raw)
        for (chainWorks in listOf(false, true)) Harness(raw).use { h ->
            // A separate static check reached the same destination in 1 ms.
            val started = android.os.SystemClock.elapsedRealtime()
            val direct = checkNotNull(RouteSnapshot.nextMixedCheck(h.scope, null, started))
            val check = JSONObject(checkNotNull(RouteSnapshot.startMixedCheck(h.scope, direct, started)))
            assertEquals("static", check.getJSONArray("routes").getJSONObject(0).getString("outbound"))
            val at = android.os.SystemClock.elapsedRealtime()
            val sample = JSONObject().put("id", direct.id).put("complete", true).put("ok", true)
                .put("code", "ok").put("elapsedMs", 1).put("sampledElapsedMs", at)
                .put("path", JSONArray().put(direct.id))
            assertTrue(RouteSnapshot.update(h.scope, JSONObject().put("request", check.getString("request"))
                .put("running", false).put("results", JSONArray().put(sample)).toString()))
            h.ready(at)
            assertEquals("working", h.view().getJSONArray("routes").getJSONObject(1).getString("state"))
            assertFalse(h.view().getBoolean("requiredReady"))
            val single = checkNotNull(h.tick(at))
            assertEquals(listOf("hop-02"), hopsOf(single))
            h.report(h.result(single, "probe_unavailable"), at)
            val chain = checkNotNull(h.tick(at + 5_000))
            assertEquals(listOf("hop-00", "hop-01"), hopsOf(chain))
            val count = h.commands.size
            for (forged in listOf(JSONArray(), JSONArray().put("static"), JSONArray().put(direct.id))) {
                h.report(h.result(chain, "verified", 1).put("hops", forged), at + 5_000)
                h.report(h.result(chain, "selected", 1, selected = true).put("hops", forged), at + 5_000)
                assertEquals(count, h.commands.size)
                assertFalse(h.view().getBoolean("requiredReady"))
            }
            if (chainWorks) h.selected(chain, at + 5_000, 500)
            else h.report(h.result(chain, "probe_unavailable"), at + 5_000)
            val view = h.view()
            assertEquals(chainWorks, view.getBoolean("requiredReady"))
            assertEquals(if (chainWorks) 1 else 0, h.commands.count { it.getString("command") == "commit" })
            val measured = view.getJSONArray("routes").getJSONObject(0).getJSONArray("measuredPath")
            assertEquals(if (chainWorks) hopsOf(chain) else emptyList<String>(), List(measured.length()) { measured.getString(it) })
        }
    }

    @Test fun adaptiveCatalogueCannotExpressAZeroHopOrDisguisedDirectRoute() {
        val base = competingExitConfig(shared = false)
        EngineConfig.validateAssigned(base)
        for (field in listOf("graphB64", "catalogueB64")) {
            val root = JSONObject(base)
            val wire = root.getJSONObject("adaptive_routes")
            val data = JSONObject(String(Base64.getUrlDecoder().decode(wire.getString(field)), Charsets.UTF_8))
            if (field == "graphB64") data.getJSONArray("templates").getJSONObject(0).put("slots", JSONArray())
            else data.getJSONObject("hop-02").put("type", "direct")
            wire.put(field, b64(canonical(data)))
            assertThrows(IllegalArgumentException::class.java) { EngineConfig.validateAssigned(root.toString()) }
            assertThrows(IllegalArgumentException::class.java) { ManagedAdaptiveRoutes.read(root.toString()) }
        }
    }

    @Test fun lowerLatencyThroughAnExtraProxyDoesNotDisplaceAHealthySharedExit() {
        Harness(competingExitConfig(shared = true)).use { h ->
            val primary = prepareHealthy(h, 200)
            assertEquals(listOf("hop-01"), hopsOf(primary))
            val faster = checkNotNull(h.tick(301_000))
            assertEquals(listOf("hop-00", "hop-01"), hopsOf(faster))
            assertEquals("discard", h.measured(faster, 301_000, 20).getString("command"))
            h.report(h.result(faster, "discarded", selected = true), 301_000)
            val recheck = checkNotNull(h.tick(306_000))
            assertEquals(hopsOf(primary), hopsOf(recheck))
            h.selected(recheck, 306_000, 200)
        }
    }

    @Test fun recoveredSharedExitWithFewerProxySessionsNeedsThreeFreshSuccesses() {
        expectCheaperExitAfterThreeChecks(shared = true)
    }

    @Test fun cheaperIndependentExitNeedsThreeFreshConfirmedChecks() {
        expectCheaperExitAfterThreeChecks(shared = false)
    }

    private fun expectCheaperExitAfterThreeChecks(shared: Boolean) {
        val single = if (shared) "hop-01" else "hop-02"
        Harness(competingExitConfig(shared)).use { h ->
            h.ready()
            val unavailable = checkNotNull(h.tick(1_000))
            assertEquals(listOf(single), hopsOf(unavailable))
            h.report(h.result(unavailable, "probe_unavailable"), 1_000)
            val chain = checkNotNull(h.tick(6_000))
            assertEquals(listOf("hop-00", "hop-01"), hopsOf(chain))
            h.selected(chain, 6_000, 20)
            for (now in listOf(66_000L, 126_000L, 186_000L, 246_000L)) {
                val check = checkNotNull(h.tick(now))
                assertEquals(hopsOf(chain), hopsOf(check))
                h.selected(check, now, 20)
            }
            for (now in 306_000L..326_000L step 5_000L) {
                val shorter = checkNotNull(h.tick(now))
                assertEquals(hopsOf(unavailable), hopsOf(shorter))
                if (now < 326_000L) {
                    assertEquals("discard", h.measured(shorter, now, 200).getString("command"))
                    h.report(h.result(shorter, "discarded", selected = true), now)
                    assertEquals(JSONArray(hopsOf(chain)).toString(),
                        h.view().getJSONArray("routes").getJSONObject(0).getJSONArray("measuredPath").toString())
                } else {
                    h.selected(shorter, now, 200)
                }
            }
            h.expectStability("STEADY", 5)
            val row = h.view().getJSONArray("routes").getJSONObject(0)
            assertEquals(single, row.getJSONArray("measuredPath").getString(0))
            assertEquals(1, row.getJSONArray("measuredPath").length())
        }
    }

    @Test fun fasterIndependentChainDoesNotDisplaceASteadySingleProxy() {
        Harness(competingExitConfig(shared = false)).use { h ->
            val primary = prepareHealthy(h, 200)
            assertEquals(listOf("hop-02"), hopsOf(primary))
            val faster = checkNotNull(h.tick(301_000))
            assertEquals(listOf("hop-00", "hop-01"), hopsOf(faster))
            assertEquals("discard", h.measured(faster, 301_000, 20).getString("command"))
            h.report(h.result(faster, "discarded", selected = true), 301_000)
            // No extra optional probes to promote a more expensive chain.
            val recheck = checkNotNull(h.tick(306_000))
            assertEquals(hopsOf(primary), hopsOf(recheck))
            h.selected(recheck, 306_000, 200)
            assertNull(h.tick(311_000))
            h.expectStability("STEADY", 5)
        }
    }

    @Test fun mixedTransportsUseLatencyInsteadOfInventingSetupCosts() {
        Harness(competingExitConfig(shared = false, mixed = true)).use { h ->
            val primary = prepareHealthy(h, 200)
            assertEquals(listOf("hop-02"), hopsOf(primary))
            for (now in 301_000L..321_000L step 5_000L) {
                val faster = checkNotNull(h.tick(now))
                assertEquals(listOf("hop-00", "hop-01"), hopsOf(faster))
                if (now < 321_000L) {
                    assertEquals("discard", h.measured(faster, now, 20).getString("command"))
                    h.report(h.result(faster, "discarded", selected = true), now)
                    assertEquals(200, h.view().getJSONArray("routes").getJSONObject(0).getInt("latencyMs"))
                } else h.selected(faster, now, 20)
            }
            assertEquals(20, h.view().getJSONArray("routes").getJSONObject(0).getInt("latencyMs"))
            h.expectStability("STEADY", 5)
        }
    }

    private fun hopsOf(command: JSONObject): List<String> {
        val hops = command.getJSONArray("hops")
        return List(hops.length()) { hops.getString(it) }
    }

    private class Harness(val raw: String, mode: NetworkMode = NetworkMode.WIFI) : Closeable {
        val controller = checkNotNull(ManagedAdaptiveRoutes.read(raw))
        var scope = RouteScope(1, 2, 3, "synthetic-engine-one", Policy.hash(raw))
        var epoch = 1L
        var nativeScope = Policy.hash("synthetic-native-owner-one")
        val commands = mutableListOf<JSONObject>()
        val frames = mutableListOf<String>()
        val historicalFailures = mutableListOf<Long>()
        val policyScope: String get() = JSONObject(controller.controlFrame()).getString("scope")
        private val dispatch: (String) -> Unit = { raw ->
            val envelope = JSONObject(raw)
            assertEquals(setOf("kind", "commandJson"), envelope.keys().asSequence().toSet())
            assertEquals("adaptive", envelope.getString("kind"))
            frames += raw; commands += JSONObject(envelope.getString("commandJson"))
        }
        init {
            RouteSnapshot.configure(raw, scope.config); RouteSnapshot.owner(scope)
            controller.bind(scope, mode, 1)
        }
        fun rebind(next: RouteScope, mode: NetworkMode = NetworkMode.WIFI, revision: Long = 2) {
            scope = next; RouteSnapshot.owner(next); controller.bind(next, mode, revision)
        }
        fun status(ready: Boolean = true, running: Boolean = false, policy: String = policyScope, nativeEpoch: Long = epoch, native: String = nativeScope): JSONObject =
            JSONObject().put("request", "").put("running", running).put("nativeEpoch", nativeEpoch).put("scope", native)
                .put("policyScope", policy).put("ready", ready).put("group", "").put("hops", JSONArray())
                .put("code", "idle").put("elapsedMs", 0).put("probeMs", 0).put("receipt", "").put("groupSelected", false).put("workAgeMs", 0)
        private var displayTime = 0L
        fun report(frame: JSONObject, now: Long) {
            displayTime = now
            controller.report(frame, now, dispatch, onConfirmedFailure = { historicalFailures += it }) { _, _ -> }
        }
        fun ready(now: Long = 1000) = report(status(), now)
        fun tick(now: Long, unmetered: Boolean = true, explore: Boolean = true): JSONObject? {
            displayTime = now
            val before = commands.size
            controller.tick(now, unmetered, explore, dispatch)
            return commands.drop(before).singleOrNull { it.getString("command") == "start" }
        }
        fun result(probe: JSONObject, code: String, latency: Long = 100, elapsed: Long = 9000, selected: Boolean = false): JSONObject = status()
            .put("request", probe.getString("request")).put("group", probe.getString("group")).put("hops", JSONArray(probe.getJSONArray("hops").toString()))
            .put("code", code).put("elapsedMs", elapsed).put("probeMs", if (code in setOf("verified", "selected", "discarded")) latency else 0)
            .put("receipt", if (code in setOf("verified", "selected")) Policy.hash(probe.getString("request") + "-receipt") else "").put("groupSelected", selected)
        fun measured(probe: JSONObject, now: Long, latency: Long, elapsed: Long = 9000): JSONObject {
            val before = commands.size
            report(result(probe, "verified", latency, elapsed), now)
            return commands.drop(before).single()
        }
        fun selected(probe: JSONObject, now: Long, latency: Long = 100) {
            assertEquals("commit", measured(probe, now, latency).getString("command"))
            report(result(probe, "selected", latency, selected = true), now)
        }
        fun starts(): List<JSONObject> = commands.filter { it.getString("command") == "start" }
        fun view(includeIngressDependencies:Boolean=false, includeStability:Boolean=false): JSONObject =
            RouteSnapshot.readAt(true, true, scope, displayTime, includeIngressDependencies=includeIngressDependencies,
                includeStability=includeStability)
        fun expectStability(quality: String, samples: Int) {
            assertFalse(view().toString().contains("stability"))
            val snapshot = view(includeStability = true)
            assertTrue(snapshot.getBoolean("requiredReady"))
            val row = snapshot.getJSONArray("routes").getJSONObject(0)
            assertEquals("working", row.getString("state"))
            assertEquals("VERIFIED", row.getJSONObject("search").getString("state"))
            assertEquals(quality, row.getJSONObject("stability").getString("quality"))
            assertEquals(samples, row.getJSONObject("stability").getInt("samples"))
        }
        fun manualStatus(own:Boolean=true):JSONObject? = RouteSnapshot.view(
            JSONObject().put("desiredOn",true).put("engineActive",true).put("generation",scope.intent)
                .put("networkEpoch",scope.network).put("configRevision",scope.config),includeManual=own,
        ).optJSONObject("adaptiveManual")
        fun cancelManual(ticket:String,now:Long,owner:RouteScope=scope) = controller.cancelManual(owner,ticket,now,dispatch)
        override fun close() { RouteSnapshot.owner(null); RouteSnapshot.configure(null, "") }
    }

    private fun restrictedProbe(viaVless: Boolean = false, allowReturn: Boolean = viaVless,
                                wifiMode: NetworkMode? = null, includeHome: Boolean = wifiMode == NetworkMode.HOME_WIFI,
                                block: Harness.(OverlayHandoff.Fence, AdaptivePolicyBinding) -> Unit) {
        val overlay = OverlayHandoffTest.Fixture(restricted = !viaVless, allowReturn = allowReturn)
        val home = if (!includeHome) null else JSONObject().put("hostname", "proof.example.invalid")
            .put("address", listOf(10, 51, 1, 6).joinToString(".")).put("port", 443)
            .put("spkiSha256", "A".repeat(43))
        // Include a metered cellular route so this fixture can also drive
        // a complete adaptive command alongside the management probe.
        val raw = JSONObject(overlay.raw).put("adaptive_routes", JSONObject(config(choices = 1))
            .getJSONObject("adaptive_routes")).apply { if (home != null) put("home_proof", home) }.toString()
        Harness(raw).use { h ->
            val scope = overlay.scope.copy(route = h.scope, requireHandoffConfirmation = true,
                transport = if (wifiMode == null) PhysicalTransport.CELLULAR else PhysicalTransport.WIFI,
                homeUntil = if (wifiMode == NetworkMode.HOME_WIFI) 120_000L else 0L)
            val policy = AdaptivePolicyBinding(scope.policyRevision, h.scope.config, scope.policyAuthority,
                scope.lease, scope.boot, homeProof = home?.let { HomeWiFiProof.parse(Policy.json.parseToJsonElement(it.toString())) },
                cellularDetection = overlay.grantPlan, restrictedNetBird = overlay.plan)
            val choice = overlay.choice.copy(effective = wifiMode ?: overlay.mode, scope = overlay.choice.scope.copy(engine = h.scope.engine,
                contentHash = h.scope.config)).withAutomaticCellularDeadline(overlay.proof.detection.until)
            h.controller.homeProofUntil = scope.homeUntil
            h.controller.modeOverrideUntil = if (viaVless) 0L else choice.validUntil
            h.controller.bind(h.scope, choice.effective, policy, overlay.clock, scope.physical, choice.stamp)
            h.epoch = 3L
            h.block(OverlayHandoff.Fence(scope, choice), policy)
        }
    }

    private fun Harness.modeReport() = status().put("modeUntilBootMs", controller.modeOverrideUntil)

    @Test fun directReturnOwnerRequiresFreshAutomaticCellularReport() = restrictedProbe(viaVless = true) { fence, policy ->
        fun owner(now: Long) = controller.restrictedProbeOwner(fence, now, viaVless = true)
        assertNull(owner(32_000))
        report(status(), 32_000)
        val first = checkNotNull(owner(32_000))
        assertEquals(epoch, first.nativeEpoch)
        assertEquals(nativeScope, first.nativeScope)
        assertEquals(0L, first.modeUntilBootMs)
        assertEquals(policy.leaseDeadlineElapsed, fence.choice.validUntil)
        assertNull(controller.restrictedProbeOwner(fence, 32_000))
        assertNull(owner(31_999))
        assertEquals(first, owner(61_999))
        assertNull(owner(62_000))
        var now = 62_000L
        for ((key, value) in listOf(
            "modeUntilBootMs" to 0L, "modeUntilBootMs" to JSONObject.NULL, "modeUntilBootMs" to "0",
            "modeUntilBootMs" to policy.leaseDeadlineElapsed, "homeProofUntilBootMs" to policy.leaseDeadlineElapsed,
            "nativeEpoch" to epoch - 1, "nativeEpoch" to epoch.toString(), "policyScope" to scope.config,
            "workAgeMs" to 1, "running" to true, "ready" to false,
        )) {
            report(status(), ++now)
            assertEquals(key, first, owner(now))
            report(status().put(key, value), ++now)
            assertNull(key, owner(now))
        }
        controller.modeOverrideUntil = now + 10_000L
        report(modeReport(), ++now)
        assertNull(owner(now))
        controller.modeOverrideUntil = 0L
        assertNull(owner(now))
        report(status(), policy.leaseDeadlineElapsed - 1)
        assertEquals(first, owner(policy.leaseDeadlineElapsed - 1))
        assertNull(owner(policy.leaseDeadlineElapsed))
    }

    @Test fun directReturnOwnerBindsStampPolicyAndPhysicalPath() = restrictedProbe(viaVless = true) { fence, policy ->
        report(status(), 32_000)
        val path = fence.scope
        val choice = fence.choice
        val first = checkNotNull(controller.restrictedProbeOwner(fence, 32_000, viaVless = true))
        for (changed in listOf(choice.copy(stamp = "stale"), choice.copy(stamp = ""), choice.copy(source = "assigned"),
            choice.copy(source = "manual"), choice.copy(effective = NetworkMode.CELLULAR_RESTRICTED),
            choice.copy(until = 45_000), choice.copy(validUntil = path.lease - 1), choice.copy(scope = choice.scope.copy(epoch = 9))))
            assertNull(controller.restrictedProbeOwner(fence.copy(choice = changed), 32_000, viaVless = true))
        for (changed in listOf(path.copy(physical = PhysicalPathToken()), path.copy(route = scope.copy(activation = 8)),
            path.copy(policyRevision = path.policyRevision + 1), path.copy(policyAuthority = Policy.hash("stale")),
            path.copy(grantHash = Policy.hash("other")), path.copy(requireHandoffConfirmation = false)))
            assertNull(controller.restrictedProbeOwner(fence.copy(scope = changed), 32_000, viaVless = true))
        val next = fence.copy(choice = choice.copy(stamp = "new-stamp"))
        controller.bind(scope, choice.effective, policy, 32_100, path.physical, next.choice.stamp)
        assertNull(controller.restrictedProbeOwner(next, 32_100, viaVless = true))
        report(status(), 32_200)
        assertNull(controller.restrictedProbeOwner(fence, 32_200, viaVless = true))
        assertEquals(first, controller.restrictedProbeOwner(next, 32_200, viaVless = true))
        controller.bind(scope, choice.effective, policy, 32_300, path.physical)
        report(status(), 32_400)
        assertNull(controller.restrictedProbeOwner(next, 32_400, viaVless = true))
    }

    @Test fun directReturnOwnerRejectsMissingPermissionRestrictedAndWifiModes() {
        restrictedProbe(viaVless = true, allowReturn = false) { fence, _ ->
            report(status(), 32_000)
            assertNull(controller.restrictedProbeOwner(fence, 32_000, viaVless = true))
        }
        restrictedProbe(allowReturn = true) { fence, _ ->
            report(modeReport(), 32_000)
            assertNotNull(controller.restrictedProbeOwner(fence, 32_000))
            assertNull(controller.restrictedProbeOwner(fence, 32_000, viaVless = true))
            assertNull(controller.restrictedProbeOwner(fence.copy(scope = fence.scope.copy(transport = PhysicalTransport.WIFI)), 32_000))
        }
        restrictedProbe(viaVless = true) { fence, policy ->
            report(status(), 32_000)
            assertNotNull(controller.restrictedProbeOwner(fence, 32_000, viaVless = true))
            assertNull(controller.restrictedProbeOwner(fence.copy(scope = fence.scope.copy(transport = PhysicalTransport.WIFI)),
                32_000, viaVless = true))
            // These views still refer to the original cellular path.
            for (mode in listOf(NetworkMode.WIFI, NetworkMode.HOME_WIFI)) {
                val view = fence.choice.copy(effective = mode)
                controller.bind(scope, mode, policy, 32_000, fence.scope.physical, view.stamp)
                val frame = status()
                if (mode == NetworkMode.HOME_WIFI) {
                    controller.homeProofUntil = 100_000L
                    frame.put("homeProofUntilBootMs", controller.homeProofUntil)
                }
                report(frame, 32_000)
                assertNull(controller.restrictedProbeOwner(fence.copy(choice = view), 32_000, viaVless = true))
            }
        }
    }

    @Test fun directReturnWifiOwnerRequiresExactTransportAndUntimedReport() {
        restrictedProbe(viaVless = true, wifiMode = NetworkMode.WIFI) { fence, _ ->
            var now = 32_000L
            fun owner(address: OverlayHandoff.Fence = fence) = controller.restrictedProbeOwner(address, now, viaVless = true)
            assertNull(owner())
            report(status(), now)
            val first = checkNotNull(owner())
            assertEquals(0L, first.modeUntilBootMs)
            assertEquals(0L, first.homeProofUntilBootMs)
            assertNull(controller.restrictedProbeOwner(fence, now))
            for (path in listOf(fence.scope.copy(transport = PhysicalTransport.CELLULAR),
                fence.scope.copy(transport = PhysicalTransport.OTHER), fence.scope.copy(homeUntil = now + 1),
                fence.scope.copy(physical = PhysicalPathToken()), fence.scope.copy(lease = fence.scope.lease - 1),
                fence.scope.copy(grantHash = Policy.hash("different-grant")))) {
                assertNull(owner(fence.copy(scope = path)))
            }
            for (view in listOf(fence.choice.copy(source = "assigned"), fence.choice.copy(source = "manual"),
                fence.choice.copy(stamp = "stale"), fence.choice.copy(effective = NetworkMode.CELLULAR),
                fence.choice.copy(validUntil = fence.scope.lease - 1))) {
                assertNull(owner(fence.copy(choice = view)))
            }
            for (field in listOf("modeUntilBootMs", "homeProofUntilBootMs")) {
                for (value in listOf(0L, JSONObject.NULL, 100_000L)) {
                    report(status().put(field, value), ++now)
                    assertNull(owner())
                    report(status(), ++now)
                    assertEquals(first, owner())
                }
            }
            now += 30_000L
            assertNull(owner())
        }
        restrictedProbe(viaVless = true, allowReturn = false, wifiMode = NetworkMode.WIFI) { fence, _ ->
            report(status(), 32_000)
            assertNull(controller.restrictedProbeOwner(fence, 32_000, viaVless = true))
        }
    }

    @Test fun directReturnHomeWifiOwnerRequiresSignedCurrentProof() {
        restrictedProbe(viaVless = true, wifiMode = NetworkMode.HOME_WIFI, includeHome = false) { fence, _ ->
            report(status().put("homeProofUntilBootMs", fence.scope.homeUntil), 32_000)
            assertNull(controller.restrictedProbeOwner(fence, 32_000, viaVless = true))
        }
        restrictedProbe(viaVless = true, wifiMode = NetworkMode.HOME_WIFI) { fence, _ ->
            val until = fence.scope.homeUntil
            var now = 32_000L
            fun owner(address: OverlayHandoff.Fence = fence) = controller.restrictedProbeOwner(address, now, viaVless = true)
            fun homeReport() = status().put("homeProofUntilBootMs", until)
            report(status(), now)
            assertNull(owner())
            assertEquals(until, commands.single().getLong("homeProofUntilBootMs"))
            report(homeReport(), ++now)
            val first = checkNotNull(owner())
            assertEquals(until, first.homeProofUntilBootMs)
            assertEquals(0L, first.modeUntilBootMs)
            assertNull(controller.restrictedProbeOwner(fence, now))
            assertNull(owner(fence.copy(scope = fence.scope.copy(homeUntil = until - 1))))
            assertNull(owner(fence.copy(scope = fence.scope.copy(transport = PhysicalTransport.CELLULAR))))
            assertNull(owner(fence.copy(choice = fence.choice.copy(effective = NetworkMode.WIFI))))
            assertNull(owner(fence.copy(choice = fence.choice.copy(stamp = "retired"))))
            for (invalid in listOf(status(), homeReport().put("homeProofUntilBootMs", JSONObject.NULL),
                homeReport().put("homeProofUntilBootMs", until.toString()), homeReport().put("homeProofUntilBootMs", until - 1),
                homeReport().put("modeUntilBootMs", 0), homeReport().put("modeUntilBootMs", until))) {
                report(invalid, ++now)
                assertNull(owner())
                report(homeReport(), ++now)
                assertEquals(first, owner())
            }
            now = until - 1
            report(homeReport(), now)
            assertEquals(first, owner())
            now = until
            assertNull(owner())
            controller.homeProofUntil = fence.scope.lease + 1
            now++
            report(status().put("homeProofUntilBootMs", controller.homeProofUntil), now)
            assertNull(owner(fence.copy(scope = fence.scope.copy(homeUntil = controller.homeProofUntil))))
        }
    }

    @Test fun directReturnHomeWifiOwnerRetiresPreviousAcknowledgement() =
        restrictedProbe(viaVless = true, wifiMode = NetworkMode.HOME_WIFI) { fence, _ ->
            val original = fence.scope.homeUntil
            val next = fence.copy(scope = fence.scope.copy(homeUntil = original + 10_000L))
            fun owner(address: OverlayHandoff.Fence, now: Long) = controller.restrictedProbeOwner(address, now, viaVless = true)
            val oldFrame = status().put("homeProofUntilBootMs", original)
            report(oldFrame, 32_000)
            val first = checkNotNull(owner(fence, 32_000))
            controller.homeProofUntil = 0L
            controller.homeProofUntil = original
            assertNull(owner(fence, 32_000))
            controller.homeProofUntil = next.scope.homeUntil
            assertNull(owner(fence, 32_100))
            assertNull(owner(next, 32_100))
            report(oldFrame, 32_200)
            assertNull(owner(next, 32_200))
            report(status().put("homeProofUntilBootMs", next.scope.homeUntil), 32_300)
            assertNull(owner(fence, 32_300))
            val renewed = checkNotNull(owner(next, 32_300))
            assertEquals(first.nativeEpoch, renewed.nativeEpoch)
            assertEquals(first.nativeScope, renewed.nativeScope)
            assertEquals(next.scope.homeUntil, renewed.homeProofUntilBootMs)
            report(oldFrame, 32_400)
            assertNull(owner(next, 32_400))
        }

    @Test fun directReturnOwnerWaitsForRouteCompletionAndNewEpoch() = restrictedProbe(viaVless = true) { fence, _ ->
        fun owner(now: Long) = controller.restrictedProbeOwner(fence, now, viaVless = true)
        val original = status()
        report(original, 32_000)
        val first = checkNotNull(owner(32_000))
        val probe = checkNotNull(tick(32_000, unmetered = false, explore = false))
        assertNull(owner(32_000))
        report(result(probe, "verified"), 32_100)
        assertNull(owner(32_100))
        report(result(probe, "selected", selected = true), 32_200)
        assertEquals(first, owner(32_200))
        assertTrue(controller.awaitInvalidatedOwner(epoch + 1, 32_300))
        report(original, 32_400)
        assertNull(owner(32_400))
        epoch++
        report(status(), 32_500)
        assertNull(owner(32_500))
        nativeScope = Policy.hash("new-return-owner")
        report(status(), 32_600)
        val fresh = checkNotNull(owner(32_600))
        assertEquals(epoch, fresh.nativeEpoch)
        assertEquals(nativeScope, fresh.nativeScope)
        assertNotEquals(first, fresh)
    }

    @Test fun restrictedProbeNeedsFreshConfirmedNativeScopeAndModeDeadline() = restrictedProbe { fence, _ ->
        assertNull(controller.restrictedProbeOwner(fence, 32_000))
        report(status(), 32_000)
        assertEquals("configure", commands.single().getString("command"))
        assertNull(controller.restrictedProbeOwner(fence, 32_000))
        report(modeReport(), 33_000)
        val owner = checkNotNull(controller.restrictedProbeOwner(fence, 33_000))
        assertEquals(nativeScope, owner.nativeScope)
        assertNotEquals(policyScope, owner.nativeScope)
        assertNotEquals(scope.config, owner.nativeScope)
        assertEquals(epoch, owner.nativeEpoch)
        assertEquals(fence.choice.validUntil, owner.modeUntilBootMs)
        assertEquals("RestrictedProbeOwner([redacted])", owner.toString())
        assertNull(controller.restrictedProbeOwner(fence, 32_999))
        assertEquals(owner, controller.restrictedProbeOwner(fence, 62_999))
        assertNull(controller.restrictedProbeOwner(fence, 63_000))
        report(modeReport(), 64_000)
        assertEquals(owner, controller.restrictedProbeOwner(fence, 64_000))
        controller.modeOverrideUntil++
        assertNull(controller.restrictedProbeOwner(fence.copy(choice = fence.choice.copy(
            validUntil = controller.modeOverrideUntil)), 64_000))
        controller.modeOverrideUntil--
        assertNull(controller.restrictedProbeOwner(fence, 64_000))
        report(modeReport(), owner.modeUntilBootMs - 1)
        assertNotNull(controller.restrictedProbeOwner(fence, owner.modeUntilBootMs - 1))
        assertNull(controller.restrictedProbeOwner(fence, owner.modeUntilBootMs))
    }

    @Test fun restrictedProbeDiscardsCorruptBusyAndStaleReplies() = restrictedProbe { fence, _ ->
        var now = 32_000L
        for ((key, value) in listOf(
            "nativeEpoch" to epoch - 1, "nativeEpoch" to "3", "scope" to "bad", "policyScope" to scope.config,
            "modeUntilBootMs" to controller.modeOverrideUntil - 1, "modeUntilBootMs" to null,
            "modeUntilBootMs" to controller.modeOverrideUntil.toString(), "homeProofUntilBootMs" to 42L,
            "ready" to false, "ready" to "true", "running" to true, "running" to "false",
            "workAgeMs" to 1, "groupSelected" to "false", "code" to "not_ready", "receipt" to "foreign",
            "selectionToken" to 1L, "checkCompletedBootMs" to 1L, "checkCause" to "foreign",
            "hops" to null, "request" to "foreign", "group" to "stale", "extra" to "x".repeat(32_769),
        )) {
            report(modeReport(), ++now)
            assertNotNull(key, controller.restrictedProbeOwner(fence, now))
            report(modeReport().put(key, value), ++now)
            assertNull(key, controller.restrictedProbeOwner(fence, now))
        }
    }

    @Test fun restrictedProbeFencesPolicyActivationAndPhysicalOwnership() = restrictedProbe { fence, policy ->
        report(modeReport(), 32_000)
        val owner = checkNotNull(controller.restrictedProbeOwner(fence, 32_000))
        val path = fence.scope
        for (changed in listOf(path.copy(route = scope.copy(network = 4)), path.copy(route = scope.copy(activation = 4)),
            path.copy(route = scope.copy(engine = "other")), path.copy(physical = PhysicalPathToken()),
            path.copy(handle = 0), path.copy(boot = 3), path.copy(lease = path.lease - 1),
            path.copy(grantHash = Policy.hash("other")), path.copy(policyRevision = path.policyRevision + 1),
            path.copy(policyAuthority = Policy.hash("new")), path.copy(requireHandoffConfirmation = false)))
            assertNull(controller.restrictedProbeOwner(fence.copy(scope = changed), 32_000))
        val choice = fence.choice
        for (changed in listOf(choice.copy(source = "manual"), choice.copy(source = "assigned"),
            choice.copy(stamp = ""), choice.copy(effective = NetworkMode.CELLULAR), choice.copy(until = 45_000),
            choice.copy(validUntil = choice.validUntil - 1), choice.copy(scope = choice.scope.copy(epoch = 4))))
            assertNull(controller.restrictedProbeOwner(fence.copy(choice = changed), 32_000))
        controller.bind(scope, choice.effective, policy, 32_001, path.physical, choice.stamp)
        assertEquals(owner, controller.restrictedProbeOwner(fence, 32_001))
        val renewed = AdaptivePolicyBinding(policy.revision + 1, policy.contentHash, policy.semanticAuthority,
            path.lease + 10_000, policy.boot, cellularDetection = policy.cellularDetection, restrictedNetBird = policy.restrictedNetBird)
        controller.bind(scope, choice.effective, renewed, 32_002, path.physical, choice.stamp)
        val fresh = fence.copy(scope = path.copy(policyRevision = renewed.revision, lease = renewed.leaseDeadlineElapsed))
        assertNull(controller.restrictedProbeOwner(fresh, 32_002))
        report(modeReport(), 32_003)
        assertNull(controller.restrictedProbeOwner(fence, 32_003))
        assertEquals(owner, controller.restrictedProbeOwner(fresh, 32_003))
    }

    @Test fun restrictedProbeWaitsForCurrentEpochAfterInvalidation() = restrictedProbe { fence, _ ->
        val original = modeReport()
        report(original, 32_000)
        val first = checkNotNull(controller.restrictedProbeOwner(fence, 32_000))
        assertTrue(controller.awaitInvalidatedOwner(epoch + 1, 32_100))
        assertNull(controller.restrictedProbeOwner(fence, 32_100))
        report(original, 32_200)
        assertNull(controller.restrictedProbeOwner(fence, 32_200))
        epoch++
        report(modeReport(), 32_300)
        assertNull(controller.restrictedProbeOwner(fence, 32_300))
        nativeScope = Policy.hash("new-native-owner")
        report(modeReport(), 32_400)
        val current = checkNotNull(controller.restrictedProbeOwner(fence, 32_400))
        assertEquals(epoch, current.nativeEpoch)
        assertEquals(nativeScope, current.nativeScope)
        assertNotEquals(first, current)
        report(original, 32_500)
        assertNull(controller.restrictedProbeOwner(fence, 32_500))
        report(modeReport().put("scope", first.nativeScope), 32_600)
        assertNull(controller.restrictedProbeOwner(fence, 32_600))
    }

    @Test fun restrictedProbeWaitsForRouteCompletionAndIgnoresForeignResults() = restrictedProbe { fence, _ ->
        report(modeReport(), 32_000)
        val first = checkNotNull(controller.restrictedProbeOwner(fence, 32_000))
        val probe = checkNotNull(tick(32_000, unmetered = false, explore = false))
        assertNull(controller.restrictedProbeOwner(fence, 32_000))
        report(result(probe, "verified").put("modeUntilBootMs", first.modeUntilBootMs), 32_200)
        assertEquals("commit", commands.last().getString("command"))
        assertNull(controller.restrictedProbeOwner(fence, 32_200))
        val selected = result(probe, "selected", selected = true).put("modeUntilBootMs", first.modeUntilBootMs)
        report(selected, 32_400)
        assertEquals(first, controller.restrictedProbeOwner(fence, 32_400))
        report(selected, 42_400)
        assertEquals(first, controller.restrictedProbeOwner(fence, 42_400))
        report(JSONObject(selected.toString()).put("request", "other"), 42_500)
        assertNull(controller.restrictedProbeOwner(fence, 42_500))
        report(result(probe, "cancelled").put("modeUntilBootMs", first.modeUntilBootMs), 42_550)
        assertNull(controller.restrictedProbeOwner(fence, 42_550))
        report(modeReport(), 42_600)
        assertNull(controller.restrictedProbeOwner(fence, 42_600))
    }

    @Test fun delayedSelectionKeepsTheProbeTimeForStatusAndMaintenance() {
        // The payload completes at 1.2s. The bridge is polled at 3s, and selection
        // is acknowledged at 10s. None of those later events renews the payload.
        Harness(config(choices = 1)).use { h ->
            h.ready(1_000)
            val probe = checkNotNull(h.tick(1_000))
            h.report(h.result(probe, "verified").put("checkCompletedBootMs", 1_200L), 3_000)
            assertEquals("commit", h.commands.last().getString("command"))
            h.report(h.result(probe, "selected", selected = true).put("checkCompletedBootMs", 10_000L), 10_000)
            val row = h.view().getJSONArray("routes").getJSONObject(0)
            assertEquals(8_800L, row.getLong("ageMs"))
            assertTrue(h.view().getBoolean("requiredReady"))
            assertTrue(RouteSnapshot.readAt(true, true, h.scope, 121_200).getBoolean("requiredReady"))
            assertFalse(RouteSnapshot.readAt(true, true, h.scope, 121_201).getBoolean("requiredReady"))
            assertNull(h.tick(61_199, unmetered = false))
            assertNotNull(h.tick(61_200, unmetered = false))
        }
    }

    @Test fun malformedCompletionCannotSelectAndOlderReceiptsAgeFromStart() {
        for (bad in listOf<Any>(0L, 999L, 3_001L, "1200", 1_200.5, JSONObject.NULL)) {
            Harness(config(choices = 1)).use { h ->
                h.ready(1_000)
                val probe = checkNotNull(h.tick(1_000))
                h.report(h.result(probe, "verified").put("checkCompletedBootMs", bad), 3_000)
                assertEquals("discard", h.commands.last().getString("command"))
                assertFalse(h.view().getBoolean("requiredReady"))
            }
        }
        Harness(config(choices = 1)).use { h ->
            h.ready(1_000)
            val probe = checkNotNull(h.tick(1_000))
            h.selected(probe, 8_000)
            assertEquals(7_000L, h.view().getJSONArray("routes").getJSONObject(0).getLong("ageMs"))
        }
    }

    private fun prepareHealthy(h: Harness, latency: Long = 100): JSONObject {
        h.ready()
        val initial = checkNotNull(h.tick(1000))
        h.selected(initial, 1000, latency)
        for (step in 1..4) {
            val now = 1000L + step * 60000
            val confirmation = checkNotNull(h.tick(now))
            assertEquals(initial.getJSONArray("hops").toString(), confirmation.getJSONArray("hops").toString())
            h.selected(confirmation, now, latency)
        }
        return initial
    }

    @Test fun emptyReservePageKeepsIncumbentFreshAndResumesFromItsCursor() {
        val config = JSONObject(config(choices = 66))
        val wire = config.getJSONObject("adaptive_routes")
        val graph = JSONObject(String(Base64.getUrlDecoder().decode(wire.getString("graphB64")), Charsets.UTF_8))
        val hops = graph.getJSONArray("hops")
        for (index in 1..64) {
            hops.getJSONObject(index).put("entryModes", JSONArray().put(NetworkMode.CELLULAR.name))
        }
        wire.put("graphB64", b64(canonical(graph)))
        Harness(config.toString()).use { h ->
            val initial = prepareHealthy(h)
            assertEquals("hop-00", initial.getJSONArray("hops").getString(0))
            assertNull(h.tick(301_000)) // One optional page, no eligible reserve.
            for (now in 301_001L..541_001L step 60_000L) {
                val check = checkNotNull(h.tick(now)) { "Incumbent check due at $now" }
                assertEquals("hop-00", check.getJSONArray("hops").getString(0))
                h.selected(check, now)
                assertTrue(h.view().getBoolean("requiredReady"))
            }
            assertNull(h.tick(601_000))
            val reserve = checkNotNull(h.tick(601_001))
            assertEquals("hop-65", reserve.getJSONArray("hops").getString(0))
        }
    }

    @Test fun nativeHomeAdmissionNeedsTheExactLiveDeadlineAcrossRenewalAndExpiry() {
        Harness(config(choices = 1), NetworkMode.HOME_WIFI).use { h ->
            h.controller.homeProofUntil = 5_000
            h.report(h.status(), 1_000)
            val configure = h.commands.single()
            assertEquals("configure", configure.getString("command"))
            assertEquals("HOME_WIFI", configure.getString("mode"))
            assertEquals(5_000L, configure.getLong("homeProofUntilBootMs"))
            h.report(h.status().put("homeProofUntilBootMs", "5000"), 2_000)
            assertEquals(2, h.commands.size)
            assertNull(h.tick(2_000))
            h.controller.homeProofUntil = 8_000
            h.report(h.status().put("homeProofUntilBootMs", 5_000L), 3_000)
            assertEquals(8_000L, h.commands.last().getLong("homeProofUntilBootMs"))
            h.report(h.status().put("homeProofUntilBootMs", 8_000L), 4_000)
            assertNull(h.tick(8_000))
            h.report(h.status().put("homeProofUntilBootMs", 8_000L), 8_001)
            assertTrue(h.starts().isEmpty())
            assertEquals(3, h.commands.size)
        }
        Harness(config(choices = 1), NetworkMode.HOME_WIFI).use { h ->
            h.controller.homeProofUntil = 5_000
            h.report(h.status().put("homeProofUntilBootMs", 5_000L), 1_000)
            assertNotNull(h.tick(1_000))
        }
    }

    @Test fun otherPhysicalTransportStartsIndependentAdaptiveSearchAndRetiresWifiProof() {
        val other = PhysicalTransport.OTHER.adaptiveNetworkMode()
        assertEquals(NetworkMode.UNKNOWN, other)
        assertEquals(NetworkMode.WIFI, PhysicalTransport.WIFI.adaptiveNetworkMode())
        assertEquals(NetworkMode.CELLULAR, PhysicalTransport.CELLULAR.adaptiveNetworkMode())
        Harness(config(choices = 1)).use { h ->
            h.ready()
            val old = checkNotNull(h.tick(1000))
            val previous = h.result(old, "verified", latency = 10)
            val previousScope = h.policyScope
            h.rebind(h.scope.copy(network = h.scope.network + 1), mode = other)
            assertNotEquals(previousScope, h.policyScope)
            assertEquals("UNKNOWN", JSONObject(h.controller.controlFrame()).getString("mode"))
            h.report(previous, 2000)
            assertFalse(h.commands.any { it.optString("command") == "commit" })
            assertFalse(h.view().getBoolean("requiredReady"))
            h.epoch++
            h.nativeScope = Policy.hash("synthetic-other-physical-owner")
            h.ready(13000)
            val fresh = checkNotNull(h.tick(13000))
            h.selected(fresh, 13200, 30)
            assertTrue(h.view().getBoolean("requiredReady"))
        }
    }

    @Test fun contextEpochAndNewEngineFenceRejectStaleReports() {
        assertNull(ManagedAdaptiveRoutes.read(null))
        assertNull(ManagedAdaptiveRoutes.read("{\"outbounds\":[]}"))
        val unbound = checkNotNull(ManagedAdaptiveRoutes.read(config()))
        assertThrows(IllegalStateException::class.java) { unbound.controlFrame() }
        Harness(config(choices = 1)).use { h ->
            val frame = JSONObject(h.controller.controlFrame())
            assertEquals(setOf("schemaVersion", "scope", "mode"), frame.keys().asSequence().toSet())
            assertEquals(1, frame.getInt("schemaVersion")); assertEquals("WIFI", frame.getString("mode"))
            assertTrue(frame.getString("scope").matches(Regex("[a-f0-9]{64}")))
            h.epoch = 20; h.ready()
            val oldProbe = checkNotNull(h.tick(1000))
            val oldReport = h.result(oldProbe, "verified", 20)
            h.rebind(h.scope.copy(engine = "synthetic-engine-two"))
            assertNotEquals(frame.getString("scope"), h.policyScope)
            h.epoch = 1; h.nativeScope = Policy.hash("synthetic-native-owner-two"); h.ready(6000)
            val fresh = checkNotNull(h.tick(6000))
            val before = h.commands.size
            h.report(oldReport, 6100)
            h.report(h.result(fresh, "verified", 20).put("nativeEpoch", 0), 6200)
            h.report(h.result(fresh, "verified", 20).put("policyScope", "f".repeat(64)).put("nativeEpoch", 99), 6300)
            assertEquals(before, h.commands.size)
            h.selected(fresh, 6400, 20)
            assertTrue(h.view().getBoolean("requiredReady"))
            val priorPolicy = h.policyScope
            val priorStatus = h.status()
            h.rebind(h.scope.copy(network = h.scope.network + 1))
            h.report(priorStatus, 12000)
            val configure = h.commands.last()
            assertEquals("configure", configure.getString("command"))
            assertEquals(h.policyScope, configure.getString("scope")); assertNotEquals(priorPolicy, h.policyScope)
            h.epoch = 2; h.nativeScope = Policy.hash("synthetic-native-network-two"); h.ready(13000)
            val current = checkNotNull(h.tick(13000))
            val beforeLate = h.commands.size
            h.report(h.result(current, "verified", 20).put("nativeEpoch", 1), 13100)
            assertEquals(beforeLate, h.commands.size)
            h.selected(current, 13200, 20)
        }
    }

    @Test fun protectedWireBoundsPreserveOriginalSyntaxAndEscapedRootKeys() {
        val raw = config(choices = 1)
        val wire = JSONObject(raw).getJSONObject("adaptive_routes").toString()
        assertTrue(raw.contains(wire))
        val exact = "{" + " ".repeat(196608 - wire.toByteArray().size) + wire.drop(1)
        assertEquals(196608, exact.toByteArray().size)
        assertNotNull(ManagedAdaptiveRoutes.read(raw.replace(wire, exact)))
        val tooBig = "{ " + exact.drop(1)
        assertEquals(196609, tooBig.toByteArray().size)
        assertThrows(IllegalArgumentException::class.java) { ManagedAdaptiveRoutes.read(raw.replace(wire, tooBig)) }
        assertThrows(IllegalArgumentException::class.java) { ManagedAdaptiveRoutes.read(raw.replace("\"schemaVersion\":1", "\"schemaVersion\":1.0")) }
        assertNotNull(ManagedAdaptiveRoutes.read(raw.replace("\"adaptive_routes\":", "\"adap\\u0074ive_routes\":")))
    }

    @Test fun nativeBusyAndLostAcknowledgementsNeverReleaseAnUnknownOwner() {
        Harness(config(choices = 1)).use { h ->
            h.ready(); val probe = checkNotNull(h.tick(1000))
            h.report(h.result(probe, "probe_unavailable").put("running", true), 37001)
            assertTrue(h.controller.requiresRetirement())
            h.controller.force(); assertNull(h.tick(60000))
            h.report(h.result(probe, "probe_unavailable"), 60001)
            assertNull(h.tick(70000)); assertEquals(1, h.starts().size)
        }
        Harness(config(choices = 1)).use { h ->
            h.ready(); val probe = checkNotNull(h.tick(1000))
            val verified = h.result(probe, "verified", 20)
            h.report(verified, 1000)
            for (step in 1..7) h.report(JSONObject(verified.toString()), 1000L + step * 1000)
            val settlements = h.commands.filter { it.getString("command") in setOf("commit", "discard") }
            assertEquals(4, settlements.count { it.getString("command") == "commit" })
            assertEquals(3, settlements.count { it.getString("command") == "discard" })
            assertTrue(settlements.all { it.getString("request") == probe.getString("request") && it.getString("receipt") == verified.getString("receipt") })
            assertTrue(h.controller.requiresRetirement()); h.controller.force(); assertNull(h.tick(100000))
            assertEquals(1, h.starts().size)
        }
        Harness(config(choices = 1)).use { h ->
            h.ready(); val unknown = checkNotNull(h.tick(1000))
            h.report(h.status().put("request", "unknown-ack"), 10000)
            assertNull(h.tick(20000))
            h.report(h.status().put("request", "unknown-ack"), 37001)
            assertTrue(h.controller.requiresRetirement())
            // This rebind models a separately confirmed physical host exit;
            // the test itself does not establish that physical acceptance.
            h.rebind(h.scope.copy(engine = "confirmed-new-owner"))
            h.epoch = 1; h.nativeScope = Policy.hash("confirmed-new-native"); h.ready(43000)
            val retry = checkNotNull(h.tick(43000))
            assertEquals(unknown.getJSONArray("hops").toString(), retry.getJSONArray("hops").toString())
        }
        Harness(config(choices = 1)).use { h ->
            h.ready(); checkNotNull(h.tick(1000))
            h.rebind(h.scope.copy(network = h.scope.network + 1)); h.epoch = 2
            h.nativeScope = Policy.hash("old-worker-retains-ownership-after-context-change")
            h.report(h.status(running = true).put("workAgeMs", 36001), 37001)
            assertTrue(h.controller.requiresRetirement())
            h.report(h.status(running = false).put("workAgeMs", 0), 38000)
            h.controller.force(); assertNull(h.tick(43000)); assertEquals(1, h.starts().size)
        }
    }

    @Test fun malformedProbeTimingCannotStartOrSteerASelection() {
        fun rejectTimings(h: Harness, probe: JSONObject, at: Long) {
            val before = h.commands.size
            for (value in listOf("1", 1.0, 0.5, -0.5, false, JSONObject.NULL, -1L, 12_000, Long.MAX_VALUE)) {
                h.report(h.result(probe, "verified").put("probeMs", value), at)
                assertEquals(before, h.commands.size)
            }
        }
        Harness(config()).use { h ->
            h.ready()
            val first = checkNotNull(h.tick(1_000))
            rejectTimings(h, first, 1_000)
            assertFalse(h.view().getBoolean("requiredReady"))
            h.selected(first, 1_000, 0)
            h.expectStability("INSUFFICIENT", 1)
        }
        Harness(config()).use { h ->
            val active = prepareHealthy(h)
            val reserve = checkNotNull(h.tick(301_000))
            assertNotEquals(hopsOf(active), hopsOf(reserve))
            rejectTimings(h, reserve, 301_000)
            discardVerified(h, reserve, 301_000, 11_999)
            assertEquals(hopsOf(active), hopsOf(checkNotNull(h.tick(306_000))))
        }
    }

    @Test fun freshBoundReceiptCommitsOnceAndRejectsWrongPaths() {
        Harness(config()).use { h ->
            h.ready(); val probe = checkNotNull(h.tick(1000)); val initial = h.commands.size
            h.report(h.result(probe, "verified", 20).put("hops", JSONArray().put("wrong-hop")), 1000)
            h.report(h.result(probe, "verified", 20).put("group", "wrong-group"), 1000)
            h.report(h.result(probe, "verified", 20).also { it.remove("probeMs") }, 1000)
            h.report(h.result(probe, "verified", 12000), 1000)
            h.report(h.result(probe, "verified", 20).put("receipt", "not-a-proof"), 1000)
            assertEquals(initial, h.commands.size); assertFalse(h.view().getBoolean("requiredReady"))
            val verified = h.result(probe, "verified", 20, elapsed = 29999)
            h.report(verified, 1000)
            val commit = h.commands.last()
            assertEquals("commit", commit.getString("command")); assertEquals(probe.getString("request"), commit.getString("request"))
            assertEquals(h.nativeScope, commit.getString("scope")); assertEquals(h.epoch, commit.getLong("nativeEpoch"))
            assertEquals(verified.getString("receipt"), commit.getString("receipt"))
            h.report(JSONObject(verified.toString()), 1001)
            h.report(JSONObject(verified.toString()).put("receipt", "a".repeat(64)), 1002)
            assertEquals(1, h.commands.count { it.getString("command") == "commit" })
            h.report(h.result(probe, "selected", 20, selected = true), 1003)
            h.report(verified, 3000)
            h.report(h.result(probe, "selected", 20, selected = true), 3001)
            assertEquals(1, h.commands.count { it.getString("command") == "commit" })
            assertTrue(h.view().getBoolean("requiredReady"))
            assertEquals(20, h.view().getJSONArray("routes").getJSONObject(0).getInt("latencyMs"))
        }
    }

    @Test fun roundRobinAndMinuteBudgetRemainSharedAcrossGroups() {
        Harness(config(groupCount = 3, choices = 1)).use { h ->
            h.ready()
            for (i in 0 until 8) {
                val now = 1000L + i * 5000
                val probe = checkNotNull(h.tick(now))
                h.report(h.result(probe, "probe_unavailable"), now)
            }
            assertEquals(listOf("group-02", "group-00", "group-01", "group-02", "group-00", "group-01", "group-02", "group-00"), h.starts().map { it.getString("group") })
            assertNull(h.tick(41000)); assertNull(h.tick(60000))
            assertEquals("group-01", checkNotNull(h.tick(61000)).getString("group"))
            assertEquals(9, h.starts().size)
        }
    }
    @Test fun manualGroupRecheckKeepsOtherHealthyGroupsOnTheirOriginalCadence() {
        Harness(config(groupCount=2,choices=1)).use {h->
            h.ready()
            h.selected(checkNotNull(h.tick(1000)),1000)
            h.selected(checkNotNull(h.tick(6000)),6000)
            val original=h.scope
            assertFalse(h.controller.requestGroupCheck(original.copy(network=original.network+1),"managed-00"))
            assertFalse(h.controller.requestGroupCheck(original,"missing"))
            repeat(3) {assertTrue(h.controller.requestGroupCheck(original,"managed-00"))}
            assertEquals(2,h.starts().size)
            assertNull(h.tick(6500,false,false))
            val chosen=checkNotNull(h.tick(11000,false,false))
            assertEquals("group-00",chosen.getString("group"))
            h.selected(chosen,11000)
            assertNull(h.tick(16000,false,false))
            assertEquals(3,h.starts().size)
        }
    }

    @Test fun addressedManualRequiresAnIdleOwnerAndConfirmsOnlyTheRequestedIncumbent() {
        Harness(config(groupCount=2,choices=1)).use {h->
            val ticket=java.util.UUID.randomUUID().toString()
            val outcomes=mutableListOf<String>()
            fun request(now:Long,tag:String="managed-00",scope:RouteScope=h.scope,id:String=ticket) =
                h.controller.requestAddressedManual(scope,tag,id,now) {outcomes+=it}
            assertFalse(request(1_000))
            h.ready()
            assertFalse(request(1_000))
            val other=checkNotNull(h.tick(1_000))
            assertEquals("group-01",other.getString("group"))
            h.selected(other,1_000)
            val first=checkNotNull(h.tick(6_000))
            assertFalse(request(6_000,tag="managed-01"))
            h.selected(first,6_000)
            assertFalse(request(10_999))
            assertFalse(request(11_000,scope=h.scope.copy(network=h.scope.network+1)))
            assertFalse(request(11_000,tag="missing"))
            assertFalse(request(11_000,id="not-a-ticket"))
            assertTrue(request(11_000))
            assertFalse(request(11_000,tag="managed-01",id=java.util.UUID.randomUUID().toString()))
            assertNull(h.manualStatus())
            assertFalse(RouteSnapshot.canCancelAdaptiveManual(h.scope.intent,ticket))
            assertEquals(2,h.starts().size)
            val probe=checkNotNull(h.tick(11_000,false,false))
            assertEquals("group-00",probe.getString("group"))
            assertEquals(hopsOf(first),hopsOf(probe))
            assertNotEquals(ticket,probe.getString("request"))
            assertEquals("commit",h.measured(probe,11_100,12).getString("command"))
            assertTrue(outcomes.isEmpty())
            assertFalse(h.cancelManual(ticket,11_200))
            val ack=h.result(probe,"selected",selected=true)
            h.report(ack,11_300)
            h.report(ack,11_400)
            assertEquals(listOf("finished"),outcomes)
            assertNull(h.manualStatus())
            assertNull(h.tick(16_000,false,false))
            assertEquals(3,h.starts().size)
        }
    }

    @Test fun addressedManualTicketStaysPrivateWhileLocalManualControlRemainsAvailable() {
        Harness(config(choices=1)).use {h->
            h.ready()
            h.selected(checkNotNull(h.tick(1_000)),1_000)
            val ticket=java.util.UUID.randomUUID().toString()
            val results=mutableListOf<String>()
            fun assertPrivate() {
                assertNull(h.manualStatus())
                assertNull(h.manualStatus(own=false))
                assertFalse(RouteSnapshot.canCancelAdaptiveManual(h.scope.intent,ticket))
                assertFalse(h.view(includeIngressDependencies=true,includeStability=true).toString().contains(ticket))
                assertTrue(h.frames.none {it.contains(ticket)})
            }
            assertTrue(h.controller.requestAddressedManual(h.scope,"managed-00",ticket,6_000) {results+=it})
            assertPrivate()
            val probe=checkNotNull(h.tick(6_000,false,false))
            assertPrivate()
            assertTrue(h.cancelManual(ticket,6_100))
            assertPrivate()
            h.report(h.result(probe,"cancelled",selected=true).put("checkCode",""),6_200)
            assertPrivate()
            assertEquals(listOf("cancelled"),results)
            assertTrue(h.controller.requestGroupCheck(h.scope,"managed-00",manual=true))
            val local=checkNotNull(h.manualStatus()).getString("ticket")
            assertNotEquals(ticket,local)
            assertTrue(RouteSnapshot.canCancelAdaptiveManual(h.scope.intent,local))
            assertFalse(h.cancelManual(ticket,6_300))
            assertTrue(h.cancelManual(local,6_300))
            assertEquals(listOf("cancelled"),results)
        }
    }

    @Test fun addressedManualCancellationNeverBorrowsATicketOrAcceptsALateResult() {
        Harness(config(choices=1)).use {h->
            h.ready()
            h.selected(checkNotNull(h.tick(1_000)),1_000)
            val results=mutableListOf<String>()
            fun request(ticket:String,now:Long) =
                h.controller.requestAddressedManual(h.scope,"managed-00",ticket,now) {results+=it}
            val first=java.util.UUID.randomUUID().toString()
            assertTrue(h.controller.requestGroupCheck(h.scope,"managed-00",manual=true))
            val local=checkNotNull(h.manualStatus()).getString("ticket")
            assertFalse(request(first,6_000))
            assertFalse(h.cancelManual(first,6_000))
            assertTrue(h.cancelManual(local,6_000))
            assertTrue(request(first,6_000))
            assertTrue(h.cancelManual(first,6_100))
            assertEquals(listOf("cancelled"),results)
            assertEquals(1,h.starts().size)
            val second=java.util.UUID.randomUUID().toString()
            assertTrue(request(second,6_200))
            val probe=checkNotNull(h.tick(6_200,false,false))
            assertFalse(h.cancelManual(first,6_300))
            assertTrue(h.cancelManual(second,6_400))
            h.report(h.result(probe,"verified"),6_500)
            val ack=h.result(probe,"cancelled",selected=true).put("checkCode","")
            h.report(JSONObject(ack.toString()).put("running",true),6_600)
            assertEquals(listOf("cancelled"),results)
            h.report(ack,6_700)
            h.report(ack,6_800)
            h.report(h.result(probe,"selected",selected=true),6_900)
            assertEquals(listOf("cancelled","cancelled"),results)
            assertEquals(1,h.commands.count {it.optString("command")=="commit"})
            assertNull(h.manualStatus())
        }
    }

    @Test fun addressedManualCannotRestartItsClockAfterQueueOrAdmissionDelay() {
        Harness(config(choices=1)).use {h->
            h.ready()
            h.selected(checkNotNull(h.tick(1_000)),1_000,100)
            val outcomes=mutableListOf<String>()
            val ticket=java.util.UUID.randomUUID().toString()
            fun submit(issued:Long)=h.controller.requestAddressedManual(
                h.scope,"managed-00",ticket,6_000,issued) {outcomes+=it}
            assertFalse(submit(6_001))
            assertFalse(submit(999))
            assertTrue(submit(1_000))
            assertNull(h.tick(6_001,false,false))
            assertEquals(listOf("stale"),outcomes)
            assertEquals(1,h.starts().size)
        }
    }

    @Test fun addressedManualExpiryCannotRefreshEvidenceOrFinishTwice() {
        for(commitSent in listOf(false,true))Harness(config(choices=1)).use {h->
            h.ready()
            h.selected(checkNotNull(h.tick(1_000)),1_000,100)
            val outcomes=mutableListOf<String>()
            val ticket=java.util.UUID.randomUUID().toString()
            assertTrue(h.controller.requestAddressedManual(h.scope,"managed-00",ticket,6_000) {outcomes+=it})
            val probe=checkNotNull(h.tick(6_000,false,false))
            if(commitSent)assertEquals("commit",h.measured(probe,6_100,20).getString("command"))
            assertNull(h.tick(36_000,false,false))
            assertEquals(listOf("stale"),outcomes)
            assertNull(h.manualStatus())
            if(commitSent) {
                h.report(h.result(probe,"selected",selected=true),36_100)
            } else {
                assertEquals("discard",h.measured(probe,36_100,20).getString("command"))
                h.report(h.result(probe,"discarded"),36_200)
            }
            val row=h.view().getJSONArray("routes").getJSONObject(0)
            assertEquals(100,row.getInt("latencyMs"))
            assertTrue(row.getLong("ageMs")>=35_000)
            assertEquals(listOf("stale"),outcomes)
        }
    }

    @Test fun addressedManualLosesAuthorityOnOwnerChangeLeaseExpiryOrRejectedDispatch() {
        for(change in listOf("network","native","lease","rejected","guard"))Harness(config(choices=1)).use {h->
            val policy=AdaptivePolicyBinding(4,h.scope.config,Policy.hash("fixture-authority"),7_000,1)
            h.controller.bind(h.scope,NetworkMode.WIFI,policy,1_000)
            h.ready()
            h.selected(checkNotNull(h.tick(1_000)),1_000)
            val outcomes=mutableListOf<String>()
            val ticket=java.util.UUID.randomUUID().toString()
            assertTrue(h.controller.requestAddressedManual(h.scope,"managed-00",ticket,6_000) {outcomes+=it})
            if(change=="guard") {
                h.controller.tickGuarded(6_000,false,false,{false}) {fail("lost guard dispatched")}
            } else {
                val probe=checkNotNull(h.tick(6_000,false,false))
                val late=h.result(probe,"verified")
                when(change) {
                    "network" -> h.rebind(h.scope.copy(network=h.scope.network+1))
                    "native" -> assertTrue(h.controller.awaitInvalidatedOwner(h.epoch+1,6_100))
                    "lease" -> assertNull(h.tick(7_000,false,false))
                    "rejected" -> h.controller.rejectAdmission(AdaptiveHandoff.Rejection(probe.getString("request"),
                        probe.getLong("nativeEpoch"),probe.getString("scope")),6_100)
                }
                h.report(late,7_100)
            }
            assertEquals(change,listOf("stale"),outcomes)
            assertNull(h.manualStatus())
            assertEquals(1,h.commands.count {it.optString("command")=="commit"})
        }
    }

    @Test fun addressedManualFinishedDoesNotCertifyThePath() {
        Harness(config(choices=1)).use {h->
            h.ready()
            h.selected(checkNotNull(h.tick(1_000)),1_000)
            val outcomes=mutableListOf<String>()
            assertTrue(h.controller.requestAddressedManual(h.scope,"managed-00",java.util.UUID.randomUUID().toString(),6_000) {outcomes+=it})
            val probe=checkNotNull(h.tick(6_000,false,false))
            h.report(h.result(probe,"check_failed",selected=true).put("checkCode","dial_failed")
                .put("checkCompletedBootMs",6_100L),6_200)
            assertEquals(listOf("finished"),outcomes)
            assertFalse(h.view().getBoolean("requiredReady"))
            assertFalse(h.controller.requestAddressedManual(h.scope,"managed-00",java.util.UUID.randomUUID().toString(),11_000) {outcomes+=it})
            assertNull(h.manualStatus())
        }
    }

    @Test fun queuedManualCancellationFencesOldStampsAndDoesNotBorrowBackgroundWork() {
        Harness(config(groupCount=2,choices=1)).use { h ->
            h.ready()
            assertTrue(h.controller.requestGroupCheck(h.scope,"managed-00",manual=true))
            assertNull(h.manualStatus())
            h.selected(checkNotNull(h.tick(1_000)),1_000)
            h.selected(checkNotNull(h.tick(6_000)),6_000)
            assertTrue(h.controller.requestGroupCheck(h.scope,"managed-00",manual=true))
            val first=checkNotNull(h.manualStatus()).getString("ticket")
            assertNull(h.manualStatus(own=false))
            assertTrue(RouteSnapshot.canCancelAdaptiveManual(h.scope.intent,first))
            assertFalse(h.cancelManual(first,6_100,h.scope.copy(network=h.scope.network+1)))
            assertTrue(h.cancelManual(first,6_100))
            assertNull(h.manualStatus())
            assertNull(h.tick(11_000,false,false))
            assertTrue(h.controller.requestGroupCheck(h.scope,"managed-01"))
            val background=checkNotNull(h.tick(11_000,false,false))
            assertTrue(h.controller.requestGroupCheck(h.scope,"managed-01",manual=true))
            assertNull(h.manualStatus())
            assertFalse(h.cancelManual(first,11_100))
            assertTrue(h.controller.requestGroupCheck(h.scope,"managed-00",manual=true))
            val replacement=checkNotNull(h.manualStatus()).getString("ticket")
            assertNotEquals(first,replacement)
            assertFalse(h.cancelManual(first,11_100))
            assertTrue(h.cancelManual(replacement,11_200))
            assertTrue(h.commands.none {it.optString("command")=="cancel"})
            assertEquals("commit",h.measured(background,11_300,90).getString("command"))
            h.report(h.result(background,"selected",selected=true),11_400)
            assertTrue(h.view().getBoolean("requiredReady"))
        }
    }

    @Test fun cancelledManualProbeKeepsTheSelectedPathAndRejectsItsLateFrames() {
        Harness(config(choices=1)).use { h ->
            h.ready()
            h.selected(checkNotNull(h.tick(1_000)),1_000)
            val ready=h.view().getJSONArray("routes").getJSONObject(0)
            assertTrue(h.controller.requestGroupCheck(h.scope,"managed-00",manual=true))
            val ticket=checkNotNull(h.manualStatus()).getString("ticket")
            val manual=checkNotNull(h.tick(6_000,false,false))
            assertTrue(h.cancelManual(ticket,6_100))
            val cancel=h.commands.last()
            assertEquals(setOf("command","request","nativeEpoch","scope"),cancel.keys().asSequence().toSet())
            assertEquals("cancel",cancel.getString("command"))
            assertEquals(manual.getString("request"),cancel.getString("request"))
            assertTrue(checkNotNull(h.manualStatus()).getBoolean("cancelling"))
            assertFalse(RouteSnapshot.canCancelAdaptiveManual(h.scope.intent,ticket))
            assertFalse(h.cancelManual(ticket,6_200))
            h.report(h.result(manual,"verified",latency=10,selected=true),6_300)
            h.report(h.result(manual,"selected",latency=10,selected=true),6_400)
            assertEquals(1,h.commands.count {it.optString("command")=="commit"})
            h.report(h.result(manual,"cancelled",selected=true).put("checkCode","").put("running",true),6_450)
            assertTrue(checkNotNull(h.manualStatus()).getBoolean("cancelling"))
            h.report(h.result(manual,"cancelled",selected=true).put("checkCode",""),6_500)
            assertNull(h.manualStatus())
            assertEquals(ready.getInt("latencyMs"),h.view().getJSONArray("routes").getJSONObject(0).getInt("latencyMs"))
            assertTrue(h.view().getBoolean("requiredReady"))
            assertNull(h.tick(11_000,false,false))
            assertTrue(h.controller.requestGroupCheck(h.scope,"managed-00",manual=true))
            val rejectedTicket=checkNotNull(h.manualStatus()).getString("ticket")
            val rejected=checkNotNull(h.tick(11_000,false,false))
            assertTrue(h.cancelManual(rejectedTicket,11_100))
            h.controller.rejectAdmission(AdaptiveHandoff.Rejection(rejected.getString("request"),
                rejected.getLong("nativeEpoch"),rejected.getString("scope")),11_200)
            assertNull(h.manualStatus())
            assertTrue(h.view().getBoolean("requiredReady"))
        }
    }

    @Test fun hourBudgetSurvivesContextRebindAndForce() {
        Harness(config(choices = 1)).use { h ->
            h.ready(); var now = 1000L; var attempts = 0
            while (h.starts().size < 128 && attempts++ < 1000) {
                h.tick(now)?.let { h.report(h.result(it, "probe_unavailable"), now) }
                now += 5000
            }
            assertEquals(128, h.starts().size); assertTrue(now < 3_601_000)
            h.controller.force(); assertNull(h.tick(now))
            h.rebind(h.scope.copy(network = h.scope.network + 1)); h.epoch = 2
            h.nativeScope = Policy.hash("budget-preserved-network"); h.ready(now + 1000)
            h.controller.force(); assertNull(h.tick(now + 5000))
            val resumed = checkNotNull(h.tick(3_601_000))
            assertEquals(129, h.starts().size); assertEquals("hop-00", resumed.getJSONArray("hops").getString(0))
        }
    }

    @Test fun healthyMeteredModesConfirmCurrentWithoutExploration() {
        for (capacity in listOf(Int.MIN_VALUE, -1, 0, 24, 25, 100, 101)) {
            assertEquals(capacity in 25..100, allowOptionalRouteProbe(false, false, capacity))
            assertFalse(allowOptionalRouteProbe(true, false, capacity))
            assertFalse(allowOptionalRouteProbe(false, true, capacity))
        }
        // Check both the fresh-confirmation and the statistical threshold.
        // Incumbent maintenance must not be delayed by a constrained reserve.
        for ((unmetered, power) in listOf(false to true, true to false)) {
            for (count in listOf(2, 4)) Harness(config()).use { h ->
                val current = prepareHealthy(h)
                for (i in 0 until count) {
                    val at = 301_000L + i * 5_000L
                    val reserve = checkNotNull(h.tick(at))
                    assertNotEquals(hopsOf(current), hopsOf(reserve))
                    assertEquals("discard", h.measured(reserve, at, 40).getString("command"))
                    h.report(h.result(reserve, "discarded", latency = 40, selected = true), at)
                }
                val due = 301_000L + count * 5_000L
                val check = checkNotNull(h.tick(due, unmetered, power))
                assertEquals(hopsOf(current), hopsOf(check))
                h.selected(check, due, 100)
                assertNull(h.tick(due + 5_000))
            }
        }
        Harness(config()).use { h ->
            val current = prepareHealthy(h)
            var checked = false
            h.controller.tickBudgeted(301000, true, true, { true }, { checked = true; false }) { _, _ ->
                fail("optional probe dispatched after its power budget expired")
                false
            }
            assertTrue(checked)
            assertEquals(hopsOf(current), hopsOf(checkNotNull(h.tick(311000, true, false))))
        }
        for (interruption in listOf("admission", "waiting", "report")) {
            for (count in listOf(2, 4)) Harness(config()).use { h ->
                val current = prepareHealthy(h)
                for (i in 0 until count) {
                    val at = 301_000L + i * 5_000L
                    val reserve = checkNotNull(h.tick(at))
                    assertEquals("discard", h.measured(reserve, at, 40).getString("command"))
                    h.report(h.result(reserve, "discarded", latency = 40, selected = true), at)
                }
                val due = 301_000L + count * 5_000L
                var allowed = interruption != "admission"
                var submitted: JSONObject? = null
                h.controller.tickBudgeted(due, true, true, { true }, { allowed }) { raw, _ ->
                    submitted = JSONObject(JSONObject(raw).getString("commandJson"))
                    true
                }
                if (interruption == "admission") {
                    assertNull(submitted)
                } else {
                    val interrupted = checkNotNull(submitted)
                    if (interruption == "waiting") assertNull(h.tick(due + 1_000, false, false))
                    if (interruption == "report") allowed = false
                    assertEquals("discard", h.measured(interrupted, due + 2_000, 40).getString("command"))
                    h.report(h.result(interrupted, "discarded", latency = 40, selected = true), due + 2_000)
                }
                val next = checkNotNull(h.tick(due + 6_000))
                assertEquals(hopsOf(current), hopsOf(next))
                h.selected(next, due + 6_000)
                assertNull(h.tick(due + 11_000))
            }
        }
        for ((mode, unmetered, explore) in listOf(Triple(NetworkMode.CELLULAR, false, true), Triple(NetworkMode.CELLULAR_RESTRICTED, false, true), Triple(NetworkMode.WIFI, true, false))) {
            Harness(config(), mode).use { h ->
                h.ready(); val first = checkNotNull(h.tick(1000, unmetered, explore)); h.selected(first, 1000, 100)
                for (i in 1..8) {
                    val now = 1000L + i * 60000
                    val current = checkNotNull(h.tick(now, unmetered, explore))
                    assertEquals(first.getJSONArray("hops").toString(), current.getJSONArray("hops").toString())
                    h.selected(current, now, 100)
                    assertNull(h.tick(now + 30000, unmetered, explore))
                }
            }
        }
    }

    private fun discardVerified(h: Harness, probe: JSONObject, at: Long, latency: Long) {
        assertEquals("discard", h.measured(probe, at, latency).getString("command"))
        h.report(h.result(probe, "discarded", latency = latency, selected = true), at)
    }

    // A was selected, B won by latency, then B returned to A's latency band.
    // Revisit A at the ordinary five-minute exploration deadline. The initial
    // A measurement has aged out; nine later confirmations are still live.
    private fun formerIncumbent(h: Harness, recent: Int = 9): List<String> {
        h.ready()
        val first = checkNotNull(h.tick(1_000))
        val a = hopsOf(first)
        h.selected(first, 1_000)
        for (i in recent - 1 downTo 0) {
            val at = 251_000L - 25_000L * i
            h.controller.force()
            val probe = checkNotNull(h.tick(at))
            assertEquals(a, hopsOf(probe))
            h.selected(probe, at)
        }
        val reserve = checkNotNull(h.tick(311_000))
        val b = hopsOf(reserve)
        assertNotEquals(a, b)
        discardVerified(h, reserve, 311_000, 80)
        for (at in 316_000L..326_000L step 5_000L) {
            val confirmation = checkNotNull(h.tick(at))
            assertEquals(b, hopsOf(confirmation))
            discardVerified(h, confirmation, at, 80)
        }
        h.selected(checkNotNull(h.tick(331_000)), 331_000, 80)
        for (i in 1..4) {
            val at = 331_000L + 60_000L * i
            val check = checkNotNull(h.tick(at))
            assertEquals(b, hopsOf(check))
            h.selected(check, at)
        }
        h.expectStability("STEADY", 5)
        return a
    }

    @Test fun confidenceTiePromotesFormerIncumbentOnlyAfterThreeLiveConfirmations() {
        Harness(config()).use { h ->
            val a = formerIncumbent(h)
            for (at in listOf(631_000L, 636_000L)) {
                val probe = checkNotNull(h.tick(at))
                assertEquals(a, hopsOf(probe))
                discardVerified(h, probe, at, 124)
            }
            val third = checkNotNull(h.tick(641_000))
            assertEquals(a, hopsOf(third))
            h.selected(third, 641_000, 124)
            val row = h.view().getJSONArray("routes").getJSONObject(0)
            assertEquals(JSONArray(a).toString(), row.getJSONArray("measuredPath").toString())
            assertEquals(124L, row.getLong("latencyMs"))
            h.expectStability("STEADY", 5)
        }
    }

    @Test fun confidenceCannotOverrideLatencyBandUnknownCostOrInsufficientHistory() {
        val mixed = JSONObject(config())
        val wire = mixed.getJSONObject("adaptive_routes")
        val catalogue = JSONObject(String(Base64.getUrlDecoder().decode(wire.getString("catalogueB64")), Charsets.UTF_8))
        catalogue.getJSONObject("hop-00").put("type", "socks").put("version", "5")
        wire.put("catalogueB64", b64(canonical(catalogue)))
        for ((raw, count, latency) in listOf(Triple(config(), 9, 125L), Triple(config(), 8, 100L),
                Triple(mixed.toString(), 9, 100L))) {
            Harness(raw).use { h ->
                val a = formerIncumbent(h, count)
                val probe = checkNotNull(h.tick(631_000))
                assertEquals(a, hopsOf(probe))
                discardVerified(h, probe, 631_000, latency)
                assertNotEquals(a, hopsOf(checkNotNull(h.tick(636_000))))
            }
        }
    }

    @Test fun confidenceDoesNotLendConfirmationsToALatencySwitch() {
        Harness(config()).use { h ->
            val a = formerIncumbent(h)
            for (i in 0..3) {
                val at = 631_000L + i * 5_000L
                val probe = checkNotNull(h.tick(at))
                assertEquals(a, hopsOf(probe))
                discardVerified(h, probe, at, if (i < 2) 100 else 80)
            }
            val third = checkNotNull(h.tick(651_000))
            assertEquals(a, hopsOf(third))
            h.selected(third, 651_000, 80)
        }
    }

    @Test fun latencyBandTieKeepsTheMoreConfidentIncumbent() {
        Harness(config()).use { h ->
            h.ready()
            val first = checkNotNull(h.tick(1_000))
            val incumbent = hopsOf(first)
            h.selected(first, 1_000, 49)
            for (at in 51_000L..251_000L step 25_000L) {
                h.controller.force()
                val check = checkNotNull(h.tick(at))
                assertEquals(incumbent, hopsOf(check))
                h.selected(check, at, 49)
            }
            h.expectStability("STEADY", 5)
            val reserve = checkNotNull(h.tick(311_000))
            assertNotEquals(incumbent, hopsOf(reserve))
            // 49 -> 30 ms clears both raw margins but stays in the same band.
            // Ten verified incumbent samples outrank a single reserve observation.
            discardVerified(h, reserve, 311_000, 30)
            val recheck = checkNotNull(h.tick(316_000))
            assertEquals(incumbent, hopsOf(recheck))
            h.selected(recheck, 316_000, 49)
            h.expectStability("STEADY", 5)
        }
    }

    @Test fun latencySwitchRequiresThreeFreshSignificantComparableSamples() {
        for ((baseline, candidate) in listOf(100L to 80L, 60L to 44L, 50L to 34L)) {
            Harness(config()).use { h ->
                val first = prepareHealthy(h, baseline)
                val reserve = checkNotNull(h.tick(301000))
                assertNotEquals(first.getJSONArray("hops").toString(), reserve.getJSONArray("hops").toString())
                assertEquals("discard", h.measured(reserve, 301000, candidate, elapsed = 29999).getString("command"))
                h.report(h.result(reserve, "discarded", latency = candidate, selected = true), 301000)
                val second = checkNotNull(h.tick(306000))
                assertEquals(reserve.getJSONArray("hops").toString(), second.getJSONArray("hops").toString())
                assertNotEquals(reserve.getString("request"), second.getString("request"))
                assertEquals("discard",h.measured(second,306000,candidate).getString("command"))
                h.report(h.result(second,"discarded",latency=candidate,selected=true),306000)
                val third=checkNotNull(h.tick(311000))
                assertEquals(second.getJSONArray("hops").toString(),third.getJSONArray("hops").toString())
                assertNotEquals(second.getString("request"),third.getString("request"))
                discardVerified(h,third,311000,candidate)
                val fourth=checkNotNull(h.tick(316000))
                assertEquals(hopsOf(reserve), hopsOf(fourth))
                assertNotEquals(third.getString("request"),fourth.getString("request"))
                discardVerified(h,fourth,316000,candidate)
                val fifth=checkNotNull(h.tick(321000))
                assertEquals(hopsOf(reserve), hopsOf(fifth))
                assertNotEquals(fourth.getString("request"),fifth.getString("request"))
                h.selected(fifth,321000,candidate)
                val view = h.view().getJSONArray("routes").getJSONObject(0)
                assertEquals(candidate, view.getLong("latencyMs"))
                assertEquals(second.getJSONArray("hops").toString(), view.getJSONArray("measuredPath").toString())
            }
        }
        for ((baseline, candidate) in listOf(100L to 81L, 60L to 45L, 49L to 30L)) {
            Harness(config()).use { h ->
                val first = prepareHealthy(h, baseline)
                val reserve = checkNotNull(h.tick(301000))
                assertEquals("discard", h.measured(reserve, 301000, candidate).getString("command"))
                h.report(h.result(reserve, "discarded", latency = candidate, selected = true), 301000)
                val confirmation = checkNotNull(h.tick(306000))
                assertEquals(first.getJSONArray("hops").toString(), confirmation.getJSONArray("hops").toString())
            }
        }
    }

    @Test fun threeAttributedFailuresLetAStableSlowerReserveReplaceTheRecoveredIncumbent() {
        expectStableSlowerReplacement(config())
    }

    @Test fun degradedSingleProxyCanYieldToASlowerIndependentChain() {
        expectStableSlowerReplacement(competingExitConfig(shared = false))
    }

    private fun expectStableSlowerReplacement(raw: String) {
        Harness(raw).use { h ->
            h.ready()
            val initial = checkNotNull(h.tick(1000))
            h.selected(initial, 1000, 20)
            val primary = initial.getJSONArray("hops").toString()
            var failures = 0
            var recoveredAt = 0L
            for (now in 121000L..291000L step 5000) {
                val probe = h.tick(now) ?: continue
                if (probe.getJSONArray("hops").toString() != primary) {
                    h.report(h.result(probe, "probe_unavailable", selected = true), now)
                } else if (failures < 3) {
                    h.report(h.result(probe, "exit_mismatch", selected = true), now)
                    failures++
                } else {
                    h.selected(probe, now, 20)
                    recoveredAt = now
                    break
                }
            }
            assertEquals(3, failures)
            assertTrue("primary needs a fresh recovery sample before exploration", recoveredAt in 181000L..291000L)
            h.expectStability("DEGRADED", 5)
            val exploreAt = maxOf(301000L, recoveredAt + 60000L)
            for (i in 0..4) {
                val now = exploreAt + i * 5000L
                val reserve = checkNotNull(h.tick(now))
                assertNotEquals(primary, reserve.getJSONArray("hops").toString())
                if (i < 4) {
                    assertEquals("discard", h.measured(reserve, now, 400).getString("command"))
                    h.report(h.result(reserve, "discarded", selected = true), now)
                    h.expectStability("DEGRADED", 5)
                } else {
                    h.selected(reserve, now, 400)
                }
            }
            val selected = h.view().getJSONArray("routes").getJSONObject(0)
            assertEquals(400, selected.getInt("latencyMs"))
            assertNotEquals(primary, selected.getJSONArray("measuredPath").toString())
            h.expectStability("STEADY", 5)
        }
    }

    @Test fun delayedReserveReceiptCannotContributeToThreeFreshMeasurements() {
        Harness(config()).use { h ->
            val incumbent = prepareHealthy(h)
            val reserve = checkNotNull(h.tick(301000))
            assertNotEquals(incumbent.getJSONArray("hops").toString(), reserve.getJSONArray("hops").toString())
            // The native worker still owns this request, but the start no longer
            // bounds a fresh sample. A fast delayed receipt earns no retry streak.
            assertEquals("discard", h.measured(reserve, 332000, 10).getString("command"))
            h.report(h.result(reserve, "discarded", selected = true), 332000)
            val next = checkNotNull(h.tick(337000))
            assertEquals(incumbent.getJSONArray("hops").toString(), next.getJSONArray("hops").toString())
            h.selected(next, 337000, 100)
            assertEquals(100, h.view().getJSONArray("routes").getJSONObject(0).getInt("latencyMs"))
        }
    }

    @Test fun staleBaselineAndInterruptedCandidateKeepTheIncumbent() {
        fun hops(probe:JSONObject)=probe.getJSONArray("hops").toString()
        Harness(config()).use { h ->
            val active=prepareHealthy(h)
            // Waking from idle must measure the old route before exploring.
            val check=checkNotNull(h.tick(501000))
            assertEquals(hops(active),hops(check))
            h.selected(check,501000,100)
        }
        Harness(config()).use { h ->
            val active=prepareHealthy(h)
            // Start within the baseline window and finish outside it.
            val reserve=checkNotNull(h.tick(359000))
            assertNotEquals(hops(active),hops(reserve))
            assertEquals("discard",h.measured(reserve,362000,10).getString("command"))
            h.report(h.result(reserve,"discarded",selected=true),362000)
            val check=checkNotNull(h.tick(367000))
            assertEquals(hops(active),hops(check))
        }
        Harness(config()).use { h ->
            val active=prepareHealthy(h)
            val reserve=checkNotNull(h.tick(301000))
            assertEquals("discard",h.measured(reserve,301000,40).getString("command"))
            h.report(h.result(reserve,"discarded",selected=true),301000)
            val retry=checkNotNull(h.tick(306000))
            assertEquals(hops(reserve),hops(retry))
            h.report(h.result(retry,"probe_unavailable",selected=true),306000)
            val check=checkNotNull(h.tick(311000))
            assertEquals(hops(active),hops(check))
            assertEquals(hops(active),h.view().getJSONArray("routes").getJSONObject(0).getJSONArray("measuredPath").toString())
        }
    }

    @Test fun failedReserveCannotOverwriteHealthyRouteOrLeakEndpoints() {
        Harness(config()).use { h ->
            val first = prepareHealthy(h)
            val reserve = checkNotNull(h.tick(301000))
            h.report(h.result(reserve, "probe_unavailable", selected = true), 301000)
            val view = h.view()
            assertTrue(view.getBoolean("requiredReady"))
            assertEquals(first.getJSONArray("hops").toString(), view.getJSONArray("routes").getJSONObject(0).getJSONArray("measuredPath").toString())
            assertEquals("ManagedAdaptiveRoutes([redacted])", h.controller.toString())
            for (raw in h.frames + view.toString() + h.controller.toString()) {
                assertFalse(raw.contains("192.0.2.1")); assertFalse(raw.contains("192.0.2.7"))
                assertFalse(raw.contains("catalogueB64")); assertFalse(raw.contains("graphB64"))
            }
        }
    }

    private fun targetProfile(check: JSONObject) = JSONObject().put("schemaVersion", 2).put("id", "target").put("revision", 3)
        .put("deadlineMs", 8_000).put("leaves", JSONArray().put(JSONObject().put("id", "one").put("check", check)))
        .put("gates", JSONArray().put("one")).put("stages", JSONArray())

    private fun targetConfig(named: Boolean = false, mixed: Boolean = false, required: Boolean = true,
                             multiple: Boolean = false, choices: Int = 3): String {
        val raw = JSONObject(config(choices = choices))
        val rows = raw.getJSONArray("route_checks")
        val row = rows.getJSONObject(0).put("required", required)
        fun check(path: String) = JSONObject().put("method", "https_204")
            .put("target", "https://common-target.example.invalid/$path")
        if (named) {
            row.remove("checks")
            row.put("profile", targetProfile(check("one")))
        } else {
            val checks = JSONArray().put(check("one"))
            if (multiple) checks.put(check("two"))
            row.put("checks", checks)
        }
        if (mixed) {
            raw.getJSONArray("outbounds").put(JSONObject().put("type", "direct").put("tag", "static"))
            rows.put(JSONObject().put("outbound", "static").put("required", true).put("checks", JSONArray().put(check("two"))))
        }
        return raw.toString()
    }

    private fun sshTargetConfig(named: Boolean = false): String {
        val raw = JSONObject(config(choices = 3))
        val row = raw.getJSONArray("route_checks").getJSONObject(0)
        val check = row.getJSONArray("checks").getJSONObject(0)
            .put("method", "ssh_banner").put("target", "common-target.example.invalid:22")
        if (named) {
            row.remove("checks")
            row.put("profile", targetProfile(check))
        }
        return raw.toString().also { EngineConfig.validate(it) }
    }

    private fun exitTargetConfig(country: Boolean, named: Boolean = false, choices: Int = 3): String {
        val raw = JSONObject(ManagedAdaptiveRoutesFairnessTest().config(choices = choices, publicExit = country))
        val row = raw.getJSONArray("route_checks").getJSONObject(0)
        val check = if (country) row.getJSONArray("checks").getJSONObject(0) else JSONObject()
            .put("method", "https_exit_ip").put("target", "https://exit.invalid/").put("expected_ip", "192.0.2.9")
        if (named) {
            row.remove("checks")
            row.put("profile", targetProfile(check))
        } else row.put("checks", JSONArray().put(check))
        return raw.toString().also { EngineConfig.validate(it) }
    }

    private fun statusCheck(verb: String, status: Int) = JSONObject().put("method", "https_status")
        .put("target", "https://service.example.invalid/").put("http_method", verb).put("expected_status", status)

    @Test fun statusOnlyCannotAuthorizeAdaptiveSelection() {
        for ((verb, status) in listOf("GET" to 200, "HEAD" to 200, "GET" to 302)) {
            val engine = JSONObject(targetConfig(mixed = true))
            val rows = engine.getJSONArray("route_checks")
            val managed = rows.getJSONObject(0)
            val checks = JSONArray().put(statusCheck(verb, status))
            managed.put("checks", checks)
            // An independent proof on another outbound cannot validate this group.
            assertThrows(IllegalArgumentException::class.java) { EngineConfig.validate(engine.toString()) }
            checks.put(JSONObject().put("method", "tcp").put("target", "service.example.invalid:443"))
            checks.put(JSONObject().put("method", "tls").put("target", "https://service.example.invalid/"))
            assertThrows(IllegalArgumentException::class.java) { EngineConfig.validate(engine.toString()) }
            checks.put(JSONObject().put("method", "https_204").put("target", "https://proof.example.invalid/generate_204"))
            EngineConfig.validate(engine.toString())
            // A diagnostic on an ordinary direct route remains valid.
            rows.getJSONObject(1).put("required", false).put("checks", JSONArray().put(statusCheck(verb, status)))
            EngineConfig.validate(engine.toString())
        }
    }

    @Test fun namedStatusAlternativeCannotBypassMandatoryAdaptiveProof() {
        val engine = JSONObject(targetConfig(named = true))
        val profile = engine.getJSONArray("route_checks").getJSONObject(0).getJSONObject("profile")
        val leaves = profile.getJSONArray("leaves")
        leaves.getJSONObject(0).put("check", JSONObject().put("method", "https_body")
            .put("target", "https://proof.example.invalid/health").put("expected_body_sha256", Policy.hash("expected")))
        leaves.put(JSONObject().put("id", "status").put("check", statusCheck("GET", 200)))
        val alternatives = JSONArray().put(JSONObject().put("leaf", "status")).put(JSONObject().put("leaf", "one"))
        profile.put("gates", JSONArray()).put("stages", JSONArray().put(JSONObject().put("any", alternatives)))
        io.syn443.policy.RouteCheckProfile.decode(profile.toString())
        assertThrows(IllegalArgumentException::class.java) { EngineConfig.validate(engine.toString()) }
        profile.put("stages", JSONArray().put(JSONObject().put("all", alternatives)))
        EngineConfig.validate(engine.toString())
    }

    private fun targetReport(code: String): JSONObject {
        val outcome = if (code == "ok") "TRUE" else "FALSE"
        return JSONObject().put("id", "target").put("revision", 3).put("outcome", outcome)
            .put("leaves", JSONArray().put(JSONObject().put("id", "one").put("outcome", outcome).put("code", code)))
    }

    private fun Harness.targetFailure(probe: JSONObject, now: Long, code: String, plan: JSONObject? = null) {
        report(result(probe, "check_failed", selected = true).put("checkCompletedBootMs", now)
            .put("checkCode", code).put("checkPlan", plan), now)
    }

    private fun compareTargetFailures(raw: String, first: String, second: String, shared: Boolean,
                                      named: Boolean = false, mixed: Boolean = false, expectedExit: String? = null,
                                      secondPlan: JSONObject? = if (named) targetReport(second) else null) {
        Harness(raw).use { h ->
            fun verify(probe: JSONObject, now: Long) {
                h.report(h.result(probe, "verified", 500).put("checkPlan", if (named) targetReport("ok") else null), now)
                assertEquals("commit", h.commands.last().getString("command"))
                assertEquals(probe.getString("request"), h.commands.last().getString("request"))
            }
            h.ready()
            val initial = checkNotNull(h.tick(1_000))
            verify(initial, 1_000)
            h.report(h.result(initial, "selected", 500, selected = true), 1_000)
            val a = checkNotNull(h.tick(61_000, false, false))
            assertEquals(hopsOf(initial), hopsOf(a))
            h.targetFailure(a, 61_000, first, if (named) targetReport(first) else null)
            val b = checkNotNull(h.tick(66_000, false, false))
            h.targetFailure(b, 66_000, second, secondPlan)
            val row = h.view().getJSONArray("routes").getJSONObject(0)
            assertEquals("failed", row.getString("state"))
            assertEquals(first, row.getString("reason"))
            assertFalse(row.has("verifiedExit"))
            assertFalse(h.view().toString().contains("common-target.example.invalid"))
            assertFalse(h.view().toString().contains("exit.invalid"))
            assertTrue(h.historicalFailures.isEmpty())
            assertNull(h.tick(70_999, false, false))
            val c = checkNotNull(h.tick(71_000, false, false))
            assertEquals(3, setOf(hopsOf(a), hopsOf(b), hopsOf(c)).size)
            verify(c, 71_000)
            assertEquals("failed", h.view().getJSONArray("routes").getJSONObject(0).getString("state"))
            assertTrue(h.historicalFailures.isEmpty())
            h.report(h.result(c, "selected", 500, selected = true), 71_001)
            val view = h.view()
            assertEquals("working", view.getJSONArray("routes").getJSONObject(0).getString("state"))
            assertEquals(expectedExit, view.getJSONArray("routes").getJSONObject(0).optJSONObject("verifiedExit")?.getString("class"))
            if (view.getJSONArray("routes").getJSONObject(0).getBoolean("required")) {
                assertEquals(!mixed, view.getBoolean("requiredReady"))
            }
            assertEquals(if (shared) emptyList<Long>() else listOf(61_000L), h.historicalFailures)
        }
    }

    @Test fun sharedHttpsFailureKeepsVerifiedRecoveryWithoutPathPenalty() {
        for (code in listOf("http_response_mismatch", "response_failed", "tls_failed")) {
            compareTargetFailures(targetConfig(), code, code, shared = true)
            compareTargetFailures(targetConfig(named = true), code, code, shared = true, named = true)
        }
        val body = JSONObject(targetConfig())
        body.getJSONArray("route_checks").getJSONObject(0).getJSONArray("checks").getJSONObject(0)
            .put("method", "https_body").put("expected_body_sha256", Policy.hash("expected"))
        compareTargetFailures(body.toString(), "http_response_mismatch", "http_response_mismatch", shared = true)
        compareTargetFailures(targetConfig(mixed = true), "http_response_mismatch", "http_response_mismatch",
            shared = true, mixed = true)
    }

    @Test fun sharedSshBannerFailureKeepsVerifiedRecoveryWithoutPathPenalty() {
        val code = "ssh_banner_mismatch"
        for (named in listOf(false, true)) {
            compareTargetFailures(sshTargetConfig(named), code, code, shared = true, named = named)
        }
    }

    @Test fun sharedSshBannerFailureRequiresOneMatchingTargetAndCause() {
        val code = "ssh_banner_mismatch"
        compareTargetFailures(targetConfig(), code, code, shared = false)
        compareTargetFailures(sshTargetConfig(), code, "check_timeout", shared = false)
        val multiple = JSONObject(sshTargetConfig())
        multiple.getJSONArray("route_checks").getJSONObject(0).getJSONArray("checks")
            .put(JSONObject().put("method", "ssh_banner").put("target", "other.example.invalid:22"))
        compareTargetFailures(multiple.toString(), code, code, shared = false)
        val named = sshTargetConfig(named = true)
        for (plan in listOf(null, targetReport(code).put("revision", 4), targetReport("dial_failed"))) {
            compareTargetFailures(named, code, code, shared = false, named = true, secondPlan = plan)
        }
    }

    @Test fun sharedExitServiceFailureKeepsVerifiedRecoveryWithoutPathPenalty() {
        for (country in listOf(false, true)) for (named in listOf(false, true)) {
            val raw = exitTargetConfig(country, named)
            for (code in listOf("exit_evidence_invalid", "response_failed")) {
                compareTargetFailures(raw, code, code, shared = true, named = named, expectedExit = if (country) "RU" else null)
            }
        }
    }

    @Test fun sharedExitServiceFailureRequiresMatchingEvidenceAndPreservesExitMismatch() {
        val invalid = "exit_evidence_invalid"
        compareTargetFailures(targetConfig(), invalid, invalid, shared = false)
        val ip = exitTargetConfig(country = false)
        compareTargetFailures(ip, invalid, "response_failed", shared = false)
        compareTargetFailures(ip, "http_response_mismatch", "http_response_mismatch", shared = false)
        compareTargetFailures(exitTargetConfig(country = true, named = true), invalid, invalid,
            shared = false, named = true, expectedExit = "RU", secondPlan = targetReport(invalid).put("revision", 4))

        // A well-formed result proving the wrong country withdraws the current
        // path and two such measurements still enforce its ordinary cooldown.
        Harness(exitTargetConfig(country = true, choices = 1)).use { h ->
            h.ready()
            h.selected(checkNotNull(h.tick(1_000)), 1_000)
            assertTrue(h.view().getBoolean("requiredReady"))
            for (now in listOf(61_000L, 66_000L)) {
                val probe = checkNotNull(h.tick(now))
                h.report(h.result(probe, "exit_mismatch", selected = false), now)
                val row = h.view().getJSONArray("routes").getJSONObject(0)
                assertEquals("exit_mismatch", row.getString("reason"))
                assertFalse(row.has("verifiedExit"))
                assertFalse(h.view().getBoolean("requiredReady"))
            }
            assertNull(h.tick(71_000))
        }
    }

    @Test fun sharedHttpsFailureRequiresOneMatchingTargetAndCause() {
        val code = "http_response_mismatch"
        compareTargetFailures(targetConfig(), code, "tls_failed", shared = false)
        compareTargetFailures(targetConfig(multiple = true), code, code, shared = false)
        compareTargetFailures(targetConfig(required = false), code, code, shared = false)
        compareTargetFailures(targetConfig(), code, code, shared = false, secondPlan = targetReport(code))
        compareTargetFailures(targetConfig(), "dial_failed", "dial_failed", shared = false)
        for (plan in listOf(null, targetReport(code).put("revision", 4), targetReport("tls_failed"), targetReport("ok"))) {
            compareTargetFailures(targetConfig(named = true), code, code, shared = false, named = true, secondPlan = plan)
        }
    }

    @Test fun sharedHttpsFailureDoesNotMaskANewIncumbentFailure() {
        Harness(targetConfig()).use { h ->
            h.ready()
            h.selected(checkNotNull(h.tick(1_000)), 1_000)
            h.targetFailure(checkNotNull(h.tick(61_000)), 61_000, "tls_failed")
            h.targetFailure(checkNotNull(h.tick(66_000)), 66_000, "tls_failed")
            // The second observation does not extend the first one's recovery window.
            val late = checkNotNull(h.tick(91_001))
            assertEquals("discard", h.measured(late, 91_001, 500).getString("command"))
            assertFalse(h.view().getBoolean("requiredReady"))
            assertTrue(h.historicalFailures.isEmpty())
        }
        Harness(targetConfig(choices = 2)).use { h ->
            h.ready()
            val initial = checkNotNull(h.tick(1_000))
            h.selected(initial, 1_000)
            h.targetFailure(checkNotNull(h.tick(61_000)), 61_000, "tls_failed")
            h.targetFailure(checkNotNull(h.tick(66_000)), 66_000, "tls_failed")
            assertFalse(h.view().getBoolean("requiredReady"))
            // A new measurement, even with the same code, needs its own comparison.
            val again = checkNotNull(h.tick(71_000))
            assertEquals(hopsOf(initial), hopsOf(again))
            h.targetFailure(again, 71_000, "tls_failed")
            val reserve = checkNotNull(h.tick(76_000))
            assertNotEquals(hopsOf(initial), hopsOf(reserve))
            h.selected(reserve, 76_000, 500)
            assertTrue(h.view().getBoolean("requiredReady"))
            assertEquals(listOf(71_000L), h.historicalFailures)
        }
    }

    @Test fun currentCheckFailureRequiresFreshBoundReplacementAndMonotonicTime() {
        fun failed(h:Harness,probe:JSONObject,now:Long,code:String="dial_failed",selected:Boolean=true,completed:Any?=now) =
            h.report(h.result(probe,"check_failed",selected=selected).put("checkCode",code).put("checkCompletedBootMs",completed),now)
        fun samePath(a:JSONObject,b:JSONObject)=a.getJSONArray("hops").toString()==b.getJSONArray("hops").toString()
        fun initial(h:Harness):JSONObject {h.ready();return checkNotNull(h.tick(1000)).also {h.selected(it,1000,100)}}

        Harness(config()).use {h->
            val a=initial(h)
            val recheck=checkNotNull(h.tick(61000));assertTrue(samePath(a,recheck))
            failed(h,recheck,61000)
            assertTrue(h.historicalFailures.isEmpty())
            val failedRow=h.view().getJSONArray("routes").getJSONObject(0)
            assertEquals("failed",failedRow.getString("state"));assertEquals("dial_failed",failedRow.getString("reason"))
            val b=checkNotNull(h.tick(66000));assertFalse(samePath(a,b))
            val before=h.commands.size
            h.report(h.result(b,"verified",500).put("group","other-group"),66000)
            h.report(h.result(b,"verified",500).put("hops",JSONArray().put("other-hop")),66000)
            assertEquals(before,h.commands.size)
            // A real failure followed by a fresh replacement does not require
            // that the replacement also beats A's old healthy latency.
            assertEquals("commit",h.measured(b,66000,500).getString("command"))
            assertFalse(h.view().getBoolean("requiredReady"))
            assertTrue(h.historicalFailures.isEmpty())
            h.report(h.result(b,"selected",500,selected=true),66001)
            assertEquals(listOf(61_000L), h.historicalFailures)
            h.report(h.result(b,"selected",500,selected=true),66002)
            assertEquals(listOf(61_000L), h.historicalFailures)
            val row=h.view().getJSONArray("routes").getJSONObject(0)
            assertEquals("working",row.getString("state"))
            assertEquals(b.getJSONArray("hops").toString(),row.getJSONArray("measuredPath").toString())
            assertEquals(500,row.getInt("latencyMs"))
        }
        Harness(config()).use {h->
            h.ready();val first=checkNotNull(h.tick(1000));failed(h,first,1000,selected=false)
            val row=h.view().getJSONArray("routes").getJSONObject(0)
            assertEquals("failed",row.getString("state"));assertEquals("dial_failed",row.getString("reason"))
        }
        for(reason in listOf("http_response_mismatch","response_failed","tls_failed")) Harness(config()).use {h->
            initial(h)
            val recheck=checkNotNull(h.tick(61000))
            failed(h,recheck,61000,"private.invalid")
            assertFalse(h.view().toString().contains("private.invalid"))
            failed(h,recheck,61000,reason)
            val row=h.view().getJSONArray("routes").getJSONObject(0)
            assertEquals("failed",row.getString("state"));assertEquals(reason,row.getString("reason"))
            assertFalse(row.has("cause"));assertTrue(h.historicalFailures.isEmpty())
        }
        Harness(config()).use {h->
            val a=initial(h)
            // Repeated admitted failures without any successful replacement
            // must not quarantine A or B, even when every target is down.
            for(i in 0..1) {
                val now=61000L+i*10000
                val current=checkNotNull(h.tick(now,false,false));assertTrue(samePath(a,current));failed(h,current,now)
                val reserve=checkNotNull(h.tick(now+5000,false,false));assertFalse(samePath(a,reserve))
                failed(h,reserve,now+5000,selected=true)
                assertTrue(h.historicalFailures.isEmpty())
                assertEquals(1,h.commands.count {it.getString("command")=="commit"})
            }
            assertTrue(samePath(a,checkNotNull(h.tick(81000,false,false))))
        }
        for(checkCode in listOf("","dial_failed","constructor_budget")) {
            Harness(config()).use {h->
                val a=prepareHealthy(h)
                // Admission/capacity/construction/budget uncertainty remains
                // probe_unavailable, irrespective of an irrelevant extra code.
                repeat(3) {i->
                    val now=301000L+i*5000
                    val current=checkNotNull(h.tick(now,false,false));assertTrue(samePath(a,current))
                    h.report(h.result(current,"probe_unavailable",selected=true).put("checkCode",checkCode),now)
                    assertEquals("incomplete",h.view().getJSONArray("routes").getJSONObject(0).getString("state"))
                }
                val reserve=checkNotNull(h.tick(316000));assertFalse(samePath(a,reserve))
                assertEquals("discard",h.measured(reserve,316000,500).getString("command"))
            }
        }
        Harness(config()).use {h->
            val a=initial(h);val current=checkNotNull(h.tick(61000))
            val before=h.commands.size
            for(code in listOf("","unknown","tls failure at private.example.invalid"))failed(h,current,61000,code)
            h.report(h.result(current,"unknown_failure",selected=true).put("checkCode","dial_failed"),61000)
            assertEquals(before,h.commands.size);assertNull(h.tick(66000))
            h.report(h.result(current,"probe_unavailable",selected=true),66000)
            assertTrue(samePath(a,checkNotNull(h.tick(71000,false,false))))
            assertFalse(h.view().toString().contains("private.example.invalid"))
        }
        Harness(config()).use {h->
            val a=initial(h);failed(h,checkNotNull(h.tick(61000)),61000)
            val b=checkNotNull(h.tick(66000));assertFalse(samePath(a,b))
            // The B worker is still within its owner deadline, but A's failure
            // is too old to attribute or bypass the latency hold.
            assertEquals("discard",h.measured(b,92001,500).getString("command"))
        }
        Harness(config()).use {h->
            val a=initial(h);val current=checkNotNull(h.tick(61000))
            val before=h.commands.size
            for(stamp in listOf(null,0L,-1L,60000L,61001L,61000.0,"61000"))failed(h,current,61000,completed=stamp)
            assertEquals(before,h.commands.size);assertNull(h.tick(66000))
            failed(h,current,89000,completed=61000L)
            val b=checkNotNull(h.tick(94000));assertFalse(samePath(a,b))
            // Arrival 28s late must not grant A another fresh 30s window.
            assertEquals("discard",h.measured(b,94000,500).getString("command"))
        }
        Harness(config(groupCount=2)).use {h->
            h.ready()
            val a=checkNotNull(h.tick(1000));h.selected(a,1000)
            val other=checkNotNull(h.tick(6000));h.selected(other,6000)
            for(i in 1..4) {
                val now=1000L+i*60000
                h.controller.force() // explicit routine check, still charged to the bounded shared budget.
                h.selected(checkNotNull(h.tick(now)),now)
                h.selected(checkNotNull(h.tick(now+5000)),now+5000)
            }
            h.controller.force()
            val current=checkNotNull(h.tick(301000,false,false));assertEquals(a.getString("group"),current.getString("group"))
            failed(h,current,301000)
            val replacement=checkNotNull(h.tick(306000));assertEquals(current.getString("group"),replacement.getString("group"))
            assertFalse(samePath(a,replacement)) // confirmed recovery precedes unrelated maintenance.
            val before=h.commands.size
            h.report(h.result(replacement,"verified",500).put("group",other.getString("group")),306000)
            assertEquals(before,h.commands.size) // foreign-group success cannot authorize this replacement.
            assertEquals("commit",h.measured(replacement,306000,500).getString("command"))
        }
        Harness(config()).use {h->
            val a=prepareHealthy(h)
            failed(h,checkNotNull(h.tick(301000,false,false)),301000)
            val b=checkNotNull(h.tick(306000,false,false));assertFalse(samePath(a,b));failed(h,b,306000)
            val confirmed=checkNotNull(h.tick(311000,false,false));assertTrue(samePath(a,confirmed));h.selected(confirmed,311000)
            // A fresh confirmation restores the normal energy-saving interval.
            assertNull(h.tick(316000))
            val reserve=checkNotNull(h.tick(371000));assertFalse(samePath(a,reserve))
            // A former failure cannot bypass the healthy latency hold.
            assertEquals("discard",h.measured(reserve,371000,500).getString("command"))
        }
        Harness(config()).use {h->
            val a=prepareHealthy(h);val b=checkNotNull(h.tick(301000))
            assertFalse(samePath(a,b));failed(h,b,301000,"tls_failed")
            val view=h.view();assertTrue(view.getBoolean("requiredReady"))
            assertEquals(a.getJSONArray("hops").toString(),view.getJSONArray("routes").getJSONObject(0).getJSONArray("measuredPath").toString())
        }
        for(changeEpoch in listOf(false,true)) {
            Harness(config()).use {h->
                initial(h);failed(h,checkNotNull(h.tick(61000)),61000)
                val b=checkNotNull(h.tick(66000));val before=h.commands.size
                val report=h.result(b,"verified",500)
                if(changeEpoch)report.put("nativeEpoch",h.epoch+1) else report.put("scope",Policy.hash("foreign-native-scope"))
                h.report(report,66000)
                assertEquals(before,h.commands.size);assertNull(h.tick(71000))
            }
        }
        Harness(config()).use {h->
            val a=initial(h);failed(h,checkNotNull(h.tick(61000)),61000)
            val b=checkNotNull(h.tick(66000));val old=h.result(b,"verified",500)
            h.rebind(h.scope,NetworkMode.CELLULAR)
            h.report(old,67000)
            assertEquals("configure",h.commands.last().getString("command"))
            h.epoch=2;h.nativeScope=Policy.hash("fresh-mode-owner");h.ready(68000)
            val fresh=checkNotNull(h.tick(71000,false,false));assertTrue(samePath(a,fresh));h.selected(fresh,71000)
            assertTrue(h.view().getBoolean("requiredReady"))
        }
        for(bad in listOf(-1L,999L,Decision.MAX_TIME-599999,Long.MAX_VALUE)) {
            Harness(config()).use {h->
                initial(h);h.tick(bad)
                assertTrue(h.controller.requiresRetirement());h.controller.force();assertNull(h.tick(10000))
                assertEquals(1,h.starts().size)
            }
        }
        Harness(config()).use {h->
            initial(h);h.tick(5000);h.rebind(h.scope.copy(network=h.scope.network+1))
            h.ready(4000)
            assertTrue(h.controller.requiresRetirement());assertNull(h.tick(6000));assertEquals(1,h.starts().size)
        }
        Harness(config()).use {h->
            val upper=Decision.MAX_TIME-600000
            h.ready(upper);assertNotNull(h.tick(upper))
            h.report(h.status(running=true),upper+1)
            assertTrue(h.controller.requiresRetirement());assertEquals(1,h.starts().size)
        }
    }
}
