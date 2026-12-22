package io.syn443.android

import android.os.SystemClock
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.assertTextEquals
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import io.syn443.android.vpn.AdaptiveSearchState
import io.syn443.android.vpn.IngressDependencyCooldown
import io.syn443.android.vpn.ManagedAdaptiveRoutes
import io.syn443.android.vpn.RouteControls
import io.syn443.android.vpn.RouteSnapshot
import io.syn443.decision.AdaptiveProbeBudget
import io.syn443.decision.ExitClass
import io.syn443.decision.PathHealthKey
import io.syn443.decision.PathStabilityHistory
import io.syn443.decision.ProbeVerdict
import io.syn443.policy.Policy
import io.syn443.recovery.RouteActivation
import io.syn443.recovery.RouteScope
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test

class RouteSearchStatusTest {
    @get:Rule val compose=createComposeRule()
    @After fun clearOwnedSnapshot() {RouteSnapshot.owner(null)}
    private fun configure(groups:Int=1):RouteScope {
        RouteSnapshot.owner(null)
        val raw=ManagedAdaptiveRoutesFairnessTest().config(choices=1,groupCount=groups)
        val scope=RouteScope(1,2,3,"synthetic-search-snapshot",Policy.hash(raw))
        RouteSnapshot.configure(raw,scope.config);RouteSnapshot.owner(scope)
        return scope
    }
    private fun row(scope:RouteScope,now:Long=SystemClock.elapsedRealtime(),ready:Boolean=true)=
        RouteSnapshot.readAt(true,ready,scope,now).getJSONArray("routes").getJSONObject(0)
    private fun search(value:JSONObject)=value.getJSONObject("search").getString("state")

    @Test fun onlyFreshSelectedRoutesShowPassiveStabilityForTheirCurrentOwner() {
        val scope = configure()
        val key = PathHealthKey("synthetic-path", ExitClass.valueOf("INTERNAL"), "group-00")
        val history = PathStabilityHistory()
        val verified = mapOf("managed-00" to AdaptiveSearchState.VERIFIED)
        fun select(at: Long, snapshot: PathStabilityHistory.Snapshot?) {
            RouteSnapshot.adaptive(scope, "managed-00", true, "ok", 12, listOf("synthetic-hop"),
                measuredAt = at, history = snapshot)
            RouteSnapshot.adaptiveSearch(scope, verified)
        }
        fun read(now: Long = 1_000, owner: RouteScope = scope, on: Boolean = true,
                 ready: Boolean = true, sameConfig: Boolean = true) =
            RouteSnapshot.readAt(on, ready, owner, now, sameConfig, includeStability = true)
        fun display(now: Long = 1_000) = JSONObject().put("routeHealth", read(now))
        select(1_000, null)
        val screen = mutableStateOf(display())
        compose.setContent { MaterialTheme { RouteControls(screen.value) { _, _ -> error("passive view") } } }
        val label = compose.onNodeWithTag("route-1-stability")
        label.assertTextEquals("Недостаточно данных для оценки стабильности")

        for (at in 997L..999L)
            assertTrue(history.observe(key, at, at, at, ProbeVerdict.CONFIRMED_PATH_FAILURE))
        assertTrue(history.observe(key, 1_000, 1_000, 1_000, ProbeVerdict.VERIFIED))
        select(1_000, history.selectedSnapshot(key, 1_000, 1_000))
        compose.runOnIdle { screen.value = display() }
        label.assertTextEquals("Маршрут работает нестабильно · за 10 мин учтены 4 проверки")
        assertTrue(read().getBoolean("requiredReady"))
        assertTrue(read(121_000).toString().contains("stability"))
        for (report in listOf(RouteSnapshot.readAt(true, true, scope, 1_000), read(999), read(121_001),
            read(on = false), read(ready = false), read(sameConfig = false), read(owner = scope.copy(network = 9)),
            read(owner = scope.copy(engine = "replaced")))) assertFalse(report.toString().contains("stability"))

        RouteSnapshot.adaptiveSearch(scope, mapOf("managed-00" to AdaptiveSearchState.SEARCHING))
        compose.runOnIdle { screen.value = display() }
        label.assertDoesNotExist()
        for (at in 1_001L..1_002L) assertTrue(history.observe(key, at, at, at, ProbeVerdict.VERIFIED))
        select(1_002, history.selectedSnapshot(key, 1_002, 1_002))
        compose.runOnIdle { screen.value = display(1_002) }
        label.assertTextEquals("Недостаточно данных для оценки стабильности · за 10 мин учтено 5 проверок")
        for (at in 1_003L..1_004L) assertTrue(history.observe(key, at, at, at, ProbeVerdict.VERIFIED))
        select(1_004, history.selectedSnapshot(key, 1_004, 1_004))
        compose.runOnIdle { screen.value = display(1_004) }
        label.assertTextEquals("Пять последних проверок успешны · за 10 мин учтено 5 проверок")
        compose.runOnIdle { screen.value = display(121_005) }
        label.assertDoesNotExist()
        RouteSnapshot.adaptiveOwnerChanged(scope, setOf("managed-00"))
        assertFalse(read(1_004).toString().contains("stability"))
    }

    @Test fun ingressDependencyProjectionRequiresOptInCurrentScopeAndUnexpiredClock() {
        val scope=configure()
        val states=mapOf("managed-00" to AdaptiveSearchState.SEARCH_INCOMPLETE)
        val dependencies=mutableMapOf("managed-00" to checkNotNull(IngressDependencyCooldown.create(1000,31000)))
        RouteSnapshot.adaptiveSearch(scope,states,dependencies)
        dependencies.clear()
        fun read(owner:RouteScope=scope,on:Boolean=true,ready:Boolean=true,now:Long=1000,sameConfig:Boolean=true)=
            RouteSnapshot.readAt(on,ready,owner,now,sameConfig,includeIngressDependencies=true)
        assertFalse(RouteSnapshot.readAt(true,true,scope,1000).toString().contains("ingressDependency"))
        val local=read().getJSONArray("routes").getJSONObject(0)
        assertEquals(30000,local.getJSONObject("ingressDependency").getInt("retryInMs"))
        assertEquals("unverified",local.getString("state"))
        assertFalse(read().getBoolean("requiredReady"))
        assertEquals(RouteActivation.WAIT,RouteSnapshot.activation(scope))
        for(owner in listOf(scope.copy(intent=2),scope.copy(network=3),scope.copy(activation=4),
            scope.copy(engine="other-engine"),scope.copy(config="other-config")))
            assertFalse(read(owner=owner).toString().contains("ingressDependency"))
        for(report in listOf(read(on=false),read(ready=false),read(now=999),read(now=31000),read(sameConfig=false)))
            assertFalse(report.toString().contains("ingressDependency"))
        RouteSnapshot.adaptiveOwnerChanged(scope,setOf("managed-00"))
        assertFalse(read().toString().contains("ingressDependency"))
        val dependency=checkNotNull(IngressDependencyCooldown.create(1000,31000))
        RouteSnapshot.adaptiveSearch(scope,states,mapOf("unconfigured-synthetic-group" to dependency))
        assertFalse(read().toString().contains("ingressDependency"))
        RouteSnapshot.adaptiveSearch(scope,states,(0..16).associate {"managed-%02d".format(it) to dependency})
        assertFalse(read().toString().contains("ingressDependency"))
        RouteSnapshot.adaptiveSearch(scope,states,mapOf("managed-00" to checkNotNull(IngressDependencyCooldown.create(1000,31000))))
        RouteSnapshot.invalidate()
        assertFalse(read().toString().contains("ingressDependency"))
    }

    @Test fun ingressDependencyScreenIsPassiveAndDropsUnknownOrExpiredDetails() {
        val scope=configure()
        RouteSnapshot.adaptiveSearch(scope,mapOf("managed-00" to AdaptiveSearchState.SEARCH_INCOMPLETE),
            mapOf("managed-00" to checkNotNull(IngressDependencyCooldown.create(1000,31000))))
        val model=mutableStateOf(JSONObject().put("routeHealth",RouteSnapshot.readAt(true,true,scope,1000,
            includeIngressDependencies=true)))
        val commands=mutableListOf<String>()
        compose.setContent {MaterialTheme {RouteControls(model.value) {command,_->commands+=command}}}
        compose.onNodeWithTag("route-1-ingress-dependency").assertTextEquals(
            "Вход кандидата временно недоступен · повторная проверка возможна через 30 с")
        compose.runOnIdle {
            val malformed=JSONObject(model.value.toString())
            malformed.getJSONObject("routeHealth").getJSONArray("routes").getJSONObject(0)
                .getJSONObject("ingressDependency").put("host","synthetic-private-value")
            model.value=malformed
        }
        compose.onNodeWithTag("route-1-ingress-dependency").assertDoesNotExist()
        compose.runOnIdle {model.value=JSONObject().put("routeHealth",RouteSnapshot.readAt(true,true,scope,31000,
            includeIngressDependencies=true))}
        compose.onNodeWithTag("route-1-ingress-dependency").assertDoesNotExist()
        compose.runOnIdle {assertTrue(commands.isEmpty())}
    }

    @Test fun mixedChecksRequireIndependentCurrentReceiptsAndDropOldModeWork() {
        val config = JSONObject(ManagedAdaptiveRoutesFairnessTest().config(choices=1, groupCount=1))
        for (tag in listOf("fixed-first", "fixed-second")) {
            config.getJSONArray("outbounds").put(JSONObject().put("type", "direct").put("tag", tag))
            config.getJSONArray("route_checks").put(JSONObject().put("outbound", tag)
                .put("required", tag == "fixed-first").put("checks", JSONArray().put(
                    JSONObject().put("method", "tcp").put("target", "192.0.2.7:22"))))
        }
        val raw = config.toString()
        val scope = RouteScope(1, 2, 3, "synthetic-mixed-owner", Policy.hash(raw))
        RouteSnapshot.owner(null)
        RouteSnapshot.configure(raw, scope.config)
        RouteSnapshot.owner(scope)
        val started = SystemClock.elapsedRealtime()
        assertTrue(RouteSnapshot.prepareActivation(scope, started))
        val first = checkNotNull(RouteSnapshot.nextMixedCheck(scope, null, started))
        assertEquals(RouteSnapshot.MixedCandidate("route-2", routine = false, required = true), first)
        assertEquals(first, RouteSnapshot.nextMixedCheck(scope, "route-3", started))
        assertNull(RouteSnapshot.nextMixedCheck(scope.copy(network=4), null, started))
        assertNull(RouteSnapshot.nextMixedCheck(scope, "route-1", started))
        val request = JSONObject(checkNotNull(RouteSnapshot.startMixedCheck(scope, first, started)))
        assertEquals(1, request.getJSONArray("routes").length())
        assertEquals("fixed-first", request.getJSONArray("routes").getJSONObject(0).getString("outbound"))
        assertNull(RouteSnapshot.nextMixedCheck(scope, null, SystemClock.elapsedRealtime()))
        fun result(id: String) = JSONObject().put("request", id).put("running", false).put("results",
            JSONArray().put(JSONObject().put("id", "route-2").put("complete", true).put("ok", true)
                .put("code", "ok").put("elapsedMs", 1).put("sampledElapsedMs", SystemClock.elapsedRealtime())
                .put("path", JSONArray().put("route-2")))).toString()
        val receipt = result(request.getString("request"))
        val sampled = JSONObject(receipt).getJSONArray("results").getJSONObject(0).getLong("sampledElapsedMs")
        assertTrue(RouteSnapshot.update(scope, receipt))
        assertEquals(RouteActivation.WAIT, RouteSnapshot.activation(scope, started))
        val next = checkNotNull(RouteSnapshot.nextMixedCheck(scope, null, SystemClock.elapsedRealtime()))
        assertEquals(RouteSnapshot.MixedCandidate("route-3", routine = true, required = false), next)
        val repeated = checkNotNull(RouteSnapshot.nextMixedCheck(scope, "route-2", sampled))
        assertEquals(RouteSnapshot.MixedCandidate("route-2", routine = true, required = true), repeated)
        assertNull(RouteSnapshot.startMixedCheck(scope, first, sampled))
        val validThrough = sampled + io.syn443.recovery.RouteEvidence.DEFAULT_TTL_MS
        val optional = checkNotNull(RouteSnapshot.nextMixedCheck(scope, "route-3", validThrough))
        assertEquals(next, optional)
        val expired = checkNotNull(RouteSnapshot.nextMixedCheck(scope, "route-3", validThrough + 1))
        assertEquals(first, expired)
        // A TTL boundary during admission can change either the winning row or its class.
        assertNull(RouteSnapshot.startMixedCheck(scope, optional, validThrough + 1))
        assertNull(RouteSnapshot.startMixedCheck(scope, repeated, validThrough + 1))
        val budget = io.syn443.decision.AdaptiveProbeBudget()
        repeat(96) { assertTrue(budget.start(it * 36_000L, routine = true)) }
        val at = 96 * 36_000L
        assertFalse(budget.start(at, optional.routine))
        assertFalse(budget.start(at, repeated.routine))
        assertTrue(budget.start(at, expired.routine))
        val delayed = JSONObject(checkNotNull(RouteSnapshot.startMixedCheck(scope, next, SystemClock.elapsedRealtime())))
        RouteSnapshot.clearMixedChecks()
        assertFalse(RouteSnapshot.update(scope, result(delayed.getString("request"))))
        val rows = RouteSnapshot.read(true, true, scope).getJSONArray("routes")
        assertEquals("unverified", rows.getJSONObject(1).getString("state"))
        assertEquals(RouteActivation.WAIT, RouteSnapshot.activation(scope, started))
        // Missing evidence alone must not let a forced recheck bypass the due interval.
        val again = SystemClock.elapsedRealtime()
        val incomplete = JSONObject(checkNotNull(RouteSnapshot.startMixedCheck(scope, first, again)))
            .put("running", false).put("results", JSONArray())
        assertTrue(RouteSnapshot.update(scope, incomplete.toString()))
        assertEquals(repeated, RouteSnapshot.nextMixedCheck(scope, "route-2", again + 59_999L))
        assertEquals(first, RouteSnapshot.nextMixedCheck(scope, "route-3", again + 60_000L))
    }

    private fun mixedPolicy(required: Boolean, sparse: Boolean = false): String {
        val config = JSONObject(ManagedAdaptiveRoutesFairnessTest().config(choices = if (sparse) 66 else 2, sparse = sparse))
        config.getJSONArray("outbounds").put(JSONObject().put("type", "direct").put("tag", "fixed"))
        config.getJSONArray("route_checks").put(JSONObject().put("outbound", "fixed").put("required", required)
            .put("checks", JSONArray().put(JSONObject().put("method", "tcp").put("target", "192.0.2.7:22"))))
        return config.toString()
    }

    // The adaptive and static starts spend the same production ledger. Only storage
    // delivery and the actual native worker are replaced by synchronous test calls.
    private fun ManagedAdaptiveRoutesFairnessTest.Harness.contend(
        budget: AdaptiveProbeBudget, now: Long, manual: String? = null,
    ): JSONObject? {
        val candidate = checkNotNull(RouteSnapshot.nextMixedCheck(scope, manual, now))
        val starts = mutableListOf<JSONObject>()
        val turn = ManagedAdaptiveRoutes.MixedTurn(candidate, manual) {
            if (!budget.start(now, candidate.routine)) false else {
                starts += JSONObject(checkNotNull(RouteSnapshot.startMixedCheck(scope, candidate, now)))
                true
            }
        }
        controller.tickBudgeted(now, true, true, { true }, { true }, turn) { raw, deadline ->
            assertEquals(now, deadline)
            starts += JSONObject(JSONObject(raw).getString("commandJson"))
            true
        }
        assertTrue(starts.size <= 1)
        return starts.singleOrNull()
    }

    @Test fun mixedOptionalAndManualChecksLeaveTheFirstSlotForAdaptiveRecovery() {
        for (manual in listOf(null, "route-2")) {
            val budget = AdaptiveProbeBudget()
            ManagedAdaptiveRoutesFairnessTest.Harness(mixedPolicy(required = false), budget = budget).use { h ->
                h.ready(1000)
                val recovery = checkNotNull(h.contend(budget, 1000, manual))
                assertEquals("start", recovery.getString("command"))
                assertFalse(budget.checkpoint().entries.single().routine)
                h.selected(recovery, 1000)
                assertNull(h.contend(budget, 5999, manual))
                val next = checkNotNull(h.contend(budget, 6000, manual))
                assertEquals("fixed", next.getJSONArray("routes").getJSONObject(0).getString("outbound"))
                assertTrue(budget.checkpoint().entries.last().routine)
            }
        }
    }

    @Test fun mixedRequiredCheckPrecedesExplorationWithoutLosingTheAdaptiveCandidate() {
        val budget = AdaptiveProbeBudget()
        ManagedAdaptiveRoutesFairnessTest.Harness(mixedPolicy(required = true), budget = budget).use { h ->
            h.ready(1000)
            val first = checkNotNull(h.tick(1000))
            h.selected(first, 1000)
            for (at in listOf(61000L, 121000L, 181000L, 241000L)) h.selected(checkNotNull(h.tick(at)), at)
            val fixed = checkNotNull(h.contend(budget, 301000))
            assertEquals("fixed", fixed.getJSONArray("routes").getJSONObject(0).getString("outbound"))
            assertFalse(budget.checkpoint().entries.last().routine)
            assertNull(h.tick(305999))
            val reserve = checkNotNull(h.tick(306000))
            assertNotEquals(first.getJSONArray("hops").toString(), reserve.getJSONArray("hops").toString())
            assertTrue(budget.checkpoint().entries.last().routine)
        }
    }

    @Test fun mixedStaticTurnYieldsToAdaptiveManualWorkAndCanUseAnEmptyFrontierPage() {
        val manualBudget = AdaptiveProbeBudget()
        ManagedAdaptiveRoutesFairnessTest.Harness(mixedPolicy(required = false), budget = manualBudget).use { h ->
            h.ready(1000)
            val first = checkNotNull(h.tick(1000))
            h.selected(first, 1000)
            assertTrue(h.controller.requestGroupCheck(h.scope, "managed-00", manual = true))
            val check = checkNotNull(h.contend(manualBudget, 6000))
            assertEquals(first.getJSONArray("hops").toString(), check.getJSONArray("hops").toString())
            assertTrue(manualBudget.checkpoint().entries.last().routine)
        }
        val sparseBudget = AdaptiveProbeBudget()
        ManagedAdaptiveRoutesFairnessTest.Harness(mixedPolicy(required = false, sparse = true), budget = sparseBudget).use { h ->
            h.ready(1000)
            val fixed = checkNotNull(h.contend(sparseBudget, 1000))
            assertEquals("fixed", fixed.getJSONArray("routes").getJSONObject(0).getString("outbound"))
            assertTrue(sparseBudget.checkpoint().entries.single().routine)
            assertEquals("hop-065", checkNotNull(h.tick(6000)).getJSONArray("hops").getString(0))
            assertFalse(sparseBudget.checkpoint().entries.last().routine)
        }
    }

    @Test fun singleRouteControlKeepsItsRowAndRejectsAReplacedNetworkOrConfiguration() {
        val scope=configure(2)
        val report=RouteSnapshot.read(true,true,scope)
        val stamp=report.getString("checkContext")
        assertEquals(stamp,RouteSnapshot.captureManualCheck("route-2",scope.intent,null))
        assertEquals(stamp,RouteSnapshot.captureManualCheck("route-2",scope.intent,stamp))
        assertEquals("managed-01",RouteSnapshot.resolveManualCheck(scope,"route-2",stamp))
        assertNull(RouteSnapshot.captureManualCheck("route-8",scope.intent,stamp))
        assertNull(RouteSnapshot.captureManualCheck("route-2",scope.intent+1,stamp))
        assertNull(RouteSnapshot.resolveManualCheck(scope.copy(config="other"),"route-2",stamp))
        val status=JSONObject().put("desiredOn",true).put("engineActive",true).put("generation",scope.intent).put("networkEpoch",scope.network)
        assertFalse(RouteSnapshot.view(status.put("configRevision","old")).has("checkContext"))
        assertEquals(stamp,RouteSnapshot.view(status.put("configRevision",scope.config)).getString("checkContext"))
        val model=mutableStateOf(JSONObject().put("desiredOn",true).put("engineActive",true).put("routeHealth",report))
        val commands=mutableListOf<Pair<String,String?>>()
        compose.setContent {
            MaterialTheme {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    RouteControls(model.value) {action,arg->commands.add(action to arg)}
                }
            }
        }
        compose.onNodeWithTag("route-2-check").performScrollTo().performClick()
        compose.runOnIdle {
            assertEquals(listOf("routes-check" to "route-2"),commands)
            model.value=JSONObject(model.value.toString()).also {it.getJSONObject("routeHealth").put("running",true)}
        }
        compose.onNodeWithTag("route-2-check").assertIsNotEnabled()
        val next=scope.copy(network=scope.network+1)
        RouteSnapshot.owner(next)
        assertNull(RouteSnapshot.captureManualCheck("route-2",next.intent,stamp))
        assertNull(RouteSnapshot.resolveManualCheck(next,"route-2",stamp))
        assertNull(RouteSnapshot.resolveManualCheck(scope,"route-2",stamp))
        assertFalse(RouteSnapshot.read(false,true,next).has("checkContext"))
        assertFalse(RouteSnapshot.read(true,false,next).getJSONArray("routes").getJSONObject(1).getBoolean("individualCheck"))
        val nextStamp=checkNotNull(RouteSnapshot.captureManualCheck("route-2",next.intent,null))
        assertNotEquals(stamp,nextStamp)
        RouteSnapshot.invalidate()
        assertNull(RouteSnapshot.resolveManualCheck(next,"route-2",nextStamp))
    }

    @Test fun lifecycleRevisionMustMatchBeforeReportingVerifiedAdaptiveRoute() {
        val scope = configure()
        val status = JSONObject().put("desiredOn", true).put("engineActive", true)
            .put("generation", scope.intent).put("networkEpoch", scope.network)
        RouteSnapshot.adaptive(scope, "managed-00", true, "ok", 17, listOf("synthetic-hop"))
        RouteSnapshot.adaptiveSearch(scope, mapOf("managed-00" to AdaptiveSearchState.VERIFIED))
        for (revision in listOf(null, "replaced")) {
            if (revision == null) status.remove("configRevision") else status.put("configRevision", revision)
            val report = RouteSnapshot.view(status)
            val row = report.getJSONArray("routes").getJSONObject(0)
            assertEquals("unverified", row.getString("state"))
            assertEquals("WAITING_CONTEXT", search(row))
            assertFalse(report.getBoolean("requiredReady"))
            assertFalse(report.has("measurementRevision"))
            assertFalse(report.has("checkContext"))
            assertEquals(0, row.getJSONArray("measuredPath").length())
            assertTrue(row.isNull("ageMs"))
            assertTrue(row.isNull("latencyMs"))
            assertEquals("not_checked", row.getString("reason"))
        }
        val report = RouteSnapshot.view(status.put("configRevision", scope.config))
        assertEquals(scope.config, report.getString("measurementRevision"))
        assertTrue(report.getBoolean("requiredReady"))
        val row = report.getJSONArray("routes").getJSONObject(0)
        assertEquals("VERIFIED", search(row))
        assertEquals("synthetic-hop", row.getJSONArray("measuredPath").getString(0))
        assertEquals(17L, row.getLong("latencyMs"))
    }

    @Test fun verifiedProjectionJoinsExactExistingTtlScopeReadinessAndFutureSampleGuards() {
        val scope=configure()
        RouteSnapshot.adaptiveSearch(scope,mapOf("managed-00" to AdaptiveSearchState.VERIFIED))
        assertEquals("SEARCH_INCOMPLETE",search(row(scope)))
        RouteSnapshot.adaptive(scope,"managed-00",true,"ok",20,listOf("synthetic-hop"))
        val now=SystemClock.elapsedRealtime();val sampled=now-row(scope,now).getLong("ageMs")
        assertEquals("VERIFIED",search(row(scope,sampled+120_000)))
        assertEquals("SEARCH_INCOMPLETE",search(row(scope,sampled+120_001)))
        assertEquals("stale",row(scope,sampled+120_001).getString("state"))
        assertEquals("SEARCH_INCOMPLETE",search(row(scope,sampled-1)))
        assertEquals("WAITING_CONTEXT",search(row(scope,now,ready=false)))
        assertEquals("WAITING_CONTEXT",search(row(scope.copy(network=3),now)))
        assertEquals("WAITING_CONTEXT",search(RouteSnapshot.readAt(false,true,scope,now).getJSONArray("routes").getJSONObject(0)))
        assertThrows(IllegalArgumentException::class.java) {RouteSnapshot.readAt(true,true,scope,-1)}
    }

    @Test fun diagnosticProjectionCannotAuthorizeRequiredReadinessOrActivation() {
        val scope=configure()
        for(value in AdaptiveSearchState.entries) {
            RouteSnapshot.adaptiveSearch(scope,mapOf("managed-00" to value))
            assertFalse(RouteSnapshot.read(true,true,scope).getBoolean("requiredReady"))
            assertEquals(RouteActivation.WAIT,RouteSnapshot.activation(scope))
            assertEquals("unverified",row(scope).getString("state"))
        }
        RouteSnapshot.adaptive(scope,"managed-00",true,"ok",20,listOf("synthetic-hop"))
        RouteSnapshot.adaptiveSearch(scope,mapOf("managed-00" to AdaptiveSearchState.VERIFIED))
        assertTrue(RouteSnapshot.read(true,true,scope).getBoolean("requiredReady"))
        RouteSnapshot.adaptive(scope,"managed-00",false,"check_failed",null,emptyList())
        assertEquals("SEARCH_INCOMPLETE",search(row(scope)))
        assertEquals("failed",row(scope).getString("state"))
        assertFalse(RouteSnapshot.read(true,true,scope).getBoolean("requiredReady"))
    }

    @Test fun copiedSixteenGroupProjectionRejectsOverflowForeignScopeAndClearsOnInvalidate() {
        val scope=configure(16)
        val states=(0 until 16).associate {"managed-%02d".format(it) to AdaptiveSearchState.SEARCHING}.toMutableMap()
        RouteSnapshot.adaptiveSearch(scope,states);states["managed-00"]=AdaptiveSearchState.VERIFIED
        assertEquals("SEARCHING",search(row(scope)))
        states["foreign"]=AdaptiveSearchState.BUDGET_WAIT;RouteSnapshot.adaptiveSearch(scope,states)
        assertEquals("SEARCHING",search(row(scope)))
        RouteSnapshot.adaptiveSearch(scope.copy(intent=2),mapOf("managed-00" to AdaptiveSearchState.BUDGET_WAIT))
        val rows=RouteSnapshot.read(true,true,scope).getJSONArray("routes")
        assertEquals(16,rows.length())
        repeat(rows.length()) {assertEquals("SEARCHING",search(rows.getJSONObject(it)))}
        RouteSnapshot.invalidate();assertEquals("WAITING_CONTEXT",search(row(scope)))
        RouteSnapshot.owner(scope.copy(engine="synthetic-next-owner"))
        assertEquals("WAITING_CONTEXT",search(row(scope)))
    }

    @Test fun activeAdaptiveRouteShowsOnlyComparableConfirmedApplicationTimings() {
        val raw = ManagedAdaptiveRoutesFairnessTest().config(choices = 1, publicExit = true)
        val owner = RouteScope(1, 2, 3, "owner", Policy.hash(raw))
        RouteSnapshot.configure(raw, owner.config)
        RouteSnapshot.owner(owner)
        fun display() = JSONObject().put("routeHealth", RouteSnapshot.read(true, true, owner))
        fun sample(ms: Long, receipt: String, vararg hops: String) {
            RouteSnapshot.adaptive(owner, "managed-00", true, "ok", ms, hops.toList(), receipt = receipt)
        }
        val state = mutableStateOf(display())
        compose.setContent { MaterialTheme { RouteControls(state.value) { _, _ -> } } }
        val summary = compose.onNodeWithTag("route-1-distribution")
        compose.runOnIdle {
            sample(30, "receipt-a", "first", "last")
            sample(30, "receipt-a", "first", "last")
            state.value = display()
        }
        summary.assertDoesNotExist()
        compose.runOnIdle {
            sample(70, "receipt-b", "first", "last")
            state.value = display()
        }
        summary.assertTextEquals("Длительность проверок · за 15 мин успешно 2 · p50 30 мс · p95 70 мс")
        compose.runOnIdle {
            sample(12, "receipt-c", "first", "different")
            state.value = display()
        }
        summary.assertDoesNotExist()
        compose.runOnIdle {
            sample(14, "receipt-d", "first", "different")
            RouteSnapshot.adaptiveOwnerChanged(owner, setOf("managed-00"))
            state.value = display()
        }
        summary.assertDoesNotExist()
    }

    @Test fun failedOrExpiredPathAndAbsentLatencyHaveDistinctLabels() {
        val scope = configure()
        RouteSnapshot.adaptive(scope, "managed-00", true, "ok", 0, listOf("synthetic-hop"))
        fun snapshot(at: Long) = JSONObject().put("routeHealth", RouteSnapshot.readAt(true, true, scope, at))
        val freshAt = SystemClock.elapsedRealtime()
        val display = mutableStateOf(snapshot(freshAt))
        compose.setContent { MaterialTheme { RouteControls(display.value) { _, _ -> error("read-only screen") } } }
        compose.onNodeWithTag("route-1-timing").assertTextEquals("Возраст проверки 0 с · длительность 0 мс")
        compose.onNodeWithTag("route-1-path").assertTextEquals("Проверенный путь · synthetic-hop")
        compose.runOnIdle { display.value = snapshot(freshAt + 125_000) }
        compose.onNodeWithTag("route-1-path").assertTextEquals("Путь предыдущей проверки · synthetic-hop")
        compose.runOnIdle {
            RouteSnapshot.adaptive(scope, "managed-00", false, "exit_mismatch", null, listOf("synthetic-next"))
            display.value = snapshot(SystemClock.elapsedRealtime())
        }
        compose.onNodeWithTag("route-1-timing").assertTextEquals("Возраст проверки 0 с · длительность неизвестна")
        compose.onNodeWithTag("route-1-path").assertTextEquals("Путь последней попытки · synthetic-next")
        compose.onNodeWithTag("route-1-reason").assertTextEquals("Выход не соответствует назначенной проверке")
    }
    @Test fun finiteSearchLabelsNeverClaimNoRoutesAndRecompositionDispatchesNothing() {
        val scope=configure()
        val view=mutableStateOf(JSONObject().put("routeHealth",RouteSnapshot.read(true,true,scope)))
        val commands=mutableListOf<String>()
        compose.setContent {MaterialTheme {RouteControls(view.value) {command,_->commands+=command}}}
        val labels=mapOf(
            "WAITING_CONTEXT" to "Поиск ожидает подключения к сети и VPN",
            "SEARCHING" to "Поиск маршрута продолжается",
            "BUDGET_WAIT" to "Поиск временно приостановлен и продолжится автоматически",
            "SEARCH_INCOMPLETE" to "Поиск ещё не завершён",
            "VERIFIED" to "Выбранный маршрут подтверждён свежей проверкой",
            "unknown-future-state" to "Поиск ещё не завершён")
        for((state,label) in labels) {
            compose.runOnIdle {
                val next=JSONObject(view.value.toString())
                next.getJSONObject("routeHealth").getJSONArray("routes").getJSONObject(0).put("search",JSONObject().put("state",state))
                view.value=next
            }
            compose.onNodeWithTag("route-1-search").assertTextEquals(label)
        }
        compose.runOnIdle {assertTrue(commands.isEmpty())}
    }
}
