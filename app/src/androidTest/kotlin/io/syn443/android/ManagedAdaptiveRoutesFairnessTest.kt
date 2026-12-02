package io.syn443.android

import io.syn443.android.vpn.ManagedAdaptiveRoutes
import io.syn443.android.vpn.AdaptivePolicyBinding
import io.syn443.android.vpn.RouteSnapshot
import io.syn443.decision.NetworkMode
import io.syn443.decision.AdaptiveProbeBudget
import io.syn443.policy.Policy
import io.syn443.recovery.RouteScope
import java.io.Closeable
import java.util.Base64
import kotlinx.serialization.json.*
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

/** Virtual-clock coordinator simulations. Native reports are synthetic; these
 * tests perform no SDK, network, radio, packet or physical retirement work. */
class ManagedAdaptiveRoutesFairnessTest {
    private fun canonical(value: JsonElement): String = when (value) {
        is JsonObject -> value.toSortedMap().entries.joinToString(",", "{", "}") { (key, child) -> JsonPrimitive(key).toString()+":"+canonical(child) }
        is JsonArray -> value.joinToString(",", "[", "]", transform = ::canonical)
        else -> value.toString()
    }
    private fun canonical(value: JSONObject) = canonical(Json.parseToJsonElement(value.toString()))
    private fun b64(raw: String) = Base64.getUrlEncoder().withoutPadding().encodeToString(raw.toByteArray())

    internal fun config(choices: Int = 500, groupCount: Int = 1, publicExit: Boolean = false, blockedFirst: Boolean = false, sparse: Boolean = false): String {
        val ids = (0 until choices).map { "hop-%03d".format(it) }
        val catalogue = JSONObject(); val hops = JSONArray()
        val features = JSONArray().put("TCP").put("IPV4")
        val exit = if (publicExit) "RU" else "INTERNAL"
        ids.forEachIndexed { index, id ->
            catalogue.put(id, JSONObject().put("type", "http").put("tag", id).put("server", "192.0.2.1").put("server_port", 2000+index))
            val modes = JSONArray().put(if ((blockedFirst || sparse) && index < choices-1) "CELLULAR" else "WIFI")
            hops.put(JSONObject().put("id", id).put("entryModes", modes).put("exitClass", exit).put("features", features))
        }
        val templates = JSONArray()
        if (blockedFirst) {
            templates.put(JSONObject().put("id", "blocked").put("slots", JSONArray().put(JSONArray(ids.dropLast(1)))))
            templates.put(JSONObject().put("id", "working").put("slots", JSONArray().put(JSONArray().put(ids.last()))))
        } else templates.put(JSONObject().put("id", "one").put("slots", JSONArray().put(JSONArray(ids))))
        val groups = JSONArray(); val tags = JSONObject(); val outbounds = JSONArray(); val checks = JSONArray()
        repeat(groupCount) { index ->
            val group = "group-%02d".format(index); val tag = "managed-%02d".format(index)
            groups.put(JSONObject().put("id", group).put("intent", exit).put("features", features)
                .put("templates", JSONArray().put(if (blockedFirst) if (index==0) "blocked" else "working" else "one")))
            tags.put(group, tag)
            outbounds.put(JSONObject().put("type", "syn443-adaptive").put("tag", tag).put("group", group))
            val check = if (publicExit) JSONObject().put("method", "https_exit_country").put("target", "https://exit.invalid/").put("expected_exit_class", "RU")
                else JSONObject().put("method", "tcp").put("target", "192.0.2.7:22")
            checks.put(JSONObject().put("outbound", tag).put("required", true).put("checks", JSONArray().put(check)))
        }
        val graph = JSONObject().put("schemaVersion", 1).put("hops", hops).put("edges", JSONArray()).put("templates", templates).put("groups", groups)
        val wire = JSONObject().put("schemaVersion", 1).put("graphB64", b64(canonical(graph))).put("catalogueB64", b64(canonical(catalogue))).put("groups", tags)
        return JSONObject().put("outbounds", outbounds).put("route", JSONObject().put("final", "managed-00"))
            .put("route_checks", checks).put("adaptive_routes", wire).toString()
    }

    internal class Harness(val raw: String, binding: AdaptivePolicyBinding? = null,
        budget: AdaptiveProbeBudget = AdaptiveProbeBudget()) : Closeable {
        val controller = checkNotNull(ManagedAdaptiveRoutes.read(raw,budget))
        var scope = RouteScope(1, 2, 3, "synthetic-fair-owner", Policy.hash(raw))
        var epoch = 1L
        var nativeScope = Policy.hash("synthetic-fair-native")
        val reselections = mutableListOf<Pair<Long, NetworkMode>>()
        val commands = mutableListOf<JSONObject>()
        val starts = mutableListOf<Pair<Long, JSONObject>>()
        private val dispatch: (String) -> Unit = { raw ->
            val envelope = JSONObject(raw)
            assertEquals(setOf("kind", "commandJson"), envelope.keys().asSequence().toSet())
            assertEquals("adaptive", envelope.getString("kind"))
            commands += JSONObject(envelope.getString("commandJson"))
        }
        val policyScope: String get() = JSONObject(controller.controlFrame()).getString("scope")
        init {
            RouteSnapshot.configure(raw, scope.config); RouteSnapshot.owner(scope)
            if (binding==null) controller.bind(scope, NetworkMode.WIFI, 1)
            else controller.bind(scope, NetworkMode.WIFI, binding, 1000)
        }
        fun bind(binding: AdaptivePolicyBinding, now: Long) = controller.bind(scope, NetworkMode.WIFI, binding, now)
        fun status(): JSONObject = JSONObject().put("request", "").put("running", false).put("nativeEpoch", epoch).put("scope", nativeScope)
            .put("policyScope", policyScope).put("ready", true).put("group", "").put("hops", JSONArray())
            .put("code", "idle").put("elapsedMs", 0).put("probeMs", 0).put("receipt", "").put("groupSelected", false).put("workAgeMs", 0)
        private var displayTime = 0L
        fun ready(now: Long) = acknowledge(status(), now)
        fun acknowledge(frame: JSONObject, now: Long) {
            displayTime = now
            controller.report(frame, now, dispatch) { revision, mode -> reselections += revision to mode }
        }
        fun tick(now: Long): JSONObject? {
            displayTime = now
            val before = commands.size
            controller.tick(now, true, true, dispatch)
            val start = commands.drop(before).singleOrNull { it.getString("command")=="start" }
            if (start!=null) {
                starts += now to start
                assertTrue("minute admission budget exceeded", starts.count { now-it.first<60_000 }<=8)
                assertTrue("hour admission budget exceeded", starts.count { now-it.first<3_600_000 }<=128)
            }
            return start
        }
        private fun result(probe: JSONObject, code: String): JSONObject = status().put("request", probe.getString("request"))
            .put("group", probe.getString("group")).put("hops", JSONArray(probe.getJSONArray("hops").toString())).put("code", code)
        fun failed(probe: JSONObject, now: Long, code: String = "check_failed") {
            val report = result(probe, code)
            if (code=="check_failed") report.put("checkCode", "dial_failed").put("checkCompletedBootMs", now)
            acknowledge(report, now)
        }
        fun verified(probe: JSONObject, now: Long, latency: Long = 20): JSONObject {
            val before = commands.size
            acknowledge(result(probe, "verified").put("probeMs", latency).put("receipt", Policy.hash(probe.getString("request"))), now)
            return commands.drop(before).single()
        }
        fun selected(probe: JSONObject, now: Long, latency: Long = 20) {
            assertEquals("commit", verified(probe, now, latency).getString("command"))
            acknowledge(result(probe, "selected").put("probeMs", latency).put("receipt", Policy.hash(probe.getString("request"))).put("groupSelected", true), now)
        }
        fun rebind(now: Long) {
            scope = scope.copy(network=scope.network+1)
            RouteSnapshot.owner(scope); controller.bind(scope, NetworkMode.WIFI, 1); ready(now)
        }
        fun view() = RouteSnapshot.readAt(true, true, scope, displayTime)
        override fun close() { RouteSnapshot.owner(null); RouteSnapshot.configure(null, "") }
    }

    @Test fun sharedControllerBudgetSurvivesCoordinatorRecreationWithMinuteDebtAndPendingScopeFences() {
        val budget=AdaptiveProbeBudget();val raw=config(choices=500)
        lateinit var retiredReport:JSONObject
        Harness(raw,budget=budget).use {h ->
            h.ready(1000)
            repeat(8) {index ->
                val at=1000L+index*5000
                val probe=checkNotNull(h.tick(at))
                if(index<7)h.failed(probe,at) else {
                    assertNull(h.tick(at+5000)) // one pending native operation, despite an eligible start interval.
                    retiredReport=h.status().put("request",probe.getString("request"))
                        .put("group",probe.getString("group")).put("hops",probe.getJSONArray("hops"))
                        .put("code","verified").put("probeMs",20).put("receipt",Policy.hash(probe.getString("request")))
                    h.failed(probe,at+5000)
                }
            }
            assertEquals(8,h.starts.size)
        }
        Harness(raw,budget=budget).use {h ->
            h.scope=h.scope.copy(intent=2,engine="synthetic-recreated-controller-owner")
            h.epoch=2;h.nativeScope=Policy.hash("synthetic-recreated-native")
            h.rebind(46000)
            val before=h.commands.size
            h.acknowledge(retiredReport,47000)
            assertEquals(before,h.commands.size);assertFalse(h.view().getBoolean("requiredReady"))
            h.controller.force();assertNull(h.tick(47000))
            assertNull(h.tick(60000)) // the first old start is still inside the rolling minute.
            val probe=checkNotNull(h.tick(61000))
            assertEquals(1,h.starts.size);assertFalse(h.view().getBoolean("requiredReady"))
            val foreign=h.status().put("request",probe.getString("request")).put("group",probe.getString("group"))
                .put("hops",probe.getJSONArray("hops")).put("code","verified").put("probeMs",20)
                .put("receipt",Policy.hash(probe.getString("request"))).put("scope",Policy.hash("foreign-native-scope"))
            val commands=h.commands.size;h.acknowledge(foreign,62000)
            assertEquals(commands,h.commands.size);assertFalse(h.view().getBoolean("requiredReady"))
            val commit=h.verified(probe,63000)
            assertEquals("commit",commit.getString("command"));assertFalse(h.view().getBoolean("requiredReady"))
            val ack=h.status().put("request",probe.getString("request")).put("group",probe.getString("group"))
                .put("hops",probe.getJSONArray("hops")).put("code","selected").put("probeMs",20)
                .put("receipt",commit.getString("receipt")).put("groupSelected",false)
            h.acknowledge(ack,65000)
            assertNull(h.tick(66000));assertEquals(1,h.starts.size)
            assertFalse(h.view().getBoolean("requiredReady"))
            h.acknowledge(ack.put("groupSelected",true),67000)
            assertTrue(h.view().getBoolean("requiredReady"))
        }
    }

    @Test fun sharedControllerBudgetRetainsRoutineReserveAndRollingHourAcrossNativeRecreation() {
        val budget=AdaptiveProbeBudget();val raw=config(choices=2)
        val starts=mutableListOf<Long>()
        fun record(at:Long) {
            starts+=at
            assertTrue(starts.count {at-it<60_000}<=8)
            assertTrue(starts.count {at-it<3_600_000}<=128)
            if(starts.size>1)assertTrue(at-starts[starts.lastIndex-1]>=5000)
        }
        Harness(raw,budget=budget).use {h ->
            h.ready(1000);h.selected(checkNotNull(h.tick(1000)),1000);record(1000)
            repeat(96) {index ->
                val at=6000L+(index/6)*60_000+(index%6)*5000
                h.controller.force();h.selected(checkNotNull(h.tick(at)),at);record(at)
                if(index==5) {
                    h.controller.force();assertNull(h.tick(36000)) // six routine starts, but only seven total.
                }
            }
            assertEquals(97,h.starts.size)
        }
        var now=starts.last()+6000
        Harness(raw,budget=budget).use {h ->
            h.scope=h.scope.copy(intent=2,engine="synthetic-hourly-recreated-owner")
            h.epoch=2;h.nativeScope=Policy.hash("synthetic-hourly-recreated-native")
            h.rebind(now)
            val recovery=checkNotNull(h.tick(now));h.selected(recovery,now);record(now)
            h.controller.force();assertNull(h.tick(now+5000)) // all96 routine records survived recreation.
            repeat(30) {index ->
                now+=65_000
                h.epoch++;h.nativeScope=Policy.hash("synthetic-hourly-native-$index")
                h.rebind(now)
                h.selected(checkNotNull(h.tick(now)),now);record(now)
            }
            assertEquals(128,starts.size)
        }
        Harness(raw,budget=budget).use {h ->
            h.scope=h.scope.copy(intent=3,engine="synthetic-third-hourly-owner")
            h.epoch=40;h.nativeScope=Policy.hash("synthetic-third-hourly-native")
            h.rebind(now+65_000)
            h.controller.force();assertNull(h.tick(now+65_000))
            assertNull(h.tick(3_600_999));assertTrue(h.starts.isEmpty())
            val resumed=checkNotNull(h.tick(3_601_000));record(3_601_000)
            assertEquals(1,h.starts.size)
            assertFalse(h.view().getBoolean("requiredReady"))
            h.selected(resumed,3_601_000)
            assertTrue(h.view().getBoolean("requiredReady"));assertFalse(h.controller.requiresRetirement())
        }
    }

    @Test fun sharedControllerBudgetKeepsSpacingAndClockSealWhileIndependentFixturesRemainIsolated() {
        val budget=AdaptiveProbeBudget();val raw=config(choices=2)
        Harness(raw,budget=budget).use {h ->
            h.ready(1000);h.failed(checkNotNull(h.tick(1000)),1000)
        }
        Harness(raw,budget=budget).use {h ->
            h.epoch=2;h.nativeScope=Policy.hash("synthetic-spacing-native")
            h.rebind(5999);assertNull(h.tick(5999))
            h.failed(checkNotNull(h.tick(6000)),6000)
            assertEquals(1,h.starts.size)
        }
        Harness(raw,budget=budget).use {h ->
            h.epoch=3;h.nativeScope=Policy.hash("synthetic-backward-native")
            h.rebind(5999);assertNull(h.tick(5999))
            assertTrue(budget.invalidated());assertTrue(h.controller.requiresRetirement())
            h.epoch++;h.nativeScope=Policy.hash("synthetic-after-seal-native")
            h.rebind(12000);h.controller.force();assertNull(h.tick(12000));assertTrue(h.starts.isEmpty())
        }
        Harness(raw,budget=budget).use {h ->
            h.epoch=5;h.nativeScope=Policy.hash("synthetic-new-owner-after-seal")
            h.rebind(18000);assertNull(h.tick(18000))
            assertTrue(h.controller.requiresRetirement());assertTrue(h.starts.isEmpty())
        }
        Harness(raw).use {h ->
            h.ready(1000);assertNotNull(h.tick(1000)) // independent synthetic fixtures never share production state.
            assertFalse(h.controller.requiresRetirement())
        }
    }

    @Test fun fiveHundredLastWorkingPathSurvivesTTLAndHourlyPauseWithoutBudgetReset() {
        // Normal control-plane receipts renew every300s, not just a synthetic
        // fixed revision. Every renewal passes real signed Assignments and the
        // worker-prepared current runtime permission before the coordinator.
        AssignedPolicyContinuityFixture(config()).use { assignments ->
        Harness(assignments.raw, assignments.binding()).use { h ->
            h.ready(1000)
            var now = 1000L
            var nextRenewal = 301_000L
            var renewals = 0
            val initialPolicyScope = h.policyScope
            var selected = false
            val paths = mutableListOf<String>()
            while (now<6*3_600_000L && !selected) {
                assignments.elapsed=now
                if (now>=nextRenewal) {
                    val generation=assignments.state.journal.activationGeneration
                    assignments.renew(now)
                    assertEquals(generation, assignments.state.journal.activationGeneration)
                    h.bind(assignments.binding(), now)
                    assertEquals(initialPolicyScope, h.policyScope)
                    nextRenewal+=300_000
                    renewals++
                }
                val probe = h.tick(now)
                if (probe!=null) {
                    val path = probe.getJSONArray("hops").getString(0)
                    assertEquals("hop-%03d".format(paths.size), path)
                    assertFalse(paths.contains(path)); paths += path
                    assertFalse(h.view().getBoolean("requiredReady"))
                    if (path=="hop-499") {
                        val commit = h.verified(probe, now)
                        assertEquals("commit", commit.getString("command"))
                        assertFalse(h.view().getBoolean("requiredReady"))
                        // A position, enumerated candidate or verified-but-not-
                        // committed receipt cannot manufacture a working route.
                        val ack = h.status().put("request", probe.getString("request")).put("group", probe.getString("group"))
                            .put("hops", JSONArray(probe.getJSONArray("hops").toString())).put("code", "selected").put("groupSelected", true)
                            .put("receipt", commit.getString("receipt")).put("probeMs", 20)
                        // Only the synthetic native acknowledgement changes UI.
                        h.acknowledge(ack, now)
                        assertTrue(h.view().getBoolean("requiredReady"))
                        assertEquals(JSONArray().put("hop-499").toString(), h.view().getJSONArray("routes").getJSONObject(0).getJSONArray("measuredPath").toString())
                        selected = true
                    } else h.failed(probe, now)
                }
                now += 1000
            }
            assertTrue("late working path was starved", selected)
            assertEquals(500, paths.size)
            assertTrue("normal five-minute receipts were not exercised", renewals>=36)
            assertTrue("500 attempts bypassed the rolling hourly cap", h.starts.last().first>=3*3_600_000L)
            assertFalse(h.controller.requiresRetirement())
        }
        }
    }

    @Test fun signedMandatoryIncumbentPrecedesAnotherGroupsOptionalTurnWithoutExtraStarts() {
        val raw=config(choices=2,groupCount=2)
        val budget=AdaptiveProbeBudget()
        AssignedPolicyContinuityFixture(raw).use { assignment ->
            Harness(raw,assignment.binding(),budget).use { h ->
                assertEquals(Policy.hash(raw),assignment.binding().contentHash)
                fun start(at:Long):JSONObject {
                    assignment.elapsed=at
                    h.bind(assignment.binding(),at)
                    return checkNotNull(h.tick(at))
                }
                fun confirm(at:Long,group:String):JSONObject = start(at).also {
                    assertEquals(group,it.getString("group"))
                    assertEquals("hop-000",it.getJSONArray("hops").getString(0))
                    h.selected(it,at)
                }
                h.ready(1000)
                confirm(1000,"group-00");confirm(6000,"group-01")
                confirm(76000,"group-00");confirm(81000,"group-01")
                confirm(151000,"group-00");confirm(156000,"group-01")
                assertTrue(h.controller.requestGroupCheck(h.scope,"managed-01"))
                confirm(186000,"group-01")
                confirm(226000,"group-00")

                // Preserve the existing in-group 120s boundary: this optional
                // turn leaves group01's incumbent sample at186s and cursor at00.
                val firstReserve=start(306000)
                assertEquals("group-01",firstReserve.getString("group"))
                assertEquals("hop-001",firstReserve.getJSONArray("hops").getString(0))
                assertEquals("discard",h.verified(firstReserve,306000,200).getString("command"))
                h.acknowledge(h.status().put("request",firstReserve.getString("request"))
                    .put("group","group-01").put("hops",firstReserve.getJSONArray("hops"))
                    .put("code","discarded").put("groupSelected",true),306000)

                // At311s group00 has an eligible reserve and the first fair turn,
                // but group01's125s-old incumbent requires a strict recheck.
                val count=h.starts.size
                val incumbent=start(311000)
                assertEquals("group-01",incumbent.getString("group"))
                assertEquals("hop-000",incumbent.getJSONArray("hops").getString(0))
                assertEquals(count+1,h.starts.size)
                val charged=budget.checkpoint().entries.size
                assertNull(h.tick(312000)) // Actual pending native owner is retained.
                assertEquals(charged,budget.checkpoint().entries.size)
                h.selected(incumbent,314000)
                assertNull(h.tick(315999)) // Existing5s spacing, no priority bypass.
                val secondReserve=start(316000)
                assertEquals("group-00",secondReserve.getString("group"))
                assertEquals("hop-001",secondReserve.getJSONArray("hops").getString(0))
                assertEquals(count+2,h.starts.size)
                assertEquals(h.starts.size,budget.checkpoint().entries.size)
                assertEquals(3,h.starts.count {316000-it.first<60000})
                assertFalse(h.controller.requiresRetirement())
            }
        }
    }

    @Test fun sparseRecoveryFindsTheLastEligibleHopWithoutForceOrExtraNetworkProbes() {
        Harness(config(choices=193,sparse=true)).use { h ->
            h.ready(1000)
            // Three empty 64-position pages. Repeated status ticks are safe while waiting.
            for (now in listOf(1000L,1500L,2000L,3000L,4000L,7000L))assertNull(h.tick(now))
            assertTrue(h.starts.isEmpty())
            val start=checkNotNull(h.tick(8000))
            assertEquals("hop-192",start.getJSONArray("hops").getString(0))
            assertFalse(h.view().getBoolean("requiredReady"))
            h.selected(start,8000)
            assertEquals(1,h.starts.size)
            assertTrue(h.view().getBoolean("requiredReady"))
        }
    }

    @Test fun emptyCPUQuantumYieldsToAnotherDueGroupWithoutAnotherProbe() {
        Harness(config(choices=129, groupCount=2, blockedFirst=true)).use { h ->
            h.ready(1000)
            assertNull(h.tick(1000)) // 64 ineligible raw positions; not exhaustion.
            assertTrue(h.starts.isEmpty())
            h.controller.force() // A manual refresh cannot monopolize the cursor.
            val working = checkNotNull(h.tick(2000))
            assertEquals("group-01", working.getString("group"))
            assertEquals("hop-128", working.getJSONArray("hops").getString(0))
            h.selected(working, 2000)
            assertEquals(1, h.starts.size)
            assertFalse(h.view().getBoolean("requiredReady")) // independent blocked group remains unproved.
        }
    }

    @Test fun cooldownCPUQuantumYieldsWithoutBypassingHalfOpenOrHealthyGroup() {
        Harness(config(choices=1, groupCount=2, publicExit=true)).use { h ->
            h.ready(1000)
            val first = checkNotNull(h.tick(1000)); assertEquals("group-00", first.getString("group")); h.failed(first, 1000, "exit_mismatch")
            val healthy = checkNotNull(h.tick(6000)); assertEquals("group-01", healthy.getString("group")); h.selected(healthy, 6000)
            val second = checkNotNull(h.tick(11000)); assertEquals("group-00", second.getString("group")); h.failed(second, 11000, "exit_mismatch")
            var retry: JSONObject? = null
            var retryAt = 0L
            for (now in 16_000L..59_000L step 1000) {
                val probe = h.tick(now)
                if (probe!=null) { retry=probe; retryAt=now; break }
            }
            assertNotNull(retry)
            assertEquals("group-00", checkNotNull(retry).getString("group"))
            h.failed(checkNotNull(retry), retryAt, "exit_mismatch") // third failure: at least48s cooldown.
            h.controller.force() // explicit routine refresh retains the new75s cadence and all admission debt.
            assertNull(h.tick(65000)) // critical but cooling group yields its CPU quantum.
            val confirmation = checkNotNull(h.tick(66000)); assertEquals("group-01", confirmation.getString("group")); h.selected(confirmation, 66000)
            assertNull(h.tick(71000)) // blocked group consumes a CPU quantum, not I/O.
            h.controller.force()
            val next = checkNotNull(h.tick(72000))
            assertEquals("group-01", next.getString("group"))
            h.selected(next, 72000)
            assertEquals(6, h.starts.size)
        }
    }

    @Test fun halfOpenAcknowledgementsRespectTheOriginalTrialDeadline() {
        for (outcome in listOf("timely","late-proof","late-ack")) {
            Harness(config(choices=1,publicExit=true)).use {h->
                h.ready(1000)
                for (now in listOf(1000L,6000L)) {
                    val first=checkNotNull(h.tick(now))
                    assertFalse(first.has("retryUntilBootMs"))
                    h.failed(first,now,"exit_mismatch")
                }
                val trial=(11000L..59_000L step 1000).firstNotNullOfOrNull {at->h.tick(at)?.let {at to it}}
                val (start,probe)=checkNotNull(trial)
                val deadline=probe.getLong("retryUntilBootMs")
                assertEquals(start+15_000,deadline)
                val receipt=Policy.hash(probe.getString("request"))
                fun acknowledge(code:String,now:Long,selected:Boolean=false) {
                    h.acknowledge(h.status().put("request",probe.getString("request")).put("group",probe.getString("group"))
                        .put("hops",probe.getJSONArray("hops")).put("code",code).put("receipt",receipt)
                        .put("probeMs",20).put("groupSelected",selected),now)
                }
                when(outcome) {
                    "timely" -> {
                        assertEquals("commit",h.verified(probe,deadline-2).getString("command"))
                        acknowledge("selected",deadline-1,true)
                        assertTrue(h.view().getBoolean("requiredReady"))
                        assertFalse(h.controller.requiresRetirement())
                    }
                    "late-proof" -> {
                        assertEquals("discard",h.verified(probe,deadline).getString("command"))
                        acknowledge("discarded",deadline+1)
                        assertFalse(h.view().getBoolean("requiredReady"))
                        assertFalse(h.controller.requiresRetirement())
                    }
                    else -> {
                        assertEquals("commit",h.verified(probe,deadline-1000).getString("command"))
                        assertEquals("discard",h.verified(probe,deadline).getString("command"))
                        acknowledge("selected",deadline+1,true)
                        assertTrue(h.controller.requiresRetirement())
                        assertFalse(h.view().getBoolean("requiredReady"))
                    }
                }
            }
        }
    }

    @Test fun realContextNativeEpochAndClockChangesDoNotBorrowPositionsOrResetBudgets() {
        Harness(config(choices=500)).use { h ->
            h.ready(1000)
            repeat(8) { index ->
                val now = 1000L+index*6000
                val probe = checkNotNull(h.tick(now))
                assertEquals("hop-%03d".format(index), probe.getJSONArray("hops").getString(0))
                h.failed(probe, now)
            }
            h.rebind(49000)
            assertNull(h.tick(49000)) // Eight old admissions still consume this minute.
            val fresh = checkNotNull(h.tick(62000))
            assertEquals("hop-000", fresh.getJSONArray("hops").getString(0))
            h.failed(fresh, 62000)
            h.epoch=2; h.nativeScope=Policy.hash("synthetic-second-native"); h.ready(68000)
            val native = checkNotNull(h.tick(68000))
            assertEquals("hop-000", native.getJSONArray("hops").getString(0))
            h.failed(native, 68000)
            h.nativeScope=Policy.hash("synthetic-third-native-scope"); h.ready(74000)
            val scoped = checkNotNull(h.tick(74000))
            assertEquals("hop-000", scoped.getJSONArray("hops").getString(0))
            h.failed(scoped, 74000)
            val before = h.starts.size
            assertNull(h.tick(73999))
            assertEquals(before, h.starts.size)
            assertTrue(h.controller.requiresRetirement())
        }
    }
}
