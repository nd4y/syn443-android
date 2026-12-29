package io.syn443.android

import io.syn443.android.vpn.RouteProbeDurations
import io.syn443.android.vpn.RouteSnapshot
import io.syn443.android.vpn.OverlayTarget
import io.syn443.android.vpn.AddressedRouteJobs
import io.syn443.android.vpn.AssignedPolicyRuntime
import io.syn443.android.vpn.EngineConfig
import io.syn443.android.vpn.LifecycleAccess
import io.syn443.recovery.RouteScope
import io.syn443.recovery.RouteActivation
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

/** Memory-only fixtures: do not change the physical phone's saved configuration. */
class RouteSnapshotTest {
    private val config="""{"outbounds":[{"type":"direct","tag":"public"},{"type":"direct","tag":"internal"},{"type":"direct","tag":"unused"}],"route":{"final":"public"},"route_checks":[{"outbound":"public","required":true,"checks":[{"method":"https_204","target":"https://probe.example.org/generate_204"}]},{"outbound":"internal","checks":[{"method":"ssh_banner","target":"192.0.2.9:22"}]}]}"""
    private val scope=RouteScope(4,2,3,"test-session","config-test")
    private fun manualOwner(revision: String = java.util.UUID.randomUUID().toString()): RouteScope {
        val active = scope.copy(config = revision)
        RouteSnapshot.configure(config, active.config)
        RouteSnapshot.owner(active)
        return active
    }

    private fun displayed(owner: RouteScope) = RouteSnapshot.read(true, true, owner).getString("checkContext")

    @Test fun addressedStartRequiresTheDisplayedNetworkAndCannotDisplaceANewerSlot() {
        val owner = manualOwner("ab".repeat(32))
        val oldStamp = displayed(owner)
        val next = owner.copy(network = owner.network + 1)
        RouteSnapshot.owner(next)
        val stamp = displayed(next)
        assertNotEquals(oldStamp, stamp)
        val jobs = AddressedRouteJobs
        try {
            assertThrows(IllegalArgumentException::class.java) {
                jobs.start("route-1", next.intent, oldStamp, 498) { error("wrong network") }
            }
            val admitted = jobs.start("route-1", next.intent, stamp, 500) { true }
            val id = admitted.getString("jobId")
            assertEquals(next.config, admitted.getString("configRevision"))
            // A delayed starter cannot classify the active request as expired.
            assertThrows(IllegalArgumentException::class.java) {
                jobs.start("route-2", next.intent, stamp, 499) { error("slot was stolen") }
            }
            val observed = jobs.observe(id, next.intent, 501)
            assertEquals("queued", observed.getString("state"))
            assertEquals(next.config, observed.getString("configRevision"))
            assertFalse(jobs.observe("a".repeat(32), next.intent, 501).has("configRevision"))
            val cancelled = jobs.observe(id, next.intent, 502) { error("queued job dispatched") }
            assertEquals("cancelled", cancelled.getString("state"))
            assertEquals(next.config, cancelled.getString("configRevision"))
        } finally {
            RouteSnapshot.owner(null)
        }
    }

    @Test fun addressedStaticRejectsEmptyOldIncompleteAndExpiredReceipts() {
        val jobs = AddressedRouteJobs
        for (reason in listOf("empty", "old", "incomplete", "expired")) {
            val owner = manualOwner()
            try {
                lateinit var job: AddressedRouteJobs.Job
                jobs.start("route-1", owner.intent, displayed(owner)) { job = it; true }
                requireNotNull(jobs.begin(job))
                val before = android.os.SystemClock.elapsedRealtime() - 1L
                val wire = requireNotNull(jobs.staticBatch(job))
                val frame = JSONObject(report(wire, true, running = true))
                val results = frame.getJSONArray("results")
                results.remove(1)
                assertTrue(RouteSnapshot.update(owner, frame.toString()))
                assertEquals("running", jobs.observe(job.id, owner.intent).getString("state"))
                assertTrue(RouteSnapshot.read(true, true, owner).getJSONArray("routes").getJSONObject(0).isNull("latencyMs"))
                frame.put("running", false)
                when (reason) {
                    "empty" -> results.remove(0)
                    "old" -> results.getJSONObject(0).put("sampledElapsedMs", before)
                    "incomplete" -> results.getJSONObject(0).put("complete", false).put("ok", false).put("code", "cancelled")
                    "expired" -> assertEquals("stale", jobs.observe(job.id, owner.intent, job.since + 35_000).getString("state"))
                }
                assertEquals(reason, reason != "expired", RouteSnapshot.update(owner, frame.toString()))
                val expected = if (reason == "empty") "rejected" else "stale"
                assertEquals(reason, expected, jobs.observe(job.id, owner.intent).getString("state"))
                val snapshot = RouteSnapshot.read(true, true, owner)
                assertFalse(snapshot.getBoolean("running"))
                assertFalse(snapshot.getBoolean("requiredReady"))
                assertTrue(snapshot.getJSONArray("routes").getJSONObject(0).isNull("latencyMs"))
            } finally {
                RouteSnapshot.owner(null)
            }
        }
    }

    @Test fun addressedStaticDoesNotPostponePeriodicWorkForOtherRoutes() {
        val jobs = AddressedRouteJobs
        for (cancel in listOf(false, true)) {
            val owner = manualOwner()
            try {
                assertTrue(RouteSnapshot.due())
                lateinit var job: AddressedRouteJobs.Job
                jobs.start("route-1", owner.intent, displayed(owner)) { job = it; true }
                requireNotNull(jobs.begin(job))
                val wire = requireNotNull(jobs.staticBatch(job))
                assertNull(RouteSnapshot.request(owner))
                if (cancel) {
                    jobs.observe(job.id, owner.intent) { true }
                    assertTrue(jobs.cancelledBatch(owner, JSONObject(wire).getString("request")))
                } else {
                    val frame = JSONObject(report(wire, false))
                    frame.getJSONArray("results").remove(1)
                    assertTrue(RouteSnapshot.update(owner, frame.toString()))
                }
                assertEquals(if (cancel) "cancelled" else "finished", jobs.observe(job.id, owner.intent).getString("state"))
                assertTrue(RouteSnapshot.due())
                val next = requireNotNull(RouteSnapshot.request(owner))
                assertEquals(2, JSONObject(next).getJSONArray("routes").length())
                assertTrue(RouteSnapshot.update(owner, report(next, true)))
                assertFalse(RouteSnapshot.due())
            } finally {
                RouteSnapshot.owner(null)
            }
        }
    }

    @Test fun queuedCancellationCannotRunOrFollowAnUnrelatedRouteJob() {
        val owner = manualOwner()
        val jobs = AddressedRouteJobs
        lateinit var job: AddressedRouteJobs.Job
        val reply = jobs.start("route-1", owner.intent, displayed(owner)) { job = it; true }
        assertEquals(setOf("schemaVersion", "jobId", "state"), reply.keys().asSequence().toSet())
        assertEquals("queued", reply.getString("state"))
        assertEquals(job.id, reply.getString("jobId"))
        assertNotEquals(job.ticket.replace("-", ""), job.id)
        assertThrows(IllegalArgumentException::class.java) {
            jobs.start("route-2", owner.intent, displayed(owner)) { error("busy") }
        }
        fun cancel(id: String) = jobs.observe(id, owner.intent) { error("nothing dispatched") }.getString("state")
        assertEquals("stale", cancel("a".repeat(32)))
        assertEquals("cancelled", cancel(job.id))
        assertNull(jobs.begin(job))
        assertEquals("cancelled", cancel(job.id))
        val failed = jobs.start("route-1", owner.intent, displayed(owner)) { false }
        assertEquals("rejected", failed.getString("state"))
        assertEquals("stale", cancel(job.id))
        RouteSnapshot.owner(null)
    }

    @Test fun addressedCancelNeverTakesOverAnAutomaticBatchOrAnotherNetwork() {
        val owner = manualOwner()
        val jobs = AddressedRouteJobs
        lateinit var job: AddressedRouteJobs.Job
        jobs.start("route-1", owner.intent, displayed(owner)) { job = it; true }
        assertEquals("public", jobs.begin(job))
        val key = JSONObject(requireNotNull(jobs.staticBatch(job))).getString("request")
        assertNotEquals(job.id, key.replace("-", ""))
        assertEquals("cancelling", jobs.observe(job.id, owner.intent) { true }.getString("state"))
        assertEquals("cancelling", jobs.observe(job.id, owner.intent) { error("duplicate") }.getString("state"))
        RouteSnapshot.cancelled()
        val automatic = requireNotNull(RouteSnapshot.request(owner, force = true))
        assertNull(jobs.pendingCancellation(job))
        assertFalse(jobs.cancelledBatch(owner, key))
        assertEquals("stale", jobs.observe(job.id, owner.intent).getString("state"))
        assertTrue(RouteSnapshot.update(owner, report(automatic, true)))
        jobs.start("route-2", owner.intent, displayed(owner)) { job = it; true }
        RouteSnapshot.owner(owner.copy(network = owner.network + 1))
        assertNull(jobs.begin(job))
        assertEquals("stale", jobs.observe(job.id, owner.intent).getString("state"))
        RouteSnapshot.owner(null)
    }

    @Test fun addressedStaticJobFinishesOnlyOnItsOwnTerminalReceipt() {
        val owner = manualOwner()
        val jobs = AddressedRouteJobs
        lateinit var job: AddressedRouteJobs.Job
        jobs.start("route-1", owner.intent, displayed(owner)) { job = it; true }
        requireNotNull(jobs.begin(job))
        val wire = requireNotNull(jobs.staticBatch(job))
        val terminal = JSONObject(report(wire, false))
        terminal.getJSONArray("results").remove(1)
        assertFalse(RouteSnapshot.update(owner, JSONObject(terminal.toString()).put("request", "foreign").toString()))
        assertEquals("running", jobs.observe(job.id, owner.intent).getString("state"))
        jobs.observe(job.id, owner.intent) { true }
        val late = requireNotNull(jobs.pendingCancellation(job))
        assertFalse(jobs.cancelledBatch(owner, "other"))
        assertTrue(RouteSnapshot.update(owner, terminal.toString()))
        assertFalse(jobs.cancelledBatch(owner, late))
        assertEquals("finished", jobs.observe(job.id, owner.intent) { error("terminal") }.getString("state"))
        jobs.start("route-2", owner.intent, displayed(owner)) { job = it; true }
        requireNotNull(jobs.begin(job))
        val next = JSONObject(requireNotNull(jobs.staticBatch(job))).getString("request")
        jobs.observe(job.id, owner.intent) { true }
        assertEquals(next, jobs.pendingCancellation(job))
        assertFalse(jobs.cancelledBatch(owner.copy(network = owner.network + 1), next))
        assertTrue(jobs.cancelledBatch(owner, next))
        assertFalse(jobs.cancelledBatch(owner, next))
        assertEquals("cancelled", jobs.observe(job.id, owner.intent).getString("state"))
        RouteSnapshot.owner(null)
    }

    @Test fun routeJobTimeoutAndOwnerLossDiscardLateCompletion() {
        val owner = manualOwner()
        val jobs = AddressedRouteJobs
        lateinit var job: AddressedRouteJobs.Job
        jobs.start("route-1", owner.intent, displayed(owner), 100) { job = it; true }
        assertNull(jobs.begin(job, 35_100))
        jobs.finish(job, "finished")
        assertEquals("stale", jobs.observe(job.id, owner.intent, 35_100).getString("state"))
        jobs.start("route-1", owner.intent, displayed(owner), 100) { job = it; true }
        requireNotNull(jobs.begin(job, 101))
        jobs.finish(job, "finished", 35_100)
        assertEquals("stale", jobs.observe(job.id, owner.intent, 35_100).getString("state"))
        jobs.start("route-1", owner.intent, displayed(owner)) { job = it; true }
        requireNotNull(jobs.begin(job))
        jobs.observe(job.id, owner.intent) { true }
        jobs.cancellationRefused(job)
        assertEquals("running", jobs.observe(job.id, owner.intent).getString("state"))
        jobs.finish(job, "finished")
        assertEquals("finished", jobs.observe(job.id, owner.intent).getString("state"))
        jobs.start("route-1", owner.intent, displayed(owner)) { job = it; true }
        assertEquals("stale", jobs.observe(job.id, owner.intent + 1) { error("owner changed") }.getString("state"))
        RouteSnapshot.owner(null)
    }
    private fun setup(){RouteSnapshot.configure(config,"test-${java.util.UUID.randomUUID()}");RouteSnapshot.owner(scope)}
    private fun report(request:String,ok:Boolean,running:Boolean=false)=JSONObject().put("request",JSONObject(request).getString("request")).put("running",running).put("results",org.json.JSONArray()
        .put(JSONObject().put("id","route-1").put("complete",true).put("ok",ok).put("code",if(ok)"ok" else "dial_failed").put("elapsedMs",5).put("sampledElapsedMs",android.os.SystemClock.elapsedRealtime()).put("path",org.json.JSONArray().put("route-1")))
        .put(JSONObject().put("id","route-2").put("complete",true).put("ok",false).put("code","ssh_banner_mismatch").put("elapsedMs",8).put("sampledElapsedMs",android.os.SystemClock.elapsedRealtime()).put("path",org.json.JSONArray().put("route-2")))).toString()
    private fun resourceOwner(): RouteScope {
        val owner = scope.copy(config = java.util.UUID.randomUUID().toString())
        val raw = JSONObject(config)
        raw.getJSONArray("outbounds").getJSONObject(1).put("type", "netbird")
        raw.getJSONArray("route_checks").getJSONObject(1).getJSONArray("checks")
            .put(JSONObject().put("method", "tls").put("target", "https://private.example.invalid:443"))
            .put(JSONObject().put("method", "tcp").put("target", "192.0.2.10:80"))
        RouteSnapshot.configure(raw.toString(), owner.config)
        RouteSnapshot.owner(owner)
        return owner
    }

    @Test fun netBirdResourcePrefixBelongsToOneCurrentCompleteObservation() {
        val owner = resourceOwner()
        fun snapshot(scope: RouteScope = owner, ready: Boolean = true, now: Long = android.os.SystemClock.elapsedRealtime()) =
            RouteSnapshot.readAt(true, ready, scope, now).getJSONArray("routes").getJSONObject(1)
        fun completeChecks() = snapshot().getJSONArray("resourceChecks").let { checks ->
            assertEquals(3, checks.length())
            (0 until checks.length()).map { checks.getJSONObject(it).getString("state") }
        }
        try {
            val request = requireNotNull(RouteSnapshot.request(owner, force = true))
            val reply = JSONObject(report(request, true))
            val row = reply.getJSONArray("results").getJSONObject(1)
            row.put("code", "tls_failed").put("attemptedChecks", 2)
            assertTrue(RouteSnapshot.update(owner, reply.toString()))
            assertEquals(listOf("passed", "failed", "skipped"), completeChecks())
            val status = JSONObject().put("generation", owner.intent).put("networkEpoch", owner.network)
                .put("desiredOn", true).put("engineActive", true).put("configRevision", owner.config)
            assertFalse(RouteSnapshot.view(status).has("snapshotElapsedMs"))
            repeat(2) {
                val owned = RouteSnapshot.view(status, includeManual = true)
                val age = owned.getJSONArray("routes").getJSONObject(1).getLong("ageMs")
                assertEquals(row.getLong("sampledElapsedMs"), owned.getLong("snapshotElapsedMs") - age)
            }
            val details = snapshot().getJSONArray("resourceChecks")
            assertEquals("tls", details.getJSONObject(1).getString("method"))
            assertTrue((0 until details.length()).all { details.getJSONObject(it).length() == 2 })
            assertFalse(details.toString().contains("private.example"))
            assertFalse(details.toString().contains("192.0.2"))
            // A caller cannot mutate the retained observation through the projection.
            details.getJSONObject(1).put("state", "passed")
            assertEquals("failed", completeChecks()[1])
            assertFalse(snapshot(owner.copy(network = owner.network + 1)).has("resourceChecks"))
            assertFalse(snapshot(owner.copy(config = "changed")).has("resourceChecks"))
            assertFalse(snapshot(ready = false).has("resourceChecks"))
            assertFalse(snapshot(now = row.getLong("sampledElapsedMs") +
                io.syn443.recovery.RouteEvidence.DEFAULT_TTL_MS + 1).has("resourceChecks"))
            val fresh = requireNotNull(RouteSnapshot.request(owner, force = true))
            assertFalse(snapshot().has("resourceChecks"))
            assertFalse(RouteSnapshot.update(owner, reply.toString()))
            val success = JSONObject(report(fresh, true))
            success.getJSONArray("results").getJSONObject(1).put("ok", true).put("code", "ok").put("attemptedChecks", 3)
            assertTrue(RouteSnapshot.update(owner, success.toString()))
            assertEquals(listOf("passed", "passed", "passed"), completeChecks())
            val newOwner = owner.copy(activation = owner.activation + 1)
            RouteSnapshot.owner(newOwner)
            assertFalse(snapshot(newOwner).has("resourceChecks"))
        } finally {
            RouteSnapshot.owner(null)
        }
    }

    @Test fun netBirdResourcePrefixRejectsContradictoryCountsMethodsAndPaths() {
        val invalid = JSONObject(config)
        invalid.getJSONArray("outbounds").getJSONObject(1).put("type", "netbird")
        invalid.getJSONArray("route_checks").getJSONObject(1).getJSONArray("checks")
            .put(JSONObject().put("method", "tls").put("target", "private.example.invalid:443"))
        assertThrows(IllegalArgumentException::class.java) { RouteSnapshot.validate(invalid) }
        val owner = resourceOwner()
        fun discard(change: (JSONObject) -> Unit) {
            val request = requireNotNull(RouteSnapshot.request(owner, force = true))
            val result = JSONObject(report(request, true))
            val rows = result.getJSONArray("results")
            rows.getJSONObject(0).put("attemptedChecks", 1)
            val row = rows.getJSONObject(1).put("attemptedChecks", 1)
            change(row)
            assertTrue(RouteSnapshot.update(owner, result.toString()))
            val visible = RouteSnapshot.read(true, true, owner).getJSONArray("routes")
            assertFalse(visible.getJSONObject(0).has("resourceChecks"))
            assertFalse(visible.getJSONObject(1).has("resourceChecks"))
        }
        try {
            discard { it.remove("attemptedChecks") }
            for (n in listOf(0, -1, 4, "1", false, 1.5)) discard { it.put("attemptedChecks", n) }
            discard { it.put("attemptedChecks", 2) } // SSH banner mismatch cannot be a TLS failure.
            discard { it.put("ok", true).put("code", "ok") }
            discard { it.put("complete", false).put("code", "cancelled") }
            discard { it.put("path", org.json.JSONArray().put("route-1")) }
            discard { it.put("path", org.json.JSONArray()) }
        } finally {
            RouteSnapshot.owner(null)
        }
    }

    @Test fun passiveOverlayHealthUsesOnlyCurrentAssignedRouteAndPreservesPendingChecks() {
        val owner = scope.copy(config = java.util.UUID.randomUUID().toString())
        val raw = JSONObject(config)
        raw.getJSONArray("outbounds").getJSONObject(1).put("type", "netbird")
        fun target(active: RouteScope = owner) =
            RouteSnapshot.overlayTarget(active.intent, active.network, active.config)
        try {
            RouteSnapshot.configure(raw.toString(), owner.config)
            RouteSnapshot.owner(owner)
            assertEquals(OverlayTarget.UNKNOWN, target())
            val request = requireNotNull(RouteSnapshot.request(owner, force = true))
            repeat(2) { assertEquals(OverlayTarget.PENDING, target()) }
            assertTrue(RouteSnapshot.update(owner, report(request, true)))
            // The public route passed, the separate overlay target failed.
            assertEquals(OverlayTarget.FAILED, target())
            assertEquals(OverlayTarget.UNKNOWN, target(owner.copy(network = owner.network + 1)))
            assertEquals(OverlayTarget.UNKNOWN, target(owner.copy(intent = owner.intent + 1)))
            assertEquals(OverlayTarget.UNKNOWN, target(owner.copy(config = "changed")))
            val next = requireNotNull(RouteSnapshot.request(owner, force = true))
            assertEquals(OverlayTarget.PENDING, target())
            val success = JSONObject(report(next, false))
            success.getJSONArray("results").getJSONObject(1).put("ok", true).put("code", "ok")
            assertTrue(RouteSnapshot.update(owner, success.toString()))
            assertEquals(OverlayTarget.WORKING, target())
            RouteSnapshot.owner(owner.copy(activation = owner.activation + 1))
            assertEquals(OverlayTarget.UNKNOWN, target())
        } finally {
            RouteSnapshot.owner(null)
        }
    }

    @Test fun ordinaryHttpsAndConflictingCountryChecksCannotConfirmAnExitClass() {
        fun status(vararg requiredClasses: String): JSONObject {
            val raw = JSONObject(config)
            val checks = raw.getJSONArray("route_checks").getJSONObject(0).getJSONArray("checks")
            for (exit in requiredClasses) {
                checks.put(JSONObject().put("method", "https_exit_country")
                    .put("target", "https://exit.example.invalid/").put("expected_exit_class", exit))
            }
            val owner = scope.copy(config = java.util.UUID.randomUUID().toString())
            RouteSnapshot.configure(raw.toString(), owner.config)
            RouteSnapshot.owner(owner)
            val request = requireNotNull(RouteSnapshot.request(owner, force = true))
            assertTrue(RouteSnapshot.update(owner, report(request, true)))
            return RouteSnapshot.read(true, true, owner).getJSONArray("routes").getJSONObject(0)
        }
        try {
            assertFalse(status().has("verifiedExit"))
            assertEquals("RU", status("RU").getJSONObject("verifiedExit").getString("class"))
            assertFalse(status("RU", "NON_RU").has("verifiedExit"))
        } finally {
            RouteSnapshot.owner(null)
        }
    }

    @Test fun applicationDurationsCountDistinctSuccessesAndRetireOnLossOfRouteEvidence() {
        val owner = scope.copy(config = java.util.UUID.randomUUID().toString())
        RouteSnapshot.configure(config, owner.config)
        RouteSnapshot.owner(owner)
        fun row(index: Int = 0) = RouteSnapshot.read(true, true, owner).getJSONArray("routes").getJSONObject(index)
        fun sample(ms: Long, ok: Boolean = true, doubleRead: Boolean = false) {
            val request = requireNotNull(RouteSnapshot.request(owner, force = true))
            val result = JSONObject(report(request, ok, running = doubleRead))
            result.getJSONArray("results").getJSONObject(0).put("elapsedMs", ms)
            assertTrue(RouteSnapshot.update(owner, result.toString()))
            if (doubleRead) assertTrue(RouteSnapshot.update(owner, result.put("running", false).toString()))
        }
        try {
            sample(0, doubleRead = true)
            assertFalse(row().has("durationDistribution"))
            sample(51)
            val stats = row().getJSONObject("durationDistribution")
            assertEquals(2, stats.getInt("samples"))
            assertEquals(0, stats.getLong("p50Ms"))
            assertEquals(51, stats.getLong("p95Ms"))
            assertFalse(row(1).has("durationDistribution"))
            sample(700, ok = false)
            assertFalse(row().has("durationDistribution"))
            sample(19)
            assertFalse(row().has("durationDistribution"))
            sample(21)
            assertTrue(row().has("durationDistribution"))
            val later = android.os.SystemClock.elapsedRealtime() + 120_001
            assertFalse(RouteSnapshot.readAt(true, true, owner, later).getJSONArray("routes").getJSONObject(0).has("durationDistribution"))
            RouteSnapshot.owner(owner.copy(network = owner.network + 1))
            assertFalse(row().has("durationDistribution"))
        } finally { RouteSnapshot.owner(null) }
    }

    @Test fun routeDurationWindowBoundsSamplesLifetimeAndPathIdentity() {
        var window: RouteProbeDurations? = null
        val path = listOf("entry", "exit")
        for (i in 1L..23L) {
            window = RouteProbeDurations.append(window, path, "sample-$i", i, i)
        }
        val current = requireNotNull(window)
        val stats = requireNotNull(current.summary(23))
        assertEquals(20, stats.getInt("samples"))
        assertEquals(13, stats.getLong("p50Ms"))
        assertEquals(22, stats.getLong("p95Ms"))
        val duplicate = RouteProbeDurations.append(current, path, "sample-23", 24, 1000)
        assertSame(current, duplicate)
        assertNull(current.summary(22))
        assertEquals(2, requireNotNull(current.summary(900_021)).getInt("samples"))
        assertNull(current.summary(900_022))
        val moved = RouteProbeDurations.append(current, listOf("entry", "new-exit"), "next", 25, 9)
        assertNull(moved.summary(25))
    }

    @Test fun terminalOmissionAndDeadlineClearOnlyMissingMeasurements() {
        for (deadline in listOf(false, true)) {
            setup()
            val first = checkNotNull(RouteSnapshot.request(scope))
            assertTrue(RouteSnapshot.update(scope, report(first, true)))
            val retry = checkNotNull(RouteSnapshot.request(scope, force = true))
            val partial = JSONObject(report(retry, true, running = true))
            partial.getJSONArray("results").remove(1)
            assertTrue(RouteSnapshot.update(scope, partial.toString()))
            if (!deadline) assertTrue(RouteSnapshot.update(scope, partial.put("running", false).toString()))
            val now = android.os.SystemClock.elapsedRealtime()
            val snapshot = RouteSnapshot.readAt(true, true, scope, if (deadline) now + 35_001 else now)
            assertFalse(snapshot.getBoolean("running"))
            val routes = snapshot.getJSONArray("routes")
            assertEquals(5, routes.getJSONObject(0).getLong("latencyMs"))
            assertEquals(1, routes.getJSONObject(0).getJSONArray("measuredPath").length())
            val missing = routes.getJSONObject(1)
            assertEquals("incomplete", missing.getString("state"))
            assertEquals("cancelled", missing.getString("reason"))
            assertTrue(missing.isNull("latencyMs"))
            assertEquals(0, missing.getJSONArray("measuredPath").length())
        }
    }

    @Test fun incompleteAttemptDropsPathAttributionAndKeepsCompletedSibling() {
        val owner = scope.copy(config = java.util.UUID.randomUUID().toString())
        RouteSnapshot.configure(config, owner.config)
        RouteSnapshot.owner(owner)
        try {
            val first = checkNotNull(RouteSnapshot.request(owner, force = true))
            assertTrue(RouteSnapshot.update(owner, report(first, true)))
            val retry = checkNotNull(RouteSnapshot.request(owner, force = true))
            val attempt = JSONObject(report(retry, false))
            attempt.getJSONArray("results").getJSONObject(0)
                .put("complete", false).put("code", "path_changed")

            assertTrue(RouteSnapshot.update(owner, attempt.toString()))
            val snapshot = RouteSnapshot.read(true, true, owner)
            assertFalse(snapshot.getBoolean("requiredReady"))
            val routes = snapshot.getJSONArray("routes")
            val changed = routes.getJSONObject(0)
            assertEquals("incomplete", changed.getString("state"))
            assertEquals("path_changed", changed.getString("reason"))
            assertEquals(0, changed.getJSONArray("measuredPath").length())
            val stable = routes.getJSONObject(1)
            assertEquals("failed", stable.getString("state"))
            assertEquals("route-2", stable.getJSONArray("measuredPath").getString(0))
        } finally {
            RouteSnapshot.owner(null)
        }
    }

    @Test fun preRequestTerminalSampleCannotProveReadinessOrReplaceFreshSibling() {
        val owner = scope.copy(config = java.util.UUID.randomUUID().toString())
        RouteSnapshot.configure(config, owner.config)
        RouteSnapshot.owner(owner)
        try {
            val stale = android.os.SystemClock.elapsedRealtime() - 1L
            val request = checkNotNull(RouteSnapshot.request(owner, force = true))
            val response = JSONObject(report(request, true))
            val results = response.getJSONArray("results")
            results.getJSONObject(0).put("sampledElapsedMs", stale)
            results.getJSONObject(1).put("ok", true).put("code", "ok")

            assertTrue(RouteSnapshot.update(owner, response.toString()))
            val snapshot = RouteSnapshot.read(true, true, owner)
            assertFalse(snapshot.getBoolean("requiredReady"))
            val routes = snapshot.getJSONArray("routes")
            val required = routes.getJSONObject(0)
            assertEquals("incomplete", required.getString("state"))
            assertTrue(required.isNull("latencyMs"))
            assertEquals(0, required.getJSONArray("measuredPath").length())
            assertEquals("working", routes.getJSONObject(1).getString("state"))
        } finally {
            RouteSnapshot.owner(null)
        }
    }

    @Test fun preRequestRunningSampleDoesNotConsumeTheFreshRouteReceipt() {
        val owner = scope.copy(config = java.util.UUID.randomUUID().toString())
        RouteSnapshot.configure(config, owner.config)
        RouteSnapshot.owner(owner)
        try {
            val stale = android.os.SystemClock.elapsedRealtime() - 1L
            val request = checkNotNull(RouteSnapshot.request(owner, force = true))
            val response = JSONObject(report(request, true, running = true))
            val result = response.getJSONArray("results").getJSONObject(0)
            result.put("sampledElapsedMs", stale).put("elapsedMs", 999)

            assertTrue(RouteSnapshot.update(owner, response.toString()))
            val pending = RouteSnapshot.read(true, true, owner).getJSONArray("routes").getJSONObject(0)
            assertEquals("checking", pending.getString("state"))
            assertTrue(pending.isNull("latencyMs"))

            result.put("sampledElapsedMs", android.os.SystemClock.elapsedRealtime()).put("elapsedMs", 17)
            assertTrue(RouteSnapshot.update(owner, response.put("running", false).toString()))
            val snapshot = RouteSnapshot.read(true, true, owner)
            val measured = snapshot.getJSONArray("routes").getJSONObject(0)
            assertTrue(snapshot.getBoolean("requiredReady"))
            assertEquals("working", measured.getString("state"))
            assertEquals(17L, measured.getLong("latencyMs"))
        } finally {
            RouteSnapshot.owner(null)
        }
    }

    @Test fun replacedPolicyCannotShowAnotherBatchPendingOrFailed() {
        val owner = scope.copy(config = "current-policy")
        RouteSnapshot.owner(null)
        RouteSnapshot.configure(config, owner.config)
        RouteSnapshot.owner(owner)
        try {
            val status = JSONObject().put("desiredOn", true).put("engineActive", true)
                .put("networkEpoch", owner.network).put("generation", owner.intent).put("configRevision", "replaced")
            val request = checkNotNull(RouteSnapshot.request(owner))
            val other = RouteSnapshot.view(status)
            assertFalse(other.getBoolean("running"))
            assertFalse(other.getJSONArray("routes").getJSONObject(0).getBoolean("checkPending"))
            status.put("configRevision", owner.config)
            assertTrue(RouteSnapshot.view(status).getBoolean("running"))
            assertTrue(RouteSnapshot.update(owner, report(request, false)))
            val current = RouteSnapshot.view(status).getJSONArray("routes").getJSONObject(0)
            assertEquals("failed", current.getString("state"))
            assertEquals("dial_failed", current.getString("reason"))
            val old = RouteSnapshot.view(status.put("configRevision", "replaced")).getJSONArray("routes").getJSONObject(0)
            assertEquals("unverified", old.getString("state"))
            assertEquals("not_checked", old.getString("reason"))
            assertTrue(old.isNull("latencyMs"))
            assertEquals(0, old.getJSONArray("measuredPath").length())
        } finally {
            RouteSnapshot.owner(null)
        }
    }

    @Test fun independentRoutesKeepOptionalFailureAndUnconfiguredUnknown() {
        setup();val request=checkNotNull(RouteSnapshot.request(scope));assertTrue(RouteSnapshot.update(scope,report(request,true)))
        val view=RouteSnapshot.read(true,true,scope);val rows=view.getJSONArray("routes")
        assertEquals(3,rows.length());assertEquals("working",rows.getJSONObject(0).getString("state"));assertEquals("failed",rows.getJSONObject(1).getString("state"))
        assertEquals("unverified",rows.getJSONObject(2).getString("state"));assertFalse(rows.getJSONObject(2).getBoolean("configured"));assertTrue(view.getBoolean("requiredReady"))
        assertFalse(view.toString().contains("192.0.2.9"));assertFalse(view.toString().contains("probe.example.org"))
    }
    @Test fun routeLateNetworkAndEngineResultsCannotOverrideStop() {
        setup();assertFalse(RouteSnapshot.accepts("route-99"));assertFalse(RouteSnapshot.accepts("route-3"))
        assertNull(RouteSnapshot.request(scope,only="route-99",force=true))
        val request=checkNotNull(RouteSnapshot.request(scope))
        assertFalse(RouteSnapshot.update(scope.copy(network=3),report(request,true)))
        assertFalse(RouteSnapshot.update(scope.copy(engine="new-engine"),report(request,true)))
        assertEquals("off",RouteSnapshot.read(false,true,scope).getJSONArray("routes").getJSONObject(0).getString("state"))
        assertFalse(RouteSnapshot.read(true,true,scope.copy(network=3)).getBoolean("requiredReady"))
    }
    @Test fun currentFailedProbeOnlyShowsKnownCauseForItsStage() {
        setup()
        fun row(on: Boolean = true, active: RouteScope = scope) =
            RouteSnapshot.read(on, true, active).getJSONArray("routes").getJSONObject(0)
        fun accept(reason: String, detail: String, ok: Boolean = false) {
            val request = checkNotNull(RouteSnapshot.request(scope, force = true))
            val frame = JSONObject(report(request, ok))
            frame.getJSONArray("results").getJSONObject(0).put("code", reason).put("cause", detail)
            assertTrue(RouteSnapshot.update(scope, frame.toString()))
        }
        accept("dial_failed", "dns_not_found")
        assertEquals("failed", row().getString("state"))
        assertEquals("dial_failed", row().getString("reason"))
        assertEquals("dns_not_found", row().getString("cause"))
        assertFalse(row(false).has("cause"))
        assertFalse(row(active = scope.copy(network = 9)).has("cause"))
        val stale = RouteSnapshot.readAt(true, true, scope, android.os.SystemClock.elapsedRealtime()+120001)
        assertFalse(stale.getJSONArray("routes").getJSONObject(0).has("cause"))
        accept("tls_failed", "dns_not_found")
        assertFalse(row().has("cause"))
        accept("tls_failed", "sensitive.invalid")
        assertFalse(row().toString().contains("sensitive.invalid"))
        accept("tls_failed", "certificate_untrusted")
        assertEquals("certificate_untrusted", row().getString("cause"))
        accept("ok", "connection_refused", ok = true)
        assertFalse(row().has("cause"))
    }
    @Test fun duplicateRouteHeartbeatCannotRefreshAgeAndNewBatchCanReplaceResult() {
        setup();val first=checkNotNull(RouteSnapshot.request(scope))
        val invalid=JSONObject(report(first,true,true));invalid.getJSONArray("results").getJSONObject(1).put("id","route-99")
        assertThrows(IllegalArgumentException::class.java){RouteSnapshot.update(scope,invalid.toString())}
        assertEquals("checking",RouteSnapshot.read(true,true,scope).getJSONArray("routes").getJSONObject(0).getString("state"))
        assertTrue(RouteSnapshot.update(scope,report(first,true,true)))
        val before=RouteSnapshot.read(true,true,scope).getJSONArray("routes").getJSONObject(0).getLong("ageMs")
        Thread.sleep(30);assertTrue(RouteSnapshot.update(scope,report(first,true,true)))
        assertTrue(RouteSnapshot.read(true,true,scope).getJSONArray("routes").getJSONObject(0).getLong("ageMs")>=before+20)
        assertTrue(RouteSnapshot.update(scope,report(first,true)))
        val next=checkNotNull(RouteSnapshot.request(scope,force=true));assertTrue(RouteSnapshot.update(scope,report(next,false)))
        assertFalse(RouteSnapshot.read(true,true,scope).getBoolean("requiredReady"))

        val owner = scope.copy(config = "runtime-selector")
        val ticket = AssignedPolicyRuntime.Ticket(9, "test-receipt", owner.activation, 1)
        val engine = ManagedFailoverTest().config
        RouteSnapshot.configure(engine, owner.config)
        RouteSnapshot.owner(owner)
        try {
            fun start(assignment: AssignedPolicyRuntime.Ticket? = ticket): JSONObject {
                val request = checkNotNull(RouteSnapshot.request(owner, force = true, assignment = assignment))
                assertNull(RouteSnapshot.runtimeRouteSelection(owner, ticket))
                val row = JSONObject().put("id", "route-3").put("complete", true).put("ok", true)
                    .put("code", "ok").put("elapsedMs", 2)
                    .put("sampledElapsedMs", android.os.SystemClock.elapsedRealtime())
                    .put("path", org.json.JSONArray(listOf("route-3", "route-2")))
                return JSONObject().put("request", JSONObject(request).getString("request"))
                    .put("running", false).put("results", org.json.JSONArray().put(row))
            }
            fun accept(batch: JSONObject) = assertTrue(RouteSnapshot.update(owner, batch.toString()))
            fun result(batch: JSONObject) = batch.getJSONArray("results").getJSONObject(0)
            val batch = start()
            accept(batch.put("running", true))
            assertNull(RouteSnapshot.runtimeRouteSelection(owner, ticket))
            accept(batch.put("running", false))
            val selected = checkNotNull(RouteSnapshot.runtimeRouteSelection(owner, ticket))
            assertEquals("internal", selected.selectorTag)
            assertEquals("reserve", selected.memberTag)
            val sampled = result(batch).getLong("sampledElapsedMs")
            assertEquals(sampled, selected.sampledElapsedMs)
            assertEquals("RuntimeRouteEvidence([redacted])", selected.toString())
            assertEquals(selected, RouteSnapshot.runtimeRouteSelection(owner, ticket, sampled + 59_999))
            assertNull(RouteSnapshot.runtimeRouteSelection(owner, ticket, sampled + 60_000))
            assertNull(RouteSnapshot.runtimeRouteSelection(owner, ticket, sampled - 1))
            for (wrong in listOf(owner.copy(intent = 5), owner.copy(network = 3), owner.copy(activation = 4),
                owner.copy(engine = "new"), owner.copy(config = "other"))) {
                assertNull(RouteSnapshot.runtimeRouteSelection(wrong, ticket))
            }
            for (wrong in listOf(ticket.copy(loginGeneration = 10), ticket.copy(receipt = "renewed"),
                ticket.copy(reauthRevision = 2))) assertNull(RouteSnapshot.runtimeRouteSelection(owner, wrong))
            accept(start())
            assertNotEquals(selected, checkNotNull(RouteSnapshot.runtimeRouteSelection(owner, ticket)))
            val changed = start()
            accept(changed.put("running", true))
            result(changed).put("path", org.json.JSONArray(listOf("route-3", "route-1")))
            accept(changed.put("running", false))
            assertNull(RouteSnapshot.runtimeRouteSelection(owner, ticket))
            for (path in listOf(listOf("route-3"), listOf("route-3", "route-4"),
                listOf("route-3", "route-2", "route-1"), listOf("route-3", "route-3"))) {
                val invalidPath = start()
                result(invalidPath).put("path", org.json.JSONArray(path))
                accept(invalidPath)
                assertNull(RouteSnapshot.runtimeRouteSelection(owner, ticket))
            }
            val failed = start()
            result(failed).put("ok", false).put("code", "dial_failed")
            accept(failed)
            assertNull(RouteSnapshot.runtimeRouteSelection(owner, ticket))
            accept(start(null))
            assertNull(RouteSnapshot.runtimeRouteSelection(owner, ticket))
            accept(start())
            assertNotNull(RouteSnapshot.runtimeRouteSelection(owner, ticket))
            RouteSnapshot.cancelled(true)
            assertNull(RouteSnapshot.runtimeRouteSelection(owner, ticket))
            accept(start())
            assertNotNull(RouteSnapshot.runtimeRouteSelection(owner, ticket))
            RouteSnapshot.owner(owner.copy(network = 3))
            RouteSnapshot.owner(owner)
            assertNull(RouteSnapshot.runtimeRouteSelection(owner, ticket))
        } finally {
            RouteSnapshot.owner(null)
        }
    }
    @Test fun routeProfilesRejectUnsupportedTargetsDuplicatesAndWrongTypes() {
        EngineConfig.validate(config)
        val invalid=listOf(config.replace("https_204","icmp"),config.replace("https://probe.example.org/generate_204","http://probe.example.org/"),config.replace("192.0.2.9:22","192.0.2.9:65536"),config.replace("\"outbound\":\"internal\"","\"outbound\":\"public\""),config.replace("\"required\":true","\"required\":\"yes\""))
        for(raw in invalid)assertThrows(IllegalArgumentException::class.java){EngineConfig.validate(raw)}
        assertThrows(IllegalArgumentException::class.java){EngineConfig.validate(config.replace("\"tag\":\"unused\"","\"tag\":\""+"я".repeat(129)+"\""))}
        val large=JSONObject(config);large.put("route_checks",org.json.JSONArray(listOf("public","internal","unused").map {tag->
            JSONObject().put("outbound",tag).put("checks",org.json.JSONArray(List(4){JSONObject().put("method","https_204").put("target","https://probe.example.org/"+"x".repeat(2000))}))
        }))
        assertThrows(IllegalArgumentException::class.java){EngineConfig.validate(large.toString())}
        assertThrows(org.json.JSONException::class.java){EngineConfig.validate("""{"outbounds":[{"type":"direct","tag":"direct"}],"route_checks":false}""")}
    }
    @Test fun routeClientMetadataNeverReachesNativeConfiguration() {
        val context=androidx.test.platform.app.InstrumentationRegistry.getInstrumentation().targetContext
        val rendered=JSONObject(EngineConfig.render(config,context.noBackupFilesDir))
        assertFalse(rendered.has("route_checks"));assertEquals(3,rendered.getJSONArray("outbounds").length())
        EngineConfig.validateAssigned(config)
        assertThrows(IllegalArgumentException::class.java){EngineConfig.validateAssigned("""{"outbounds":[{"type":"netbird","tag":"overlay"}]}""")}
    }
    @Test fun routeExitProofIsRequiredAndReportsMismatchWithoutExposingAddresses() {
        val raw = config.replace("\"method\":\"https_204\"", "\"method\":\"https_exit_ip\",\"expected_ip\":\"2001:db8::9\"")
        EngineConfig.validate(raw)
        for (invalid in listOf("exit.example.invalid", "192.0.2.09", "fe80::1%wifi", "::ffff:192.0.2.9", "2001:db8::/32")) {
            assertThrows(IllegalArgumentException::class.java) { EngineConfig.validate(raw.replace("2001:db8::9", invalid)) }
        }
        assertThrows(IllegalArgumentException::class.java) { EngineConfig.validate(raw.replace("https_exit_ip", "https_204")) }

        RouteSnapshot.configure(raw, scope.config)
        RouteSnapshot.owner(scope)
        val request = checkNotNull(RouteSnapshot.request(scope))
        val check = JSONObject(request).getJSONArray("routes").getJSONObject(0).getJSONArray("checks").getJSONObject(0)
        assertEquals("2001:db8::9", check.getString("expected_ip"))
        val mismatch = JSONObject(report(request, false))
        mismatch.getJSONArray("results").getJSONObject(0).put("code", "exit_ip_mismatch")
        assertTrue(RouteSnapshot.update(scope, mismatch.toString()))
        val result = RouteSnapshot.read(true, true, scope)
        assertFalse(result.getBoolean("requiredReady"))
        assertEquals("failed", result.getJSONArray("routes").getJSONObject(0).getString("state"))
        assertFalse(result.toString().contains("2001:db8::9"))
        assertFalse(result.toString().contains("probe.example.org"))
    }
    @Test fun countryExitCheckKeepsStrictFieldsAndReportsMismatchPrivately() {
        val raw = config.replace("\"method\":\"https_204\"", "\"method\":\"https_exit_country\",\"expected_exit_class\":\"RU\"")
            .replace("https://probe.example.org/generate_204", "https://probe.example.org/")
        EngineConfig.validate(raw)
        EngineConfig.validate(raw.replace("\"RU\"", "\"NON_RU\""))
        for (bad in listOf(raw.replace("\"RU\"", "\"INTERNAL\""), raw.replace("\"RU\"", "true"),
            raw.replace("\"RU\"", "null"), raw.replace("\"RU\"", "\"ru\""), raw.replace("https_exit_country", "https_204"),
            raw.replace("\"expected_exit_class\":\"RU\",", ""), raw.replace("\"RU\"", "\"RU\",\"expected_ip\":\"192.0.2.9\""),
            raw.replace("https://probe.example.org/", "https://probe.example.org/192.0.2.9"),
            raw.replace("https://probe.example.org/", "https://probe.example.org/?ip=192.0.2.9"),
            raw.replace("https://probe.example.org/", "https://probe.example.org/%2f"))) {
            assertThrows(IllegalArgumentException::class.java) { EngineConfig.validate(bad) }
        }
        RouteSnapshot.configure(raw, scope.config)
        RouteSnapshot.owner(scope)
        val request = checkNotNull(RouteSnapshot.request(scope))
        val check = JSONObject(request).getJSONArray("routes").getJSONObject(0).getJSONArray("checks").getJSONObject(0)
        assertEquals("RU", check.getString("expected_exit_class"))
        val mismatch = JSONObject(report(request, false))
        mismatch.getJSONArray("results").getJSONObject(0).put("code", "exit_country_mismatch")
        assertTrue(RouteSnapshot.update(scope, mismatch.toString()))
        val view = RouteSnapshot.read(true, true, scope)
        assertFalse(view.getBoolean("requiredReady"))
        assertEquals("failed", view.getJSONArray("routes").getJSONObject(0).getString("state"))
        assertFalse(view.toString().contains("probe.example.org"))
        assertFalse(view.toString().contains("expected_exit_class"))
    }

    @Test fun sshWithoutServerPinCannotBeImportedAssignedOrRendered() {
        val root = androidx.test.platform.app.InstrumentationRegistry.getInstrumentation().targetContext.noBackupFilesDir
        val config = JSONObject("""{"outbounds":[{"type":"ssh","tag":"ssh-hop","server":"proxy.example.invalid","server_port":22,"user":"fixture"}]}""")
        val ssh = config.getJSONArray("outbounds").getJSONObject(0)
        // RFC 8032 public test vector encoded as an OpenSSH authorized key.
        val syntheticPublicPin = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea"
        val invalid = listOf(null, JSONObject.NULL, "", " \t", 12, org.json.JSONArray(),
            org.json.JSONArray().put(syntheticPublicPin).put(JSONObject.NULL),
            "$syntheticPublicPin\n$syntheticPublicPin", "\u0085",
            org.json.JSONArray().put(syntheticPublicPin).put("$syntheticPublicPin\r$syntheticPublicPin"),
            "é".repeat(4096) + "\n",
            org.json.JSONArray(List(17) { syntheticPublicPin }), "x".repeat(8193), "x\u0000y")
        for (pins in invalid) {
            ssh.put("host_key", pins)
            val raw = config.toString()
            for (admit in listOf<(String) -> Unit>(EngineConfig::validate, EngineConfig::validateAssigned, { EngineConfig.render(it, root); Unit })) {
                assertEquals("ssh_host_key_required", assertThrows(IllegalArgumentException::class.java) { admit(raw) }.message)
            }
        }
        for (pins in listOf(syntheticPublicPin, "$syntheticPublicPin\r\n", org.json.JSONArray().put(syntheticPublicPin),
            org.json.JSONArray(List(16) { "$syntheticPublicPin\n" }))) {
            ssh.put("host_key", pins)
            val raw = config.toString()
            EngineConfig.validate(raw)
            EngineConfig.validateAssigned(raw)
            val rendered = JSONObject(EngineConfig.render(raw, root)).getJSONArray("outbounds").getJSONObject(0)
            assertEquals(pins.toString(), rendered.get("host_key").toString())
        }
        ssh.put("HOST_KEY", org.json.JSONArray())
        assertEquals("ssh_host_key_required", assertThrows(IllegalArgumentException::class.java) {
            EngineConfig.validate(config.toString())
        }.message)
        ssh.remove("HOST_KEY")
        ssh.put("type", "direct").put("TYPE", "ssh").remove("host_key")
        assertEquals("ambiguous_outbound_type", assertThrows(IllegalArgumentException::class.java) {
            EngineConfig.validate(config.toString())
        }.message)
    }
    @Test fun insecureProxyAndDnsTlsCannotBeImportedAssignedOrRendered() {
        val root = androidx.test.platform.app.InstrumentationRegistry.getInstrumentation().targetContext.noBackupFilesDir
        val proxy = """{"outbounds":[{"type":"http","tag":"proxy","server":"proxy.example.invalid","server_port":443,"tls":{"enabled":true,"insecure":FLAG}}]}"""
        val dns = """{"outbounds":[{"type":"direct","tag":"direct"}],"dns":{"servers":[{"type":"https","tag":"resolver","server":"dns.example.invalid","tls":{"enabled":true,"insecure":FLAG}}],"final":"resolver"}}"""
        val admit = listOf<(String) -> Unit>(EngineConfig::validate, EngineConfig::validateAssigned, { EngineConfig.render(it, root); Unit })
        for (config in listOf(proxy, dns)) for (apply in admit) {
            apply(config.replace("FLAG", "false"))
            apply(config.replace(",\"insecure\":FLAG", ""))
            for (flag in listOf("true", "null", "\"false\"")) {
                assertEquals("tls_verification_required", assertThrows(IllegalArgumentException::class.java) {
                    apply(config.replace("FLAG", flag))
                }.message)
            }
            assertEquals("tls_verification_required", assertThrows(IllegalArgumentException::class.java) {
                apply(config.replace("\"tls\"", "\"TLS\"").replace("\"insecure\"", "\"Insecure\"").replace("FLAG", "true"))
            }.message)
        }
    }
    @Test fun assignedMixedDirectFirstRequiresAnExplicitTypedDefaultRoute() {
        val direct="""{"type":"direct","tag":"outside"}"""
        val proxy="""{"type":"http","tag":"123","server":"proxy.example.invalid","server_port":8080}"""
        val mixed="""{"outbounds":[$direct,$proxy]"""
        val directOnly="""{"outbounds":[$direct]}"""
        val proxyFirst="""{"outbounds":[$proxy,$direct]}"""
        assertEquals("explicit_route_final_required", assertThrows(IllegalArgumentException::class.java) {
            EngineConfig.validateAssigned("$mixed}")
        }.message)
        for(route in listOf(""","route":{}""", ""","route":{"final":""}""", ""","route":{"final":null}""",
            ""","route":{"final":123}""", ""","route":{"final":"123","Final":""}""")) {
            assertThrows(IllegalArgumentException::class.java) {
                EngineConfig.validateAssigned("$mixed$route}")
            }
        }
        EngineConfig.validateAssigned("""$mixed,"route":{"final":"123"}}""")
        EngineConfig.validateAssigned("""$mixed,"route":{"final":"outside"}}""")
        EngineConfig.validateAssigned(directOnly)
        EngineConfig.validateAssigned(proxyFirst)
        EngineConfig.validate("$mixed}")
        EngineConfig.validate("""$mixed,"route":{"final":""}}""")
    }
    @Test fun assignedActivationWaitsForCandidateRoutesAndIgnoresOptionalFailure() {
        val candidate=scope.copy(config="assigned-${java.util.UUID.randomUUID()}")
        RouteSnapshot.configure(config,candidate.config);RouteSnapshot.owner(candidate)
        assertEquals(RouteActivation.WAIT,RouteSnapshot.activation(candidate))
        val request=checkNotNull(RouteSnapshot.request(candidate))
        assertEquals(RouteActivation.WAIT,RouteSnapshot.activation(candidate))
        assertTrue(RouteSnapshot.update(candidate,report(request,true)))
        assertEquals(RouteActivation.READY,RouteSnapshot.activation(candidate))
        val next=checkNotNull(RouteSnapshot.request(candidate,force=true))
        assertTrue(RouteSnapshot.update(candidate,report(next,false)))
        assertEquals(RouteActivation.FAILED,RouteSnapshot.activation(candidate))
    }
    @Test fun assignedActivationCannotReusePriorScopeOrIncompleteRouteProof() {
        val initial=scope.copy(config="assigned-${java.util.UUID.randomUUID()}")
        RouteSnapshot.configure(config,initial.config);RouteSnapshot.owner(initial)
        val request=checkNotNull(RouteSnapshot.request(initial))
        assertTrue(RouteSnapshot.update(initial,report(request,true)))
        val started=android.os.SystemClock.elapsedRealtime()
        assertTrue(RouteSnapshot.prepareActivation(initial,started))
        assertFalse(RouteSnapshot.prepareActivation(initial,started))
        assertFalse(RouteSnapshot.update(initial,report(request,true)))
        assertEquals(RouteActivation.WAIT,RouteSnapshot.activation(initial,started))
        for(candidate in listOf(initial.copy(intent=5),initial.copy(network=3),initial.copy(activation=4),initial.copy(engine="replacement"),initial.copy(config="other"))) {
            assertEquals(RouteActivation.WAIT,RouteSnapshot.activation(candidate))
        }
        val candidate=initial.copy(activation=4);RouteSnapshot.owner(candidate)
        assertTrue(RouteSnapshot.due(10_000));assertFalse(RouteSnapshot.update(initial,report(request,true)))
        assertEquals(RouteActivation.WAIT,RouteSnapshot.activation(candidate))
        val fresh=checkNotNull(RouteSnapshot.request(candidate))
        val incomplete=JSONObject(report(fresh,false));incomplete.getJSONArray("results").getJSONObject(0).put("complete",false).put("code","cancelled")
        assertTrue(RouteSnapshot.update(candidate,incomplete.toString()))
        assertEquals(RouteActivation.WAIT,RouteSnapshot.activation(candidate))
        assertFalse(RouteSnapshot.due(10_000))
        RouteSnapshot.owner(null)
        assertEquals(RouteActivation.WAIT,RouteSnapshot.activation(candidate))
    }
    @Test fun lockedBootStatusHasUnknownIntentAndNoCredentialFields() {
        val locked=LifecycleAccess.lockedStatus()
        assertEquals("NeedsUnlock",locked.getString("phase"));assertTrue(locked.isNull("desiredOn"));assertFalse(locked.getBoolean("desiredOnKnown"));assertFalse(locked.getBoolean("engineActive"))
        assertEquals(setOf("phase","reason","desiredOn","desiredOnKnown","generation","engineActive","osPolicy"),locked.keys().asSequence().toSet())
    }
    @Test fun savedEngineCheckpointCannotClaimAnUnownedLiveProcess() {
        fun saved()=JSONObject().put("engineActive",true).put("desiredOn",true)
            .put("generation",7).put("phase","Recovering")
        val stopped=JSONObject().put("engineActive",false).put("desiredOn",false)
        val absent=LifecycleAccess.engineStatus(stopped,false,false)
        assertFalse(absent.getBoolean("engineActive"));assertTrue(absent.getBoolean("engineStateKnown"))
        // A saved start remains unresolved until retirement clears its checkpoint,
        // even if the old process has already disappeared.
        for(present in listOf(true,false,null)) {
            val unknown=LifecycleAccess.engineStatus(saved(),false,present)
            assertTrue(unknown.isNull("engineActive"));assertFalse(unknown.getBoolean("engineStateKnown"))
            assertTrue(unknown.getBoolean("desiredOn"));assertEquals(7,unknown.getInt("generation"))
            assertEquals("Recovering",unknown.getString("phase"))
        }
        // Explicit resume fences new starts. A stale checkpoint no longer
        // prevents reporting inactive once the process is confirmed absent.
        val fenced = LifecycleAccess.engineStatus(saved().put("resumeRequired", true), false, false)
        assertFalse(fenced.getBoolean("engineActive"));assertTrue(fenced.getBoolean("engineStateKnown"))
        assertTrue(fenced.getBoolean("desiredOn"))
        for (present in listOf(true, null)) {
            val unresolved = LifecycleAccess.engineStatus(saved().put("resumeRequired", true), false, present)
            assertTrue(unresolved.isNull("engineActive"));assertFalse(unresolved.getBoolean("engineStateKnown"))
        }
        fun interruptedStop() = saved().put("desiredOn",false).put("phase","Off")
        val physicallyStopped = LifecycleAccess.engineStatus(interruptedStop(), false, false, serviceAttached = false)
        assertFalse(physicallyStopped.getBoolean("engineActive"))
        assertTrue(physicallyStopped.getBoolean("engineStateKnown"))
        assertEquals(7, physicallyStopped.getInt("generation"))
        for (present in listOf(true, null)) {
            assertTrue(LifecycleAccess.engineStatus(interruptedStop(), false, present, serviceAttached = false).isNull("engineActive"))
        }
        assertTrue(LifecycleAccess.engineStatus(interruptedStop(), false, false, serviceAttached = true).isNull("engineActive"))
        assertTrue(LifecycleAccess.engineStatus(saved(), false, false, serviceAttached = false).isNull("engineActive"))
        assertTrue(LifecycleAccess.engineStatus(interruptedStop().put("phase","Recovering"), false, false, serviceAttached = false).isNull("engineActive"))
        val live=LifecycleAccess.engineStatus(saved(),true,true)
        assertTrue(live.getBoolean("engineActive"));assertTrue(live.getBoolean("engineStateKnown"))
        val readyAfterHandshake=LifecycleAccess.engineStatus(JSONObject().put("engineActive",false),true,null)
        assertTrue(readyAfterHandshake.getBoolean("engineActive"))
    }
}
