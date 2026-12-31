package io.syn443.android

import io.syn443.android.vpn.*
import io.syn443.decision.NetworkMode
import io.syn443.host.HostFence
import io.syn443.host.NativeDispatchOwner
import io.syn443.identity.Identity
import io.syn443.identity.OverlayAddress
import io.syn443.identity.OverlayCredentialBinding
import io.syn443.identity.TimeWindow
import io.syn443.policy.CellularDetectionPolicy
import io.syn443.policy.Policy
import io.syn443.policy.RestrictedNetBirdPolicy
import io.syn443.recovery.RouteScope
import java.io.File
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class OverlayHandoffTest {
    internal class Fixture(val restricted: Boolean = true, private val includeMeshRoute: Boolean = false,
                           private val allowReturn: Boolean = !restricted, engine: String? = null) {
        val digest: String = Identity.hash("fixture-reference".toByteArray())
        val origin = "https://control.example.invalid"
        private val grant = """{"control":{"address":"8.8.8.8","hostname":"control.example.invalid","port":443,"path":"/probe"},"comparisons":[{"address":"1.1.1.1","hostname":"one.example.invalid","port":443,"path":"/probe"},{"address":"9.9.9.9","hostname":"two.example.invalid","port":443,"path":"/probe"}]}"""
        val raw: String = engine ?: buildEngine(digest)
        private fun buildEngine(reference: String): String {
            val material = JSONObject().put("overlayId", "overlay").put("resourceId", "resource")
                .put("networkId", "tenant").put("identityEpoch", 1)
                .put("setupReference", reference).put("setupVersion", 1)
            val engine = JSONObject(ManagedAdaptiveRoutesFairnessTest().config(choices = 1, groupCount = 1))
            if (includeMeshRoute) engine.getJSONObject("route").put("rules", org.json.JSONArray()
                .put(JSONObject().put("ip_cidr", "192.0.2.0/24").put("outbound", "Mesh")))
            engine.put("cellular_detection", JSONObject(grant))
            engine.getJSONArray("outbounds")
                .put(JSONObject().put("type", "vless").put("tag", "Exit").put("server", "192.0.2.5")
                    .put("server_port", 443).put("uuid", "00000000-0000-4000-8000-000000000001"))
                .put(JSONObject().put("type", "netbird").put("tag", "Mesh")
                    .put("management_url", origin).put("connection_mode", "direct")
                    .put("direct_ice_timeout_seconds", 8).put("restricted_detour", "Exit")
                    .put("managed", material).also { if (allowReturn) it.put("direct_return_ipv4", "8.8.4.4") })
            return engine.toString()
        }

        val hash = Policy.hash(raw)
        val grantPlan = requireNotNull(CellularDetectionPolicy.fromEngine(raw))
        val plan = requireNotNull(RestrictedNetBirdPolicy.fromEngine(raw))
        val policy = AdaptivePolicyBinding(7, hash, Policy.hash("authority"), 300_000, 2,
            cellularDetection = grantPlan, restrictedNetBird = plan)
        val route = RouteScope(1, 2, 3, "owner", hash)
        val scope = CellularModeScope(route, PhysicalPathToken(), 10, policy.revision, policy.semanticAuthority,
            grantPlan.contentHash, policy.boot, policy.leaseDeadlineElapsed)
        val mode = if (restricted) NetworkMode.CELLULAR_RESTRICTED else NetworkMode.CELLULAR
        val choice = ManagedNetworkMode.View(ManagedNetworkMode.Scope(1, 2, "owner", hash, policy.semanticAuthority, 2),
            mode, "automatic", emptyList(), 0, 0, scope.lease, "stamp")
        val detector = CellularModeEvidence().apply {
            observe(scope)
            complete(scope, mode, 1_000)
            complete(scope, mode, 31_000)
        }
        var clock = 32_000L
        var admitted = true
        var live: OverlayHandoff.Fence? = OverlayHandoff.Fence(scope, choice)
        val proof = OverlayHandoff.PathProof(requireNotNull(live), requireNotNull(detector.proof(scope, clock)),
            if (restricted) "Exit" else "Mesh", clock, clock + 10_000)
        private val binding = OverlayCredentialBinding(OverlayAddress("fixture", digest, "device-12345", "overlay",
            "netbird", "resource", "tenant", 1, origin), digest, digest, 1, 0, 100_000)
        fun fresh() = OverlayRuntimeMaterial(binding, hash, 4, digest, null, { admitted }, { TimeWindow(1_000, 1_000) })
        val material = fresh()
        val dispatch = NativeDispatchOwner()
        val supervisor = HostFence("f".repeat(32))
        val receipt = requireNotNull(dispatch.reserve(route.intent, route.network))
        val host = requireNotNull(supervisor.reserveStart(1).snapshot.token)
        var ticket: AssignedPolicyRuntime.Ticket? = AssignedPolicyRuntime.Ticket(4, digest, route.activation, 0)
        var leaseCurrent = true
        var leaseReleased = false
        val lease = OverlayOwnerLease(route.engine, material) { released ->
            if (released) leaseReleased else leaseCurrent
        }
        init {
            check(dispatch.bind(receipt, host))
            check(dispatch.dispatch(receipt, host, route.intent, route.network, route.network))
            check(dispatch.ready(receipt, host))
            check(supervisor.started(host, 2).snapshot.phase == HostFence.Phase.RUNNING)
        }
        val owner = OverlayHandoff({ clock }, { live }, OverlayHandoff.Owner(
            lease, dispatch, receipt, supervisor, host, requireNotNull(ticket), { ticket }))
        fun stopDispatch() {
            check(dispatch.revoke(receipt))
            check(dispatch.dispatcherAborted(receipt))
            check(dispatch.confirmedExit(receipt, host, true))
            check(dispatch.release(receipt))
        }
        fun stopHost() {
            check(supervisor.requestStop(3).snapshot.phase == HostFence.Phase.STOPPING)
            check(supervisor.confirmedExit(host, true, 4).snapshot.phase == HostFence.Phase.IDLE)
        }
        fun stop(permit: OverlayHandoff.Permit): Boolean {
            if (!owner.beginStop(permit)) return false
            leaseCurrent = false
            leaseReleased = true
            stopDispatch()
            stopHost()
            return owner.stopped(permit)
        }
        fun offer(path: OverlayHandoff.PathProof = proof) = owner.prepare(policy, material, detector, !restricted, path)
        fun ready() = requireNotNull(offer()).also { assertTrue(stop(it)) }
        fun render(ticket: OverlayHandoff.Permit, using: OverlayRuntimeMaterial = material) =
            RestrictedOverlayRender.render(raw, File("/synthetic/state"), using, ticket)
    }

    private class ManagedProbe(val fixture: Fixture) {
        private val stub = IEngineHost.Stub.asInterface(EngineHostService().onBind(android.content.Intent()))
        val calls = mutableListOf<String>()
        val queued = java.util.ArrayDeque<Runnable>()
        var confirmed = true
        var stillOwned = true
        var viaVless = false
        var epoch = 5L
        var changeOnReply: () -> Unit = {}
        var afterReceipt: () -> Unit = {}
        var grant = AdaptiveStartAdmission.Result(true, fixture.clock, fixture.clock + 1_000)
        val host = object : IEngineHost by stub {
            override fun beginRestrictedManagement(token: String, owner: android.os.IBinder, tag: String, namespace: String,
                                                   detour: String, nativeEpoch: Long, scope: String, deadline: Long,
                                                   latestStartMs: Long): IRestrictedManagementCheck? {
                calls += "begin"
                assertEquals("owner", token)
                assertEquals("Mesh", tag)
                assertEquals(fixture.material.namespace, namespace)
                assertEquals("Exit", detour)
                assertEquals(epoch, nativeEpoch)
                assertEquals(fixture.hash, scope)
                assertEquals(fixture.clock + 30_000, deadline)
                assertEquals(grant.latestStartMs, latestStartMs)
                val handle = RestrictedManagementHost(owner, deadline, latestStartMs,
                    java.util.concurrent.Executor { queued.add(it) }, { stillOwned }, { calls += "release" },
                    { fixture.clock }, { true })
                val started = handle.begin {
                    object : RestrictedManagementNative {
                        override fun probe(): Boolean { calls += "probe"; return confirmed }
                        override fun consume(): Boolean { calls += "consume"; changeOnReply(); return true }
                        override fun cancel() { calls += "cancel" }
                    }
                }
                if (!started) return null
                return IRestrictedManagementCheck.Stub.asInterface(handle.asBinder())
            }
        }
        val request = RestrictedManagementAdmission(fixture.policy, fixture.material, fixture.detector,
            fixture.owner, { afterReceipt(); fixture.live?.let { RestrictedManagementAdmission.Owner(host, it, epoch, fixture.hash, viaVless) } },
            { fixture.clock })
        fun next() = queued.removeFirst().run()
    }

    @Test fun nativeManagementReceiptNeedsExactOwnerAndConfirmedStopBeforeRender() {
        val fixture = Fixture()
        with(ManagedProbe(fixture)) {
            assertTrue(request.begin(grant))
            assertFalse(request.begin(grant))
            assertSame(RestrictedManagementAdmission.Result.Pending, request.poll())
            next()
            assertSame(RestrictedManagementAdmission.Result.Pending, request.poll())
            next()
            val permit = (request.poll() as RestrictedManagementAdmission.Result.Ready).permit
            assertSame(RestrictedManagementAdmission.Result.Refused, request.poll())
            assertTrue(fixture.stop(permit))
            val rendered = fixture.render(permit)
            val nodes = JSONObject(rendered).getJSONArray("outbounds")
            val mesh = (0 until nodes.length()).map(nodes::getJSONObject).single { it.getString("type") == "netbird" }
            assertEquals("Exit", mesh.getString("detour"))
            assertEquals(fixture.material.namespace, mesh.getString("managed_namespace"))
            assertEquals(listOf("begin", "probe", "consume", "cancel", "release"), calls)
            assertThrows(IllegalStateException::class.java) { fixture.render(permit) }
        }
    }

    @Test fun staleOrManualDetectionAndInvalidAdmissionCannotStartManagement() {
        for (event in listOf("manual", "expired", "unproven", "ordinary", "already", "late", "future", "denied", "spent", "wide")) {
            with(ManagedProbe(Fixture(event != "ordinary"))) {
                when (event) {
                    "manual" -> fixture.live = fixture.live!!.copy(choice = fixture.choice.copy(source = "manual"))
                    "expired" -> fixture.clock = fixture.proof.detection.until
                    "unproven" -> fixture.detector.observe(null)
                    "already" -> viaVless = true
                    "late" -> fixture.clock += 1_001
                    "future" -> grant = grant.copy(observedAtMs = fixture.clock + 1)
                    "denied" -> grant = grant.copy(allowed = false)
                    "spent" -> fixture.material.close()
                    "wide" -> grant = grant.copy(latestStartMs = fixture.clock + 1_001)
                }
                if (event == "expired") grant = AdaptiveStartAdmission.Result(true, fixture.clock, fixture.clock + 1_000)
                assertFalse(event, request.begin(grant))
                assertTrue(event, calls.isEmpty())
                request.close()
            }
        }
    }

    @Test fun failedProbeAndRevocationDuringConsumptionCannotProduceAPermit() {
        for (event in listOf("failed", "cancel", "during_delivery", "native", "epoch", "newVote", "owner", "lease", "deadline", "dispatch", "reauth")) {
            with(ManagedProbe(Fixture())) {
                confirmed = event != "failed"
                changeOnReply = {
                    when (event) {
                        "during_delivery" -> afterReceipt = { request.close() }
                        "native" -> stillOwned = false
                        "epoch" -> epoch++
                        "dispatch" -> check(fixture.dispatch.revoke(fixture.receipt))
                        "reauth" -> fixture.ticket = fixture.ticket!!.copy(reauthRevision = 1)
                        "newVote" -> fixture.detector.complete(fixture.scope, fixture.mode, fixture.clock)
                        "owner" -> fixture.live = null
                        "lease" -> fixture.admitted = false
                        "deadline" -> fixture.clock += 30_000
                    }
                    Unit
                }
                assertTrue(event, request.begin(grant))
                next()
                if (confirmed) {
                    assertSame(RestrictedManagementAdmission.Result.Pending, request.poll())
                    if (event == "cancel") request.close()
                    next()
                }
                assertSame(event, RestrictedManagementAdmission.Result.Refused, request.poll())
                assertEquals(event, 1, calls.count { it == "release" })
                assertEquals(event, 1, calls.count { it == "cancel" })
            }
        }
    }

    @Test fun aSuccessfulReturnObservationStillRequiresASeparateSignedTarget() {
        with(Fixture(restricted = false, allowReturn = false)) {
            assertNull(plan.directReturnIPv4)
            assertNull(offer())
        }
        for (restricted in listOf(true, false)) with(Fixture(restricted = restricted, allowReturn = true)) {
            assertEquals("8.8.4.4", plan.directReturnIPv4)
            val config = render(ready())
            assertFalse(config.contains("direct_return_ipv4"))
            assertFalse(config.contains("8.8.4.4"))
            val nodes = JSONObject(config).getJSONArray("outbounds")
            val peer = (0 until nodes.length()).map(nodes::getJSONObject).single { it.getString("type") == "netbird" }
            assertEquals(origin, peer.getString("management_url"))
            assertEquals(if (restricted) "vless" else "direct", peer.getString("connection_mode"))
        }
    }

    @Test fun directAndVlessRenderTheSamePeerOnlyAfterConfirmedStop() {
        val namespaces = mutableSetOf<String>()
        for (restricted in listOf(true, false)) with(Fixture(restricted)) {
            val ticket = ready()
            val rendered = render(ticket)
            val nodes = JSONObject(rendered).getJSONArray("outbounds")
            val peer = (0 until nodes.length()).map { nodes.getJSONObject(it) }.single { it.getString("type") == "netbird" }
            namespaces += peer.getString("managed_namespace")
            assertEquals(material.namespace, peer.getString("managed_namespace"))
            assertEquals(if (restricted) "vless" else "direct", peer.getString("connection_mode"))
            assertEquals(if (restricted) "Exit" else "", peer.optString("detour"))
            assertEquals(!restricted, peer.has("direct_ice_timeout_seconds"))
            assertFalse(peer.has("managed") || peer.has("setup_key") || rendered.contains("restricted_detour"))
            assertEquals(hash, Policy.hash(raw))
            assertThrows(IllegalStateException::class.java) { render(ticket) }
        }
        assertEquals(1, namespaces.size)
    }

    @Test fun failedOrAmbiguousStopCannotResumeOrAuthorizeDirect() {
        for (restricted in listOf(true, false)) {
            with(Fixture(restricted)) {
                val permit = requireNotNull(offer())
                assertFalse(owner.stopped(permit))
                assertFalse(stop(permit))
                assertThrows(IllegalStateException::class.java) { render(permit) }
                clock++
                assertNull(offer(proof.copy(sampledAt = clock)))
            }
            with(Fixture(restricted)) {
                val permit = requireNotNull(offer())
                assertNull(offer())
                assertThrows(IllegalStateException::class.java) { render(permit) }
                assertFalse(stop(permit))
            }
        }
    }

    @Test fun expiredReplacedOrReplayedProofCannotAuthorizeAHandoff() {
        with(Fixture()) {
            assertNull(offer(proof.copy(sampledAt = clock + 1)))
            assertNull(offer(proof.copy(until = clock + 30_001)))
            assertNull(offer(proof.copy(until = clock)))
            val permit = ready()
            clock = proof.until
            assertThrows(IllegalStateException::class.java) { render(permit) }
        }
        with(Fixture()) {
            val permit = ready()
            assertEquals("ok", permit.consume(material, raw) { _, via -> if (via) "ok" else "bad" })
            assertNull(offer())
            detector.complete(scope, mode, clock)
            assertNull(offer(proof.copy(sampledAt = ++clock)))
        }
        with(Fixture(false)) {
            val permit = ready()
            clock--
            assertThrows(IllegalStateException::class.java) { render(permit) }
        }
    }

    @Test fun staleOwnerOrLostAdmissionFencesBothSidesOfRendering() {
        for (loss in 0..5) with(Fixture()) {
            val permit = ready()
            assertThrows(IllegalStateException::class.java) {
                permit.consume(material, raw) { _, _ ->
                    when (loss) {
                        0 -> admitted = false
                        1 -> live = proof.fence.copy(scope = scope.copy(physical = PhysicalPathToken()))
                        2 -> detector.observe(null)
                        3 -> live = proof.fence.copy(scope = scope.copy(route = route.copy(network = 3)))
                        4 -> owner.invalidate()
                        else -> live = proof.fence.copy(choice = choice.copy(stamp = "other"))
                    }
                    "discard"
                }
            }
            assertThrows(IllegalStateException::class.java) { render(permit) }
        }
        with(Fixture()) {
            val permit = ready()
            assertThrows(IllegalStateException::class.java) { render(permit, fresh()) }
        }
        with(Fixture()) {
            val permit = ready()
            assertThrows(IllegalStateException::class.java) {
                permit.consume(material, raw + " ") { _, _ -> throw AssertionError("wrong bytes reached renderer") }
            }
        }
    }

    @Test fun onlyAutomaticCorroboratedDetectionAndExactExitAuthorizeChange() {
        for (restricted in listOf(true, false)) with(Fixture(restricted)) {
            assertNull(offer(proof.copy(target = "other")))
            assertNull(owner.prepare(policy, material, detector, restricted, proof))
            val original = proof.fence
            for (mismatch in listOf(original.copy(choice = choice.copy(source = "manual")),
                    original.copy(scope = scope.copy(boot = 3)), original.copy(scope = scope.copy(policyRevision = 8)),
                    original.copy(scope = scope.copy(grantHash = "other")))) {
                live = mismatch
                assertNull(offer(proof.copy(fence = mismatch)))
            }
            live = original
            detector.observe(null)
            detector.observe(scope)
            detector.complete(scope, mode, clock)
            assertNull(offer())
        }
    }

    @Test fun exitNeedsAllThreeOwnersAndRejectsAnyInterveningLaunch() {
        for (event in listOf("lease", "host", "dispatch", "newHost", "newReceipt", "ticket", "path", "expired")) {
            with(Fixture()) {
                val permit = requireNotNull(offer())
                assertTrue(owner.beginStop(permit))
                leaseCurrent = false
                leaseReleased = event != "lease"
                if (event != "dispatch") stopDispatch()
                if (event != "host") stopHost()
                when (event) {
                    "newHost" -> {
                        val next = requireNotNull(supervisor.reserveStart(5).snapshot.token)
                        check(supervisor.confirmedExit(next, true, 6).snapshot.phase == HostFence.Phase.IDLE)
                    }
                    "newReceipt" -> {
                        val next = requireNotNull(dispatch.reserve(route.intent, route.network))
                        check(dispatch.revoke(next) && dispatch.dispatcherAborted(next) && dispatch.release(next))
                        // A repeated release of the original receipt is idempotent and cannot restore it.
                        check(dispatch.release(receipt))
                    }
                    "ticket" -> ticket = ticket!!.copy(reauthRevision = 1)
                    "path" -> live = proof.fence.copy(scope = scope.copy(handle = 11))
                    "expired" -> clock = proof.until
                }
                assertFalse(event, owner.stopped(permit))
                assertThrows(IllegalStateException::class.java) { render(permit) }
            }
        }
    }

    @Test fun pendingTransitionCannotFreezeAnAmbiguousOrReplacedObservation() {
        for (event in listOf("unknown", "conflict", "replacement", "activation", "owner", "revoked")) {
            with(Fixture()) {
                val permit = requireNotNull(offer())
                when (event) {
                    "unknown" -> detector.complete(scope, null, clock)
                    "conflict" -> detector.complete(scope, NetworkMode.CELLULAR, clock)
                    "replacement" -> detector.complete(scope, mode, clock)
                    "activation" -> ticket = ticket!!.copy(activation = 4)
                    "owner" -> leaseCurrent = false
                    "revoked" -> check(dispatch.revoke(receipt))
                }
                assertNotNull(detector.proof(scope, clock))
                assertFalse(event, owner.beginStop(permit))
                assertFalse(owner.stopped(permit))
                assertThrows(IllegalStateException::class.java) { render(permit) }
            }
        }
    }

    @Test fun secondStopOrRotationDuringRenderCannotPublishTheReplacement() {
        with(Fixture()) {
            val permit = requireNotNull(offer())
            assertTrue(owner.beginStop(permit))
            assertFalse(owner.beginStop(permit))
            assertFalse(owner.stopped(permit))
        }
        for (event in listOf("lease", "dispatch", "ticket", "supervisor")) with(Fixture()) {
            val permit = ready()
            assertThrows(IllegalStateException::class.java) {
                permit.consume(material, raw) { _, _ ->
                    when (event) {
                        "lease" -> leaseReleased = false
                        "dispatch" -> checkNotNull(dispatch.reserve(route.intent, route.network))
                        "ticket" -> ticket = null
                        "supervisor" -> checkNotNull(supervisor.reserveStart(8).snapshot.token)
                    }
                    "discard"
                }
            }
            assertThrows(IllegalStateException::class.java) { render(permit) }
        }
    }

    private class ScheduledProbe {
        val f = Fixture()
        val probe = ManagedProbe(f)
        val workers = java.util.ArrayDeque<Runnable>()
        val callbacks = java.util.ArrayDeque<() -> Unit>()
        val alarms = java.util.ArrayDeque<() -> Unit>()
        var grants = 0
        var required = false
        var budgetSealed = false
        var rejectWorker = false
        var rejectPost = false
        var missing = false
        var permit: OverlayHandoff.Permit? = null
        lateinit var charge: (AdaptiveStartAdmission.Result) -> Unit
        val budget = object : AdaptiveStartAdmission {
            override fun request(nowMs: Long, routine: Boolean, callback: (AdaptiveStartAdmission.Result) -> Unit): Boolean {
                check(routine)
                grants++
                charge = callback
                return true
            }
            override fun canStart(nowMs: Long, routine: Boolean) = routine
            override fun currentTimeMs() = f.clock
            override fun invalidated() = budgetSealed
            override fun routineCadence(groupCount: Int) = 5_000L
        }
        val scheduler = RestrictedManagementScheduler(budget, java.util.concurrent.Executor {
            if (rejectWorker) throw java.util.concurrent.RejectedExecutionException()
            workers.add(it)
        }, { delay, callback ->
            if (rejectPost) false else if (delay == 30_000L) alarms.add(callback) else callbacks.add(callback)
        }, { f.clock }, { required })

        fun schedule(handoff: OverlayHandoff = f.owner) =
            scheduler.schedule(f.policy, f.material, f.detector, handoff, {
                if (missing) null else RestrictedManagementAdmission.Owner(
                    probe.host, checkNotNull(f.live), probe.epoch, f.hash, probe.viaVless)
            }) { check(permit == null); permit = it }
        fun step() = workers.removeFirst().run()
        fun observed() = callbacks.removeFirst().invoke()
        fun drain() {
            while (workers.isNotEmpty()) step()
            while (probe.queued.isNotEmpty()) probe.next()
            while (callbacks.isNotEmpty()) observed()
            while (alarms.isNotEmpty()) alarms.removeFirst().invoke()
            while (workers.isNotEmpty()) step()
        }
        fun throughConsume() {
            check(schedule())
            charge(probe.grant)
            step()
            probe.next()
            observed()
            step()
            probe.next()
            observed()
            step()
        }
    }

    @Test fun oneRoutineGrantDrivesProbeAndConsumptionOffHandler() {
        with(ScheduledProbe()) {
            assertTrue(schedule())
            assertFalse(schedule())
            charge(probe.grant)
            charge(probe.grant)
            assertEquals(1, workers.size)
            assertTrue(probe.calls.isEmpty())
            step()
            probe.next()
            observed()
            step()
            probe.next()
            observed()
            step()
            assertNull(permit)
            observed()
            drain()
            val approved = checkNotNull(permit)
            assertTrue(f.stop(approved))
            // JSON escaping can hide the slash. A path can also contain the
            // namespace without assigning it to the managed peer.
            val nodes = JSONObject(f.render(approved)).getJSONArray("outbounds")
            val peer = (0 until nodes.length()).map(nodes::getJSONObject).single { it.getString("type") == "netbird" }
            assertEquals("Mesh", peer.getString("tag"))
            assertEquals(f.material.namespace, peer.getString("managed_namespace"))
            assertEquals("Exit", peer.getString("detour"))
            assertEquals(listOf("begin", "probe", "consume", "cancel", "release"), probe.calls)
            assertEquals(1, grants)
        }
    }

    @Test fun lateGrantAndRequiredRecoveryCannotDispatchOrRefund() {
        for (kind in listOf("required", "stale", "rewind", "budgetSealed", "spent", "worker", "watchdog")) {
            with(ScheduledProbe()) {
                required = true
                assertFalse(schedule())
                required = false
                assertTrue(schedule())
                when (kind) {
                    "required" -> required = true
                    "stale" -> f.clock += 1_001
                    "rewind" -> f.clock--
                    "budgetSealed" -> budgetSealed = true
                    "spent" -> f.material.close()
                    "worker" -> rejectWorker = true
                    "watchdog" -> alarms.removeFirst().invoke()
                }
                charge(probe.grant)
                required = false
                budgetSealed = false
                drain()
                assertEquals(1, grants)
                assertTrue(kind, probe.calls.isEmpty())
                assertNull(permit)
            }
        }
    }

    @Test fun cancelledProbeNeverCallsBinderFromHandlerOrPublishesLateResults() {
        for (kind in listOf("before", "renewal", "after", "rotation", "required", "epoch", "lost", "post")) {
            with(ScheduledProbe()) {
                assertTrue(schedule())
                charge(probe.grant)
                if (kind == "before") scheduler.cancel()
                if (kind == "renewal") f.detector.complete(f.scope, f.mode, f.clock)
                if (kind == "post") rejectPost = true
                step()
                when (kind) {
                    "rotation" -> f.ticket = null
                    "required" -> required = true
                    "epoch" -> probe.epoch++
                    "lost" -> missing = true
                    "after" -> scheduler.cancel()
                }
                scheduler.refresh()
                if (kind != "post") assertFalse(probe.calls.contains("cancel"))
                drain()
                assertNull(permit)
                if (kind == "before" || kind == "renewal") assertTrue(probe.calls.isEmpty())
                else assertEquals(kind, 1, probe.calls.count { it == "release" })
            }
        }
    }

    @Test fun missingOrLateStorageCallbackCannotRechargeAnAcceptedRequest() {
        for (kind in listOf("watchdog", "cancel", "refused")) {
            with(ScheduledProbe()) {
                assertTrue(schedule())
                when (kind) {
                    "watchdog" -> alarms.removeFirst().invoke()
                    "cancel" -> scheduler.cancel()
                    "refused" -> charge(probe.grant.copy(allowed = false))
                }
                val late = charge
                drain()
                fun fresh() = OverlayHandoff({ f.clock }, { f.live }, OverlayHandoff.Owner(
                    f.lease, f.dispatch, f.receipt, f.supervisor, f.host, checkNotNull(f.ticket), { f.ticket }))
                assertEquals(kind, kind == "refused", schedule(fresh()))
                late(probe.grant)
                assertFalse(schedule(fresh()))
                assertEquals(if (kind == "refused") 2 else 1, grants)
                scheduler.cancel()
                drain()
                assertTrue(probe.calls.isEmpty())
            }
        }
    }

    @Test fun refusalDoesNotSpendAnotherStartForTheSameObservation() {
        with(ScheduledProbe()) {
            probe.confirmed = false
            assertTrue(schedule())
            charge(probe.grant)
            step()
            probe.next()
            observed()
            step()
            observed()
            drain()
            assertNull(permit)
            // A fresh coordinator over the same proof must not re-charge it.
            val handoff = OverlayHandoff({ f.clock }, { f.live }, OverlayHandoff.Owner(
                f.lease, f.dispatch, f.receipt, f.supervisor, f.host, checkNotNull(f.ticket), { f.ticket }))
            assertSame(f.proof.detection, handoff.eligible(f.policy, f.material, f.detector, false, f.live!!))
            repeat(8) { assertFalse(schedule(handoff)) }
            assertEquals(1, grants)
        }
    }

    @Test fun successfulWorkerCannotPublishAfterOwnerOrObservationChanges() {
        for (kind in listOf("detector", "required", "epoch", "lost", "cancel", "clock", "expired", "ticket", "material", "revoke", "owner", "lease")) {
            with(ScheduledProbe()) {
                throughConsume()
                assertTrue(probe.calls.contains("consume"))
                when (kind) {
                    "detector" -> f.detector.observe(null)
                    "required" -> required = true
                    "epoch" -> probe.epoch++
                    "lost" -> missing = true
                    "cancel" -> scheduler.cancel()
                    "clock" -> f.clock--
                    "expired" -> f.clock += 30_000
                    "ticket" -> f.ticket = null
                    "material" -> f.material.close()
                    "revoke" -> check(f.dispatch.revoke(f.receipt))
                    "owner" -> f.owner.invalidate()
                    "lease" -> f.leaseCurrent = false
                }
                observed()
                drain()
                assertNull(kind, permit)
            }
        }
    }
}
