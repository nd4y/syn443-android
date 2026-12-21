package io.syn443.android

import io.syn443.android.vpn.*
import io.syn443.decision.NetworkMode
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
    private class Fixture(val restricted: Boolean = true) {
        val digest: String = Identity.hash("fixture-reference".toByteArray())
        val origin = "https://control.example.invalid"
        private val grant = """{"control":{"address":"8.8.8.8","hostname":"control.example.invalid","port":443,"path":"/probe"},"comparisons":[{"address":"1.1.1.1","hostname":"one.example.invalid","port":443,"path":"/probe"},{"address":"9.9.9.9","hostname":"two.example.invalid","port":443,"path":"/probe"}]}"""
        val raw: String = buildEngine(digest)
        private fun buildEngine(reference: String): String {
            val material = JSONObject().put("overlayId", "overlay").put("resourceId", "resource")
                .put("networkId", "tenant").put("identityEpoch", 1)
                .put("setupReference", reference).put("setupVersion", 1)
            val engine = JSONObject(ManagedAdaptiveRoutesFairnessTest().config(choices = 1, groupCount = 1))
            engine.put("cellular_detection", JSONObject(grant))
            engine.getJSONArray("outbounds")
                .put(JSONObject().put("type", "vless").put("tag", "Exit").put("server", "192.0.2.5")
                    .put("server_port", 443).put("uuid", "00000000-0000-4000-8000-000000000001"))
                .put(JSONObject().put("type", "netbird").put("tag", "Mesh")
                    .put("management_url", origin).put("connection_mode", "direct")
                    .put("direct_ice_timeout_seconds", 8).put("restricted_detour", "Exit")
                    .put("managed", material))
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
        val owner = OverlayHandoff({ clock }, { live })
        val proof = OverlayHandoff.PathProof(requireNotNull(live), requireNotNull(detector.proof(scope, clock)),
            if (restricted) "Exit" else "Mesh", clock, clock + 10_000)
        private val binding = OverlayCredentialBinding(OverlayAddress("fixture", digest, "device-12345", "overlay",
            "netbird", "resource", "tenant", 1, origin), digest, digest, 1, 0, 100_000)
        fun fresh() = OverlayRuntimeMaterial(binding, hash, 4, digest, null, { admitted }, { TimeWindow(1_000, 1_000) })
        val material = fresh()
        fun offer(path: OverlayHandoff.PathProof = proof) = owner.prepare(policy, material, detector, !restricted, path)
        fun ready() = requireNotNull(offer()).also { assertTrue(owner.stopped(it, true)) }
        fun render(ticket: OverlayHandoff.Permit, using: OverlayRuntimeMaterial = material) =
            RestrictedOverlayRender.render(raw, File("/synthetic/state"), using, ticket)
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
                assertFalse(owner.stopped(permit, false))
                assertFalse(owner.stopped(permit, true))
                assertThrows(IllegalStateException::class.java) { render(permit) }
                clock++
                assertNull(offer(proof.copy(sampledAt = clock)))
            }
            with(Fixture(restricted)) {
                val permit = requireNotNull(offer())
                assertNull(offer())
                assertThrows(IllegalStateException::class.java) { render(permit) }
                assertFalse(owner.stopped(permit, true))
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
}
