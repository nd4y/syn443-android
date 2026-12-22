package io.syn443.android

import io.syn443.android.support.ReadyConfig
import io.syn443.android.vpn.EngineConfig
import io.syn443.android.vpn.OverlayRuntimeMaterial
import io.syn443.identity.OverlayCredentialBinding
import io.syn443.identity.TimeWindow
import io.syn443.policy.Policy
import io.syn443.policy.RestrictedNetBirdPolicy
import java.io.File
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class HeldOverlayRenderTest {
    private val root = File("/synthetic/state")

    private fun peer(config: JSONObject): JSONObject {
        val nodes = config.getJSONArray("outbounds")
        return (0 until nodes.length()).map(nodes::getJSONObject).single { it.getString("type") == "netbird" }
    }

    private fun OverlayHandoffTest.Fixture.forBytes(
        bytes: String = raw, binding: OverlayCredentialBinding = material.binding,
        waiting: Boolean = false, reconciling: Boolean = false,
    ) = OverlayRuntimeMaterial(binding, Policy.hash(bytes), 4, if (waiting || reconciling) "" else digest,
        null, { admitted }, { TimeWindow(1_000, 1_000) }, waiting, reconciling)

    private fun unavailable(operation: () -> Unit) {
        val failure = assertThrows(IllegalArgumentException::class.java) { operation() }
        assertEquals("restricted_overlay_unavailable", failure.message)
        assertNull(failure.cause)
    }

    private fun denied(raw: String, material: OverlayRuntimeMaterial, plan: RestrictedNetBirdPolicy) {
        unavailable { EngineConfig.validateHeld(raw, material, plan) }
        var published = false
        unavailable {
            EngineConfig.renderHeld(raw, root, material, plan, { published = true }, { published = true })
        }
        assertFalse(published)
    }

    @Test fun heldLaunchLocalizesOnlyTheExactKeylessVlessPeer() {
        with(OverlayHandoffTest.Fixture(includeMeshRoute = true, allowReturn = true)) {
            val before = ReadyConfig.current
            EngineConfig.validateHeld(raw, material, plan)
            val events = mutableListOf<String>()
            val launch = EngineConfig.renderHeld(raw, root, material, plan, routes = {
                events += "routes"
                assertNotNull(it)
                assertEquals("NetBirdWifiRoutes([redacted])", it.toString())
            }, observe = {
                events += "summary"
                val summary = it.snapshot()
                assertEquals(1, summary.getJSONObject("outboundTypes").getInt("netbird"))
                for (value in listOf("hold_for_path", "hold_identity_evidence", material.identityEvidence,
                    material.namespace, origin, requireNotNull(plan.directReturnIPv4))) {
                    assertFalse(summary.toString().contains(value))
                }
            })
            assertEquals(listOf("routes", "summary"), events)
            assertSame(before, ReadyConfig.current)
            val config = JSONObject(launch)
            val node = peer(config)
            assertEquals(plan.overlayTag, node.getString("tag"))
            assertEquals(plan.managementOrigin, node.getString("management_url"))
            assertEquals("vless", node.getString("connection_mode"))
            assertEquals(plan.restrictedDetour, node.getString("detour"))
            assertTrue(node.get("hold_for_path") == true)
            assertTrue(node.get("hold_identity_evidence") == material.identityEvidence)
            assertTrue(node.get("managed_namespace") == material.namespace)
            assertTrue(node.get("state_directory") == File(root.canonicalFile, material.namespace).absolutePath)
            for (key in listOf("managed", "setup_key", "credential_pending", "recover_existing",
                "direct_ice_timeout_seconds", "restricted_detour", "direct_return_ipv4")) assertFalse(node.has(key))
            assertFalse(launch.contains(requireNotNull(plan.directReturnIPv4)))
            node.remove("hold_for_path")
            node.remove("hold_identity_evidence")
            assertFalse(config.toString().contains("hold_"))
            assertFalse(config.toString().contains(material.identityEvidence))
            assertFalse(raw.contains("hold_"))
            assertEquals(hash, Policy.hash(raw))
            assertTrue(material.available())
        }
    }

    @Test fun heldLaunchRequiresBothSignedBranchesAndMatchingBytes() {
        with(OverlayHandoffTest.Fixture(allowReturn = true)) {
            denied("$raw ", material, plan)
            for ((name, value) in listOf("tag" to "Mesh2", "restricted_detour" to "Other",
                "direct_return_ipv4" to "1.1.1.1", "management_url" to "https://other.example.invalid")) {
                val changed = JSONObject(raw)
                peer(changed).put(name, value)
                denied(raw, material, requireNotNull(RestrictedNetBirdPolicy.fromEngine(changed.toString())))
            }
            val noExit = JSONObject(raw)
            peer(noExit).put("restricted_detour", "Missing")
            val bytes = noExit.toString()
            // The direct graph alone is valid. The alternative cannot be resolved.
            denied(bytes, forBytes(bytes), requireNotNull(RestrictedNetBirdPolicy.fromEngine(bytes)))
            val invalidIce = JSONObject(raw)
            peer(invalidIce).put("direct_ice_timeout_seconds", 31)
            val duplicate = raw.replace("\"restricted_detour\":", "\"restricted_detour\":\"Exit\",\"restricted_detour\":")
            assertNotEquals(raw, duplicate)
            for (bad in listOf(invalidIce.toString(), duplicate)) denied(bad, forBytes(bad), plan)
        }
        with(OverlayHandoffTest.Fixture(allowReturn = false)) {
            denied(raw, material, plan)
        }
    }

    @Test fun heldLaunchRejectsForeignPendingAndRevokedMaterial() {
        with(OverlayHandoffTest.Fixture(allowReturn = true)) {
            val binding = material.binding
            for (other in listOf(binding.copy(address = binding.address.copy(networkId = "other")),
                binding.copy(address = binding.address.copy(identityEpoch = 2)),
                binding.copy(version = 2), binding.copy(offlineUntilMs = 1_000))) {
                denied(raw, forBytes(binding = other), plan)
            }
            denied(raw, forBytes(waiting = true), plan)
            denied(raw, forBytes(reconciling = true), plan)
            denied(raw, fresh().also { it.close() }, plan)
            EngineConfig.validateHeld(raw, material, plan)
            admitted = false
            denied(raw, material, plan)
        }
        for (first in listOf(true, false)) with(OverlayHandoffTest.Fixture(allowReturn = true)) {
            val calls = mutableListOf<String>()
            unavailable {
                EngineConfig.renderHeld(raw, root, material, plan,
                    routes = { calls += "routes"; if (first) admitted = false },
                    observe = { calls += "summary"; material.close() })
            }
            assertEquals(if (first) listOf("routes") else listOf("routes", "summary"), calls)
        }
    }

    @Test fun holdCannotEnterThroughRawFieldsOrImports() {
        with(OverlayHandoffTest.Fixture(allowReturn = true)) {
            for (key in listOf("hold_for_path", "HOLD_FOR_PATH", "holdForPath", "hold-for-path",
                "hold_identity_evidence", "holdIdentityEvidence", "hold-identity-evidence", "HOLD_İDENTİTY_EVİDENCE")) {
                val source = JSONObject(raw)
                peer(source).put(key, false)
                val bytes = source.toString()
                denied(bytes, forBytes(bytes), plan)
                val ordinary = """{"outbounds":[{"type":"direct","tag":"main","$key":null}]}"""
                assertThrows(IllegalArgumentException::class.java) { EngineConfig.validate(ordinary) }
                assertThrows(IllegalArgumentException::class.java) { EngineConfig.render(ordinary, root) }
            }
            val nested = """{"outbounds":[{"type":"direct","tag":"main","extra":{"\u0068old_for_path":true}}]}"""
            assertThrows(IllegalArgumentException::class.java) { EngineConfig.validate(nested) }
            assertThrows(IllegalArgumentException::class.java) { EngineConfig.validateAssigned(raw, material) }
            assertThrows(IllegalArgumentException::class.java) { EngineConfig.renderManaged(raw, root, material) }
            val launch = EngineConfig.renderHeld(raw, root, material, plan)
            assertThrows(IllegalArgumentException::class.java) { EngineConfig.render(launch, root) }
        }
    }

    @Test fun ordinaryAndConfirmedLaunchesNeverInheritTheHold() {
        for (restricted in listOf(true, false)) with(OverlayHandoffTest.Fixture(restricted, allowReturn = true)) {
            EngineConfig.renderHeld(raw, root, material, plan)
            val confirmed = render(ready())
            assertEquals(if (restricted) "vless" else "direct", peer(JSONObject(confirmed)).get("connection_mode"))
            assertFalse(confirmed.contains("hold_"))
            assertFalse(confirmed.contains(material.identityEvidence))
            val ordinary = JSONObject(raw)
            peer(ordinary).apply {
                remove("restricted_detour")
                remove("direct_return_ipv4")
            }
            val bytes = ordinary.toString()
            val local = forBytes(bytes)
            denied(bytes, local, plan)
            EngineConfig.validateAssigned(bytes, local)
            val launched = EngineConfig.renderManaged(bytes, root, local)
            assertEquals("direct", peer(JSONObject(launched)).get("connection_mode"))
            assertFalse(launched.contains("hold_"))
            assertFalse(launched.contains(local.identityEvidence))
        }
    }
}
