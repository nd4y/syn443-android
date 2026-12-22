package io.syn443.android

import io.syn443.android.vpn.EngineConfig
import io.syn443.android.vpn.OverlayRuntimeMaterial
import io.syn443.android.vpn.RestrictedOverlayRender
import io.syn443.identity.Identity
import io.syn443.identity.OverlayAddress
import io.syn443.identity.OverlayCredentialBinding
import io.syn443.identity.TimeWindow
import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import io.syn443.policy.RestrictedNetBirdPolicy
import java.io.File
import kotlinx.serialization.json.jsonObject
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class RestrictedOverlayRenderTest {
    private val digest = Identity.hash("fixture-reference".toByteArray())
    private val origin = "https://control.example.invalid"
    private fun mesh() = JSONObject().put("type", "netbird").put("tag", "Mesh").put("hostname", "test-host")
        .put("management_url", origin).put("connection_mode", "direct").put("restricted_detour", "Gateway_A")
        .put("managed", JSONObject().put("overlayId", "overlay").put("resourceId", "resource")
            .put("networkId", "tenant").put("identityEpoch", 1).put("setupReference", digest).put("setupVersion", 1))

    private fun plan(node: JSONObject) = RestrictedNetBirdPolicy.parseOutbound(Canonical.parse(node.toString()).jsonObject)
    private fun canonical(node: JSONObject) = Canonical.encode(Canonical.parse(node.toString()))

    @Test fun directReturnPermissionIsNeverProjectedIntoEitherSdkBranch() {
        val ip = "8.8.4.4"
        val node = mesh().put("direct_return_ipv4", ip)
        val saved = node.toString()
        val actual = plan(node)
        assertEquals(ip, actual.directReturnIPv4)
        assertEquals(origin, actual.managementOrigin)
        for (vless in listOf(false, true)) {
            val branch = RestrictedOverlayRender.Branch(actual, vless)
            val value = branch.project(node)
            assertFalse(value.has("direct_return_ipv4"))
            assertFalse(value.toString().contains(ip))
            assertEquals(origin, value.getString("management_url"))
            assertEquals(if (vless) "Gateway_A" else "", value.optString("detour"))
            for (other in listOf(mesh(), mesh().put("direct_return_ipv4", "1.1.1.1"),
                JSONObject(saved).put("management_url", "https://other.example.invalid"))) {
                val error = assertThrows(IllegalArgumentException::class.java) { branch.project(other) }
                assertEquals("restricted_overlay_unavailable", error.message)
            }
            assertThrows(IllegalArgumentException::class.java) {
                RestrictedOverlayRender.Branch(plan(mesh()), vless).project(node)
            }
            assertFalse(branch.toString().contains(ip))
        }
        assertEquals(saved, node.toString())
    }

    @Test fun handoffProjectionPreservesIdentityAndOnlyDirectKeepsItsIceTimeout() {
        for (seconds in listOf(null, 2, 30)) {
            val original = mesh()
            if (seconds != null) original.put("direct_ice_timeout_seconds", seconds)
            val saved = original.toString()
            val direct = RestrictedOverlayRender.Branch(plan(original), false)
            val reserve = RestrictedOverlayRender.Branch(plan(original), true)
            val expected = JSONObject(saved).also { it.remove("restricted_detour") }
            val first = direct.project(original)
            assertTrue(canonical(expected) == canonical(first))
            expected.remove("direct_ice_timeout_seconds")
            expected.put("connection_mode", "vless").put("detour", "Gateway_A")
            val second = reserve.project(original)
            assertTrue(canonical(expected) == canonical(second))
            assertThrows(IllegalArgumentException::class.java) { reserve.project(first) }
            assertThrows(IllegalArgumentException::class.java) { direct.project(second) }
            second.getJSONObject("managed").put("networkId", "changed")
            assertTrue(canonical(first) == canonical(direct.project(original)))
            assertTrue(saved == original.toString())
        }
    }

    @Test fun handoffProjectionRejectsAliasesLocalMaterialAndForeignPathsWithoutDisclosure() {
        val expected = plan(mesh())
        val variants = listOf(
            mesh().put("tag", "Other"), mesh().put("restricted_detour", "Other"),
            mesh().put("Restricted_Detour", "Other"), mesh().put("connection_mode", "vless"),
            mesh().put("detour", "Gateway_A"), mesh().put("direct_ice_timeout_seconds", 31),
            mesh().put("setup_key", "synthetic"), mesh().put("state_directory", "/fixture"),
            mesh().put("managed_namespace", "foreign"), mesh().put("credential_pending", true),
            mesh().put("recover_existing", true), mesh().also { it.remove("managed") },
            mesh().also { it.getJSONObject("managed").put("setupReference", "invalid") },
        )
        for (vless in listOf(false, true)) {
            val branch = RestrictedOverlayRender.Branch(expected, vless)
            assertEquals("RestrictedOverlayBranch([redacted])", branch.toString())
            for (node in variants) {
                val failure = assertThrows(IllegalArgumentException::class.java) { branch.project(node) }
                assertEquals("restricted_overlay_unavailable", failure.message)
                assertNull(failure.cause)
            }
        }
    }

    @Test fun handoffProjectionCannotRebindTheOriginalMaterialOrRenderThroughOrdinaryEntryPoints() {
        val config = JSONObject(ManagedAdaptiveRoutesFairnessTest().config(choices = 1))
        fun endpoint(address: String, name: String) = JSONObject().put("address", address)
            .put("hostname", "$name.example.invalid").put("port", 443).put("path", "/probe")
        config.put("cellular_detection", JSONObject().put("control", endpoint("8.8.8.8", "control"))
            .put("comparisons", JSONArray().put(endpoint("1.1.1.1", "one")).put(endpoint("9.9.9.9", "two"))))
        val nodes = config.getJSONArray("outbounds")
        nodes.put(JSONObject().put("type", "vless").put("tag", "Gateway_A").put("network", "tcp")
            .put("server", "gateway.example.invalid").put("server_port", 443)
            .put("uuid", "00000000-0000-4000-8000-000000000001"))
        val mesh = mesh().put("direct_ice_timeout_seconds", 8)
        nodes.put(mesh)
        val raw = config.toString()
        val signedShape = requireNotNull(RestrictedNetBirdPolicy.fromEngine(raw))
        val address = OverlayAddress("fixture", digest, "device-12345", "overlay", "netbird",
            "resource", "tenant", 1, origin)
        val binding = OverlayCredentialBinding(address, digest, digest, 1, 0, 10_000)
        val state = File("/synthetic/state")
        OverlayRuntimeMaterial(binding, Policy.hash(raw), 4, digest, null, { true }, { TimeWindow(1_000, 1_000) })
            .use { material ->
                assertTrue(material.available())
                var observed = false
                assertThrows(IllegalArgumentException::class.java) { EngineConfig.validate(raw) }
                assertThrows(IllegalArgumentException::class.java) { EngineConfig.validateAssigned(raw, material) }
                assertThrows(IllegalArgumentException::class.java) {
                    EngineConfig.renderObserved(raw, state, { observed = true }) { observed = true }
                }
                assertThrows(IllegalArgumentException::class.java) {
                    EngineConfig.renderManaged(raw, state, material, { observed = true }) { observed = true }
                }
                assertFalse(observed)
                for (vless in listOf(false, true)) {
                    val projected = JSONObject(raw)
                    projected.getJSONArray("outbounds").put(nodes.length() - 1,
                        RestrictedOverlayRender.Branch(signedShape, vless).project(mesh))
                    val changed = projected.toString()
                    EngineConfig.validate(changed)
                    assertTrue(Policy.hash(changed) != material.configHash)
                    assertThrows(IllegalArgumentException::class.java) { EngineConfig.validateAssigned(changed, material) }
                    assertThrows(IllegalArgumentException::class.java) { EngineConfig.renderManaged(changed, state, material) }
                    assertThrows(IllegalArgumentException::class.java) { EngineConfig.render(changed, state) }
                }
                assertTrue(raw == config.toString() && Policy.hash(raw) == material.configHash)
            }
    }
}
