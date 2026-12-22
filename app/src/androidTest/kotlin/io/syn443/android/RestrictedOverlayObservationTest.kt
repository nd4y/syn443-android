package io.syn443.android

import android.net.InetAddresses
import io.syn443.android.support.EffectiveConfig
import io.syn443.android.vpn.NetBirdWifiRoutes
import io.syn443.android.vpn.RestrictedOverlayRender
import java.io.File
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class RestrictedOverlayObservationTest {
    private val root = File("/synthetic/state")

    private fun local(address: String) =
        NetBirdWifiRoutes.onLink(listOf(InetAddresses.parseNumericAddress(address) to 32))

    @Test fun bothBranchesPublishOnlyRenderedRoutesAndRedactedConfig() {
        for (restricted in listOf(true, false)) {
            val fixture = OverlayHandoffTest.Fixture(restricted, includeMeshRoute = true)
            val calls = mutableListOf<String>()
            lateinit var observed: EffectiveConfig
            val rendered = RestrictedOverlayRender.render(fixture.raw, root, fixture.material, fixture.ready(),
                routes = { routes ->
                    calls += "routes"
                    val mesh = checkNotNull(routes)
                    assertTrue(mesh.overlaps(local("192.0.2.9")))
                    assertFalse(mesh.overlaps(local("198.51.100.9")))
                },
                observe = { summary ->
                    calls += "observe"
                    observed = summary
                })
            assertEquals(listOf("routes", "observe"), calls)
            val native = JSONObject(rendered)
            val nodes = native.getJSONArray("outbounds")
            val peer = (0 until nodes.length()).map(nodes::getJSONObject).single { it.getString("type") == "netbird" }
            assertEquals(if (restricted) "vless" else "direct", peer.getString("connection_mode"))
            val summary = observed.snapshot()
            assertTrue(summary.toString() == EffectiveConfig.fromRendered(native).snapshot().toString())
            assertTrue(observed.hasNetBird)
            assertTrue(summary.getBoolean("adaptiveRouting"))
            assertEquals(1, summary.getJSONObject("outboundTypes").getInt("netbird"))
            assertEquals(setOf("schemaVersion", "outboundTypes", "adaptiveRouting", "dnsServerCount", "routeRuleCount"),
                summary.keys().asSequence().toSet())
            assertTrue(summary.getInt("routeRuleCount") >= 2)
            for (value in listOf(fixture.origin, fixture.digest, fixture.material.namespace, "192.0.2.", root.path)) {
                assertFalse(summary.toString().contains(value))
            }
        }
    }

    @Test fun revocationDuringRenderingSuppressesBothObservations() {
        val fixture = OverlayHandoffTest.Fixture(includeMeshRoute = true)
        val permit = fixture.ready()
        // Material localization runs inside consume. Lose only the owner fence
        // so projection succeeds and the final handoff check rejects the result.
        val changingRoot = object : File("/synthetic/state") {
            override fun getCanonicalFile(): File {
                fixture.live = null
                return this
            }
        }
        val calls = mutableListOf<String>()
        assertThrows(IllegalStateException::class.java) {
            RestrictedOverlayRender.render(fixture.raw, changingRoot, fixture.material, permit,
                routes = { calls += "routes" }, observe = { calls += "observe" })
        }
        assertNull(fixture.live)
        assertTrue(fixture.material.available())
        assertTrue(calls.isEmpty())

        for (first in listOf(true, false)) {
            val changed = OverlayHandoffTest.Fixture(includeMeshRoute = true)
            val notices = mutableListOf<String>()
            assertThrows(IllegalStateException::class.java) {
                RestrictedOverlayRender.render(changed.raw, root, changed.material, changed.ready(),
                    routes = { notices += "routes"; if (first) changed.live = null },
                    observe = { notices += "observe"; changed.material.close() })
            }
            assertEquals(if (first) listOf("routes") else listOf("routes", "observe"), notices)
        }
    }

    @Test fun failedOrReplayedHandoffCannotPublishFallbackObservations() {
        val fixture = OverlayHandoffTest.Fixture()
        val permit = fixture.ready()
        val calls = mutableListOf<String>()
        fun render() = RestrictedOverlayRender.render(fixture.raw, root, fixture.material, permit,
            routes = { assertNull(it); calls += "routes" }, observe = { calls += "observe" })
        render()
        assertEquals(listOf("routes", "observe"), calls)
        calls.clear()
        assertThrows(IllegalStateException::class.java) { render() }
        assertTrue(calls.isEmpty())

        val rejected = OverlayHandoffTest.Fixture()
        assertThrows(IllegalStateException::class.java) {
            RestrictedOverlayRender.render(rejected.raw + " ", root, rejected.material, rejected.ready(),
                routes = { calls += "routes" }, observe = { calls += "observe" })
        }
        assertTrue(calls.isEmpty())
        val throwing = OverlayHandoffTest.Fixture()
        val failure = assertThrows(IllegalArgumentException::class.java) {
            RestrictedOverlayRender.render(throwing.raw, root, throwing.material, throwing.ready(),
                routes = { error(throwing.digest) }, observe = { calls += "observe" })
        }
        assertEquals("restricted_overlay_unavailable", failure.message)
        assertNull(failure.cause)
        assertTrue(calls.isEmpty())
    }
}
