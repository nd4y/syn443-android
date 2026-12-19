package io.syn443.android

import android.net.LinkProperties
import io.syn443.android.vpn.EngineConfig
import io.syn443.android.vpn.NetBirdWifiRoutes
import io.syn443.android.vpn.PhysicalLinkFamilies
import io.syn443.android.vpn.PhysicalLinkReport
import io.syn443.recovery.PhysicalTransport
import java.io.File
import java.net.InetAddress
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class NetBirdWifiRoutesTest {
    private fun lan(host: String = "192.0.2.41", bits: Int = 24) =
        NetBirdWifiRoutes.onLink(listOf(InetAddress.getByName(host) to bits))

    private fun rule(prefixes: Any, outbound: String = "mesh") =
        JSONObject().put("ip_cidr", prefixes).put("outbound", outbound)

    private fun config(vararg rows: JSONObject): JSONObject = JSONObject()
        .put("outbounds", JSONArray().put(JSONObject().put("type", "direct").put("tag", "local"))
            .put(JSONObject().put("type", "netbird").put("tag", "mesh")
                .put("management_url", "https://control.example.invalid"))
            .put(JSONObject().put("type", "selector").put("tag", "pool")
                .put("outbounds", JSONArray().put("local").put("mesh"))))
        .put("route", JSONObject().put("final", "local").put("rules", JSONArray(rows.toList())))

    private fun render(vararg rows: JSONObject): NetBirdWifiRoutes? {
        val raw = config(*rows).toString()
        var routes: NetBirdWifiRoutes? = null
        val observed = EngineConfig.renderObserved(raw, File("."), { routes = it }) { summary ->
            assertTrue(summary.hasNetBird)
            assertFalse(summary.snapshot().toString().contains("192.0.2"))
        }
        // No inserted fallback or change in rule order.
        assertEquals(EngineConfig.render(raw, File(".")), observed)
        return routes
    }

    @Test fun renderedOverlayFollowsSelectorsAndKeepsHostAndSubnetBoundaries() {
        val local = lan("192.0.2.6", 25)
        assertTrue(checkNotNull(render(rule("192.0.2.127"))).overlaps(local))
        assertFalse(checkNotNull(render(rule("192.0.2.128/32"))).overlaps(local))
        assertTrue(checkNotNull(render(rule("192.0.2.129/24", "pool"))).overlaps(local))
        assertTrue(checkNotNull(render(rule(JSONArray().put("2001:db8::/48").put("192.0.2.8/29")))).overlaps(local))
        assertTrue(checkNotNull(render(rule("0.0.0.0/0"))).overlaps(lan("203.0.113.255", 32)))
        assertFalse(checkNotNull(render(rule("198.51.100.0/24"))).overlaps(local))
        assertNull(render(rule("192.0.2.0/24", "local")))
        assertNull(render(rule("192.0.2.0/24").put("invert", true)))
    }

    @Test fun earlierUnconditionalRoutesShieldOnlyTheCoveredDestinations() {
        val mesh = rule("192.0.2.0/24")
        val direct = rule("192.0.2.0/25", "local")
        val upper = rule("192.0.2.128/25", "local")
        val left = lan("192.0.2.13", 25)
        assertFalse(checkNotNull(render(direct, mesh)).overlaps(left))
        assertTrue(checkNotNull(render(direct, mesh)).overlaps(lan()))
        assertFalse(checkNotNull(render(direct, upper, mesh)).overlaps(lan()))
        val deny = JSONObject().put("action", "reject").put("ip_cidr", "192.0.2.0/24")
        assertFalse(checkNotNull(render(deny, mesh)).overlaps(lan()))
        assertTrue(checkNotNull(render(mesh, direct)).overlaps(left))
        assertTrue(checkNotNull(render(direct.put("port", 443), mesh)).overlaps(left))
    }

    @Test fun boundedProjectionOmitsInvalidAndUnobservedDestinations() {
        fun project(rows: JSONArray) = NetBirdWifiRoutes.configured(
            config(rule(rows)), setOf("mesh"))
        val values = JSONArray().put("no-address.example.invalid").put("192.0.2.1/33")
            .put("192.0.2.1/-1").put("2001:db8::/64")
        assertNull(project(values))
        repeat(4091) { values.put("::1") }
        val routes = checkNotNull(project(values.put("192.0.2.1")))
        assertNull(project(values.put("192.0.2.2")))
        assertTrue(routes.overlaps(lan()))
        assertFalse(routes.overlaps(null))
        assertFalse(routes.overlaps(lan(bits = 0)))
        assertFalse(routes.overlaps(lan("2001:db8::1", 64)))
        assertFalse(routes.overlaps(NetBirdWifiRoutes.observe(LinkProperties())))
        assertFalse(routes.toString().contains("192.0.2"))
    }

    @Test fun epochAndTransportFenceTheRedactedWarning() {
        val routes = checkNotNull(render(rule("192.0.2.0/24")))
        val facts = PhysicalLinkFamilies(true, true, false, false)
        val wifi = PhysicalLinkReport(9, PhysicalTransport.WIFI, facts).withOverlay(routes, lan())
        assertNull(wifi.forStatus(10))
        val report = checkNotNull(wifi.forStatus(9))
        assertEquals(true, report.opt("netBirdWifiOverlap"))
        assertFalse(report.toString().contains("192.0.2"))
        for (changed in listOf(wifi.withOverlay(null, lan()), wifi.withOverlay(routes, null),
            wifi.withOverlay(routes, lan("198.51.100.23")), wifi.copy(transport = PhysicalTransport.CELLULAR))) {
            assertFalse(checkNotNull(changed.forStatus(9)).has("netBirdWifiOverlap"))
        }
    }
}
