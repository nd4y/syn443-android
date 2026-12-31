package io.syn443.android

import android.net.LinkProperties
import io.syn443.android.vpn.EngineConfig
import io.syn443.android.vpn.NetBirdWifiNotice
import io.syn443.android.vpn.NetBirdWifiRoutes
import io.syn443.host.HostFence
import io.syn443.host.NativeDispatchOwner
import io.syn443.recovery.PhysicalCandidate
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

    private fun logical(mode: String, vararg children: JSONObject) =
        JSONObject().put("type", "logical").put("mode", mode)
            .put("rules", JSONArray(children.toList())).put("outbound", "mesh")

    private fun nested(mode: String, vararg children: JSONObject) =
        logical(mode, *children).apply { remove("outbound") }

    private fun cidr(value: Any) = JSONObject().put("ip_cidr", value)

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

    @Test fun explicitDropShieldsOnlyItsOwnRangeAndTransport() {
        val mesh = rule("192.0.2.0/24")
        fun drop() = JSONObject().put("action", "reject").put("method", "drop")
        val prefix = drop().put("ip_cidr", "192.0.2.0/25")
        val warning = checkNotNull(render(prefix, mesh))
        assertFalse(warning.overlaps(lan("192.0.2.88", 32)))
        assertTrue(warning.overlaps(lan("192.0.2.200", 32)))
        val tcp = drop().put("network", JSONArray().put("tcp"))
        val udp = drop().put("network", JSONArray().put("udp"))
        assertTrue(checkNotNull(render(tcp, mesh)).overlaps(lan()))
        assertFalse(checkNotNull(render(tcp, udp, mesh)).overlaps(lan()))
        assertTrue(checkNotNull(render(mesh, tcp, udp)).overlaps(lan()))
        assertTrue(checkNotNull(render(tcp.put("port", 443), udp, mesh)).overlaps(lan()))
        val denied = nested("or", cidr("192.0.2.0/25"), cidr("192.0.2.128/25"))
            .put("action", "reject").put("method", "drop")
        assertFalse(checkNotNull(render(denied, mesh)).overlaps(lan()))
    }

    @Test fun logicalDestinationsCombineByChildAndPreservePriority() {
        val left = lan("192.0.2.13", 25)
        val right = lan("192.0.2.150", 25)
        val union = logical("or", cidr("198.51.100.1"), cidr("192.0.2.130/32"))
            .put("outbound", "pool")
        val projected = checkNotNull(render(union))
        assertTrue(projected.overlaps(right))
        assertTrue(projected.overlaps(lan("198.51.100.1", 32)))
        assertFalse(projected.overlaps(left))
        val first = cidr(JSONArray().put("192.0.2.0/24").put("192.0.2.0/25"))
        val last = cidr("192.0.2.128/25").put("ip_version", 4).put("invert", false)
        val intersection = logical("and", first, last)
        assertFalse(checkNotNull(render(intersection)).overlaps(left))
        assertTrue(checkNotNull(render(intersection)).overlaps(right))
        val mesh = rule("192.0.2.0/24")
        intersection.put("outbound", "local")
        val shielded = checkNotNull(render(intersection, mesh))
        assertTrue(shielded.overlaps(left))
        assertFalse(shielded.overlaps(right))
        assertTrue(checkNotNull(render(mesh, intersection)).overlaps(right))
        val deny = logical("or", cidr("192.0.2.0/25"), last).put("action", "reject")
        deny.remove("outbound")
        assertFalse(checkNotNull(render(deny, mesh)).overlaps(lan()))
        assertNull(render(logical("and", cidr("192.0.2.0/25"), last)))
    }

    @Test fun nestedLogicalDestinationsIntersectBeforeApplyingRoutePriority() {
        val candidates = nested("or", cidr("192.0.2.0/24"), cidr("192.0.2.0/25"), cidr("198.51.100.0/24"))
        val limit = nested("or", cidr("192.0.2.128/26"),
            nested("and", cidr("198.51.100.0/25"), cidr("198.51.100.37")))
        val group = logical("and", candidates, limit).put("outbound", "pool")
        val routes = checkNotNull(render(group))
        assertFalse(routes.overlaps(lan("192.0.2.127", 32)))
        assertTrue(routes.overlaps(lan("192.0.2.128", 32)))
        assertTrue(routes.overlaps(lan("192.0.2.191", 32)))
        assertFalse(routes.overlaps(lan("192.0.2.192", 32)))
        assertTrue(routes.overlaps(lan("198.51.100.37", 32)))
        assertFalse(routes.overlaps(lan("198.51.100.38", 32)))
        group.put("outbound", "local")
        val mesh = rule("192.0.2.0/24")
        val shielded = checkNotNull(render(group, mesh))
        assertFalse(shielded.overlaps(lan("192.0.2.128", 26)))
        assertTrue(shielded.overlaps(lan("192.0.2.192", 26)))
        assertTrue(checkNotNull(render(mesh, group)).overlaps(lan("192.0.2.128", 26)))
        assertNull(render(logical("and", candidates, nested("or", cidr("203.0.113.1")))))
    }

    @Test fun mixedAddressGuardsKeepOnlyProvenIpv4Destinations() {
        val v4 = cidr("192.0.2.128/25")
        val v6 = cidr("2001:db8::/32")
        val mixed = cidr(JSONArray().put("2001:db8::1").put("192.0.2.128/25"))
        for (guard in listOf(logical("or", v4, v6), logical("or", mixed))) {
            val routes = checkNotNull(render(guard))
            assertTrue(routes.overlaps(lan("192.0.2.129", 32)))
            assertFalse(routes.overlaps(lan("192.0.2.1", 25)))
            assertFalse(routes.overlaps(lan("198.51.100.1", 24)))
        }
        // Empty IPv4 projections still participate in AND. Ignoring the
        // IPv6-only child would both invent a warning and hide a later one.
        assertNull(render(logical("and", v4, v6)))
        val direct = logical("and", v4, v6).put("outbound", "local")
        assertTrue(checkNotNull(render(direct, rule("192.0.2.128/25"))).overlaps(lan()))
    }

    @Test fun meshAndUsesExplicitCidrsWithPortAndDomainConditions() {
        val port = JSONObject().put("port", JSONArray().put(1).put(443).put(65535))
        val domain = JSONObject().put("type", "default").put("invert", false)
            .put("domain", JSONArray().put("files.example.invalid").put("sync.example.invalid"))
        val suffix = JSONObject().put("domain_suffix", ".example.invalid")
        val tcp = JSONObject().put("network", "tcp")
        val udp = JSONObject().put("network", JSONArray().put("udp"))
        val combined = JSONObject().put("network", JSONArray().put("udp").put("tcp"))
            .put("port", 443).put("domain_suffix", ".example.invalid")
        val candidates = nested("or", cidr("192.0.2.0/24"), cidr("198.51.100.7"))
        val limit = cidr("192.0.2.128/26")
        for (guard in listOf(port, domain, suffix, JSONObject().put("port", 443), tcp, udp, combined)) {
            val group = logical("and", guard, candidates, limit).put("outbound", "pool")
            val routes = checkNotNull(render(group))
            assertFalse(routes.overlaps(lan("192.0.2.127", 32)))
            assertTrue(routes.overlaps(lan("192.0.2.128", 32)))
            assertTrue(routes.overlaps(lan("192.0.2.191", 32)))
            assertFalse(routes.overlaps(lan("192.0.2.192", 32)))
            assertFalse(routes.overlaps(lan("198.51.100.7", 32)))
            assertFalse(checkNotNull(render(rule("192.0.2.128/26", "local"), group)).overlaps(lan()))
        }
        val bounded = logical("or", nested("and", limit, port, domain), cidr("198.51.100.7"))
        assertTrue(checkNotNull(render(bounded)).overlaps(lan()))
        assertTrue(checkNotNull(render(bounded)).overlaps(lan("198.51.100.7", 32)))
        assertNull(render(logical("and", limit, port, cidr("192.0.2.0/25"))))
        assertTrue(checkNotNull(render(rule("192.0.2.0/24").put("network", "tcp"))).overlaps(lan()))
        assertTrue(checkNotNull(render(logical("and", cidr("192.0.2.0/24"), tcp))).overlaps(lan()))
        assertNull(render(logical("and", limit, tcp, udp)))

        // Keep a network on the CIDR itself scoped to its own OR branch.
        val split = nested("or", cidr("192.0.2.0/24").put("network", "udp"),
            cidr("198.51.100.7").put("network", JSONArray().put("tcp")))
        val stream = checkNotNull(render(logical("and", split, tcp, domain)))
        assertFalse(stream.overlaps(lan()))
        assertTrue(stream.overlaps(lan("198.51.100.7", 32)))
        val packets = checkNotNull(render(logical("and", split, udp, port)))
        assertTrue(packets.overlaps(lan()))
        assertFalse(packets.overlaps(lan("198.51.100.7", 32)))
    }

    @Test fun conditionalRulesNeverInventRangesOrHideLaterMesh() {
        val prefix = cidr("192.0.2.0/24")
        val port = JSONObject().put("port", 443)
        val domain = JSONObject().put("domain", "files.example.invalid")
        val mesh = rule("192.0.2.0/24")
        for (condition in listOf(port, domain, JSONObject().put("network", "tcp"),
            JSONObject().put("network", "udp").put("port", 443))) {
            assertNull(render(logical("or", prefix, condition)))
            assertNull(render(logical("and", prefix, nested("or", prefix, condition))))
            assertNull(render(logical("or", prefix, nested("and", port, domain))))
            assertNull(render(logical("and", condition)))
            val direct = logical("and", prefix, condition).put("outbound", "local")
            val reject = logical("and", condition, prefix).put("action", "reject").apply { remove("outbound") }
            assertTrue(checkNotNull(render(direct, mesh)).overlaps(lan()))
            assertTrue(checkNotNull(render(reject, mesh)).overlaps(lan()))
        }
        val local = logical("and", cidr("192.0.2.0/24").put("network", "tcp")).put("outbound", "local")
        assertTrue(checkNotNull(render(local, mesh)).overlaps(lan()))
        val tcp = JSONObject().put("network", "tcp")
        val stream = logical("and", prefix, tcp)
        val datagram = rule("192.0.2.0/24").put("network", "udp")
        val reject = logical("and", prefix, tcp).put("action", "reject").apply { remove("outbound") }
        for (earlier in listOf(local, rule("192.0.2.0/24", "local").put("network", "tcp"), reject)) {
            assertFalse(checkNotNull(render(earlier, stream)).overlaps(lan()))
            assertTrue(checkNotNull(render(earlier, datagram)).overlaps(lan()))
            assertTrue(checkNotNull(render(earlier, mesh)).overlaps(lan()))
            assertTrue(checkNotNull(render(stream, earlier)).overlaps(lan()))
        }
        val partial = logical("and", prefix, tcp, port).put("outbound", "local")
        assertTrue(checkNotNull(render(partial, stream)).overlaps(lan()))
        val localUdp = rule("192.0.2.0/25", "local").put("network", "udp")
        val remaining = checkNotNull(render(local, localUdp, mesh))
        assertFalse(remaining.overlaps(lan("192.0.2.41", 32)))
        assertTrue(remaining.overlaps(lan("192.0.2.160", 32)))
    }

    @Test fun conditionalMeshRejectsMalformedValuesAndSharesBudget() {
        fun project(vararg rows: JSONObject) = NetBirdWifiRoutes.configured(config(*rows), setOf("mesh"))
        val prefix = cidr("192.0.2.0/24")
        fun port(value: Any) = JSONObject().put("port", value)
        fun domain(value: Any) = JSONObject().put("domain", value)
        fun network(value: Any) = JSONObject().put("network", value)
        val ports = JSONArray((1..32).toList())
        val domains = JSONArray((1..64).map { "node$it.example.invalid" })
        assertTrue(checkNotNull(project(logical("and", prefix, port(ports), domain(domains)))).overlaps(lan()))
        for (bad in listOf(
            port(0), port(65536), port("443"), port(443.0), port(JSONArray()), port(JSONArray().put(443).put(443)),
            port(ports.put(33)), domain(domains.put("other.example.invalid")), domain(""), domain("192.0.2.1"),
            domain("-files.example.invalid"), domain("files..invalid"), domain("a".repeat(64) + ".invalid"),
            domain(JSONArray().put("files.example.invalid").put(JSONObject.NULL)),
            JSONObject().put("domain_suffix", "."), port(443).put("invert", true),
            port(443).put("action", "reject"), domain("files.example.invalid").put("outbound", "local"),
            port(443).put("type", "logical"), port(443).put("other", true), port(443).put("ip_cidr", "192.0.2.1"),
            network("tcp").put("port", 0), network("udp").put("domain", "bad..name"), network("tcp").put("invert", true)
        )) assertNull(project(logical("and", prefix, bad)))
        for (bad in listOf("", "TCP", " udp", "icmp", false, 1, JSONObject.NULL, JSONArray(),
            JSONArray().put("tcp").put("tcp"), JSONArray().put("tcp").put("udp").put("udp"),
            JSONArray().put("udp").put(JSONObject.NULL), JSONArray().put("tcp").put("icmp"))) {
            assertNull(project(rule("192.0.2.0/24").put("network", bad)))
            assertNull(project(logical("and", prefix, network(bad).put("port", 443))))
            assertNull(project(logical("or", prefix, cidr("198.51.100.1").put("network", bad))))
        }
        val many = JSONArray()
        repeat(4091) { many.put("192.0.2.1") }
        val both = network(JSONArray().put("tcp").put("udp")).put("port", 443).put("domain", "files.example.invalid")
        val filtered = logical("and", cidr(many), both)
        val other = rule("198.51.100.1", "local")
        assertTrue(checkNotNull(project(other, filtered)).overlaps(lan()))
        many.put("192.0.2.2")
        assertNull(project(other, filtered))
        assertNull(project(filtered, other))
        many.put("192.0.2.1")
        val group = logical("and", cidr(many), port(443), domain("files.example.invalid"))
        assertTrue(checkNotNull(project(other, group)).overlaps(lan()))
        many.put("192.0.2.2")
        assertNull(project(other, group))
        assertNull(project(group, other))
    }

    @Test fun nestedUnsupportedOrOverBudgetGroupsNeverClaimAPrefix() {
        fun project(vararg rows: JSONObject) = NetBirdWifiRoutes.configured(config(*rows), setOf("mesh"))
        val first = cidr("192.0.2.1")
        val mesh = rule("192.0.2.1")
        for (bad in listOf(
            nested("or", first).put("action", "reject"),
            nested("and", first).put("invert", true),
            nested("or", first, cidr("192.0.2.1").put("port", 443)),
            nested("or", first, JSONObject().put("domain", "example.invalid")),
            nested("or", first, cidr("198.51.100.1/-0")),
            nested("or", first, cidr("2001:db8::/+0")),
            nested("and", first, cidr("2001:db8::/129"))
        )) {
            val group = logical("or", first, bad)
            assertNull(project(group))
            assertTrue(checkNotNull(project(group.put("outbound", "local"), mesh)).overlaps(lan()))
        }
        var deep = first
        repeat(15) { deep = nested("or", deep) }
        assertTrue(checkNotNull(project(logical("or", deep))).overlaps(lan()))
        assertNull(project(logical("or", nested("or", deep))))
        val repeated = JSONArray()
        repeat(4093) { repeated.put("192.0.2.1") }
        val group = logical("and", nested("or", cidr(repeated), cidr("2001:db8::1")), first)
        val other = rule("198.51.100.42", "local")
        assertTrue(checkNotNull(project(other, group)).overlaps(lan()))
        repeated.put("192.0.2.2")
        assertNull(project(other, group))
        assertNull(project(group, other))
    }

    @Test fun incompleteLogicalRulesCannotHideOverlapOrExceedTheSharedBudget() {
        fun project(vararg rows: JSONObject) = NetBirdWifiRoutes.configured(config(*rows), setOf("mesh"))
        val mesh = rule("192.0.2.0/24")
        val first = cidr("192.0.2.0/24")
        for (unsupported in listOf(
            cidr("192.0.2.0/24").put("invert", true), cidr("192.0.2.0/24").put("port", 443),
            cidr("192.0.2.0/24").put("ip_version", 6), logical("or", first),
            cidr("2001:db8:::1"), cidr("unresolved.example.invalid"), cidr(JSONArray())
        )) {
            val mixed = logical("or", first, unsupported)
            assertNull(project(mixed))
            assertTrue(checkNotNull(project(mixed.put("outbound", "local"), mesh)).overlaps(lan()))
        }
        assertNull(project(logical("or", first).put("invert", true)))
        assertNull(project(logical("unknown", first)))
        val repeated = JSONArray()
        repeat(4095) { repeated.put("192.0.2.1") }
        val bounded = logical("or", cidr(repeated))
        val other = rule("198.51.100.1", "local")
        assertTrue(checkNotNull(project(other, bounded)).overlaps(lan()))
        repeated.put("192.0.2.2")
        assertNull(project(other, bounded))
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

    private class Observation {
        val native = NativeDispatchOwner()
        val notice = NetBirdWifiNotice(native)
        val owner = checkNotNull(native.reserve(7, 9))
        val profile = "a".repeat(64)
        val path = PhysicalCandidate(11L, PhysicalTransport.WIFI, validated = true, captive = false, metered = false)
        val families = PhysicalLinkFamilies(true, true, false, false)
        var link: PhysicalLinkReport? = null

        fun observe(prefixes: NetBirdWifiRoutes?, epoch: Long = 9, network: PhysicalCandidate = path) {
            link = notice.refresh(PhysicalLinkReport(epoch, network, families), prefixes)
        }

        fun status(epoch: Long = 9) = JSONObject()
            .put("generation", 7L).put("networkEpoch", epoch)
            .put("desiredOn", true).put("engineActive", false).put("phase", "Connecting")

        fun shown(snapshot: JSONObject = status()): Boolean =
            notice.visible(snapshot) { active, config, current ->
                active === owner && config == profile && current === link
            }
    }

    @Test fun warningRequiresAdmittedProjectionAndSurvivesActualDispatch() {
        val snapshot = config(rule("192.0.2.200/32"))
        val local = NetBirdWifiRoutes.configured(snapshot, setOf("mesh"))
        val managed = render(rule("192.0.2.200/32"))
        for (projected in listOf(checkNotNull(local), checkNotNull(managed))) {
            val h = Observation()
            // A render callback alone is not an admission or an activation.
            h.observe(lan())
            assertFalse(h.shown())
            h.notice.arm(h.owner, "", projected)
            h.observe(lan())
            assertFalse(h.shown())
            h.notice.arm(h.owner, h.profile, projected)
            h.observe(lan())
            assertTrue(h.shown())
            val fence = HostFence("a".repeat(32))
            val host = checkNotNull(fence.reserveStart(1).snapshot.token)
            assertTrue(h.native.bind(h.owner, host))
            assertTrue(h.native.dispatch(h.owner, host, 7, 9, 9))
            assertTrue(h.native.ready(h.owner, host))
            assertTrue(h.shown(h.status().put("engineActive", true).put("phase", "Online")))
            assertTrue(h.native.revoke(h.owner))
            assertFalse(h.shown())
        }
    }

    @Test fun wifiMaskChangeRefreshesOnlyTheCurrentLinkAndEpoch() {
        val h = Observation()
        h.notice.arm(h.owner, h.profile, checkNotNull(render(rule("192.0.2.200/32"))))
        h.observe(lan(bits = 25))
        assertFalse(h.shown())
        h.observe(lan(), epoch = 10)
        assertFalse(h.shown(h.status(9)))
        assertTrue(h.shown(h.status(10)))
        val older = h.link
        h.observe(lan(), epoch = 10)
        assertFalse(h.notice.visible(h.status(10)) { _, _, link -> link === older })
        assertTrue(h.shown(h.status(10)))
        h.observe(lan(bits = 25), epoch = 10)
        assertFalse(h.shown(h.status(10)))
        h.observe(lan(), epoch = 11)
        assertTrue(h.shown(h.status(11)))
        h.observe(lan(bits = 25), epoch = 12)
        assertFalse(h.shown(h.status(11)))
        assertFalse(h.shown(h.status(12)))
    }

    @Test fun wifiWarningDoesNotOverrideEarlierDirectRouteOrFollowCellular() {
        val h = Observation()
        val mesh = rule("192.0.2.200/32")
        val earlier = rule("192.0.2.200/32", "local")
        h.notice.arm(h.owner, h.profile, render(earlier, mesh))
        h.observe(lan())
        assertFalse(h.shown())
        h.notice.arm(h.owner, h.profile, render(mesh, earlier))
        h.observe(lan())
        assertTrue(h.shown())
        h.observe(lan(), network = h.path.copy(transport = PhysicalTransport.CELLULAR))
        assertFalse(h.shown())
        h.observe(lan())
        assertTrue(h.shown())
        assertNull(h.notice.refresh(null, null))
        assertFalse(h.shown())
        h.observe(null)
        assertFalse(h.shown())
        h.observe(lan())
        assertTrue(h.shown())
        h.notice.clear()
        h.observe(lan())
        assertFalse(h.shown())
    }

    @Test fun warningRejectsStaleStatusEvenBeforeBindingAndAfterStop() {
        val h = Observation()
        val projected = checkNotNull(render(rule("192.0.2.200/32")))
        h.notice.arm(h.owner, h.profile, projected)
        h.observe(lan())
        assertTrue(h.shown())
        for ((key, value) in listOf(
            "desiredOn" to false, "desiredOn" to "true", "resumeRequired" to true,
            "networkEpoch" to "9", "networkEpoch" to 9.0, "generation" to 8, "generation" to "7",
            "phase" to "NoNetwork", "phase" to "Off", "phase" to "NeedsUnlock",
            "phase" to "BlockedByPolicy", "phase" to JSONObject.NULL,
        )) {
            assertFalse(h.shown(h.status().put(key, value)))
        }
        assertFalse(h.notice.visible(h.status()) { _, hash, _ -> hash == "b".repeat(64) })
        assertTrue(h.native.revoke(h.owner))
        assertTrue(h.native.dispatcherAborted(h.owner))
        assertTrue(h.native.release(h.owner))
        val replacement = checkNotNull(h.native.reserve(7, 9))
        assertFalse(h.shown())
        h.notice.arm(replacement, h.profile, projected)
        h.observe(lan())
        assertFalse(h.shown())
        assertTrue(h.notice.visible(h.status()) { active, _, _ -> active === replacement })
        h.notice.arm(h.owner, h.profile, null)
        assertTrue(h.notice.visible(h.status()) { active, _, _ -> active === replacement })
    }

    @Test fun oldWarningCannotFinishAcrossRevocationOrLinkReplacement() {
        val h = Observation()
        h.notice.arm(h.owner, h.profile, checkNotNull(render(rule("192.0.2.200/32"))))
        h.observe(lan())
        assertFalse(h.notice.visible(h.status()) { _, _, _ ->
            h.observe(lan())
            true
        })
        assertTrue(h.shown())
        assertFalse(h.notice.visible(h.status()) { _, _, _ ->
            h.native.revoke(h.owner)
            true
        })
        assertFalse(h.shown())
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
