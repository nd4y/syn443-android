package io.syn443.android

import android.net.InetAddresses
import io.syn443.android.support.ReadyConfig
import io.syn443.android.vpn.EngineConfig
import io.syn443.android.vpn.NetBirdWifiRoutes
import io.syn443.android.vpn.OverlayRuntimeMaterial
import io.syn443.android.vpn.RestrictedOverlayRender
import io.syn443.identity.OverlayCredentialBinding
import io.syn443.identity.TimeWindow
import io.syn443.policy.Policy
import io.syn443.policy.RestrictedNetBirdPolicy
import java.io.File
import org.json.JSONArray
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

    private val zone = "home.example.invalid"
    private val hostName = "nas.$zone"
    private val systemDns = "syn443_dns_system"
    private val scopeError = "managed_mesh_dns_scope"

    private fun rule(server: String, field: String = "domain_suffix", name: String = zone) =
        JSONObject().put("action", "route").put("server", server).put(field, JSONArray().put(name))

    private fun OverlayHandoffTest.Fixture.dnsConfig(detour: String, restrictedGraph: Boolean = false): JSONObject {
        val config = JSONObject(raw)
        val nodes = config.getJSONArray("outbounds")
        val mesh = peer(config)
        if (!restrictedGraph) {
            mesh.remove("restricted_detour")
            mesh.remove("direct_return_ipv4")
            config.remove("adaptive_routes")
            config.remove("cellular_detection")
            config.remove("route_checks")
            val exit = (0 until nodes.length()).map(nodes::getJSONObject).single { it.getString("tag") == "Exit" }
            config.put("outbounds", JSONArray().put(mesh).put(exit))
            config.getJSONObject("route").put("final", "direct")
        }
        val paths = config.getJSONArray("outbounds")
        paths.put(JSONObject().put("type", "direct").put("tag", "direct"))
        fun selector(tag: String, vararg members: String) {
            paths.put(JSONObject().put("type", "selector").put("tag", tag).put("default", members.first())
                .put("outbounds", JSONArray(members.toList())))
        }
        selector("alias", "Mesh")
        selector("nested", "alias", "Mesh")
        selector("mixed", "nested", "direct")
        selector("outer", "Exit", "nested")
        // The numeric route alone cannot declare a protected DNS namespace.
        config.getJSONObject("route").put("rules", JSONArray().put(JSONObject().put("action", "route")
            .put("ip_cidr", JSONArray().put("192.0.2.53/32")).put("outbound", "Mesh")))
        val servers = JSONArray().put(JSONObject().put("type", "local").put("tag", systemDns))
            .put(JSONObject().put("type", "udp").put("tag", "resolver").put("server", "192.0.2.53")
                .put("server_port", 53).put("detour", detour))
            .put(JSONObject().put("type", "netbird").put("tag", "private").put("outbound", "Mesh"))
        return config.put("dns", JSONObject().put("servers", servers).put("strategy", "prefer_ipv4")
            .put("rules", JSONArray().put(rule("resolver"))).put("final", systemDns))
    }

    private fun OverlayHandoffTest.Fixture.checkDns(config: JSONObject, error: String? = null): NetBirdWifiRoutes? {
        val bytes = config.toString()
        val current = forBytes(bytes)
        assertEquals(Policy.hash(bytes), current.configHash)
        current.validateOutbound(peer(config))
        if (error == null) {
            EngineConfig.validateAssigned(bytes, current)
            val observations = mutableListOf<NetBirdWifiRoutes?>()
            val rendered = JSONObject(EngineConfig.renderManaged(bytes, root, current,
                routes = { observations.add(it) }))
            assertEquals(config.getJSONObject("dns").toString(), rendered.getJSONObject("dns").toString())
            val paths = config.getJSONArray("outbounds")
            for (i in 0 until paths.length()) {
                val node = paths.getJSONObject(i)
                if (node.has("outbounds")) {
                    assertEquals(node.toString(), rendered.getJSONArray("outbounds").getJSONObject(i).toString())
                }
            }
            // The engine adds its DNS intercept ahead of the approved rules.
            val expected = config.getJSONObject("route").getJSONArray("rules")
            val actual = rendered.getJSONObject("route").getJSONArray("rules")
            assertEquals("hijack-dns", actual.getJSONObject(0).getString("action"))
            for (i in 0 until expected.length()) {
                assertEquals(expected.getJSONObject(i).toString(), actual.getJSONObject(i + 1).toString())
            }
            return observations.single()
        } else {
            assertEquals(error, assertThrows(IllegalArgumentException::class.java) {
                EngineConfig.validateAssigned(bytes, current)
            }.message)
            var published = false
            assertEquals(error, assertThrows(IllegalArgumentException::class.java) {
                EngineConfig.renderManaged(bytes, root, current, { published = true }, { published = true })
            }.message)
            assertFalse(published)
            return null
        }
    }

    private fun onLink(host: String, bits: Int = 32) =
        NetBirdWifiRoutes.onLink(listOf(InetAddresses.parseNumericAddress(host) to bits))

    private fun independentMeshRoute() = JSONObject().put("action", "route").put("outbound", "Mesh")
        .put("ip_cidr", JSONArray().put("198.51.100.8/32"))

    private fun assertResolverHost(routes: NetBirdWifiRoutes?) {
        val result = checkNotNull(routes)
        assertEquals("NetBirdWifiRoutes([redacted])", result.toString())
        assertTrue(result.overlaps(onLink("192.0.2.53")))
        assertTrue(result.overlaps(onLink("192.0.2.41", 24)))
        assertFalse(result.overlaps(onLink("192.0.2.52")))
        assertFalse(result.overlaps(onLink("192.0.2.54")))
        assertFalse(result.overlaps(onLink("192.0.2.5"))) // VLESS endpoint
    }

    // The byte limit and group membership are enforced by the shared graph
    // validator. Check denial at both entry points without binding its wording.
    private fun OverlayHandoffTest.Fixture.invalidGraph(config: JSONObject) {
        val bytes = config.toString()
        val current = forBytes(bytes)
        assertThrows(IllegalArgumentException::class.java) {
            EngineConfig.validateAssigned(bytes, current)
        }
        var published = false
        assertThrows(IllegalArgumentException::class.java) {
            EngineConfig.renderManaged(bytes, root, current, { published = true }, { published = true })
        }
        assertFalse(published)
    }

    @Test fun managedDnsRejectsBlankTagsAcrossTheWholeGraph() {
        with(OverlayHandoffTest.Fixture()) {
            val config = dnsConfig("nested")
            config.getJSONObject("route").put("rules", JSONArray())
            val extra = JSONObject().put("type", "direct")
            config.getJSONArray("outbounds").put(extra)
            for (tag in listOf(" ", "\u0085", "\u001c", "\t\u001f\u0085 ", "\u00a0\u2003\u2028\u2029")) {
                extra.put("tag", tag)
                checkDns(config, scopeError)
            }
            for (tag in listOf("other route", " x ", "\u00e9".repeat(128))) {
                extra.put("tag", tag)
                assertResolverHost(checkDns(config))
            }
            extra.put("tag", "x".repeat(255) + "\u00e9")
            invalidGraph(config)
        }
    }

    @Test fun managedDnsDistinguishesSelectorAndUrlTestDefaults() {
        with(OverlayHandoffTest.Fixture()) {
            val config = dnsConfig("nested")
            config.getJSONObject("route").put("rules", JSONArray())
            val nodes = config.getJSONArray("outbounds")
            val alias = (0 until nodes.length()).map(nodes::getJSONObject).single { it.getString("tag") == "alias" }
            alias.remove("default")
            assertResolverHost(checkDns(config))
            for (value in listOf("", "Mesh")) {
                alias.put("default", value)
                assertResolverHost(checkDns(config))
            }
            alias.put("default", "direct")
            invalidGraph(config)
            alias.put("default", "Mesh").put("Default", "direct")
            invalidGraph(config)
            alias.remove("Default")
            alias.put("outbounds", JSONArray().put("Mesh").put("Mesh"))
            invalidGraph(config)
            alias.put("outbounds", JSONArray().put("Mesh"))
            for (value in listOf<Any>(JSONObject.NULL, false, 1)) {
                alias.put("default", value)
                checkDns(config, scopeError)
            }
            alias.remove("default")
            alias.put("type", "urltest").put("url", "https://health.example.invalid/check").put("interval", "1m")
            assertResolverHost(checkDns(config))
            for (value in listOf<Any>("", "Mesh", JSONObject.NULL, false, 1)) {
                alias.put("default", value)
                checkDns(config, scopeError)
            }
        }
    }

    @Test fun managedDnsRequiresTypedDetoursBeforeRendering() {
        with(OverlayHandoffTest.Fixture()) {
            val config = dnsConfig("nested")
            val nodes = config.getJSONArray("outbounds")
            val group = (0 until nodes.length()).map(nodes::getJSONObject).single { it.getString("tag") == "alias" }
            val extra = JSONObject().put("type", "direct").put("tag", "extra")
            nodes.put(extra)
            for (node in listOf(group, extra)) {
                for (value in listOf<Any>(JSONObject.NULL, 42, false, JSONArray().put("Mesh"))) {
                    node.put("detour", value)
                    checkDns(config, scopeError)
                }
                node.put("detour", "")
                checkDns(config)
                node.remove("detour")
            }
            group.put("detour", "direct")
            checkDns(config, scopeError)
            group.put("type", "urltest").remove("default")
            checkDns(config, scopeError)
            group.remove("detour")
            group.put("url", "https://health.example.invalid/check").put("interval", "1m")
            checkDns(config)
        }
    }

    @Test fun managedDnsFollowsDirectWrappersWithoutGrantingOwnership() {
        with(OverlayHandoffTest.Fixture()) {
            val config = dnsConfig("nested")
            val nodes = config.getJSONArray("outbounds")
            val wrapper = JSONObject().put("type", "direct").put("tag", "wrapped")
            nodes.put(wrapper)
            val dns = config.getJSONObject("dns")
            val resolver = dns.getJSONArray("servers").getJSONObject(1)
            val target = JSONObject().put("action", "route").put("outbound", "wrapped")
                .put("domain", JSONArray().put(hostName)).put("network", JSONArray().put("tcp"))
            config.getJSONObject("route").put("rules", JSONArray().put(target))
            for (via in listOf("Mesh", "mixed")) {
                wrapper.put("detour", via)
                resolver.put("detour", "nested")
                dns.put("rules", JSONArray().put(rule("resolver")))
                assertResolverHost(checkDns(config))
                dns.put("rules", JSONArray().put(rule(systemDns)))
                checkDns(config, scopeError)
                // The wrapper can dial through Mesh but cannot bind a DNS answer
                // to the peer. Keep the warning for ordinary default lookups.
                resolver.put("detour", "wrapped")
                dns.put("rules", JSONArray().put(rule("resolver")))
                checkDns(config, scopeError)
                dns.put("rules", JSONArray().put(rule("private"))).put("final", "resolver")
                assertResolverHost(checkDns(config))
                dns.put("final", systemDns)
            }
            // An HTTP proxy supplies its own exit. The transparent wrapper
            // inherits TCP only, even when Mesh carries the proxy connection.
            nodes.put(JSONObject().put("type", "http").put("tag", "proxy").put("detour", "Mesh")
                .put("server", "192.0.2.3").put("server_port", 8080))
            wrapper.put("detour", "proxy")
            dns.put("rules", JSONArray().put(rule("resolver")))
            checkDns(config, "dns_udp_unavailable")
            resolver.put("type", "tcp")
            assertNull(checkDns(config))
        }
    }

    @Test fun managedDnsRuleProjectsOnlyTheResolverHost() {
        with(OverlayHandoffTest.Fixture()) {
            for (detour in listOf("Mesh", "alias", "nested", "probe")) {
                val config = dnsConfig(detour)
                if (detour == "probe") {
                    config.getJSONArray("outbounds").put(JSONObject().put("type", "urltest").put("tag", "probe")
                        .put("outbounds", JSONArray().put("nested").put("Mesh"))
                        .put("url", "https://health.example.invalid/check").put("interval", "1m"))
                }
                config.getJSONObject("route").put("rules", JSONArray())
                assertResolverHost(checkDns(config))
                config.getJSONObject("route").getJSONArray("rules").put(independentMeshRoute())
                val combined = checkNotNull(checkDns(config))
                assertResolverHost(combined)
                assertTrue(combined.overlaps(onLink("198.51.100.8")))
                assertFalse(combined.overlaps(onLink("198.51.100.7")))
            }
        }
    }

    @Test fun managedDnsFinalSurvivesDirectAndRejectRoutes() {
        with(OverlayHandoffTest.Fixture()) {
            for (shield in listOf(
                JSONObject().put("action", "route").put("outbound", "direct"),
                JSONObject().put("action", "reject"),
                JSONObject().put("action", "reject").put("method", "drop"),
            )) {
                val config = dnsConfig("nested")
                config.getJSONObject("dns").put("rules", JSONArray()).put("final", "resolver")
                shield.put("ip_cidr", JSONArray().put("192.0.2.0/24"))
                // Ordinary traffic to the entire subnet is shielded. The DNS
                // transport dials just one host independently of route order.
                val mesh = JSONObject().put("action", "route").put("outbound", "Mesh")
                    .put("ip_cidr", JSONArray().put("192.0.2.0/24"))
                config.getJSONObject("route").put("rules", JSONArray().put(shield).put(mesh))
                assertResolverHost(checkDns(config))
            }
        }
    }

    @Test fun managedDnsDistinguishesPossibleAndUnusedResolvers() {
        with(OverlayHandoffTest.Fixture()) {
            for (detour in listOf("nested", "mixed", "outer", "Exit", "direct", null)) {
                val config = dnsConfig(detour ?: "direct")
                val dns = config.getJSONObject("dns")
                val servers = dns.getJSONArray("servers")
                if (detour == null) servers.getJSONObject(1).remove("detour")
                servers.put(JSONObject().put("type", "udp").put("server", "192.0.2.54").put("server_port", 53))
                // Use the SDK for the private zone. The pure mesh resolver is
                // deliberately unused. Other paths handle the default queries.
                dns.put("rules", JSONArray().put(rule("private")))
                if (detour != "nested") dns.put("final", "resolver")
                config.getJSONObject("route").put("rules", JSONArray().put(independentMeshRoute()))
                val result = checkNotNull(checkDns(config))
                assertTrue(result.overlaps(onLink("198.51.100.8")))
                if (detour == "mixed" || detour == "outer") {
                    // The default of outer is a proxy. Another selection
                    // can still route these general lookups over NetBird.
                    assertResolverHost(result)
                } else {
                    assertFalse(result.overlaps(onLink("192.0.2.41", 24)))
                }
            }
        }
    }

    @Test fun managedDnsFollowsOnlyActiveBootstrapLookups() {
        with(OverlayHandoffTest.Fixture()) {
            val config = dnsConfig("nested")
            config.getJSONObject("route").put("rules", JSONArray())
            val dns = config.getJSONObject("dns")
            dns.put("rules", JSONArray().put(rule("private")))
            val bootstrap = JSONObject().put("type", "tcp").put("tag", "bootstrap")
                .put("server", "resolver.other.invalid").put("server_port", 53)
                .put("domain_resolver", JSONObject().put("server", "resolver"))
            dns.getJSONArray("servers").put(bootstrap)
            assertNull(checkDns(config))
            dns.put("final", "bootstrap")
            assertResolverHost(checkDns(config))
            bootstrap.put("server", "192.0.2.9")
            assertNull(checkDns(config))

            val paths = config.getJSONArray("outbounds")
            val proxy = (0 until paths.length()).map(paths::getJSONObject).single { it.getString("tag") == "Exit" }
            proxy.put("domain_resolver", "resolver")
            proxy.put("server", "proxy.other.invalid")
            // The named proxy is idle, even as a member of an unused selector.
            assertNull(checkDns(config))
            val route = config.getJSONObject("route")
            route.put("final", "outer")
            assertResolverHost(checkDns(config))
            route.put("final", "direct")
            val rules = route.getJSONArray("rules")
            rules.put(JSONObject().put("outbound", "Exit").put("ip_cidr", JSONArray().put("203.0.113.8/32")))
            assertResolverHost(checkDns(config))
            rules.remove(0)
            assertNull(checkDns(config))
            route.put("final", "Exit")
            assertResolverHost(checkDns(config))
            proxy.put("server", "192.0.2.5")
            assertNull(checkDns(config))
        }
    }

    @Test fun managedDnsLegacyFallbackUsesOnlyTheFirstTransport() {
        with(OverlayHandoffTest.Fixture()) {
            val config = dnsConfig("nested")
            config.getJSONObject("route").put("rules", JSONArray())
            val dns = config.getJSONObject("dns")
            dns.put("rules", JSONArray().put(rule("private")))
            dns.remove("final")
            assertNull(checkDns(config))
            val nodes = dns.getJSONArray("servers")
            val ordered = JSONArray().put(nodes.getJSONObject(1)).put(nodes.getJSONObject(0)).put(nodes.getJSONObject(2))
            dns.put("servers", ordered)
            assertResolverHost(checkDns(config))
            // The overlap warning does not prove that the private name is protected.
            dns.put("rules", JSONArray())
            config.getJSONObject("route").getJSONArray("rules").put(JSONObject()
                .put("outbound", "Mesh").put("domain", JSONArray().put(hostName)))
            checkDns(config, scopeError)
        }
    }

    @Test fun restrictedDnsProjectsResolverDuringHoldAndBothHandoffs() {
        val config = with(OverlayHandoffTest.Fixture(allowReturn = true)) {
            dnsConfig("nested", restrictedGraph = true)
        }
        val target = JSONObject().put("action", "route").put("outbound", "Mesh")
            .put("domain", JSONArray().put(hostName))
        config.getJSONObject("route").put("rules", JSONArray().put(target))
        val approved = config.toString()
        for (restricted in listOf(true, false)) with(OverlayHandoffTest.Fixture(restricted, engine = approved)) {
            val observations = mutableListOf<NetBirdWifiRoutes?>()
            val held = JSONObject(EngineConfig.renderHeld(raw, root, material, plan,
                routes = { observations.add(it) }))
            assertResolverHost(observations.single())
            observations.clear()
            val confirmed = JSONObject(RestrictedOverlayRender.render(raw, root, material, ready(),
                routes = { observations.add(it) }))
            assertResolverHost(observations.single())
            assertEquals(if (restricted) "vless" else "direct", peer(confirmed).getString("connection_mode"))
            for (rendered in listOf(held, confirmed)) {
                assertEquals(config.getJSONObject("dns").toString(), rendered.getJSONObject("dns").toString())
                val rules = rendered.getJSONObject("route").getJSONArray("rules")
                assertEquals("hijack-dns", rules.getJSONObject(0).getString("action"))
                assertEquals(target.toString(), rules.getJSONObject(1).toString())
            }
        }
    }

    private fun OverlayHandoffTest.Fixture.fullRouteBudget(): JSONObject {
        val config = dnsConfig("nested")
        val nodes = config.getJSONArray("outbounds")
        val exit = (0 until nodes.length()).map(nodes::getJSONObject).single { it.getString("tag") == "Exit" }
        exit.put("network", "udp")
        nodes.put(JSONObject().put("type", "http").put("tag", "web")
            .put("server", "192.0.2.6").put("server_port", 8080))
        nodes.put(JSONObject().put("type", "selector").put("tag", "pool").put("default", "direct")
            .put("outbounds", JSONArray().put("direct").put("web")))
        val rules = JSONArray()
        repeat(127) { index ->
            rules.put(JSONObject().put("action", "route").put("outbound", "direct")
                .put("port", JSONArray().put(4000 + index)).put("network", JSONArray().put("udp")))
        }
        rules.put(JSONObject().put("action", "route").put("outbound", "alias")
            .put("domain", JSONArray().put(hostName)))
        config.getJSONObject("route").put("final", "web").put("rules", rules)
        return config
    }

    private fun terminalDrop(blocked: String) = JSONObject().put("action", "reject").put("method", "drop")
        .put("network", JSONArray().put(blocked))

    @Test fun managedDnsPreservesFullRouteBudgetAndTerminalDrop() {
        with(OverlayHandoffTest.Fixture()) {
            val config = fullRouteBudget()
            val route = config.getJSONObject("route")
            val rules = route.getJSONArray("rules")
            assertEquals(128, rules.length())
            checkDns(config) // Previously issued plans without the extra drop remain valid.
            for ((tag, blocked) in listOf("web" to "udp", "pool" to "udp", "Exit" to "tcp")) {
                route.put("final", tag)
                rules.put(128, terminalDrop(blocked))
                checkDns(config)
            }
        }
    }

    @Test fun managedDnsRejectsExtraRoutesAndMalformedTerminalDrops() {
        with(OverlayHandoffTest.Fixture()) {
            val config = fullRouteBudget()
            val route = config.getJSONObject("route")
            val rules = route.getJSONArray("rules")
            for (extra in listOf(
                rules.getJSONObject(0), terminalDrop("tcp"),
                terminalDrop("udp").put("action", "route"),
                terminalDrop("udp").put("method", "default"),
                terminalDrop("udp").put("network", "udp"),
                terminalDrop("udp").put("network", JSONArray().put("udp").put("tcp")),
                terminalDrop("udp").put("port", JSONArray().put(53)),
            )) {
                rules.put(128, extra)
                checkDns(config, scopeError)
            }
            rules.put(128, terminalDrop("udp"))
            for (tag in listOf("direct", "Exit")) {
                route.put("final", tag)
                checkDns(config, scopeError)
            }
            route.put("final", "web")
            rules.put(128, rules.getJSONObject(0)).put(terminalDrop("udp"))
            checkDns(config, scopeError)
        }
    }

    @Test fun managedDnsChecksLastOperatorRuleBeforeTerminalDrop() {
        with(OverlayHandoffTest.Fixture()) {
            val config = fullRouteBudget()
            config.getJSONObject("route").getJSONArray("rules").put(terminalDrop("udp"))
            val dns = config.getJSONObject("dns")
            // Only route 128 declares the mesh name when the DNS rules are empty.
            dns.put("rules", JSONArray())
            checkDns(config, scopeError)
            dns.put("rules", JSONArray().put(rule("private", "domain", hostName)))
            checkDns(config)
        }
    }

    @Test fun managedNumericDnsRequiresEverySelectorBranch() {
        with(OverlayHandoffTest.Fixture()) {
            for (detour in listOf("Exit", "Mesh", "alias", "nested")) checkDns(dnsConfig(detour))
            for (detour in listOf("mixed", "outer")) checkDns(dnsConfig(detour), scopeError)
            // Even a mixed route with a non-mesh default can select the peer.
            val config = dnsConfig("Exit")
            config.getJSONArray("outbounds").put(JSONObject().put("type", "urltest").put("tag", "probe")
                .put("outbounds", JSONArray().put("outer").put("direct"))
                .put("url", "https://health.example.invalid/check").put("interval", "1m"))
            val target = JSONObject().put("action", "route").put("domain", JSONArray().put(hostName))
                .put("network", JSONArray().put("tcp")).put("outbound", "Exit")
            config.getJSONObject("route").getJSONArray("rules").put(target)
            checkDns(config)
            target.put("outbound", "probe")
            checkDns(config, scopeError)
            config.getJSONObject("dns").put("rules", JSONArray().put(rule("private")))
            checkDns(config)
        }
    }

    @Test fun managedDnsRequiresAllQueryTypesBeforePublicFallback() {
        with(OverlayHandoffTest.Fixture()) {
            for ((path, types) in listOf("alias" to listOf("A"), "nested" to listOf("A", "AAAA"))) {
                val config = dnsConfig("Exit")
                val dns = config.getJSONObject("dns")
                dns.getJSONArray("rules").getJSONObject(0).put("query_type", JSONArray(types))
                checkDns(config)
                val resolver = dns.getJSONArray("servers").getJSONObject(1)
                resolver.put("detour", path)
                checkDns(config, scopeError)
                dns.getJSONArray("rules").put(rule("private"))
                checkDns(config)
                dns.getJSONArray("rules").remove(1)
                dns.put("final", "private")
                checkDns(config)
                dns.put("final", "resolver")
                checkDns(config)
                dns.put("final", "private")
                resolver.put("detour", "mixed")
                checkDns(config, scopeError)
            }
        }
    }

    @Test fun managedDnsUsesFirstMatchingPrivateNameCoverage() {
        with(OverlayHandoffTest.Fixture()) {
            val config = dnsConfig("nested")
            val dns = config.getJSONObject("dns")
            val target = JSONObject().put("action", "route").put("outbound", "Mesh")
                .put("domain", JSONArray().put(zone).put(hostName))
            config.getJSONObject("route").getJSONArray("rules").put(target)
            val covered = rule("resolver")
            checkDns(config)
            dns.put("rules", JSONArray())
            checkDns(config, scopeError)
            dns.put("final", "resolver")
            checkDns(config)
            dns.put("final", systemDns)
            dns.put("rules", JSONArray().put(rule("resolver", "domain_suffix", ".$zone")))
            checkDns(config, scopeError)
            target.put("domain", JSONArray().put(hostName))
            checkDns(config)
            target.remove("domain")
            target.put("domain_suffix", JSONArray().put(zone))
            dns.put("rules", JSONArray().put(rule("resolver", "domain", hostName)))
            checkDns(config, scopeError)
            dns.put("rules", JSONArray().put(rule(systemDns, "domain_suffix", "otherhome.example.invalid")).put(covered))
            checkDns(config)
            dns.put("final", "resolver")
            for (early in listOf(
                rule(systemDns, "domain", hostName).put("query_type", JSONArray().put("HTTPS")),
                rule(systemDns, "domain_suffix", "example.invalid"),
                rule(systemDns, "domain_keyword", "nas"),
                rule(systemDns, "domain_regex", "^nas[.]"),
                JSONObject().put("action", "route").put("server", systemDns).put("query_type", JSONArray().put("TXT")),
            )) {
                dns.put("rules", JSONArray().put(early).put(covered))
                checkDns(config, scopeError)
                dns.put("rules", JSONArray().put(covered).put(early))
                checkDns(config)
            }
        }
    }

    @Test fun managedDnsRejectsOverlappingBootstrapAndSdkAliases() {
        with(OverlayHandoffTest.Fixture()) {
            val config = dnsConfig("alias")
            val dns = config.getJSONObject("dns")
            val servers = dns.getJSONArray("servers")
            val bootstrap = JSONObject().put("type", "tls").put("tag", "bootstrap")
                .put("server", "resolver.otherhome.example.invalid").put("server_port", 853)
                .put("domain_resolver", systemDns).put("tls", JSONObject().put("enabled", true))
            servers.put(bootstrap)
            checkDns(config)
            bootstrap.put("server", "resolver.$zone")
            checkDns(config, scopeError)
            bootstrap.put("server", "resolver.otherhome.example.invalid")
            dns.put("rules", JSONArray().put(rule("private")))
            checkDns(config)
            for (alias in listOf("alias", "nested")) {
                servers.getJSONObject(2).put("outbound", alias)
                checkDns(config, "invalid_netbird_dns_outbound")
            }
        }
    }

    @Test fun managedDnsValidatesBothRestrictedPathsWithoutRewriting() {
        with(OverlayHandoffTest.Fixture(allowReturn = true)) {
            val config = dnsConfig("nested", restrictedGraph = true)
            val target = JSONObject().put("action", "route").put("outbound", "Mesh")
                .put("domain", JSONArray().put(hostName))
            config.getJSONObject("route").put("rules", JSONArray().put(target))
            val dns = config.getJSONObject("dns")
            dns.put("rules", JSONArray().put(rule("resolver", "domain", hostName)))
            val approved = config.toString()
            val active = forBytes(approved)
            val signed = requireNotNull(RestrictedNetBirdPolicy.fromEngine(approved))
            EngineConfig.validateHeld(approved, active, signed)
            val held = JSONObject(EngineConfig.renderHeld(approved, root, active, signed))
            assertEquals("vless", peer(held).getString("connection_mode"))
            assertEquals(dns.toString(), held.getJSONObject("dns").toString())
            assertEquals(Policy.hash(approved), active.configHash)

            val resolver = dns.getJSONArray("servers").getJSONObject(1)
            resolver.put("detour", "mixed")
            val changed = config.toString()
            val updated = forBytes(changed)
            assertNotEquals(active.configHash, updated.configHash)
            updated.validateOutbound(peer(config))
            denied(changed, updated, requireNotNull(RestrictedNetBirdPolicy.fromEngine(changed)))

            // Exercise the same adaptive graph without the restricted launch wrapper.
            peer(config).remove("restricted_detour")
            peer(config).remove("direct_return_ipv4")
            checkDns(config, "invalid_adaptive_engine_config")
            resolver.put("detour", "nested")
            checkDns(config)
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
