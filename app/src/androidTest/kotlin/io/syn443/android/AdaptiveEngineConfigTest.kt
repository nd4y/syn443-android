package io.syn443.android

import io.syn443.android.vpn.EngineConfig
import io.syn443.android.vpn.RouteSnapshot
import io.syn443.decision.AdaptiveRuntime
import java.io.File
import java.util.Base64
import kotlinx.serialization.json.*
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

/** In-memory validation/rendering only: no SDK, phone settings, enrollment or
 * provider traffic. A validated shape is not a successful TLS/SSH handshake. */
class AdaptiveEngineConfigTest {
    private val uuid = "00000000-0000-4000-8000-000000000001"
    private fun canonical(value: JsonElement): String = when (value) {
        is JsonObject -> value.toSortedMap().entries.joinToString(",", "{", "}") { (key, child) -> JsonPrimitive(key).toString() + ":" + canonical(child) }
        is JsonArray -> value.joinToString(",", "[", "]", transform = ::canonical)
        else -> value.toString()
    }
    private fun canonical(value: JSONObject): String = canonical(Json.parseToJsonElement(value.toString()))
    private fun b64(raw: String) = Base64.getUrlEncoder().withoutPadding().encodeToString(raw.toByteArray(Charsets.UTF_8))
    private fun profile(id: String, port: Int): JSONObject = JSONObject().put("type", "http").put("tag", id).put("server", "192.0.2.1").put("server_port", port)
    private fun setting(count: Int = 1, intent: String = "INTERNAL", chain: Boolean = false): JSONObject {
        val ids = (0 until count).map { "hop-%03d".format(it) }
        val catalogue = JSONObject()
        val hops = JSONArray()
        for ((i, id) in ids.withIndex()) {
            catalogue.put(id, profile(id, 2000 + i))
            hops.put(JSONObject().put("id", id).put("entryModes", JSONArray().put("WIFI"))
                .put("exitClass", if (chain && i < ids.lastIndex) JSONObject.NULL else intent)
                .put("features", JSONArray().put("TCP").put("IPV4")))
        }
        val edges = JSONArray()
        if (chain) for ((from, to) in ids.zipWithNext()) edges.put(JSONObject().put("from", from).put("to", to).put("features", JSONArray().put("TCP").put("IPV4")))
        val slots = if (chain) JSONArray(ids.map { JSONArray().put(it) }) else JSONArray().put(JSONArray(ids))
        val graph = JSONObject().put("schemaVersion", 1).put("hops", hops).put("edges", edges)
            .put("templates", JSONArray().put(JSONObject().put("id", "one").put("slots", slots)))
            .put("groups", JSONArray().put(JSONObject().put("id", "inside").put("intent", intent)
                .put("features", JSONArray().put("TCP").put("IPV4")).put("templates", JSONArray().put("one"))))
        val wire = JSONObject().put("schemaVersion", 1).put("graphB64", b64(canonical(graph))).put("catalogueB64", b64(canonical(catalogue)))
            .put("groups", JSONObject().put("inside", "managed-inside"))
        val check = if (intent == "INTERNAL") JSONObject().put("method", "tcp").put("target", "192.0.2.7:22")
            else JSONObject().put("method", "https_exit_country").put("target", "https://country.example.invalid/").put("expected_exit_class", intent)
        return JSONObject().put("outbounds", JSONArray().put(JSONObject().put("type", "syn443-adaptive").put("tag", "managed-inside").put("group", "inside"))
            .put(JSONObject().put("type", "direct").put("tag", "direct")))
            .put("route", JSONObject().put("final", "managed-inside"))
            .put("route_checks", JSONArray().put(JSONObject().put("outbound", "managed-inside").put("required", true).put("checks", JSONArray().put(check))))
            .put("adaptive_routes", wire)
    }
    private fun payload(config: JSONObject, field: String): JSONObject = JSONObject(String(Base64.getUrlDecoder().decode(config.getJSONObject("adaptive_routes").getString(field)), Charsets.UTF_8))
    private fun payload(config: JSONObject, field: String, value: JSONObject) { config.getJSONObject("adaptive_routes").put(field, b64(canonical(value))) }
    private fun reject(raw: String) {
        val failure = assertThrows(IllegalArgumentException::class.java) { EngineConfig.validate(raw) }
        assertEquals("invalid_adaptive_engine_config", failure.message)
        assertNull(failure.cause)
    }
    private fun reject(config: JSONObject) = reject(config.toString())

    private fun adaptiveXhttp(xmux: String, transport: String = "xhttp"): JSONObject = setting().apply {
        // Encode the exact number tokens so JSONObject cannot coerce 1.0 or 1e0.
        val profile = """{"server":"192.0.2.1","server_port":2000,"tag":"hop-000","transport":{"type":"$transport","xmux":$xmux},"type":"vless","uuid":"$uuid"}"""
        getJSONObject("adaptive_routes").put("catalogueB64", b64("""{"hop-000":$profile}"""))
    }

    @Test fun adaptiveXhttpModesMatchTheNativeParserWithoutChangingTheCatalogue() {
        val config = setting()
        val catalogue = payload(config, "catalogueB64")
        val transport = JSONObject().put("type", "xhttp")
        catalogue.getJSONObject("hop-000").put("type", "vless").put("uuid", uuid).put("transport", transport)
        for (mode in listOf(null, "", "auto", "packet-up", "stream-up", "stream-one", "\u0085 stream-up\r\n", " ".repeat(4092) + "auto")) {
            transport.put("mode", mode)
            payload(config, "catalogueB64", catalogue)
            val raw = config.toString()
            EngineConfig.validateAssigned(raw)
            val rendered = JSONObject(EngineConfig.render(raw, File("/synthetic/state")))
            assertEquals(config.getJSONObject("adaptive_routes").getString("catalogueB64"),
                rendered.getJSONObject("adaptive_routes").getString("catalogueB64"))
        }
        for (bad in listOf("unknown", "AUTO", "\u001cauto", " ".repeat(4093) + "auto", 1, true, JSONObject.NULL, JSONArray(), JSONObject())) {
            transport.put("mode", bad)
            payload(config, "catalogueB64", catalogue)
            reject(config)
        }
        // Private profiles cannot replace their graph prefix with a separate download.
        transport.put("mode", "packet-up").put("download", JSONObject()
            .put("server", "192.0.2.2").put("server_port", 443).put("mode", "stream-up"))
        payload(config, "catalogueB64", catalogue)
        reject(config)
    }

    @Test fun managedCatalogueValidatesEveryProtocolAndRetainsNativeExtractionMetadata() {
        val config = setting(4)
        val catalogue = payload(config, "catalogueB64")
        catalogue.getJSONObject("hop-001").put("type", "socks").put("version", "5")
        catalogue.getJSONObject("hop-002").put("type", "vless").put("uuid", uuid).put("network", "tcp")
            .put("tls", JSONObject().put("enabled", true).put("server_name", "cover.example.invalid").put("insecure", false)
                .put("utls", JSONObject().put("enabled", true).put("fingerprint", "chrome"))
                .put("reality", JSONObject().put("enabled", true).put("public_key", "A".repeat(43)).put("short_id", "00aA")))
            .put("transport", JSONObject().put("type", "xhttp").put("host", "cover.example.invalid").put("path", "/transport").put("mode", "packet-up")
                .put("headers", JSONObject().put("X-Fixture", "bounded")))
        catalogue.getJSONObject("hop-003").put("type", "ssh").put("user", "fixture").put("password", "synthetic-pass")
            .put("host_key", JSONArray().put("ssh-ed25519 synthetic-public-host-key").put("ssh-ed25519 rotated-fixture\r\n"))
        payload(config, "catalogueB64", catalogue)
        EngineConfig.validate(config.toString())
        EngineConfig.validateAssigned(config.toString())
        val raw = config.toString()
        val decoded = AdaptiveRuntime.decode(config.getJSONObject("adaptive_routes").toString().toByteArray())
        val rendered = JSONObject(EngineConfig.render(raw, File("/synthetic/state")))
        assertTrue(rendered.has("adaptive_routes")); assertTrue(rendered.has("route_checks"))
        assertEquals(decoded.hash, AdaptiveRuntime.decode(rendered.getJSONObject("adaptive_routes").toString().toByteArray()).hash)
        assertEquals(4, decoded.catalogueIDs().size)
        assertEquals(1, rendered.getJSONArray("inbounds").length())
        assertEquals("5m", rendered.getJSONArray("inbounds").getJSONObject(0).getString("udp_timeout"))
        assertTrue(rendered.getJSONObject("log").getBoolean("disabled"))
        assertEquals(raw, config.toString())
        ipv6ChecksMustFitReachableAdaptiveExits()
    }

    private fun withSocks(version: String, chain: Boolean = false, prefix: Boolean = false): JSONObject {
        val config = setting(2, chain = chain)
        val catalogue = payload(config, "catalogueB64")
        catalogue.getJSONObject(if (prefix) "hop-000" else "hop-001")
            .put("type", "socks").put("version", version)
        if (prefix) catalogue.getJSONObject("hop-001").put("type", "vless").put("uuid", uuid)
        payload(config, "catalogueB64", catalogue)
        return config
    }

    private fun deniedChain(config: JSONObject, reason: String) {
        reject(config)
        val assigned = assertThrows(IllegalArgumentException::class.java) { EngineConfig.validateAssigned(config.toString()) }
        assertEquals("invalid_adaptive_engine_config", assigned.message)
        assertNull(assigned.cause)
        val restored = assertThrows(IllegalArgumentException::class.java) { RouteSnapshot.validate(config) }
        assertEquals(reason, restored.message)
    }

    @Test fun adaptiveXhttpCarrierMustSurviveEveryPrefix() {
        fun chain(vararg kinds: String, firstAlpn: String = "h3", reality: Boolean = false): JSONObject {
            val config = setting(kinds.size, chain = true)
            val catalogue = payload(config, "catalogueB64")
            kinds.forEachIndexed { index, kind ->
                val node = catalogue.getJSONObject("hop-%03d".format(index))
                when (kind) {
                    "http" -> Unit
                    "ssh" -> node.put("type", "ssh").put("user", "fixture").put("password", "synthetic-pass")
                        .put("host_key", JSONArray().put("fixture-pin"))
                    "4", "4a", "5" -> node.put("type", "socks").put("version", kind)
                    "vless" -> node.put("type", "vless").put("uuid", uuid)
                    "tcp" -> node.put("type", "vless").put("uuid", uuid).put("network", "tcp")
                    "xhttp" -> {
                        val tls = JSONObject().put("enabled", true).put("alpn", JSONArray().put(firstAlpn)
                            .put(if (firstAlpn == "h3") "h2" else "h3"))
                        if (reality) tls.put("reality", JSONObject().put("enabled", true).put("public_key", "A".repeat(43)))
                        node.put("type", "vless").put("uuid", uuid).put("network", "tcp").put("tls", tls)
                            .put("transport", JSONObject().put("type", "xhttp").put("mode", "stream-one"))
                    }
                    else -> error("unknown_fixture_hop")
                }
            }
            payload(config, "catalogueB64", catalogue)
            return config
        }
        for (entry in listOf("http", "ssh", "4", "4a", "tcp")) {
            deniedChain(chain(entry, "xhttp"), "vless_carrier_unavailable")
            EngineConfig.validateAssigned(chain(entry, "xhttp", firstAlpn = "h2").toString())
        }
        // SOCKS5 needs both its TCP control leg and the UDP relay.
        deniedChain(chain("http", "5", "5", "xhttp"), "vless_carrier_unavailable")
        EngineConfig.validateAssigned(chain("5", "5", "xhttp").toString())
        EngineConfig.validateAssigned(chain("xhttp", "http").toString())
        EngineConfig.validateAssigned(chain("http", "xhttp", reality = true).toString())
        // VLESS itself can carry UDP packets over a TCP connection.
        EngineConfig.validateAssigned(chain("http", "vless", "5", "xhttp").toString())
        val disconnected = chain("http", "xhttp", "5")
        val graph = payload(disconnected, "graphB64")
        graph.getJSONArray("edges").remove(1)
        payload(disconnected, "graphB64", graph)
        EngineConfig.validateAssigned(disconnected.toString())
    }

    @Test fun adaptiveProxyServerFamilyDependsOnItsActualPredecessor() {
        for (version in listOf("4", "4a", "5")) {
            val config = withSocks(version, chain = true, prefix = true)
            EngineConfig.validateAssigned(config.toString())
            val catalogue = payload(config, "catalogueB64")
            catalogue.getJSONObject("hop-001").put("server", "2001:db8::1")
            payload(config, "catalogueB64", catalogue)
            if (version == "5") EngineConfig.validateAssigned(config.toString())
            else deniedChain(config, "ipv6_entry_unavailable")
        }
    }

    @Test fun adaptiveBranchesCheckTheSameHopWithBothPrefixes() {
        val config = setting(3, chain = true)
        val catalogue = payload(config, "catalogueB64")
        catalogue.getJSONObject("hop-000").put("type", "socks").put("version", "5")
        catalogue.getJSONObject("hop-002").put("type", "vless").put("uuid", uuid)
            .put("tls", JSONObject().put("enabled", true).put("alpn", "h3"))
            .put("transport", JSONObject().put("type", "xhttp").put("mode", "stream-one"))
        payload(config, "catalogueB64", catalogue)
        val graph = payload(config, "graphB64")
        graph.getJSONArray("templates").getJSONObject(0).put("slots",
            JSONArray().put(JSONArray().put("hop-000").put("hop-001")).put(JSONArray().put("hop-002")))
        graph.getJSONArray("edges").getJSONObject(0).put("to", "hop-002")
        payload(config, "graphB64", graph)
        deniedChain(config, "vless_carrier_unavailable")
        graph.getJSONArray("edges").remove(1)
        payload(config, "graphB64", graph)
        EngineConfig.validateAssigned(config.toString())
    }

    @Test fun adaptiveGroupsEnforceIPv6WithoutLiteralTargets() {
        fun verify(shape: String, version: String, reject: Boolean) {
            val config = setting(3)
            val catalogue = payload(config, "catalogueB64")
            catalogue.getJSONObject("hop-000").put("type", "socks").put("version", version)
            catalogue.getJSONObject("hop-001").put("server", "192.0.2.2")
            payload(config, "catalogueB64", catalogue)

            val graph = payload(config, "graphB64")
            val groups = graph.getJSONArray("groups")
            val templates = graph.getJSONArray("templates")
            val first = templates.getJSONObject(0)
            val hops = graph.getJSONArray("hops")
            val tcp = JSONArray().put("TCP")
            val features = if (shape == "tcp-only") tcp else JSONArray().put("TCP").put("IPV6")
            groups.getJSONObject(0).put("features", features)
            for (i in 0 until hops.length()) hops.getJSONObject(i).put("features", features)
            val checks = config.getJSONArray("route_checks")
            checks.getJSONObject(0).getJSONArray("checks").getJSONObject(0)
                .put("method", "ssh_banner").put("target", "probe.example.invalid:22")
            fun single(id: String) = JSONArray().put(JSONArray().put(id))
            when (shape) {
                "single" -> first.put("slots", single("hop-000"))
                "ineligible" -> hops.getJSONObject(0).put("features", tcp)
                "prefix", "last-hop", "disconnected" -> {
                    val entry = when (shape) {
                        "last-hop" -> "hop-001"
                        "disconnected" -> "hop-002"
                        else -> "hop-000"
                    }
                    val exit = if (shape == "last-hop") "hop-000" else "hop-001"
                    val ends = JSONArray().put(exit)
                    if (shape == "disconnected") ends.put("hop-000") // Listed, but no incoming edge.
                    first.put("slots", single(entry).put(ends))
                    graph.getJSONArray("edges").put(JSONObject().put("from", entry).put("to", exit).put("features", features))
                }
                "separate", "separate-v6" -> {
                    first.put("slots", single("hop-001"))
                    templates.put(JSONObject().put("id", "second").put("slots", single("hop-000")))
                    groups.put(JSONObject().put("id", "extra").put("intent", "INTERNAL")
                        .put("features", if (shape == "separate") tcp else features)
                        .put("templates", JSONArray().put("second")))
                    config.getJSONObject("adaptive_routes").getJSONObject("groups").put("extra", "managed-extra")
                    config.getJSONArray("outbounds").put(JSONObject().put("type", "syn443-adaptive")
                        .put("group", "extra").put("tag", "managed-extra"))
                    checks.put(JSONObject(checks.getJSONObject(0).toString()).put("outbound", "managed-extra"))
                }
                "mixed", "tcp-only" -> Unit
                else -> error("unknown fixture")
            }
            payload(config, "graphB64", graph)
            if (reject) {
                deniedChain(config, "route_ipv6_unavailable")
                // The exact same path and domain must pass without the IPv6 requirement.
                groups.getJSONObject(groups.length() - 1).put("features", tcp)
                payload(config, "graphB64", graph)
            }
            EngineConfig.validate(config.toString())
            EngineConfig.validateAssigned(config.toString())
            RouteSnapshot.validate(config)
        }
        for (version in listOf("4", "4a")) {
            verify("single", version, reject = true)
            verify("mixed", version, reject = true)
        }
        verify("mixed", "5", reject = false)
        verify("last-hop", "4a", reject = true)
        verify("prefix", "4a", reject = false)
        verify("disconnected", "4", reject = false)
        verify("ineligible", "4a", reject = false)
        verify("tcp-only", "4", reject = false)
        verify("separate", "4a", reject = false)
        verify("separate-v6", "4a", reject = true)
    }

    @Test fun adaptiveIpv6RoutesAndDetoursRequireEveryReachableExit() {
        fun verify(config: JSONObject, tag: String, supportsIpv6: Boolean) {
            fun expect(reason: String) {
                if (supportsIpv6) {
                    EngineConfig.validateAssigned(config.toString())
                    return
                }
                reject(config)
                val failure = assertThrows(IllegalArgumentException::class.java) { RouteSnapshot.validate(config) }
                assertEquals(reason, failure.message)
            }
            val nodes = config.getJSONArray("outbounds")
            if (tag == "outer") {
                for ((selector, branch) in listOf("inner" to "managed-inside", "outer" to "inner")) {
                    nodes.put(JSONObject().put("type", "selector").put("tag", selector).put("default", "direct")
                        .put("outbounds", JSONArray().put("direct").put(branch)))
                }
            }
            val rule = JSONObject().put("outbound", tag).put("ip_version", 4)
            config.getJSONObject("route").put("rules", JSONArray().put(rule))
            EngineConfig.validateAssigned(config.toString())
            rule.put("ip_version", 6)
            expect("route_ipv6_unavailable")
            rule.remove("ip_version")
            rule.put("ip_cidr", JSONArray().put("2001:db8::/32"))
            expect("route_ipv6_unavailable")
            rule.put("ip_cidr", "192.0.2.0/24")
            val next = profile("next", 8443).put("detour", tag)
            nodes.put(next)
            EngineConfig.validateAssigned(config.toString())
            next.put("server", "2001:db8::1")
            expect("ipv6_entry_unavailable")
        }
        for (version in listOf("4", "4a", "5")) {
            verify(withSocks(version), "managed-inside", version == "5")
            verify(withSocks(version, chain = true), "outer", version == "5")
        }
        // An IPv4-only hop can still carry a connection to a dual-stack exit over IPv4.
        verify(withSocks("4a", chain = true, prefix = true), "outer", true)
        val disconnected = withSocks("4", chain = true)
        payload(disconnected, "graphB64", payload(disconnected, "graphB64").put("edges", JSONArray()))
        verify(disconnected, "managed-inside", true)
    }

    private fun ipv6ChecksMustFitReachableAdaptiveExits() {
        fun row(config: JSONObject) = config.getJSONArray("route_checks").getJSONObject(0)
        fun ipv6(config: JSONObject) {
            row(config).getJSONArray("checks").getJSONObject(0).put("target", "[2001:db8::1]:443")
        }
        fun denied(config: JSONObject) {
            reject(config)
            val assigned = assertThrows(IllegalArgumentException::class.java) { EngineConfig.validateAssigned(config.toString()) }
            assertEquals("invalid_adaptive_engine_config", assigned.message)
            val restored = assertThrows(IllegalArgumentException::class.java) { RouteSnapshot.validate(config) }
            assertEquals("check_ipv6_unavailable", restored.message)
        }
        for (version in listOf("4", "4a", "5")) {
            val mixed = withSocks(version)
            EngineConfig.validateAssigned(mixed.toString())
            ipv6(mixed)
            if (version == "5") EngineConfig.validateAssigned(mixed.toString()) else denied(mixed)

            val selector = withSocks(version)
            selector.getJSONArray("outbounds").put(JSONObject().put("type", "selector").put("tag", "manual")
                .put("outbounds", JSONArray().put("direct").put("managed-inside")))
            val alternative = JSONObject(row(selector).toString()).put("outbound", "manual").put("required", false)
            alternative.getJSONArray("checks").getJSONObject(0).put("target", "[::ffff:192.0.2.1]:22")
            selector.getJSONArray("route_checks").put(alternative)
            if (version == "5") EngineConfig.validateAssigned(selector.toString()) else denied(selector)

            val plan = withSocks(version, chain = true)
            row(plan).remove("checks")
            row(plan).put("required", false).put("profile", JSONObject("""{
                "schemaVersion":2,"id":"connectivity","revision":1,"deadlineMs":12000,
                "leaves":[{"id":"a","check":{"method":"tcp","target":"a.example.invalid:443"}},
                          {"id":"b","check":{"method":"tcp","target":"[2001:db8::1]:443"}}],
                "gates":[],"stages":[{"any":[{"leaf":"a"},{"leaf":"b"}]}]}"""))
            if (version == "5") EngineConfig.validateAssigned(plan.toString()) else denied(plan)
        }
        // The carrier reaches an IPv4 VLESS server. Only the exit handles the probe target.
        val chain = withSocks("4a", chain = true, prefix = true)
        ipv6(chain)
        EngineConfig.validateAssigned(chain.toString())
        val disconnected = withSocks("4", chain = true)
        val graph = payload(disconnected, "graphB64").put("edges", JSONArray())
        payload(disconnected, "graphB64", graph)
        ipv6(disconnected)
        EngineConfig.validateAssigned(disconnected.toString())
    }

    @Test fun adaptiveXhttpXmuxPreservesCanonicalNativeOptions() {
        val options = listOf(
            "{}",
            """{"c_max_reuse_times":3,"h_keep_alive_period":-1,"h_max_request_times":{"from":600,"to":900},"h_max_reusable_secs":2147483647,"max_concurrency":{"from":0,"to":2147483647},"max_connections":0}""",
            """{"h_keep_alive_period":2147483647,"max_concurrency":0,"max_connections":{"from":1,"to":3}}""",
            """{"h_keep_alive_period":-2147483648}""",
        )
        for (xmux in options) {
            val profile = adaptiveXhttp(xmux)
            val raw = profile.toString()
            EngineConfig.validateAssigned(raw)
            val rendered = JSONObject(EngineConfig.render(raw, File("/synthetic/state")))
            assertEquals(profile.getJSONObject("adaptive_routes").getString("catalogueB64"),
                rendered.getJSONObject("adaptive_routes").getString("catalogueB64"))
        }
    }

    @Test fun adaptiveXhttpXmuxRejectsNoncanonicalAndConflictingOptions() {
        val invalid = listOf(
            "null", "true", "[]",
            """{"maxConnections":2}""",
            """{"max_concurrency":"2"}""",
            """{"max_concurrency":"1-2"}""",
            """{"max_concurrency":1.0}""",
            """{"max_concurrency":1e0}""",
            """{"max_concurrency":-1}""",
            """{"max_concurrency":2147483648}""",
            """{"max_concurrency":{"from":2,"to":1}}""",
            """{"max_concurrency":{"to":1}}""",
            """{"max_concurrency":{"from":1,"to":2,"unit":"threads"}}""",
            """{"max_concurrency":{"from":0,"to":1},"max_connections":1}""",
            """{"h_keep_alive_period":{"from":1,"to":2}}""",
            """{"h_keep_alive_period":-2147483649}""",
            """{"h_keep_alive_period":2147483648}""",
        )
        invalid.forEach { reject(adaptiveXhttp(it)) }
        for (transport in listOf("ws", "grpc")) {
            reject(adaptiveXhttp("""{"max_concurrency":2}""", transport))
        }
    }

    @Test fun managedMappingsChecksAndEnvelopeTypesFailClosed() {
        for (change in listOf<(JSONObject) -> Unit>(
            { it.remove("route_checks") },
            { it.getJSONArray("route_checks").getJSONObject(0).put("checks", JSONArray()) },
            { it.getJSONArray("route_checks").getJSONObject(0).put("checks", JSONArray(List(5) { JSONObject().put("method", "tcp").put("target", "192.0.2.7:22") })) },
            { it.getJSONArray("route_checks").getJSONObject(0).put("outbound", "direct") },
            { it.getJSONArray("route_checks").put(JSONObject(it.getJSONArray("route_checks").getJSONObject(0).toString())) },
            { it.getJSONArray("outbounds").getJSONObject(0).put("group", "other") },
            { it.getJSONArray("outbounds").getJSONObject(0).put("group", JSONObject.NULL) },
            { it.getJSONArray("outbounds").getJSONObject(0).put("Group", "inside") },
            { it.getJSONArray("outbounds").getJSONObject(0).put("detour", "direct") },
            { it.getJSONArray("outbounds").getJSONObject(0).put("default", "direct") },
            { it.getJSONArray("outbounds").getJSONObject(0).put("network", "udp") },
            { it.getJSONObject("adaptive_routes").put("groups", JSONObject().put("inside", "direct")) },
            { it.getJSONObject("adaptive_routes").put("groups", JSONObject().put("inside", "syn443_control")) },
            { it.getJSONObject("adaptive_routes").put("extra", "field") },
            { it.put("adaptive_routes", JSONObject.NULL) },
            { it.put("route_failover", JSONObject()) },
            { it.getJSONArray("outbounds").put(JSONObject().put("type", "urltest").put("tag", "legacy-test")) },
        )) reject(setting().also(change))
        val raw = setting().toString()
        reject(raw.replace("\"adaptive_routes\":", "\"Adaptive_routes\":"))
        reject(raw.replace("\"adaptive_routes\":", "\"adaptive_routes\":{},\"adaptive_routes\":"))
        reject(raw.replace("\"schemaVersion\":1", "\"schemaVersion\":1.0"))
        reject(raw.replace("\"schemaVersion\":1", "\"schemaVersion\":\"1\""))
        reject(raw.replace("\"schemaVersion\":1", "\"schemaVersion\":null"))
        val duplicateMember = raw.replace("\"group\":\"inside\"", "\"group\":\"inside\",\"\\u0067roup\":\"inside\"")
        val duplicate = assertThrows(Exception::class.java) { EngineConfig.validate(duplicateMember) }
        assertFalse(duplicate.message.orEmpty().contains("192.0.2.1"))
        for (intent in listOf("RU", "NON_RU")) {
            EngineConfig.validate(setting(intent = intent).toString())
            reject(setting(intent = intent).also { it.getJSONArray("route_checks").getJSONObject(0).getJSONArray("checks").getJSONObject(0).put("expected_exit_class", if (intent == "RU") "NON_RU" else "RU") })
            reject(setting(intent = intent).also { it.getJSONArray("route_checks").getJSONObject(0).put("checks", JSONArray().put(JSONObject().put("method", "https_204").put("target", "https://check.example.invalid/generate_204"))) })
        }
        reject(setting().also { it.getJSONArray("route_checks").getJSONObject(0).put("checks", JSONArray().put(JSONObject().put("method", "https_exit_country").put("target", "https://country.example.invalid/").put("expected_exit_class", "RU"))) })
        for (feature in listOf("UDP", "ICMP")) reject(setting().also { config ->
            val graph = payload(config, "graphB64")
            graph.getJSONArray("groups").getJSONObject(0).getJSONArray("features").put(feature)
            graph.getJSONArray("hops").getJSONObject(0).getJSONArray("features").put(feature)
            payload(config, "graphB64", graph)
        })
        reject(setting().also { config ->
            val graph = payload(config, "graphB64")
            graph.getJSONArray("groups").getJSONObject(0).put("features", JSONArray().put("IPV4"))
            payload(config, "graphB64", graph)
        })
    }

    @Test fun unsafeNormalizedCredentialsTlsSshAndTransportsCannotEnterAdaptiveCatalogue() {
        val mutations: List<(JSONObject) -> Unit> = listOf(
            { it.put("username", true) }, { it.put("password", 123) }, { it.put("password", "line\nbreak") },
            { it.put("server", "invalid host") }, { it.put("server_port", "443") },
            { it.put("detour", "direct") }, { it.put("private_key_path", "/fixture/key") },
            { it.put("tls", JSONObject().put("enabled", true).put("client_certificate_path", "/fixture/client.pem")) },
            { it.put("tls", JSONObject().put("enabled", true).put("certificate_path", "/fixture/cert.pem")) },
            { it.put("tls", JSONObject().put("enabled", true).put("insecure", true)) },
            { it.put("tls", JSONObject().put("enabled", true).put("utls", JSONObject().put("enabled", true).put("fingerprint", ""))) },
            { it.put("tls", JSONObject().put("enabled", true).put("reality", JSONObject().put("enabled", true).put("public_key", "invalid"))) },
            { it.put("tls", JSONObject().put("enabled", true).put("reality", JSONObject().put("enabled", true).put("public_key", "A".repeat(43)).put("short_id", "a"))) },
            { it.put("type", "vless").put("uuid", "invalid") },
            { it.put("type", "vless").put("uuid", uuid).put("network", "udp") },
            { it.put("type", "vless").put("uuid", uuid).put("transport", JSONObject().put("type", "xhttp").put("mode", "unsupported")) },
            { it.put("type", "vless").put("uuid", uuid).put("transport", JSONObject().put("type", "xhttp").put("headers", JSONObject().put("X-Fixture", "line\nbreak"))) },
            { it.put("type", "vless").put("uuid", uuid).put("transport", JSONObject().put("type", "ws").put("max_early_data", 1.5)) },
            { it.put("type", "socks").put("version", "6") },
            { it.put("type", "ssh").put("user", "fixture").put("password", "synthetic-pass").put("host_key", JSONArray().put(" ")) },
            { it.put("type", "ssh").put("user", "fixture").put("password", "synthetic-pass").put("host_key", JSONArray().put(123)) },
            { it.put("type", "ssh").put("user", "fixture").put("password", "synthetic-pass")
                .put("host_key", JSONArray().put("fixture").put("first\nsecond")) },
            { it.put("type", "ssh").put("user", "fixture").put("host_key", JSONArray().put("fixture-pin")) },
            { it.put("type", "netbird") },
        )
        for (change in mutations) reject(setting().also { config ->
            val catalogue = payload(config, "catalogueB64")
            change(catalogue.getJSONObject("hop-000")); payload(config, "catalogueB64", catalogue)
        })
        reject(setting(2).also { config ->
            val catalogue = payload(config, "catalogueB64")
            catalogue.getJSONObject("hop-001").put("server_port", 2000); payload(config, "catalogueB64", catalogue)
        })
    }

    @Test fun ordinaryDependenciesAndNetBirdKeepOwnedBoundedPaths() {
        fun extra(config: JSONObject, tag: String, detour: String): JSONObject {
            val node = profile(tag, 2443).put("type", "vless").put("uuid", uuid).put("detour", detour)
            config.getJSONArray("outbounds").put(node); return node
        }
        val prefix = setting(2, chain = true)
        extra(prefix, "after-one", "managed-inside"); extra(prefix, "after-two", "after-one")
        prefix.getJSONObject("route").put("final", "after-two")
        EngineConfig.validate(prefix.toString())
        reject(JSONObject(prefix.toString()).also { extra(it, "after-three", "after-two") })
        // Only the download depends on the two managed hops. Its full path
        // can reach four proxies but cannot bootstrap DNS or add a fifth.
        val download = JSONObject().put("server", "192.0.2.12").put("server_port", 443).put("detour", "after-one")
        extra(prefix, "split", "direct").put("transport", JSONObject().put("type", "xhttp")
            .put("mode", "packet-up").put("download", download))
        EngineConfig.validate(prefix.toString())
        val resolver = JSONObject().put("type", "https").put("server", "192.0.2.13").put("detour", "split")
        reject(JSONObject(prefix.toString()).put("dns", JSONObject().put("servers", JSONArray().put(resolver))))
        download.put("detour", "after-two")
        reject(prefix)
        reject(setting().also { extra(it, "cycle", "cycle") })
        reject(setting().also { extra(it, "missing", "unknown") })
        val selector = setting().also { it.getJSONArray("outbounds").put(JSONObject().put("type", "selector").put("tag", "manual").put("outbounds", JSONArray().put("managed-inside")).put("default", "managed-inside")) }
        EngineConfig.validate(selector.toString())
        fun overlay(mode: String = "direct", detour: String? = null) = JSONObject().put("type", "netbird").put("tag", "overlay")
            .put("management_url", "https://control.example.invalid").put("connection_mode", mode).also { if (detour != null) it.put("detour", detour) }
        val direct = setting().also { it.getJSONArray("outbounds").put(overlay()) }
        EngineConfig.validate(direct.toString())
        val rendered = JSONObject(EngineConfig.render(direct.toString(), File("/synthetic/state")))
        assertEquals("direct", rendered.getJSONArray("outbounds").getJSONObject(2).getString("connection_mode"))
        assertTrue(rendered.getJSONArray("outbounds").getJSONObject(2).has("state_directory"))
        assertFalse(direct.getJSONArray("outbounds").getJSONObject(2).has("state_directory"))
        reject(setting().also { it.getJSONArray("outbounds").put(overlay("vless", "managed-inside")) })
        reject(setting().also { extra(it, "bridge", "managed-inside"); it.getJSONArray("outbounds").put(overlay("vless", "bridge")) })
        reject(JSONObject(selector.toString()).also { it.getJSONArray("outbounds").put(overlay("vless", "manual")) })
        reject(setting().also { it.getJSONArray("outbounds").put(overlay(detour = "direct")) })
        reject(setting().also { it.put("dns", JSONObject().put("servers", JSONArray().put(JSONObject().put("type", "https").put("detour", "managed-inside")))) })
    }

    @Test fun fiveHundredProfilesAndUtf8BoundsRemainExplicit() {
        val fiveHundred = setting(500).toString()
        assertTrue(fiveHundred.toByteArray().size <= 262144)
        EngineConfig.validateAssigned(fiveHundred)
        reject(setting(501))
        val raw = setting().toString()
        EngineConfig.validateAssigned(raw + " ".repeat(262144 - raw.toByteArray().size))
        reject(raw + " ".repeat(262145 - raw.toByteArray().size))
        reject(raw.replace("192.0.2.7:22", "bad\ud800"))
        val oversizedRegular = setting()
        repeat(62) { oversizedRegular.getJSONArray("outbounds").put(JSONObject().put("type", "direct").put("tag", "direct-$it")) }
        EngineConfig.validate(oversizedRegular.toString())
        oversizedRegular.getJSONArray("outbounds").put(JSONObject().put("type", "direct").put("tag", "overflow"))
        reject(oversizedRegular)
    }

    @Test fun renderCopiesAndLegacyBehaviorRemainUnchanged() {
        val raw = setting().toString()
        val original = JSONObject(raw)
        val first = JSONObject(EngineConfig.render(raw, File("/synthetic/state")))
        first.getJSONObject("adaptive_routes").getJSONObject("groups").put("inside", "changed")
        val next = JSONObject(EngineConfig.render(raw, File("/synthetic/state")))
        assertEquals("managed-inside", next.getJSONObject("adaptive_routes").getJSONObject("groups").getString("inside"))
        assertEquals(raw, original.toString())
        val legacy = """{"outbounds":[{"type":"http","tag":"ordinary"}],"route":{"final":"ordinary"},"route_checks":[{"outbound":"ordinary","checks":[{"method":"tcp","target":"192.0.2.7:22"}]}]}"""
        EngineConfig.validate(legacy)
        assertFalse(JSONObject(EngineConfig.render(legacy, File("/synthetic/state"))).has("route_checks"))
        assertFalse(JSONObject(EngineConfig.render(null, File("/synthetic/state"))).has("adaptive_routes"))
        val netbird = setting().also { it.getJSONArray("outbounds").put(JSONObject().put("type", "netbird").put("tag", "overlay").put("management_url", "https://control.example.invalid")) }
        val failure = assertThrows(IllegalArgumentException::class.java) { EngineConfig.render(netbird.toString(), File("/synthetic/" + "x".repeat(524288))) }
        assertEquals("invalid_adaptive_engine_config", failure.message)
    }
}
