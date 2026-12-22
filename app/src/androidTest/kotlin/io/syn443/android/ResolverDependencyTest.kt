package io.syn443.android

import io.syn443.android.vpn.EngineConfig
import java.io.File
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/** Exercise the three local config entry points without starting an engine or resolving a name. */
class ResolverDependencyTest {
    private fun dns(tag: String, address: String = "192.0.2.53") =
        JSONObject().put("type", "tcp").put("tag", tag).put("server", address).put("server_port", 53)

    private fun proxy(tag: String, address: String = "entry.example.invalid") =
        JSONObject().put("type", "http").put("tag", tag).put("server", address).put("server_port", 443)

    private fun resolver(tag: String) = JSONObject().put("server", tag)

    private fun profile(servers: List<JSONObject>, vararg outbounds: JSONObject) =
        JSONObject().put("outbounds", JSONArray(outbounds.toList()))
            .put("dns", JSONObject().put("servers", JSONArray(servers)).put("final", servers.first().getString("tag")))
            .put("route", JSONObject().put("final", outbounds.first().getString("tag")))

    private fun valid(config: JSONObject) {
        val raw = config.toString()
        EngineConfig.validate(raw)
        EngineConfig.validateAssigned(raw)
        EngineConfig.render(raw, File("/synthetic/state"))
    }

    private fun rejected(config: JSONObject, reason: String) {
        val raw = config.toString()
        fun reject(check: () -> Unit) {
            val failure = assertThrows(IllegalArgumentException::class.java) { check() }
            assertEquals(reason, failure.message)
        }
        reject { EngineConfig.validate(raw) }
        reject { EngineConfig.validateAssigned(raw) }
        reject { EngineConfig.render(raw, File("/synthetic/state")) }
    }

    private fun cycle(config: JSONObject) = rejected(config, "resolver_cycle")

    private fun meshProfile(): JSONObject {
        val entry = proxy("entry").put("type", "vless")
        val mesh = JSONObject().put("type", "netbird").put("tag", "mesh")
            .put("management_url", "https://overlay.example.invalid")
            .put("connection_mode", "vless").put("detour", "entry")
        val overlay = JSONObject().put("type", "netbird").put("tag", "overlay-dns").put("outbound", "mesh")
        return profile(listOf(overlay, dns("bootstrap")), entry, mesh)
    }

    @Test fun netBirdResolverRejectsExplicitAndInheritedBootstrapCycles() {
        for (reference in listOf("overlay-dns", resolver("overlay-dns"))) {
            val config = meshProfile()
            val entry = config.getJSONArray("outbounds").getJSONObject(0)
            entry.put("domain_resolver", reference)
            cycle(config)
            entry.remove("domain_resolver")
            config.getJSONObject("route").put("default_domain_resolver", reference)
            cycle(config)
        }
        val indirect = meshProfile()
        indirect.getJSONArray("outbounds").getJSONObject(0).put("domain_resolver", "bootstrap")
        indirect.getJSONObject("dns").getJSONArray("servers").getJSONObject(1)
            .put("server", "resolver.example.invalid").put("domain_resolver", "overlay-dns")
        cycle(indirect)
    }

    @Test fun netBirdResolverRequiresTheExactPeer() {
        val config = meshProfile()
        config.getJSONArray("outbounds").put(JSONObject().put("type", "selector").put("tag", "pool")
            .put("outbounds", JSONArray().put("mesh")))
        val server = config.getJSONObject("dns").getJSONArray("servers").getJSONObject(0)
        server.remove("outbound")
        rejected(config, "invalid_netbird_dns_outbound")
        for (target in listOf("", "absent", "entry", "pool", JSONObject.NULL, 1)) {
            server.put("outbound", target)
            rejected(config, "invalid_netbird_dns_outbound")
        }
        server.put("outbound", "mesh").put("Outbound", "entry")
        rejected(config, "ambiguous_transport_field")
        server.remove("Outbound")
        server.remove("tag")
        config.getJSONObject("dns").put("final", "bootstrap")
        server.put("outbound", "entry")
        rejected(config, "invalid_netbird_dns_outbound")
    }

    @Test fun netBirdResolverKeepsNumericIndependentAndApplicationDnsValid() {
        val config = meshProfile()
        fun validLocalMesh() {
            val raw = config.toString()
            EngineConfig.validate(raw)
            val rendered = JSONObject(EngineConfig.render(raw, File("/synthetic/state")))
            assertEquals("mesh", rendered.getJSONObject("dns").getJSONArray("servers").getJSONObject(0).getString("outbound"))
            // A local peer still lacks the managed identity required by assigned policies.
            assertThrows(IllegalArgumentException::class.java) { EngineConfig.validateAssigned(raw) }
        }
        validLocalMesh() // dns.final alone does not bind the first hop.
        val entry = config.getJSONArray("outbounds").getJSONObject(0)
        config.getJSONObject("route").put("default_domain_resolver", "overlay-dns")
        entry.put("domain_resolver", resolver("bootstrap"))
        validLocalMesh()
        entry.remove("domain_resolver")
        entry.put("server", "192.0.2.12")
        validLocalMesh()
        entry.put("domain_resolver", "overlay-dns")
        validLocalMesh()
    }

    @Test fun missingAndAmbiguousResolverBindingsDoNotFallBackToPhysicalDns() {
        val server = dns("active")
        val local = JSONObject().put("type", "local").put("tag", "physical")
        val entry = proxy("entry").put("domain_resolver", "absent")
        val implicit = profile(listOf(server), entry)
        implicit.remove("dns")
        rejected(implicit, "missing_domain_resolver")
        entry.put("domain_resolver", "physical-dns")
        valid(implicit)
        implicit.put("dns", JSONObject())
        rejected(implicit, "missing_domain_resolver")
        implicit.put("dns", JSONObject().put("servers", JSONArray()))
        rejected(implicit, "missing_domain_resolver")
        implicit.put("dns", JSONObject().put("servers", JSONObject()))
        rejected(implicit, "invalid_dns_servers")
        implicit.put("dns", JSONArray())
        rejected(implicit, "invalid_dns")
        implicit.remove("dns")
        entry.remove("domain_resolver")
        implicit.getJSONObject("route").put("default_domain_resolver", "absent")
        rejected(implicit, "missing_domain_resolver")
        implicit.getJSONObject("route").remove("default_domain_resolver")
        entry.put("server", "192.0.2.12")
        valid(implicit)

        entry.put("server", "entry.example.invalid").put("domain_resolver", "absent")
        val config = profile(listOf(server, local), entry)
        config.getJSONObject("route").put("default_domain_resolver", "physical")
        val missing = assertThrows(IllegalArgumentException::class.java) { EngineConfig.validate(config.toString()) }
        assertEquals("missing_domain_resolver", missing.message)
        entry.put("domain_resolver", "active").put("Domain_Resolver", "physical")
        assertThrows(IllegalArgumentException::class.java) { EngineConfig.validate(config.toString()) }
        entry.remove("Domain_Resolver")
        config.getJSONObject("dns").getJSONArray("servers").put(dns("active"))
        assertThrows(IllegalArgumentException::class.java) { EngineConfig.validate(config.toString()) }
    }

    @Test fun explicitResolversRejectSelfAndMutualDnsCycles() {
        val direct = JSONObject().put("type", "direct").put("tag", "local")
        val first = dns("one", "one.example.invalid")
        for (reference in listOf("one", resolver("one"))) {
            cycle(profile(listOf(first.put("domain_resolver", reference)), direct))
        }
        first.put("domain_resolver", "two")
        val second = dns("two", "two.example.invalid").put("domain_resolver", resolver("one"))
        cycle(profile(listOf(first, second), direct))
        second.put("server", "192.0.2.54")
        valid(profile(listOf(first, second), direct))
    }

    @Test fun proxyAndGroupBootstrapRejectCyclesBeforeRendering() {
        val server = dns("private").put("detour", "entry")
        val entry = proxy("entry")
        for (reference in listOf("private", resolver("private"))) {
            cycle(profile(listOf(server), entry.put("domain_resolver", reference)))
            entry.remove("domain_resolver")
            val inherited = profile(listOf(server), entry)
            inherited.getJSONObject("route").put("default_domain_resolver", reference)
            cycle(inherited)
        }

        // The first member works independently. A cycle in the other candidate must still be rejected.
        val independent = proxy("numeric", "192.0.2.10")
        val next = dns("bootstrap", "bootstrap.example.invalid").put("domain_resolver", "private")
        entry.put("domain_resolver", resolver("bootstrap"))
        server.put("detour", "pool")
        for (kind in listOf("selector", "urltest")) {
            val group = JSONObject().put("tag", "pool").put("type", kind)
                .put("outbounds", JSONArray().put("numeric").put("entry"))
            cycle(profile(listOf(server, next), group, independent, entry))
            valid(profile(listOf(server, dns("bootstrap")), group, independent, entry))
        }
    }

    @Test fun independentAndNumericBootstrapKeepSeparateTagSpaces() {
        val server = dns("shared").put("detour", "shared")
        val physical = JSONObject().put("type", "local").put("tag", "physical")
        val entry = proxy("shared").put("domain_resolver", resolver("physical"))
        val config = profile(listOf(server, physical), entry)
        config.getJSONObject("route").put("default_domain_resolver", "shared")
        valid(config)
        entry.remove("domain_resolver")
        cycle(config)
        for (address in listOf("192.0.2.12", "2001:db8::12")) {
            entry.put("server", address).put("domain_resolver", "shared")
            valid(config)
        }
    }

    @Test fun remoteDetoursAndDnsFinalDoNotImplyLocalResolution() {
        val server = dns("private").put("detour", "exit")
        val exit = proxy("exit")
        val unbound = profile(listOf(server), exit)
        // dns.final routes application queries. It alone is not an explicit bootstrap binding.
        valid(unbound)
        val entry = proxy("entry", "192.0.2.10")
        exit.put("detour", "entry")
        val remote = profile(listOf(server), exit, entry)
        remote.getJSONObject("route").put("default_domain_resolver", "private")
        valid(remote)
        // The first hop still needs local resolution when it ceases to be numeric.
        entry.put("server", "first.example.invalid")
        cycle(remote)
    }
}
