package io.syn443.android

import io.syn443.android.vpn.EngineConfig
import io.syn443.android.vpn.TransportPaths
import java.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** Transport preflight only. No listener, DNS lookup, tunnel or device credentials. */
class LocalWireGuardTest {
    private val tunnel = "Локальный канал 🛰"
    private val pool = "Пул ⚡"
    private fun key(seed: Int) = Base64.getEncoder().encodeToString(ByteArray(32) { (it + seed).toByte() })
    private fun array(vararg values: String) = JSONArray(values.toList())
    private fun node(type: String, tag: String) = JSONObject().put("type", type).put("tag", tag)
    private fun resolver(tag: String) = JSONObject().put("server", tag).put("strategy", "prefer_ipv4")

    private fun document(): JSONObject {
        val outbounds = JSONArray().put(node("direct", "direct"))
        for (i in 1..7) {
            outbounds.put(node("vless", "hop" + i).put("server", "192.0.2." + i).put("server_port", 443)
                .put("uuid", java.util.UUID(1L, i.toLong()).toString()).put("packet_encoding", "")
                .put("tls", JSONObject().put("enabled", true).put("server_name", "proxy.example.invalid"))
                .put("transport", JSONObject().put("type", "xhttp").put("path", "/example")
                    .put("mode", if (i % 2 == 0) "stream-one" else "packet-up")))
        }
        outbounds.put(node("urltest", pool).put("outbounds", JSONArray((1..6).map { "hop" + it }))
            .put("url", "https://probe.example.invalid/ok").put("udp_url", "udp://192.0.2.53:53?name=probe.example.invalid")
            .put("interval", "1m").put("idle_timeout", "10m").put("tolerance", 50))
        outbounds.put(node("selector", "choice").put("outbounds", array(pool, "hop7")).put("default", pool))
        outbounds.put(node("netbird", "mesh").put("connection_mode", "vless").put("detour", pool))
        val peer = JSONObject().put("address", "peer.example.invalid").put("port", 51820)
            .put("public_key", key(2)).put("pre_shared_key", key(3)).put("persistent_keepalive_interval", 25)
            .put("allowed_ips", array("0.0.0.0/0", "::/0"))
        val endpoint = node("wireguard", tunnel).put("address", array("192.0.2.100/24")).put("mtu", 1420)
            .put("private_key", key(1)).put("peers", JSONArray().put(peer)).put("detour", pool)
            .put("domain_resolver", resolver("names"))
        val servers = JSONArray()
            .put(JSONObject().put("tag", "physical").put("address", "local").put("detour", "direct"))
            .put(JSONObject().put("tag", "empty").put("address", "rcode://success"))
            .put(JSONObject().put("tag", "boot").put("address", "https://boot.example.invalid/dns-query")
                .put("address_resolver", "physical").put("detour", "direct"))
            .put(node("https", "names").put("server", "dns.example.invalid")
                .put("domain_resolver", resolver("boot")).put("detour", "choice"))
            .put(node("udp", "private").put("server", "198.51.100.53").put("detour", tunnel))
            .put(node("netbird", "mesh-dns").put("outbound", "mesh"))
        val rules = JSONArray().put(JSONObject().put("action", "route").put("network", "udp").put("outbound", tunnel))
        return JSONObject().put("outbounds", outbounds).put("endpoints", JSONArray().put(endpoint))
            .put("route", JSONObject().put("final", "choice").put("rules", rules))
            .put("dns", JSONObject().put("servers", servers).put("final", "private"))
    }

    private fun JSONObject.endpoint() = getJSONArray("endpoints").getJSONObject(0)
    private fun JSONObject.peer() = endpoint().getJSONArray("peers").getJSONObject(0)
    private fun JSONArray.tagged(tag: String) = (0 until length()).map { getJSONObject(it) }.single { it.getString("tag") == tag }
    private fun JSONObject.server(tag: String) = getJSONObject("dns").getJSONArray("servers").tagged(tag)
    private fun JSONObject.hop(tag: String) = getJSONArray("outbounds").tagged(tag)
    private fun checkGraph(root: JSONObject) = TransportPaths.validateLocalRoutes(root)
    private fun reject(reason: String, change: (JSONObject) -> Unit) {
        val config = document()
        change(config)
        val failure = assertThrows(IllegalArgumentException::class.java) { checkGraph(config) }
        assertEquals(reason, failure.message)
    }

    @Test fun reviewedEndpointDoesNotBecomeAnOrdinaryOrAssignedOutbound() {
        val config = document()
        val raw = config.toString()
        val paths = checkGraph(config)
        assertTrue(tunnel in paths.tcpTags && tunnel in paths.onlyIPv4Tags)
        assertFalse(tunnel in paths.ipv6Tags || tunnel in paths.overlayTags)
        assertEquals(setOf("mesh"), paths.overlayTags)
        assertTrue(raw == config.toString())
        assertThrows(IllegalArgumentException::class.java) { EngineConfig.validate(raw) }
        assertThrows(IllegalArgumentException::class.java) { EngineConfig.validateAssigned(raw) }
        val mesh = config.hop("mesh")
        mesh.remove("detour")
        mesh.put("connection_mode", "direct")
        checkGraph(config)
        config.server("private").put("detour", "choice")
        config.getJSONObject("route").getJSONArray("rules").getJSONObject(0).put("outbound", pool)
        config.put("endpoints", JSONArray())
        checkGraph(config)
        config.remove("endpoints")
        checkGraph(config)
    }

    @Test fun addressesAndAllowedNetworksBothConstrainWireGuardFamilies() {
        reject("dns_ipv6_unavailable") { it.server("private").put("server", "2001:db8::53") }
        reject("route_ipv6_unavailable") {
            it.getJSONObject("route").getJSONArray("rules").getJSONObject(0).put("ip_version", 6)
        }
        val config = document()
        config.endpoint().put("address", array("192.0.2.100/32", "2001:db8::1/128")).put("mtu", 1280)
        config.peer().remove("pre_shared_key")
        config.peer().put("port", 65535).put("persistent_keepalive_interval", 0)
        config.server("private").put("server", "2001:db8::53")
        assertTrue(tunnel in checkGraph(config).ipv6Tags)
        config.server("private").put("server", "198.51.100.53")
        config.peer().put("allowed_ips", array("198.51.100.0/24"))
        assertTrue(tunnel in checkGraph(config).onlyIPv4Tags)
    }

    @Test fun directNumericDnsMustMatchOneWireGuardPeer() {
        reject("dns_wireguard_unavailable") { it.peer().put("allowed_ips", array("192.0.2.0/24", "::/0")) }
        val config = document()
        config.endpoint().put("address", array("192.0.2.100/32", "2001:db8::1/128"))
        config.peer().put("allowed_ips", array("192.0.2.0/24"))
        config.endpoint().getJSONArray("peers").put(JSONObject().put("address", "192.0.2.10")
            .put("port", 51820).put("public_key", key(4))
            .put("allowed_ips", array("198.51.100.52/31", "2001:db8::52/127")))
        val server = config.server("private")
        for (host in listOf("198.51.100.53", "2001:db8::53")) {
            server.put("server", host)
            checkGraph(config)
        }
        for (host in listOf("198.51.100.54", "2001:db8::54")) {
            server.put("server", host)
            assertEquals("dns_wireguard_unavailable", assertThrows(IllegalArgumentException::class.java) {
                checkGraph(config)
            }.message)
        }
        server.remove("server")
        server.remove("type")
        for (address in listOf("198.51.100.54", "198.51.100.54:53", "[2001:db8::54]:53")) {
            server.put("address", address)
            assertEquals("dns_wireguard_unavailable", assertThrows(IllegalArgumentException::class.java) {
                checkGraph(config)
            }.message)
        }
        server.put("address", "198.51.100.53:53")
        checkGraph(config)
        server.put("address", "https://private.example.invalid/dns-query").put("address_resolver", "physical")
        checkGraph(config)
        // The peer only needs a route to the proxy. The proxy dials the DNS server.
        config.peer().put("address", "192.0.2.11")
        config.hop("hop7").put("detour", tunnel)
        server.remove("address_resolver")
        server.put("address", "198.51.100.54:53").put("detour", "hop7")
        checkGraph(config)
    }

    @Test fun endpointAndPeerAllowOnlyBoundedUserspaceOptions() {
        for ((key, value) in listOf(
            "type" to "vless", "system" to false, "listen_port" to 0, "name" to "extra",
            "Private_Key" to key(1), "private_key" to key(1).dropLast(1), "tag" to " ",
            "domain_resolver" to resolver("boot").put("extra", false), "domain_resolver" to "names",
            "domain_resolver" to resolver("boot").put("strategy", "unknown"), "mtu" to 575, "mtu" to 1420.0,
            "address" to "192.0.2.100/32", "address" to array("192.0.2.100/33"), "address" to array("::ffff:192.0.2.100/128"),
            "address" to array("2001:db8::1/128"), "peers" to JSONArray(), "peers" to JSONObject.NULL,
        )) reject("invalid_local_wireguard") { it.endpoint().put(key, value) }
        for ((key, value) in listOf(
            "reserved" to JSONArray(), "public_key" to Base64.getEncoder().encodeToString(ByteArray(32)),
            "pre_shared_key" to "bad", "persistent_keepalive_interval" to -1, "persistent_keepalive_interval" to "25",
            "port" to 0, "port" to 65536, "port" to "443", "address" to "https://peer.example.invalid",
            "address" to "999.999.999.999", "allowed_ips" to array("192.0.2.1/24"),
            "allowed_ips" to array("::/0"), "allowed_ips" to array("0.0.0.0/0", "0.0.0.0/0"),
        )) reject("invalid_local_wireguard") { it.peer().put(key, value) }
        reject("invalid_local_wireguard") { it.endpoint().remove("domain_resolver") }
        reject("invalid_local_wireguard") { it.getJSONArray("endpoints").put(it.endpoint()) }
        reject("invalid_local_wireguard") { it.endpoint().getJSONArray("peers").put(it.peer()) }
        reject("duplicate_transport") { it.endpoint().put("tag", "hop1") }
        reject("invalid_local_transport") { it.getJSONArray("outbounds").put(it.endpoint()) }
    }

    @Test fun wireGuardUsesEveryUdpCarrierAndSharesTheHopAndCycleBudget() {
        reject("wireguard_udp_unavailable") { it.hop("hop6").put("network", "tcp") }
        reject("unsafe_wireguard_path") {
            it.hop("mesh").put("connection_mode", "direct").remove("detour")
            it.hop(pool).getJSONArray("outbounds").put("direct")
        }
        for (detour in listOf("direct", "choice", "hop1", "mesh")) {
            reject("unsafe_wireguard_path") { it.endpoint().put("detour", detour) }
        }
        reject("missing_transport") { it.endpoint().put("detour", "absent") }
        reject("transport_cycle") { it.hop(pool).getJSONArray("outbounds").put(tunnel) }
        reject("transport_cycle") { it.hop("hop6").put("detour", tunnel) }
        val config = document()
        config.hop("hop1").put("detour", "hop2")
        config.hop("hop2").put("detour", "hop3")
        checkGraph(config)
        config.hop("hop3").put("detour", "hop4")
        assertEquals("transport_hop_limit", assertThrows(IllegalArgumentException::class.java) { checkGraph(config) }.message)
    }

    @Test fun namedAndLiteralPeersDistinguishDnsReferencesFromLookups() {
        reject("resolver_cycle") { it.endpoint().put("domain_resolver", resolver("private")) }
        reject("resolver_cycle") { it.server("names").put("domain_resolver", resolver("private")) }
        reject("resolver_cycle") { it.server("boot").put("address_resolver", "private") }
        reject("resolver_cycle") { it.hop("choice").getJSONArray("outbounds").put(tunnel) }
        reject("resolver_cycle") {
            it.hop("hop7").put("server", "hop.example.invalid").put("domain_resolver", resolver("private"))
        }
        reject("resolver_cycle") {
            it.hop("hop6").put("server", "hop.example.invalid").put("domain_resolver", resolver("mesh-dns"))
        }
        val config = document()
        config.getJSONObject("route").put("default_domain_resolver", resolver("private"))
        checkGraph(config)
        config.endpoint().put("domain_resolver", resolver("private"))
        config.peer().put("address", "192.0.2.12")
        checkGraph(config)
        config.endpoint().remove("domain_resolver")
        checkGraph(config)
        config.endpoint().put("domain_resolver", resolver("names"))
        config.peer().put("address", "peer.example.invalid")
        config.server("names").put("server", "192.0.2.53").put("domain_resolver", resolver("private"))
        checkGraph(config)
        config.server("names").put("server", "dns.example.invalid").put("domain_resolver", resolver("boot"))
        config.server("boot").put("address", "https://192.0.2.53/dns-query").put("address_resolver", "private")
        checkGraph(config)
    }

    @Test fun detouredVlessResolvesItsNameLocallyOnlyWithAnExplicitBinding() {
        val config = document()
        val first = config.hop("hop7").put("server", "ws.example.invalid").put("detour", pool)
            .put("transport", JSONObject().put("type", "ws").put("path", "/fixture")
                .put("headers", JSONObject().put("Host", "ws.example.invalid")))
        config.getJSONObject("route").put("default_domain_resolver", resolver("private"))
        checkGraph(config)
        first.put("domain_resolver", resolver("physical"))
        checkGraph(config)
        // The resolver behind the tunnel uses a selector that includes this
        // VLESS. The cycle exists even if the default selector choice is safe.
        first.put("domain_resolver", resolver("private"))
        assertEquals("resolver_cycle", assertThrows(IllegalArgumentException::class.java) { checkGraph(config) }.message)
        first.put("server", "192.0.2.7")
        checkGraph(config)
    }

    @Test fun localDnsChecksReferencesAndRealTransportsInBothFormats() {
        reject("missing_domain_resolver") { it.endpoint().put("domain_resolver", resolver("absent")) }
        reject("missing_domain_resolver") { it.server("boot").put("address_resolver", "absent") }
        reject("missing_domain_resolver") { it.getJSONObject("dns").put("final", "absent") }
        reject("missing_domain_resolver") {
            it.getJSONObject("dns").put("rules", JSONArray().put(JSONObject().put("server", "absent")))
        }
        reject("missing_transport") { it.getJSONObject("route").put("final", "absent") }
        reject("missing_transport") {
            it.getJSONObject("route").put("rule_set", JSONArray().put(JSONObject().put("download_detour", "absent")))
        }
        reject("rule_set_ipv6_unavailable") {
            val download = JSONObject().put("url", "https://[2001:db8::1]/example.srs").put("download_detour", tunnel)
            it.getJSONObject("route").put("rule_set", JSONArray().put(download))
        }
        reject("invalid_netbird_dns_outbound") { it.server("mesh-dns").put("outbound", "choice") }
        reject("invalid_local_dns_transport") { it.server("empty").put("detour", "direct") }
        reject("invalid_local_dns_transport") { it.server("physical").put("detour", "choice") }
        reject("invalid_local_dns_transport") { it.server("boot").put("domain_resolver", resolver("physical")) }
        reject("dns_tcp_unavailable") { it.hop("hop7").put("network", "udp") }
        reject("dns_udp_unavailable") {
            it.server("boot").put("address", "192.0.2.53:53").put("detour", "hop7")
            it.hop("hop7").put("network", "tcp")
        }
        val config = document()
        config.server("boot").put("address", "192.0.2.53")
        config.server("boot").remove("address_resolver")
        checkGraph(config)
    }

    @Test fun legacyDnsUsesFirstOutboundAndRequiresAnEarlierBootstrapTransport() {
        val config = document()
        val route = config.getJSONObject("route")
        route.remove("final")
        val servers = config.getJSONObject("dns").getJSONArray("servers")
        val legacy = JSONObject().put("tag", "legacy-default").put("address", "https://default.example.invalid/dns-query")
            .put("address_resolver", "physical")
        servers.put(legacy)
        config.endpoint().put("domain_resolver", resolver("legacy-default"))
        checkGraph(config)
        // The default is now a selector whose unselected alternative needs the
        // tunnel. The same legacy HTTPS resolver cannot bootstrap that tunnel.
        val before = config.getJSONArray("outbounds")
        val first = node("selector", "preferred").put("outbounds", array("direct", tunnel)).put("default", "direct")
        val reordered = JSONArray().put(first)
        for (index in 0 until before.length()) reordered.put(before.getJSONObject(index))
        config.put("outbounds", reordered)
        assertEquals("resolver_cycle", assertThrows(IllegalArgumentException::class.java) { checkGraph(config) }.message)
        route.put("final", "direct")
        checkGraph(config)
        route.remove("final")
        legacy.put("detour", "direct")
        checkGraph(config)

        reject("missing_domain_resolver") {
            it.server("boot").remove("detour")
            it.server("boot").put("address_resolver", "names")
            it.server("names").put("domain_resolver", resolver("physical"))
        }
        reject("missing_domain_resolver") {
            it.server("boot").remove("detour")
            it.server("boot").remove("address_resolver")
        }
        reject("resolver_cycle") {
            it.server("names").put("server", "192.0.2.53").put("domain_resolver", resolver("names"))
        }
    }

    @Test fun legacySuccessIsAnAnswerOnlyAndCannotOwnAnOutboundOrResolver() {
        val config = document()
        config.getJSONObject("dns").put("rules", JSONArray().put(JSONObject()
            .put("domain", "empty.example.invalid").put("action", "route").put("server", "empty")))
        checkGraph(config)
        reject("missing_domain_resolver") { it.getJSONObject("dns").put("final", "empty") }
        reject("missing_domain_resolver") { it.endpoint().put("domain_resolver", resolver("empty")) }
        reject("missing_domain_resolver") { it.server("boot").put("address_resolver", "empty") }
        reject("missing_domain_resolver") { it.server("names").put("domain_resolver", resolver("empty")) }
    }
}
