package io.syn443.android

import io.syn443.android.vpn.EngineConfig
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class TransportPathsTest {
    private fun hop(tag: String, type: String, via: String = "") =
        JSONObject().put("type", type).put("tag", tag).also {
            if (via.isNotEmpty()) it.put("detour", via)
            if (type == "ssh") it.put("host_key", "ssh-ed25519 fixture")
        }

    private fun group(tag: String, vararg members: String) =
        hop(tag, "selector").put("outbounds", JSONArray(members.toList()))

    private fun config(vararg nodes: JSONObject) = JSONObject().put("outbounds", JSONArray(nodes.toList()))

    private fun valid(root: JSONObject) = EngineConfig.validate(root.toString())

    private fun denied(root: JSONObject, reason: String) {
        val failure = runCatching { valid(root) }.exceptionOrNull()
        assertTrue(failure is IllegalArgumentException)
        assertEquals(reason, failure?.message)
    }

    @Test fun allBranchesRespectFourHopLimitIncludingSharedSuffixes() {
        val pool = group("group", "one", "three")
        val exit = hop("four", "vless", "group")
        val root = config(hop("one", "http"), hop("two", "socks", "one"), hop("three", "ssh", "two"), pool, exit)
        valid(root)
        root.getJSONArray("outbounds").put(hop("five", "http", "four"))
        denied(root, "transport_hop_limit")
        pool.put("outbounds", JSONArray().put("one").put("four"))
        denied(root, "transport_cycle")
        pool.put("outbounds", JSONArray().put("absent"))
        denied(root, "missing_transport")
        exit.put("Detour", "one")
        pool.put("outbounds", JSONArray().put("one"))
        denied(root, "ambiguous_transport_field")
    }

    @Test fun dnsAndPayloadUseCarrierCapabilitiesWithoutDirectFallback() {
        val entry = hop("entry", "http")
        val exit = hop("exit", "vless", "entry").put("transport", JSONObject().put("type", "xhttp"))
        val resolver = JSONObject().put("detour", "exit").put("server", "2001:db8::1")
        val root = config(entry, exit).put("dns", JSONObject().put("servers", JSONArray().put(resolver)))
        for (kind in listOf("udp", "quic", "h3", "tcp", "https", "tls")) {
            resolver.put("type", kind).put("detour", "exit")
            valid(root)
            resolver.put("detour", "entry")
            if (kind in setOf("udp", "quic", "h3")) denied(root, "dns_udp_unavailable") else valid(root)
        }
        resolver.put("detour", "exit")
        exit.put("tls", JSONObject().put("enabled", true).put("alpn", JSONArray().put("h3")))
        denied(root, "vless_carrier_unavailable")
        entry.put("type", "socks").put("version", "5")
        valid(root)
        entry.put("version", "4a")
        denied(root, "vless_carrier_unavailable")
        exit.remove("tls")
        resolver.put("detour", "entry")
        denied(root, "dns_ipv6_unavailable")
    }

    @Test fun relayAndPhysicalUnderlayAreNotInterchangeable() {
        val mesh = hop("mesh", "netbird").put("management_url", "https://control.example.invalid")
        val pool = group("pool", "first", "second").put("type", "urltest")
        val second = hop("second", "vless")
        val root = config(mesh, group("nested", "pool"), pool, hop("first", "vless"), second)
        valid(root)
        for (value in listOf(2, 8, 30)) valid(root.also { mesh.put("direct_ice_timeout_seconds", value) })
        for (value in listOf(0, 1, 31, 8.5, "8")) {
            mesh.put("direct_ice_timeout_seconds", value)
            denied(root, "invalid_direct_ice_timeout")
        }
        mesh.remove("direct_ice_timeout_seconds")
        mesh.put("connection_mode", "vless")
        denied(root, "unsafe_overlay_path")
        mesh.put("detour", "nested")
        valid(root)
        second.put("network", "udp")
        denied(root, "unsafe_overlay_path")
        second.remove("network")
        second.put("type", "direct")
        denied(root, "unsafe_overlay_path")
        mesh.put("connection_mode", "direct")
        denied(root, "unsafe_overlay_path")
    }

    @Test fun explicitRoutesBlockUnsupportedPacketsAndLocalKeyFiles() {
        val ssh = hop("endpoint", "ssh")
        val rule = JSONObject().put("outbound", "pool").put("network", "tcp")
        val root = config(group("pool", "endpoint", "ok"), ssh, hop("ok", "vless"))
            .put("route", JSONObject().put("rules", JSONArray().put(rule)))
        valid(root)
        rule.put("network", JSONArray().put("tcp").put("udp"))
        denied(root, "route_udp_unavailable")
        rule.put("network", "tcp")
        ssh.put("private_key_path", "/synthetic/unavailable")
        denied(root, "ssh_inline_key_required")
        ssh.remove("private_key_path")
        ssh.put("type", "socks").put("version", "4")
        rule.put("ip_version", 6)
        denied(root, "route_ipv6_unavailable")
        ssh.put("version", "5")
        valid(root)
        ssh.put("network", "udp")
        denied(root, "route_tcp_unavailable")
    }
}
