package io.syn443.android

import io.syn443.android.vpn.LocalOrderedDns
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** Source validation only. The names and addresses are synthetic. */
class LocalOrderedDnsTest {
    private val pool = "Выбор 🛰"
    private val home = "Lab β"
    private val paths = mapOf("direct" to "direct", pool to "selector", "tunnel" to "wireguard", "mesh" to "netbird")
        .mapValues { (tag, type) -> JSONObject().put("tag", tag).put("type", type) }

    private fun array(vararg values: String) = JSONArray(values.toList())
    private fun legacy(tag: String, address: String) = JSONObject().put("tag", tag).put("address", address)
    private fun typed(tag: String, type: String) = JSONObject().put("tag", tag).put("type", type)
    private fun rule(server: String, key: String, value: String) = JSONObject().put("server", server).put(key, array(value))
    private fun JSONObject.onWifi() = put("network_type", array("wifi")).put("wifi_ssid", array(home))
    private fun JSONObject.ipv4() = put("strategy", "ipv4_only")
    private fun JSONObject.server(i: Int) = getJSONArray("servers").getJSONObject(i)
    private fun JSONObject.rule(i: Int) = getJSONArray("rules").getJSONObject(i)

    private fun document(): JSONObject {
        val servers = JSONArray()
            .put(legacy("empty", "rcode://success"))
            .put(legacy("physical", "local").put("detour", "direct"))
            .put(legacy("boot", "https://192.0.2.53/dns-query").put("address_resolver", "physical")
                .put("detour", "direct").ipv4())
            .put(legacy("remote", "https://dns.example.invalid/dns-query").put("address_resolver", "boot")
                .put("strategy", "prefer_ipv4"))
            .put(typed("plain", "udp").put("server", "192.0.2.54").put("server_port", 53))
            .put(typed("wire", "udp").put("server", "198.51.100.53").put("server_port", 53).put("detour", "tunnel"))
            .put(typed("first", "https").put("server", "192.0.2.55").put("detour", pool))
            .put(typed("second", "https").put("server", "2001:db8::53").put("path", "/dns-query").put("detour", pool))
            .put(typed("named", "https").put("server", "resolver.example.invalid").put("server_port", 443)
                .put("path", "/resolve").put("domain_resolver", JSONObject().put("server", "boot").ipv4()).put("detour", pool))
            .put(typed("mesh-dns", "netbird").put("outbound", "mesh"))
        val rules = JSONArray()
            .put(rule("mesh-dns", "domain_suffix", "private.example.invalid"))
            .put(rule("plain", "domain", "home.example.invalid").onWifi())
            .put(rule("wire", "domain", "home.example.invalid"))
            .put(rule("plain", "domain_suffix", "area.example.invalid").onWifi().ipv4())
            .put(rule("wire", "domain_suffix", "area.example.invalid").ipv4())
            .put(rule("empty", "domain", "blocked.example.invalid").ipv4())
            .put(rule("boot", "outbound", "any").ipv4())
            .put(rule("named", "rule_set", "names").ipv4())
        return JSONObject().put("servers", servers).put("rules", rules).put("final", "remote")
            .put("reverse_mapping", true).put("independent_cache", true)
    }

    private fun validate(dns: JSONObject) = LocalOrderedDns.validate(dns, paths, setOf("names"), setOf(home, "Lab 2"))

    private fun reject(change: (JSONObject) -> Unit) {
        val dns = document()
        change(dns)
        val error = assertThrows(IllegalArgumentException::class.java) { validate(dns) }
        assertEquals("invalid_local_dns", error.message)
        assertNull(error.cause)
    }

    @Test fun validatesMixedServersAndKeepsOrderedSourceUnchanged() {
        val dns = document()
        val source = dns.toString()
        validate(dns)
        assertTrue(source == dns.toString())
        dns.rule(0).put("domain_suffix", array(".private.example.invalid"))
        dns.rule(1).put("wifi_ssid", array(home, "Lab 2"))
        dns.server(8).getJSONObject("domain_resolver").put("server", "mesh-dns")
        validate(dns)
    }

    @Test fun rejectsCoercionUnsupportedOptionsAndOversizedDocuments() {
        reject { it.put("strategy", "ipv4_only") }
        reject { it.put("reverse_mapping", "true") }
        reject { it.put("independent_cache", false) }
        reject { it.remove("reverse_mapping") }
        reject { it.put("servers", JSONArray()) }
        reject { it.put("rules", JSONArray()) }
        reject { it.server(0).put("address", "rcode://refused") }
        reject { it.server(0).put("detour", "direct") }
        reject { it.server(1).put("type", "local") }
        reject { it.server(4).put("type", "tcp") }
        reject { it.server(6).put("tls", JSONObject().put("insecure", true)) }
        reject { it.server(9).put("detour", "direct") }
        reject { dns -> repeat(55) { dns.getJSONArray("servers").put(legacy("extra" + it, "rcode://success")) } }
        reject { dns -> repeat(249) { dns.getJSONArray("rules").put(rule("plain", "domain", "name" + it + ".invalid")) } }
        reject { dns ->
            val label = "a".repeat(62) + "."
            dns.rule(0).put("domain_suffix", JSONArray(List(1500) { label + label + label + it + ".invalid" }))
        }
    }

    @Test fun requiresDistinctTagsAndRealTargetsOfTheExpectedKind() {
        reject { it.server(0).put("tag", "boot") }
        reject { it.server(0).put("tag", "Я".repeat(129)) }
        reject { it.server(0).put("tag", " ") }
        reject { it.server(0).put("tag", 1) }
        reject { it.put("final", "empty") }
        reject { it.put("final", "missing") }
        reject { it.rule(0).put("server", "mesh") }
        reject { it.server(1).put("detour", "missing") }
        reject { it.server(2).put("detour", pool) }
        reject { it.server(5).put("detour", "mesh") }
        reject { it.server(7).put("detour", "direct") }
        reject { it.server(9).put("outbound", "tunnel") }
        paths.getValue("direct").put("bind_interface", "test0")
        reject { }
    }

    @Test fun checksBootstrapBindingOrderCyclesAndResolverOptions() {
        reject { it.server(2).put("address_resolver", "missing") }
        reject { it.server(2).put("address_resolver", "empty") }
        reject { it.server(3).put("address_resolver", "plain") }
        reject { it.server(3).put("strategy", "other") }
        reject { it.server(2).put("address_resolver", "remote") }
        reject { it.server(8).remove("domain_resolver") }
        reject { it.server(8).put("domain_resolver", "boot") }
        reject { it.server(8).getJSONObject("domain_resolver").put("server", "named") }
        reject { it.server(8).getJSONObject("domain_resolver").put("disable_cache", true) }
        reject { it.server(8).getJSONObject("domain_resolver").put("strategy", 4) }
        reject { it.server(6).put("domain_resolver", JSONObject().put("server", "boot").ipv4()) }
    }

    @Test fun checksNumericAddressesPortsAndHttpsAuthorityAndPath() {
        for (port in listOf(0, -1, 65536, 53.0, "53", true)) reject { it.server(4).put("server_port", port) }
        for (value in listOf("localhost", "0.0.0.0", "127.0.0.1", "224.0.0.1", "::1", "fe80::1%test0", "300.2.3.4")) {
            reject { it.server(4).put("server", value) }
        }
        for (url in listOf("http://dns.invalid/q", "https://user@dns.invalid/q", "https://dns.invalid:0/q",
            "https://dns.invalid:/q", "https://dns.invalid:65536/q", "https://127.0.0.1/q", "https://dns.invalid/q?a",
            "https://dns.invalid/q#b", "https://dns.invalid/%2e%2e/q", "https://dns.invalid/../q")) {
            reject { it.server(3).put("address", url) }
        }
        for (path in listOf("relative", "//host.invalid/q", "/a?b", "/a#b", "/a%2fb", "/../q", "/x\\q", "/x y")) {
            reject { it.server(7).put("path", path) }
        }
        reject { it.server(8).put("server_port", "443") }
        reject { it.server(8).put("server", "https://dns.invalid/") }
    }

    @Test fun requiresExplicitArrayMatchersAndKnownRuleSets() {
        for (key in listOf("action", "type", "invert", "domain_regex", "ip_cidr", "disable_cache")) {
            reject { it.rule(0).put(key, "route") }
        }
        reject { it.rule(0).remove("domain_suffix") }
        reject { it.rule(0).put("domain", array("name.invalid")) }
        reject { it.rule(0).put("domain_suffix", "name.invalid") }
        reject { it.rule(0).put("domain_suffix", JSONArray().put(1)) }
        reject { it.rule(0).put("domain_suffix", array("name.invalid", "name.invalid")) }
        reject { it.rule(0).put("domain_suffix", array("..name.invalid")) }
        for (name in listOf(".name.invalid", "name.invalid.", "*.invalid", "a..invalid", "a_b.invalid", "192.0.2.1", "::1", "домен.invalid")) {
            reject { it.rule(2).put("domain", array(name)) }
        }
        reject { it.rule(4).put("strategy", "prefer_ipv6") }
        reject { it.rule(6).put("outbound", array("direct")) }
        reject { it.rule(6).put("outbound", array("any", "mesh")) }
        reject { it.rule(7).put("rule_set", array("names", "missing")) }
    }

    @Test fun keepsWifiExceptionsBeforeFallbackAndRequiresAnExactHomeSubset() {
        reject { it.rule(1).remove("network_type") }
        reject { it.rule(1).remove("wifi_ssid") }
        reject { it.rule(1).put("network_type", array("wifi", "cellular")) }
        reject { it.rule(1).put("wifi_ssid", array(home, "lab 2")) }
        reject { it.rule(1).put("wifi_ssid", array("x".repeat(33))) }
        reject { it.rule(6).onWifi() }
        reject { it.rule(7).onWifi() }
        reject { it.rule(2).onWifi() }
        reject { dns ->
            val wifi = dns.rule(1)
            dns.getJSONArray("rules").put(1, dns.rule(2)).put(2, wifi)
        }
    }
}
