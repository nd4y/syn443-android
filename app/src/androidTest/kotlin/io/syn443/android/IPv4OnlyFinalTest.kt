package io.syn443.android

import io.syn443.android.vpn.EngineConfig
import io.syn443.policy.Canonical
import java.io.File
import java.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class IPv4OnlyFinalTest {
    private fun socks(tag: String, version: String) = JSONObject()
        .put("type", "socks").put("tag", tag).put("version", version)
        .put("server", "192.0.2.1").put("server_port", 1080)

    private fun group(tag: String, vararg members: String) = JSONObject()
        .put("type", "selector").put("tag", tag).put("outbounds", JSONArray(members.toList()))

    private fun render(config: JSONObject): JSONObject =
        JSONObject(EngineConfig.render(config.toString(), File("/synthetic/state")))

    private fun rules(config: JSONObject): JSONArray =
        render(config).getJSONObject("route").getJSONArray("rules")

    private fun assertGuard(rule: JSONObject) {
        assertEquals(3, rule.length())
        assertEquals("reject", rule.getString("action"))
        assertEquals("drop", rule.getString("method"))
        val cidrs = rule.getJSONArray("ip_cidr")
        assertEquals(1, cidrs.length())
        assertEquals("::/0", cidrs.getString(0))
    }

    @Test fun renderGuardsOnlyUnsupportedDefaultAfterOrderedRules() {
        val nodes = JSONArray().put(socks("first", "4a")).put(socks("dual", "5"))
            .put(JSONObject().put("type", "netbird").put("tag", "mesh")
                .put("management_url", "https://overlay.example.invalid"))
            .put(group("legacy", "first", "mesh"))
            .put(JSONObject().put("type", "direct").put("tag", "alias").put("detour", "legacy"))
        val config = JSONObject().put("outbounds", nodes)
        // A local overlay without a managed identity must stay local.
        assertThrows(IllegalArgumentException::class.java) { EngineConfig.validateAssigned(config.toString()) }
        val implicit = render(config)
        assertEquals("physical-dns", implicit.getJSONObject("dns").getString("final"))
        assertGuard(implicit.getJSONObject("route").getJSONArray("rules").getJSONObject(1))
        val ordered = JSONArray()
            .put(JSONObject("""{"action":"route","outbound":"dual","ip_cidr":["2001:db8::/32"]}"""))
            .put(JSONObject("""{"action":"reject","method":"drop","ip_cidr":["::/0"],"port":[443]}"""))
            .put(JSONObject("""{"action":"reject","method":"drop","network":["udp"]}"""))
        val route = JSONObject().put("rules", ordered)
        config.put("route", route)
        for (tag in listOf("", "first", "mesh", "legacy", "alias")) {
            route.put("final", tag)
            val rendered = rules(config)
            assertEquals(5, rendered.length())
            assertEquals("hijack-dns", rendered.getJSONObject(0).getString("action"))
            for (i in 0 until ordered.length()) {
                assertEquals(ordered.getJSONObject(i).toString(), rendered.getJSONObject(i + 1).toString())
            }
            assertGuard(rendered.getJSONObject(4))
        }
    }

    @Test fun renderKeepsDualStackAndDeclaredGuardsUnchanged() {
        val nodes = JSONArray().put(socks("legacy", "4")).put(socks("dual", "5"))
            .put(socks("chained", "5").put("detour", "legacy"))
            .put(group("mixed", "legacy", "dual")).put(group("nested", "mixed", "legacy"))
        for (tag in listOf("a", "b")) {
            nodes.put(JSONObject().put("type", "vless").put("tag", tag).put("server", "$tag.example.invalid")
                .put("server_port", 443).put("uuid", "00000000-0000-4000-8000-000000000001"))
        }
        nodes.put(group("pool", "a", "b").put("type", "urltest").put("url", "https://probe.example.invalid/"))
        val route = JSONObject()
        val dns = JSONObject("""{"servers":[{"type":"local","tag":"system"}],"final":"system"}""")
        val config = JSONObject().put("outbounds", nodes).put("route", route).put("dns", dns)
        for (tag in listOf("dual", "chained", "mixed", "nested", "pool")) {
            route.put("final", tag)
            val rendered = render(config)
            assertEquals(dns.toString(), rendered.getJSONObject("dns").toString())
            val emitted = rendered.getJSONObject("route").getJSONArray("rules")
            assertEquals(1, emitted.length())
            assertEquals("hijack-dns", emitted.getJSONObject(0).getString("action"))
        }
        route.put("final", "legacy")
        for (guard in listOf("""{"ip_cidr":["::/0"]}""", """{"ip_cidr":"::/0"}""", """{"ip_version":6}""")) {
            val declared = JSONObject(guard).put("action", "reject").put("method", "drop")
            route.put("rules", JSONArray().put(declared))
            val emitted = rules(config)
            assertEquals(2, emitted.length())
            assertEquals(declared.toString(), emitted.getJSONObject(1).toString())
        }
    }

    @Test fun renderGuardsAdaptiveExitWithoutChangingSignedWire() {
        fun encoded(text: String) = Base64.getUrlEncoder().withoutPadding().encodeToString(text.toByteArray())
        val graph = """{"edges":[],"groups":[{"features":["TCP","IPV4"],"id":"inside","intent":"INTERNAL","templates":["one"]}],"hops":[{"entryModes":["WIFI"],"exitClass":"INTERNAL","features":["TCP","IPV4"],"id":"entry"}],"schemaVersion":1,"templates":[{"id":"one","slots":[["entry"]]}]}"""
        val wire = JSONObject().put("schemaVersion", 1).put("graphB64", encoded(graph))
            .put("groups", JSONObject().put("inside", "managed-inside"))
        val portable = JSONArray()
        repeat(128) { portable.put(JSONObject().put("port", JSONArray().put(3000 + it))
            .put("action", "reject").put("method", "drop")) }
        portable.put(JSONObject("""{"action":"reject","method":"drop","network":["udp"]}"""))
        val config = JSONObject("""{
            "outbounds":[{"type":"syn443-adaptive","tag":"managed-inside","group":"inside"}],
            "route_checks":[{"outbound":"managed-inside","required":true,"checks":[{"method":"tcp","target":"192.0.2.7:22"}]}]
        }""").put("route", JSONObject().put("final", "managed-inside").put("rules", portable))
            .put("adaptive_routes", wire)
        for (version in listOf("4a", "5")) {
            val catalogue = """{"entry":{"server":"192.0.2.1","server_port":1080,"tag":"entry","type":"socks","version":"$version"}}"""
            wire.put("catalogueB64", encoded(catalogue))
            val raw = config.toString()
            Canonical.parseEngine(raw)
            EngineConfig.validateAssigned(raw)
            val rendered = render(config)
            val emitted = rendered.getJSONObject("route").getJSONArray("rules")
            assertEquals(if (version == "4a") 131 else 130, emitted.length())
            assertEquals(portable.getJSONObject(128).toString(), emitted.getJSONObject(129).toString())
            if (version == "4a") assertGuard(emitted.getJSONObject(130))
            assertEquals(wire.toString(), rendered.getJSONObject("adaptive_routes").toString())
            assertEquals(raw, config.toString())
        }
        portable.put(JSONObject("""{"action":"reject","method":"drop","ip_cidr":["::/0"]}"""))
        assertThrows(IllegalArgumentException::class.java) { Canonical.parseEngine(config.toString()) }
    }
}
