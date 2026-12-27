package io.syn443.android

import io.syn443.android.vpn.LocalRouteExplanation
import io.syn443.android.vpn.LocalRouteQuery
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

/** Synthetic fragments of an already accepted local document. No network or package manager. */
class LocalRouteExplanationTest {
    private fun array(vararg items: Any) = JSONArray(items.toList())
    private fun item(type: String, tag: String) = JSONObject().put("type", type).put("tag", tag)
    private fun domain(name: String = "hidden.invalid") = JSONObject().put("domain", array(name))
    private fun plan(vararg rules: JSONObject) = JSONObject()
        .put("local_routes", JSONObject().put("tun", item("tun", "input-secret"))
            .put("applications", JSONArray()).put("home_mode", "ssid"))
        .put("outbounds", array(item("selector", "private pool 🌐"), item("direct", "private-direct"),
            item("vless", "private-exit").put("detour", "private-direct")))
        .put("endpoints", array(item("wireguard", "private-tunnel")))
        .put("route", JSONObject().put("rules", JSONArray(rules.toList())))
        .put("dns", JSONObject().put("servers", array(item("udp", "private-udp"), item("https", "private-https"),
            item("netbird", "private-mesh"), JSONObject().put("address", "rcode://success").put("tag", "private-empty")))
            .put("rules", JSONArray()).put("final", "private-udp"))

    private fun describe(config: JSONObject, query: JSONObject = JSONObject().put("domain", "hidden.invalid"),
                         uid: ((String) -> Int?)? = null): String {
        val answer = LocalRouteExplanation.describe(config.toString(), LocalRouteQuery.parse(query.toString()), uid) {
            fail("An imported tag escaped into the ordinary measurement path")
        }
        for (marker in listOf("private", "hidden", "input-secret", "example.", "192.0.2.", "12001", "🌐"))
            assertFalse(answer.contains(marker))
        return answer
    }

    @Test fun skipsSniffAndUsesFirstOutboundWhenFinalIsImplicit() {
        val rules = plan(JSONObject().put("action", "sniff").put("inbound", array("input-secret")),
            JSONObject().put("protocol", array("netbird")).put("network_type", array("wifi")).put("outbound", "private-direct"),
            domain("else.invalid").put("outbound", "private-direct"))
        assertTrue(describe(rules).contains("По умолчанию · выход №1 · группа с ручным выбором"))
        rules.getJSONObject("route").put("final", "private-tunnel")
        assertTrue(describe(rules).contains("По умолчанию · WireGuard"))
        rules.getJSONObject("route").getJSONArray("rules").put(domain().put("outbound", "private-exit"))
        assertTrue(describe(rules).contains("Правило №4 · выход №2 · напрямую → выход №3 · VLESS"))
    }

    @Test fun explainsDnsInterceptionWithoutGuessingSniffedProtocol() {
        val rules = plan(JSONObject().put("action", "sniff").put("inbound", array("input-secret")),
            JSONObject().put("action", "hijack-dns").put("port", array(53)),
            JSONObject().put("action", "hijack-dns").put("protocol", array("dns")),
            domain().put("outbound", "private-direct"))
        val query = JSONObject().put("domain", "hidden.invalid").put("dnsType", "AAAA")
        assertTrue(describe(rules, query).contains("правило №2 требует порт назначения"))
        val ordinary = describe(rules, query.put("port", "443"))
        assertTrue(ordinary.contains("правило №3 требует распознанный протокол"))
        assertTrue(ordinary.contains("Если DNS ещё не перехвачен, правило №4"))
        val intercepted = describe(rules, query.put("port", "53"))
        assertTrue(intercepted.startsWith("Маршрут: Правило №2 · перехват DNS\n"))
        assertFalse(intercepted.contains("выход №"))
        val ordered = rules.getJSONObject("route").getJSONArray("rules")
        val reversed = plan(ordered.getJSONObject(0), ordered.getJSONObject(2), ordered.getJSONObject(1))
        assertTrue(describe(reversed, query).contains("Если DNS ещё не перехвачен, правило №3 · перехват DNS"))
    }

    @Test fun bindsApplicationsByCurrentUidIncludingSharedPackages() {
        val config = plan(JSONObject().put("user_id", array(12001)).put("outbound", "private-direct"))
        config.getJSONObject("local_routes").getJSONArray("applications")
            .put(JSONObject().put("index", 0).put("packages", array("example.owner", "example.missing")))
        val uids = mapOf("example.owner" to 23001, "example.shared" to 23001, "example.old" to 12001)
        val query = JSONObject().put("application", "example.shared")
        assertTrue(describe(config, query, uids::get).contains("Правило №1 · выход №2"))
        assertTrue(describe(config, query.put("application", "example.old"), uids::get).contains("По умолчанию · выход №1"))
        assertTrue(describe(config, query.put("application", "example.missing"), uids::get).contains("текущий UID"))
        assertTrue(describe(config, uid = uids::get).contains("Укажите пакет приложения"))
        assertTrue(describe(config, query) { null }.contains("По умолчанию · выход №1"))
    }

    @Test fun keepsUnobservedHomeAndSourceConditionsIndeterminate() {
        fun home() = domain().put("wifi_ssid", array("private-home")).put("network_type", array("wifi"))
        val config = plan(home().put("outbound", "private-direct"), domain().put("outbound", "private-exit"))
        config.getJSONObject("dns").put("rules", array(home().put("server", "private-udp")))
        assertTrue(describe(config).lines().all { "имя Wi-Fi" in it && "По умолчанию" !in it })
        config.getJSONObject("local_routes").put("home_mode", "tls")
        assertTrue(describe(config).lines().all { "по TLS" in it })
        assertTrue(describe(config, JSONObject().put("domain", "other.invalid")).lines().all { "По умолчанию" in it })
        val reject = JSONObject().put("action", "reject").put("ip_cidr", array("192.0.2.0/24"))
            .put("source_ip_cidr", array("192.0.2.0/24"))
        val query = JSONObject().put("address", "192.0.2.17")
        assertTrue(describe(plan(reject), query).contains("исходный IP-адрес"))
        assertTrue(describe(plan(reject), query.put("address", "198.51.100.1")).contains("По умолчанию · выход №1"))
        val remote = JSONObject().put("rule_set", array("private-list")).put("outbound", "private-direct")
        assertTrue(describe(plan(remote)).contains("внешнего набора правил"))
    }

    @Test fun separatesTypedDnsFromOutboundLookupsAndPredefinedAnswers() {
        val config = plan()
        val row = domain().put("server", "private-https").put("strategy", "ipv4_only")
        config.getJSONObject("dns").put("rules", array(
            JSONObject().put("outbound", array("any")).put("server", "private-udp"), row))
        val query = JSONObject().put("domain", "hidden.invalid")
        assertTrue(describe(config, query).contains("для AAAA возвращается пустой ответ"))
        assertTrue(describe(config, query.put("dnsType", "A")).contains("DNS: Правило №2 · сервер №2 · HTTPS"))
        assertTrue(describe(config, query.put("dnsType", "AAAA")).contains("пустой ответ по ограничению"))
        row.remove("strategy")
        row.put("server", "private-mesh")
        assertTrue(describe(config, query).contains("DNS: Правило №2 · сервер №3 · NetBird"))
        row.put("server", "private-empty")
        assertTrue(describe(config, query).contains("заданный пустой ответ DNS"))
        assertTrue(describe(config, JSONObject().put("address", "192.0.2.1")).contains("для IP-адреса не требуется"))
    }

    @Test fun honorsRuleAndMatcherBoundsWithoutFallingThrough() {
        val config = plan()
        val rows = config.getJSONObject("route").getJSONArray("rules")
        repeat(511) { rows.put(domain("else$it.invalid").put("outbound", "private-direct")) }
        rows.put(domain().put("outbound", "private-tunnel"))
        val names = JSONArray(List(2047) { "host$it.invalid" }).put("hidden.invalid")
        config.getJSONObject("dns").getJSONArray("rules")
            .put(JSONObject().put("domain", names).put("server", "private-https"))
        val last = describe(config)
        assertTrue(last.contains("Правило №512 · WireGuard"))
        assertTrue(last.contains("DNS: Правило №1 · сервер №2 · HTTPS"))
        rows.put(domain().put("outbound", "private-direct"))
        names.put("extra.invalid")
        assertTrue(describe(config).lines().all { "Недостаточно данных" in it && "По умолчанию" !in it })
    }

    @Test fun preservesOrdinaryProfilesAndRedactsImportedAliases() {
        val query = LocalRouteQuery.parse("""{"domain":"hidden.invalid"}""")
        val raw = """{"route":{"final":"ordinary"},"outbounds":[{"type":"direct","tag":"ordinary"}]}"""
        var selected: String? = null
        val response = LocalRouteExplanation.describe(raw, query) { selected = it }
        assertEquals("ordinary", selected)
        assertEquals("Маршрут: По умолчанию · ordinary · выход по конфигурации ordinary\nDNS: не задано", response)
        val imported = plan(domain().put("outbound", "private pool 🌐"))
        assertTrue(describe(imported).contains("Правило №1 · выход №1"))
        val unknown = JSONObject().put("custom", "private-unsupported").put("outbound", "private-direct")
        assertTrue(describe(plan(unknown)).substringBefore('\n').contains("Условие не поддерживается"))
    }
}
