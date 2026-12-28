package io.syn443.android.vpn

import io.syn443.android.vpn.LocalRouteDocument.array
import io.syn443.android.vpn.LocalRouteDocument.fields
import io.syn443.android.vpn.LocalRouteDocument.number
import org.json.JSONArray
import org.json.JSONObject

/** Same-UID, in-memory readback, unrelated to health checks, diagnostics or cloud telemetry. */
internal class LocalRouteReadback(val groups: JSONArray, val flows: JSONArray?) {
    // A valid active session can have neither groups nor traffic.
    val active: Boolean get() = flows != null || groups.length() > 0
    override fun toString() = "LocalRouteReadback([redacted])"
}

internal object LocalRouteActivity {
    private const val MAX_RULES = 512

    /**
     * Native positions refer to the rendered rules after unavailable UID and unverified
     * home entries have been removed. Only expose the original positions when the whole
     * snapshot agrees with the active document, including its endpoint and default.
     */
    fun decode(raw: String, positions: IntArray, rules: JSONArray,
               exits: Map<String, JSONObject>, fallback: String): JSONArray? {
        if (raw.isEmpty() || raw.length > 65_536) return null
        return try {
            val root = LocalRouteDocument.counters(raw)
            root.fields("rules", "flows")
            require(root.number("rules", 0..MAX_RULES) == positions.size)
            require(exits.size in 1..64 && rules.length() in 1..MAX_RULES)
            for (i in positions.indices) {
                require(positions[i] in 0 until rules.length() && (i == 0 || positions[i] > positions[i - 1]))
            }
            val tags = exits.keys.toList()
            val flows = root.array("flows", positions.size + 1, 0)
            val encountered = BooleanArray(positions.size + 1)
            val result = JSONArray()
            for (i in 0 until flows.length()) {
                val row = flows.getJSONObject(i)
                row.fields("rule", "outbound", "tcp", "udp")
                val slot = row.number("rule", -1 until positions.size)
                require(!encountered[slot + 1])
                encountered[slot + 1] = true
                val tcp = row.number("tcp", 0..Int.MAX_VALUE)
                val udp = row.number("udp", 0..Int.MAX_VALUE)
                require(tcp != 0 || udp != 0)
                val origin = positions.getOrNull(slot) ?: -1
                val rule = if (origin == -1) null else rules.getJSONObject(origin)
                val out = row.number("outbound", tags.indices)
                val tag = tags[out]
                require(tag == if (rule == null) fallback else rule.getString("outbound"))
                val match = when {
                    rule == null -> "default"
                    rule.has("user_id") -> "app"
                    rule.has("wifi_ssid") -> "wifi"
                    rule.has("rule_set") -> "set"
                    rule.has("domain") || rule.has("domain_suffix") -> "domain"
                    rule.has("ip_cidr") -> "ip"
                    rule.has("protocol") -> "protocol"
                    else -> "rule"
                }
                val kind = exits.getValue(tag).getString("type")
                require(kind in setOf("direct", "vless", "urltest", "selector", "netbird", "wireguard"))
                result.put(JSONObject().put("rule", origin).put("match", match).put("outbound", out)
                    .put("kind", kind).put("tcp", tcp).put("udp", udp))
            }
            result
        } catch (_: Exception) {
            // A stale or incomplete readback must never break group controls.
            null
        }
    }
}
