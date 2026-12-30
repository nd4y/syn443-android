package io.syn443.android.vpn

import io.syn443.android.vpn.LocalRouteDocument.array
import io.syn443.android.vpn.LocalRouteDocument.fields
import io.syn443.android.vpn.LocalRouteDocument.number
import io.syn443.android.vpn.LocalRouteDocument.text
import io.syn443.android.vpn.LocalRouteDocument.texts
import org.json.JSONArray
import org.json.JSONObject

/** Same-UID, in-memory readback, unrelated to health checks, diagnostics or cloud telemetry. */
internal class LocalRouteReadback(
    val groups: JSONArray,
    val activity: LocalRouteActivity.Snapshot?,
    val subscriptions: JSONArray?,
) {
    constructor(groups: JSONArray, flows: JSONArray?) :
        this(groups, flows?.let { LocalRouteActivity.Snapshot(it, null) }, null)

    // A valid active session can have neither groups nor traffic.
    val active: Boolean get() = activity != null || groups.length() > 0
    override fun toString() = "LocalRouteReadback([redacted])"
}

internal object LocalRouteActivity {
    private const val MAX_RULES = 512
    // 513 rows with two five-node paths, decisions and confirmed-session counts.
    private const val MAX_WIRE_BYTES = 96 * 1024
    const val MAX_ANSWERED = 536_870_911
    private val windowId = Regex("[0-9a-f]{32}")

    // Never mix counters from one native read with another read's window.
    class Snapshot(val flows: JSONArray, val window: String?) {
        override fun toString() = "LocalRouteActivity.Snapshot([redacted])"
    }

    // Resolve each node once per snapshot, even for many groups sharing the same branches.
    // A group can select a concrete member, never a member's transport prefix.
    private class ReplyPaths(tags: List<String>, exits: Map<String, JSONObject>) {
        private class Reach(val leaves: Long, val levels: Int, val detour: Int = -1)

        private val nodes = tags.map { exits.getValue(it) }
        private val indices = tags.withIndex().associate { it.value to it.index }
        private val cache = arrayOfNulls<Reach>(nodes.size)

        private fun reach(index: Int, depth: Int): Reach {
            require(depth <= 16)
            cache[index]?.let {
                require(depth + it.levels <= 16)
                return it
            }
            val node = nodes[index]
            val result = when (node.opt("type")) {
                "selector", "urltest" -> {
                    var leaves = 0L
                    var levels = 0
                    for (member in node.texts("outbounds", 64)) {
                        val branch = reach(indices.getValue(member), depth + 1)
                        leaves = leaves or branch.leaves
                        levels = maxOf(levels, 1 + branch.levels)
                    }
                    Reach(leaves, levels)
                }
                "direct" -> Reach(1L shl index, 0)
                "vless" -> {
                    val via = if (node.has("detour")) indices.getValue(node.text("detour")) else -1
                    val levels = if (via < 0) 0 else 1 + reach(via, depth + 1).levels
                    Reach(1L shl index, levels, via)
                }
                else -> Reach(0L, 0) // Overlay and WireGuard replies have no supported attribution.
            }
            cache[index] = result
            return result
        }

        fun read(row: JSONObject, field: String, outbound: Int, count: Int): JSONArray {
            require(count > 0)
            val path = row.array(field, 5)
            var seen = 0L
            var proxies = 0
            var expected = outbound
            // The wire order is entry to exit. Walk back from the rule's actual exit.
            for (i in path.length() - 1 downTo 0) {
                val hop = path.opt(i)
                require(hop is Int && hop in nodes.indices && expected >= 0)
                val bit = 1L shl hop
                require((seen and bit) == 0L && (reach(expected, 0).leaves and bit) != 0L)
                seen = seen or bit
                if (nodes[hop].opt("type") == "direct") require(i == 0) else require(++proxies <= 4)
                expected = reach(hop, 0).detour
            }
            require(expected == -1)
            return path
        }
    }

    /**
     * Native positions refer to the rendered rules after unavailable UID and unverified
     * home entries have been removed. Only expose the original positions when the whole
     * snapshot agrees with the active document, including its endpoint and default.
     */
    fun decode(raw: String, positions: IntArray, rules: JSONArray,
               exits: Map<String, JSONObject>, fallback: String): Snapshot? {
        if (raw.isEmpty() || raw.length > MAX_WIRE_BYTES || raw.toByteArray().size > MAX_WIRE_BYTES) return null
        return try {
            val root = LocalRouteDocument.counters(raw)
            root.fields("rules", "flows", "window")
            val window = if (root.has("window")) root.text("window", 32).also {
                require(windowId.matches(it))
            } else null
            require(root.number("rules", 0..MAX_RULES) == positions.size)
            require(exits.size in 1..64 && rules.length() in 1..MAX_RULES)
            for (i in positions.indices) {
                require(positions[i] in 0 until rules.length() && (i == 0 || positions[i] > positions[i - 1]))
            }
            val tags = exits.keys.toList()
            val replies by lazy(LazyThreadSafetyMode.NONE) { ReplyPaths(tags, exits) }
            val flows = root.array("flows", positions.size + 1, 0)
            val encountered = BooleanArray(positions.size + 1)
            val result = JSONArray()
            for (i in 0 until flows.length()) {
                val row = flows.getJSONObject(i)
                row.fields("rule", "outbound", "tcp", "udp", "tcpReply", "udpReply", "tcpAnswered", "udpAnswered")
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
                val view = JSONObject().put("rule", origin).put("match", match).put("outbound", out)
                    .put("kind", kind).put("tcp", tcp).put("udp", udp)
                fun copyReply(path: String, answered: String, decisions: Int) {
                    if (row.has(path)) view.put(path, replies.read(row, path, out, decisions))
                    // A legacy path has no count. Never derive one from route decisions.
                    if (row.has(answered)) {
                        require(view.has(path))
                        view.put(answered, row.number(answered, 1..minOf(MAX_ANSWERED, decisions)))
                    }
                }
                copyReply("tcpReply", "tcpAnswered", tcp)
                copyReply("udpReply", "udpAnswered", udp)
                result.put(view)
            }
            Snapshot(result, window)
        } catch (_: Exception) {
            // A stale or incomplete readback must never break group controls.
            null
        }
    }
}
