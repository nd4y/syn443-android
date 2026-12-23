package io.syn443.android.vpn

import org.json.JSONArray
import org.json.JSONObject

/** The entered destination is never part of the retained answer. */
internal class ManualRouteAnswer(val description: String, val outbound: String? = null, private val revision: String? = null) {
    fun measurement(health: JSONObject?): String? =
        outbound?.let { RouteMeasurements(health, revision).forOutbound(it) }
}

/** Project only one snapshot. Configuration chains and a different row's tests are not dial evidence. */
internal class RouteMeasurements(health: JSONObject?, revision: String?) {
    private val nodes = buildMap<String, JSONObject> {
        if (revision.isNullOrEmpty() || health == null || health.opt("measurementRevision") != revision) return@buildMap
        val routes = health.optJSONArray("routes") ?: return@buildMap
        for (i in 0 until routes.length()) {
            val row = routes.optJSONObject(i)
            val id = "route-${i+1}"
            if (row == null || row.opt("id") != id) {
                clear()
                return@buildMap
            }
            put(id, row)
        }
    }

    fun forOutbound(outbound: String): String? =
        nodes.values.singleOrNull { it.opt("label") == outbound }?.let(::measurement)

    fun measurement(route: JSONObject): String? {
        val id = route.opt("id") as? String ?: return null
        if (nodes[id] !== route || !successful(route)) return null
        val dialOrder = if (route.opt("type") == ADAPTIVE) {
            verifiedGraph(route) ?: return null
        } else {
            val path = route.optJSONArray("measuredPath") ?: return null
            ordinary(route, id, path) ?: return null
        }
        if (dialOrder.isEmpty() || dialOrder.toSet().size != dialOrder.size) return null
        return "Последняя успешная проверка · " + dialOrder.joinToString(" → ") + " · узел выхода " + dialOrder.last()
    }

    private fun successful(row: JSONObject) = row.opt("state") == "working" && row.opt("reason") == "ok" &&
        (!row.has("checkPending") || row.opt("checkPending") == false)

    // The native commit acknowledged these graph node IDs in entry-to-exit order.
    private fun verifiedGraph(row: JSONObject): List<String>? {
        if (row.has("measuredAdaptiveHops") || row.optJSONObject("search")?.opt("state") != "VERIFIED") return null
        return row.optJSONArray("measuredPath")?.graphHops()
    }

    // Ordinary native order is selector -> exit -> ... -> entry. The adaptive
    // witness covers direct selection through groups, never another proxy above it.
    private fun ordinary(route: JSONObject, id: String, path: JSONArray): List<String>? {
        if (path.length() !in 1..64 || path.opt(0) != id) return null
        val seen = mutableSetOf<String>()
        val suffix = mutableListOf<String>()
        var proxies = 0
        for (i in 0 until path.length()) {
            val key = path.opt(i) as? String ?: return null
            val hop = nodes[key] ?: return null
            if (!seen.add(key)) return null
            val last = i == path.length() - 1
            when (hop.opt("type")) {
                "selector" -> if (last) return null else continue
                "urltest" -> if (last || route.has("measuredAdaptiveHops")) return null else continue
                ADAPTIVE -> {
                    if (!last || i == 0 || suffix.isNotEmpty() || !successful(hop)) return null
                    val witnessed = route.optJSONArray("measuredAdaptiveHops")?.graphHops() ?: return null
                    return witnessed.takeIf { it == verifiedGraph(hop) }
                }
                "http", "socks", "vless", "ssh" -> if (++proxies > 4) return null
                "direct" -> if (!last) return null
                else -> return null
            }
            // A truncated static detour must not turn an intermediate node into an entry.
            val chain = hop.optJSONArray("chain")
            if (chain != null && (chain.opt(0) != key || chain.opt(1) != path.opt(i + 1))) return null
            suffix += alias(hop) ?: key
        }
        if (route.has("measuredAdaptiveHops")) return null
        return suffix.asReversed()
    }

    private fun JSONArray.graphHops(): List<String>? {
        if (length() !in 1..4) return null
        return List(length()) { i ->
            val hop = opt(i) as? String ?: return null
            if (!profile.matches(hop)) return null
            hop
        }
    }

    companion object {
        private const val ADAPTIVE = "syn443-adaptive"
        private val profile = Regex("[a-z0-9][a-z0-9._-]{0,63}")
        private val label = Regex("[A-Za-z0-9_-]{1,32}")
        fun alias(row: JSONObject): String? = (row.opt("label") as? String)?.takeIf(label::matches)
    }
}
