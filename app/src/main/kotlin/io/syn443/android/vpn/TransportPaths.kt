package io.syn443.android.vpn

import org.json.JSONArray
import org.json.JSONObject

/** Static transport constraints only. Never grant a route or infer actual reachability. */
internal object TransportPaths {
    private data class Path(
        val tcp: Boolean = true,
        val udp: Boolean = true,
        val ipv6: Boolean = true,
        val vlessExit: Boolean = false,
        val hops: Int = 0,
        val levels: Int = 0,
    )

    private fun JSONObject.text(key: String): String =
        if (has(key)) get(key) as? String ?: error("invalid_transport_field") else ""

    private fun JSONObject.list(key: String): List<String> = when (val value = opt(key)) {
        null -> emptyList()
        is String -> listOf(value)
        is JSONArray -> (0 until value.length()).map { value.get(it) as? String ?: error("invalid_transport_list") }
        else -> error("invalid_transport_list")
    }

    // Native option decoding also accepts case-insensitive field matches.
    private fun JSONObject.canonical(vararg fields: String) {
        for (key in keys()) require(fields.none { key != it && key.equals(it, ignoreCase = true) }) {
            "ambiguous_transport_field"
        }
    }

    fun validate(config: JSONObject) {
        val nodes = config.getJSONArray("outbounds")
        val byTag = (0 until nodes.length()).map(nodes::getJSONObject).associateBy { it.text("tag") }
        val visiting = mutableSetOf<String>()
        val cache = mutableMapOf<String, Path>()
        fun visit(tag: String, depth: Int): Path {
            require(depth <= 16) { "transport_graph_depth" }
            cache[tag]?.let { require(depth + it.levels <= 16) { "transport_graph_depth" }; return it }
            require(visiting.add(tag)) { "transport_cycle" }
            val node = requireNotNull(byTag[tag]) { "missing_transport" }
            node.canonical("tag", "detour", "outbounds", "default", "connection_mode", "network",
                "server", "version", "transport", "tls", "direct_ice_timeout_seconds", "private_key_path")
            val type = node.text("type")
            val detour = node.text("detour")
            val path = if (type == "selector" || type == "urltest") {
                require(detour.isEmpty())
                val members = node.list("outbounds")
                require(members.isNotEmpty() && members.size == members.toSet().size)
                require(node.text("default").let { it.isEmpty() || it in members })
                val branches = members.map { visit(it, depth + 1) }
                Path(branches.all { it.tcp }, branches.all { it.udp }, branches.all { it.ipv6 },
                    branches.all { it.vlessExit }, branches.maxOf { it.hops }, 1 + branches.maxOf { it.levels })
            } else {
                val prefix = if (detour.isEmpty()) Path() else visit(detour, depth + 1)
                val hops = prefix.hops + if (type in setOf("http", "socks", "ssh", "vless", "netbird")) 1 else 0
                require(hops <= 4) { "transport_hop_limit" }
                val levels = if (detour.isEmpty()) 0 else prefix.levels + 1
                if (':' in node.text("server")) require(prefix.ipv6) { "ipv6_entry_unavailable" }
                val networks = node.list("network")
                fun allows(kind: String) = networks.isEmpty() || networks == listOf("") || kind in networks
                val result = when (type) {
                    "direct" -> prefix.copy(vlessExit = false)
                    "syn443-adaptive" -> Path(udp = false)
                    "netbird" -> {
                        val direct = node.optString("connection_mode", "direct") == "direct"
                        if (node.has("direct_ice_timeout_seconds")) {
                            val seconds = node.get("direct_ice_timeout_seconds")
                            require(direct && seconds is Int && seconds in 2..30) { "invalid_direct_ice_timeout" }
                        }
                        require(if (direct) detour.isEmpty() else prefix.vlessExit && prefix.tcp) { "unsafe_overlay_path" }
                        Path(ipv6 = false)
                    }
                    "vless" -> {
                        val transport = node.optJSONObject("transport")
                        val tls = node.optJSONObject("tls")
                        transport?.canonical("type")
                        tls?.canonical("alpn", "enabled", "reality")
                        val h3 = transport?.text("type") == "xhttp" && tls?.opt("enabled") == true &&
                            tls.optJSONObject("reality")?.opt("enabled") != true && tls.list("alpn").firstOrNull() == "h3"
                        // The carrier and payload are different. A TCP entry can carry VLESS UDP,
                        // but cannot establish an HTTP/3 connection to the VLESS server.
                        require(if (h3) prefix.udp else prefix.tcp) { "vless_carrier_unavailable" }
                        Path(tcp = allows("tcp"), udp = allows("udp"), vlessExit = true)
                    }
                    "socks" -> {
                        require(prefix.tcp) { "socks_control_unavailable" }
                        val v5 = node.text("version") in setOf("", "5")
                        Path(tcp = allows("tcp"), udp = v5 && prefix.udp && allows("udp"), ipv6 = v5)
                    }
                    "http", "ssh" -> {
                        require(prefix.tcp) { "tcp_entry_unavailable" }
                        if (type == "ssh") require(!node.has("private_key_path")) { "ssh_inline_key_required" }
                        Path(udp = false)
                    }
                    else -> error("invalid_transport")
                }
                result.copy(hops = hops, levels = levels)
            }
            require(depth + path.levels <= 16) { "transport_graph_depth" }
            visiting.remove(tag)
            cache[tag] = path
            return path
        }
        byTag.keys.forEach { visit(it, 0) }
        val dns = config.optJSONObject("dns")
        dns?.canonical("servers")
        dns?.optJSONArray("servers")?.let { servers ->
            for (index in 0 until servers.length()) {
                val server = servers.getJSONObject(index)
                server.canonical("type", "detour", "server")
                val tag = server.text("detour")
                if (tag.isEmpty()) continue
                val path = visit(tag, 0)
                when (server.text("type")) {
                    "udp", "quic", "h3" -> require(path.udp) { "dns_udp_unavailable" }
                    "tcp", "tls", "https" -> require(path.tcp) { "dns_tcp_unavailable" }
                }
                if (':' in server.text("server")) require(path.ipv6) { "dns_ipv6_unavailable" }
            }
        }
        // Only constrain explicit transport-specific routes. A general TCP-only
        // exit can still be used with UDP blocked by the engine.
        config.optJSONObject("route")?.optJSONArray("rules")?.let { rules ->
            for (index in 0 until rules.length()) {
                val rule = rules.getJSONObject(index)
                rule.canonical("action", "outbound", "network", "ip_version", "ip_cidr")
                if (rule.text("action") !in setOf("", "route")) continue
                val tag = rule.text("outbound")
                if (tag.isEmpty()) continue
                val path = visit(tag, 0)
                val networks = rule.list("network")
                if ("udp" in networks) require(path.udp) { "route_udp_unavailable" }
                if ("tcp" in networks) require(path.tcp) { "route_tcp_unavailable" }
                if (rule.opt("ip_version") == 6 || rule.list("ip_cidr").any { ':' in it }) {
                    require(path.ipv6) { "route_ipv6_unavailable" }
                }
            }
        }
    }
}
