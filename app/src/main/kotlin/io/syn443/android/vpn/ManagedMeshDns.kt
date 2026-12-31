package io.syn443.android.vpn

import android.net.InetAddresses
import java.net.Inet4Address
import org.json.JSONArray
import org.json.JSONObject

/** Recheck the signed graph before enrollment and on both restricted projections.
 * A lookup happens before port and app conditions can narrow a traffic rule. */
internal object ManagedMeshDns {
    private const val INVALID = "managed_mesh_dns_scope"
    private const val HOST = "domain"
    private const val SUFFIX = "domain_suffix"
    private const val KEYWORD = "domain_keyword"
    private const val REGEX = "domain_regex"
    private val dimensions = mapOf(HOST to 64, SUFFIX to 64, KEYWORD to 32, REGEX to 16)
    private val predicates = dimensions.keys + "query_type"
    private val numericTypes = setOf("udp", "tcp", "tls", "https", "quic", "h3")

    private data class Name(val kind: String, val value: String) {
        private val base = value.removePrefix(".")
        private val child = ".$base"

        fun covers(target: Name): Boolean {
            if (this == target) return true
            if (kind != SUFFIX || target.kind != HOST && target.kind != SUFFIX) return false
            // A leading dot excludes the apex, even when the route protects both.
            return target.base == base && value == base || target.base.endsWith(child)
        }

        fun overlaps(other: Name): Boolean = when {
            kind == REGEX || other.kind == REGEX -> true
            kind == KEYWORD && other.kind == HOST -> other.value.contains(value)
            kind == HOST && other.kind == KEYWORD -> value.contains(other.value)
            kind == KEYWORD || other.kind == KEYWORD -> true
            else -> covers(other) || other.covers(this)
        }
    }

    private fun JSONObject.text(key: String): String =
        if (has(key)) requireNotNull(opt(key) as? String) { INVALID } else ""

    private fun JSONObject.meshPredicates(): List<Name> = buildList {
        val rule = this@meshPredicates
        for ((key, limit) in dimensions) {
            fun addName(value: Any?) {
                require(value is String && value.isNotEmpty() && value.length <= 512) { INVALID }
                require(key == REGEX || value == value.lowercase()) { INVALID }
                add(Name(key, value))
            }
            when (val input = rule.opt(key)) {
                null -> Unit
                is JSONArray -> {
                    require(input.length() in 1..limit) { INVALID }
                    for (i in 0 until input.length()) addName(input.get(i))
                }
                else -> addName(input)
            }
        }
    }

    private fun JSONObject?.items(key: String, limit: Int): List<JSONObject> {
        if (this == null || !has(key)) return emptyList()
        val items = requireNotNull(optJSONArray(key)) { INVALID }
        require(items.length() <= limit) { INVALID }
        return List(items.length()) { requireNotNull(items.optJSONObject(it)) { INVALID } }
    }

    private data class Rule(val names: List<Name>, val privatePath: Boolean, val allTypes: Boolean)

    // CompileNetwork may append one exact drop after all 128 operator rules.
    // The final path must support exactly the other transport on every branch.
    private fun requireTerminalDrop(rule: JSONObject, tag: String, paths: TransportPaths.Capabilities) {
        val tcp = tag in paths.tcpTags
        val udp = tag in paths.udpTags
        val network = rule.optJSONArray("network")
        require(tcp != udp && rule.length() == 3 && rule.opt("action") == "reject" &&
            rule.opt("method") == "drop" && network != null && network.length() == 1 &&
            network.opt(0) == (if (tcp) "udp" else "tcp")) { INVALID }
    }

    // Private rules restricted to specific types can protect those queries, but
    // can't establish coverage. A single earlier public exception defeats it.
    private fun covered(name: Name, rules: List<Rule>, privateDefault: Boolean): Boolean {
        for (rule in rules) {
            if (!rule.privatePath) {
                if (rule.names.isEmpty() || rule.names.any { it.overlaps(name) }) return false
            } else if (rule.allTypes && rule.names.any { it.covers(name) }) return true
        }
        return privateDefault
    }

    // The native registry considers every outbound before it can assign a
    // numeric resolver to one managed peer. A blank unrelated tag invalidates
    // that assignment too. Match Go Unicode spaces plus the JVM separators.
    private fun blankTag(tag: String) = tag.all {
        Character.isSpaceChar(it) || it in '\t'..'\r' || it in '\u001c'..'\u001f' || it == '\u0085'
    }

    fun validateOutbounds(nodes: JSONArray) {
        for (index in 0 until nodes.length()) {
            val node = nodes.getJSONObject(index)
            require(!blankTag(node.text("tag"))) { INVALID }
            val detour = node.text("detour")
            // TransportPaths checks the actual members and the selector's
            // choice. URL tests have no default member in the native options.
            when (node.text("type")) {
                "selector" -> require(detour.isEmpty() && (!node.has("default") || node.opt("default") is String)) { INVALID }
                "urltest" -> require(detour.isEmpty() && !node.has("default")) { INVALID }
            }
        }
    }

    fun validate(config: JSONObject, paths: TransportPaths.Capabilities, peer: String): NetBirdWifiRoutes? {
        val dns = config.optJSONObject("dns")
        require(dns == null || dns.keys().asSequence().all { it == it.lowercase() }) { INVALID }
        val targets = mutableSetOf<Name>()
        val possible = mutableSetOf<String>()
        val definite = mutableSetOf<String>()
        val bootstrap = mutableSetOf<Name>()
        val resolvers = mutableSetOf<Inet4Address>()
        for (server in dns.items("servers", 17)) {
            val tag = server.text("tag")
            val type = server.text("type")
            val address = server.text("server")
            val literal = address.isNotEmpty() && InetAddresses.isNumericAddress(address)
            if (address.isNotEmpty() && !literal) bootstrap.add(Name(HOST, address.lowercase()))
            if (type == "netbird") {
                // TransportPaths already checks the exact SDK outbound, not an alias.
                require(server.text("outbound") == peer && tag.isNotEmpty()) { INVALID }
                possible.add(tag)
                definite.add(tag)
            } else {
                val detour = server.text("detour")
                if (detour !in paths.overlayTags) continue
                require(tag.isNotEmpty()) { INVALID }
                possible.add(tag)
                if (type in numericTypes && literal) {
                    // A mixed group may put this host on the mesh. Only an
                    // exclusively mesh detour can protect a private name.
                    if (detour in paths.onlyNetBirdTags) definite.add(tag)
                    if (tag in paths.lookupResolvers && ':' !in address) {
                        val ip = InetAddresses.parseNumericAddress(address)
                        if (ip is Inet4Address && ip.hostAddress == address) resolvers.add(ip)
                    }
                }
            }
        }
        val routing = config.optJSONObject("route")
        val routes = routing.items("rules", 129)
        if (routes.size == 129) requireTerminalDrop(routes.last(), routing?.text("final").orEmpty(), paths)
        for (route in routes) {
            require(route.keys().asSequence().all { it == it.lowercase() } && !route.has("rules")) { INVALID }
            if (route.text("outbound") in paths.overlayTags && route.text("action").ifEmpty { "route" } == "route") {
                targets.addAll(route.meshPredicates())
            }
        }
        val rules = dns.items("rules", 64).map { node ->
            require(node.keys().asSequence().all { it in predicates || it == "action" || it == "server" } &&
                node.text("action").ifEmpty { "route" } == "route") { INVALID }
            val names = node.meshPredicates()
            val server = node.text("server")
            if (server in possible) targets.addAll(names)
            Rule(names, server in definite, !node.has("query_type"))
        }
        val privateDefault = dns?.text("final").orEmpty() in definite
        for (name in targets) {
            require(covered(name, rules, privateDefault) && bootstrap.none { name.overlaps(it) }) { INVALID }
        }
        return NetBirdWifiRoutes.resolverTargets(resolvers)
    }
}
