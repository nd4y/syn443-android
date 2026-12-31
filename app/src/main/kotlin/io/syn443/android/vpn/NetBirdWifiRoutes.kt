package io.syn443.android.vpn

import android.net.InetAddresses
import android.net.LinkProperties
import android.net.RouteInfo
import android.os.Build
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.util.TreeMap
import org.json.JSONArray
import org.json.JSONObject

/** RAM-only IPv4 intervals. Never export an address, tag, fingerprint or count.
 * A warning indicates possible overlap, never a reason to reroute traffic. */
internal class NetBirdWifiRoutes private constructor(private val ranges: List<LongRange>) {
    override fun toString() = "NetBirdWifiRoutes([redacted])"

    fun overlaps(local: NetBirdWifiRoutes?): Boolean = local != null && local.ranges.any { lan ->
        // Configured intervals are ordered and disjoint. A new Wi-Fi epoch
        // needs no JSON decoding, network probes or lookups of host names.
        ranges.binarySearch { range -> when {
            range.last < lan.first -> -1
            range.first > lan.last -> 1
            else -> 0
        } } >= 0
    }

    companion object {
        private const val MAX_VALUES = 4096
        private const val MAX_DEPTH = 16
        private val simple = setOf("type", "invert", "ip_version", "ip_cidr", "network", "action", "outbound")
        private val logicalKeys = setOf("type", "mode", "rules", "invert", "action", "outbound")
        private val childKeys = setOf("type", "invert", "ip_version", "ip_cidr", "network")
        private val conditionKeys = setOf("port", "domain", "domain_suffix")
        private val networks = setOf("tcp", "udp")
        private val domainLabel = Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
        private val terminal = setOf("", "route", "reject")

        // The method of a reject action never narrows its destination.
        // Accept only the explicit drop form emitted by the control plane.
        private fun knownKeys(rule: JSONObject, allowed: Set<String>): Boolean {
            val drop = rule.opt("action") == "reject" && rule.opt("method") == "drop" && !rule.has("outbound")
            return rule.keys().asSequence().all { it in allowed || (drop && it == "method") }
        }

        private fun prefix(address: InetAddress?, bits: Int): LongRange? {
            if (address !is Inet4Address || bits !in 0..32) return null
            val ip = address.address.fold(0L) { value, byte -> (value shl 8) or (byte.toLong() and 255L) }
            val hostMask = (1L shl (32 - bits)) - 1L
            return (ip and hostMask.inv())..(ip or hostMask)
        }

        fun observe(link: LinkProperties): NetBirdWifiRoutes = onLink(
            link.linkAddresses.map { it.address to it.prefixLength } + link.routes.mapNotNull { route ->
                if (route.hasGateway() || route.isDefaultRoute ||
                    (Build.VERSION.SDK_INT >= 33 && route.type != RouteInfo.RTN_UNICAST)) null
                else route.destination.address to route.destination.prefixLength
            }
        )

        internal fun onLink(prefixes: List<Pair<InetAddress, Int>>): NetBirdWifiRoutes {
            val intervals = mutableSetOf<LongRange>()
            for ((ip, bits) in prefixes) {
                if (bits > 0 && !ip.isLoopbackAddress && !ip.isLinkLocalAddress &&
                    !ip.isAnyLocalAddress && !ip.isMulticastAddress) {
                    prefix(ip, bits)?.let(intervals::add)
                }
            }
            return NetBirdWifiRoutes(intervals.toList())
        }

        /** DNS detours dial outside the TUN route rules. Keep only the
         * exact resolver addresses and never infer their surrounding subnet. */
        fun resolverTargets(hosts: Collection<Inet4Address>): NetBirdWifiRoutes? {
            if (hosts.isEmpty()) return null
            val addresses = onLink(hosts.map { it to 32 }).ranges
            if (addresses.isEmpty()) return null
            return NetBirdWifiRoutes(combine(listOf(addresses), 1))
        }

        fun withResolvers(routes: NetBirdWifiRoutes?, resolvers: NetBirdWifiRoutes?): NetBirdWifiRoutes? {
            if (resolvers == null) return routes
            if (routes == null) return resolvers
            return NetBirdWifiRoutes(combine(listOf(routes.ranges, resolvers.ranges), 1))
        }

        private fun prefixLength(raw: String, width: Int): Int? {
            if ('/' !in raw) return width
            val length = raw.substringAfter('/')
            // In particular, a signed "-0" must never become a default route.
            return length.toIntOrNull()?.takeIf { it in 0..width && it.toString() == length }
        }

        private fun literal(raw: String): LongRange? {
            if (raw.length !in 1..18 || ':' in raw) return null
            val host = raw.substringBefore('/')
            val bits = prefixLength(raw, 32) ?: return null
            val address = try { InetAddresses.parseNumericAddress(host) } catch (_: IllegalArgumentException) { return null }
            return prefix(address, bits)
        }

        private class Edge(val position: Long, val priority: Int, val mesh: Boolean, val add: Boolean)

        private fun MutableList<Edge>.claim(range: LongRange, mesh: Boolean) {
            val rank = size
            add(Edge(range.first, rank, mesh, true))
            add(Edge(range.last + 1, rank, mesh, false))
        }

        private class Budget {
            var remaining = MAX_VALUES
                private set

            fun take(count: Int): Boolean {
                remaining -= count
                return remaining >= 0
            }
        }

        // A valid IPv6 predicate has an empty IPv4 projection. A malformed
        // address, on the other hand, must invalidate the entire group.
        private fun ipv6(raw: String): Boolean {
            if (raw.length !in 2..49 || '%' in raw) return false
            if (prefixLength(raw, 128) == null) return false
            return try { InetAddresses.parseNumericAddress(raw.substringBefore('/')) is Inet6Address }
            catch (_: IllegalArgumentException) { false }
        }

        private fun leaf(child: JSONObject, budget: Budget): List<LongRange>? {
            if (child.keys().asSequence().any { it !in childKeys } ||
                (child.has("type") && child.opt("type") != "default") ||
                (child.has("invert") && child.opt("invert") != false) ||
                (child.has("ip_version") && child.opt("ip_version") != 4)) return null
            val values = child.opt("ip_cidr") ?: return null
            val array = values as? JSONArray
            val count = array?.length() ?: 1
            if (count == 0 || !budget.take(count)) return null
            val result = mutableListOf<LongRange>()
            for (i in 0 until count) {
                val raw = (array?.opt(i) ?: values) as? String ?: return null
                if (':' in raw) {
                    if (!ipv6(raw)) return null
                } else result.add(literal(raw) ?: return null)
            }
            return result
        }

        // Network intersects the address predicate even in the same leaf.
        private fun selectedNetworks(child: JSONObject, budget: Budget): Set<String>? {
            val raw = child.opt("network") ?: return networks
            val array = raw as? JSONArray
            val count = array?.length() ?: 1
            if (count !in 1..networks.size || !budget.take(count)) return null
            val result = mutableSetOf<String>()
            for (i in 0 until count) {
                val name = (array?.opt(i) ?: raw) as? String ?: return null
                if (name !in networks || !result.add(name)) return null
            }
            return result
        }

        // A domain in the same leaf as a CIDR can be an alternative. Only
        // separate AND children may specify these additional conditions.
        private fun condition(child: JSONObject, budget: Budget): Boolean {
            if (child.keys().asSequence().any { it !in conditionKeys && it != "network" && it != "type" && it != "invert" } ||
                (child.has("type") && child.opt("type") != "default") ||
                (child.has("invert") && child.opt("invert") != false)) return false
            var found = child.has("network")
            for (key in conditionKeys) {
                val values = child.opt(key) ?: continue
                val array = values as? JSONArray
                val count = array?.length() ?: 1
                val limit = if (key == "port") 32 else 64
                if (count !in 1..limit || !budget.take(count)) return false
                val seen = mutableSetOf<Any>()
                for (i in 0 until count) {
                    val value = array?.opt(i) ?: values
                    if (!seen.add(value)) return false
                    if (key == "port") {
                        if (value !is Int || value !in 1..65535) return false
                    } else {
                        if (value !is String || value.length > 254) return false
                        val host = if (key == "domain_suffix") value.removePrefix(".") else value
                        if (host.length !in 1..253 || !host.split('.').all(domainLabel::matches) ||
                            InetAddresses.isNumericAddress(host)) return false
                    }
                }
                found = true
            }
            return found
        }

        // Match TransportPaths' depth bound. Only the outer rule owns an
        // action. Unsupported children invalidate the whole expression before
        // it can shadow later routes. No expansion into combinations of leaves.
        private fun logical(rule: JSONObject, budget: Budget, mesh: Boolean, depth: Int = 0): Map<String, List<LongRange>>? {
            if (depth >= MAX_DEPTH || !knownKeys(rule, logicalKeys) ||
                (depth > 0 && (rule.has("action") || rule.has("outbound"))) ||
                (rule.has("invert") && rule.opt("invert") != false)) return null
            val children = rule.optJSONArray("rules") ?: return null
            val mode = rule.opt("mode")
            if (mode != "and" && mode != "or") return null
            if (children.length() !in 1..MAX_VALUES) return null
            val branches = mutableListOf<Map<String, List<LongRange>>>()
            var allowed = networks
            for (childIndex in 0 until children.length()) {
                val child = children.optJSONObject(childIndex) ?: return null
                if (child.opt("type") == "logical") {
                    branches.add(logical(child, budget, mesh, depth + 1) ?: return null)
                    continue
                }
                // A protocol alone can shield a later rule for that protocol.
                // A port or domain never covers every flow to a prefix.
                val selected = selectedNetworks(child, budget) ?: return null
                if (mode == "and" && !child.has("ip_cidr")) {
                    if (!mesh && conditionKeys.any(child::has)) return null
                    if (!condition(child, budget)) return null
                    allowed = allowed.intersect(selected)
                    continue
                }
                val ranges = leaf(child, budget) ?: return null
                branches.add(selected.associateWith { ranges })
            }
            if (branches.isEmpty()) return null
            // Preserve the network of each range through nested expressions.
            // An outer TCP guard must not pick up a UDP-only branch of an OR.
            val required = if (mode == "and") branches.size else 1
            return allowed.associateWith { network ->
                combine(branches.map { it[network].orEmpty() }, required)
            }
        }

        private fun combine(branches: List<List<LongRange>>, required: Int): List<LongRange> {
            val events = mutableListOf<Edge>()
            for ((childIndex, ranges) in branches.withIndex()) {
                for (range in ranges) {
                    events.add(Edge(range.first, childIndex, false, true))
                    events.add(Edge(range.last + 1, childIndex, false, false))
                }
            }
            // Overlapping prefixes within one child still count as one vote
            // in an AND. Avoid pairwise intersections for large prefix sets.
            events.sortBy { it.position }
            val active = mutableMapOf<Int, Int>()
            val result = mutableListOf<LongRange>()
            var start: Long? = null
            for (event in events) {
                val count = (active[event.priority] ?: 0) + if (event.add) 1 else -1
                if (count == 0) active.remove(event.priority) else active[event.priority] = count
                if (active.size >= required) {
                    if (start == null) start = event.position
                } else if (start != null) {
                    if (start < event.position) result.add(start until event.position)
                    start = null
                }
            }
            return result
        }

        /** Use only explicit destinations from the validated transport graph.
         * A preceding unconditional route can shadow later claims. Conditional
         * non-mesh routes cannot rule out overlap for all apps and ports. */
        fun configured(config: JSONObject, overlayTags: Set<String>): NetBirdWifiRoutes? {
            if (overlayTags.isEmpty()) return null
            val rules = config.optJSONObject("route")?.optJSONArray("rules") ?: return null
            val edges = networks.associateWith { mutableListOf<Edge>() }
            val budget = Budget()
            for (index in 0 until rules.length()) {
                val rule = rules.optJSONObject(index) ?: continue
                val action = rule.optString("action")
                if (rule.opt("invert") == true ||
                    rule.opt("ip_version") == 6 || action !in terminal) continue
                val tag = rule.opt("outbound") as? String
                if (tag.isNullOrEmpty() && action != "reject") continue
                val mesh = action != "reject" && tag != null && tag in overlayTags
                if (rule.opt("type") == "logical") {
                    val ranges = logical(rule, budget, mesh)
                    if (budget.remaining < 0) return null
                    ranges?.forEach { (network, group) ->
                        group.forEach { edges.getValue(network).claim(it, mesh) }
                    }
                    continue
                }
                if (!mesh && !knownKeys(rule, simple)) continue
                val values = rule.opt("ip_cidr")
                // A protocol-wide rejection can shadow that protocol for
                // every destination. No address is invented for mesh rules.
                val protocolDrop = values == null && action == "reject" && rule.opt("method") == "drop" &&
                    !rule.has("outbound") && rule.has("network") && rule.keys().asSequence().all {
                        it == "action" || it == "method" || it == "network"
                    }
                if (values == null && !protocolDrop) continue
                val selected = selectedNetworks(rule, budget)
                if (selected == null) {
                    if (budget.remaining < 0) return null
                    continue
                }
                if (protocolDrop) {
                    selected.forEach { edges.getValue(it).claim(0L..0xffff_ffffL, false) }
                    continue
                }
                val array = values as? JSONArray
                val count = array?.length() ?: 1
                if (!budget.take(count)) return null
                for (i in 0 until count) {
                    val raw = (array?.opt(i) ?: values) as? String ?: continue
                    val range = literal(raw) ?: continue
                    selected.forEach { edges.getValue(it).claim(range, mesh) }
                }
            }
            if (edges.values.none { group -> group.any { it.mesh } }) return null
            // Honor first-match priority per protocol before taking the union.
            return NetBirdWifiRoutes(combine(edges.values.map(::unshadowed), 1))
        }

        private fun unshadowed(edges: MutableList<Edge>): List<LongRange> {
            // Sweep at render time. Long also represents 2^32, the
            // exclusive upper bound of a /0 or of the last IPv4 host.
            edges.sortBy { it.position }
            val active = TreeMap<Int, Boolean>()
            val destinations = mutableListOf<LongRange>()
            var previous = 0L
            for (edge in edges) {
                if (previous < edge.position && active.firstEntry()?.value == true) {
                    destinations.add(previous until edge.position)
                }
                if (edge.add) active[edge.priority] = edge.mesh else active.remove(edge.priority)
                previous = edge.position
            }
            return destinations
        }
    }
}
