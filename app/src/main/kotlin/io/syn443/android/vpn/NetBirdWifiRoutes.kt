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
        private const val MAX_PREFIXES = 4096
        private const val MAX_DEPTH = 16
        private val simple = setOf("type", "invert", "ip_version", "ip_cidr", "action", "outbound")
        private val logicalKeys = setOf("type", "mode", "rules", "invert", "action", "outbound")
        private val childKeys = setOf("type", "invert", "ip_version", "ip_cidr")
        private val terminal = setOf("", "route", "reject")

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
            var remaining = MAX_PREFIXES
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

        // Match TransportPaths' depth bound. Only the outer rule owns an
        // action. Unsupported children invalidate the whole expression before
        // it can shadow later routes. No expansion into combinations of leaves.
        private fun logical(rule: JSONObject, budget: Budget, depth: Int = 0): List<LongRange>? {
            if (depth >= MAX_DEPTH || rule.keys().asSequence().any { it !in logicalKeys } ||
                (depth > 0 && (rule.has("action") || rule.has("outbound"))) ||
                (rule.has("invert") && rule.opt("invert") != false)) return null
            val children = rule.optJSONArray("rules") ?: return null
            val required = when (rule.opt("mode")) {
                "or" -> 1
                "and" -> children.length()
                else -> return null
            }
            if (children.length() !in 1..MAX_PREFIXES) return null
            val events = mutableListOf<Edge>()
            for (childIndex in 0 until children.length()) {
                val child = children.optJSONObject(childIndex) ?: return null
                val ranges = if (child.opt("type") == "logical") logical(child, budget, depth + 1)
                    else leaf(child, budget)
                for (range in ranges ?: return null) {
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
            val edges = mutableListOf<Edge>()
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
                    val ranges = logical(rule, budget)
                    if (budget.remaining < 0) return null
                    ranges?.forEach { edges.claim(it, mesh) }
                    continue
                }
                if (!mesh && rule.keys().asSequence().any { it !in simple }) continue
                val values = rule.opt("ip_cidr") ?: continue
                val array = values as? JSONArray
                val count = array?.length() ?: 1
                if (!budget.take(count)) return null
                for (i in 0 until count) {
                    val raw = (array?.opt(i) ?: values) as? String ?: continue
                    val range = literal(raw) ?: continue
                    edges.claim(range, mesh)
                }
            }
            if (edges.none { it.mesh }) return null
            // Sweep once at render time. Long also represents 2^32, the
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
            return NetBirdWifiRoutes(destinations)
        }
    }
}
