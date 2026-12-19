package io.syn443.android.vpn

import android.net.InetAddresses
import android.net.LinkProperties
import android.net.RouteInfo
import android.os.Build
import java.net.Inet4Address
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
        private val simple = setOf("type", "invert", "ip_version", "ip_cidr", "action", "outbound")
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

        private fun literal(raw: String): LongRange? {
            if (raw.length !in 1..18 || ':' in raw) return null
            val host = raw.substringBefore('/')
            val bits = raw.substringAfter('/', "32").toIntOrNull() ?: return null
            val address = try { InetAddresses.parseNumericAddress(host) } catch (_: IllegalArgumentException) { return null }
            return prefix(address, bits)
        }

        private class Edge(val position: Long, val priority: Int, val mesh: Boolean, val add: Boolean)

        /** Use only explicit destinations from the validated transport graph.
         * A preceding unconditional route can shadow later claims. Conditional
         * non-mesh routes cannot rule out overlap for all apps and ports. */
        fun configured(config: JSONObject, overlayTags: Set<String>): NetBirdWifiRoutes? {
            if (overlayTags.isEmpty()) return null
            val rules = config.optJSONObject("route")?.optJSONArray("rules") ?: return null
            val edges = mutableListOf<Edge>()
            var remaining = MAX_PREFIXES
            for (index in 0 until rules.length()) {
                val rule = rules.optJSONObject(index) ?: continue
                val action = rule.optString("action")
                if (rule.opt("invert") == true || rule.opt("type") == "logical" ||
                    rule.opt("ip_version") == 6 || action !in terminal) continue
                val tag = rule.opt("outbound") as? String
                if (tag.isNullOrEmpty() && action != "reject") continue
                val mesh = action != "reject" && tag != null && tag in overlayTags
                if (!mesh && rule.keys().asSequence().any { it !in simple }) continue
                val values = rule.opt("ip_cidr") ?: continue
                val array = values as? JSONArray
                val count = array?.length() ?: 1
                if (count > remaining) return null
                remaining -= count
                for (i in 0 until count) {
                    val raw = (array?.opt(i) ?: values) as? String ?: continue
                    val range = literal(raw) ?: continue
                    val rank = edges.size
                    edges.add(Edge(range.first, rank, mesh, true))
                    edges.add(Edge(range.last + 1, rank, mesh, false))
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
