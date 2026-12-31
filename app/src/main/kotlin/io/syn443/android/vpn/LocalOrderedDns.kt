package io.syn443.android.vpn

import android.net.InetAddresses
import io.syn443.android.vpn.LocalRouteDocument.array
import io.syn443.android.vpn.LocalRouteDocument.fields
import io.syn443.android.vpn.LocalRouteDocument.flag
import io.syn443.android.vpn.LocalRouteDocument.host
import io.syn443.android.vpn.LocalRouteDocument.https
import io.syn443.android.vpn.LocalRouteDocument.number
import io.syn443.android.vpn.LocalRouteDocument.text
import io.syn443.android.vpn.LocalRouteDocument.texts
import java.net.Inet6Address
import java.net.URI
import java.util.BitSet
import org.json.JSONObject

/** Source-level checks before the two network projections. TransportPaths checks
 * the carriers and cross-graph DNS dependencies of each projected document. */
internal object LocalOrderedDns {
    private val strategies = setOf("ipv4_only", "ipv6_only", "prefer_ipv4", "prefer_ipv6", "as_is")
    private val matchers = setOf("domain", "domain_suffix", "outbound", "rule_set")

    /** Validate the source and report whether removing Wi-Fi predicates for
     * an unverified home network keeps every declared NetBird name private. */
    fun validate(
        dns: JSONObject, outbounds: Map<String, JSONObject>, ruleSets: Set<String>, homeSsids: Set<String>,
    ): Boolean {
        return try {
            checkDocument(dns, outbounds, ruleSets, homeSsids)
        } catch (_: Exception) {
            // JSON and URI exceptions may include private names or provider paths.
            throw IllegalArgumentException("invalid_local_dns")
        }
    }

    private fun checkDocument(
        dns: JSONObject, outbounds: Map<String, JSONObject>, ruleSets: Set<String>, homeSsids: Set<String>,
    ): Boolean {
        dns.fields("final", "independent_cache", "reverse_mapping", "rules", "servers")
        require(dns.flag("independent_cache") && dns.flag("reverse_mapping"))
        require(dns.toString().toByteArray().size <= LocalRouteDocument.LIMIT)
        val servers = dns.array("servers", 64)
        val tags = mutableSetOf<String>()
        val transports = mutableSetOf<String>()
        val netBirdTags = mutableSetOf<String>()
        val bootstrap = mutableMapOf<String, String>()
        for (index in 0 until servers.length()) {
            val server = servers.getJSONObject(index)
            val tag = server.text("tag")
            require(tags.add(tag))
            if (!server.has("type")) {
                when (val address = server.text("address", 2048)) {
                    "rcode://success" -> {
                        server.fields("tag", "address")
                        // The SDK rewrites a matching DNS rule into a predefined answer.
                        // No transport with this tag survives for final or bootstrap.
                        continue
                    }
                    "local" -> {
                        server.fields("tag", "address", "detour")
                        outbound(server, "detour", "direct", outbounds).fields("tag", "type")
                    }
                    else -> {
                        server.fields("tag", "address", "address_resolver", "detour", "strategy")
                        val uri = https(address)
                        require(uri.rawQuery == null && uri.rawFragment == null)
                        serverHost(requireNotNull(uri.host).removeSurrounding("[", "]"))
                        uri.rawPath?.takeIf { it.isNotEmpty() }?.let(::path)
                        require(server.text("strategy") in strategies)
                        val resolver = server.text("address_resolver")
                        if (server.has("detour")) {
                            outbound(server, "detour", "direct", outbounds).fields("tag", "type")
                        } else {
                            // Legacy default-outbound HTTPS binds during construction.
                            require(resolver in transports)
                        }
                        bootstrap[tag] = resolver
                    }
                }
            } else when (server.text("type")) {
                "udp" -> {
                    server.fields("type", "tag", "server", "server_port", "detour")
                    require(serverHost(server.text("server", 253)))
                    server.number("server_port", 1..65535)
                    if (server.has("detour")) outbound(server, "detour", "wireguard", outbounds)
                }
                "https" -> {
                    outbound(server, "detour", "selector", outbounds)
                    if (serverHost(server.text("server", 253))) {
                        server.fields("type", "tag", "server", "path", "detour")
                        if (server.has("path")) path(server.text("path", 2048))
                    } else {
                        server.fields("type", "tag", "server", "server_port", "path", "domain_resolver", "detour")
                        server.number("server_port", 1..65535)
                        path(server.text("path", 2048))
                        val binding = server.getJSONObject("domain_resolver")
                        binding.fields("server", "strategy")
                        require(binding.text("strategy") in strategies)
                        bootstrap[tag] = binding.text("server")
                    }
                }
                "netbird" -> {
                    server.fields("type", "tag", "outbound")
                    outbound(server, "outbound", "netbird", outbounds)
                    netBirdTags.add(tag)
                }
                else -> error("unsupported_dns_server")
            }
            transports.add(tag)
        }
        require(dns.text("final") in transports)
        // Explicit detours and typed HTTPS can reference a later transport.
        // Each server has at most one bootstrap edge, bounded by 64 servers.
        for (start in bootstrap.keys) {
            var current: String? = start
            var remaining = transports.size
            while (current != null) {
                require(current in transports && remaining-- > 0)
                current = bootstrap[current]
            }
        }

        val rules = dns.array("rules", 256)
        val order = if (netBirdTags.isEmpty()) null else NetBirdDnsOrder()
        val unconditional = mutableSetOf<Pair<String, Set<String>>>()
        val conditional = mutableSetOf<Pair<Pair<String, Set<String>>, Set<String>>>()
        for (index in 0 until rules.length()) {
            val rule = rules.getJSONObject(index)
            rule.fields("server", "strategy", "domain", "domain_suffix", "outbound", "rule_set", "network_type", "wifi_ssid")
            val server = rule.text("server")
            require(server in tags)
            if (rule.has("strategy")) require(rule.text("strategy") == "ipv4_only")
            val kind = matchers.single(rule::has)
            val values = when (kind) {
                "outbound" -> rule.texts(kind, 1).also { require(it.single() == "any") }
                "rule_set" -> rule.texts(kind, 128).also { require(ruleSets.containsAll(it)) }
                else -> rule.texts(kind, 2048, 254).also { names ->
                    for (name in names) {
                        val domain = if (kind == "domain_suffix") name.removePrefix(".") else name
                        require(!domain.endsWith('.') && '_' !in domain)
                        host(domain, literal = false)
                    }
                }
            }
            // Preserve first-match order. An identical unconditional rule masks
            // every later variant, including a network-specific exception.
            val predicate = kind to values.toSet()
            require(predicate !in unconditional)
            val scope = if (rule.has("network_type") || rule.has("wifi_ssid")) {
                require(kind == "domain" || kind == "domain_suffix")
                require(rule.texts("network_type", 1).single() == "wifi")
                val ssids = rule.texts("wifi_ssid", 64, 32).toSet()
                require(homeSsids.containsAll(ssids) && conditional.add(predicate to ssids))
                ssids
            } else {
                unconditional.add(predicate)
                null
            }
            order?.add(server in netBirdTags, kind, values, scope)
        }
        return order?.validate(dns.text("final") in netBirdTags) ?: true
    }

    private fun outbound(
        server: JSONObject, key: String, kind: String, outbounds: Map<String, JSONObject>,
    ): JSONObject {
        val tag = server.text(key)
        val node = requireNotNull(outbounds[tag])
        require(node.text("tag") == tag && node.text("type") == kind)
        return node
    }

    private fun serverHost(value: String): Boolean {
        host(value)
        if (!InetAddresses.isNumericAddress(value)) {
            require(!value.endsWith('.') && '_' !in value)
            return false
        }
        val address = InetAddresses.parseNumericAddress(value)
        require((address is Inet6Address) == (':' in value) && (':' in value || address.hostAddress == value))
        return true
    }

    private fun path(value: String) {
        require(value.startsWith('/') && !value.startsWith("//") && '%' !in value && '\\' !in value)
        require(value.all { it.code in 33..126 } && value.split('/').none { it == "." || it == ".." })
        val parsed = URI(value)
        require(parsed.rawPath == value && parsed.rawQuery == null && parsed.rawFragment == null)
    }
}

/** Check first-match ownership without changing the source order. Each explicit
 * name contributes two cases: its apex and its otherwise unlisted children.
 * A listed child will be checked separately with all inherited suffixes. */
private class NetBirdDnsOrder {
    private class Name {
        val apex = BitSet()
        val children = BitSet()
    }

    private val names = mutableMapOf<String, Name>()
    private val privateRules = BitSet()
    private val possibleInterceptions = BitSet()
    private val networks = mutableMapOf<String, Int>()
    private val allNetworks = BitSet()
    private val scopes = mutableListOf<BitSet>()

    fun add(netBird: Boolean, kind: String, values: List<String>, ssids: Set<String>?) {
        val index = scopes.size
        scopes.add(if (ssids == null) allNetworks else BitSet().apply {
            for (ssid in ssids) set(networks.getOrPut(ssid) { networks.size + 1 })
        })
        if (kind == "outbound" || kind == "rule_set") {
            // Neither matcher proves a name is protected, but either may intercept it.
            if (!netBird) possibleInterceptions.set(index)
            return
        }
        if (netBird) privateRules.set(index)
        for (value in values) {
            // sing-box lowercases the query, not the configured matcher.
            val raw = value.removePrefix(".")
            val key = raw.lowercase()
            if (netBird) require(raw == key)
            val name = names.getOrPut(key) { Name() }
            if (!value.startsWith('.')) name.apex.set(index)
            if (kind == "domain_suffix") name.children.set(index)
        }
    }

    fun validate(privateFinal: Boolean): Boolean {
        if (privateRules.isEmpty) return true
        var protectedWithoutWifi = true
        // Bit zero covers mobile, unknown SSIDs and networks without Wi-Fi exceptions.
        allNetworks.set(0, networks.size + 1)
        for ((key, name) in names) {
            val inherited = BitSet()
            inherited.or(possibleInterceptions)
            // Walk only label boundaries of this validated name (at most 253 bytes).
            var dot = key.indexOf('.')
            while (dot >= 0) {
                names[key.substring(dot + 1)]?.let { inherited.or(it.children) }
                dot = key.indexOf('.', dot + 1)
            }
            // Always validate both matches, even after finding an unsafe
            // projection. A shadowed source rule still rejects the document.
            if (!checkMatches(inherited, name.apex, privateFinal)) protectedWithoutWifi = false
            if (!checkMatches(inherited, name.children, privateFinal)) protectedWithoutWifi = false
        }
        return protectedWithoutWifi
    }

    private fun checkMatches(inherited: BitSet, local: BitSet, privateFinal: Boolean): Boolean {
        val matches = BitSet()
        matches.or(inherited)
        matches.or(local)
        if (!matches.intersects(privateRules)) return true
        // In reverse order each earlier match replaces the first possible answer
        // only on its own SSIDs. At most 256 rules, regardless of list lengths.
        val declared = BitSet()
        val intercepted = BitSet()
        var index = matches.previousSetBit(matches.length() - 1)
        while (index >= 0) {
            val scope = scopes[index]
            if (privateRules[index]) {
                declared.or(scope)
                intercepted.andNot(scope)
            } else {
                intercepted.or(scope)
            }
            index = matches.previousSetBit(index - 1)
        }
        require(!intercepted.intersects(declared))
        // Bit zero contains exactly the unconditional rules retained while
        // home proof is pending or absent. A public rule (including one with
        // an opaque matcher) can intercept even a private final resolver.
        return !intercepted[0] && (declared[0] || privateFinal)
    }
}
