package io.syn443.android.vpn

import android.net.InetAddresses
import io.syn443.decision.AdaptiveRuntime
import io.syn443.decision.PathFeature
import io.syn443.policy.RestrictedNetBirdPolicy
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import org.json.JSONArray
import org.json.JSONObject
import java.net.URI

/** Static transport constraints only. Never grant a route or infer actual reachability. */
internal object TransportPaths {
    private data class Path(
        val tcp: Boolean = true,
        val udp: Boolean = true,
        val ipv6: Boolean = true,
        val vlessExit: Boolean = false,
        val hops: Int = 0,
        val levels: Int = 0,
        val netBirdExit: Boolean = false,
        val ipv6Probe: Boolean = ipv6,
        val usesAdaptive: Boolean = false,
        // Mixed groups cannot promise IPv6 on every branch, but some
        // members can still carry it. Only a known IPv4-only exit needs a drop.
        val onlyIPv4: Boolean = !ipv6,
        val onlyNetBird: Boolean = false,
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

    private val dnsLabel = Regex("[a-zA-Z0-9_-]{1,63}")
    private val localTransports = setOf("direct", "vless", "selector", "urltest", "netbird")

    // UDPTest sends an A question to a literal server, which can itself be IPv6.
    // Do not look up a name or silently replace an invalid question with the SDK default.
    private fun udpProbeNeedsIPv6(target: String): Boolean {
        val invalid = "invalid_urltest_udp_target"
        val uri = requireNotNull(runCatching { URI(target) }.getOrNull()) { invalid }
        val host = requireNotNull(uri.host) { invalid }.removeSurrounding("[", "]")
        val ipv6 = ':' in host
        require(uri.scheme == "udp" && uri.rawUserInfo == null && uri.rawFragment == null &&
            (uri.rawPath == "" || uri.rawPath == "/") && uri.rawAuthority.startsWith("[") == ipv6 &&
            !uri.rawAuthority.endsWith(":") && (uri.port == -1 || uri.port in 1..65535) &&
            '%' !in uri.rawAuthority) { invalid }
        val address = requireNotNull(runCatching { InetAddresses.parseNumericAddress(host) }.getOrNull()) { invalid }
        require((ipv6 || host == address.hostAddress) && !address.isAnyLocalAddress && !address.isMulticastAddress) { invalid }
        uri.rawQuery?.let { query ->
            require(query.startsWith("name=")) { invalid }
            val name = requireNotNull(uri.query) { invalid }.removePrefix("name=")
            require(name.length in 1..253 && name.removeSuffix(".").split('.').all(dnsLabel::matches)) { invalid }
        }
        // Android can collapse an IPv4-mapped literal to an Inet4Address.
        return ipv6
    }

    // Network() decides whether the engine schedules a probe. An advertised
    // socket can still be unusable through the selected detour.
    private data class UdpProbe(val guaranteed: Boolean, val supported: Boolean, val ipv6: Boolean)

    private fun validateUdpProbes(nodes: Map<String, JSONObject>, paths: Map<String, Path>) {
        val networks = mutableMapOf<String, UdpProbe>()
        val members = mutableMapOf<String, UdpProbe>()
        val skipped = UdpProbe(guaranteed = false, supported = true, ipv6 = true)
        fun choices(branches: List<UdpProbe>) = UdpProbe(branches.all { it.guaranteed },
            branches.all { it.supported }, branches.all { it.ipv6 })
        fun network(tag: String): UdpProbe = networks.getOrPut(tag) {
            val node = nodes.getValue(tag)
            val type = node.text("type")
            val path = paths.getValue(tag)
            when {
                type == "selector" -> choices(node.list("outbounds").map(::network))
                type == "http" || type == "ssh" || type == "syn443-adaptive" -> skipped
                (type == "socks" || type == "vless") && node.list("network").let { it.isNotEmpty() && "udp" !in it } ->
                    skipped
                else -> UdpProbe(true, path.udp, path.ipv6Probe)
            }
        }
        // RealTag unwraps one group to Now(). A selector delegates Network()
        // to its choice, whereas a URLTest advertises both networks itself.
        fun member(tag: String): UdpProbe = members.getOrPut(tag) {
            val node = nodes.getValue(tag)
            if (node.text("type") == "urltest") choices(node.list("outbounds").map(::network))
            else network(tag)
        }
        for (group in nodes.values) {
            if (group.text("type") != "urltest") continue
            val target = group.opt("udp_url") ?: ""
            require(target is String) { "invalid_urltest_udp_target" }
            if (target.isEmpty()) continue
            val ipv6 = udpProbeNeedsIPv6(target)
            val probes = group.list("outbounds").map(::member)
            require(probes.any { it.guaranteed } && probes.all { it.supported }) { "urltest_udp_unavailable" }
            if (ipv6) require(probes.all { it.ipv6 }) { "urltest_ipv6_unavailable" }
        }
    }

    // Match sing-box NormalizeXHTTPMode (Go strings.TrimSpace). Validate only:
    // an omitted or empty download mode inherits the upload mode in the SDK.
    private fun JSONObject.xhttpMode(): String {
        val raw = opt("mode") ?: return ""
        require(raw is String) { "invalid_xhttp_mode" }
        val mode = raw.trim { Character.isSpaceChar(it) || it in '\t'..'\r' || it == '\u0085' }
        return when (mode) {
            "", "auto", "packet-up", "stream-up", "stream-one" -> mode
            else -> throw IllegalArgumentException("invalid_xhttp_mode")
        }
    }

    // Pinned XHTTP chooses the HTTP version independently for each direction.
    // REALITY always uses h2. Ordinary TLS looks only at the first ALPN token.
    private fun usesHTTP3(endpoint: JSONObject): Boolean {
        val tls = endpoint.optJSONObject("tls") ?: return false
        tls.canonical("alpn", "enabled", "reality")
        val reality = tls.optJSONObject("reality")
        reality?.canonical("enabled")
        return tls.opt("enabled") == true && reality?.opt("enabled") != true &&
            tls.list("alpn").firstOrNull() == "h3"
    }

    private fun requireCarrier(prefix: Path, udp: Boolean) {
        require(if (udp) prefix.udp else prefix.tcp) { "vless_carrier_unavailable" }
    }

    // The prefix carries the connection to the proxy. Its payload can use
    // different protocols (e.g. VLESS UDP packets over a TCP connection).
    private class ProxyHop(
        private val type: String,
        private val ipv6Server: Boolean,
        private val h3: Boolean,
        private val payload: Path,
        val xhttp: JSONObject?,
    ) {
        private val tcpOnly = if (type == "socks" && payload.udp) payload.copy(udp = false) else payload

        fun through(prefix: Path): Path {
            if (ipv6Server) require(prefix.ipv6) { "ipv6_entry_unavailable" }
            when (type) {
                "vless" -> requireCarrier(prefix, h3)
                "socks" -> {
                    require(prefix.tcp) { "socks_control_unavailable" }
                    if (!prefix.udp) return tcpOnly
                }
                else -> require(prefix.tcp) { "tcp_entry_unavailable" }
            }
            return payload
        }
    }

    private fun proxyHop(node: JSONObject, networks: List<String> = node.list("network")): ProxyHop {
        val type = node.text("type")
        if (type == "vless" || type == "socks") {
            require(networks.all { it == "tcp" || it == "udp" }) { "invalid_payload_network" }
        }
        fun allows(kind: String) = networks.isEmpty() || kind in networks
        val transport = if (type == "vless") node.optJSONObject("transport") else null
        transport?.canonical("type")
        val xhttp = transport?.takeIf { it.text("type") == "xhttp" }
        if (xhttp != null) {
            xhttp.canonical("mode", "download")
            // A stream-one upload would silently discard a separate download.
            require(xhttp.xhttpMode() != "stream-one" || xhttp.isNull("download")) { "xhttp_download_ignored" }
        }
        val h3 = type == "vless" && usesHTTP3(node) && xhttp != null
        val payload = when (type) {
            "vless" -> Path(tcp = allows("tcp"), udp = allows("udp"), vlessExit = true)
            "socks" -> {
                val v5 = node.text("version") in setOf("", "5")
                Path(tcp = allows("tcp"), udp = v5 && allows("udp"), ipv6 = v5)
            }
            "http", "ssh" -> {
                if (type == "ssh") require(!node.has("private_key_path")) { "ssh_inline_key_required" }
                Path(udp = false)
            }
            else -> error("invalid_transport")
        }
        return ProxyHop(type, ':' in node.text("server"), h3, payload, xhttp)
    }

    private fun validatePrefixes(runtime: AdaptiveRuntime, inspectProfile: ((String, JSONObject) -> Unit)?) {
        // Compile once per profile, including profiles that currently have no
        // reachable chain. The native registry supplies the preceding detour.
        val hops = runtime.catalogueProfiles().mapValues { (id, bytes) ->
            val node = JSONObject(bytes.toString(Charsets.UTF_8))
            inspectProfile?.invoke(id, node)
            proxyHop(node).also { require(it.xhttp?.has("download") != true) { "invalid_xhttp_download" } }
        }
        val physical = Path()
        runtime.graph.checkDeclaredChains { chain ->
            var prefix = physical
            for (id in chain) prefix = hops.getValue(id).through(prefix)
        }
    }

    // A bit for each of TCP4, TCP6, UDP4, UDP6. Keep the two explicit
    // requirements separate from possible matches: a domain by itself
    // doesn't request UDP or IPv6. Never expand a logical rule to DNF.
    private const val TCP = 0b0011
    private const val UDP = 0b1100
    private const val V4 = 0b0101
    private const val V6 = 0b1010
    private const val ALL = 0b1111

    private data class Traffic(val possible: Int = ALL, val networks: Int = 0, val ipv6: Int = 0) {
        fun combine(other: Traffic, intersection: Boolean): Traffic {
            val matches = if (intersection) possible and other.possible else possible or other.possible
            return Traffic(matches, (networks or other.networks) and matches, (ipv6 or other.ipv6) and matches)
        }
    }

    private val predicateFields = setOf("type", "action", "outbound", "invert", "ip_version", "network")
    private val guardFields = setOf("type", "invert", "ip_cidr")

    // Children inherit the parent's exit. Push inversion down through AND/OR
    // so a negative child never reverses its siblings' requirements.
    private fun logicalTraffic(rule: JSONObject, mesh: Boolean, negate: Boolean = false, depth: Int = 0): Traffic {
        // EngineConfig bounds JSON depth to 32 and every array to 4096.
        require(depth <= 16) { "invalid_logical_route" }
        rule.canonical("type", "mode", "rules", "network", "ip_version", "ip_cidr", "invert")
        val invert = rule.opt("invert")
        require(!rule.has("invert") || invert is Boolean) { "invalid_route_invert" }
        val negative = negate != (invert == true)
        if (rule.opt("type") == "logical") {
            val mode = rule.opt("mode")
            val children = rule.optJSONArray("rules")
            require((mode == "and" || mode == "or") && children != null && children.length() in 1..4096) {
                "invalid_logical_route"
            }
            val intersection = (mode == "and") != negative
            var result = if (intersection) Traffic() else Traffic(0)
            var guard = mesh && !negative && !intersection
            for (index in 0 until children.length()) {
                val child = requireNotNull(children.optJSONObject(index)) { "invalid_logical_route" }
                result = result.combine(logicalTraffic(child, mesh, negative, depth + 1), intersection)
                guard = guard && child.has("ip_cidr") && child.opt("invert") != true &&
                    child.keys().asSequence().all { it in guardFields } && child.list("ip_cidr").isNotEmpty()
            }
            // An OR of plain IPv4 and IPv6 CIDRs is the same closed NetBird
            // guard as a single mixed ip_cidr list. A versioned leaf isn't.
            return if (guard && result.possible == ALL) result.copy(ipv6 = 0) else result
        }

        val networks = rule.list("network")
        val version = rule.opt("ip_version")
        val hasOther = rule.keys().asSequence().any { it !in predicateFields }
        // The complement of a port, domain or CIDR is not one transport
        // or address family. It can keep a branch possible without making
        // either feature mandatory.
        var result = if (negative && !hasOther) Traffic(0) else Traffic()
        if (networks.isNotEmpty()) {
            val tcp = if (("tcp" in networks) != negative) TCP else 0
            val udp = if (("udp" in networks) != negative) UDP else 0
            val mask = tcp or udp
            result = result.combine(Traffic(mask, networks = mask), !negative)
        }
        if (version == 4 || version == 6) {
            val mask = if ((version == 6) != negative) V6 else V4
            result = result.combine(Traffic(mask, ipv6 = mask and V6), !negative)
        }
        if (!negative && rule.has("ip_cidr")) {
            val prefixes = rule.list("ip_cidr")
            val v4 = prefixes.any { ':' !in it && '.' in it }
            val v6 = prefixes.any { ':' in it }
            // A domain can be an alternative to a CIDR in the same leaf.
            val onlyPrefixes = rule.keys().asSequence().all { it == "ip_cidr" || it in predicateFields }
            val mask = if (!onlyPrefixes || v4 == v6) ALL else if (v6) V6 else V4
            val reserved = mesh && !rule.has("ip_version") && v4 && v6
            result = result.combine(Traffic(mask, ipv6 = if (v6 && !reserved) V6 else 0), true)
        }
        return result
    }

    class Capabilities(
        val overlayTags: Set<String>, val ipv6Tags: Set<String>, val tcpTags: Set<String>,
        val onlyIPv4Tags: Set<String> = emptySet(),
        val onlyNetBirdTags: Set<String> = emptySet(),
        val udpTags: Set<String>, val lookupResolvers: Set<String>,
    )

    // Only declared bootstrap lookups are dependencies. The resolver for
    // application queries (dns.final), an SNI, or the hostname passed to a
    // remote carrier is not evidence of a local lookup.
    private data class Endpoint(val resolver: Boolean, val tag: String)

    // The local importer has already checked URL safety and the exact field sets.
    // Project only the transport facts for legacy addresses, leaving the source intact.
    private fun localServer(
        server: JSONObject, paths: Map<String, JSONObject>, defaultPath: String, previous: Set<String>,
    ): JSONObject {
        val invalid = "invalid_local_dns_transport"
        server.canonical("type", "tag", "detour", "server", "domain_resolver", "address", "address_resolver", "outbound")
        val tag = server.text("tag")
        require(tag.isNotBlank() && (!server.has("detour") || server.text("detour").isNotBlank())) { invalid }
        if (server.has("type")) {
            require(!server.has("address") && !server.has("address_resolver")) { invalid }
            when (server.text("type")) {
                "https", "udp" -> require(server.text("server").isNotBlank() && !server.has("outbound")) { invalid }
                "netbird" -> require(!server.has("detour") && !server.has("server") && !server.has("domain_resolver")) { invalid }
                else -> throw IllegalArgumentException(invalid)
            }
            return server
        }
        require(!server.has("server") && !server.has("domain_resolver") && !server.has("outbound")) { invalid }
        val address = server.text("address")
        val projected = JSONObject().put("tag", tag)
        if (server.has("detour")) projected.put("detour", server.text("detour"))
        if (server.has("address_resolver")) {
            val resolver = server.text("address_resolver")
            require(resolver.isNotBlank()) { invalid }
            // Legacy default-outbound DNS resolves its bootstrap transport in
            // the constructor, before later DNS transports have been created.
            if (!server.has("detour")) require(resolver in previous) { "missing_domain_resolver" }
            projected.put("domain_resolver", resolver)
        }
        when {
            address == "rcode://success" -> {
                require(!server.has("detour") && !server.has("address_resolver")) { invalid }
                projected.put("type", "rcode")
            }
            address == "local" -> {
                val direct = paths[server.text("detour")]
                require(!server.has("address_resolver") && (!server.has("detour") ||
                    (direct != null && direct.text("type") == "direct" && !direct.has("detour")))) { invalid }
                projected.put("type", "local")
            }
            address.startsWith("https://") -> {
                val host = requireNotNull(runCatching { URI(address).host }.getOrNull()) { invalid }.removeSurrounding("[", "]")
                require(server.has("detour") || server.has("address_resolver") || InetAddresses.isNumericAddress(host)) {
                    "missing_domain_resolver"
                }
                projected.put("type", "https").put("server", host)
            }
            else -> {
                val host = if (InetAddresses.isNumericAddress(address)) address else {
                    val uri = requireNotNull(runCatching { URI("udp://" + address) }.getOrNull()) { invalid }
                    require(uri.port in 1..65535 && uri.rawUserInfo == null && uri.rawPath.isEmpty() &&
                        uri.rawQuery == null && uri.rawFragment == null) { invalid }
                    requireNotNull(uri.host) { invalid }.removeSurrounding("[", "]")
                }
                require(InetAddresses.isNumericAddress(host)) { invalid }
                projected.put("type", "udp").put("server", host)
            }
        }
        // The SDK upgrades legacy remote DNS without a detour to its default
        // outbound dialer. A typed remote server has no such implicit edge.
        if (!server.has("detour") && projected.text("type") in setOf("https", "udp")) {
            projected.put("detour", defaultPath)
        }
        return projected
    }

    private fun checkResolverDependencies(
        config: JSONObject, outbounds: Map<String, JSONObject>, servers: JSONArray,
        local: Boolean, wireGuard: LocalWireGuard?,
    ): Set<String> {
        val edges = mutableMapOf<Endpoint, MutableSet<Endpoint>>()
        val references = mutableSetOf<String>()
        val bootstrap = mutableMapOf<Endpoint, MutableSet<Endpoint>>()
        fun path(tag: String) = Endpoint(false, tag)
        fun dns(tag: String) = Endpoint(true, tag)
        fun link(from: Endpoint, to: Endpoint) {
            if (to.tag.isNotEmpty()) edges.getOrPut(from) { mutableSetOf() }.add(to)
        }
        fun resolver(node: JSONObject?, field: String): String {
            if (node == null) return ""
            node.canonical(field)
            val binding = when (val value = node.opt(field)) {
                null -> ""
                is String -> value
                is JSONObject -> {
                    value.canonical("server")
                    value.text("server")
                }
                else -> error("invalid_domain_resolver")
            }
            if (local && node.has(field)) {
                require(binding.isNotBlank()) { "missing_domain_resolver" }
                references.add(binding)
            }
            return binding
        }
        val fallback = resolver(config.optJSONObject("route"), "default_domain_resolver")
        fun needsName(host: String) = host.isNotEmpty() && !android.net.InetAddresses.isNumericAddress(host)
        for ((tag, node) in outbounds) {
            val from = path(tag)
            val type = node.text("type")
            if (type == "selector" || type == "urltest") {
                for (member in node.list("outbounds")) link(from, path(member))
                continue
            }
            val carrier = node.text("detour")
            link(from, path(carrier))
            if (wireGuard != null && tag == wireGuard.tag) {
                // WireGuard resolves a named peer before opening the UDP carrier.
                // A literal peer uses no DNS, even if a resolver was configured.
                if (wireGuard.resolver.isNotEmpty()) references.add(wireGuard.resolver)
                if (wireGuard.resolvePeer) link(from, dns(wireGuard.resolver))
                continue
            }
            if (type == "netbird") link(from, path(node.text("restricted_detour")))
            if (type !in setOf("socks", "http", "ssh", "vless")) continue
            val explicit = resolver(node, "domain_resolver")
            val binding = explicit.ifEmpty { fallback }
            // A local VLESS detour normally receives the remote name. An
            // explicit resolver wraps that detour in the SDK's resolve dialer.
            if ((carrier.isEmpty() || local && explicit.isNotEmpty()) && needsName(node.text("server"))) {
                link(from, dns(binding))
            }
            val transport = node.optJSONObject("transport")
            if (transport?.opt("type") == "xhttp") {
                val download = transport.optJSONObject("download") ?: continue
                val prefix = download.text("detour").ifEmpty { carrier }
                link(from, path(prefix))
                if (prefix.isEmpty() && needsName(download.text("server"))) link(from, dns(binding))
            }
        }
        val declared = mutableSetOf<String>()
        val predefined = mutableSetOf<String>()
        // Only an omitted DNS block receives the engine's local resolver.
        if (!config.has("dns")) declared.add("physical-dns")
        for (i in 0 until servers.length()) {
            val server = servers.getJSONObject(i)
            server.canonical("tag", "domain_resolver")
            val tag = server.text("tag")
            if (server.opt("type") == "netbird") {
                // Native DNS obtains the peer client by exact outbound tag, even
                // when a selector would always route to that same peer.
                server.canonical("outbound")
                val peer = (server.opt("outbound") as? String).orEmpty()
                require(peer.isNotEmpty() && outbounds[peer]?.opt("type") == "netbird") {
                    "invalid_netbird_dns_outbound"
                }
                if (tag.isNotEmpty()) link(dns(tag), path(peer))
            }
            if (tag.isEmpty()) continue
            require(declared.add(tag)) { "duplicate_dns_server" }
            if (local && server.text("type") == "rcode") {
                predefined.add(tag)
                continue
            }
            val from = dns(tag)
            val carrier = server.text("detour")
            link(from, path(carrier))
            val explicit = if (local) resolver(server, "domain_resolver") else null
            // The DNS manager requires declared bootstrap transports to start
            // first, even for an IP literal. Keep that ordering graph separate
            // from actual lookups so a numeric host cannot invent a dial cycle.
            if (!explicit.isNullOrEmpty()) bootstrap.getOrPut(from) { mutableSetOf() }.add(dns(explicit))
            if (server.text("type") in setOf("udp", "tcp", "tls", "https", "quic", "h3") &&
                needsName(server.text("server"))) {
                val binding = explicit ?: resolver(server, "domain_resolver")
                // A detour can resolve its remote target. Do not add the
                // default local lookup to that path without an explicit binding.
                link(from, dns(if (carrier.isEmpty() && binding.isEmpty()) fallback else binding))
            }
        }
        if (local) {
            val dns = config.optJSONObject("dns")
            if (dns?.has("final") == true) references.add(dns.text("final"))
            dns?.optJSONArray("rules")?.let { rules ->
                for (i in 0 until rules.length()) {
                    val rule = rules.getJSONObject(i)
                    if (!rule.has("server")) continue
                    val target = rule.text("server")
                    require(target in declared && (target !in predefined || rule.text("action") in setOf("", "route"))) {
                        "missing_domain_resolver"
                    }
                }
            }
            // rcode://success is rewritten into a predefined answer. There
            // will be no corresponding transport for final or bootstrap use.
            declared.removeAll(predefined)
            require(declared.containsAll(references)) { "missing_domain_resolver" }
            checkResolverGraph(bootstrap, declared)
        }
        checkResolverGraph(edges, declared)
        if (local || declared.isEmpty()) return emptySet()

        // Validate every dependency above, but only report resolvers a
        // live route, a configured probe or the DNS manager could select.
        // Keep DNS and outbound tags distinct, even if they have the same text.
        val used = linkedSetOf<Endpoint>()
        val pending = java.util.ArrayDeque<Endpoint>()
        fun use(node: Endpoint) {
            if (node.tag.isNotEmpty() && used.add(node)) pending.addLast(node)
        }
        fun targets(rows: JSONArray?, field: String, resolver: Boolean = false) {
            if (rows == null) return
            for (i in 0 until rows.length()) {
                val row = rows.optJSONObject(i) ?: continue
                val tag = row.opt(field) as? String ?: continue
                if (field == "outbound" && row.has("action") && row.optString("action") !in setOf("", "route")) continue
                use(Endpoint(resolver, tag))
            }
        }
        val route = config.optJSONObject("route")
        val finalPath = route?.opt("final") as? String
        use(path(finalPath.orEmpty().ifEmpty { outbounds.keys.firstOrNull().orEmpty() }))
        targets(route?.optJSONArray("rules"), "outbound")
        targets(route?.optJSONArray("rule_set"), "download_detour")
        targets(config.optJSONArray("route_checks"), "outbound")
        // URL tests and the overlay can start independently of route matches.
        for ((tag, node) in outbounds) {
            if (node.opt("type") == "urltest" || node.opt("type") == "netbird") use(path(tag))
        }
        val block = config.optJSONObject("dns")
        targets(block?.optJSONArray("rules"), "server", resolver = true)
        // Older signed documents sometimes omit final. The manager then
        // chooses the first transport. This is only an overlap warning and
        // never establishes private coverage for a managed name.
        val last = block?.opt("final") as? String
        use(dns(last.orEmpty().ifEmpty { servers.optJSONObject(0)?.optString("tag").orEmpty() }))
        while (pending.isNotEmpty()) edges[pending.removeFirst()].orEmpty().forEach(::use)
        return used.filter { it.resolver && it.tag in declared }.mapTo(linkedSetOf()) { it.tag }
    }

    private fun checkResolverGraph(edges: Map<Endpoint, Set<Endpoint>>, declared: Set<String>) {
        // An imported DNS graph can be much deeper than a proxy chain.
        // Iterative topological removal bounds work to vertices plus edges.
        val incoming = mutableMapOf<Endpoint, Int>()
        for ((from, targets) in edges) {
            incoming.putIfAbsent(from, 0)
            for (to in targets) {
                if (to.resolver) require(to.tag in declared) { "missing_domain_resolver" }
                incoming[to] = (incoming[to] ?: 0) + 1
            }
        }
        val ready = java.util.ArrayDeque<Endpoint>()
        for ((node, count) in incoming) if (count == 0) ready.add(node)
        var visited = 0
        while (ready.isNotEmpty()) {
            val next = ready.removeFirst()
            visited++
            for (to in edges[next].orEmpty()) {
                val remaining = incoming.getValue(to) - 1
                incoming[to] = remaining
                if (remaining == 0) ready.add(to)
            }
        }
        require(visited == incoming.size) { "resolver_cycle" }
    }

    fun validate(
        config: JSONObject,
        adaptive: AdaptiveRuntime? = null,
        inspectProfile: ((String, JSONObject) -> Unit)? = null,
    ): Capabilities = validateGraph(config, adaptive, inspectProfile, local = false)

    /** Only for a locally reviewed configuration after the network branch was projected. */
    fun validateLocalRoutes(config: JSONObject): Capabilities =
        validateGraph(config, null, null, local = true)

    private fun validateGraph(
        config: JSONObject, adaptive: AdaptiveRuntime?, inspectProfile: ((String, JSONObject) -> Unit)?,
        local: Boolean,
    ): Capabilities {
        val runtime by lazy(LazyThreadSafetyMode.NONE) {
            val decoded = adaptive ?: AdaptiveRuntime.decode(config.getJSONObject("adaptive_routes").toString().toByteArray(Charsets.UTF_8))
            validatePrefixes(decoded, inspectProfile)
            decoded
        }
        val nodes = config.getJSONArray("outbounds")
        val byTag = (0 until nodes.length()).map(nodes::getJSONObject)
            .associateByTo(linkedMapOf<String, JSONObject>()) { it.text("tag") }
        require(byTag.size == nodes.length()) { "duplicate_transport" }
        val wireGuard = if (local) {
            config.canonical("endpoints", "outbounds")
            require(!config.has("adaptive_routes") && !config.has("route_failover") && nodes.length() in 1..64 &&
                byTag.all { (tag, node) ->
                    tag.isNotBlank() && node.text("type") in localTransports && !node.has("restricted_detour")
                }) {
                "invalid_local_transport"
            }
            LocalWireGuard.read(config)
        } else null
        if (wireGuard != null) {
            require(wireGuard.tag !in byTag) { "duplicate_transport" }
            byTag[wireGuard.tag] = config.getJSONArray("endpoints").getJSONObject(0)
        }
        val visiting = mutableSetOf<String>()
        val cache = mutableMapOf<String, Path>()
        fun visit(tag: String, depth: Int): Path {
            require(depth <= 16) { "transport_graph_depth" }
            cache[tag]?.let { require(depth + it.levels <= 16) { "transport_graph_depth" }; return it }
            require(visiting.add(tag)) { "transport_cycle" }
            val node = requireNotNull(byTag[tag]) { "missing_transport" }
            node.canonical("type", "tag", "detour", "restricted_detour", "outbounds", "default", "connection_mode", "network",
                "server", "version", "transport", "tls", "direct_ice_timeout_seconds", "private_key_path")
            val type = node.text("type")
            // The optional branch is exclusive with an ordinary detour. Count
            // its full span even when a caller is inspecting a direct network.
            val restricted = node.has("restricted_detour")
            for (key in node.keys()) if (RestrictedNetBirdPolicy.isDirectReturnField(key)) {
                require(restricted && key == "direct_return_ipv4") { "ambiguous_transport_field" }
            }
            val detour = if (restricted) {
                require(byTag.values.count { it.opt("type") == "netbird" } == 1) {
                    "one NetBird identity per native process"
                }
                RestrictedNetBirdPolicy.parseOutbound(Json.parseToJsonElement(node.toString()).jsonObject).restrictedDetour
            } else node.text("detour")
            val path = if (type == "selector" || type == "urltest") {
                require(detour.isEmpty())
                // Native probeOutbound.Members is a string array even for a single member.
                require(node.opt("outbounds") is JSONArray) { "invalid_group_members" }
                val members = node.list("outbounds")
                require(members.isNotEmpty() && members.size == members.toSet().size) { "invalid_group_members" }
                require(node.text("default").let { it.isEmpty() || it in members })
                val branches = members.map { visit(it, depth + 1) }
                Path(branches.all { it.tcp }, branches.all { it.udp }, branches.all { it.ipv6 },
                    branches.all { it.vlessExit }, branches.maxOf { it.hops }, 1 + branches.maxOf { it.levels },
                    netBirdExit = branches.any { it.netBirdExit }, ipv6Probe = branches.all { it.ipv6Probe },
                    usesAdaptive = branches.any { it.usesAdaptive },
                    onlyIPv4 = branches.all { it.onlyIPv4 }, onlyNetBird = branches.all { it.onlyNetBird })
            } else {
                val prefix = if (detour.isEmpty()) Path() else visit(detour, depth + 1)
                var usesAdaptive = type == "syn443-adaptive" || prefix.usesAdaptive
                var hops = prefix.hops + if (type in setOf("http", "socks", "ssh", "vless", "netbird") ||
                    local && type == "wireguard") 1 else 0
                require(hops <= 4) { "transport_hop_limit" }
                var levels = if (detour.isEmpty()) 0 else prefix.levels + 1
                if (type in setOf("direct", "syn443-adaptive", "netbird") && ':' in node.text("server")) {
                    require(prefix.ipv6) { "ipv6_entry_unavailable" }
                }
                val networks = node.list("network")
                val result = when (type) {
                    "direct" -> prefix.copy(vlessExit = false, onlyNetBird = false)
                    "wireguard" -> {
                        if (!local) error("invalid_transport")
                        require(wireGuard != null && tag == wireGuard.tag &&
                            byTag[detour]?.opt("type") == "urltest" && prefix.vlessExit && !prefix.usesAdaptive) {
                            "unsafe_wireguard_path"
                        }
                        require(prefix.udp) { "wireguard_udp_unavailable" }
                        require(!wireGuard.peerRequiresIPv6 || prefix.ipv6) { "wireguard_ipv6_unavailable" }
                        Path(ipv6 = wireGuard.ipv6)
                    }
                    "syn443-adaptive" -> {
                        val group = node.text("group")
                        val ipv6 = !runtime.hasIPv4OnlyExit(group, tag)
                        // A hostname probe can succeed over IPv4 even when the
                        // group requires every reachable exit to support IPv6.
                        require(ipv6 || PathFeature.IPV6 !in requireNotNull(runtime.graph.groupInfo(group)).features) {
                            "route_ipv6_unavailable"
                        }
                        Path(tcp = !runtime.hasNonTcpExit(group, tag), udp = false, ipv6 = ipv6,
                            onlyIPv4 = !ipv6 && runtime.onlyIPv4Exits(group, tag))
                    }
                    "netbird" -> {
                        val direct = node.optString("connection_mode", "direct") == "direct"
                        if (node.has("direct_ice_timeout_seconds")) {
                            val seconds = node.get("direct_ice_timeout_seconds")
                            require(direct && seconds is Int && seconds in 2..30) { "invalid_direct_ice_timeout" }
                        }
                        require(if (direct && !restricted) detour.isEmpty()
                            else prefix.vlessExit && prefix.tcp && !prefix.usesAdaptive) { "unsafe_overlay_path" }
                        Path(ipv6 = false, netBirdExit = true, onlyNetBird = true)
                    }
                    "vless", "socks", "http", "ssh" -> {
                        val proxy = proxyHop(node, networks)
                        val payload = proxy.through(prefix)
                        val xhttp = proxy.xhttp
                        if (xhttp != null && !xhttp.isNull("download")) {
                            val download = requireNotNull(xhttp.optJSONObject("download")) { "invalid_xhttp_download" }
                            download.canonical("detour", "server", "server_port", "tls", "mode")
                            download.xhttpMode()
                            val address = download.text("server")
                            val port = download.opt("server_port")
                            require(address.isNotBlank() && port is Int && port in 1..65535) { "invalid_xhttp_download" }
                            // Only the dialer is inherited. An explicit tag replaces that
                            // prefix, so count the longer branch, never their sum.
                            val alternate = download.text("detour")
                            val down = if (alternate.isEmpty()) prefix else visit(alternate, depth + 1)
                            if (alternate.isNotEmpty()) {
                                usesAdaptive = usesAdaptive || down.usesAdaptive
                                hops = maxOf(hops, 1 + down.hops)
                                levels = maxOf(levels, 1 + down.levels)
                                require(hops <= 4) { "transport_hop_limit" }
                            }
                            if (':' in address) require(down.ipv6) { "ipv6_entry_unavailable" }
                            requireCarrier(down, usesHTTP3(download))
                        }
                        payload
                    }
                    else -> error("invalid_transport")
                }
                result.copy(hops = hops, levels = levels, usesAdaptive = usesAdaptive)
            }
            require(depth + path.levels <= 16) { "transport_graph_depth" }
            visiting.remove(tag)
            cache[tag] = path
            return path
        }
        byTag.keys.forEach { visit(it, 0) }
        // URLTest runs its own TCP probes, even when route_checks is absent.
        // A direct alias inside a group may resolve to an incompatible prefix.
        for ((tag, node) in byTag) {
            if (node.text("type") != "urltest") continue
            node.canonical("url", "udp_url")
            val path = cache.getValue(tag)
            require(path.tcp) { "urltest_tcp_unavailable" }
            val target = node.text("url")
            if (target.isNotEmpty()) {
                val uri = requireNotNull(runCatching { URI(target) }.getOrNull()) { "invalid_urltest_target" }
                val host = requireNotNull(uri.host) { "invalid_urltest_target" }
                require(uri.scheme in setOf("http", "https") && uri.userInfo == null && uri.fragment == null &&
                    !uri.rawAuthority.endsWith(":") && (uri.port == -1 || uri.port in 1..65535)) { "invalid_urltest_target" }
                if (':' in host) require(path.ipv6Probe) { "urltest_ipv6_unavailable" }
            }
        }
        validateUdpProbes(byTag, cache)
        config.canonical("dns", "route")
        val dns = config.optJSONObject("dns")
        require(!config.has("dns") || dns != null) { "invalid_dns" }
        dns?.canonical("servers")
        val originalServers = dns?.optJSONArray("servers")
        require(dns?.has("servers") != true || originalServers != null) { "invalid_dns_servers" }
        val declaredServers = if (local && originalServers != null) JSONArray().apply {
            val defaultPath = config.optJSONObject("route")?.text("final").orEmpty()
                .ifEmpty { nodes.getJSONObject(0).text("tag") }
            val previous = mutableSetOf<String>()
            for (index in 0 until originalServers.length()) {
                val server = localServer(originalServers.getJSONObject(index), byTag, defaultPath, previous)
                if (server.text("type") != "rcode") previous.add(server.text("tag"))
                put(server)
            }
        } else originalServers
        declaredServers?.let { servers ->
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
                val host = server.text("server")
                if (':' in host) require(path.ipv6) { "dns_ipv6_unavailable" }
                // Only a direct endpoint detour sends this literal to a WireGuard peer.
                // A proxy can resolve the name or dial the DNS server from its own exit.
                if (wireGuard != null && tag == wireGuard.tag && InetAddresses.isNumericAddress(host)) {
                    require(wireGuard.allows(InetAddresses.parseNumericAddress(host).address)) { "dns_wireguard_unavailable" }
                }
            }
        }
        val lookupResolvers = checkResolverDependencies(config, byTag, declaredServers ?: JSONArray(), local, wireGuard)
        // Only constrain explicit transport-specific routes. A general TCP-only
        // exit can still be used with UDP blocked by the engine.
        val route = config.optJSONObject("route")
        route?.canonical("rules", "final")
        if (local && route != null) {
            if (route.has("final")) visit(route.text("final"), 0)
            route.optJSONArray("rule_set")?.let { sets ->
                for (index in 0 until sets.length()) {
                    val item = sets.getJSONObject(index)
                    if (!item.has("download_detour")) continue
                    val path = visit(item.text("download_detour"), 0)
                    require(path.tcp) { "rule_set_tcp_unavailable" }
                    val host = requireNotNull(runCatching { URI(item.text("url")).host }.getOrNull()) { "invalid_rule_set_url" }
                    if (':' in host) require(path.ipv6) { "rule_set_ipv6_unavailable" }
                }
            }
        }
        route?.optJSONArray("rules")?.let { rules ->
            for (index in 0 until rules.length()) {
                val rule = rules.getJSONObject(index)
                rule.canonical("action", "outbound", "network", "ip_version", "ip_cidr", "invert", "type")
                if (rule.text("action") !in setOf("", "route")) continue
                val tag = rule.text("outbound")
                if (tag.isEmpty()) continue
                val path = visit(tag, 0)
                if (rule.opt("type") == "logical") {
                    val traffic = logicalTraffic(rule, byTag[tag]?.opt("type") == "netbird")
                    if (traffic.networks and UDP != 0) require(path.udp) { "route_udp_unavailable" }
                    if (traffic.networks and TCP != 0) require(path.tcp) { "route_tcp_unavailable" }
                    if (traffic.ipv6 != 0) require(path.ipv6) { "route_ipv6_unavailable" }
                    continue
                }
                val invert = rule.opt("invert")
                require(!rule.has("invert") || invert is Boolean) { "invalid_route_invert" }
                val networks = rule.list("network")
                // !(network in S && other conditions) always matches transports
                // outside S. Do not invert individual address predicates.
                val required = if (invert == true && networks.isNotEmpty()) {
                    listOf("tcp", "udp").filterNot { it in networks }
                } else networks
                if ("udp" in required) require(path.udp) { "route_udp_unavailable" }
                if ("tcp" in required) require(path.tcp) { "route_tcp_unavailable" }
                if (invert == true) {
                    // !(ip_version == 4 && ...) includes IPv6. A complemented
                    // CIDR alone does not identify a single address family.
                    if (rule.opt("ip_version") == 4) require(path.ipv6) { "route_ipv6_unavailable" }
                    continue
                }
                val prefixes = rule.list("ip_cidr")
                // Legacy overlay guards reserve both address families together.
                // Keep the original CIDRs routed to the same closed adapter.
                // Dropping one could expose it to the public default route.
                val reserved = !rule.has("ip_version") && byTag[tag]?.opt("type") == "netbird" &&
                    prefixes.any { ':' !in it && '.' in it } && prefixes.any { ':' in it }
                if (!reserved && (rule.opt("ip_version") == 6 || prefixes.any { ':' in it })) {
                    require(path.ipv6) { "route_ipv6_unavailable" }
                }
            }
        }
        return Capabilities(
            cache.filterValues { it.netBirdExit }.keys.toSet(),
            cache.filterValues { it.ipv6Probe }.keys.toSet(),
            cache.filterValues { it.tcp }.keys.toSet(),
            cache.filterValues { it.onlyIPv4 }.keys.toSet(),
            cache.filterValues { it.onlyNetBird }.keys.toSet(),
            cache.filterValues { it.udp }.keys.toSet(), lookupResolvers,
        )
    }
}
