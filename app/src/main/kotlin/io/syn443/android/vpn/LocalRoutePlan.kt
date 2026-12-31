package io.syn443.android.vpn

import android.content.Context
import android.content.pm.PackageManager
import android.net.InetAddresses
import android.os.Process
import io.syn443.android.vpn.LocalRouteDocument.array
import io.syn443.android.vpn.LocalRouteDocument.fields
import io.syn443.android.vpn.LocalRouteDocument.flag
import io.syn443.android.vpn.LocalRouteDocument.host
import io.syn443.android.vpn.LocalRouteDocument.https
import io.syn443.android.vpn.LocalRouteDocument.number
import io.syn443.android.vpn.LocalRouteDocument.prefix
import io.syn443.android.vpn.LocalRouteDocument.text
import io.syn443.android.vpn.LocalRouteDocument.texts
import io.syn443.policy.HomeWiFiProof
import java.io.File
import java.net.Inet4Address
import java.net.InetAddress
import java.security.MessageDigest
import kotlinx.serialization.json.Json
import org.json.JSONArray
import org.json.JSONObject

/** All fields come from the checked TUN. Android takes the point-to-point /30. */
internal class LocalTun private constructor(val address: String, val dns: String, val mtu: Int, val metered: Boolean) {
    companion object {
        fun read(tun: JSONObject, metered: Boolean): LocalTun {
            tun.fields("type", "tag", "mtu", "address", "stack", "auto_route", "strict_route", "endpoint_independent_nat")
            require(tun.text("type") == "tun" && tun.text("stack") == "gvisor" && tun.flag("strict_route") &&
                tun.flag("auto_route") && tun.flag("endpoint_independent_nat"))
            val cidr = tun.texts("address", 1).single()
            prefix(cidr)
            val client = InetAddresses.parseNumericAddress(cidr.substringBefore('/'))
            require(client is Inet4Address && client.isSiteLocalAddress && cidr.substringAfter('/').toInt() in 24..30)
            val bytes = client.address
            require((bytes[3].toInt() and 3) == 1)
            bytes[3] = (bytes[3] + 1).toByte()
            return LocalTun(requireNotNull(client.hostAddress), requireNotNull(InetAddress.getByAddress(bytes).hostAddress),
                tun.number("mtu", 1280..9000), metered)
        }
    }

    fun sameAs(other: LocalTun?) = other != null && other.address == address &&
        other.dns == dns && other.mtu == mtu && other.metered == metered

    override fun toString() = "LocalTun([redacted])"
}

/** Private ordered input. Neither signed policy import nor the debug shell can select this path. */
internal class LocalRoutePlan private constructor(val raw: String, private val input: JSONObject) {
    class PackageMismatch : IllegalArgumentException("package_mismatch")

    private val options = input.getJSONObject("local_routes")
    private val peerService = if (options.has("peer_service")) options.text("peer_service", 21) else null
    private val ingress = options.getJSONObject("tun")
    val tun = LocalTun.read(ingress, options.flag("metered"))
    val homeMode = options.text("home_mode")
    val proof = if (options.has("proof")) HomeWiFiProof.parse(
        Json.parseToJsonElement(options.getJSONObject("proof").toString())) else null
    val digest = sha256(raw)
    private val route = input.getJSONObject("route")
    private val rules = route.array("rules", 512)
    private val dns = input.getJSONObject("dns")
    private val outputs = input.array("outbounds", 64)
    val subscriptions = LocalSubscription.read(options, outputs)
    private val branches = LinkedHashMap<String, JSONObject>()
    private val applications = LinkedHashMap<Int, List<String>>()
    private val home = linkedSetOf<String>()
    private val networks = linkedMapOf<String, String>()
    private var mesh: String? = null
    private var tlsDnsSafe = false
    val hasApplications: Boolean get() = applications.isNotEmpty()
    val hasHome: Boolean get() = home.isNotEmpty()
    val overlayTags: Set<String> = validate()
    fun containsPackage(name: String) = applications.values.any { name in it }
    fun matches(ssid: String?) = ssid != null && ssid in home

    companion object {
        private const val DIRECT_ICE_TIMEOUT = "direct_ice_timeout_seconds"
        private val hex = Regex("[0-9a-f]{64}")
        private val packageName = Regex("[A-Za-z][A-Za-z0-9_]*(?:\\.[A-Za-z0-9_]+)+")
        private val name = Regex("[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
        private val uuid = Regex("[A-Fa-f0-9]{8}(?:-[A-Fa-f0-9]{4}){3}-[A-Fa-f0-9]{12}")

        fun sha256(value: String): String = MessageDigest.getInstance("SHA-256")
            .digest(value.toByteArray()).joinToString("") { "%02x".format(it) }

        fun validSetupKey(value: String) = uuid.matches(value)

        fun namespace(node: JSONObject): String {
            val key = sha256(listOf("local-v1", node.text("management_url", 2048), node.text("hostname"), node.text("tag"))
                .joinToString("\u0000"))
            return "netbird/$key"
        }

        fun parse(raw: String): LocalRoutePlan = try {
            LocalRoutePlan(raw, LocalRouteDocument.decode(raw))
        } catch (_: Exception) {
            // Parser and platform exceptions may contain a private name, URL or credential.
            throw IllegalArgumentException(LocalRouteDocument.INVALID)
        }

        fun isLocal(raw: String?) = raw != null && raw.contains("\"local_routes\"") && JSONObject(raw).has("local_routes")

        @Suppress("DEPRECATION")
        fun packages(context: Context): (String) -> Int? = { id ->
            try {
                context.packageManager.getApplicationInfo(id, 0).uid.takeIf { it > 0 && it != Process.myUid() }
            } catch (_: PackageManager.NameNotFoundException) {
                null
            }
        }
    }

    private fun validate(): Set<String> {
        input.fields("local_routes", "outbounds", "endpoints", "route", "dns")
        options.fields("version", "source_sha256", "tun", "metered", "applications", "home_mode", "proof",
            "block_inbound", "subscriptions", "peer_service")
        options.number("version", 1..1)
        require(isLocal(raw))
        require(hex.matches(options.text("source_sha256")) && options.flag("block_inbound"))
        require(homeMode == "ssid" || homeMode == "tls" && proof != null)
        fun add(node: JSONObject) {
            val tag = node.text("tag")
            require(tag != ingress.text("tag") && branches.put(tag, node) == null)
        }
        for (i in 0 until outputs.length()) {
            val node = outputs.getJSONObject(i)
            add(node)
            if (node.text("type") == "netbird") {
                require(mesh == null)
                mesh = node.text("tag")
            } else LocalProxyOptions.validate(node)
        }
        if (peerService != null) {
            require(mesh != null)
            checkPeerService(peerService)
        }
        if (input.has("endpoints")) {
            val endpoints = input.array("endpoints", 1, 0)
            for (i in 0 until endpoints.length()) {
                val endpoint = endpoints.getJSONObject(i)
                require(endpoint.text("type") == "wireguard")
                add(endpoint)
            }
        }
        require(branches.size <= 64)
        route.fields("rules", "rule_set", "final", "auto_detect_interface", "concurrent_dial", "override_android_vpn")
        require(route.flag("auto_detect_interface") && !route.flag("concurrent_dial") && route.flag("override_android_vpn"))
        if (route.has("final")) require(route.text("final") in branches)
        val ruleSets = mutableSetOf<String>()
        if (route.has("rule_set")) {
            val sets = route.array("rule_set", 32, 0)
            for (i in 0 until sets.length()) with(sets.getJSONObject(i)) {
                fields("tag", "type", "format", "url", "download_detour", "update_interval")
                require(ruleSets.add(text("tag")) && text("type") == "remote" && text("format") == "binary")
                require(text("update_interval") == "24h" && branches[text("download_detour")]?.opt("type") == "vless")
                https(text("url", 2048))
            }
        }
        val mapping = options.array("applications", 128, 0)
        for (i in 0 until mapping.length()) with(mapping.getJSONObject(i)) {
            fields("index", "packages")
            val index = number("index", 0 until rules.length())
            val packages = texts("packages", 128, 255)
            require(packages.all(packageName::matches) && applications.put(index, packages) == null)
        }
        val nbRules = mutableListOf<JSONObject>()
        for (i in 0 until rules.length()) {
            val rule = rules.getJSONObject(i)
            checkRule(i, rule, ruleSets)
            if (rule.has("protocol") && rule.texts("protocol") == listOf("netbird")) nbRules.add(rule)
        }
        require(hasHome || proof == null)
        if (mesh != null) checkMesh(branches.getValue(checkNotNull(mesh)), nbRules)
        else require(nbRules.isEmpty())
        tlsDnsSafe = LocalOrderedDns.validate(dns, branches, ruleSets, home)
        require(homeMode != "tls" || tlsDnsSafe)
        // Validate both transports, every group member and DNS bootstrap, even if the device is offline.
        val wifi = TransportPaths.validateLocalRoutes(project(false))
        if (mesh != null) TransportPaths.validateLocalRoutes(project(true))
        // Both network projections share the same group membership.
        return wifi.overlayTags
    }

    // Syntax only. Only a live NetBird roster can confirm the peer assignment.
    private fun checkPeerService(value: String) {
        fun decimal(part: String, range: IntRange): Int {
            val number = requireNotNull(part.toIntOrNull())
            require(number in range && part == number.toString())
            return number
        }
        val address = value.substringBefore(':').split('.')
        require(address.size == 4)
        val ip = address.map { decimal(it, 0..255) }
        require(ip[0] in 1..223 && ip[0] != 127 && !(ip[0] == 169 && ip[1] == 254))
        decimal(value.substringAfter(':', ""), 1..65535)
    }

    private fun checkMesh(node: JSONObject, nbRules: List<JSONObject>) {
        node.fields("type", "tag", "management_url", "hostname", "setup_key", "connection_mode", "routing_rules",
            "local_registration", DIRECT_ICE_TIMEOUT)
        require(node.text("connection_mode") == "routing" && name.matches(node.text("hostname")))
        if (node.has(DIRECT_ICE_TIMEOUT)) node.number(DIRECT_ICE_TIMEOUT, 2..30)
        https(node.text("management_url", 2048), origin = true)
        if (node.has("local_registration")) {
            require(node.flag("local_registration") && !node.has("setup_key"))
        } else require(validSetupKey(node.text("setup_key")))
        val branchesByNetwork = node.array("routing_rules", 2, 2)
        require(nbRules.size == branchesByNetwork.length())
        for (i in nbRules.indices) {
            val row = branchesByNetwork.getJSONObject(i)
            val flow = nbRules[i]
            for (item in listOf(row, flow)) {
                item.fields("network_type", "protocol", "outbound")
                require(item.texts("protocol", 1) == listOf("netbird"))
            }
            val net = row.texts("network_type", 1).single()
            val out = row.text("outbound")
            require(net == flow.texts("network_type", 1).single() && out == flow.text("outbound"))
            require(networks.put(net, out) == null)
        }
        require(branches[networks.getValue("wifi")]?.opt("type") == "direct")
        require(branches[networks.getValue("cellular")]?.opt("type") in setOf("urltest", "vless"))
    }

    private fun checkRule(index: Int, row: JSONObject, ruleSets: Set<String>) = with(row) {
        fields("action", "inbound", "domain", "domain_suffix", "port", "protocol", "ip_cidr",
            "source_ip_cidr", "network_type", "wifi_ssid", "user_id", "outbound", "rule_set")
        require(has("user_id") == applications.containsKey(index))
        when (opt("action")) {
            "sniff" -> {
                fields("action", "inbound")
                require(texts("inbound", 1).single() == ingress.text("tag"))
            }
            "hijack-dns" -> {
                fields("action", "port", "protocol")
                require(has("port") != has("protocol"))
                if (has("port")) require(array("port", 1).get(0) == 53)
                else require(texts("protocol", 1).single() == "dns")
            }
            "reject" -> {
                fields("action", "ip_cidr", "source_ip_cidr")
                for (field in listOf("ip_cidr", "source_ip_cidr")) texts(field).forEach { prefix(it) }
            }
            null -> {
                require(!has("inbound") && !has("port") && !has("source_ip_cidr") && text("outbound") in branches)
                require(listOf("domain", "domain_suffix", "ip_cidr", "rule_set", "user_id", "protocol").any { has(it) })
                for (field in listOf("domain", "domain_suffix")) if (has(field)) {
                    texts(field).forEach { host(if (field == "domain_suffix") it.removePrefix(".") else it, false) }
                }
                if (has("ip_cidr")) texts("ip_cidr").forEach { prefix(it) }
                if (has("rule_set")) require(texts("rule_set", 32).all { it in ruleSets })
                if (has("user_id")) {
                    fields("outbound", "user_id")
                    sourceUids(this)
                }
                if (has("protocol")) require(texts("protocol", 1).single() == "netbird")
                if (has("wifi_ssid")) {
                    require(texts("network_type", 1).single() == "wifi" && branches[text("outbound")]?.opt("type") == "direct")
                    home.addAll(texts("wifi_ssid", 32, 32))
                } else require(!has("network_type") || has("protocol"))
            }
            else -> error(LocalRouteDocument.INVALID)
        }
        Unit
    }

    private fun sourceUids(row: JSONObject): Set<Int> {
        val ids = row.array("user_id", 128)
        return List(ids.length()) { i -> (ids.get(i) as Int).also { require(it > 0) } }
            .toSet().also { require(it.size == ids.length()) }
    }

    /** Bind only declared names. An empty set must never turn a UID condition into a catch-all. */
    fun resolve(lookup: (String) -> Int?, importing: Boolean = false): Map<Int, Set<Int>> {
        val installed = HashMap<String, Int?>()
        return applications.mapValues { (index, packages) ->
            val ids = packages.mapNotNull { id ->
                if (!installed.containsKey(id)) installed[id] = lookup(id)
                installed[id]
            }.toSet()
            if (importing && ids != sourceUids(rules.getJSONObject(index))) throw PackageMismatch()
            ids
        }
    }

    fun requireExternalRegistration() {
        mesh?.let { require(branches.getValue(it).has("setup_key")) }
    }

    fun meshPreview(registration: LocalMeshMaterial.Registration): JSONObject? {
        require((mesh == null) == (registration == LocalMeshMaterial.Registration.NONE))
        if (mesh == null) return null
        // Report the checked branch itself. A URLTest group need not have a VLESS winner.
        fun type(network: String) = branches.getValue(networks.getValue(network)).text("type")
        return JSONObject().put("wifi", type("wifi")).put("cellular", type("cellular"))
            .put("registration", when (registration) {
                LocalMeshMaterial.Registration.REQUIRED -> "required"
                LocalMeshMaterial.Registration.RECOVERY -> "recovery"
                LocalMeshMaterial.Registration.EXISTING -> "existing"
                LocalMeshMaterial.Registration.NONE -> error("missing_local_mesh")
            })
    }

    private fun project(cellular: Boolean): JSONObject {
        val config = JSONObject(raw)
        config.remove("local_routes")
        val outbounds = config.getJSONArray("outbounds")
        for (i in 0 until outbounds.length()) {
            val node = outbounds.getJSONObject(i)
            if (node.getString("type") == "netbird") {
                node.remove("routing_rules")
                node.remove("local_registration")
                node.put("connection_mode", if (cellular) "vless" else "direct")
                if (cellular) {
                    // Only the direct lease has an ICE window. Keep the original value for the return to Wi-Fi.
                    node.remove(DIRECT_ICE_TIMEOUT)
                    node.put("detour", networks.getValue("cellular"))
                }
            }
        }
        return config
    }

    fun render(root: File, cellular: Boolean, trusted: Boolean, uids: Map<Int, Set<Int>>,
               recordOrder: ((IntArray) -> Unit)? = null): JSONObject {
        val config = project(cellular)
        require(uids.keys == applications.keys)
        val outbounds = config.getJSONArray("outbounds")
        for (i in 0 until outbounds.length()) {
            val node = outbounds.getJSONObject(i)
            if (node.getString("type") != "netbird") continue
            val scope = namespace(node)
            node.put("local_namespace", scope)
            node.put("state_directory", File(root, scope).absolutePath)
            peerService?.let { node.put("local_peer_service", it) }
        }
        val servers = config.getJSONObject("dns").getJSONArray("servers")
        for (i in 0 until servers.length()) {
            val server = servers.getJSONObject(i)
            // The local DNS transport binds the physical network itself. Its source alias is checked as direct.
            if (server.opt("address") == "local") server.remove("detour")
        }
        val origins = mutableListOf<Int>()
        for (section in listOf("route", "dns")) {
            val block = config.getJSONObject(section)
            val original = block.getJSONArray("rules")
            val ordered = JSONArray()
            for (i in 0 until original.length()) {
                val row = original.getJSONObject(i)
                if (homeMode == "tls" && !trusted && row.has("wifi_ssid")) continue
                if (section == "route" && row.has("user_id")) {
                    val ids = uids.getValue(i)
                    if (ids.isEmpty()) continue
                    require(ids.all { it > 0 })
                    row.put("user_id", JSONArray(ids.toList()))
                }
                if (section == "route") origins += i
                ordered.put(row)
            }
            block.put("rules", ordered)
        }
        val localTun = JSONObject(ingress.toString()).put("auto_route", false)
        config.put("inbounds", JSONArray().put(localTun))
        config.put("log", JSONObject().put("disabled", true))
        if (route.optJSONArray("rule_set")?.length()?.let { it > 0 } == true) {
            val namespace = sha256(options.text("source_sha256") + "\u0000" + route.getJSONArray("rule_set").toString())
            config.put("experimental", JSONObject().put("cache_file", JSONObject().put("enabled", true)
                .put("path", File(root, "local-rule-sets.db").absolutePath).put("cache_id", namespace)))
        }
        recordOrder?.invoke(origins.toIntArray())
        return config
    }

    /** Project only positions in the original document. Never copy a rule, UID or label to a counter. */
    fun activity(origins: IntArray, wire: String): JSONArray? = activitySnapshot(origins, wire)?.flows

    fun activitySnapshot(origins: IntArray, wire: String): LocalRouteActivity.Snapshot? =
        LocalRouteActivity.decode(wire, origins, rules, branches, route.optString("final", outputs.getJSONObject(0).getString("tag")))

    // Defaults can change live, and a mode edit need not change any server.
    // Compare the reviewed source binding, not the digest of the entire file.
    fun compareServers(index: Int, active: LocalRoutePlan): String {
        val source = subscriptions.getOrNull(index) ?: return "unknown"
        if (active.subscriptions.getOrNull(index)?.id != source.id) return "unknown"
        return if (source.sameServers(outputs, active.outputs)) "current" else "pending"
    }

    fun withAddresses(addresses: Map<Int, Map<String, String>>): LocalRoutePlan {
        if (addresses.isEmpty()) return this
        val copy = JSONObject(raw)
        val exits = copy.getJSONArray("outbounds")
        addresses.forEach { (index, patch) -> subscriptions[index].apply(exits, patch) }
        return if (exits.toString() == outputs.toString()) this else parse(copy.toString())
    }

    fun subscription(index: Int, mode: String): LocalRoutePlan {
        require(mode in setOf(LocalSubscription.PANEL, LocalSubscription.DIRECT))
        if (subscriptions[index].mode == mode) return this
        val copy = JSONObject(raw)
        copy.getJSONObject("local_routes").getJSONArray("subscriptions").getJSONObject(index).put("mode", mode)
        return parse(copy.toString())
    }

    fun home(mode: String): LocalRoutePlan {
        require(mode == "ssid" || mode == "tls" && proof != null)
        if (mode == homeMode) return this
        val copy = JSONObject(raw)
        copy.getJSONObject("local_routes").put("home_mode", mode)
        return parse(copy.toString())
    }

    fun positions(): JSONObject = JSONObject().also { state ->
        for (i in 0 until outputs.length()) {
            val node = outputs.getJSONObject(i)
            if (node.text("type") == "selector") {
                state.put(i.toString(), node.texts("outbounds", 64).indexOf(node.text("default")))
            }
        }
    }

    fun withSelections(positions: JSONObject): LocalRoutePlan {
        val expected = this.positions()
        require(positions.keys().asSequence().toSet() == expected.keys().asSequence().toSet())
        val copy = JSONObject(raw)
        var changed = false
        for (key in positions.keys()) {
            val member = positions.number(key, 0..63)
            if (member == expected.getInt(key)) continue
            val node = copy.getJSONArray("outbounds").getJSONObject(key.toInt())
            node.put("default", node.texts("outbounds", 64)[member])
            changed = true
        }
        return if (changed) parse(copy.toString()) else this
    }

    fun select(index: Int, member: Int): LocalRoutePlan {
        val group = outputs.getJSONObject(index)
        require(group.text("type") == "selector")
        val chosen = group.texts("outbounds", 64)[member]
        if (group.text("default") == chosen) return this
        val copy = JSONObject(raw)
        copy.getJSONArray("outbounds").getJSONObject(index).put("default", chosen)
        return parse(copy.toString())
    }

    /** Group names stay in the local UI. No policy, address, SSID or key bytes go to reports. */
    /** Local presentation only. Join validated reply ordinals to this plan, never to native strings. */
    fun activityLabels(flows: JSONArray): JSONObject {
        val tags = branches.keys.toList()
        val labels = JSONObject()
        for (i in 0 until flows.length()) {
            val flow = flows.getJSONObject(i)
            for (field in listOf("tcpReply", "udpReply")) {
                val path = flow.optJSONArray(field) ?: continue
                for (j in 0 until path.length()) {
                    val index = path.getInt(j)
                    val tag = tags[index]
                    if (tag.none { it == '\u061c' || it in '\u200e'..'\u200f' ||
                            it in '\u2028'..'\u202e' || it in '\u2066'..'\u2069' }) {
                        labels.put(index.toString(), tag)
                    }
                }
            }
        }
        return labels
    }

    fun describe(snapshot: JSONArray? = null): JSONObject {
        val groups = JSONArray()
        var vlessTotal = 0
        for (i in 0 until outputs.length()) {
            val group = outputs.getJSONObject(i)
            val type = group.text("type")
            if (type == "vless") vlessTotal++
            val manual = type == "selector"
            if (!manual && type != "urltest") continue
            val members = group.texts("outbounds", 64)
            val live = snapshot?.let { values ->
                (0 until values.length()).map { values.getJSONObject(it) }.singleOrNull {
                    it.optInt("index", -1) == i && it.optInt("size", -1) == members.size && it.opt("manual") == manual
                }
            }
            fun position(key: String) = live?.optInt(key, -1)?.takeIf { it in members.indices } ?: -1
            val selected = if (snapshot == null && manual) members.indexOf(group.text("default")) else position("selected")
            groups.put(JSONObject().put("index", i).put("name", group.text("tag")).put("manual", manual)
                .put("selected", selected).put("udp", position("udp")).put("members", JSONArray(members)))
        }
        // LocalSubscription.read checks that VLESS positions are unique across all sources.
        val sources = JSONArray()
        var covered = 0
        for (subscription in subscriptions) {
            val row = subscription.describe()
            covered += row.getInt("size")
            sources.put(row)
        }
        return JSONObject().put("digest", digest).put("groups", groups).put("homeMode", homeMode)
            .put("subscriptions", sources)
            .apply {
                if (subscriptions.isNotEmpty()) put("vlessTotal", vlessTotal).put("vlessCovered", covered)
            }
            .put("tlsAvailable", proof != null && tlsDnsSafe).put("hasHome", hasHome)
            .apply { if (proof != null && !tlsDnsSafe) put("tlsDnsConflict", true) }
            .put("routes", rules.length()).put("dnsRules", dns.getJSONArray("rules").length())
            .put("applications", applications.values.flatten().distinct().size)
            .apply { if (peerService != null) put("peerService", true) }
    }

    override fun toString() = "LocalRoutePlan([redacted])"
}
