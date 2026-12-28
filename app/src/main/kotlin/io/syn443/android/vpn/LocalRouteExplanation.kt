package io.syn443.android.vpn

import android.net.InetAddresses
import com.google.re2j.Pattern
import com.google.re2j.PatternSyntaxException
import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale

internal class LocalRouteQuery private constructor(
    val domain: String?, val ip: ByteArray?, val application: String?,
    val network: String?, val port: Int?, val dnsType: String?,
) {
    override fun toString() = "LocalRouteQuery([redacted])"

    companion object {
        private val label = Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
        private val packageName = Regex("[A-Za-z_][A-Za-z_0-9]*(?:\\.[A-Za-z_][A-Za-z_0-9]*)+")
        fun parse(raw: String): LocalRouteQuery {
            val obj = JSONObject(raw)
            require(obj.keys().asSequence().all { it in setOf("domain", "address", "application", "port", "network", "dnsType") })
            fun field(key: String): String? = if (obj.has(key)) (obj.get(key) as String).trim().ifEmpty { null } else null
            val domain = field("domain")?.let {
                require(it.all { c -> c.code < 128 })
                it.removeSuffix(".").lowercase(Locale.ROOT).also { host ->
                    require(host.length in 1..253 && host.split('.').all(label::matches) && !InetAddresses.isNumericAddress(host))
                }
            }
            val ip = field("address")?.let {
                require(it.length <= 45 && '%' !in it)
                InetAddresses.parseNumericAddress(it).address
            }
            val app = field("application")?.also { require(it.length <= 255 && packageName.matches(it)) }
            require(domain != null || ip != null || app != null)
            val network = field("network")?.lowercase(Locale.ROOT)?.also { require(it in setOf("tcp", "udp")) }
            val port = field("port")?.let { it.toInt().also { n -> require(n in 1..65535) } }
            val dns = field("dnsType")?.uppercase(Locale.ROOT)?.also {
                require(it in setOf("A","AAAA","CNAME","MX","TXT","PTR","SRV","HTTPS","SVCB","NS","SOA"))
            }
            return LocalRouteQuery(domain, ip, app, network, port, dns)
        }
    }
}

/** Ordered evaluation of the portable subset of the config returned by the normal permission check.
 * Unsupported native conditions remain indeterminate. No hostname resolution or probe occurs here. */
internal object LocalRouteExplanation {
    private enum class Match { NO, UNKNOWN, YES }
    private fun known(value: Boolean) = if (value) Match.YES else Match.NO
    private val alias = Regex("[A-Za-z0-9_-][A-Za-z0-9_.-]{0,63}")
    private val hostKeys = setOf("domain", "domain_suffix", "domain_keyword", "domain_regex")
    private val dnsKeys = hostKeys + setOf("query_type", "action", "server")
    private val routeKeys = hostKeys + setOf("ip_cidr", "package_name", "network", "port", "port_range", "action", "method", "outbound")

    private fun values(rule: JSONObject, key: String, limit: Int = 256): List<String> = when (val v = rule.opt(key)) {
        null -> emptyList()
        is JSONArray -> {
            require(v.length() in 1..limit)
            List(v.length()) { v.get(it).let { item -> require(item is String || item is Number); item.toString() } }
        }
        is String, is Number -> listOf(v.toString())
        else -> throw IllegalArgumentException()
    }
    private fun listed(options: List<String>, value: String?): Match = when {
        options.isEmpty() -> Match.YES
        value == null -> Match.UNKNOWN
        else -> known(value in options)
    }
    private fun contains(prefix: String, address: ByteArray): Boolean {
        val parts = prefix.split('/', limit = 2)
        require('%' !in parts[0])
        val base = InetAddresses.parseNumericAddress(parts[0]).address
        val bits = if (parts.size == 1) base.size * 8 else parts[1].toInt()
        require(bits in 0..base.size * 8)
        return base.size == address.size && (0 until bits).all { index ->
            ((base[index / 8].toInt() xor address[index / 8].toInt()) and (128 ushr (index % 8))) == 0
        }
    }
    private fun destination(rule: JSONObject, q: LocalRouteQuery, nameLimit: Int = 256): Match {
        val hasDomain = hostKeys.any(rule::has)
        val prefixes = values(rule, "ip_cidr")
        if (!hasDomain && prefixes.isEmpty()) return Match.YES
        var result = Match.NO
        if (q.domain != null) {
            val host = q.domain
            if (host in values(rule, "domain", nameLimit) || values(rule, "domain_keyword").any(host::contains) ||
                values(rule, "domain_suffix", nameLimit).any { host == it || host.endsWith("." + it.removePrefix(".")) }) return Match.YES
            val patterns = values(rule, "domain_regex")
            if (patterns.size > 16) result = Match.UNKNOWN else for (pattern in patterns) {
                if (pattern.length !in 1..512) {
                    result = Match.UNKNOWN
                    continue
                }
                try {
                    if (Pattern.compile(pattern).matcher(host).find()) return Match.YES
                } catch (_: PatternSyntaxException) {
                    result = Match.UNKNOWN
                }
            }
        } else if (q.ip == null && hasDomain) result = Match.UNKNOWN
        if (prefixes.isNotEmpty()) {
            if (q.ip == null) result = Match.UNKNOWN else if (prefixes.any { contains(it, q.ip) }) return Match.YES
        }
        return result
    }
    private fun port(rule: JSONObject, value: Int?): Match {
        val singles = values(rule, "port")
        val ranges = values(rule, "port_range")
        if (singles.isEmpty() && ranges.isEmpty()) return Match.YES
        if (value == null) return Match.UNKNOWN
        return known(value.toString() in singles || ranges.any {
            val ends = it.split(':', limit = 2)
            require(ends.size == 2)
            value in ends[0].toInt()..ends[1].toInt()
        })
    }
    private fun matches(rule: JSONObject, q: LocalRouteQuery, dns: Boolean): Match {
        if (rule.keys().asSequence().any { it !in (if (dns) dnsKeys else routeKeys) }) return Match.UNKNOWN
        val host = destination(rule, q)
        if (dns) return minOf(host, listed(values(rule, "query_type"), q.dnsType))
        return minOf(host, listed(values(rule, "package_name"), q.application), listed(values(rule, "network"), q.network),
            port(rule, q.port))
    }
    private fun path(config: JSONObject, target: String): String {
        val nodes = mutableMapOf<String, JSONObject>()
        for (key in listOf("outbounds", "endpoints")) {
            val list = config.optJSONArray(key) ?: continue
            require(list.length() <= 512)
            for (i in 0 until list.length()) {
                val node = list.getJSONObject(i)
                val name = node.optString("tag")
                if (name.isNotEmpty()) require(nodes.put(name, node) == null)
            }
        }
        val hops = mutableListOf<String>()
        var current = target
        var dynamic = false
        while (current.isNotEmpty()) {
            if (!alias.matches(current) || current in hops || hops.size >= 16) return "цепочка не определена"
            val node = nodes[current] ?: return "цепочка не определена"
            hops.add(current)
            if (node.optString("type") in setOf("selector", "urltest", "syn443-adaptive")) dynamic = true
            current = node.optString("detour")
        }
        val order = hops.asReversed().joinToString(" → ")
        return if (dynamic) "$order · выбор участника зависит от состояния группы" else "$order · выход по конфигурации $target"
    }
    private fun choice(config: JSONObject, q: LocalRouteQuery, dns: Boolean, selected: (String) -> Unit = {}): String {
        if (dns && q.domain == null) return if (q.ip != null) "для IP-адреса не требуется" else "для проверки нужен домен"
        val section = config.optJSONObject(if (dns) "dns" else "route") ?: return "не задано"
        val rules = section.optJSONArray("rules") ?: JSONArray()
        require(rules.length() <= 256)
        var selection = section.optString("final")
        var source = "По умолчанию"
        for (i in 0 until rules.length()) {
            val rule = rules.getJSONObject(i)
            when (matches(rule, q, dns)) {
                Match.NO -> continue
                Match.UNKNOWN -> return "Правило №${i + 1} · недостаточно данных для решения"
                Match.YES -> {
                    source = "Правило №${i + 1}"
                    when (rule.optString("action", "route")) {
                        "route" -> selection = rule.optString(if (dns) "server" else "outbound")
                        "reject" -> return "$source · блокировка"
                        else -> return "$source · действие не определено"
                    }
                    break
                }
            }
        }
        if (!alias.matches(selection)) return "$source · назначение не определено"
        if (dns) return "$source · $selection"
        selected(selection)
        return "$source · " + path(config, selection)
    }
    /**
     * The owner supplies the validated source document, not a live native flow. Rule numbers
     * refer to this document even when the runtime omits inactive Wi-Fi or UID rows. Never
     * copy user-defined tags into the answer or the ordinary profile's measurement lookup.
     */
    private class Imported(
        private val config: JSONObject, private val q: LocalRouteQuery, private val lookup: ((String) -> Int?)?,
    ) {
        private val options = config.getJSONObject("local_routes")
        private val packages = mutableMapOf<Int, List<String>>()
        private val owners = mutableMapOf<String, Int?>()

        init {
            val bindings = options.getJSONArray("applications")
            require(bindings.length() <= 128)
            for (i in 0 until bindings.length()) {
                val binding = bindings.getJSONObject(i)
                require(packages.put(binding.getInt("index"), values(binding, "packages", 128)) == null)
            }
        }

        private fun uid(name: String): Int? {
            if (!owners.containsKey(name)) owners[name] = lookup?.invoke(name)?.takeIf { it > 0 }
            return owners[name]
        }

        // A package can be reinstalled under a new UID, or share its UID with a second
        // package. The numeric IDs captured at import are not the current rule predicate.
        private fun application(index: Int): Match {
            val names = packages[index] ?: return Match.UNKNOWN
            if (lookup == null || names.isEmpty()) return Match.UNKNOWN
            val target = q.application?.let(::uid)
            var installed = false
            for (name in names) {
                val owner = uid(name) ?: continue
                installed = true
                if (owner == target) return Match.YES
            }
            return if (installed && target == null) Match.UNKNOWN else Match.NO
        }

        private fun outbound(tag: String): String {
            val labels = mutableListOf<String>()
            val visited = mutableSetOf<String>()
            var next = tag
            while (next.isNotEmpty()) {
                require(visited.add(next) && visited.size <= 65)
                val outputs = config.getJSONArray("outbounds")
                val endpoints = config.optJSONArray("endpoints")
                val index = (0 until outputs.length()).firstOrNull { outputs.getJSONObject(it).opt("tag") == next }
                val node = if (index != null) outputs.getJSONObject(index) else
                    checkNotNull(endpoints?.optJSONObject(0)?.takeIf { it.opt("tag") == next })
                val kind = when (node.getString("type")) {
                    "direct" -> "напрямую"
                    "vless" -> "VLESS"
                    "wireguard" -> "WireGuard"
                    "netbird" -> "NetBird, путь зависит от сети"
                    "selector" -> "группа с ручным выбором"
                    "urltest" -> "группа с автоматическим выбором"
                    else -> return "тип выхода не определён"
                }
                labels += if (index != null) "выход №${index + 1} · $kind" else kind
                next = node.optString("detour")
            }
            require(labels.isNotEmpty())
            return labels.asReversed().joinToString(" → ")
        }

        private fun dnsServer(tag: String, strategy: String?): String {
            val servers = config.getJSONObject("dns").getJSONArray("servers")
            require(servers.length() in 1..64)
            val index = (0 until servers.length()).single { servers.getJSONObject(it).opt("tag") == tag }
            val server = servers.getJSONObject(index)
            if (server.opt("address") == "rcode://success") return "заданный пустой ответ DNS"
            val filtered = when (strategy ?: server.opt("strategy")) {
                "ipv4_only" -> "AAAA"
                "ipv6_only" -> "A"
                else -> null
            }
            if (filtered != null && q.dnsType == filtered) return "пустой ответ по ограничению семейства адресов"
            val kind = when (server.opt("type")) {
                "udp" -> "UDP"
                "https" -> "HTTPS"
                "netbird" -> "NetBird"
                null -> when {
                    server.opt("address") == "local" -> "системный DNS"
                    server.optString("address").startsWith("https://") -> "HTTPS"
                    else -> return "тип сервера не определён"
                }
                else -> return "тип сервера не определён"
            }
            val note = if (filtered != null && q.dnsType == null) ", для $filtered возвращается пустой ответ" else ""
            return "сервер №${index + 1} · $kind$note"
        }

        fun choice(dns: Boolean): String {
            if (dns && q.domain == null) return if (q.ip != null) "для IP-адреса не требуется" else "для проверки нужен домен"
            val section = config.getJSONObject(if (dns) "dns" else "route")
            val rules = section.getJSONArray("rules")
            require(rules.length() <= (if (dns) 256 else 512))
            val fields = if (dns) setOf("domain", "domain_suffix", "outbound", "rule_set", "network_type",
                "wifi_ssid", "server", "strategy") else setOf("domain", "domain_suffix", "ip_cidr", "source_ip_cidr",
                "user_id", "network_type", "wifi_ssid", "rule_set", "inbound", "port", "protocol", "outbound", "action")
            // These are independent of the requested DNS record type. When a DNS interception
            // cannot be decided, only describe the ordinary application's path conditionally.
            var missingPort: Int? = null
            var missingProtocol: Int? = null
            fun result(text: String): String {
                if (missingPort == null && missingProtocol == null) return text
                val limits = listOfNotNull(missingPort?.let { "правило №$it требует порт назначения" },
                    missingProtocol?.let { "правило №$it требует распознанный протокол" })
                return "Перехват DNS не определён, " + limits.joinToString(", ") +
                    ".\nЕсли DNS ещё не перехвачен, " + text.replaceFirstChar { it.lowercase() }
            }
            for (i in 0 until rules.length()) {
                val row = rules.getJSONObject(i)
                val source = "Правило №${i + 1}"
                fun unknown(reason: String) = result("$source · недостаточно данных для решения. $reason")
                if (row.keys().asSequence().any { it !in fields }) return unknown("Условие не поддерживается.")
                // DNS here is the application's incoming question, not a proxy hostname lookup.
                if (dns && row.has("outbound")) {
                    if (values(row, "outbound") == listOf("any")) continue
                    return unknown("Неизвестен контекст исходящего запроса.")
                }
                if (row.has("inbound")) {
                    val tun = options.optJSONObject("tun")?.opt("tag") as? String
                        ?: return unknown("Неизвестен входной интерфейс.")
                    if (tun !in values(row, "inbound")) continue
                }
                if (row.opt("action") == "sniff") continue
                if (row.opt("action") == "hijack-dns") {
                    if (row.has("port")) {
                        when (port(row, q.port)) {
                            Match.YES -> return result("$source · перехват DNS")
                            Match.UNKNOWN -> if (missingPort == null) missingPort = i + 1
                            Match.NO -> Unit
                        }
                    } else if (values(row, "protocol") == listOf("dns")) {
                        if (missingProtocol == null) missingProtocol = i + 1
                    } else return unknown("Неизвестно условие перехвата DNS.")
                    continue
                }
                // NetBird's synthetic network selectors belong to its own underlay.
                if (values(row, "protocol") == listOf("netbird")) continue
                if (row.has("protocol") || row.has("port")) return unknown("Неизвестен протокол или порт.")
                if (row.has("rule_set")) return unknown("Содержимое внешнего набора правил недоступно.")
                val destination = destination(row, q, if (dns) 2048 else 256)
                if (destination != Match.YES && q.domain == null && hostKeys.any(row::has))
                    return unknown("Неизвестен домен после распознавания трафика.")
                if (destination == Match.NO) continue
                if (destination == Match.UNKNOWN) return unknown("Нужен IP-адрес назначения.")
                if (row.has("source_ip_cidr")) return unknown("Неизвестен исходный IP-адрес.")
                if (row.has("user_id")) when (application(i)) {
                    Match.NO -> continue
                    Match.UNKNOWN -> return unknown(if (q.application == null) "Укажите пакет приложения."
                        else "Не удалось подтвердить текущий UID приложения.")
                    Match.YES -> Unit
                }
                if (row.has("wifi_ssid") || row.has("network_type")) return unknown(
                    if (options.opt("home_mode") == "tls") "Нужно подтверждение домашней сети по TLS."
                    else "Неизвестны тип сети и имя Wi-Fi.")
                val description = when {
                    dns -> dnsServer(row.getString("server"), row.opt("strategy") as? String)
                    row.opt("action") == "reject" -> "блокировка"
                    !row.has("action") -> outbound(row.getString("outbound"))
                    else -> return unknown("Действие не поддерживается.")
                }
                return result("$source · $description")
            }
            if (dns) return "По умолчанию · " + dnsServer(section.getString("final"), null)
            val tag = if (section.has("final")) section.getString("final")
                else config.getJSONArray("outbounds").getJSONObject(0).getString("tag")
            return result("По умолчанию · " + outbound(tag))
        }
    }

    fun describe(raw: String, q: LocalRouteQuery, uid: ((String) -> Int?)? = null, selected: (String) -> Unit = {}): String {
        require(raw.length <= 1_048_576)
        val config = JSONObject(raw)
        if (config.has("local_routes")) {
            val profile = Imported(config, q, uid)
            fun explain(dns: Boolean) = try { profile.choice(dns) }
                catch (_: Exception) { "Недостаточно данных для проверки настроек." }
            return "Маршрут: " + explain(false) + "\nDNS: " + explain(true)
        }
        return "Маршрут: " + choice(config, q, false, selected) + "\nDNS: " + choice(config, q, true)
    }
}
