package io.syn443.android.vpn

import android.net.InetAddresses
import java.net.URI
import java.util.Base64
import org.json.JSONObject

/** Closed wire format for a local import. TransportPaths checks the complete graph separately. */
internal object LocalProxyOptions {
    private val label = Regex("[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
    private val uuid = Regex("[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
    private val shortId = Regex("(?:[0-9A-Fa-f]{2}){1,8}")
    private val range = Regex("([0-9]{1,10})(?:-([0-9]{1,10}))?")
    private val duration = Regex("([1-9][0-9]{0,9})([smh])")
    private val fingerprints = setOf("chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android", "random", "randomized")

    fun validate(outbound: JSONObject) {
        try {
            val tag = outbound.text("tag")
            when (outbound.opt("type")) {
                "direct" -> outbound.only("type", "tag")
                "vless" -> vless(outbound, tag)
                "selector", "urltest" -> group(outbound, tag)
                else -> error("unsupported_proxy")
            }
        } catch (_: Exception) {
            // JSON, URI and Base64 exceptions can echo credential-bearing input.
            throw IllegalArgumentException("invalid_local_proxy_options")
        }
    }

    private fun JSONObject.only(vararg names: String) {
        require(keys().asSequence().all { it in names })
    }

    private fun boundedText(value: Any?, limit: Int): String {
        require(value is String && value.length <= limit && value.isNotBlank())
        require(value.none { it.isISOControl() } && Charsets.UTF_8.newEncoder().canEncode(value))
        require(value.toByteArray(Charsets.UTF_8).size <= limit)
        return value
    }

    private fun JSONObject.text(key: String, limit: Int = 256) = boundedText(opt(key), limit)

    private fun JSONObject.integer(key: String, min: Int, max: Int) {
        val value = opt(key)
        require(value is Int || value is Long)
        require((value as Number).toLong() in min.toLong()..max.toLong())
    }

    private fun JSONObject.strings(key: String, count: Int, limit: Int): List<String> {
        val values = getJSONArray(key)
        require(values.length() in 1..count)
        val result = (0 until values.length()).map { boundedText(values.opt(it), limit) }
        require(result.size == result.toSet().size)
        return result
    }

    private fun host(value: String, numeric: Boolean = false) {
        require(value.length in 1..253 && value.none { it in "%[]" })
        if (numeric || ':' in value || value.all { it in '0'..'9' || it == '.' }) {
            val address = InetAddresses.parseNumericAddress(value)
            require(!address.isAnyLocalAddress && !address.isMulticastAddress)
            require(':' in value || address.hostAddress == value)
        } else {
            require(value.removeSuffix(".").split('.').all(label::matches))
        }
    }

    private fun vless(node: JSONObject, tag: String) {
        node.only("type", "tag", "detour", "packet_encoding", "server", "server_port", "tls",
            "transport", "uuid", "domain_resolver", "encryption", "flow")
        host(node.text("server", 253))
        node.integer("server_port", 1, 65535)
        require(uuid.matches(node.text("uuid", 36)))
        if (node.has("detour")) require(node.text("detour") != tag)
        if (node.has("packet_encoding")) {
            val encoding = node.opt("packet_encoding")
            require(encoding is String && encoding in setOf("", "packetaddr", "xudp"))
        }
        if (node.has("flow")) {
            val flow = node.opt("flow")
            require(flow == "" || flow == "xtls-rprx-vision")
        }
        if (node.has("domain_resolver")) {
            val resolver = node.getJSONObject("domain_resolver")
            resolver.only("server", "strategy")
            resolver.text("server")
            require(resolver.text("strategy", 16) in setOf("prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only", "as_is"))
        }
        if (node.has("encryption")) encryption(node.text("encryption", 8192))
        tls(node.getJSONObject("tls"))
        if (node.has("transport")) transport(node.getJSONObject("transport"))
    }

    private fun tls(options: JSONObject) {
        options.only("enabled", "insecure", "server_name", "alpn", "utls", "reality")
        require(options.opt("enabled") == true && (!options.has("insecure") || options.opt("insecure") == false))
        host(options.text("server_name", 253))
        if (options.has("alpn")) {
            require(options.strings("alpn", 16, 255).all { token -> token.all { it.code in 33..126 } })
        }
        if (options.has("utls")) {
            val utls = options.getJSONObject("utls")
            utls.only("enabled", "fingerprint")
            require(utls.opt("enabled") == true && utls.text("fingerprint", 64) in fingerprints)
        }
        if (options.has("reality")) {
            val reality = options.getJSONObject("reality")
            reality.only("enabled", "public_key", "short_id")
            require(options.has("utls") && reality.opt("enabled") == true)
            require(encodedSize(reality.text("public_key", 43)) == 32)
            require(shortId.matches(reality.text("short_id", 16)))
        }
    }

    private fun encodedSize(value: String): Int {
        val bytes = Base64.getUrlDecoder().decode(value)
        require(Base64.getUrlEncoder().withoutPadding().encodeToString(bytes) == value)
        return bytes.size
    }

    // Check the pinned VLESS client's envelope syntax only. Native owns the protocol.
    private fun encryption(value: String) {
        val parts = value.split('.')
        require(parts.size >= 4 && parts[0] == "mlkem768x25519plus")
        require(parts[1] in setOf("native", "xorpub", "random") && parts[2] in setOf("0rtt", "1rtt"))
        var foundKey = false
        for (part in parts.drop(3)) {
            require(part.isNotEmpty() && part.all { it.code in 33..126 })
            if (!foundKey && part.length < 20) continue
            require(encodedSize(part) in setOf(32, 1184))
            foundKey = true
        }
        require(foundKey)
    }

    private fun transport(options: JSONObject) {
        val path = options.text("path", 4096)
        require(path.startsWith('/') && '\\' !in path && URI(path).rawFragment == null)
        when (options.opt("type")) {
            "ws" -> {
                options.only("type", "path", "headers")
                val headers = options.getJSONObject("headers")
                headers.only("Host")
                host(headers.text("Host", 253))
            }
            "xhttp" -> xhttp(options)
            else -> error("unsupported_transport")
        }
    }

    private fun xhttp(options: JSONObject) {
        options.only("type", "path", "mode", "host", "xmux", "sc_max_buffered_posts",
            "sc_max_each_post_bytes", "sc_stream_up_server_secs", "seq_key", "seq_placement",
            "session_key", "session_placement", "uplink_http_method", "x_padding_header",
            "x_padding_key", "x_padding_method", "x_padding_obfs_mode", "x_padding_placement")
        val mode = options.text("mode", 16)
        require(mode in setOf("stream-one", "packet-up"))
        if (options.has("host")) host(options.text("host", 253))
        if (options.has("xmux")) xmux(options.getJSONObject("xmux"))
        if (options.has("sc_max_buffered_posts")) options.integer("sc_max_buffered_posts", 1, 65535)
        for (key in listOf("sc_max_each_post_bytes", "sc_stream_up_server_secs")) {
            if (!options.has(key)) continue
            val bounds = requireNotNull(range.matchEntire(options.text(key, 21)))
            val from = bounds.groupValues[1].toInt()
            val to = bounds.groups[2]?.value?.toInt() ?: from
            require(from in 1..to)
        }
        if (options.has("uplink_http_method")) {
            val method = options.text("uplink_http_method")
            require(method == "POST" || method == "GET" && mode == "packet-up")
        }
        val slots = setOf("path", "cookie", "header", "query")
        for (key in listOf("seq_placement", "session_placement")) {
            if (options.has(key)) require(options.text(key) in slots)
        }
        if (options.optString("session_placement", "path") == "path")
            require(options.optString("seq_placement", "path") == "path")
        val token = Regex("[A-Za-z0-9._-]{1,128}")
        for (key in listOf("seq_key", "session_key", "x_padding_header", "x_padding_key")) {
            if (options.has(key)) require(token.matches(options.text(key, 128)))
        }
        if (options.has("x_padding_method")) require(options.text("x_padding_method") in setOf("repeat-x", "tokenish"))
        if (options.has("x_padding_placement")) require(options.text("x_padding_placement") in
            setOf("cookie", "header", "query", "queryInHeader"))
        if (options.has("x_padding_obfs_mode")) require(options.opt("x_padding_obfs_mode") is Boolean)
    }

    // Local XHTTP uses decimal strings and inclusive string ranges. Keep their wire types intact.
    private fun xmux(options: JSONObject) {
        options.only("max_connections", "max_concurrency", "c_max_reuse_times", "h_max_request_times",
            "h_max_reusable_secs", "h_keep_alive_period")
        require(options.length() > 0)
        fun maximum(key: String): Int {
            if (!options.has(key)) return 0
            val match = requireNotNull(range.matchEntire(options.text(key, 21)))
            val from = match.groupValues[1].toInt()
            val to = match.groups[2]?.value?.toInt() ?: from
            require(to >= from)
            return to
        }
        val connections = maximum("max_connections")
        val concurrency = maximum("max_concurrency")
        require(connections == 0 || concurrency == 0)
        maximum("c_max_reuse_times")
        maximum("h_max_request_times")
        maximum("h_max_reusable_secs")
        if (options.has("h_keep_alive_period")) options.integer("h_keep_alive_period", Int.MIN_VALUE, Int.MAX_VALUE)
    }

    private fun group(node: JSONObject, tag: String) {
        val members = node.strings("outbounds", 64, 256)
        require(tag !in members)
        if (node.has("interrupt_exist_connections")) require(node.opt("interrupt_exist_connections") is Boolean)
        if (node.opt("type") == "selector") {
            node.only("type", "tag", "outbounds", "default", "interrupt_exist_connections")
            require(node.text("default") in members)
            return
        }
        node.only("type", "tag", "outbounds", "url", "udp_url", "interval", "idle_timeout", "tolerance",
            "interrupt_exist_connections")
        target(node.text("url", 2048), udp = false)
        target(node.text("udp_url", 2048), udp = true)
        node.integer("tolerance", 1, 65535)
        require(seconds(node.text("interval", 11)) <= seconds(node.text("idle_timeout", 11)))
    }

    private fun seconds(value: String): Long {
        val match = requireNotNull(duration.matchEntire(value))
        val factor = when (value.last()) {
            'h' -> 3600L
            'm' -> 60L
            else -> 1L
        }
        return (match.groupValues[1].toLong() * factor).also { require(it <= Long.MAX_VALUE / 1_000_000_000) }
    }

    private fun target(value: String, udp: Boolean) {
        val uri = URI(value)
        require(uri.scheme == (if (udp) "udp" else "https") && uri.rawUserInfo == null && uri.rawFragment == null)
        val name = requireNotNull(uri.host).removeSurrounding("[", "]")
        require(!uri.rawAuthority.endsWith(':') && (uri.port in 1..65535 || !udp && uri.port == -1))
        host(name, numeric = udp)
        if (udp) {
            require(uri.rawPath.isEmpty() || uri.rawPath == "/")
            val query = requireNotNull(uri.rawQuery)
            require(query.startsWith("name="))
            val question = query.removePrefix("name=")
            require(question.length in 1..253 && question.removeSuffix(".").split('.').all(label::matches))
        }
    }
}
