package io.syn443.android

import io.syn443.android.vpn.LocalProxyOptions
import java.util.Base64
import java.util.UUID
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class LocalProxyOptionsTest {
    private fun valid(node: JSONObject) {
        val original = node.toString()
        LocalProxyOptions.validate(node)
        assertEquals(original, node.toString())
    }

    private fun denied(node: JSONObject) {
        val failure = assertThrows(IllegalArgumentException::class.java) { LocalProxyOptions.validate(node) }
        assertEquals("invalid_local_proxy_options", failure.message)
        assertNull(failure.cause)
    }

    private fun node(type: String, tag: String = "Sample 🚀") = JSONObject().put("type", type).put("tag", tag)

    private fun group(type: String) = node(type).put("interrupt_exist_connections", false)
        .put("outbounds", JSONArray().put("Один 🌐").put("Two"))

    private fun tls() = JSONObject().put("enabled", true).put("insecure", false)
        .put("server_name", "service.example.invalid").put("alpn", JSONArray().put("h2").put("http/1.1"))

    private fun vless() = node("vless").put("server", "192.0.2.9").put("server_port", 443)
        .put("uuid", UUID(0L, 1L).toString()).put("packet_encoding", "").put("tls", tls())

    private fun ws() = JSONObject().put("type", "ws").put("path", "/example?ed=256")
        .put("headers", JSONObject().put("Host", "ws.example.invalid"))

    private fun encoded(size: Int) = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(size) { it.toByte() })

    @Test fun validatesDirectAndSelectorWithoutCoercion() {
        valid(node("direct", "🚀".repeat(64)))
        for (invalid in listOf("🚀".repeat(65), " ", "line\nbreak", "\uD800")) denied(node("direct", invalid))
        denied(node("direct").put("server", "unused.example.invalid"))
        denied(node("direct").put("Tag", "alias"))
        denied(node("DIRECT"))
        denied(node("netbird"))
        val selector = group("selector").put("default", "Один 🌐")
        valid(selector)
        denied(JSONObject(selector.toString()).put("interrupt_exist_connections", "false"))
        denied(JSONObject(selector.toString()).put("default", "missing"))
        denied(JSONObject(selector.toString()).put("default", JSONObject.NULL))
        denied(JSONObject(selector.toString()).put("Default", "Two"))
        for (members in listOf("Two", JSONArray(), JSONArray().put("Two").put("Two"),
            JSONArray().put("Two").put(1), JSONArray().put("Sample 🚀").put("Two"))) {
            denied(group("selector").put("default", "Two").put("outbounds", members))
        }
        val all = JSONArray((1..64).map { "member $it" })
        valid(group("selector").put("outbounds", all).put("default", "member 1"))
        denied(group("selector").put("outbounds", all.put("member 65")).put("default", "member 1"))
    }

    @Test fun validatesTlsWebSocketAndResolver() {
        val resolver = JSONObject().put("server", "DNS 🌐").put("strategy", "prefer_ipv4")
        val route = vless().put("transport", ws()).put("domain_resolver", resolver).put("detour", "Hop 1")
        valid(route)
        valid(route.put("server", "edge.example.invalid").put("server_port", 1))
        valid(route.put("server", "2001:db8::1").put("server_port", 65535))
        denied(route.put("detour", route.getString("tag")))
        for (port in listOf(0, -1, 65536, 443.0, "443", true, JSONObject.NULL)) denied(vless().put("server_port", port))
        for (address in listOf("a b", "a@b", "host:80", "example.invalid/", "[::1]", "0.0.0.0")) {
            denied(vless().put("server", address))
        }
        denied(vless().put("uuid", "not-a-uuid"))
        denied(vless().put("packet_encoding", "unsupported"))
        denied(vless().put("flow", true))
        denied(vless().apply { remove("tls") })
        denied(vless().put("domain_resolver", resolver.put("strategy", "invalid")))
        denied(vless().put("domain_resolver", resolver.put("strategy", "prefer_ipv4").put("extra", false)))
        for (options in listOf(tls().put("enabled", "true"), tls().put("insecure", true),
            tls().put("insecure", "false"), tls().put("Insecure", false), tls().put("alpn", "h2"),
            tls().put("alpn", JSONArray()), tls().put("alpn", JSONArray().put(3)), tls().put("server_name", ""))) {
            denied(vless().put("tls", options))
        }
        for (headers in listOf(JSONObject().put("host", "ws.example.invalid"),
            JSONObject().put("Host", "a\r\nX-Injected: data"), JSONObject().put("Host", JSONArray().put("a")),
            JSONObject().put("Host", "ws.example.invalid").put("Authorization", "untrusted"))) {
            denied(vless().put("transport", ws().put("headers", headers)))
        }
        denied(vless().put("transport", ws().put("path", "relative")))
        denied(vless().put("transport", ws().put("type", "grpc")))
    }

    @Test fun validatesRealityAndEncryptionWire() {
        val reality = JSONObject().put("enabled", true).put("public_key", encoded(32)).put("short_id", "0123456789abcdef")
        val utls = JSONObject().put("enabled", true).put("fingerprint", "chrome")
        val options = tls().apply { remove("alpn") }.put("utls", utls).put("reality", reality)
        val profile = vless().put("flow", "xtls-rprx-vision").put("tls", options)
        valid(profile)
        for (bad in listOf("", "abc", "xz", "00".repeat(9))) denied(profile.apply { reality.put("short_id", bad) })
        reality.put("short_id", "01")
        for (bad in listOf(encoded(31), encoded(32) + "=", "invalid!")) denied(profile.apply { reality.put("public_key", bad) })
        reality.put("public_key", encoded(32))
        denied(profile.apply { utls.put("fingerprint", "invented") })
        denied(profile.apply { options.remove("utls") })
        val prefix = "mlkem768x25519plus.native.0rtt."
        val envelope = prefix + encoded(1184)
        assertEquals(1610, envelope.length)
        valid(vless().put("transport", ws()).put("encryption", envelope))
        for (bad in listOf("unknown.native.0rtt." + encoded(32), prefix, prefix + encoded(31),
            prefix + "pad", prefix + encoded(32) + ".pad", prefix + "x".repeat(8192))) {
            denied(vless().put("encryption", bad))
        }
    }

    @Test fun validatesXhttpStringRangesAndBounds() {
        fun profile(options: JSONObject, mode: String = "packet-up") = vless().put("transport", JSONObject()
            .put("type", "xhttp").put("mode", mode).put("path", "/example").put("xmux", options))
        val settings = JSONObject().put("max_connections", "0").put("max_concurrency", "2-4")
            .put("c_max_reuse_times", "1").put("h_max_request_times", "1-200")
            .put("h_max_reusable_secs", "2147483647").put("h_keep_alive_period", -1)
        valid(profile(settings))
        fun advanced() = profile(settings).apply {
            getJSONObject("transport").put("host", "cdn.example.invalid")
                .put("sc_max_buffered_posts", 6).put("sc_max_each_post_bytes", "512-2048")
                .put("sc_stream_up_server_secs", "4-12").put("session_placement", "header")
                .put("session_key", "X-Session").put("seq_placement", "query").put("seq_key", "position")
                .put("x_padding_method", "tokenish").put("x_padding_obfs_mode", true)
                .put("x_padding_header", "X-Test").put("x_padding_key", "pad")
                .put("x_padding_placement", "queryInHeader").put("uplink_http_method", "GET")
        }
        valid(advanced())
        for ((key, value) in listOf("mode" to "stream-one", "session_key" to "space key",
            "seq_placement" to "invalid", "x_padding_header" to "bad\r\nheader",
            "x_padding_method" to "invalid", "x_padding_placement" to "body",
            "sc_max_each_post_bytes" to "343-1", "sc_stream_up_server_secs" to "2147483648")) {
            denied(advanced().apply { getJSONObject("transport").put(key, value) })
        }
        denied(profile(settings, "other"))
        denied(profile(settings.put("max_connections", "1")))
        settings.remove("max_concurrency")
        valid(profile(settings.put("max_connections", "2"), "stream-one"))
        denied(profile(settings.put("h_keep_alive_period", "10")))
        denied(profile(settings.put("h_keep_alive_period", 2147483648L)))
        for (bad in listOf("2-1", "-1", "", "1-2-3", "2147483648", "1.5", " 1", 1, 1.0,
            JSONObject().put("from", 1).put("to", 2), JSONObject.NULL)) {
            denied(profile(JSONObject().put("max_connections", bad)))
        }
        denied(profile(JSONObject().put("max_Connections", "2")))
    }

    @Test fun validatesUrlTestTargetsAndIntervals() {
        fun probe() = group("urltest").put("url", "https://probe.example.invalid/ok")
            .put("udp_url", "udp://192.0.2.53:53?name=example.invalid").put("tolerance", 100)
            .put("interval", "3m").put("idle_timeout", "3m")
        valid(probe())
        valid(probe().put("interval", "180s").put("udp_url", "udp://[2001:db8::53]:53?name=example.invalid"))
        for (bad in listOf("http://probe.example.invalid", "https://user@probe.example.invalid", "https://example.invalid:0",
            "https://example.invalid/#fragment", "https://invalid host/")) denied(probe().put("url", bad))
        for (bad in listOf("https://example.invalid", "udp://example.invalid:53?name=test", "udp://192.0.2.53:0?name=test",
            "udp://192.0.2.53:53/path?name=test", "udp://192.0.2.53:53?name=", "udp://192.0.2.53:53?name=a&name=b")) {
            denied(probe().put("udp_url", bad))
        }
        for (bad in listOf(100.0, "100", 0, 65536)) denied(probe().put("tolerance", bad))
        for (bad in listOf("0s", "-1s", "181s", "1d", "9999999999h", 1)) denied(probe().put("interval", bad))
        denied(probe().put("default", "Two"))
    }
}
