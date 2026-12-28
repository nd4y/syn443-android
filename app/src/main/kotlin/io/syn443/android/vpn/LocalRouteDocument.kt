package io.syn443.android.vpn

import android.net.InetAddresses
import android.util.JsonReader
import android.util.JsonToken
import java.io.StringReader
import java.net.URI
import java.util.Locale
import org.json.JSONArray
import org.json.JSONObject

/** The local reader is separate from signed engine policies and never accepts arbitrary SDK options. */
internal object LocalRouteDocument {
    const val LIMIT = 262_144
    const val INVALID = "invalid_local_route_document"
    private val label = Regex("[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?")
    private val integer = Regex("0|[1-9][0-9]{0,9}")

    fun decode(raw: String): JSONObject = decode(raw, allowMinusOne = false)
    // Only the engine's read-only counters use -1 for the default route.
    fun counters(raw: String): JSONObject = decode(raw, allowMinusOne = true)

    private fun decode(raw: String, allowMinusOne: Boolean): JSONObject {
        require(raw.isNotEmpty() && raw.length <= LIMIT && raw.toByteArray().size <= LIMIT)
        // Android JSONObject accepts duplicate names, comments and quoted numbers.
        // Consume a strict wire document first, before any coercing accessors.
        JsonReader(StringReader(raw)).use { r ->
            var remaining = 20_000
            fun item(depth: Int) {
                require(depth <= 18 && --remaining >= 0)
                when (r.peek()) {
                    JsonToken.BEGIN_OBJECT -> {
                        r.beginObject()
                        val seen = hashSetOf<String>()
                        while (r.hasNext()) {
                            val name = r.nextName()
                            require(name.length in 1..96 && seen.size < 96 && seen.add(name.lowercase(Locale.ROOT)))
                            item(depth + 1)
                        }
                        r.endObject()
                    }
                    JsonToken.BEGIN_ARRAY -> {
                        r.beginArray()
                        var count = 0
                        while (r.hasNext()) { require(++count <= 2048); item(depth + 1) }
                        r.endArray()
                    }
                    JsonToken.STRING -> {
                        val value = r.nextString()
                        require(value.length <= 8192 && value.none(Char::isISOControl) &&
                            value.toByteArray().toString(Charsets.UTF_8) == value)
                    }
                    JsonToken.NUMBER -> {
                        val token = r.nextString()
                        require((allowMinusOne && token == "-1") || (integer.matches(token) && token.toIntOrNull() != null))
                    }
                    JsonToken.BOOLEAN -> r.nextBoolean()
                    else -> error(INVALID)
                }
            }
            item(0)
            require(r.peek() == JsonToken.END_DOCUMENT)
        }
        return JSONObject(raw)
    }

    fun JSONObject.fields(vararg names: String) {
        require(keys().asSequence().all { it in names })
    }

    fun JSONObject.text(key: String, max: Int = 256): String {
        val s = opt(key) as? String ?: error(INVALID)
        require(s.isNotBlank() && s.toByteArray().size <= max && s.none(Char::isISOControl))
        return s
    }

    fun JSONObject.number(key: String, range: IntRange): Int {
        val n = opt(key) as? Int ?: error(INVALID)
        require(n in range)
        return n
    }

    fun JSONObject.flag(key: String): Boolean = opt(key) as? Boolean ?: error(INVALID)

    fun JSONObject.array(key: String, max: Int, min: Int = 1): JSONArray =
        getJSONArray(key).also { require(it.length() in min..max) }

    fun JSONObject.texts(key: String, count: Int = 256, max: Int = 256): List<String> {
        val values = array(key, count)
        return List(values.length()) { i ->
            val s = values.opt(i) as? String ?: error(INVALID)
            require(s.isNotBlank() && s.toByteArray().size <= max && s.none(Char::isISOControl))
            s
        }.also { require(it.size == it.toSet().size) }
    }

    fun host(raw: String, literal: Boolean = true) {
        if (literal && InetAddresses.isNumericAddress(raw)) {
            require('%' !in raw)
            val ip = InetAddresses.parseNumericAddress(raw)
            require(!ip.isAnyLocalAddress && !ip.isLoopbackAddress && !ip.isMulticastAddress)
            return
        }
        val value = raw.removeSuffix(".")
        require(value.length in 1..253 && value.any { it !in "0123456789." } &&
            value.split('.').all(label::matches))
    }

    fun https(raw: String, origin: Boolean = false): URI {
        val uri = URI(raw)
        require(uri.scheme == "https" && uri.userInfo == null && uri.fragment == null &&
            uri.port.let { it == -1 || it in 1..65535 } && !uri.rawAuthority.endsWith(':'))
        host(requireNotNull(uri.host).removeSurrounding("[", "]"))
        if (origin) require(uri.rawPath.isNullOrEmpty() && uri.query == null)
        return uri
    }

    fun prefix(raw: String) {
        val parts = raw.split('/')
        require(parts.size == 2 && '%' !in raw && InetAddresses.isNumericAddress(parts[0]))
        val ip = InetAddresses.parseNumericAddress(parts[0])
        require(integer.matches(parts[1]) && parts[1].toInt() in 0..ip.address.size * 8)
    }
}
