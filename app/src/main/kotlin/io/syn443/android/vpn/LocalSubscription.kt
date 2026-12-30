package io.syn443.android.vpn

import android.net.InetAddresses
import android.util.Base64
import io.syn443.android.vpn.LocalRouteDocument.array
import io.syn443.android.vpn.LocalRouteDocument.fields
import io.syn443.android.vpn.LocalRouteDocument.https
import io.syn443.android.vpn.LocalRouteDocument.number
import io.syn443.android.vpn.LocalRouteDocument.text
import io.syn443.android.vpn.LocalRouteDocument.texts
import io.syn443.identity.SubscriptionCredential
import io.syn443.identity.SubscriptionProjection
import java.net.URI
import org.json.JSONArray
import org.json.JSONObject

/** All provider material stays within the authenticated route file and controller. */
internal class LocalSubscription private constructor(
    val index: Int, val mode: String, val minutes: Int, private val binding: String,
    val panel: SubscriptionCredential, val direct: SubscriptionCredential,
    private val slots: Map<String, Int>,
) {
    companion object {
        const val PANEL = "panel"
        const val DIRECT = "direct"
        const val MAX_SOURCES = 16
        private val hash = Regex("[0-9a-f]{64}")
        private val tokenFormat = Regex("[A-Za-z0-9_-]{43}")

        private fun url(value: String): URI = https(value).also {
            require(it.port == -1 || it.port == 443)
            require(it.host.contains('.') && !it.host.endsWith('.') && !InetAddresses.isNumericAddress(it.host))
            require(value == it.toASCIIString() && it.normalize() == it)
        }

        // Permit an explicitly reviewed split DNS host, never an entire private network.
        private fun allow(source: JSONObject): List<String> {
            if (!source.has("networks")) return emptyList()
            return source.texts("networks", 4, 52).onEach { cidr ->
                val host = cidr.substringBefore('/')
                val address = InetAddresses.parseNumericAddress(host)
                require('%' !in host && '/' in cidr && cidr.substringAfter('/') == (address.address.size * 8).toString())
                require(address.isSiteLocalAddress && address.address.size == 4 ||
                    address.address.size == 16 && (address.address[0].toInt() and 0xfe) == 0xfc)
            }
        }

        fun read(options: JSONObject, outputs: JSONArray): List<LocalSubscription> {
            if (!options.has("subscriptions")) return emptyList()
            val list = options.array("subscriptions", MAX_SOURCES)
            val providers = mutableSetOf<String>()
            val readers = mutableSetOf<String>()
            val clients = mutableSetOf<String>()
            val assigned = mutableSetOf<Int>()
            val keys = mutableSetOf<String>()
            return List(list.length()) { at ->
                val row = list.getJSONObject(at)
                row.fields("mode", "minutes", "panel", "direct", "slots")
                val mode = if (row.has("mode")) row.text("mode") else PANEL
                require(mode in setOf(PANEL, DIRECT))
                val minutes = row.number("minutes", 60..10080)
                val cache = row.getJSONObject("panel")
                cache.fields("url", "token", "networks")
                val service = url(cache.text("url", 2048))
                require(service.rawPath == "/v1/local/addresses" && service.rawQuery == null)
                val token = cache.text("token", 43)
                require(tokenFormat.matches(token) && readers.add(token))
                val flags = Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP
                val decoded = Base64.decode(token, flags)
                try {
                    require(decoded.size == 32 && Base64.encodeToString(decoded, flags) == token)
                } finally { decoded.fill(0) }
                val panel = SubscriptionCredential(service.toString(), mapOf(
                    "Authorization" to "Bearer $token", "Accept" to "application/json", "User-Agent" to "SYN443-Address/1"
                ), allowedNetworks = allow(cache))
                val owner = row.getJSONObject("direct")
                owner.fields("url", "clientId", "networks")
                val source = url(owner.text("url", 8192))
                require(!source.host.equals(service.host, true) && providers.add(source.toString()))
                val identity = if (owner.has("clientId")) owner.text("clientId", 36).also {
                    require(clients.add(it))
                } else ""
                val direct = SubscriptionCredential(source.toString(),
                    mapOf("Accept" to "*/*", "User-Agent" to "SYN443-Subscription/1"),
                    allowedNetworks = allow(owner), clientId = identity)
                panel.validate()
                direct.validate()
                val mapping = row.array("slots", 64)
                val slots = linkedMapOf<String, Int>()
                for (i in 0 until mapping.length()) {
                    val slot = mapping.getJSONObject(i)
                    slot.fields("key", "index")
                    val pos = slot.number("index", 0 until outputs.length())
                    val key = slot.text("key", 64)
                    require(hash.matches(key) && keys.add(key) && assigned.add(pos))
                    require(outputs.getJSONObject(pos).text("type") == "vless")
                    slots[key] = pos
                }
                val metadata = JSONObject(row.toString()).apply { remove("mode") }
                val scope = LocalRoutePlan.sha256(options.text("source_sha256") + "\u0000" + metadata.toString())
                LocalSubscription(at, mode, minutes, scope, panel, direct, slots)
            }
        }
    }

    val id get() = binding
    // These identities follow the same boundaries as in-flight reservations.
    // They never participate in a projection, public status or scheduled job.
    val providerRef by lazy { "provider/" + LocalRoutePlan.sha256(direct.url) }
    val readerRef by lazy { "reader/" + LocalRoutePlan.sha256(panel.headers.getValue("Authorization")) }
    val isPanel get() = mode == PANEL
    val credential get() = if (isPanel) panel else direct
    val expected: Set<String> get() = slots.keys.toSet()

    fun describe() = JSONObject().put("index", index).put("mode", mode).put("minutes", minutes)
        .put("size", slots.size).put("updatedAt", 0).put("result", "waiting")

    fun project(bytes: ByteArray): Map<String, String> = if (isPanel) {
        SubscriptionProjection.cached(bytes, expected)
    } else SubscriptionProjection.direct(bytes, expected)

    /** Compare every approved slot. Only the result may leave the controller. */
    fun sameServers(next: JSONArray, active: JSONArray): Boolean = slots.values.all { index ->
        next.getJSONObject(index).text("server") == active.getJSONObject(index).text("server")
    }

    /** No new exit, selector, DNS or routing option can be supplied by a response. */
    fun apply(outputs: JSONArray, addresses: Map<String, String>) {
        require(addresses.keys == slots.keys)
        val exits = JSONArray()
        addresses.forEach { (k, v) -> exits.put(JSONObject().put("key", k).put("server", v)) }
        val checked = SubscriptionProjection.cached(
            JSONObject().put("version", 1).put("exits", exits).toString().toByteArray(), expected)
        for ((key, pos) in slots) {
            val node = outputs.getJSONObject(pos)
            val value = checked.getValue(key)
            require(node.text("type") == "vless")
            // Rebuilding a domain dependency graph from a different host class
            // requires another manual review of the document's resolver paths.
            require(InetAddresses.isNumericAddress(node.text("server")) == InetAddresses.isNumericAddress(value))
            node.put("server", value)
        }
    }

    override fun toString() = "LocalSubscription([redacted])"
}
