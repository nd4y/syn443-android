package io.syn443.identity

import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import java.security.MessageDigest
import java.util.Base64
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/** Project only server addresses onto an already approved set of VLESS slots.
 * The provider cannot add a slot or update any other connection parameter. */
object SubscriptionProjection {
    private val limit = minOf(8 * 1024 * 1024, DeviceSubscription.MAX_BODY)
    private val fingerprint = Regex("[0-9a-f]{64}")
    private val link = Regex(
        "vless://([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})" +
            "@([^:/?#@]+):([1-9][0-9]{0,4})[/?#][!-~]+"
    )
    private val label = Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
    private val topLevel = Regex("[a-z]{2,63}")
    private val reserved = setOf("localhost", "local", "internal", "lan", "home", "corp", "private",
        "localdomain", "arpa", "onion", "test", "invalid", "alt", "example.com", "example.net", "example.org")

    fun direct(bytes: ByteArray, expected: Set<String>): Map<String, String> = project(expected) { wanted, add ->
        require(bytes.size in 1..limit)
        val text = subscriptionText(bytes)
        val digest = MessageDigest.getInstance("SHA-256")
        for (line in text.lineSequence()) {
            if (!line.startsWith("vless://")) continue
            val match = link.matchEntire(line) ?: continue
            if (match.groupValues[3].toInt() > 65535) continue
            val host = checkNotNull(match.groups[2])
            // Do not parse a URI, trim, decode escapes or reorder a query.
            // Every byte outside this capture passed the ASCII grammar above.
            val material = line.replaceRange(host.range, "_").toByteArray(Charsets.US_ASCII)
            val key = try { digest.digest(material).toHexString() } finally { material.fill(0) }
            if (key in wanted) add(key, host.value)
        }
    }

    fun cached(bytes: ByteArray, expected: Set<String>): Map<String, String> = project(expected) { wanted, add ->
        require(bytes.size in 1..65_536)
        val root = Canonical.parse(Policy.utf8(bytes)) as JsonObject
        require(root.keys == setOf("version", "exits") && root["version"] == JsonPrimitive(1))
        val exits = root.getValue("exits") as JsonArray
        require(exits.size == wanted.size)
        for (item in exits) {
            val row = item as JsonObject
            require(row.keys == setOf("key", "server"))
            fun field(name: String) = (row.getValue(name) as JsonPrimitive).also { require(it.isString) }.content
            add(field("key"), field("server"))
        }
    }

    private fun project(expected: Set<String>, read: (Set<String>, (String, String) -> Unit) -> Unit): Map<String, String> {
        try {
            require(expected.size in 1..64)
            val wanted = expected.toSet()
            require(wanted.size == expected.size && wanted.all(fingerprint::matches))
            val found = linkedMapOf<String, String>()
            read(wanted) { key, server ->
                require(key in wanted && key !in found && allowedServer(server))
                found[key] = server
            }
            require(found.keys == wanted)
            return wanted.associateWith { found.getValue(it) }
        } catch (_: Exception) {
            // JSON, UTF-8 and Base64 failures may quote sensitive input.
            throw IllegalArgumentException("invalid_subscription_projection")
        }
    }

    private fun subscriptionText(bytes: ByteArray): String {
        val raw = Policy.utf8(bytes)
        if ("vless://" in raw) return raw
        val compact = raw.filterNot { it == '\r' || it == '\n' }
        val url = '-' in compact || '_' in compact
        val decoded = (if (url) Base64.getUrlDecoder() else Base64.getDecoder()).decode(compact)
        try {
            val encoder = if (url) Base64.getUrlEncoder() else Base64.getEncoder()
            val canonical = if ('=' in compact) encoder else encoder.withoutPadding()
            require(canonical.encodeToString(decoded) == compact)
            return Policy.utf8(decoded)
        } finally {
            decoded.fill(0)
        }
    }

    private fun allowedServer(value: String): Boolean {
        if (value.length !in 1..253) return false
        val parts = value.split('.')
        if (value.all { it in '0'..'9' || it == '.' }) {
            if (parts.size != 4) return false
            val octets = parts.map {
                val octet = it.toIntOrNull() ?: return false
                if (octet !in 0..255 || it != octet.toString()) return false
                octet
            }
            val (a, b, c) = octets
            return a in 1..223 && a != 10 && a != 127 &&
                !(a == 100 && b in 64..127 || a == 169 && b == 254 || a == 172 && b in 16..31 ||
                    a == 192 && (b == 0 && (c == 0 || c == 2) || b == 88 && c == 99 || b == 168) ||
                    a == 198 && (b in 18..19 || b == 51 && c == 100) || a == 203 && b == 0 && c == 113)
        }
        return parts.size >= 2 && topLevel.matches(parts.last()) && parts.all(label::matches) &&
            reserved.none { value == it || value.endsWith("." + it) }
    }
}
