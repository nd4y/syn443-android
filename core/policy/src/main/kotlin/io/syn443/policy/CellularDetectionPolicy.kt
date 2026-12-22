package io.syn443.policy

import java.util.Base64
import java.util.Collections
import kotlinx.serialization.json.*

/** Compiled metadata only. Parsing grants no socket, route or detector admission. */
class CellularDetectionPolicy private constructor(
    val control: Endpoint, comparisons: List<Endpoint>, val contentHash: String,
) {
    val comparisons: List<Endpoint> = Collections.unmodifiableList(comparisons.toList())

    class Endpoint internal constructor(val address: String, val hostname: String, val port: Int,
        val path: String, val spkiSha256: String?, private val bytes: ByteArray) {
        fun addressBytes(): ByteArray = bytes.copyOf()
        override fun toString() = "CellularProbeEndpoint([redacted])"
    }

    override fun toString() = "CellularDetectionPolicy([redacted])"

    companion object {
        const val CAPABILITY = "network.cellular-detection.v1"
        private val label = Regex("[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
        private val octet = Regex("0|[1-9][0-9]{0,2}")
        private val hex = Regex("[0-9a-fA-F]{1,4}")

        /** Preserve duplicate keys, integer lexemes and the original byte limit. */
        fun parse(raw: String): CellularDetectionPolicy {
            require(raw.length <= 4096 && raw.toByteArray(Charsets.UTF_8).size <= 4096)
            val value = Canonical.parse(raw) as? JsonObject ?: throw IllegalArgumentException("invalid_cellular_detection")
            require(value.keys == setOf("control", "comparisons"))
            val comparisons = value.getValue("comparisons") as? JsonArray ?: throw IllegalArgumentException("invalid_cellular_detection")
            require(comparisons.size == 2)
            val endpoints = listOf(endpoint(value.getValue("control"))) + comparisons.map(::endpoint)
            require(endpoints.map { it.addressBytes().toList() }.distinct().size == 3 &&
                endpoints.map { it.hostname }.distinct().size == 3)
            return CellularDetectionPolicy(endpoints[0], endpoints.drop(1), Policy.hash(Canonical.encode(value)))
        }

        fun fromEngine(raw: String): CellularDetectionPolicy? {
            require(raw.length <= 262144 && raw.toByteArray(Charsets.UTF_8).size <= 262144)
            return RouteCheckProfiles.extract(raw, "cellular_detection")?.let(::parse)
        }

        private fun endpoint(input: JsonElement): Endpoint {
            val value = input as? JsonObject ?: throw IllegalArgumentException("invalid_cellular_endpoint")
            val required = setOf("address", "hostname", "port", "path")
            require(value.keys == required || value.keys == required + "spkiSha256")
            fun text(name: String) = (value[name] as? JsonPrimitive)?.takeIf { it.isString }?.content
                ?: throw IllegalArgumentException("invalid_cellular_endpoint")
            val address = text("address")
            val bytes = numericAddress(address)
            require(publicAddress(bytes))
            val host = text("hostname")
            requireHostname(host)
            val port = (value["port"] as? JsonPrimitive)?.takeUnless { it.isString }?.intOrNull
            require(port != null && port in 1..65535)
            val path = text("path")
            require(path.length in 1..128 && path.startsWith('/') && "//" !in path &&
                path.split('/').all { part -> part !in setOf(".", "..") && part.all {
                    it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it in "-._~"
                } })
            val pin = if ("spkiSha256" in value) text("spkiSha256").also {
                require(it.length == 43)
                val decoded = Base64.getUrlDecoder().decode(it)
                require(decoded.size == 32 && Base64.getUrlEncoder().withoutPadding().encodeToString(decoded) == it)
            } else null
            return Endpoint(address, host, port, path, pin, bytes)
        }

        internal fun requireHostname(host: String) {
            require(host.length <= 253)
            val labels = host.split('.')
            require(labels.size >= 2 && labels.all(label::matches) &&
                !host.endsWith(".localhost") && labels.last().any { it !in '0'..'9' })
        }

        internal fun requirePublicIPv4(text: String) {
            require(publicAddress(ipv4(text)))
        }

        private fun ipv4(text: String): ByteArray {
            require(text.length in 7..15)
            val parts = text.split('.')
            require(parts.size == 4 && parts.all { octet.matches(it) && it.toInt() <= 255 })
            return ByteArray(4) { parts[it].toInt().toByte() }
        }

        /** Bounded literal decoder. Never calls a DNS or InetAddress name API. */
        private fun numericAddress(text: String): ByteArray {
            if (':' !in text) return ipv4(text)
            require(text.length in 2..45 && text.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' })
            val expanded = if ('.' in text) {
                val split = text.lastIndexOf(':')
                val v4 = ipv4(text.substring(split + 1)).map { it.toInt() and 255 }
                text.substring(0, split + 1) + ((v4[0] shl 8) or v4[1]).toString(16) + ":" +
                    ((v4[2] shl 8) or v4[3]).toString(16)
            } else text
            val sides = expanded.split("::")
            require(sides.size in 1..2)
            fun words(side: String) = if (side.isEmpty()) emptyList() else side.split(':').map {
                require(hex.matches(it)); it.toInt(16)
            }
            val left = words(sides[0])
            val right = if (sides.size == 2) words(sides[1]) else emptyList()
            val used = left.size + right.size
            require(if (sides.size == 2) used < 8 else used == 8)
            val words = left + List(8 - used) { 0 } + right
            val bytes = ByteArray(16) { index -> (words[index / 2] shr (if (index % 2 == 0) 8 else 0)).toByte() }
            require(!(bytes.take(10).all { it == 0.toByte() } && bytes[10] == (-1).toByte() && bytes[11] == (-1).toByte()))
            return bytes
        }

        /** Exact first-cut parity with Control Plane egress.PublicIP exclusions. */
        private fun publicAddress(bytes: ByteArray): Boolean {
            val n = bytes.map { it.toInt() and 255 }
            if (n.size == 16) return (n[0] and 0xe0) == 0x20 &&
                !(n[0] == 0x20 && n[1] == 1 && (n[2] == 0 && n[3] == 0 || n[2] == 0x0d && n[3] == 0xb8)) &&
                !(n[0] == 0x20 && n[1] == 2)
            return n[0] !in setOf(0, 10, 127) && n[0] < 224 &&
                !(n[0] == 100 && n[1] in 64..127) && !(n[0] == 169 && n[1] == 254) &&
                !(n[0] == 172 && n[1] in 16..31) && !(n[0] == 192 && n[1] == 168) &&
                !(n[0] == 192 && n[1] == 0 && n[2] in setOf(0, 2)) &&
                !(n[0] == 198 && (n[1] in 18..19 || n[1] == 51 && n[2] == 100)) &&
                !(n[0] == 203 && n[1] == 0 && n[2] == 113)
        }
    }
}
