package io.syn443.policy

import java.net.URI
import kotlinx.serialization.json.*

/** This signed candidate needs a separate decision to switch transports. The engine must
 * validate the complete detour graph and the runtime must own fresh evidence. */
class RestrictedNetBirdPolicy private constructor(
    val overlayTag: String, val restrictedDetour: String, val managementOrigin: String,
    val directReturnIPv4: String?,
) {
    override fun toString() = "RestrictedNetBirdPolicy([redacted])"

    companion object {
        const val CAPABILITY = "netbird.restricted.v1"
        private const val FIELD = "restricted_detour"
        private const val RETURN = "direct_return_ipv4"
        private val returnFields = listOf(RETURN, "directReturnIPv4", "direct-return-ipv4")
        private val holdFields = listOf("hold_for_path", "holdForPath", "hold-for-path",
            "hold_identity_evidence", "holdIdentityEvidence", "hold-identity-evidence")
        // A quoted key can encode each ASCII character as six bytes.
        private val markerLengths = (returnFields + holdFields + FIELD).let { keys ->
            (keys.minOf { it.length } + 2)..(keys.maxOf { it.length } * 6 + 2)
        }
        private val identifier = Regex("[A-Za-z0-9_-]{1,64}")
        private val hostname = Regex("[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
        private val planFields = setOf("outbounds", "adaptive_routes", "cellular_detection")
        private val required = setOf("type", "tag", "connection_mode", "management_url", "managed", FIELD)
        private val allowed = required + setOf("hostname", "direct_ice_timeout_seconds", RETURN)
        private val identity = setOf("overlayId", "resourceId", "networkId", "identityEpoch", "setupReference", "setupVersion")
        private val local = setOf("setup_key", "state_directory", "managed_namespace", "credential_pending", "recover_existing")

        fun isGraphTag(value: String) = identifier.matches(value) && value != "direct" && !value.startsWith("syn443_")

        /** Reserved spellings, including aliases that must always be rejected. */
        fun isDirectReturnField(key: String) = returnFields.any { key.equals(it, ignoreCase = true) }

        fun isHoldField(key: String): Boolean = holdFields.any { key.equals(it, ignoreCase = true) }

        private fun text(node: JsonObject, name: String) =
            (node[name] as? JsonPrimitive)?.takeIf { it.isString }?.content
                ?: throw IllegalArgumentException("invalid_netbird_plan")

        private fun integer(node: JsonObject, name: String): Long {
            val value = node[name] as? JsonPrimitive
            require(value != null && !value.isString)
            return requireNotNull(value.longOrNull).also { require(it in 1..9_007_199_254_740_991L) }
        }

        /** The application can use this after its duplicate-preserving wire preflight. */
        fun parseOutbound(node: JsonObject): RestrictedNetBirdPolicy {
            require(node.keys.containsAll(required) && allowed.containsAll(node.keys))
            require(text(node, "type") == "netbird" && text(node, "connection_mode") == "direct")
            val tag = text(node, "tag")
            val detour = text(node, FIELD)
            require(isGraphTag(tag) && isGraphTag(detour) && tag != detour)
            if ("direct_ice_timeout_seconds" in node) require(integer(node, "direct_ice_timeout_seconds") in 2L..30L)
            if ("hostname" in node) require(hostname.matches(text(node, "hostname")))
            val url = text(node, "management_url")
            require(url.length in 1..2048 && url.all { it.code in 33..126 })
            val origin = try { URI(url) } catch (_: java.net.URISyntaxException) {
                throw IllegalArgumentException("invalid_netbird_origin")
            }
            require(origin.scheme == "https" && !origin.host.isNullOrEmpty() && '%' !in origin.host &&
                origin.rawUserInfo == null && origin.rawQuery == null && origin.rawFragment == null &&
                !origin.rawAuthority.endsWith(':') && (origin.port == -1 || origin.port in 1..65535) &&
                (origin.rawPath.isEmpty() || origin.rawPath == "/"))
            // A signed address authorizes only a literal dial to the exact DNS
            // origin. Legacy plans have no return target, even for a public IP.
            val directReturn = if (RETURN in node) {
                text(node, RETURN).also { require(validDirectReturnTarget(url, it)) }
            } else null
            val managed = node["managed"] as? JsonObject
            require(managed != null && managed.keys == identity)
            for (name in listOf("overlayId", "resourceId", "networkId")) require(identifier.matches(text(managed, name)))
            integer(managed, "identityEpoch")
            integer(managed, "setupVersion")
            val reference = text(managed, "setupReference")
            require(reference.length == 43 && Policy.decode64(reference).size == 32)
            return RestrictedNetBirdPolicy(tag, detour, url, directReturn)
        }

        // The service validates the same closed grammar on the other side of Binder.
        fun validDirectReturnTarget(url: String, address: String): Boolean = try {
            require(url.length in 1..261 && url.all { it.code in 33..126 } && address.length in 7..15)
            val host = requireNotNull(URI(url).host)
            CellularDetectionPolicy.requireHostname(host)
            require(host.substringAfterLast('.').first() in 'a'..'z' && url == "https://$host")
            CellularDetectionPolicy.requirePublicIPv4(address)
            true
        } catch (_: Exception) {
            false
        }

        /** Check raw keys before a JSON tree can discard a duplicate parent.
         * Old engines without the marker keep their existing numeric/array limits. */
        private fun markers(raw: String): Set<String> {
            if ("\\u" !in raw && !raw.contains(FIELD, ignoreCase = true) &&
                returnFields.none { raw.contains(it, ignoreCase = true) } &&
                holdFields.none { raw.contains(it, ignoreCase = true) }) return emptySet()
            val found = mutableSetOf<String>()
            var i = 0
            while (i < raw.length) {
                if (raw[i++] != '"') continue
                val start = i - 1
                while (i < raw.length) {
                    when (raw[i++]) {
                        '\\' -> { require(i < raw.length); i++ }
                        '"' -> break
                    }
                }
                val end = i
                while (i < raw.length && raw[i] in " \r\n\t") i++
                if (i >= raw.length || raw[i] != ':' || end - start !in markerLengths) continue
                val key = Canonical.json.decodeFromString<String>(raw.substring(start, end))
                require(!isHoldField(key))
                if (key.equals(FIELD, ignoreCase = true)) require(key == FIELD && found.add(FIELD))
                if (isDirectReturnField(key)) require(key == RETURN && found.add(RETURN))
            }
            require(RETURN !in found || FIELD in found)
            return found
        }

        /** Project only the reserved fields. Identity verification and graph
         * validation remain separate. Never include input data in a rejection. */
        fun fromEngine(raw: String): RestrictedNetBirdPolicy? = try {
            require(raw.length in 1..262_144 && raw.toByteArray(Charsets.UTF_8).size <= 262_144)
            val fields = markers(raw)
            if (fields.isEmpty()) null else {
                val root = Canonical.parseEngine(raw)
                require(root.keys.none { key -> planFields.any { key != it && key.equals(it, ignoreCase = true) } })
                require(root["adaptive_routes"] is JsonObject && root["cellular_detection"] is JsonObject)
                val nodes = root.getValue("outbounds").jsonArray
                require(nodes.size in 1..64)
                var plan: RestrictedNetBirdPolicy? = null
                for (value in nodes) {
                    val node = value.jsonObject
                    require(node.keys.none { key -> local.any { key.equals(it, ignoreCase = true) } ||
                        key != "type" && key.equals("type", ignoreCase = true) })
                    val type = text(node, "type")
                    if (type == "netbird") {
                        require(plan == null)
                        plan = parseOutbound(node)
                    } else {
                        require(!type.trim().equals("netbird", ignoreCase = true) &&
                            node.keys.none { it.equals("managed", ignoreCase = true) })
                    }
                }
                requireNotNull(plan).also { require((it.directReturnIPv4 != null) == (RETURN in fields)) }
            }
        } catch (_: Exception) {
            throw IllegalArgumentException("invalid_netbird_plan")
        }
    }
}
