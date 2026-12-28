package io.syn443.android.vpn

import android.net.InetAddresses
import io.syn443.android.vpn.LocalRouteDocument.fields
import io.syn443.android.vpn.LocalRouteDocument.text
import java.util.Base64
import org.json.JSONObject

/**
 * One AtomicFile and one AEAD record for the route document, selection and mesh receipt.
 * Selecting a group and completing enrollment preserve the document revision and each
 * other. Only the engine handoff reads the private mesh field.
 */
internal class LocalMeshMaterial private constructor(
    val document: String, private val value: String?, private val selections: String?,
) {
    class SelectionUnavailable : Exception()
    val enrolled: Boolean get() = value?.length == 43
    val hasMesh: Boolean get() = value != null

    companion object {
        // This is an internal frame, never a valid JSON document or a signed policy.
        private const val PREFIX = "\u0000SYN443-local-mesh-v1\n"
        private const val HEADER = "\u0000SYN443-local-routes-v2\n"
        private const val DEFAULTS = "-"
        private const val SELECTION_LIMIT = 4096

        private fun mesh(source: JSONObject): JSONObject? {
            val exits = source.getJSONArray("outbounds")
            return (0 until exits.length()).map { exits.getJSONObject(it) }
                .filter { it.opt("type") == "netbird" }.let {
                    require(it.size <= 1)
                    it.singleOrNull()
                }
        }

        /** Formatting an existing management origin differently is not a request
         * for a second peer. Preserve the exact identity directory or refuse
         * the replacement before creating a preview. No DNS lookups here. */
        fun conflictsWithSavedPeer(candidate: LocalRoutePlan, previous: String?): Boolean {
            if (candidate.overlayTags.isEmpty() || previous == null || !LocalRoutePlan.isLocal(previous)) return false
            val old = mesh(JSONObject(previous)) ?: return false
            val next = checkNotNull(mesh(JSONObject(candidate.raw)))
            if (!old.text("hostname").equals(next.text("hostname"), ignoreCase = true) ||
                LocalRoutePlan.namespace(old) == LocalRoutePlan.namespace(next)) return false
            fun origin(node: JSONObject): Pair<String, Int> {
                val url = LocalRouteDocument.https(node.text("management_url", 2048), origin = true)
                val value = checkNotNull(url.host).removeSurrounding("[", "]").removeSuffix(".")
                val host = if (InetAddresses.isNumericAddress(value)) {
                    checkNotNull(InetAddresses.parseNumericAddress(value).hostAddress)
                } else value.lowercase()
                return host to if (url.port == -1) 443 else url.port
            }
            return origin(old) == origin(next)
        }

        private fun evidence(value: String): String {
            require(value.length == 43 && value.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it in "-_" })
            val data = Base64.getUrlDecoder().decode(value)
            require(data.size == 32 && Base64.getUrlEncoder().withoutPadding().encodeToString(data) == value)
            return value
        }

        fun fromStorage(plaintext: String): LocalMeshMaterial {
            val choices = if (plaintext.startsWith(HEADER)) {
                val end = plaintext.indexOf('\n', HEADER.length)
                require(end - HEADER.length in 1..SELECTION_LIMIT)
                plaintext.substring(HEADER.length, end).also {
                    require(it == DEFAULTS || it.startsWith('{') && it.endsWith('}'))
                }
            } else null
            val body = if (choices == null) plaintext else plaintext.substring(HEADER.length + choices.length + 1)
            require(!body.startsWith(HEADER))
            if (!body.startsWith(PREFIX)) return LocalMeshMaterial(body, null, choices)
            val split = body.indexOf('\n', PREFIX.length)
            require(split > PREFIX.length)
            val value = body.substring(PREFIX.length, split)
            if (value.length == 43) evidence(value) else require(LocalRoutePlan.validSetupKey(value))
            return LocalMeshMaterial(body.substring(split + 1), value, choices)
        }

        fun prepare(candidate: LocalRoutePlan, prior: LocalMeshMaterial?): LocalMeshMaterial {
            if (candidate.overlayTags.isEmpty()) return LocalMeshMaterial(candidate.raw, null, DEFAULTS)
            val obj = JSONObject(candidate.raw)
            val node = checkNotNull(mesh(obj))
            val same = prior?.takeIf { it.hasMesh && it.namespace() == LocalRoutePlan.namespace(node) }
            if (node.has("local_registration")) {
                require(same != null)
                return LocalMeshMaterial(candidate.raw, same.value, DEFAULTS)
            }
            val key = node.text("setup_key")
            require(LocalRoutePlan.validSetupKey(key))
            node.remove("setup_key")
            node.put("local_registration", true)
            val stored = LocalRoutePlan.parse(obj.toString())
            // A reimport must never downgrade a confirmed identity to a fresh enrollment.
            return LocalMeshMaterial(stored.raw, same?.takeIf { it.enrolled }?.value ?: key, DEFAULTS)
        }
    }

    private fun namespace() = LocalRoutePlan.namespace(checkNotNull(mesh(JSONObject(document))))

    fun encoded(): String {
        val body = if (value == null) document else PREFIX + value + "\n" + document
        // Null denotes the previous on-disk format. Never attach a legacy sidecar to a new import.
        return if (selections == null) body else HEADER + selections + "\n" + body
    }

    fun effective(base: LocalRoutePlan, legacy: (LocalRoutePlan) -> LocalRoutePlan): LocalRoutePlan {
        require(base.raw == document)
        return try {
            when (selections) {
                null -> legacy(base)
                DEFAULTS -> base
                else -> base.withSelections(JSONObject(selections))
            }
        } catch (_: Exception) {
            // Fail closed on a corrupt preference. A reviewed replacement is still permitted.
            throw SelectionUnavailable()
        }
    }

    fun withSelections(base: LocalRoutePlan, positions: JSONObject): LocalMeshMaterial {
        require(base.raw == document)
        val choice = if (base.withSelections(positions) === base) DEFAULTS else positions.toString()
        require(choice.length in 1..SELECTION_LIMIT && '\n' !in choice)
        return LocalMeshMaterial(document, value, choice)
    }

    fun attach(rendered: JSONObject) {
        val node = checkNotNull(mesh(rendered))
        require(node.text("local_namespace") == namespace() && LocalRoutePlan.namespace(node) == namespace())
        require(!node.has("setup_key") && !node.has("managed_namespace") && !node.has("local_identity_evidence"))
        node.put(if (enrolled) "local_identity_evidence" else "setup_key", checkNotNull(value))
    }

    fun confirmed(proof: String): LocalMeshMaterial {
        require(proof.length in 3..512 && hasMesh)
        val frame = LocalRouteDocument.decode(proof)
        frame.fields("localNamespace", "identityEvidence", "keyless")
        require(frame.text("localNamespace") == namespace())
        val received = evidence(frame.text("identityEvidence"))
        val keyless = requireNotNull(frame.opt("keyless") as? Boolean)
        if (enrolled) {
            require(keyless && value == received)
            return this
        }
        // The native registration can have completed before a controller process death.
        // On that path the first observed proof already represents keyless recovery.
        return LocalMeshMaterial(document, received, selections)
    }

    override fun toString() = "LocalMeshMaterial([redacted])"
}
