package io.syn443.android.vpn

import io.syn443.android.vpn.LocalRouteDocument.fields
import io.syn443.android.vpn.LocalRouteDocument.flag
import io.syn443.android.vpn.LocalRouteDocument.text
import java.util.Base64
import org.json.JSONObject

/**
 * One AtomicFile and one AEAD record. Only the engine handoff reads the private field.
 * The route document and its revision stay unchanged when enrollment completes, so a
 * running selector or an address refresh never reintroduces a spent setup key.
 */
internal class LocalMeshMaterial private constructor(val document: String, private val value: String?) {
    val enrolled: Boolean get() = value?.length == 43
    val hasMesh: Boolean get() = value != null

    companion object {
        // This is an internal frame, never a valid JSON document or a signed policy.
        private const val PREFIX = "\u0000SYN443-local-mesh-v1\n"

        private fun mesh(source: JSONObject): JSONObject? {
            val exits = source.getJSONArray("outbounds")
            return (0 until exits.length()).map { exits.getJSONObject(it) }
                .filter { it.opt("type") == "netbird" }.let {
                    require(it.size <= 1)
                    it.singleOrNull()
                }
        }

        private fun evidence(value: String): String {
            require(value.length == 43 && value.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it in "-_" })
            val data = Base64.getUrlDecoder().decode(value)
            require(data.size == 32 && Base64.getUrlEncoder().withoutPadding().encodeToString(data) == value)
            return value
        }

        fun fromStorage(plaintext: String): LocalMeshMaterial {
            if (!plaintext.startsWith(PREFIX)) return LocalMeshMaterial(plaintext, null)
            val split = plaintext.indexOf('\n', PREFIX.length)
            require(split > PREFIX.length)
            val value = plaintext.substring(PREFIX.length, split)
            if (value.length == 43) evidence(value) else require(LocalRoutePlan.validSetupKey(value))
            return LocalMeshMaterial(plaintext.substring(split + 1), value)
        }

        fun prepare(candidate: LocalRoutePlan, prior: LocalMeshMaterial?): LocalMeshMaterial {
            if (candidate.overlayTags.isEmpty()) return LocalMeshMaterial(candidate.raw, null)
            val obj = JSONObject(candidate.raw)
            val node = checkNotNull(mesh(obj))
            val same = prior?.takeIf { it.hasMesh && it.namespace() == LocalRoutePlan.namespace(node) }
            if (node.has("local_registration")) {
                require(same != null)
                return LocalMeshMaterial(candidate.raw, same.value)
            }
            val key = node.text("setup_key")
            require(LocalRoutePlan.validSetupKey(key))
            node.remove("setup_key")
            node.put("local_registration", true)
            val stored = LocalRoutePlan.parse(obj.toString())
            // A reimport must never downgrade a confirmed identity to a fresh enrollment.
            return LocalMeshMaterial(stored.raw, same?.takeIf { it.enrolled }?.value ?: key)
        }
    }

    private fun namespace() = LocalRoutePlan.namespace(checkNotNull(mesh(JSONObject(document))))

    fun encoded() = if (value == null) document else PREFIX + value + "\n" + document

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
        val keyless = frame.flag("keyless")
        if (enrolled) {
            require(keyless && value == received)
            return this
        }
        // The native registration can have completed before a controller process death.
        // On that path the first observed proof already represents keyless recovery.
        return LocalMeshMaterial(document, received)
    }

    override fun toString() = "LocalMeshMaterial([redacted])"
}
