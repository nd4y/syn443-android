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
    private val savedPeers: Map<String, SavedPeer> = emptyMap(),
) {
    private class SavedPeer(val namespace: String, val proof: String?)

    class SelectionUnavailable : Exception()
    class IdentityConflict : IllegalArgumentException()
    class IdentityUnavailable : IllegalArgumentException()
    class StaleReview : IllegalArgumentException()
    enum class Registration { NONE, EXISTING, REQUIRED, RECOVERY }

    /** Kept only in the controller. No setup key or identity hint crosses Binder. */
    class Review internal constructor(val registration: Registration, private val binding: String?) {
        fun matches(current: LocalMeshMaterial): Boolean =
            registration == current.registration && binding == current.pinned()
    }

    private val recovering: Boolean get() = value?.startsWith(RECOVERY) == true
    private fun pinned() = value?.takeIf { enrolled || recovering }
    fun review() = Review(registration, pinned())

    val enrolled: Boolean get() = value?.length == 43
    val hasMesh: Boolean get() = value != null
    val registration: Registration get() = when {
        !hasMesh -> Registration.NONE
        enrolled -> Registration.EXISTING
        recovering -> Registration.RECOVERY
        else -> Registration.REQUIRED
    }

    companion object {
        // This is an internal frame, never a valid JSON document or a signed policy.
        private const val PREFIX = "\u0000SYN443-local-mesh-v1\n"
        private const val HEADER = "\u0000SYN443-local-routes-v2\n"
        private const val HISTORY = "\u0000SYN443-local-peer-index-v1\n"
        private const val DEFAULTS = "-"
        // A restriction on what may be presented to the SDK, never a successful Start.
        private const val RECOVERY = "!"
        private val digest = Regex("[0-9a-f]{64}")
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
            return peerKey(old) == peerKey(next) && LocalRoutePlan.namespace(old) != LocalRoutePlan.namespace(next)
        }

        // Hash the canonical origin and device name without recording either.
        // The exact namespace still binds the SDK directory and the actual key.
        private fun peerKey(node: JSONObject): String {
            val url = LocalRouteDocument.https(node.text("management_url", 2048), origin = true)
            val value = checkNotNull(url.host).removeSurrounding("[", "]").removeSuffix(".")
            val host = if (InetAddresses.isNumericAddress(value)) {
                checkNotNull(InetAddresses.parseNumericAddress(value).hostAddress)
            } else value.lowercase()
            val port = if (url.port == -1) 443 else url.port
            return LocalRoutePlan.sha256(listOf("local-peer-v1", host, port.toString(), node.text("hostname").lowercase())
                .joinToString("\u0000"))
        }

        private fun decodeHistory(entries: String): Map<String, SavedPeer> {
            require(entries.length in 1..LocalRouteDocument.LIMIT)
            val result = linkedMapOf<String, SavedPeer>()
            val namespaces = hashSetOf<String>()
            for (record in entries.split(',')) {
                val parts = record.split(':')
                require(parts.size == 3 && digest.matches(parts[0]) && digest.matches(parts[1]))
                val namespace = "netbird/" + parts[1]
                val proof = parts[2].takeUnless { it == DEFAULTS }?.let { checkedPin(it) }
                require(namespaces.add(namespace))
                require(result.put(parts[0], SavedPeer(namespace, proof)) == null)
            }
            return result
        }

        private fun evidence(value: String): String {
            require(value.length == 43 && value.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it in "-_" })
            val data = Base64.getUrlDecoder().decode(value)
            require(data.size == 32 && Base64.getUrlEncoder().withoutPadding().encodeToString(data) == value)
            return value
        }

        private fun checkedPin(text: String): String {
            evidence(text.removePrefix(RECOVERY))
            return text
        }

        fun fromStorage(plaintext: String): LocalMeshMaterial {
            if (!plaintext.startsWith(HISTORY)) return decodeRecord(plaintext, emptyMap())
            val split = plaintext.indexOf('\n', HISTORY.length)
            require(split > HISTORY.length && plaintext.startsWith(HEADER, split + 1))
            val history = decodeHistory(plaintext.substring(HISTORY.length, split))
            val record = decodeRecord(plaintext.substring(split + 1), history)
            require(LocalRoutePlan.isLocal(record.document))
            val active = mesh(JSONObject(record.document))
            require(record.hasMesh == (active != null))
            if (active != null) {
                val namespace = LocalRoutePlan.namespace(active)
                require(peerKey(active) !in history && history.values.none { it.namespace == namespace })
            }
            return record
        }

        private fun decodeRecord(plaintext: String, history: Map<String, SavedPeer>): LocalMeshMaterial {
            val choices = if (plaintext.startsWith(HEADER)) {
                val end = plaintext.indexOf('\n', HEADER.length)
                require(end - HEADER.length in 1..SELECTION_LIMIT)
                plaintext.substring(HEADER.length, end).also {
                    require(it == DEFAULTS || it.startsWith('{') && it.endsWith('}'))
                }
            } else null
            val body = if (choices == null) plaintext else plaintext.substring(HEADER.length + choices.length + 1)
            require(!body.startsWith(HEADER) && !body.startsWith(HISTORY))
            if (!body.startsWith(PREFIX)) return LocalMeshMaterial(body, null, choices, history)
            val split = body.indexOf('\n', PREFIX.length)
            require(split > PREFIX.length)
            val value = body.substring(PREFIX.length, split)
            if (value.length == 43 || value.startsWith(RECOVERY)) checkedPin(value) else require(LocalRoutePlan.validSetupKey(value))
            return LocalMeshMaterial(body.substring(split + 1), value, choices, history)
        }

        fun prepare(
            candidate: LocalRoutePlan, prior: LocalMeshMaterial?, reviewed: Registration? = null,
        ): LocalMeshMaterial {
            if (prior?.conflicts(candidate) == true) {
                if (reviewed != null) throw StaleReview()
                throw IdentityConflict()
            }
            val next = replacement(candidate, prior)
            // Confirming a peer changes its receipt without changing the route digest.
            if (reviewed != null && reviewed != next.registration) throw StaleReview()
            return next
        }

        /** Called only while local routes are writable. Re-read on installation,
         * even for the same document, because the SDK and the receipt have
         * separate durability boundaries. A grant must not survive a retry.
         */
        fun prepareImport(
            candidate: LocalRoutePlan, prior: LocalMeshMaterial?, reviewed: Review? = null,
            recovery: (String, Boolean) -> String?,
        ): LocalMeshMaterial {
            val proposed = try {
                prepare(candidate, prior)
            } catch (conflict: IdentityConflict) {
                if (reviewed != null) throw StaleReview()
                throw conflict
            }
            val restricted = try {
                proposed.restrictRegistration(recovery)
            } catch (_: Exception) {
                if (reviewed != null) throw StaleReview()
                throw IdentityUnavailable()
            }
            if (reviewed != null && !reviewed.matches(restricted)) throw StaleReview()
            return restricted
        }

        private fun replacement(candidate: LocalRoutePlan, prior: LocalMeshMaterial?): LocalMeshMaterial {
            val history = prior?.savedPeers.orEmpty().toMutableMap()
            val obj = JSONObject(candidate.raw)
            val node = mesh(obj)
            val next = node?.let { LocalRoutePlan.namespace(it) }
            val same = prior?.takeIf { it.hasMesh && it.namespace() == next }
            if (prior != null && prior.hasMesh && same == null) {
                val old = checkNotNull(mesh(JSONObject(prior.document)))
                // Retain the recovery restriction or the proof, never an unused setup key.
                val entry = SavedPeer(prior.namespace(), prior.pinned())
                require(history.put(peerKey(old), entry) == null)
            }
            if (node == null) return LocalMeshMaterial(candidate.raw, null, DEFAULTS, history)
            val returning = history.remove(peerKey(node))
            require(returning == null || returning.namespace == next && same == null)
            if (node.has("local_registration")) {
                require(same != null)
                return LocalMeshMaterial(candidate.raw, same.value, DEFAULTS, history)
            }
            val key = node.text("setup_key")
            require(LocalRoutePlan.validSetupKey(key))
            node.remove("setup_key")
            node.put("local_registration", true)
            val stored = LocalRoutePlan.parse(obj.toString())
            // A reimport must never downgrade a confirmed identity to a fresh enrollment.
            val receipt = same?.pinned() ?: returning?.proof
            return LocalMeshMaterial(stored.raw, receipt ?: key, DEFAULTS, history)
        }
    }

    private fun namespace() = LocalRoutePlan.namespace(checkNotNull(mesh(JSONObject(document))))

    private fun restrictRegistration(read: (String, Boolean) -> String?): LocalMeshMaterial {
        if (!hasMesh) return this
        val observed = read(namespace(), enrolled)?.let { evidence(it) }
        if (enrolled || recovering) {
            require(observed != null && observed == checkNotNull(value).removePrefix(RECOVERY))
            return this
        }
        if (observed == null) return this
        return LocalMeshMaterial(document, RECOVERY + observed, selections, savedPeers)
    }

    fun conflicts(candidate: LocalRoutePlan): Boolean {
        if (conflictsWithSavedPeer(candidate, document)) return true
        if (savedPeers.isEmpty() || candidate.overlayTags.isEmpty()) return false
        val node = checkNotNull(mesh(JSONObject(candidate.raw)))
        val saved = savedPeers[peerKey(node)] ?: return false
        return saved.namespace != LocalRoutePlan.namespace(node)
    }

    fun encoded(): String {
        val body = if (value == null) document else PREFIX + value + "\n" + document
        // Null denotes the previous on-disk format. Never attach a legacy sidecar to a new import.
        val record = if (selections == null) body else HEADER + selections + "\n" + body
        if (savedPeers.isEmpty()) return record
        require(selections != null)
        val index = savedPeers.entries.joinToString(",") { (key, saved) ->
            key + ":" + saved.namespace.removePrefix("netbird/") + ":" + (saved.proof ?: DEFAULTS)
        }
        require(index.length in 1..LocalRouteDocument.LIMIT)
        return HISTORY + index + "\n" + record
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
        return LocalMeshMaterial(document, value, choice, savedPeers)
    }

    fun attach(rendered: JSONObject) {
        val node = checkNotNull(mesh(rendered))
        require(node.text("local_namespace") == namespace() && LocalRoutePlan.namespace(node) == namespace())
        require(!node.has("setup_key") && !node.has("managed_namespace") && !node.has("local_identity_evidence"))
        require(!node.has("local_recovery_evidence"))
        val material = checkNotNull(value)
        when {
            enrolled -> node.put("local_identity_evidence", material)
            recovering -> node.put("local_recovery_evidence", material.removePrefix(RECOVERY))
            else -> node.put("setup_key", material)
        }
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
        if (recovering) require(keyless && value == RECOVERY + received)
        // The native registration can have completed before a controller process death.
        // On that path the first observed proof already represents keyless recovery.
        return LocalMeshMaterial(document, received, selections, savedPeers)
    }

    override fun toString() = "LocalMeshMaterial([redacted])"
}
