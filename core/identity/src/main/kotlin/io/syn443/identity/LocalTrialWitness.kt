package io.syn443.identity

import io.syn443.policy.Canonical
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/** Canonical v2 assertion from an independent review and the current enrolled
 * baseline. These commitments grant no permission to run or publish a trial. */
class LocalTrialWitness(
    val trialId: String,
    val targetDevice: String,
    val adminIntentHash: String,
    val baselinePolicyRevision: Long,
    val baselineEnvelopeHash: String,
    val baselineActivationGeneration: Long,
    val installedBootstrap: InstalledBootstrap,
) {
    class InstalledBootstrap(
        val serviceId: String,
        val descriptorRevision: Long,
        val descriptorHash: String,
        val anchorHash: String,
        val serviceAuthority: String,
    ) {
        init {
            require(service.matches(serviceId) && descriptorRevision in 1L..MAX)
            require(AdminIdentity.digest(descriptorHash) && AdminIdentity.digest(anchorHash) &&
                AdminIdentity.digest(serviceAuthority))
        }

        override fun toString() = "InstalledBootstrap([redacted])"
    }

    init {
        require(device.matches(targetDevice) && AdminIdentity.digest(trialId) &&
            AdminIdentity.digest(adminIntentHash) && AdminIdentity.digest(baselineEnvelopeHash))
        require(baselinePolicyRevision in 1L..MAX && baselineActivationGeneration in 1L..MAX)
    }

    private val wire = Canonical.encode(buildJsonObject {
        put("schemaVersion", 2)
        put("trialId", trialId)
        put("targetDevice", targetDevice)
        put("adminIntentHash", adminIntentHash)
        put("baselinePolicyRevision", baselinePolicyRevision)
        put("baselineEnvelopeHash", baselineEnvelopeHash)
        put("baselineActivationGeneration", baselineActivationGeneration)
        put("installedBootstrap", buildJsonObject {
            put("serviceId", installedBootstrap.serviceId)
            put("descriptorRevision", installedBootstrap.descriptorRevision)
            put("descriptorHash", installedBootstrap.descriptorHash)
            put("anchorHash", installedBootstrap.anchorHash)
            put("serviceAuthority", installedBootstrap.serviceAuthority)
        })
    }).toByteArray(Charsets.UTF_8).also { require(it.size in 1..1024) }

    /** Witness and delivery use the same body but separate proofs for their exact URIs. */
    val bodyHash: String = Identity.hash(wire)
    fun bytes(): ByteArray = wire.copyOf()

    override fun toString() = "LocalTrialWitness([redacted])"

    companion object {
        private const val MAX = 9_007_199_254_740_991L
        private const val ACTION = "configuration.local-trial.v1"
        private val device = Regex("[A-Za-z0-9_-]{24,64}")
        private val service = Regex("[A-Za-z0-9_-]{1,64}")
        private val request = Regex("[A-Za-z0-9_-]{24,128}")
        private val lowerHex = Regex("[0-9a-f]{64}")

        /** The administrative request ID is fixed before the enrolled witness exists.
         * previewHash commits to the exact compact ticket from the owner review. */
        fun adminIntentHash(
            origin: String, actor: String, requestId: String, trialId: String, previewId: String, previewHash: String,
        ): String {
            require(runCatching { Identity.controlOrigin(origin) }.isSuccess)
            require(AdminIdentity.digest(actor) && request.matches(requestId) && AdminIdentity.digest(trialId) &&
                request.matches(previewId) && AdminIdentity.digest(previewHash))
            return Identity.hash(Canonical.encode(buildJsonObject {
                put("domain", "syn443.local-trial-intent/v1")
                put("origin", origin)
                put("actor", actor)
                put("action", ACTION)
                put("requestId", requestId)
                put("trialId", trialId)
                put("previewId", previewId)
                put("previewHash", previewHash)
            }).toByteArray(Charsets.UTF_8))
        }

        fun admissionId(actor: String, requestId: String): String {
            require(AdminIdentity.digest(actor) && request.matches(requestId))
            return Identity.hash((ACTION + "\u0000" + actor + "\u0000" + requestId).toByteArray(Charsets.UTF_8))
        }

        fun authorizationBinding(keyThumbprint: String, grantHash: String): String {
            require(AdminIdentity.digest(keyThumbprint) && AdminIdentity.digest(grantHash))
            return Identity.hash((keyThumbprint + "\u0000" + grantHash).toByteArray(Charsets.UTF_8))
        }

        /** CONFIG commits to the same marshalled proposal in both encodings.
         * The locally editable document can have a different JSON key order. */
        fun proposalHash(draftHash: String): String {
            require(lowerHex.matches(draftHash))
            return Identity.encode(ByteArray(32) { i -> draftHash.substring(2 * i, 2 * i + 2).toInt(16).toByte() })
        }
    }
}
