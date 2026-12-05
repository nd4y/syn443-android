package io.syn443.identity

import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put

private const val MAX_INTEGER = 9_007_199_254_740_991L

private fun requireDigest(value: String) {
    require(value.length == 43 && Policy.decode64(value).size == 32)
}

/** The verified projection contains neither trust roots nor an enrollment credential. */
class InstalledBootstrapEvidence internal constructor(
    val serviceId: String,
    val descriptorRevision: Long,
    val descriptorHash: String,
    val anchorHash: String,
    val serviceAuthority: String,
    internal val descriptorExpiresAtMs: Long,
) {
    init {
        require(serviceId.matches(Regex("[A-Za-z0-9_-]{1,64}")))
        require(descriptorRevision in 1..MAX_INTEGER && descriptorExpiresAtMs in 1..MAX_INTEGER)
        requireDigest(descriptorHash)
        requireDigest(anchorHash)
        requireDigest(serviceAuthority)
    }

    override fun toString() = "InstalledBootstrapEvidence([redacted])"

    companion object {
        fun verify(
            signedDescriptor: String, anchor: TrustAnchor, committedFloor: ServiceFloor,
            ordinary: Bootstrap, nowSeconds: Long,
        ): InstalledBootstrapEvidence? = try {
            require(committedFloor.revision > 0 && nowSeconds in 1..MAX_INTEGER / 1000)
            val (descriptor, floor) = BootstrapTrust.descriptor(signedDescriptor, anchor, committedFloor, nowSeconds)
            require(floor == committedFloor)
            val projected = Bootstrap(
                descriptor.serviceId, descriptor.issuer, descriptor.clientId,
                descriptor.apiOrigin, descriptor.roots, controlPanelOrigin = descriptor.controlPanelOrigin,
            )
            require(projected == ordinary)
            val anchorBytes = Canonical.encode(Canonical.parse(Canonical.json.encodeToString(anchor)))
                .toByteArray(Charsets.UTF_8)
            val expiresAtMs = Math.multiplyExact(descriptor.expires, 1000L)
            InstalledBootstrapEvidence(
                floor.serviceId, floor.revision, floor.hash, Identity.hash(anchorBytes),
                Identity.bootstrapAuthority(projected), expiresAtMs,
            )
        } catch (_: Exception) {
            null
        }
    }
}

/** One canonical, device-addressed request. Retain the same fields on a nonce retry. */
class LocalTrialWitnessRequest(
    trialId: String,
    internal val targetDevice: String,
    adminIntentHash: String,
    baselinePolicyRevision: Long,
    baselineEnvelopeHash: String,
    baselineActivationGeneration: Long,
    internal val installedBootstrap: InstalledBootstrapEvidence,
) {
    private val encoded: String

    init {
        require(targetDevice.matches(Regex("[A-Za-z0-9_-]{24,128}")))
        require(baselinePolicyRevision in 1..MAX_INTEGER && baselineActivationGeneration in 1..MAX_INTEGER)
        requireDigest(trialId)
        requireDigest(adminIntentHash)
        requireDigest(baselineEnvelopeHash)
        encoded = Canonical.encode(buildJsonObject {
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
        })
        require(encoded.toByteArray(Charsets.UTF_8).size <= MAX_BYTES)
    }

    internal fun body() = encoded.toByteArray(Charsets.UTF_8)
    override fun toString() = "LocalTrialWitnessRequest([redacted])"

    companion object {
        internal const val PATH = "/v1/device/local-trial/witness"
        internal const val MAX_BYTES = 1024
    }
}

class LocalTrialWitnessReceipt private constructor(val witnessId: String, val expiresAtMs: Long) {
    override fun toString() = "LocalTrialWitnessReceipt([redacted])"

    companion object {
        internal fun verify(reply: JsonObject, nowUpperMs: Long, accessUntilMs: Long): LocalTrialWitnessReceipt {
            require(reply.keys == setOf("schemaVersion", "witnessId", "expiresAtMs"))
            require(reply["schemaVersion"] == JsonPrimitive(2))
            val witnessId = reply.getValue("witnessId").jsonPrimitive.let {
                require(it.isString)
                it.content
            }
            requireDigest(witnessId)
            val expires = reply.getValue("expiresAtMs").jsonPrimitive.let {
                require(!it.isString && it.content.matches(Regex("[1-9][0-9]{0,15}")))
                it.content.toLong()
            }
            require(nowUpperMs in 1..MAX_INTEGER && expires in 1..MAX_INTEGER &&
                expires > nowUpperMs && expires <= accessUntilMs && expires - nowUpperMs <= 180_000L)
            return LocalTrialWitnessReceipt(witnessId, expires)
        }
    }
}
