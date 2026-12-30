package io.syn443.policy

import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.encodeToJsonElement
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put

/** A provider deadline can explain the end of a policy lease. It grants no authority. */
object SubscriptionExpiry {
    private const val TYPE = "syn443-subscription-expiry+jws"
    private const val MAX_LENGTH = 2048

    /** [policy] must already have passed the caller's device and key binding checks. */
    fun verify(raw: String, policy: Verified, roots: Map<String, String>, lowerMs: Long, upperMs: Long): Long {
        try {
            val p = policy.payload
            require(p.schemaVersion == 2 && p.operation == "configure" && "policy.keybound.v2" in p.requiredCapabilities)
            require(p.keyThumbprint.length == 43 && Policy.decode64(p.keyThumbprint).size == 32)
            require(p.notBeforeMs > 0 && p.offlineUntilMs % 1000L == 0L &&
                lowerMs >= p.notBeforeMs && upperMs >= lowerMs && upperMs < p.offlineUntilMs)

            // Verified does not retain the verification key. Pin both signatures to
            // one entry, including when a key ID was reused during root rotation.
            require(raw.length in 1..MAX_LENGTH)
            val header = raw.substringBefore('.')
            require(header.length in 1..1024)
            val kid = Canonical.parse(Policy.utf8(Policy.decode64(header))).jsonObject.getValue("kid").jsonPrimitive.content
            val signer = mapOf(kid to roots.getValue(kid))
            val receipt = Policy.signedDocument(raw, signer, TYPE, MAX_LENGTH)
            val outer = Policy.signedDocument(policy.envelope, signer, "syn443-policy+jws", 524_288)
            require(outer == Policy.json.encodeToJsonElement(p) && Policy.hash(policy.engineConfig) == p.contentHash)
            require(receipt == buildJsonObject {
                put("schemaVersion", 1)
                put("policySha256", Policy.hash(policy.envelope))
                put("targetDevice", p.targetDevice)
                put("keyThumbprint", p.keyThumbprint)
                put("policyRevision", p.revision)
                put("expiresAtMs", p.offlineUntilMs)
            })
            return p.offlineUntilMs
        } catch (_: Exception) {
            // Parser and root lookup exceptions may contain values from the reply.
            throw IllegalArgumentException("invalid_subscription_expiry")
        }
    }
}
