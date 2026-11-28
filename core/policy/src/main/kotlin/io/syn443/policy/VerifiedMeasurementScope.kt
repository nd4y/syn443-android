package io.syn443.policy

import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/** Optional authority for reusing latency measurements only. */
class VerifiedMeasurementScope private constructor(val envelope: String, val scope: String, val signer: String) {
    override fun toString() = "VerifiedMeasurementScope([redacted])"

    companion object {
        private const val TYPE = "syn443-measurement-scope+jws"
        private const val MAX_LENGTH = 2048
        private val digest = Regex("[0-9a-f]{64}")

        /** [policy] has already passed current policy, device and key checks. */
        fun verify(raw: String, policy: Verified, roots: Map<String, String>): VerifiedMeasurementScope {
            val payload = policy.payload
            require(payload.algorithmRevision == Policy.CONFIRMED_ALGORITHM && policy.decisionProgram != null &&
                "route.failover.v1" in payload.requiredCapabilities && "overlay.credentials.v1" !in payload.requiredCapabilities)
            val document = Policy.signedDocument(raw, roots, TYPE, MAX_LENGTH)
            require(document.keys == setOf("schemaVersion", "policySha256", "scope", "targetDevice", "keyThumbprint",
                "policyRevision", "notBeforeMs", "expiresMs"))
            fun signer(value: String) =
                Canonical.parse(Policy.utf8(Policy.decode64(value.substringBefore('.')))).jsonObject.getValue("kid")
            val policySigner = signer(policy.envelope)
            require(signer(raw) == policySigner && document["schemaVersion"] == JsonPrimitive(1) &&
                document["policySha256"] == JsonPrimitive(Policy.hash(policy.envelope)) &&
                document["targetDevice"] == JsonPrimitive(payload.targetDevice) &&
                document["keyThumbprint"] == JsonPrimitive(payload.keyThumbprint) &&
                document["policyRevision"] == JsonPrimitive(payload.revision) &&
                document["notBeforeMs"] == JsonPrimitive(payload.notBeforeMs) &&
                document["expiresMs"] == JsonPrimitive(payload.offlineUntilMs))
            val scope = document.getValue("scope").jsonPrimitive
            require(scope.isString && digest.matches(scope.content))
            return VerifiedMeasurementScope(policy.envelope, scope.content, policySigner.jsonPrimitive.content)
        }
    }
}
