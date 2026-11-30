package io.syn443.policy

import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull

/** A device-scoped offer. Local consent and the current device lease are separate requirements. */
class VerifiedDiagnosticWindow private constructor(
    val id: String,
    val issuedAtMs: Long,
    val expiresAtMs: Long,
    private val targetDevice: String,
    private val keyThumbprint: String,
    private val securityEpoch: Long,
    private val revocationFloor: Long,
    private val policyContentHash: String,
    private val signer: String,
) {
    fun matches(policy: Verified): Boolean {
        val value = policy.payload
        return value.schemaVersion == 2 && value.operation == "configure" &&
            value.targetDevice == targetDevice && value.keyThumbprint == keyThumbprint &&
            value.securityEpoch == securityEpoch && value.revocationFloor == revocationFloor &&
            value.contentHash == policyContentHash && signerId(policy.envelope) == signer
    }

    fun current(lowerMs: Long, upperMs: Long): Boolean =
        lowerMs >= issuedAtMs && upperMs >= lowerMs && upperMs < expiresAtMs

    override fun toString() = "VerifiedDiagnosticWindow([redacted])"

    companion object {
        const val MAX_MILLIS = 900_000L
        private const val TYPE = "syn443-diagnostic-window+jws"
        private const val MAX_LENGTH = 2048
        private val fields = setOf("schemaVersion", "audience", "scope", "windowId", "targetDevice", "keyThumbprint",
            "securityEpoch", "revocationFloor", "policyContentHash", "requestedAtMs", "issuedAtMs", "expiresAtMs")
        private val digest = Regex("[0-9a-f]{64}")

        private fun signerId(raw: String): String =
            Canonical.parse(Policy.utf8(Policy.decode64(raw.substringBefore('.')))).jsonObject.getValue("kid").jsonPrimitive.content

        fun verify(raw: String, policy: Verified, roots: Map<String, String>): VerifiedDiagnosticWindow {
            val document = Policy.signedDocument(raw, roots, TYPE, MAX_LENGTH)
            require(document.keys == fields && document["schemaVersion"] == JsonPrimitive(1) &&
                document["audience"] == JsonPrimitive("syn443-diagnostic-window") &&
                document["scope"] == JsonPrimitive("technical-counters.v1"))
            fun integer(name: String): Long = document.getValue(name).jsonPrimitive.let {
                require(!it.isString)
                requireNotNull(it.longOrNull)
            }
            fun text(name: String): String = document.getValue(name).jsonPrimitive.let {
                require(it.isString)
                it.content
            }
            fun identifier(name: String): String = text(name).also {
                require(it.length == 43 && Policy.decode64(it).size == 32)
            }

            val requestedAt = integer("requestedAtMs")
            val issuedAt = integer("issuedAtMs")
            val expiresAt = integer("expiresAtMs")
            require(requestedAt > 0 && requestedAt <= issuedAt && issuedAt < expiresAt &&
                expiresAt - requestedAt <= MAX_MILLIS)
            val epoch = integer("securityEpoch").also { require(it >= 0) }
            val floor = integer("revocationFloor").also { require(it >= 0) }
            val hash = text("policyContentHash").also { require(digest.matches(it)) }
            return VerifiedDiagnosticWindow(identifier("windowId"), issuedAt, expiresAt, identifier("targetDevice"),
                identifier("keyThumbprint"), epoch, floor, hash, signerId(raw)).also {
                require(it.matches(policy))
            }
        }
    }
}
