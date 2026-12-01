package io.syn443.policy

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import java.security.MessageDigest
import java.util.Base64

/** Verified reconnect suggestion. The caller enforces current account authority and foreground user disposition. */
class VerifiedSupportReconnectPermit private constructor(
    val commandId: String,
    val requestHash: String,
    val permitHash: String,
    val issuedAtMs: Long,
    val expiresAtMs: Long,
    private val targetDevice: String,
    private val keyThumbprint: String,
) {
    fun matchesSession(device: String, thumbprint: String): Boolean =
        targetDevice == device && keyThumbprint == thumbprint

    /** Supply the conservative TrustedTime interval from the current session. */
    fun current(lowerMs: Long, upperMs: Long): Boolean =
        lowerMs > 0 && upperMs in lowerMs..MAX_INTEGER && upperMs - lowerMs <= 50_000 &&
            lowerMs >= issuedAtMs && upperMs < expiresAtMs

    override fun toString() = "VerifiedSupportReconnectPermit([redacted])"

    companion object {
        private const val TYPE = "syn443-support-reconnect+jws"
        private const val MAX_INTEGER = 9_007_199_254_740_991L
        private const val MAX_DOCUMENT_BYTES = 1024
        private const val MAX_JWS_BYTES = 2048
        private val deviceId = Regex("[A-Za-z0-9_-]{8,64}")
        private val commandFields = setOf("schemaVersion", "action", "commandId", "targetDevice", "keyThumbprint",
            "authorizationBinding", "securityEpoch", "revocationFloor", "requestedAtMs", "expiresAtMs")
        private val permitFields = commandFields - "action" + setOf("audience", "scope", "requestHash", "issuedAtMs")
        private val repeatedFields = commandFields - setOf("action", "expiresAtMs")

        private fun integer(document: JsonObject, name: String, minimum: Long): Long =
            document.getValue(name).jsonPrimitive.let {
                require(!it.isString)
                requireNotNull(it.longOrNull).also { value -> require(value in minimum..MAX_INTEGER) }
            }

        private fun text(document: JsonObject, name: String): String = document.getValue(name).jsonPrimitive.let {
            require(it.isString)
            it.content
        }

        private fun identifier(value: String) {
            require(value.length == 43 && Policy.decode64(value).size == 32)
        }

        private fun digest(raw: String): String = Base64.getUrlEncoder().withoutPadding().encodeToString(
            MessageDigest.getInstance("SHA-256").digest(raw.toByteArray(Charsets.UTF_8)))

        /**
         * Bind the untrusted original command to the POLICY signature and current session.
         * The backend must separately recheck current grant, epoch and revocation floor.
         * SessionReply/TrustedTime stay in identity; callers supply their exact device/key/window.
         */
        fun verify(raw: String, originalCommand: String, roots: Map<String, String>, device: String,
                   thumbprint: String, lowerMs: Long, upperMs: Long): VerifiedSupportReconnectPermit = try {
            require(deviceId.matches(device)); identifier(thumbprint)
            require(originalCommand.length in 1..MAX_DOCUMENT_BYTES)
            require(originalCommand.toByteArray(Charsets.UTF_8).size in 1..MAX_DOCUMENT_BYTES)
            val command = Canonical.parse(originalCommand).jsonObject
            require(command.keys == commandFields && command["schemaVersion"] == JsonPrimitive(1) &&
                command["action"] == JsonPrimitive("runtime.reconnect.suggest.v1"))
            val target = text(command, "targetDevice").also { require(deviceId.matches(it) && it == device) }
            val key = text(command, "keyThumbprint").also { identifier(it); require(it == thumbprint) }
            val id = text(command, "commandId").also(::identifier)
            identifier(text(command, "authorizationBinding"))
            integer(command, "securityEpoch", 1); integer(command, "revocationFloor", 1)
            val requestedAt = integer(command, "requestedAtMs", 1)
            val commandExpiry = integer(command, "expiresAtMs", 1)
            val ttl = commandExpiry - requestedAt
            require(ttl in 60_000L..900_000L && ttl % 1000 == 0L)
            val hash = digest(Canonical.encode(command))

            val permit = Policy.signedDocument(raw, roots, TYPE, MAX_JWS_BYTES)
            require(Canonical.encode(permit).toByteArray(Charsets.UTF_8).size <= MAX_DOCUMENT_BYTES)
            require(permit.keys == permitFields && permit["audience"] == JsonPrimitive("syn443-support-reconnect") &&
                permit["scope"] == JsonPrimitive("runtime.reconnect.suggest.v1") && permit["requestHash"] == JsonPrimitive(hash))
            require(repeatedFields.all { permit[it] == command[it] })
            val issuedAt = integer(permit, "issuedAtMs", 1)
            val expiresAt = integer(permit, "expiresAtMs", 1)
            require(requestedAt <= issuedAt && issuedAt < expiresAt && expiresAt <= commandExpiry)
            VerifiedSupportReconnectPermit(id, hash, digest(raw), issuedAt, expiresAt, target, key).also {
                require(it.current(lowerMs, upperMs))
            }
        } catch (_: Exception) {
            throw IllegalArgumentException("support_reconnect_permit_invalid")
        }
    }
}
