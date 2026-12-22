package io.syn443.policy

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import java.security.MessageDigest
import java.util.Base64

/** Verified POLICY offer only. Collection, foreground approval and upload require separate admission. */
class VerifiedSupportArchivePermit private constructor(
    val commandId: String,
    val requestHash: String,
    val permitHash: String,
    val issuedAtMs: Long,
    val expiresAtMs: Long,
    private val bound: Authority,
) {
    /** Independently established current device authority. Never populate this from the offer. */
    data class Authority(
        val device: String,
        val thumbprint: String,
        val authorizationBinding: String,
        val securityEpoch: Long,
        val revocationFloor: Long,
        val untilMs: Long,
    ) {
        override fun toString() = "SupportArchiveAuthority([redacted])"
    }

    /** A later lease cannot extend this permit. A shorter lease must still cover it in full. */
    fun matchesAuthority(authority: Authority): Boolean =
        bound.device == authority.device && bound.thumbprint == authority.thumbprint &&
            bound.authorizationBinding == authority.authorizationBinding &&
            bound.securityEpoch == authority.securityEpoch && bound.revocationFloor == authority.revocationFloor &&
            authority.untilMs in expiresAtMs..TrustedTime.MAX

    fun current(lowerMs: Long, upperMs: Long): Boolean =
        lowerMs >= issuedAtMs && upperMs in lowerMs until expiresAtMs && upperMs - lowerMs <= 50_000L

    override fun toString() = "VerifiedSupportArchivePermit([redacted])"

    companion object {
        const val OFFER_PATH = "/v1/device/support-archive/offer"
        const val UPLOAD_PATH = "/v1/device/support-archive/upload"
        private const val ACTION = "diagnostic.archive.upload.v1"
        private const val TYPE = "syn443-support-archive+jws"
        private const val MAX_DOCUMENT_BYTES = 1024
        private const val MAX_SIGNED_BYTES = 2048
        private const val MAX_OFFER_BYTES = 4096
        private val deviceId = Regex("[A-Za-z0-9_-]{8,64}")
        private val repeated = setOf("schemaVersion", "commandId", "targetDevice", "keyThumbprint",
            "authorizationBinding", "securityEpoch", "revocationFloor", "requestedAtMs")
        private val commandFields = repeated + setOf("action", "expiresAtMs")
        private val permitFields = repeated + setOf("audience", "scope", "requestHash", "issuedAtMs", "expiresAtMs")

        private fun number(doc: JsonObject, name: String): Long = doc.getValue(name).jsonPrimitive.let {
            require(!it.isString)
            requireNotNull(it.longOrNull).also { value -> require(value in 1..TrustedTime.MAX) }
        }

        private fun text(doc: JsonObject, name: String): String = doc.getValue(name).jsonPrimitive.let {
            require(it.isString)
            it.content
        }

        private fun identifier(doc: JsonObject, name: String) = text(doc, name).also {
            require(it.length == 43 && Policy.decode64(it).size == 32)
        }

        private fun digest(raw: String): String = Base64.getUrlEncoder().withoutPadding().encodeToString(
            MessageDigest.getInstance("SHA-256").digest(raw.toByteArray(Charsets.US_ASCII)))

        /**
         * Verify the canonical offer from the authenticated device POST. Supply its actual request
         * method and exact path, current POLICY roots and a fresh interval from trusted time.
         * The server retains the CONFIG proof and must recheck the original operator grant.
         */
        fun verifyOffer(raw: String, roots: Map<String, String>, authority: Authority,
                        lowerMs: Long, upperMs: Long, method: String, path: String): VerifiedSupportArchivePermit = try {
            require(method == "POST" && path == OFFER_PATH)
            require(raw.length in 1..MAX_OFFER_BYTES && raw.all { it.code < 128 })
            val offer = Canonical.parse(raw).jsonObject
            require(offer.keys == setOf("command", "permit") && Canonical.encode(offer) == raw)
            val command = offer.getValue("command").jsonObject
            require(command.keys == commandFields && command["schemaVersion"] == JsonPrimitive(1) &&
                command["action"] == JsonPrimitive(ACTION))
            val original = Canonical.encode(command)
            require(original.length <= MAX_DOCUMENT_BYTES)
            val id = identifier(command, "commandId")
            require(deviceId.matches(authority.device) && text(command, "targetDevice") == authority.device &&
                identifier(command, "keyThumbprint") == authority.thumbprint &&
                identifier(command, "authorizationBinding") == authority.authorizationBinding &&
                number(command, "securityEpoch") == authority.securityEpoch &&
                number(command, "revocationFloor") == authority.revocationFloor)
            val requestedAt = number(command, "requestedAtMs")
            val commandExpiry = number(command, "expiresAtMs")
            val ttl = commandExpiry - requestedAt
            require(ttl in 60_000L..900_000L && ttl % 1000L == 0L)
            val requestHash = digest(original)
            val compact = text(offer, "permit")
            val permit = Policy.signedDocument(compact, VerifiedLocalTrialPermit.checkedRoots(roots), TYPE, MAX_SIGNED_BYTES)
            require(Canonical.encode(permit).toByteArray(Charsets.UTF_8).size <= MAX_DOCUMENT_BYTES)
            require(permit.keys == permitFields && permit["audience"] == JsonPrimitive("syn443-support-archive") &&
                permit["scope"] == JsonPrimitive(ACTION) && permit["requestHash"] == JsonPrimitive(requestHash) &&
                repeated.all { permit[it] == command[it] })
            val issuedAt = number(permit, "issuedAtMs")
            val expiresAt = number(permit, "expiresAtMs")
            require(requestedAt <= issuedAt && issuedAt < expiresAt && expiresAt <= commandExpiry)
            VerifiedSupportArchivePermit(id, requestHash, digest(compact), issuedAt, expiresAt, authority).also {
                require(it.matchesAuthority(authority) && it.current(lowerMs, upperMs))
            }
        } catch (_: Exception) {
            throw IllegalArgumentException("support_archive_permit_invalid")
        }
    }
}
