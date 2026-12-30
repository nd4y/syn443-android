package io.syn443.identity

import io.syn443.identity.AdminIdentity.Companion.integer
import io.syn443.identity.AdminIdentity.Companion.text
import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.put

/** Process-local join of an enrolled witness and one administrator's intent.
 * This is neither a permit to start a trial nor a publication receipt. */
class LocalTrialAdmission internal constructor(
    internal val intent: LocalTrialIntent,
    internal val receipt: LocalTrialReceipt,
    val expiresAtMs: Long,
    internal val time: TrustedTime,
) {
    override fun toString() = "LocalTrialAdmission([redacted])"

    internal companion object {
        const val MAX_REQUEST = 2048
        const val MAX_REPLY = 1024

        fun body(intent: LocalTrialIntent, receipt: LocalTrialReceipt): ByteArray {
            require(receipt.witness === intent.witness && AdminIdentity.digest(receipt.witnessId))
            val payload = buildJsonObject {
                put("schemaVersion", 1)
                put("trialId", intent.witness.trialId)
                put("previewId", intent.previewId)
                put("previewHash", intent.previewHash)
                put("witnessId", receipt.witnessId)
            }
            return Canonical.encode(buildJsonObject {
                put("version", 1)
                put("action", "configuration.local-trial.v1")
                put("requestId", intent.admissionRequestId)
                put("payload", payload)
            }).toByteArray(Charsets.UTF_8).also { require(it.size in 1..MAX_REQUEST) }
        }

        /** Only the immutable access JWT already verified by AdminIdentity.tokens.
         * A refresh, an ID token or a recent preview cannot renew auth_time. */
        fun mfaUntil(current: AdminSession, acr: String, now: TimeWindow): Long = try {
            val claims = Identity.objectJSON(Policy.utf8(Policy.decode64(current.accessToken.split('.')[1])))
            require(acr == AdminBootstrap.ASSURANCE_ACR && claims.getValue("acr").text() == acr)
            val methods = claims.getValue("amr").jsonArray.map { it.text() }
            require(methods.size in 1..16 && methods.distinct().size == methods.size &&
                methods.all { it.length in 1..32 && it.all { c -> c.code in 33..126 } } &&
                methods.any { it == "otp" || it == "webauthn" || it == "hwk" })
            val auth = claims.getValue("auth_time").integer()
            require(auth > 0 && auth <= Math.addExact(claims.getValue("iat").integer(), 30L) &&
                auth <= now.lowerMs / 1000 + 30L)
            val until = Math.multiplyExact(minOf(Math.addExact(auth, 600L), claims.getValue("exp").integer()), 1000L)
            require(now.upperMs < until)
            until
        } catch (_: Exception) {
            throw AdminException(AdminFailure.REAUTHENTICATE)
        }

        fun expiry(reply: Reply, intent: LocalTrialIntent): Long {
            require(reply.body.size in 1..MAX_REPLY && reply.single("cache-control") == "no-store" &&
                reply.single("content-type") == "application/json")
            require(reply.headers.all { (key, values) ->
                key == key.lowercase() && values.size == 1 && key !in setOf(
                    "set-cookie", "location", "www-authenticate", "proxy-authenticate", "authorization", "dpop-nonce",
                )
            })
            require(reply.single("content-encoding")?.lowercase() in setOf(null, "identity"))
            val length = reply.single("content-length")
            if (length != null) require(length == reply.body.size.toString() && reply.single("transfer-encoding") == null)
            else require(reply.single("transfer-encoding")?.lowercase() in setOf(null, "chunked"))
            val doc = Identity.objectJSON(Policy.utf8(reply.body))
            require(doc.keys == setOf("schemaVersion", "admissionId", "expiresAtMs") &&
                doc["schemaVersion"] == JsonPrimitive(1) && doc["admissionId"] == JsonPrimitive(intent.admissionId))
            return doc.getValue("expiresAtMs").integer()
        }
    }
}
