package io.syn443.identity

import io.syn443.policy.Canonical
import io.syn443.policy.VerifiedSupportReconnectPermit
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

internal object SupportReconnectDelivery {
    const val OFFER_PATH = "/v1/device/support-reconnect/offer"
    const val RESULT_PATH = "/v1/device/support-reconnect/result"
    const val ACTION = "runtime.reconnect.suggest.v1"
    const val MAX_DOCUMENT_BYTES = 1024
    const val MAX_OFFER_BYTES = 4096

    fun path(value: String) = value == OFFER_PATH || value == RESULT_PATH
}

enum class SupportReconnectDisposition(internal val wire: String) {
    ACKNOWLEDGED("acknowledged"),
    DISMISSED("dismissed"),
}

class SupportReconnectOffer internal constructor(
    val permit: VerifiedSupportReconnectPermit,
    val time: TrustedTime,
    private val session: SessionReply,
) {
    internal fun matches(current: SessionReply): Boolean =
        current == session && permit.matchesSession(current.session.deviceId, current.keyThumbprint)

    override fun toString() = "SupportReconnectOffer([redacted])"
}

/** The selected disposition and its immutable, purpose-bound wire document. */
class SupportReconnectSubmission private constructor(
    internal val offer: SupportReconnectOffer,
    val disposition: SupportReconnectDisposition,
    private val wire: String,
) {
    internal val resultHash = Identity.hash(wire.toByteArray(Charsets.UTF_8))
    internal fun body(): ByteArray = wire.toByteArray(Charsets.UTF_8)

    override fun toString() = "SupportReconnectSubmission([redacted])"

    companion object {
        fun prepare(offer: SupportReconnectOffer, disposition: SupportReconnectDisposition): SupportReconnectSubmission {
            val permit = offer.permit
            val wire = Canonical.encode(buildJsonObject {
                put("schemaVersion", 1)
                put("action", SupportReconnectDelivery.ACTION)
                put("commandId", permit.commandId)
                put("requestHash", permit.requestHash)
                put("permitHash", permit.permitHash)
                put("disposition", disposition.wire)
            })
            require(wire.toByteArray(Charsets.UTF_8).size <= SupportReconnectDelivery.MAX_DOCUMENT_BYTES)
            return SupportReconnectSubmission(offer, disposition, wire)
        }
    }
}

class SupportReconnectReceipt internal constructor(
    val disposition: SupportReconnectDisposition,
    val acceptedAtMs: Long,
) {
    override fun toString() = "SupportReconnectReceipt([redacted])"
}
