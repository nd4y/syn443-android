package io.syn443.identity

import io.syn443.policy.Canonical
import io.syn443.policy.VerifiedSupportStatusPermit
import kotlinx.serialization.json.*

object SupportStatusDelivery {
    const val OFFER_PATH = "/v1/device/support-status/offer"
    const val RESULT_PATH = "/v1/device/support-status/result"
    const val MAX_DOCUMENT_BYTES = 1024
    const val MAX_OFFER_BYTES = 4096
    internal fun path(value: String) = value == OFFER_PATH || value == RESULT_PATH
}

data class SupportStatusSnapshot(val build: Int, val phase: String, val policyRevision: Long,
                                 val engineKnown: Boolean, val engineActive: Boolean, val network: String) {
    internal fun document(): JsonObject {
        require(build in 1..2_100_000_000 && policyRevision in 0..9_007_199_254_740_991L)
        require(phase in setOf("off", "starting", "online", "recovering", "no_network", "blocked", "unknown"))
        require(network in setOf("none", "wifi", "cellular", "unknown"))
        require(!engineActive || engineKnown && policyRevision > 0)
        require(phase != "off" || engineKnown && !engineActive)
        require(phase != "online" || engineKnown && engineActive && policyRevision > 0)
        return buildJsonObject {
            put("build", build); put("phase", phase); put("policyRevision", policyRevision)
            put("engineKnown", engineKnown); put("engineActive", engineActive); put("network", network)
        }
    }
    override fun toString() = "SupportStatusSnapshot([redacted])"
}

class SupportStatusOffer internal constructor(val permit: VerifiedSupportStatusPermit, val time: TrustedTime,
                                             private val session: SessionReply) {
    internal fun matches(current: SessionReply): Boolean = current.authority == session.authority &&
        current.keyThumbprint == session.keyThumbprint && current.session == session.session &&
        permit.matchesSession(current.session.deviceId, current.keyThumbprint)
    override fun toString() = "SupportStatusOffer([redacted])"
}

/** One prepared body. Live retries keep these exact bytes; there is no queue or implicit recapture. */
class SupportStatusResult private constructor(internal val offer: SupportStatusOffer, private val wire: String,
                                             internal val capturedAfterMs: Long, internal val capturedBeforeMs: Long) {
    val commandId: String get() = offer.permit.commandId
    val requestHash: String get() = offer.permit.requestHash
    val resultHash: String = Identity.hash(wire.toByteArray(Charsets.UTF_8))
    internal fun body(): ByteArray = wire.toByteArray(Charsets.UTF_8)
    internal fun admit(current: SessionReply, window: TimeWindow) {
        require(offer.matches(current) && offer.permit.current(window.lowerMs, window.upperMs))
        require(capturedAfterMs <= window.lowerMs && window.upperMs - capturedAfterMs <= 120_000)
        require(capturedBeforeMs <= window.lowerMs + 30_000)
    }
    override fun toString() = "SupportStatusResult([redacted])"

    companion object {
        fun capture(offer: SupportStatusOffer, snapshot: SupportStatusSnapshot, time: TimeWindow): SupportStatusResult {
            require(offer.permit.current(time.lowerMs, time.upperMs))
            val document = buildJsonObject {
                put("schemaVersion", 1); put("action", "runtime.status.v1"); put("commandId", offer.permit.commandId)
                put("requestHash", offer.permit.requestHash); put("permitHash", offer.permit.permitHash)
                put("capturedAfterMs", time.lowerMs); put("capturedBeforeMs", time.upperMs)
                put("snapshot", snapshot.document())
            }
            val wire = Canonical.encode(document)
            require(wire.toByteArray(Charsets.UTF_8).size <= SupportStatusDelivery.MAX_DOCUMENT_BYTES)
            return SupportStatusResult(offer, wire, time.lowerMs, time.upperMs)
        }
    }
}

class SupportStatusReceipt internal constructor(val commandId: String, val requestHash: String,
                                               val resultHash: String, val acceptedAtMs: Long) {
    override fun toString() = "SupportStatusReceipt([redacted])"
}
