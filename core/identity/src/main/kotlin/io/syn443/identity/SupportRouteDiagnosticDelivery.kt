package io.syn443.identity

import io.syn443.policy.Canonical
import io.syn443.policy.VerifiedAssignedRouteDiagnosticPermit
import kotlinx.serialization.json.*

object SupportRouteDiagnosticDelivery {
    const val OFFER_PATH = "/v1/device/support-route-diagnostic/offer"
    const val RESULT_PATH = "/v1/device/support-route-diagnostic/result"
    const val ACTION = "runtime.diagnostics.route.v1"
    const val MAX_DOCUMENT_BYTES = 1024
    const val MAX_OFFER_BYTES = 4096
    internal fun path(value: String) = value == OFFER_PATH || value == RESULT_PATH
}

enum class SupportRouteDiagnosticOutcome { TRUE, FALSE, UNKNOWN }
enum class SupportRouteDiagnosticCheckOutcome { TRUE, FALSE, UNKNOWN, SKIPPED }
enum class SupportRouteDiagnosticCode(internal val wire: String) {
    OK("ok"), DIAL_FAILED("dial_failed"), CHECK_TIMEOUT("check_timeout"), TLS_FAILED("tls_failed"),
    SSH_BANNER_MISMATCH("ssh_banner_mismatch"), REQUEST_FAILED("request_failed"), RESPONSE_FAILED("response_failed"),
    HTTP_RESPONSE_MISMATCH("http_response_mismatch"), EXIT_EVIDENCE_INVALID("exit_evidence_invalid"),
    EXIT_IP_MISMATCH("exit_ip_mismatch"), EXIT_COUNTRY_MISMATCH("exit_country_mismatch"),
    PROBE_UNAVAILABLE("probe_unavailable"), CANCELLED("cancelled"), UNSUPPORTED("unsupported"),
    OUTBOUND_UNAVAILABLE("outbound_unavailable"), NOT_CHECKED("not_checked"),
}

/** An ordinal observation only: no profile name, target, engine request ID or timing. */
class SupportRouteDiagnosticCheck(val outcome: SupportRouteDiagnosticCheckOutcome, val code: SupportRouteDiagnosticCode) {
    init {
        require(when (outcome) {
            SupportRouteDiagnosticCheckOutcome.TRUE -> code == SupportRouteDiagnosticCode.OK
            SupportRouteDiagnosticCheckOutcome.FALSE -> code in setOf(SupportRouteDiagnosticCode.DIAL_FAILED,
                SupportRouteDiagnosticCode.CHECK_TIMEOUT, SupportRouteDiagnosticCode.TLS_FAILED,
                SupportRouteDiagnosticCode.SSH_BANNER_MISMATCH, SupportRouteDiagnosticCode.REQUEST_FAILED,
                SupportRouteDiagnosticCode.RESPONSE_FAILED, SupportRouteDiagnosticCode.HTTP_RESPONSE_MISMATCH,
                SupportRouteDiagnosticCode.EXIT_EVIDENCE_INVALID, SupportRouteDiagnosticCode.EXIT_IP_MISMATCH,
                SupportRouteDiagnosticCode.EXIT_COUNTRY_MISMATCH)
            SupportRouteDiagnosticCheckOutcome.UNKNOWN -> code in setOf(SupportRouteDiagnosticCode.PROBE_UNAVAILABLE,
                SupportRouteDiagnosticCode.CANCELLED, SupportRouteDiagnosticCode.CHECK_TIMEOUT,
                SupportRouteDiagnosticCode.UNSUPPORTED, SupportRouteDiagnosticCode.OUTBOUND_UNAVAILABLE)
            SupportRouteDiagnosticCheckOutcome.SKIPPED -> code == SupportRouteDiagnosticCode.NOT_CHECKED
        })
    }
    internal fun document() = buildJsonObject { put("outcome", outcome.name); put("code", code.wire) }
    override fun toString() = "SupportRouteDiagnosticCheck([redacted])"
}

/** Verified portable request only. It grants neither execution nor user consent. */
class SupportRouteDiagnosticOffer internal constructor(
    val permit: VerifiedAssignedRouteDiagnosticPermit,
    val time: TrustedTime,
    private val session: SessionReply,
) {
    internal fun matches(current: SessionReply): Boolean = current == session &&
        permit.matchesSession(current.session.deviceId, current.keyThumbprint)
    override fun toString() = "SupportRouteDiagnosticOffer([redacted])"
}

/** Immutable exact bytes for an explicit Send and its manual retry; never an automatic queue. */
class SupportRouteDiagnosticSubmission private constructor(
    internal val offer: SupportRouteDiagnosticOffer,
    private val wire: String,
) {
    internal val resultHash = Identity.hash(wire.toByteArray(Charsets.UTF_8))
    internal fun body(): ByteArray = wire.toByteArray(Charsets.UTF_8)
    override fun toString() = "SupportRouteDiagnosticSubmission([redacted])"

    companion object {
        /** The execution owner must supply the exact signed profile count and ordinal order,
         * verify the completed local projection, and retain this first selected submission. */
        fun prepare(offer: SupportRouteDiagnosticOffer, outcome: SupportRouteDiagnosticOutcome,
                    checks: List<SupportRouteDiagnosticCheck>, signedCheckCount: Int,
                    window: TimeWindow): SupportRouteDiagnosticSubmission {
            require(offer.permit.current(window.lowerMs, window.upperMs))
            val owned = checks.toList()
            require(signedCheckCount in 1..4 && owned.size == signedCheckCount)
            require(outcome == SupportRouteDiagnosticOutcome.UNKNOWN || owned.any { it.outcome.name == outcome.name })
            val wire = Canonical.encode(buildJsonObject {
                put("schemaVersion", 1); put("action", SupportRouteDiagnosticDelivery.ACTION)
                put("commandId", offer.permit.commandId); put("requestHash", offer.permit.requestHash)
                put("permitHash", offer.permit.permitHash); put("outcome", outcome.name)
                put("checks", JsonArray(owned.map { it.document() }))
            })
            require(wire.toByteArray(Charsets.UTF_8).size <= SupportRouteDiagnosticDelivery.MAX_DOCUMENT_BYTES)
            return SupportRouteDiagnosticSubmission(offer, wire)
        }
    }
}

class SupportRouteDiagnosticReceipt internal constructor(
    val commandId: String, val requestHash: String, val resultHash: String, val acceptedAtMs: Long,
) {
    override fun toString() = "SupportRouteDiagnosticReceipt([redacted])"
}
