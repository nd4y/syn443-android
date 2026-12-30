package io.syn443.identity

import io.syn443.policy.Journal
import io.syn443.policy.LocalTrialBinding
import io.syn443.policy.Policy
import io.syn443.policy.VerifiedLocalTrialPermit
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.serialization.json.jsonPrimitive

/** Enrollment's independent metadata projection. It contains neither the
 * permit nor the candidate. A later delivery must match every commitment. */
internal data class LocalTrialReview(
    val admissionId: String,
    val adminIntentHash: String,
    val previewHash: String,
    val proposalHash: String,
    val authorizationBinding: String,
    val candidateContentHash: String,
    val createdAtMs: Long,
    val trialUntilMs: Long,
    val restoreUntilMs: Long,
    val trialAuthorityUntilMs: Long,
    val baselineAuthorityUntilMs: Long,
) {
    override fun toString() = "LocalTrialReview([redacted])"

    companion object {
        private val keys = listOf("schemaVersion", "admissionId", "adminIntentHash", "previewHash",
            "proposalHash", "authorizationBinding", "candidateContentHash", "createdAtMs", "trialUntilMs",
            "restoreUntilMs", "trialAuthorityUntilMs", "baselineAuthorityUntilMs")
        private val content = Regex("[0-9a-f]{64}")
        private val natural = Regex("[1-9][0-9]{0,15}")

        fun read(reply: Reply): LocalTrialReview {
            LocalTrialDelivery.headers(reply, 1024)
            val wire = Policy.utf8(reply.body)
            val doc = Identity.objectJSON(wire)
            require(doc.keys.toList() == keys && doc.toString() == wire)
            fun string(key: String) = doc.getValue(key).jsonPrimitive.let {
                require(it.isString)
                it.content
            }
            fun digest(key: String) = string(key).also { require(AdminIdentity.digest(it)) }
            fun positive(key: String) = doc.getValue(key).jsonPrimitive.let {
                require(!it.isString && natural.matches(it.content))
                it.content.toLong().also { n -> require(n in 1L..9_007_199_254_740_991L) }
            }
            require(positive("schemaVersion") == 1L)
            return LocalTrialReview(
                digest("admissionId"), digest("adminIntentHash"), digest("previewHash"),
                digest("proposalHash"), digest("authorizationBinding"),
                string("candidateContentHash").also { require(content.matches(it)) },
                positive("createdAtMs"), positive("trialUntilMs"), positive("restoreUntilMs"),
                positive("trialAuthorityUntilMs"), positive("baselineAuthorityUntilMs"),
            )
        }
    }
}

/** An in-memory review. It can drive one verified read, never a service
 * start, policy acknowledgement or publication. No caller-supplied trial. */
class LocalTrialInspection internal constructor(
    private val admission: LocalTrialAdmission,
    internal val metadata: LocalTrialReview,
    internal val next: LocalTrialReceipt,
    internal val binding: LocalTrialBinding,
    internal val expectedTrial: String,
) {
    private val read = AtomicBoolean()
    internal fun claim() = read.compareAndSet(false, true)

    private class Delivery(
        val permit: VerifiedLocalTrialPermit, val observed: TrustedTime, val ticket: LocalTrialConfirmation,
    )
    private val issued = AtomicBoolean()
    @Volatile private var delivery: Delivery? = null

    internal fun stage(permit: VerifiedLocalTrialPermit, observed: TrustedTime) {
        require(delivery == null)
        delivery = Delivery(permit, observed, LocalTrialConfirmation(admission, metadata, permit))
    }

    internal fun complete(owner: AdminLayerOwnership, count: Int, at: Long) {
        val proof = checkNotNull(delivery)
        proof.ticket.accept(proof.observed, owner, count, at)
    }

    internal fun discard() {
        delivery?.ticket?.invalidate()
        delivery = null
    }

    /** Exactly the two objects handed to the verified read callback. A ticket
     * issued there remains unusable until all final read checks succeed. */
    fun confirmation(permit: VerifiedLocalTrialPermit, observed: TrustedTime): LocalTrialConfirmation {
        val proof = delivery
        if (proof == null || proof.permit !== permit || proof.observed !== observed ||
            !issued.compareAndSet(false, true)) throw AuthException(AuthFailure.INVALID_REPLY)
        return proof.ticket
    }

    val createdAtMs get() = metadata.createdAtMs
    val trialUntilMs get() = metadata.trialUntilMs
    val restoreUntilMs get() = metadata.restoreUntilMs
    val candidateContentHash get() = metadata.candidateContentHash

    internal fun checkDispatch(owner: AdminLayerOwnership, count: Int, at: Long, now: TimeWindow) {
        require(now.lowerMs >= createdAtMs && now.upperMs < minOf(next.expiresAtMs, trialUntilMs))
        admission.intent.checkDispatch(owner, count, at, now, binding.baselineOfflineUntilMs)
    }

    internal fun check(current: SessionReply, owner: AdminLayerOwnership, baseline: Journal, now: TimeWindow) {
        require(current == next.submitted && admission.receipt.submitted == current &&
            admission.receipt.witness === next.witness && admission.intent.witness === next.witness &&
            admission.receipt.witnessId == next.witnessId && now.upperMs < next.expiresAtMs &&
            now.upperMs < trialUntilMs)
        val fresh = admission.intent.bind(metadata, admission.receipt, current, owner, baseline, now,
            admission.expiresAtMs)
        require(fresh.first == binding && fresh.second == expectedTrial)
    }

    override fun toString() = "LocalTrialInspection([redacted])"
}
