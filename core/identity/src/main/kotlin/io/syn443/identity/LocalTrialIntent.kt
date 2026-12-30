package io.syn443.identity

import io.syn443.policy.Canonical
import io.syn443.policy.Journal
import io.syn443.policy.LocalTrialBinding
import io.syn443.policy.Payload
import io.syn443.policy.Policy
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*
import java.util.concurrent.atomic.AtomicBoolean

/** A live administrator preview for this enrolled device. This is neither a
 * verified POLICY permit nor foreground consent to start the candidate. */
class LocalTrialIntent private constructor(
    val witness: LocalTrialWitness,
    val admissionId: String,
    val previewHash: String,
    val proposalHash: String,
    val authorizationBinding: String,
    val admissionRequestId: String,
    val previewId: String,
    private val source: AdminLayerOwnership,
    private val sessionHash: String,
    private val boot: Int,
    private val bootstrap: Bootstrap,
    private val initial: TimeWindow,
    private val issuedAtMs: Long,
    internal val previewExpiresAtMs: Long,
    private val reviewUntilMs: Long,
    private val deadlineElapsedMs: Long,
) {
    private val admissionClaimed = AtomicBoolean()

    internal fun claimAdmission(): Boolean = admissionClaimed.compareAndSet(false, true)

    internal fun checkSubmitted(current: SessionReply) {
        require(sessionDigest(current) == sessionHash)
    }

    override fun toString() = "LocalTrialIntent([redacted])"

    internal fun checkOwner(owner: AdminLayerOwnership) {
        require(source.sameLocalSession(owner) && source.legacyServiceHash == owner.legacyServiceHash)
        require(owner.apiOrigin == bootstrap.apiOrigin && owner.bootCount == boot)
        require(owner.observedElapsedMs in source.observedElapsedMs until deadlineElapsedMs)
        require(owner.time.lowerMs >= source.time.lowerMs && owner.time.upperMs >= source.time.upperMs)
        require(owner.time.upperMs in owner.time.lowerMs until reviewUntilMs)
    }

    internal fun checkCurrent(current: SessionReply, owner: AdminLayerOwnership, baseline: Journal, now: TimeWindow): Long =
        currentPolicy(current, owner, baseline, now).offlineUntilMs

    /** The caller pins the exact immutable journal verified by currentPolicy on
     * the login worker. Only live ownership and time are sampled on HTTP writes. */
    internal fun checkDispatch(owner: AdminLayerOwnership, count: Int, at: Long, now: TimeWindow, offlineUntilMs: Long) {
        checkOwner(owner)
        require(count == boot && at in source.observedElapsedMs until deadlineElapsedMs)
        require(now.lowerMs >= initial.lowerMs && now.upperMs >= initial.upperMs &&
            now.upperMs < minOf(reviewUntilMs, offlineUntilMs))
    }

    private fun currentPolicy(
        current: SessionReply, owner: AdminLayerOwnership, baseline: Journal, now: TimeWindow,
    ): Payload {
        checkOwner(owner)
        checkSubmitted(current)
        require(now.lowerMs >= initial.lowerMs && now.upperMs >= initial.upperMs)
        require(now.upperMs < reviewUntilMs && baseline.activationGeneration == witness.baselineActivationGeneration)
        val policy = verifyBaseline(current, bootstrap, baseline, now)
        require(policy.revision == witness.baselinePolicyRevision &&
            digest(checkNotNull(baseline.active)) == witness.baselineEnvelopeHash)
        // Logout can close the session family while POLICY verification is running.
        checkOwner(owner)
        return policy
    }

    internal fun bind(
        review: LocalTrialReview, receipt: LocalTrialReceipt, current: SessionReply,
        owner: AdminLayerOwnership, baseline: Journal, now: TimeWindow, admissionUntilMs: Long,
    ): Pair<LocalTrialBinding, String> {
        val policy = currentPolicy(current, owner, baseline, now)
        require(receipt.submitted == current && receipt.witness === witness && AdminIdentity.digest(receipt.witnessId))
        require(receipt.time.boot == current.time.boot && receipt.time.elapsedMs >= current.time.elapsedMs &&
            receipt.time.lowerMs <= now.lowerMs && receipt.time.upperMs <= now.upperMs)
        require(receipt.expiresAtMs in 1L..MAX && receipt.expiresAtMs <= current.session.accessUntilMs &&
            receipt.expiresAtMs <= current.session.refreshUntilMs && receipt.expiresAtMs - receipt.time.upperMs <= 180_000)
        require(review.admissionId == admissionId && review.adminIntentHash == witness.adminIntentHash &&
            review.previewHash == previewHash && review.proposalHash == proposalHash &&
            review.authorizationBinding == authorizationBinding && contentHash.matches(review.candidateContentHash))
        require(review.createdAtMs in maxOf(issuedAtMs, receipt.time.lowerMs, policy.notBeforeMs)..now.lowerMs)
        require(now.upperMs < review.trialUntilMs && review.trialUntilMs < review.trialAuthorityUntilMs &&
            review.trialAuthorityUntilMs <= admissionUntilMs && admissionUntilMs <= minOf(previewExpiresAtMs, receipt.expiresAtMs))
        require(review.restoreUntilMs > review.trialUntilMs && review.restoreUntilMs < review.baselineAuthorityUntilMs &&
            review.baselineAuthorityUntilMs <= policy.offlineUntilMs)
        val duration = review.trialUntilMs - review.createdAtMs
        val reserve = review.restoreUntilMs - review.trialUntilMs
        require(duration in 30_000L..120_000L && duration % 1_000 == 0L)
        require(reserve in 49_000L..120_000L && reserve % 1_000 == 0L)

        val binding = LocalTrialBinding(
            witness.trialId, witness.targetDevice, current.keyThumbprint, current.authority, authorizationBinding,
            policy.securityEpoch, policy.revocationFloor, policy.revision, witness.baselineEnvelopeHash,
            policy.contentHash, review.candidateContentHash, proposalHash, review.createdAtMs, review.trialAuthorityUntilMs,
            policy.notBeforeMs, policy.offlineUntilMs, review.baselineAuthorityUntilMs,
        )
        val expected = Canonical.encode(buildJsonObject {
            put("schemaVersion", 1)
            put("action", "configuration.local-trial.v1")
            put("trialId", binding.trialId)
            put("targetDevice", binding.ownDevice)
            put("keyThumbprint", binding.keyThumbprint)
            put("serviceAuthority", binding.serviceAuthority)
            put("authorizationBinding", binding.authorizationBinding)
            put("securityEpoch", binding.securityEpoch)
            put("revocationFloor", binding.revocationFloor)
            put("baselinePolicyRevision", binding.baselinePolicyRevision)
            put("baselineEnvelopeHash", binding.baselineEnvelopeHash)
            put("baselineContentHash", binding.baselineContentHash)
            put("candidateContentHash", binding.candidateContentHash)
            put("proposalHash", binding.proposalHash)
            put("createdAtMs", review.createdAtMs)
            put("trialUntilMs", review.trialUntilMs)
            put("restoreUntilMs", review.restoreUntilMs)
            put("completion", "restore_baseline")
        })
        require(expected.toByteArray(Charsets.UTF_8).size <= 2048)
        checkOwner(owner)
        return binding to expected
    }

    companion object {
        private const val MAX = 9_007_199_254_740_991L
        private val contentHash = Regex("[0-9a-f]{64}")
        private val request = Regex("[A-Za-z0-9_-]{24,128}")
        private fun digest(raw: String) = Identity.hash(raw.toByteArray(Charsets.UTF_8))

        // Keep the equality commitment, never another live session in the administrator intent.
        private fun sessionDigest(current: SessionReply): String {
            val bytes = Canonical.json.encodeToString(current).toByteArray(Charsets.UTF_8)
            return try { Identity.hash(bytes) } finally { bytes.fill(0) }
        }

        private fun verifyBaseline(
            current: SessionReply, bootstrap: Bootstrap, baseline: Journal, now: TimeWindow,
        ): Payload {
            val session = current.session
            require(session.generation in 0L..MAX && now.lowerMs >= current.time.lowerMs &&
                now.upperMs >= current.time.upperMs && now.upperMs in now.lowerMs..MAX &&
                now.upperMs < minOf(session.accessUntilMs, session.refreshUntilMs))
            val envelope = requireNotNull(baseline.active)
            require(baseline.phase == "committed" && baseline.candidate == null && baseline.desired == envelope &&
                baseline.lastGood == envelope && baseline.activationGeneration in 1L..MAX && envelope.length in 1..524_288)
            val p = Policy.verifyBound(envelope, bootstrap.roots, session.deviceId, current.keyThumbprint, now.lowerMs).payload
            require(p.operation == "configure" && p.revision == baseline.maxRevision && p.securityEpoch > 0 &&
                p.securityEpoch == baseline.epoch && p.revocationFloor == baseline.floor &&
                p.offlineUntilMs in (now.upperMs + 1)..MAX)
            return p
        }

        /** Only AdminLayerControl's live ready preview is eligible. CONFIG verifies the
         * signed ticket and enrolled owner/grant at admission. The administrator actor
         * may belong to another realm and cannot stand in for the recipient. */
        fun create(
            preview: AdminLayerPreview, owner: AdminLayerOwnership, admissionRequestId: String, trialId: String,
            current: SessionReply, bootstrap: Bootstrap, baseline: Journal,
            installed: LocalTrialWitness.InstalledBootstrap, now: TimeWindow,
        ): LocalTrialIntent {
            val device = bootstrap.copy(roots = bootstrap.roots.toMap())
            require(device.tlsCaDer.isEmpty() && device.apiOrigin == device.controlPanelOrigin &&
                device.apiOrigin == owner.apiOrigin && device.serviceId == installed.serviceId &&
                Identity.bootstrapAuthority(device) == current.authority && current.authority == installed.serviceAuthority)
            val context = preview.context
            val proposal = requireNotNull(context.proposal)
            val target = current.session.deviceId
            require(!preview.replayOnly && !context.replayOnly && context.jobKind == AdminLayerAction.PREVIEW &&
                context.actor == owner.actor && context.origin == owner.apiOrigin &&
                context.jobId == preview.previewId && request.matches(context.initialRequestId) &&
                admissionRequestId != context.initialRequestId &&
                preview.previewId == digest(owner.actor + "\u0000" + context.initialRequestId))
            require(proposal.targetKind == "device" && proposal.targetId == target && preview.ticket.isNotEmpty() &&
                preview.ticketHash == digest(preview.ticket))
            val result = AdminLayerJson.parse(preview.wireJson()).jsonObject
            require(result["previewId"] == JsonPrimitive(preview.previewId) && result["ticket"] == JsonPrimitive(preview.ticket))
            val document = result.getValue("preview").jsonObject
            val parts = preview.ticket.split('.')
            require(parts.size == 3 && AdminLayerJson.parse(Policy.utf8(Policy.decode64(parts[1]))) == document)
            require(document["actor"] == JsonPrimitive(owner.actor) && document["origin"] == JsonPrimitive(owner.apiOrigin) &&
                document["requestId"] == JsonPrimitive(context.initialRequestId) &&
                document["targetKind"] == JsonPrimitive("device") && document["targetId"] == JsonPrimitive(target) &&
                document["draftHash"] == JsonPrimitive(preview.draftHash) &&
                document["issuedAtMs"] == JsonPrimitive(preview.issuedAtMs) &&
                document["expiresAtMs"] == JsonPrimitive(preview.expiresAtMs))
            val recipient = requireNotNull(document.getValue("recipients").jsonArray.singleOrNull()).jsonObject
            require(recipient["device"] == JsonPrimitive(target) &&
                recipient["thumbprint"] == JsonPrimitive(current.keyThumbprint) &&
                AdminIdentity.digest(recipient.getValue("owner").jsonPrimitive.content))
            val grant = recipient.getValue("grantHash").jsonPrimitive.content
            val intent = LocalTrialWitness.adminIntentHash(owner.apiOrigin, owner.actor, admissionRequestId,
                trialId, preview.previewId, preview.ticketHash)
            val policy = verifyBaseline(current, device, baseline, now)
            val witness = LocalTrialWitness(trialId, target, intent, policy.revision, digest(requireNotNull(baseline.active)),
                baseline.activationGeneration, installed)
            require(preview.issuedAtMs in 1L..MAX && preview.expiresAtMs in (preview.issuedAtMs + 1)..MAX &&
                preview.expiresAtMs - preview.issuedAtMs <= 180_000 && preview.expiresAtMs <= proposal.approvalUntilMs)
            val until = minOf(preview.expiresAtMs, preview.issuedAtMs + 90_000)
            val remaining = until - owner.time.upperMs
            require(remaining in 1L..90_000L && now.upperMs < until &&
                owner.observedElapsedMs >= 0 && owner.time.lowerMs > 0)
            val deadline = minOf(owner.sessionUntilElapsedMs, Math.addExact(owner.observedElapsedMs, remaining))
            return LocalTrialIntent(witness, LocalTrialWitness.admissionId(owner.actor, admissionRequestId),
                preview.ticketHash, LocalTrialWitness.proposalHash(preview.draftHash),
                LocalTrialWitness.authorizationBinding(current.keyThumbprint, grant), admissionRequestId, preview.previewId,
                owner, sessionDigest(current), current.time.boot, device, now, preview.issuedAtMs, preview.expiresAtMs,
                until, deadline).also { it.checkOwner(owner) }
        }
    }
}
