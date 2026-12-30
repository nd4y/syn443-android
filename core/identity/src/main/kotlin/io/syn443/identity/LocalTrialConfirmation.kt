package io.syn443.identity

import io.syn443.policy.VerifiedLocalTrialPermit
import java.util.concurrent.atomic.AtomicBoolean

/** One process-local request to re-read the exact reviewed candidate. It is
 * neither permission to start it nor a transferable enrollment credential. */
class LocalTrialConfirmation internal constructor(
    admission: LocalTrialAdmission,
    private val metadata: LocalTrialReview,
    permit: VerifiedLocalTrialPermit,
) {
    // Deliberately do not retain admission, either receipt, the AuthProtocol
    // or a supplier. The intent binds the session by digest and family only.
    private val intent = admission.intent
    private val witnessId = admission.receipt.witnessId
    private val witnessUntilMs = admission.receipt.expiresAtMs
    private val witnessTime = admission.receipt.time
    private val admissionUntilMs = admission.expiresAtMs
    private val admissionTime = admission.time
    val trialHash = permit.trialHash
    val permitHash = permit.permitHash
    val candidateContentHash get() = metadata.candidateContentHash
    val trialUntilMs get() = metadata.trialUntilMs
    val restoreUntilMs get() = metadata.restoreUntilMs

    private val taken = AtomicBoolean()
    @Volatile private var invalidated = false
    @Volatile private var floor: TrustedTime? = null

    /** Safe even before the first read has unwound or during a nonce retry. */
    fun invalidate() { invalidated = true }

    internal fun ensureActive() {
        if (invalidated) throw AuthException(AuthFailure.CANCELLED)
    }

    internal fun bounded(time: TrustedTime, owner: AdminLayerOwnership, count: Int, at: Long): TrustedTime {
        intent.checkOwner(owner)
        val window = time.window(count, at)
        val admin = TrustedTime(owner.bootCount, owner.observedElapsedMs,
            owner.time.lowerMs, owner.time.upperMs).window(count, at)
        // A newer administrator observation can shorten the usable interval.
        // Only the device clock supplies evidence of the permit issue time.
        val upper = maxOf(window.upperMs, admin.upperMs)
        require(upper < trialUntilMs)
        return TrustedTime(count, at, window.lowerMs, upper)
    }

    internal fun accept(observed: TrustedTime, owner: AdminLayerOwnership, count: Int, at: Long) {
        require(floor == null)
        floor = bounded(observed, owner, count, at)
    }

    internal fun claim(): TrustedTime {
        require(taken.compareAndSet(false, true))
        ensureActive()
        return requireNotNull(floor)
    }

    /** Rejoin the original commitments only on the caller's stack. The live
     * session supplies a starting nonce; the server can challenge each POST. */
    internal fun admission(current: SessionReply): LocalTrialAdmission {
        intent.checkSubmitted(current)
        val receipt = LocalTrialReceipt(witnessId, witnessUntilMs, witnessTime, current,
            intent.witness, current.session.nonce)
        return LocalTrialAdmission(intent, receipt, admissionUntilMs, admissionTime)
    }

    internal fun check(review: LocalTrialReview) {
        ensureActive()
        require(review == metadata)
    }

    internal fun check(permit: VerifiedLocalTrialPermit) {
        ensureActive()
        require(permit.trialHash == trialHash && permit.permitHash == permitHash &&
            permit.candidateContentHash == candidateContentHash && permit.trialUntilMs == trialUntilMs &&
            permit.restoreUntilMs == restoreUntilMs)
    }

    override fun toString() = "LocalTrialConfirmation([redacted])"
}
