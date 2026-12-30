package io.syn443.identity

import java.util.concurrent.atomic.AtomicReference

/** One audited snapshot of the registration and peer records.
 * Cached VPN configurations and third-party credentials can outlive control access. */
class AdminRevocationStatus internal constructor(
    val device: String,
    val controlAccess: String,
    val netbirdPeer: String,
    val proxyRevocation: String,
    val observedAtMs: Long,
    private val wire: String,
    review: AdminRevocationReview? = null,
) {
    private val pending = AtomicReference(review)
    val reviewUntilElapsedMs: Long
        get() = pending.get()?.takeIf { it.session.available() }?.untilElapsedMs ?: 0L

    internal fun consume(protocol: AdminProtocol, session: AdminSession): AdminRevocationReview {
        val review = pending.getAndSet(null)
        if (review == null || controlAccess != "active" || review.protocol !== protocol || review.session !== session)
            throw AdminException(AdminFailure.CANCELLED)
        return review
    }

    fun wireJson(): String = wire
    override fun toString() = "AdminRevocationStatus([redacted])"
}

/** Private to one controller process. Never include the request ID in the status JSON. */
internal class AdminRevocationReview(
    val protocol: AdminProtocol, val session: AdminSession, val requestId: String,
    val receivedElapsedMs: Long, val untilElapsedMs: Long, val untilServerMs: Long,
) {
    override fun toString() = "AdminRevocationReview([redacted])"
}

/** Only the device registration and its sessions are covered by this transaction. */
class AdminRevocationReceipt internal constructor(val device: String, val recordedAtMs: Long) {
    override fun toString() = "AdminRevocationReceipt([redacted])"
}
