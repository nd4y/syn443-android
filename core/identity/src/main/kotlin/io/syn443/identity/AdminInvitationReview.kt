package io.syn443.identity

import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/** An issue preview exists only in the controller. An explicit recovery uses
 * the original expiry, service, owner, grant and request ID, with a new proof. */
class AdminInvitationIssue internal constructor(
    internal val protocol: AdminProtocol, internal val session: AdminSession,
    val owner: String, internal val grantHash: String, val serviceId: String, val revision: Long,
    val expires: Long, val untilElapsedMs: Long, internal val createdElapsedMs: Long,
    internal val requestId: String,
) {
    private val state = AtomicInteger(0)
    internal fun begin(client: AdminProtocol, current: AdminSession) {
        if (protocol !== client || session !== current || !state.compareAndSet(0, 1))
            throw AdminException(AdminFailure.CANCELLED)
    }
    internal fun finish(recoverable: Boolean) { state.set(if (recoverable) 0 else 2) }
    override fun toString() = "AdminInvitationIssue([redacted])"
}

/** A response is readable without granting another write. Only a fresh
 * lookup can create a single-use approval or withdrawal review. */
class AdminInvitationSnapshot internal constructor(
    internal val protocol: AdminProtocol, internal val session: AdminSession, val result: AdminInvitationResult,
    internal val receivedElapsedMs: Long, val untilElapsedMs: Long, private val reviewed: Boolean,
) {
    private val consumed = AtomicBoolean()
    internal fun take(client: AdminProtocol, current: AdminSession, approve: Boolean) {
        if (!reviewed || protocol !== client || session !== current || result.link.isNotEmpty() ||
            result.state !in setOf("issued", "pending_approval", "provisioning", "ready") ||
            (approve && result.state != "pending_approval") || !consumed.compareAndSet(false, true))
            throw AdminException(AdminFailure.CANCELLED)
    }
    override fun toString() = "AdminInvitationSnapshot([redacted])"
}
