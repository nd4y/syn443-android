package io.syn443.android.support

import io.syn443.identity.Bootstrap
import io.syn443.identity.Identity
import io.syn443.identity.SessionReply
import io.syn443.policy.Canonical
import io.syn443.policy.VerifiedSupportReconnectPermit
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

internal enum class SupportReconnectDisposition(val wire: String) {
    ACKNOWLEDGED("acknowledged"), DISMISSED("dismissed"),
}

/** A response to a suggestion, never a VPN operation or transport permission. */
internal class SupportReconnectResponse private constructor(
    val disposition: SupportReconnectDisposition,
    private val document: String,
) {
    fun body(): ByteArray = document.toByteArray(Charsets.UTF_8)
    override fun toString() = "SupportReconnectResponse([redacted])"

    companion object {
        internal fun prepare(permit: VerifiedSupportReconnectPermit, disposition: SupportReconnectDisposition): SupportReconnectResponse {
            val document = Canonical.encode(buildJsonObject {
                put("schemaVersion", 1); put("action", "runtime.reconnect.suggest.v1")
                put("commandId", permit.commandId); put("requestHash", permit.requestHash)
                put("permitHash", permit.permitHash); put("disposition", disposition.wire)
            })
            require(document.toByteArray(Charsets.UTF_8).size <= 1024)
            return SupportReconnectResponse(disposition, document)
        }
    }
}

/**
 * Local, one-shot foreground state. The future caller must own stillOwned on the same
 * session/Stop/route lifetime; no controller or server transport is installed here.
 * A response alone cannot admit a request: a future sender must fence both writes again.
 */
internal class SupportReconnectInteraction private constructor(
    private val permit: VerifiedSupportReconnectPermit,
    private val session: SessionReply,
    private val boot: () -> Int,
    private val elapsed: () -> Long,
    private val currentSession: () -> SessionReply?,
    private val stillOwned: () -> Boolean,
    private val startedAt: Long,
    private val localUntil: Long,
) {
    private var open = true

    @Synchronized fun remainingMs(): Long {
        if (!open) return 0
        val remaining = runCatching {
            require(stillOwned() && currentSession() == session)
            val now = elapsed()
            require(now >= startedAt && now < localUntil)
            val window = session.time.window(boot(), now)
            require(permit.matchesSession(session.session.deviceId, session.keyThumbprint) &&
                permit.current(window.lowerMs, window.upperMs))
            val remaining = minOf(localUntil-now, permit.expiresAtMs-window.upperMs,
                session.session.accessUntilMs-window.upperMs)
            require(remaining > 0 && stillOwned() && currentSession() == session)
            remaining
        }.getOrDefault(0)
        if (remaining == 0L) open = false
        return remaining
    }

    @Synchronized fun choose(disposition: SupportReconnectDisposition): SupportReconnectResponse? {
        if (remainingMs() <= 0) return null
        open = false
        return SupportReconnectResponse.prepare(permit, disposition)
    }

    @Synchronized fun cancel() { open = false }
    override fun toString() = "SupportReconnectInteraction([redacted])"

    companion object {
        fun verify(originalCommand: String, rawPermit: String, bootstrap: Bootstrap, session: SessionReply,
                   boot: () -> Int, elapsed: () -> Long, currentSession: () -> SessionReply?,
                   stillOwned: () -> Boolean): SupportReconnectInteraction = try {
            require(stillOwned() && currentSession() == session && session.authority == Identity.bootstrapAuthority(bootstrap))
            val started = elapsed()
            val window = session.time.window(boot(), started)
            require(window.upperMs < session.session.accessUntilMs)
            val permit = VerifiedSupportReconnectPermit.verify(rawPermit, originalCommand, bootstrap.roots,
                session.session.deviceId, session.keyThumbprint, window.lowerMs, window.upperMs)
            SupportReconnectInteraction(permit, session, boot, elapsed, currentSession, stillOwned,
                started, Math.addExact(started, 120_000L)).also { require(it.remainingMs() > 0) }
        } catch (_: Exception) {
            throw IllegalArgumentException("support_reconnect_offer_invalid")
        }
    }
}
