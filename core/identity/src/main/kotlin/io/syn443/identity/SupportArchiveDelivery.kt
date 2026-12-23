package io.syn443.identity

import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import io.syn443.policy.VerifiedSupportArchivePermit
import io.syn443.policy.VerifiedSupportArchivePermit.Authority
import java.util.concurrent.atomic.AtomicReference
import kotlinx.serialization.json.*

object SupportArchiveDelivery {
    const val AUTHORITY_PATH = "/v1/device/support-archive/authority"
    const val OFFER_PATH = VerifiedSupportArchivePermit.OFFER_PATH
    const val UPLOAD_PATH = VerifiedSupportArchivePermit.UPLOAD_PATH
    const val MAX_DOCUMENT_BYTES = 1024
    const val MAX_OFFER_BYTES = 4096
    const val MAX_UPLOAD_BYTES = RemoteArchiveUpload.MAX_BYTES
    const val CONTENT_TYPE = RemoteArchiveUpload.CONTENT_TYPE
    const val MAX_SESSION_MS = 120_000L

    fun path(value: String) = value == AUTHORITY_PATH || value == OFFER_PATH || value == UPLOAD_PATH

    internal fun authority(bytes: ByteArray, current: SessionReply): Authority {
        require(bytes.size in 1..MAX_DOCUMENT_BYTES)
        val raw = Policy.utf8(bytes)
        val doc = Canonical.parse(raw).jsonObject
        require(Canonical.encode(doc) == raw && doc.keys == setOf("schemaVersion", "deviceId", "keyThumbprint",
            "authorizationBinding", "securityEpoch", "revocationFloor", "sessionGeneration", "untilMs"))
        require(doc["schemaVersion"] == JsonPrimitive(1) && doc["deviceId"] == JsonPrimitive(current.session.deviceId) &&
            current.session.deviceId.matches(Regex("[A-Za-z0-9_-]{8,64}")) &&
            doc["keyThumbprint"] == JsonPrimitive(current.keyThumbprint) &&
            current.session.generation in 0..MAX_INTEGER && doc["sessionGeneration"] == JsonPrimitive(current.session.generation))
        val binding = doc.getValue("authorizationBinding").jsonPrimitive
        require(binding.isString && binding.content.length == 43 && Policy.decode64(binding.content).size == 32)
        fun positive(key: String) = doc.getValue(key).jsonPrimitive.let {
            require(!it.isString && it.long in 1..MAX_INTEGER)
            it.long
        }
        val untilMs = positive("untilMs")
        require(untilMs <= minOf(current.session.accessUntilMs, current.session.refreshUntilMs))
        return Authority(current.session.deviceId, current.keyThumbprint, binding.content,
            positive("securityEpoch"), positive("revocationFloor"), untilMs)
    }

    private const val MAX_INTEGER = 9_007_199_254_740_991L
}

/** The foreground owner and physical route are fixed for the complete review. */
internal class SupportArchiveSession(
    val current: SessionReply,
    val scope: IdentityScope,
    private val slot: AtomicReference<SupportArchiveSession?>,
    private val started: Long,
    private val boot: () -> Int,
    private val elapsed: () -> Long,
    private val window: (TrustedTime) -> TimeWindow,
) : AutoCloseable {
    var time = current.time
    var nonce = current.session.nonce
    var authority: Authority? = null
        private set
    var permit: VerifiedSupportArchivePermit? = null
        private set

    fun bind(value: Authority) {
        val prior = authority
        // A changed grant or epoch requires a new review, even during a nonce challenge.
        require(prior == null || prior.copy(untilMs = value.untilMs) == value)
        permit?.let { require(it.matchesAuthority(value)) }
        authority = value
        admit()
    }

    fun attach(value: VerifiedSupportArchivePermit) {
        require(permit == null && value.matchesAuthority(checkNotNull(authority)))
        permit = value
        admit()
    }

    fun admit(): TimeWindow {
        require(slot.get() === this)
        scope.ensureActive()
        val interval = window(time)
        require(started >= 0 && elapsed() - started in 0L until SupportArchiveDelivery.MAX_SESSION_MS)
        require(slot.get() === this)
        scope.ensureActive()
        authority?.let { require(interval.upperMs < it.untilMs) }
        permit?.let { require(it.current(interval.lowerMs, interval.upperMs)) }
        return interval
    }

    /** Clock-only budget. Never re-enter the controller fence from the UI or its timer. */
    fun remainingMs(): Long {
        val now = elapsed()
        require(now >= started && started >= 0 && slot.get() === this)
        scope.ensureActive()
        val upper = time.window(boot(), now).upperMs
        val expiry = minOf(current.session.accessUntilMs, current.session.refreshUntilMs,
            authority?.untilMs ?: Long.MAX_VALUE, permit?.expiresAtMs ?: Long.MAX_VALUE)
        val budget = minOf(SupportArchiveDelivery.MAX_SESSION_MS - (now - started), expiry - upper)
        if (budget <= 0) return 0
        // When the trusted expiry is the tighter bound, reserve the maximum 200 ppm clock drift.
        val drift = (budget + 4999) / 5000
        return minOf(budget, expiry - upper - drift).coerceAtLeast(0)
    }

    override fun close() {
        slot.compareAndSet(this, null)
        scope.cancel()
    }

    override fun toString() = "SupportArchiveSession([redacted])"
}

/** A live offer admits one explicit collection and a separate exact-preview confirmation. */
class SupportArchiveOffer internal constructor(
    internal val session: SupportArchiveSession,
    val recipient: String,
) : AutoCloseable {
    val permit = checkNotNull(session.permit)
    val time = session.time
    private val stage = AtomicReference<Any?>(this)

    /** For the offer and its displayed preview only. This estimate never authorizes a write. */
    fun remainingMs(): Long {
        val expected = stage.get()
        if (expected !== this && expected !is SupportArchivePreview) return 0
        val remaining = try { session.remainingMs() } catch (_: Exception) { return 0 }
        return if (stage.get() === expected) remaining else 0
    }

    // Do not hold a monitor across collection, callbacks to the controller, or cancellation.
    private inline fun <T : Any> advance(expected: Any, action: () -> T): T {
        val busy = Any()
        try {
            require(stage.compareAndSet(expected, busy))
            session.admit()
            val value = action()
            session.admit()
            require(stage.compareAndSet(busy, value))
            return value
        } catch (failure: Throwable) {
            close()
            throw failure
        }
    }

    /** Invoke only from the foreground collection action. No network I/O or upload approval. */
    fun preview(collect: () -> RemoteSupportArchive): SupportArchivePreview =
        advance(this) { SupportArchivePreview(collect()) }

    /** Invoke only for the approval gesture on this exact displayed preview. */
    fun confirm(preview: SupportArchivePreview): SupportArchiveSubmission = advance(preview) {
        SupportArchiveSubmission(this, RemoteArchiveUpload(preview.archive, permit.commandId, permit.requestHash,
            permit.permitHash, permit.issuedAtMs, permit.expiresAtMs))
    }

    internal fun consume(submission: SupportArchiveSubmission): RemoteArchiveUpload =
        advance(submission) { submission.upload }

    override fun close() {
        stage.set(null)
        session.close()
    }

    override fun toString() = "SupportArchiveOffer([redacted])"
}

class SupportArchivePreview internal constructor(val archive: RemoteSupportArchive) {
    override fun toString() = "SupportArchivePreview([redacted])"
}

class SupportArchiveSubmission internal constructor(
    internal val offer: SupportArchiveOffer,
    internal val upload: RemoteArchiveUpload,
) {
    override fun toString() = "SupportArchiveSubmission([redacted])"
}

class SupportArchiveReceipt internal constructor(val acceptedAtMs: Long) {
    override fun toString() = "SupportArchiveReceipt([redacted])"
}
