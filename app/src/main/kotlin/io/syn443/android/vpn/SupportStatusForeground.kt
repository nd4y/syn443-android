package io.syn443.android.vpn

import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.ParcelFileDescriptor
import io.syn443.android.support.DiagnosticWindowSendFence
import io.syn443.identity.IdentityScope
import io.syn443.identity.LoginIntent
import io.syn443.identity.LoginPhase
import io.syn443.identity.SupportReconnectOffer
import io.syn443.identity.SupportStatusOffer
import io.syn443.identity.SupportStatusResult
import io.syn443.identity.SupportStatusSnapshot
import io.syn443.identity.TimeWindow
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicBoolean

internal data class SupportStatusVpnIntent(val generation: Long, val desiredOn: Boolean)

internal enum class ForegroundSupportKind { STATUS, RECONNECT, ARCHIVE }

internal enum class SupportStatusStage(val wire: String) {
    PENDING("pending"), OFFER("offer"), PREPARING("preparing"), PREVIEW("preview"),
    SENDING("sending"), COMPLETED("completed"), NO_OFFER("no_offer"), UNAVAILABLE("unavailable"),
}

internal fun supportStatusRegistered(login: LoginIntent): Boolean =
    login.phase in setOf(LoginPhase.PROVISIONING, LoginPhase.POLICY_CACHED) &&
        login.maybeRegistered && login.deviceId.isNotEmpty() && login.keyAlias.isNotEmpty() &&
        login.sessionGeneration >= 0

internal fun supportStatusState(stage: SupportStatusStage) =
    JSONObject().put("schemaVersion", 1).put("state", stage.wire)

internal fun SupportStatusSnapshot.reviewFields() = JSONObject()
    .put("build", build).put("phase", phase).put("policyRevision", policyRevision)
    .put("engineKnown", engineKnown).put("engineActive", engineActive).put("network", network)

/** The caller serializes mutable workflow state. The pipe is also checked directly at dispatch. */
internal class SupportStatusForeground(
    val id: String,
    private val owner: IBinder,
    input: ParcelFileDescriptor,
    val login: LoginIntent,
    val vpn: SupportStatusVpnIntent,
    val boot: Int,
    val readUntil: Long,
    val retainUntil: Long,
    val kind: ForegroundSupportKind = ForegroundSupportKind.STATUS,
    private val retire: (SupportStatusForeground) -> Unit,
) : AutoCloseable {
    private val fence = DiagnosticWindowSendFence(input)
    private val handler = Handler(Looper.getMainLooper())
    private val invalid = AtomicBoolean()
    private val closed = AtomicBoolean()
    private val expiry = Runnable { invalidate() }
    private val ownerDeath = IBinder.DeathRecipient { invalidate() }
    private var linked = false
    var stage = SupportStatusStage.PENDING
    var physical: PhysicalIdentityRoute? = null
    var offer: SupportStatusOffer? = null
    var reconnectOffer: SupportReconnectOffer? = null
    var archive: SupportArchiveReview? = null
    var sessionUntil = 0L
    var result: SupportStatusResult? = null
    var snapshot: SupportStatusSnapshot? = null
    var captured: TimeWindow? = null
    var acceptedAt = 0L
    var transport: IdentityScope? = null

    fun attach() {
        check(open())
        owner.linkToDeath(ownerDeath, 0)
        linked = true
        fence.watch(::invalidate)
        check(open())
    }

    fun expireIn(delayMs: Long) {
        check(delayMs > 0)
        handler.removeCallbacks(expiry)
        check(handler.postDelayed(expiry, delayMs))
    }

    fun matches(id: String, owner: IBinder, kind: ForegroundSupportKind = ForegroundSupportKind.STATUS): Boolean =
        this.id == id && this.owner === owner && this.kind == kind

    fun open(): Boolean = !invalid.get() && owner.isBinderAlive && fence.open()

    fun ownsIntent(currentBoot: Int, currentVpn: SupportStatusVpnIntent): Boolean =
        currentBoot == boot && currentVpn == vpn

    fun requireDispatch(currentBoot: Int, currentVpn: () -> SupportStatusVpnIntent,
                        loginStillCurrent: () -> Boolean, checkRoute: () -> Unit) {
        checkRoute()
        require(ownsIntent(currentBoot, currentVpn()) && loginStillCurrent() && open())
    }

    private fun invalidate() {
        if (invalid.compareAndSet(false, true)) retire(this)
    }

    fun clearPayload() {
        offer = null
        reconnectOffer = null
        if (archive != null) {
            archive?.close()
            archive = null
            transport = null
        }
        result = null
        snapshot = null
        captured = null
    }

    fun offerExpiryMs(): Long? = offer?.permit?.expiresAtMs ?: reconnectOffer?.permit?.expiresAtMs
        ?: archive?.offer?.permit?.expiresAtMs

    fun view(remainingMs: Long = 0): JSONObject = supportStatusState(stage).apply {
        if (stage == SupportStatusStage.OFFER || stage == SupportStatusStage.PREVIEW) {
            check(remainingMs in 1L..300_000L)
            put("recipient", "control_plane").put("expiresAtMs", checkNotNull(offerExpiryMs()))
                .put("remainingMs", remainingMs)
        }
        if (stage == SupportStatusStage.PREVIEW && kind == ForegroundSupportKind.ARCHIVE) {
            checkNotNull(archive).appendPreview(this)
        } else if (stage == SupportStatusStage.PREVIEW) {
            val time = checkNotNull(captured)
            put("capturedAfterMs", time.lowerMs).put("capturedBeforeMs", time.upperMs)
            put("snapshot", checkNotNull(snapshot).reviewFields())
        }
        if (stage == SupportStatusStage.COMPLETED) put("acceptedAtMs", acceptedAt)
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        invalid.set(true)
        handler.removeCallbacks(expiry)
        if (linked) runCatching { owner.unlinkToDeath(ownerDeath, 0) }
        fence.close()
        transport?.cancel()
        transport = null
        clearPayload()
        physical = null
    }
}
