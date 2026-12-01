package io.syn443.android.vpn

import android.os.Binder
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.Process
import io.syn443.android.support.DiagnosticWindowSendFence
import io.syn443.identity.*
import io.syn443.policy.RouteCheckProfile
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/** The future admitted caller constructs this from its existing physical route;
 * this adapter selects no network, renews no session and starts no VPN service. */
internal class AssignedRouteDiagnosticTransport(private val protocol: AuthProtocol, private val session: SessionReply,
    private val attach: (IdentityScope) -> Unit = {}, private val release: (IdentityScope) -> Unit = {}) {
    fun matches(current: SessionReply): Boolean = current == session
    private fun <T> owned(scope: IdentityScope, block: () -> T): T = try { attach(scope); block() }
        finally { release(scope) }
    fun offer(scope: IdentityScope, fence: (Int, Long) -> Unit) = owned(scope) {
        protocol.supportRouteDiagnosticOffer(session, scope, fence)
    }
    fun submit(value: SupportRouteDiagnosticSubmission, scope: IdentityScope, fence: (Int, Long) -> Unit) =
        owned(scope) { protocol.supportRouteDiagnosticResult(value, session, scope, fence) }
}

/** A cancelled blocked operation keeps the sole slot until its actual finally. */
internal class AssignedRouteDiagnosticSlot {
    private val busy = AtomicBoolean()
    fun <T> use(block: () -> T): T? {
        if (!busy.compareAndSet(false, true)) return null
        return try { block() } finally { busy.set(false) }
    }
}

/** Private foreground protocol owner, with no production UI/Provider caller. */
internal class AssignedRouteDiagnosticRequest(
    private val capture: AssignedRouteDiagnosticCapture,
    private val transport: AssignedRouteDiagnosticTransport,
    private val journal: AssignedRouteAttemptJournal,
    private val screen: IBinder,
    private val input: ParcelFileDescriptor,
    private val slot: AssignedRouteDiagnosticSlot = sharedSlot,
) : AutoCloseable {
    init { require(transport.matches(capture.session)) }
    enum class Phase { PENDING, CHECKING, NO_OFFER, OFFER, RUNNING, PREVIEW, SENDING, UNCERTAIN, STORED, UNAVAILABLE }
    class RunChoice internal constructor()
    class Preview internal constructor(internal val submission: SupportRouteDiagnosticSubmission,
                                      val outcome: SupportRouteDiagnosticOutcome, checks: List<SupportRouteDiagnosticCheck>) {
        private val owned = checks.toList()
        val checkCount get() = owned.size
        fun observations(): List<SupportRouteDiagnosticCheck> = owned.toList()
        override fun toString() = "AssignedRouteDiagnosticPreview([redacted])"
    }
    private val closed = AtomicBoolean()
    private val checked = AtomicBoolean()
    private val attempted = AtomicBoolean()
    private val phase = AtomicReference(Phase.PENDING)
    private val offer = AtomicReference<SupportRouteDiagnosticOffer?>()
    private val choice = AtomicReference<RunChoice?>()
    private val profile = AtomicReference<RouteCheckProfile?>()
    private val native = AtomicReference<AssignedRouteDiagnosticOwner?>()
    private val preview = AtomicReference<Preview?>()
    private val http = AtomicReference<IdentityScope?>()
    private val receipt = AtomicReference<SupportRouteDiagnosticReceipt?>()
    private val displayDeadline = AtomicLong()
    private val fence = DiagnosticWindowSendFence(input)
    private val main = Handler(Looper.getMainLooper())
    private val expiry = Runnable { close() }
    private val death = IBinder.DeathRecipient { close() }
    @Volatile private var linked = false

    private fun live(): Boolean = !closed.get() && screen.isBinderAlive &&
        offer.get().let { capture.current(it?.permit, it?.time ?: capture.session.time) } && fence.open()
    private fun requireLive() { if (!live()) { close(); throw AuthException(AuthFailure.CANCELLED) } }
    private fun guard(boot: Int, at: Long) {
        requireLive()
        if (boot != capture.boot || at < capture.created || at > capture.now()) { close(); throw AuthException(AuthFailure.CANCELLED) }
        requireLive()
    }
    private fun work(block: () -> Boolean): Boolean {
        if (!worker()) return false
        return slot.use {
            try { requireLive(); block() }
            catch (_: Exception) { close(); false }
        } ?: false
    }
    private fun <T> exchange(block: (IdentityScope) -> T): T {
        val scope = IdentityScope()
        check(http.compareAndSet(null, scope))
        return try { requireLive(); block(scope).also { requireLive() } }
        finally { scope.cancel(); http.compareAndSet(scope, null) }
    }

    /** Explicit Check alone may fetch an offer. Neither construction nor polling fetches it. */
    fun check(): Boolean = work {
        if (!checked.compareAndSet(false, true)) return@work false
        phase.set(Phase.CHECKING)
        screen.linkToDeath(death, 0); linked = true
        if (!live()) { close(); runCatching { screen.unlinkToDeath(death, 0) }; return@work false }
        fence.watch { close() }
        displayDeadline.set(capture.cutoff())
        require(main.postDelayed(expiry, displayDeadline.get() - capture.now()))
        val accepted = exchange { transport.offer(it, ::guard) }
        if (accepted == null) { phase.set(Phase.NO_OFFER); return@work true }
        require(accepted.permit.matchesSession(capture.session.session.deviceId, capture.session.keyThumbprint))
        offer.set(accepted)
        requireLive()
        main.removeCallbacks(expiry)
        displayDeadline.set(capture.cutoff(accepted.permit, accepted.time))
        require(main.postDelayed(expiry, displayDeadline.get() - capture.now()))
        profile.set(capture.profile(accepted.permit, accepted.time))
        choice.set(RunChoice()); phase.set(Phase.OFFER)
        requireLive()
        true
    }
    fun choice(): RunChoice? = if (worker() && live() && phase.get() == Phase.OFFER) choice.get() else null

    /** Commit the one-attempt tombstone before even preparing a native capability. */
    fun run(selected: RunChoice): Boolean = work {
        if (selected !== choice.get() || phase.get() != Phase.OFFER || !attempted.compareAndSet(false, true)) return@work false
        val accepted = checkNotNull(offer.get())
        require(journal.claim(capture.session, accepted.permit, capture.window(accepted.time), ::live))
        requireLive()
        val authority = checkNotNull(capture.execution(accepted.permit, accepted.time))
        val read = ParcelFileDescriptor.dup(input.fileDescriptor)
        val owner = try { AssignedRouteDiagnosticOwner(authority, capture.engine, screen, read, capture::now) }
        catch (error: Exception) { read.close(); throw error }
        check(native.compareAndSet(null, owner))
        requireLive()
        require(owner.prepare()); requireLive()
        phase.set(Phase.RUNNING)
        accept(owner.start(owner.startToken))
        live()
    }
    fun poll(): Boolean = work {
        if (phase.get() != Phase.RUNNING) return@work false
        accept(checkNotNull(native.get()).status())
        live()
    }
    private fun accept(value: JSONObject) {
        requireLive()
        when (value.getString("state")) {
            "running", "ready" -> Unit
            "completed" -> {
                val full = checkNotNull(profile.get())
                val exact = RouteCheckPlans.diagnostic(value.getJSONObject("checkPlan"), full)
                val leaves = exact.getJSONArray("leaves")
                val checks = (0 until leaves.length()).map { index ->
                    val leaf = leaves.getJSONObject(index)
                    val outcome = SupportRouteDiagnosticCheckOutcome.valueOf(leaf.getString("outcome"))
                    val code = codes.getValue(leaf.getString("code"))
                    SupportRouteDiagnosticCheck(outcome, code)
                }
                val outcome = SupportRouteDiagnosticOutcome.valueOf(exact.getString("outcome"))
                val accepted = checkNotNull(offer.get())
                val submission = SupportRouteDiagnosticSubmission.prepare(accepted, outcome, checks, full.leafIDs().size,
                    capture.window(accepted.time))
                requireLive()
                preview.set(Preview(submission, outcome, checks)); phase.set(Phase.PREVIEW)
                native.getAndSet(null)?.close()
                requireLive()
            }
            else -> close()
        }
    }
    fun preview(): Preview? = if (worker() && live() && phase.get() in setOf(Phase.PREVIEW, Phase.UNCERTAIN)) preview.get() else null

    /** A separate explicit Send; only this same object can be manually retried after uncertainty. */
    fun submit(selected: Preview): Boolean = work {
        if (selected !== preview.get() || phase.get() !in setOf(Phase.PREVIEW, Phase.UNCERTAIN)) return@work false
        phase.set(Phase.SENDING)
        try {
            val accepted = exchange { transport.submit(selected.submission, it, ::guard) }
            requireLive()
            receipt.set(accepted); phase.set(Phase.STORED)
            requireLive()
            true
        } catch (error: AuthException) {
            if (error.reason == AuthFailure.TRANSPORT && live()) { phase.set(Phase.UNCERTAIN); false }
            else { close(); false }
        }
    }
    fun phase(): Phase {
        if (!worker() || !live()) { close(); return Phase.UNAVAILABLE }
        return phase.get()
    }
    fun receipt(): SupportRouteDiagnosticReceipt? = if (phase() == Phase.STORED) receipt.get() else null

    /** Revocation/readback fence only, safe on the resident caller thread.
     * This never performs transport, native work or durable storage access. */
    internal fun available(): Boolean = runCatching { live() }.getOrDefault(false)
    internal fun remainingMillis(): Long = runCatching {
        if (live()) maxOf(0L, displayDeadline.get() - capture.now()) else 0L
    }.getOrDefault(0L)

    override fun close() {
        closed.set(true)
        http.getAndSet(null)?.cancel()
        native.getAndSet(null)?.close()
        offer.set(null); choice.set(null); profile.set(null); preview.set(null); receipt.set(null); phase.set(Phase.UNAVAILABLE)
        displayDeadline.set(0L)
        main.removeCallbacks(expiry)
        if (linked) runCatching { screen.unlinkToDeath(death, 0) }
        runCatching { fence.close() }
    }
    override fun toString() = "AssignedRouteDiagnosticRequest([redacted])"
    companion object {
        private val sharedSlot = AssignedRouteDiagnosticSlot()
        private val codes = mapOf(
            "ok" to SupportRouteDiagnosticCode.OK, "dial_failed" to SupportRouteDiagnosticCode.DIAL_FAILED,
            "check_timeout" to SupportRouteDiagnosticCode.CHECK_TIMEOUT, "tls_failed" to SupportRouteDiagnosticCode.TLS_FAILED,
            "ssh_banner_mismatch" to SupportRouteDiagnosticCode.SSH_BANNER_MISMATCH, "request_failed" to SupportRouteDiagnosticCode.REQUEST_FAILED,
            "response_failed" to SupportRouteDiagnosticCode.RESPONSE_FAILED, "http_response_mismatch" to SupportRouteDiagnosticCode.HTTP_RESPONSE_MISMATCH,
            "exit_evidence_invalid" to SupportRouteDiagnosticCode.EXIT_EVIDENCE_INVALID, "exit_ip_mismatch" to SupportRouteDiagnosticCode.EXIT_IP_MISMATCH,
            "exit_country_mismatch" to SupportRouteDiagnosticCode.EXIT_COUNTRY_MISMATCH, "probe_unavailable" to SupportRouteDiagnosticCode.PROBE_UNAVAILABLE,
            "cancelled" to SupportRouteDiagnosticCode.CANCELLED, "unsupported" to SupportRouteDiagnosticCode.UNSUPPORTED,
            "outbound_unavailable" to SupportRouteDiagnosticCode.OUTBOUND_UNAVAILABLE, "not_checked" to SupportRouteDiagnosticCode.NOT_CHECKED,
        )
        private fun worker() = Looper.myLooper() != Looper.getMainLooper() && !Thread.currentThread().name.startsWith("Binder:") &&
            Binder.getCallingPid() == Process.myPid()
    }
}
