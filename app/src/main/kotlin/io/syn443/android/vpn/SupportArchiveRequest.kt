package io.syn443.android.vpn

import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.ParcelFileDescriptor
import io.syn443.android.support.DiagnosticWindowSendFence
import io.syn443.android.support.SupportArchiveForeground
import io.syn443.android.support.SupportArchiveScope
import io.syn443.identity.IdentityScope
import io.syn443.identity.LoginIntent
import io.syn443.identity.LoginPayload
import io.syn443.identity.SupportArchiveOffer
import io.syn443.identity.SupportArchiveUploadReceipt
import io.syn443.identity.SupportArchiveUploadWire
import io.syn443.policy.VerifiedSupportArchivePermit
import io.syn443.policy.Policy
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/** Bounded session-local first choices. Closed/uncertain choices remain tombstones;
 * an unexpired entry is never evicted to make a repeated command admissible. */
internal class SupportArchiveFirstChoices {
    private data class Session(val login: Long, val session: Long, val reauth: Long)
    private data class First(val request: String, val permit: String, val expires: Long)
    private var session: Session? = null
    private val remembered = linkedMapOf<String, First>()

    @Synchronized fun remember(login: LoginIntent, permit: VerifiedSupportArchivePermit): Boolean {
        val current = Session(login.generation, login.sessionGeneration, login.reauthRevision)
        if (session != current) { remembered.clear(); session = current }
        // Permit expiry can precede command expiry. Never forget its first
        // choice while this exact session could receive a replacement permit.
        if (permit.commandId in remembered || remembered.size >= 16) return false
        remembered[permit.commandId] = First(permit.requestHash, permit.permitHash, permit.expiresAtMs)
        return true
    }
}

/** Exact worker-captured enrolled owner. No UI/IPC entry, account refresh, route
 * recapture or raw output. Network work is supplied only by LoginController's
 * existing bounded worker and fixed archive-only protocol seam. */
internal class SupportArchiveRequest(
    val id: String,
    val login: LoginIntent,
    val data: LoginPayload,
    val scope: SupportArchiveScope,
    val physical: PhysicalIdentityRoute,
    private val owner: IBinder,
    private val input: ParcelFileDescriptor,
    private val fence: DiagnosticWindowSendFence,
    private val capture: SupportArchiveForeground,
    private val clock: () -> SupportArchiveForeground.Clock,
    private val canCurrent: (SupportArchiveScope) -> Boolean,
    private val remember: (VerifiedSupportArchivePermit) -> Boolean,
    private val schedule: (() -> Unit) -> Boolean,
    private val upload: (SupportArchiveRequest, SupportArchiveOffer, SupportArchiveUploadWire) -> SupportArchiveUploadReceipt,
    private val retired: (SupportArchiveRequest) -> Unit,
) : AutoCloseable {
    private val created = clock().elapsed
    private val clockLock = Any()
    private var last = created
    private val readUntil = Math.addExact(created, 45_000)
    private val retainUntil = Math.addExact(created, 120_000)
    private val main = Handler(Looper.getMainLooper())
    private val invalid = AtomicBoolean()
    private val transport = AtomicReference<IdentityScope?>()
    private val offer = AtomicReference<SupportArchiveOffer?>()
    private val choice = AtomicReference<SupportArchiveForeground.Choice?>()
    private val state = AtomicReference("pending")
    private val receipt = AtomicReference<SupportArchiveUploadReceipt?>()
    private val expiry = Runnable { close() }
    private val death = IBinder.DeathRecipient { close() }
    @Volatile private var linked = false

    fun attach() {
        require(id.matches(Regex("[0-9a-f]{32}")) && current())
        owner.linkToDeath(death, 0); linked = true
        fence.watch { close() }
        require(current() && main.postDelayed(expiry, readUntil - clock().elapsed))
        require(current())
    }

    fun current(): Boolean = runCatching {
        if (Looper.myLooper() == Looper.getMainLooper() || Thread.currentThread().name.startsWith("Binder:") ||
            android.os.Binder.getCallingPid() != android.os.Process.myPid()) return@runCatching false
        fun time(): Boolean = synchronized(clockLock) {
            val now = clock()
            if (now.boot != scope.boot || now.elapsed !in created until retainUntil || now.elapsed < last ||
                offer.get() == null && now.elapsed >= readUntil) return@synchronized false
            last = now.elapsed
            val window = (offer.get()?.time ?: checkNotNull(data.session).time).window(now.boot, now.elapsed)
            window.upperMs < scope.sessionUntilMs &&
                (offer.get()?.permit?.current(window.lowerMs, window.upperMs) != false)
        }
        !invalid.get() && owner.isBinderAlive && time() && canCurrent(scope) && time() &&
            !invalid.get() && owner.isBinderAlive && fence.open()
    }.getOrDefault(false)

    fun requireCurrent() { if (!current()) { close(); error("support_archive_owner_unavailable") } }

    fun registerTransport(value: IdentityScope) {
        check(transport.compareAndSet(null, value))
        if (!current()) { value.cancel(); error("support_archive_owner_unavailable") }
    }
    fun releaseTransport(value: IdentityScope) { transport.compareAndSet(value, null) }

    fun accept(value: SupportArchiveOffer?) {
        requireCurrent()
        check(state.get() == "pending" && offer.get() == null)
        if (value == null) { state.set("no_offer"); return }
        require(value.permit.matchesSession(scope.device, scope.thumbprint))
        val now = clock()
        val window = value.time.window(now.boot, now.elapsed)
        require(value.permit.current(window.lowerMs, window.upperMs) && remember(value.permit))
        check(offer.compareAndSet(null, value))
        requireCurrent()
        // Separate read descriptors observe the same sole UI writer. The
        // pending/network owner and capture owner never replace each other's watcher.
        val read = ParcelFileDescriptor.dup(input.fileDescriptor)
        val prepared = capture.offer(value.permit, scope, value.time, owner, read, onRevoked = { close() }) {
            it == scope && current()
        } ?: error("support_archive_owner_unavailable")
        choice.set(prepared)
        if (!current()) { prepared.close(); close(); error("support_archive_owner_unavailable") }
        state.set("offer")
        main.removeCallbacks(expiry)
        require(main.postDelayed(expiry, retainUntil - clock().elapsed) && current())
    }

    fun prepare(): Boolean {
        if (!current()) { close(); return false }
        return choice.get()?.prepare() == true
    }
    fun preview(): SupportArchiveForeground.Preview? {
        if (!current()) { close(); return null }
        return choice.get()?.preview()
    }
    fun confirm(value: SupportArchiveForeground.Preview): Boolean = preview() === value && value.confirm()

    /** Reserves no second capture or confirmation. The existing identity worker
     * owns actual Send; a failed/late response never becomes a stored receipt. */
    fun send(value: SupportArchiveForeground.Preview): Boolean {
        if (!current()) { close(); return false }
        if (preview() !== value || choice.get()?.state() != SupportArchiveForeground.State.CONFIRMED) return false
        return schedule {
            try {
                requireCurrent()
                val exact = checkNotNull(offer.get())
                val accepted = capture.sendConfirmed(value) { frame ->
                    requireCurrent()
                    upload(this, exact, frame).also { requireCurrent() }
                }
                if (accepted != null && current()) {
                    receipt.set(accepted)
                    if (!current()) close()
                }
            } catch (_: Exception) { close() }
        }
    }

    fun view(): JSONObject {
        if (!current()) { close(); return JSONObject().put("state", "unavailable") }
        val phase = choice.get()?.state()?.name?.lowercase(java.util.Locale.ROOT) ?: state.get()
        val accepted = receipt.get()
        // The capture bridge can finish immediately before this owner publishes
        // its correlated receipt. Do not turn that small handoff into a terminal state.
        val value = JSONObject().put("state", if (phase == "stored" && accepted == null) "sending" else phase)
        accepted?.takeIf { phase == "stored" }?.let { value.put("acceptedAtMs", it.acceptedAtMs) }
        if (!current()) { close(); return JSONObject().put("state", "unavailable") }
        return value
    }

    /** Only closed approval metadata and the original approved manifest cross
     * the app's private UI boundary. Never ZIP, confirmation or signed inputs. */
    fun uiView(): JSONObject {
        val value = view().put("schemaVersion", 1)
        if (value.optString("state") !in setOf("offer", "preview", "confirmed")) return value
        val exact = checkNotNull(offer.get())
        requireCurrent()
        val now = clock()
        var low = now.elapsed
        var high = retainUntil - 1
        while (low < high) {
            val middle = low + (high - low + 1) / 2
            val fits = runCatching {
                val time = exact.time.window(now.boot, middle)
                exact.permit.current(time.lowerMs, time.upperMs) && time.upperMs < scope.sessionUntilMs
            }.getOrDefault(false)
            if (fits) low = middle else high = middle - 1
        }
        require(low > now.elapsed)
        value.put("recipient", "control_plane").put("expiresAtMs", exact.permit.expiresAtMs)
            .put("remainingMs", low - now.elapsed)
        if (value.getString("state") in setOf("preview", "confirmed")) {
            val reviewed = checkNotNull(preview())
            val manifest = reviewed.manifestBytes()
            try { value.put("manifest", JSONObject(Policy.utf8(manifest))).put("archiveBytes", reviewed.archiveBytes()) }
            finally { manifest.fill(0) }
        }
        requireCurrent()
        return value
    }

    override fun close() {
        val first = invalid.compareAndSet(false, true)
        transport.getAndSet(null)?.cancel()
        choice.getAndSet(null)?.close()
        receipt.set(null); offer.set(null); state.set("unavailable")
        if (first) {
            main.removeCallbacks(expiry)
            if (linked) runCatching { owner.unlinkToDeath(death, 0) }
            runCatching { fence.close() }
            retired(this)
        }
    }

    /** Clean up a link/watch which completed after a simultaneous revocation. */
    fun finishFailedAttach() {
        close()
        main.removeCallbacks(expiry)
        if (linked) runCatching { owner.unlinkToDeath(death, 0) }
        runCatching { fence.close() }
    }

    override fun toString() = "SupportArchiveRequest([redacted])"
}
