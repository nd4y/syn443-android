package io.syn443.android.support

import android.content.Context
import android.os.Binder
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.Process
import android.os.SystemClock
import android.provider.Settings
import io.syn443.identity.TrustedTime
import io.syn443.identity.SupportArchiveUploadWire
import io.syn443.identity.SupportArchiveUploadReceipt
import io.syn443.policy.Policy
import io.syn443.policy.VerifiedSupportArchivePermit
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.Executor
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/** Immutable private coordinates, never a credential or an endpoint. The caller
 * must capture the actual session and route and supply a current-owner predicate. */
internal data class SupportArchiveScope(
    val loginGeneration: Long, val sessionGeneration: Long, val intentGeneration: Long,
    val networkEpoch: Long, val desiredOn: Boolean, val routeStamp: String,
    val boot: Int, val device: String, val thumbprint: String, val sessionUntilMs: Long,
) {
    override fun toString() = "SupportArchiveScope([redacted])"
}

/** Private capture/preview/confirmation and one exact send bridge. The caller
 * supplies enrolled transport and first-choice admission; no UI or IPC here. */
internal class SupportArchiveForeground private constructor(
    private val executor: Executor,
    private val capture: () -> DiagnosticArchive.Result,
    private val clock: () -> Clock,
    private val shutdown: () -> Unit,
) : AutoCloseable {
    internal data class Clock(val boot: Int, val elapsed: Long)
    enum class State { OFFER, PREPARING, PREVIEW, CONFIRMING, CONFIRMED, SENDING, STORED, DELIVERY_UNKNOWN, UNAVAILABLE }
    private val active = AtomicReference<Request?>()
    private val collecting = AtomicBoolean()
    private val closed = AtomicBoolean()
    private val main = Handler(Looper.getMainLooper())

    /** An explicit preparation choice. Merely receiving it never invokes capture. */
    class Choice internal constructor(private val controller: SupportArchiveForeground) : AutoCloseable {
        fun state(): State = controller.state(this)
        fun prepare(): Boolean = controller.prepare(this)
        fun preview(): Preview? = controller.preview(this)
        override fun close() = controller.cancel(this)
        override fun toString() = "SupportArchiveChoice([redacted])"
    }

    /** Exact retained preview identity. Copies already returned to a caller
     * cannot be revoked; later reads and confirmation are always owner-checked. */
    class Preview internal constructor(private val controller: SupportArchiveForeground, internal val choice: Choice) {
        fun manifestBytes(): ByteArray = controller.manifest(this)
        fun archiveBytes(): Int = controller.archiveSize(this)
        fun confirm(): Boolean = controller.confirm(this)
        override fun toString() = "SupportArchiveForegroundPreview([redacted])"
    }

    private inner class Request(
        val permit: VerifiedSupportArchivePermit, val scope: SupportArchiveScope,
        val time: TrustedTime, val created: Long, val deadline: Long,
        val owner: IBinder, input: ParcelFileDescriptor,
        val onRevoked: () -> Unit,
        val canCurrent: (SupportArchiveScope) -> Boolean,
    ) {
        val choice = Choice(this@SupportArchiveForeground)
        val fence = DiagnosticWindowSendFence(input)
        val invalid = AtomicBoolean()
        val phase = AtomicReference(State.OFFER)
        val clockLock = Any()
        var last = created
        val bytes = AtomicReference<SupportArchivePreview?>()
        val review = AtomicReference<Preview?>()
        val confirmation = AtomicReference<SupportArchivePreview.Confirmation?>()
        val frame = AtomicReference<SupportArchiveUploadWire?>()
        val expiry = Runnable { retire(this) }
        val death = IBinder.DeathRecipient { retire(this) }
        @Volatile var linked = false

        fun attach() {
            require(current(this))
            owner.linkToDeath(death, 0)
            linked = true
            fence.watch { retire(this) }
            require(current(this) && main.postDelayed(expiry, deadline - clock().elapsed))
            require(current(this))
        }

        fun close() {
            val first = invalid.compareAndSet(false, true)
            phase.set(State.UNAVAILABLE)
            if (first) runCatching(onRevoked)
            clearBytes()
            if (first) {
                main.removeCallbacks(expiry)
                if (linked) runCatching { owner.unlinkToDeath(death, 0) }
                runCatching { fence.close() }
            }
        }

        fun clearBytes() {
            // Also clear a publication which raced an earlier revocation.
            try { frame.getAndSet(null)?.close() } finally {
                try { confirmation.getAndSet(null)?.close() } finally {
                    bytes.getAndSet(null)?.close()
                    review.set(null)
                }
            }
        }
    }

    /** Worker-only local admission. canCurrent must be a bounded read-only
     * predicate, never an instruction to recover, refresh or change a route. */
    fun offer(permit: VerifiedSupportArchivePermit, scope: SupportArchiveScope, time: TrustedTime,
              owner: IBinder, input: ParcelFileDescriptor,
              onRevoked: () -> Unit = {},
              canCurrent: (SupportArchiveScope) -> Boolean): Choice? {
        var request: Request? = null
        try {
            require(worker() && !closed.get())
            val owned = scope.copy()
            val now = clock()
            require(now.boot == owned.boot && owned.boot >= 0 && now.elapsed in 0L..Long.MAX_VALUE - OWNER_MS)
            require(listOf(owned.loginGeneration, owned.sessionGeneration, owned.intentGeneration, owned.networkEpoch)
                .all { it in 0..9_007_199_254_740_991L })
            require(owned.sessionUntilMs in 1..9_007_199_254_740_991L)
            require(owned.routeStamp.length == 43 && Policy.decode64(owned.routeStamp).size == 32)
            require(permit.matchesSession(owned.device, owned.thumbprint) && canCurrent(owned))
            fun fits(at: Long) = time.window(owned.boot, at).let {
                permit.current(it.lowerMs, it.upperMs) && it.upperMs < owned.sessionUntilMs
            }
            require(fits(now.elapsed))
            var low = now.elapsed
            var high = now.elapsed + OWNER_MS
            while (low < high) {
                val middle = low + (high - low + 1) / 2
                if (runCatching { fits(middle) }.getOrDefault(false)) low = middle else high = middle - 1
            }
            require(low > now.elapsed)
            request = Request(permit, owned, time, now.elapsed, low, owner, input, onRevoked, canCurrent)
            active.getAndSet(request)?.close()
            require(!closed.get())
            request.attach()
            return request.choice
        } catch (_: Exception) {
            request?.let {
                retire(it)
                // Death may have preceded the completed link/watch registration.
                if (it.linked) runCatching { it.owner.unlinkToDeath(it.death, 0) }
                main.removeCallbacks(it.expiry)
                runCatching { it.fence.close() }
            } ?: runCatching { input.close() }
            return null
        }
    }

    private fun current(request: Request): Boolean = runCatching {
        if (closed.get() || active.get() !== request || request.invalid.get() || !request.owner.isBinderAlive) return@runCatching false
        fun observe(): Boolean = synchronized(request.clockLock) {
            val now = clock()
            if (now.boot != request.scope.boot || now.elapsed !in request.created until request.deadline || now.elapsed < request.last)
                return@synchronized false
            request.last = now.elapsed
            val window = request.time.window(now.boot, now.elapsed)
            request.permit.current(window.lowerMs, window.upperMs) && window.upperMs < request.scope.sessionUntilMs
        }
        observe() && request.canCurrent(request.scope) && observe() && active.get() === request &&
            !request.invalid.get() && request.owner.isBinderAlive && request.fence.open()
    }.getOrDefault(false)

    private fun find(choice: Choice): Request? {
        val request = active.get()?.takeIf { it.choice === choice } ?: return null
        if (!current(request)) { retire(request); return null }
        return request
    }

    private fun prepare(choice: Choice): Boolean {
        if (!worker()) return false
        val request = find(choice) ?: return false
        if (!collecting.compareAndSet(false, true)) return false
        if (!request.phase.compareAndSet(State.OFFER, State.PREPARING)) { collecting.set(false); return false }
        try {
            executor.execute { collect(request) }
            return true
        } catch (_: Exception) {
            // execute rejected: there is no accepted worker whose finally owns the slot.
            collecting.set(false)
            retire(request)
            return false
        }
    }

    private fun collect(request: Request) {
        var result: DiagnosticArchive.Result? = null
        var preview: SupportArchivePreview? = null
        try {
            require(worker() && current(request) && request.phase.get() == State.PREPARING)
            result = capture()
            require(current(request))
            val now = clock()
            val window = request.time.window(now.boot, now.elapsed)
            preview = SupportArchivePreview.prepare(request.permit, result, request.scope.device,
                request.scope.thumbprint, window.lowerMs, window.upperMs)
            result = null // prepare consumed and closed the emitted result.
            require(current(request))
            request.bytes.set(preview)
            preview = null
            request.review.set(Preview(this, request.choice))
            require(request.phase.compareAndSet(State.PREPARING, State.PREVIEW) && current(request))
        } catch (_: Exception) {
            retire(request)
        } finally {
            try { result?.close() } finally {
                try { preview?.close() } finally {
                    // No cancel, replacement, timeout or rejected late result releases
                    // this slot until the actual accepted collector has exited.
                    collecting.set(false)
                }
            }
        }
    }

    private fun state(choice: Choice): State = if (worker()) find(choice)?.phase?.get() ?: State.UNAVAILABLE else State.UNAVAILABLE

    private fun preview(choice: Choice): Preview? {
        if (!worker()) return null
        val request = find(choice) ?: return null
        val value = request.review.get()?.takeIf { request.phase.get() in setOf(State.PREVIEW, State.CONFIRMED) } ?: return null
        if (!current(request)) { retire(request); return null }
        return value
    }

    private fun reviewed(value: Preview): Request {
        require(worker())
        val request = checkNotNull(find(value.choice))
        check(request.review.get() === value && request.phase.get() in setOf(State.PREVIEW, State.CONFIRMED))
        return request
    }

    private fun manifest(value: Preview): ByteArray {
        val request = reviewed(value)
        val copy = checkNotNull(request.bytes.get()).manifestBytes()
        if (!current(request)) { copy.fill(0); retire(request); error(UNAVAILABLE) }
        return copy
    }

    private fun archiveSize(value: Preview): Int {
        val request = reviewed(value)
        val size = checkNotNull(request.bytes.get()).archiveBytes()
        if (!current(request)) { retire(request); error(UNAVAILABLE) }
        return size
    }

    private fun confirm(value: Preview): Boolean {
        if (!worker()) return false
        val request = find(value.choice) ?: return false
        if (request.review.get() !== value || !request.phase.compareAndSet(State.PREVIEW, State.CONFIRMING)) return false
        var confirmed: SupportArchivePreview.Confirmation? = null
        try {
            require(current(request))
            val now = clock()
            val window = request.time.window(now.boot, now.elapsed)
            confirmed = checkNotNull(request.bytes.get()).confirm(request.scope.device, request.scope.thumbprint,
                window.lowerMs, window.upperMs)
            require(current(request))
            request.confirmation.set(confirmed)
            confirmed = null
            require(request.phase.compareAndSet(State.CONFIRMING, State.CONFIRMED) && current(request))
            return true
        } catch (_: Exception) {
            retire(request)
            return false
        } finally { confirmed?.close() }
    }

    /** Separate explicit Send, with no raw output accessor. The caller executes
     * the enrolled sender on its existing bounded identity worker and supplies
     * the original offer/session and dispatch fences. No recapture or app retry. */
    fun sendConfirmed(value: Preview, sender: (SupportArchiveUploadWire) -> SupportArchiveUploadReceipt): SupportArchiveUploadReceipt? {
        if (!worker()) return null
        val request = find(value.choice) ?: return null
        if (request.review.get() !== value || !request.phase.compareAndSet(State.CONFIRMED, State.SENDING)) return null
        var frame: SupportArchiveUploadWire? = null
        try {
            require(current(request))
            val confirmed = checkNotNull(request.confirmation.get())
            var body: ByteArray? = null
            var manifest: ByteArray? = null
            var archive: ByteArray? = null
            try {
                body = confirmed.body(); manifest = confirmed.manifestBytes(); archive = confirmed.archiveBytes()
                require(current(request))
                frame = SupportArchiveUploadWire.prepare(body, manifest, archive, request.permit.issuedAtMs, request.permit.expiresAtMs)
            } finally {
                try { body?.fill(0) } finally { try { manifest?.fill(0) } finally { archive?.fill(0) } }
            }
            val owned = checkNotNull(frame)
            request.frame.set(owned)
            require(current(request))
            val receipt = sender(owned)
            require(receipt.commandId == request.permit.commandId && receipt.requestHash == request.permit.requestHash &&
                receipt.uploadHash == owned.uploadHash)
            require(current(request) && request.phase.compareAndSet(State.SENDING, State.STORED))
            require(current(request))
            return receipt
        } catch (_: Exception) {
            if (current(request)) request.phase.set(State.DELIVERY_UNKNOWN) else retire(request)
            return null
        } finally {
            try { frame?.close() } finally { request.clearBytes() }
        }
    }

    private fun cancel(choice: Choice) { active.get()?.takeIf { it.choice === choice }?.let(::retire) }
    private fun retire(request: Request) { active.compareAndSet(request, null); request.close() }
    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        active.getAndSet(null)?.close()
        shutdown() // Graceful shutdown keeps every accepted worker's finally reachable.
    }

    override fun toString() = "SupportArchiveForeground([redacted])"

    companion object {
        private const val OWNER_MS = 120_000L
        private const val UNAVAILABLE = "support_archive_foreground_unavailable"
        private fun worker() = Looper.myLooper() != Looper.getMainLooper() &&
            !Thread.currentThread().name.startsWith("Binder:") && Binder.getCallingPid() == Process.myPid()

        /** No capture runs until the exact offered choice explicitly prepares. */
        fun create(context: Context): SupportArchiveForeground {
            val app = context.applicationContext
            val pool = ThreadPoolExecutor(1, 1, 0, TimeUnit.MILLISECONDS, ArrayBlockingQueue(1),
                { job -> Thread(job, "support-archive-capture") }, ThreadPoolExecutor.AbortPolicy())
            return SupportArchiveForeground(pool, { SupportBundleSources.remoteArchive(app) }, {
                Clock(Settings.Global.getInt(app.contentResolver, Settings.Global.BOOT_COUNT, -1), SystemClock.elapsedRealtime())
            }, { pool.shutdown() })
        }

        internal fun testing(executor: Executor, clock: () -> Clock, capture: () -> DiagnosticArchive.Result) =
            SupportArchiveForeground(executor, capture, clock, {})
    }
}
