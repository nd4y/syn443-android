package io.syn443.android.vpn

import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import io.syn443.android.support.DiagnosticWindowSendFence
import io.syn443.recovery.RouteScope
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/** Captured existing runtime only. No binding, service start or ordinary route callback. */
internal class AssignedRouteDiagnosticEngine private constructor(
    val scope: RouteScope,
    private val current: () -> Boolean,
    private val effectCurrent: () -> Boolean,
    private val create: (AssignedRouteDiagnosticAuthority, IBinder, Long) -> IAssignedRouteCheck?,
) {
    constructor(scope: RouteScope, current: () -> Boolean, create: (IBinder, Long) -> IAssignedRouteCheck?) :
        this(scope, current, current, { _, owner, deadline -> create(owner, deadline) })

    /** Ready runtime identity only; does not renew an execution authority. */
    fun attached(): Boolean = current()
    fun current(authority: AssignedRouteDiagnosticAuthority, now: Long): Boolean =
        current() && authority.resolve(scope, now) && current()

    /** Worker-only durable intent fence, outside journal and lifecycle locks. */
    fun authorize(): Boolean = current() && effectCurrent() && current()
    fun prepare(authority: AssignedRouteDiagnosticAuthority, owner: IBinder, deadline: Long): IAssignedRouteCheck? =
        create(authority, owner, deadline)

    companion object {
        fun resident(scope: RouteScope, current: () -> Boolean, effectCurrent: () -> Boolean,
                     create: (AssignedRouteDiagnosticAuthority, IBinder, Long) -> IAssignedRouteCheck?) =
            AssignedRouteDiagnosticEngine(scope, current, effectCurrent, create)
    }
}

/** Private runtime seam, deliberately without a production caller. The token
 * separates prepare from explicit start; it is not evidence of a user gesture.
 * Future admission must bind the actual consent action to this exact token and
 * keep the only foreground pipe writer on the resumed screen. */
internal class AssignedRouteDiagnosticOwner(
    private val authority: AssignedRouteDiagnosticAuthority,
    private val engine: AssignedRouteDiagnosticEngine,
    private val owner: IBinder,
    input: ParcelFileDescriptor,
    private val clock: () -> Long = SystemClock::elapsedRealtime,
) : AutoCloseable {
    class StartToken internal constructor()
    val startToken = StartToken()
    private val fence = DiagnosticWindowSendFence(input)
    private val main = Handler(Looper.getMainLooper())
    private val closed = AtomicBoolean()
    private val prepared = AtomicBoolean()
    private val attempted = AtomicBoolean()
    private val operation = AtomicBoolean()
    private val handle = AtomicReference<IAssignedRouteCheck?>()
    private val request = AtomicReference<String?>()
    private val state = AtomicReference("pending")
    private val terminal = AtomicReference("cancelled")
    private val completed = AtomicReference<String?>()
    private val expiry = Runnable { close() }
    private val death = IBinder.DeathRecipient { close() }
    @Volatile private var linked = false

    private fun live(): Boolean = runCatching {
        !closed.get() && owner.isBinderAlive && engine.current(authority, clock()) &&
            authority.current(clock()) && fence.open()
    }.getOrDefault(false)

    private fun worker() = Looper.myLooper() != Looper.getMainLooper() &&
        !Thread.currentThread().name.startsWith("Binder:") && android.os.Binder.getCallingPid() == android.os.Process.myPid()

    /** Called on an admitted worker, never on main or while holding lifecycle
     * locks. Cancellation may run concurrently, including during create/read. */
    fun prepare(): Boolean {
        if (!worker()) return false
        if (!prepared.compareAndSet(false, true) || !operation.compareAndSet(false, true)) return false
        return try {
            require(live() && authority.claim(clock()))
            owner.linkToDeath(death, 0)
            linked = true
            fence.watch { close() }
            require(live() && main.postDelayed(expiry, authority.deadline - clock()))
            require(live() && engine.authorize() && live())
            val native = checkNotNull(engine.prepare(authority, owner, authority.deadline))
            check(handle.compareAndSet(null, native))
            if (!live()) { releaseHandle(); error("assigned_owner_unavailable") }
            require(engine.authorize() && live())
            val initial = project(native.status(), null)
            require(initial.getString("state") == "ready" && live())
            request.set(initial.getString("request"))
            state.set("ready")
            require(live())
            true
        } catch (_: Exception) {
            retire("unavailable")
            // A revocation can precede the delayed native publication or link.
            releaseHandle()
            if (linked) runCatching { owner.unlinkToDeath(death, 0) }
            main.removeCallbacks(expiry)
            runCatching { fence.close() }
            false
        } finally {
            operation.set(false)
        }
    }

    fun start(token: StartToken): JSONObject {
        if (token !== startToken || !worker()) return unavailable()
        if (!operation.compareAndSet(false, true)) return view()
        try {
            if (!live()) { close(); return view() }
            if (state.get() == "ready" && attempted.compareAndSet(false, true)) {
                require(live() && engine.authorize() && live())
                val value = checkNotNull(handle.get()).start()
                accept(value)
            }
        } catch (_: Exception) {
            retire("unavailable")
        } finally {
            operation.set(false)
        }
        return view()
    }

    fun status(): JSONObject {
        if (!worker()) return unavailable()
        if (!live()) { close(); return view() }
        if (completed.get() != null || !operation.compareAndSet(false, true)) return view()
        try {
            require(live() && engine.authorize() && live())
            handle.get()?.let { accept(it.status()) }
        } catch (_: Exception) {
            retire("unavailable")
        } finally {
            operation.set(false)
        }
        return view()
    }

    private fun project(raw: String, expected: String?) = AssignedRouteHostProjection.decode(raw, expected,
        authority.permit.route.profileId, authority.permit.route.profileRevision, authority.created, clock())

    private fun accept(raw: String) {
        val value = project(raw, checkNotNull(request.get()))
        if (!live()) { close(); return }
        when (val next = value.getString("state")) {
            "completed" -> {
                completed.set(value.toString())
                state.set(next)
                releaseHandle()
                if (!live()) close()
            }
            "cancelled", "unavailable" -> retire(next)
            else -> state.set(next)
        }
    }

    /** A fresh owned projection; never an ordinary health update or remote result. */
    private fun view(): JSONObject {
        if (closed.get()) return JSONObject().put("state", terminal.get())
        val value = completed.get()?.let(::JSONObject) ?: JSONObject().put("state", state.get())
        if (!live()) { close(); return JSONObject().put("state", terminal.get()) }
        return value
    }

    private fun releaseHandle() { runCatching { handle.getAndSet(null)?.cancel() } }
    override fun close() = retire("cancelled")
    private fun retire(value: String) {
        completed.set(null)
        if (!closed.compareAndSet(false, true)) return
        terminal.set(value)
        releaseHandle()
        main.removeCallbacks(expiry)
        if (linked) runCatching { owner.unlinkToDeath(death, 0) }
        runCatching { fence.close() }
    }

    override fun toString() = "AssignedRouteDiagnosticOwner([redacted])"
    private fun unavailable() = JSONObject().put("state", "unavailable")
}
