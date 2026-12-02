package io.syn443.android.vpn

import android.os.Binder
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.Process
import android.os.SystemClock
import io.syn443.android.support.DiagnosticWindowSendFence
import io.syn443.identity.LocalTrialContext
import io.syn443.identity.LocalTrialPlan
import io.syn443.policy.RouteCheckProfile
import io.syn443.policy.Verified
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/** One existing baseline profile, never candidate readiness or trial execution.
 * Only the private ready-runtime capture below supplies the production factory.
 * No caller is installed; foreground/current-authority collection remains open. */
internal class LocalTrialBaselineProbe private constructor(
    private val plan: LocalTrialPlan,
    private val baseline: Verified,
    private val initial: LocalTrialContext,
    private val profile: RouteCheckProfile,
    private val outbound: String,
    private val owner: IBinder,
    input: ParcelFileDescriptor,
    private val context: () -> LocalTrialContext?,
    private val runtimeCurrent: () -> Boolean,
    private val create: (IBinder, String, String, Long, Long) -> IAssignedRouteCheck?,
    private val clock: () -> Long,
    private val created: Long,
    private val deadline: Long,
) : AutoCloseable {
    enum class State { PENDING, READY, RUNNING, COMPLETED, CANCELLED, UNAVAILABLE }
    enum class BaselineOutcome { PASSED, FAILED, UNKNOWN }
    data class View(val state: State, val baselineOutcome: BaselineOutcome? = null)
    class StartToken internal constructor()
    val startToken = StartToken()
    private val fence = DiagnosticWindowSendFence(input)
    private val main = Handler(Looper.getMainLooper())
    private val closed = AtomicBoolean()
    private val prepared = AtomicBoolean()
    private val attempted = AtomicBoolean()
    private val operation = AtomicBoolean()
    private val native = AtomicReference<IAssignedRouteCheck?>()
    private val request = AtomicReference<String?>()
    private val view = AtomicReference(View(State.PENDING))
    private val terminal = AtomicReference(State.CANCELLED)
    private val death = IBinder.DeathRecipient { close() }
    private val expiry = Runnable { close() }
    @Volatile private var linked = false

    private fun live(start: Boolean = false): Boolean = runCatching {
        val now = clock()
        if (closed.get() || now !in created until deadline || !owner.isBinderAlive || !fence.open() || !runtimeCurrent()) return false
        val c = context() ?: return false
        if (c.elapsed > now || now - c.elapsed > 2_000 || c.boot != initial.boot || c.baseline !== initial.baseline ||
            c.readiness.engine !== initial.readiness.engine || c.readiness.physical !== initial.readiness.physical ||
            c.readiness.screen !== initial.readiness.screen) return false
        if (!(if (start) plan.canStart(c) else plan.current(c))) return false
        val active = c.baseline.authorized(c.login, c.assignment, c.boot, now)
        active.envelope == baseline.envelope && active.engineConfig == baseline.engineConfig && runtimeCurrent() &&
            !closed.get() && owner.isBinderAlive && fence.open() && clock() in created until deadline
    }.getOrDefault(false)

    /** Preparation does not start a probe or spend a replacement slot. */
    fun prepare(): Boolean {
        if (!worker() || !prepared.compareAndSet(false, true) || !operation.compareAndSet(false, true)) return false
        return try {
            require(live(start = true))
            owner.linkToDeath(death, 0); linked = true
            fence.watch { close() }
            require(live() && main.postDelayed(expiry, deadline - clock()))
            val handle = checkNotNull(create(owner, outbound, profile.id, profile.revision, deadline))
            check(native.compareAndSet(null, handle))
            require(live())
            val ready = decode(handle.status(), null)
            require(ready.getString("state") == "ready" && live())
            request.set(ready.getString("request"))
            view.set(View(State.READY))
            require(live())
            true
        } catch (_: Exception) {
            retire(State.UNAVAILABLE)
            // Close may have won while create/linkToDeath were still pending.
            release()
            if (linked) runCatching { owner.unlinkToDeath(death, 0) }
            main.removeCallbacks(expiry)
            false
        } finally { operation.set(false) }
    }

    fun start(token: StartToken): View {
        if (token !== startToken || !worker()) return View(State.UNAVAILABLE)
        if (!operation.compareAndSet(false, true)) return snapshot()
        try {
            if (!live(start = true)) { close(); return snapshot() }
            if (view.get().state == State.READY && attempted.compareAndSet(false, true)) {
                require(live(start = true))
                accept(checkNotNull(native.get()).start())
            }
        } catch (_: Exception) { retire(State.UNAVAILABLE) }
        finally { operation.set(false) }
        return snapshot()
    }

    /** Reads only an already prepared request. No implicit prepare/start/retry. */
    fun status(): View {
        if (!worker()) return View(State.UNAVAILABLE)
        if (!live()) { close(); return snapshot() }
        if (view.get().state == State.COMPLETED || !operation.compareAndSet(false, true)) return snapshot()
        try { native.get()?.let { accept(it.status()) } }
        catch (_: Exception) { retire(State.UNAVAILABLE) }
        finally { operation.set(false) }
        return snapshot()
    }

    private fun decode(raw: String, expected: String?) = AssignedRouteHostProjection.decode(
        raw, expected, profile.id, profile.revision, created, clock())

    private fun accept(raw: String) {
        val value = decode(raw, checkNotNull(request.get()))
        if (!live()) { close(); return }
        when (value.getString("state")) {
            "completed" -> {
                require(attempted.get())
                val report = RouteCheckPlans.diagnostic(value.getJSONObject("checkPlan"), profile)
                val outcome = when (report.getString("outcome")) {
                    "TRUE" -> BaselineOutcome.PASSED
                    "FALSE" -> BaselineOutcome.FAILED
                    else -> BaselineOutcome.UNKNOWN
                }
                view.set(View(State.COMPLETED, outcome)); release()
            }
            "ready" -> { require(!attempted.get()); view.set(View(State.READY)) }
            "running" -> { require(attempted.get()); view.set(View(State.RUNNING)) }
            "cancelled" -> close()
            else -> retire(State.UNAVAILABLE)
        }
        if (!live()) close()
    }

    private fun snapshot(): View {
        if (!closed.get() && !live()) close()
        return if (closed.get()) View(terminal.get()) else view.get()
    }
    private fun release() { runCatching { native.getAndSet(null)?.cancel() } }
    private fun retire(state: State) {
        if (!closed.compareAndSet(false, true)) return
        terminal.set(state)
        view.set(View(state)); release()
        main.removeCallbacks(expiry)
        if (linked) runCatching { owner.unlinkToDeath(death, 0) }
        runCatching { fence.close() }
    }
    override fun close() = retire(State.CANCELLED)

    companion object {
        private fun worker() = Looper.myLooper() != Looper.getMainLooper() &&
            !Thread.currentThread().name.startsWith("Binder:") && Binder.getCallingPid() == Process.myPid()

        /** Consumes input even when denied. The selected name is a selector in
         * the exact signed baseline, never a caller-supplied endpoint/profile. */
        fun capture(plan: LocalTrialPlan, initial: LocalTrialContext, baseline: Verified, profileId: String,
                    owner: IBinder, input: ParcelFileDescriptor, context: () -> LocalTrialContext?,
                    runtimeCurrent: () -> Boolean,
                    create: (IBinder, String, String, Long, Long) -> IAssignedRouteCheck?,
                    clock: () -> Long = SystemClock::elapsedRealtime): LocalTrialBaselineProbe? = try {
            require(worker() && plan.canStart(initial) && runtimeCurrent())
            val now = clock()
            require(initial.elapsed <= now && now - initial.elapsed <= 2_000 &&
                initial.baseline.authorized(initial.login, initial.assignment, initial.boot, now) == baseline)
            EngineConfig.validateAssigned(baseline.engineConfig)
            val config = JSONObject(baseline.engineConfig)
            require(!config.has("route_failover"))
            val nodes = config.getJSONArray("outbounds")
            require((0 until nodes.length()).none { nodes.getJSONObject(it).getString("type") in setOf("selector", "syn443-adaptive", "netbird") })
            RouteCheckPlans.requireConcrete(config)
            val rows = config.getJSONArray("route_checks")
            val selected = (0 until rows.length()).map { rows.getJSONObject(it) }.mapNotNull { row ->
                RouteCheckPlans.profile(row)?.takeIf { it.id == profileId }?.let { row to it }
            }.single()
            val (row, profile) = selected
            require(row.getBoolean("required"))
            val outbound = row.getString("outbound")
            require(AssignedRouteHostOwner.validReference(outbound, 1))
            require(now in 0L..Long.MAX_VALUE - 30_000)
            val deadline = minOf(now + 30_000, plan.trialDeadlineElapsed, initial.baseline.deadlineElapsed)
            require(deadline - now >= profile.deadlineMs)
            LocalTrialBaselineProbe(plan, baseline, initial, profile, outbound, owner, input,
                context, runtimeCurrent, create, clock, now, deadline)
        } catch (_: Exception) { runCatching { input.close() }; null }
    }
}
