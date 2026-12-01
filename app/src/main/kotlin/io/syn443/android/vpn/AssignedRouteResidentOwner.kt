package io.syn443.android.vpn

import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import io.syn443.android.support.DiagnosticWindowSendFence
import io.syn443.identity.SupportRouteDiagnosticOutcome
import io.syn443.identity.SupportRouteDiagnosticCheck
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/** Controller-resident private capability. Its actions only enqueue on the
 * existing login worker; neither attachment nor status performs an effect. */
internal class AssignedRouteResidentOwner(
    private val owner: IBinder,
    private val input: ParcelFileDescriptor,
    current: () -> Boolean,
    private val enqueue: (() -> Unit) -> Boolean,
    private val prepare: (ParcelFileDescriptor) -> Prepared,
    private val retired: (AssignedRouteResidentOwner) -> Unit,
    private val clock: () -> Long = SystemClock::elapsedRealtime,
) : AutoCloseable {
    class Prepared(val request: AssignedRouteDiagnosticRequest, val current: () -> Boolean,
                   val authorize: () -> Unit)
    class View(val phase: AssignedRouteDiagnosticRequest.Phase,
               val outcome: SupportRouteDiagnosticOutcome? = null, val checks: Int = 0, val remainingMs: Long = 0,
               observations: List<SupportRouteDiagnosticCheck> = emptyList()) {
        private val owned = observations.toList()
        fun observations(): List<SupportRouteDiagnosticCheck> = owned.toList()
        override fun toString() = "AssignedRouteResidentView([redacted])"
    }
    private val closed = AtomicBoolean()
    private val busy = AtomicBoolean()
    private val checked = AtomicBoolean()
    private val binding = AtomicReference<Prepared?>()
    private val hot = AtomicReference(current)
    private val choice = AtomicReference<AssignedRouteDiagnosticRequest.RunChoice?>()
    private val preview = AtomicReference<AssignedRouteDiagnosticRequest.Preview?>()
    private val state = AtomicReference(View(AssignedRouteDiagnosticRequest.Phase.PENDING))
    private val created = clock()
    private val deadline = Math.addExact(created, 900_000)
    private val fence = DiagnosticWindowSendFence(input)
    private val main = Handler(Looper.getMainLooper())
    private val expiry = Runnable { close() }
    private val death = IBinder.DeathRecipient { close() }
    @Volatile private var linked = false

    fun attach(): Boolean = runCatching {
        require(live())
        owner.linkToDeath(death, 0); linked = true
        fence.watch { close() }
        require(main.postDelayed(expiry, deadline - clock()) && live())
        true
    }.getOrElse { close(); false }

    private fun live(): Boolean = runCatching {
        !closed.get() && owner.isBinderAlive && clock() in created until deadline && hot.get().invoke() && fence.open()
    }.getOrDefault(false)
    private fun requireLive() { if (!live()) { close(); error("assigned_resident_unavailable") } }

    /** A rejected/busy queue never becomes a later automatic retry. */
    private fun execute(action: () -> Unit): Boolean {
        if (!live() || !busy.compareAndSet(false, true)) return false
        return try {
            if (!enqueue {
                try { requireLive(); action(); requireLive() }
                catch (_: Exception) { close() }
                finally { busy.set(false) }
            }) { busy.set(false); false } else true
        } catch (_: Exception) { busy.set(false); close(); false }
    }
    fun check(): Boolean {
        if (checked.get()) return false
        return execute {
            if (!checked.compareAndSet(false, true)) return@execute
            val read = ParcelFileDescriptor.dup(input.fileDescriptor)
            val prepared = try { prepare(read) } catch (error: Exception) { read.close(); throw error }
            check(binding.compareAndSet(null, prepared))
            hot.set(prepared.current)
            requireLive()
            prepared.authorize(); requireLive()
            prepared.request.check()
            publish(prepared)
        }
    }
    private fun act(action: (AssignedRouteDiagnosticRequest) -> Unit): Boolean = execute {
        val prepared = checkNotNull(binding.get())
        prepared.authorize(); requireLive()
        action(prepared.request)
        publish(prepared)
    }
    fun run(selected: AssignedRouteDiagnosticRequest.RunChoice): Boolean {
        if (selected !== choice.get()) return false
        return act { it.run(selected) }
    }
    fun poll(): Boolean = act { it.poll() }
    fun send(selected: AssignedRouteDiagnosticRequest.Preview): Boolean {
        if (selected !== preview.get()) return false
        return act { it.submit(selected) }
    }
    private fun publish(prepared: Prepared) {
        prepared.authorize(); requireLive()
        val phase = prepared.request.phase()
        if (phase == AssignedRouteDiagnosticRequest.Phase.UNAVAILABLE) { close(); return }
        choice.set(prepared.request.choice())
        val value = prepared.request.preview()
        preview.set(value)
        state.set(View(phase, value?.outcome, value?.checkCount ?: 0, observations = value?.observations().orEmpty()))
        requireLive()
    }
    fun view(): View {
        if (!live()) close()
        val value = state.get()
        val remaining = binding.get()?.request?.remainingMillis() ?: 0L
        if (!live()) { close(); return state.get() }
        return View(value.phase, value.outcome, value.checks, remaining, value.observations())
    }
    fun working(): Boolean = busy.get()
    fun runChoice(): AssignedRouteDiagnosticRequest.RunChoice? = if (live()) choice.get() else null
    fun sendChoice(): AssignedRouteDiagnosticRequest.Preview? = if (live()) preview.get() else null

    /** Safe even under commands: revoke memory/pipe now, close native outside
     * that lock on main. Late preparation sees closed and retires its handle. */
    override fun close() {
        closed.set(true)
        retired(this)
        choice.set(null); preview.set(null)
        state.set(View(AssignedRouteDiagnosticRequest.Phase.UNAVAILABLE))
        binding.getAndSet(null)?.request?.let { request -> main.post { request.close() } }
        hot.set { false }
        main.removeCallbacks(expiry)
        if (linked) runCatching { owner.unlinkToDeath(death, 0) }
        runCatching { fence.close() }
    }
    override fun toString() = "AssignedRouteResidentOwner([redacted])"
}
