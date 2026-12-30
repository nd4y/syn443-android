package io.syn443.android.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.Network
import android.os.Handler
import android.os.SystemClock
import androidx.core.content.ContextCompat
import io.syn443.recovery.PhysicalTransport
import io.syn443.recovery.RouteScope
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicLong

/** One deadline for the running local projection. Only a new render may reopen it.
 * The controller owns the monitor. Binder readers may seal an expired deadline
 * while a renewal is being delivered, but cannot update the proof. */
internal class LocalHomeProjection(private val elapsed: () -> Long) {
    val monitor = HomeWiFiMonitor(elapsed)
    private val deadline = AtomicLong(Long.MAX_VALUE)

    fun launch(proofUntil: Long): Boolean {
        val trusted = proofUntil > elapsed()
        deadline.set(if (trusted) proofUntil else Long.MAX_VALUE)
        return trusted
    }

    fun captureDeadline(): Long = deadline.get()

    fun allows(captured: Long = Long.MAX_VALUE): Boolean {
        val until = deadline.get()
        if (until == Long.MAX_VALUE && captured == Long.MAX_VALUE) return true
        val now = elapsed()
        if (until > 0L && now >= until) deadline.compareAndSet(until, 0L)
        return now < until && now < captured
    }

    fun expired(): Boolean {
        if (allows()) return false
        // A failed check already invalidated its proof. Keep its retry backoff.
        if (deadline.get() == 0L) monitor.observe(null)
        return true
    }

    fun finish(attempt: HomeWiFiMonitor.Attempt, verified: Boolean, observed: Long) {
        // Invalidate before finish, even if the successful callback beat the
        // first handler tick after deep sleep. Always release the worker slot.
        expired()
        monitor.finish(attempt, verified, observed)
    }

    fun retain(proofUntil: Long): Boolean {
        val previous = deadline.get()
        if (previous == Long.MAX_VALUE) return proofUntil == 0L
        if (expired()) return false
        val next = if (proofUntil == 0L) -1L else proofUntil
        if (!deadline.compareAndSet(previous, next)) {
            monitor.observe(null)
            return false
        }
        return next > 0L
    }

    fun reset() {
        monitor.observe(null)
        deadline.set(Long.MAX_VALUE)
    }
}

/** Main-thread projection. A proof is bound to the exact Wi-Fi, source and physical path. */
internal class LocalRouteRuntime(
    private val context: Context,
    private val handler: Handler,
    private val changed: () -> Unit,
) : AutoCloseable {
    private val projection = LocalHomeProjection(SystemClock::elapsedRealtime)
    private val home = projection.monitor
    private val worker = lazy { HomeWiFiWorker { fn -> handler.post { fn() } } }
    private val wifi = LocalRouteWifiObserver(context) { handler.post { if (current != null) changed() } }
    private val refresh = Runnable { if (current != null) changed() }
    private var current: LocalRoutePlan? = null
    private var packages = emptyMap<Int, Set<Int>>()
    private var listening = false
    private var owner = -1L
    private var path = -1L
    private var selected: Network? = null
    private var transport: PhysicalTransport? = null
    private var sample: String? = null
    // Publish the launch plan and rule order together. Do not retain a credential
    // or an address in the readback. TunnelService also brackets the entire read
    // (including the local journal) with session, host and network checks.
    private class Projection(val plan: LocalRoutePlan, val order: IntArray)
    @Volatile private var rendered: Projection? = null

    fun readback(plan: LocalRoutePlan, groups: JSONArray, wire: String,
                 describe: (LocalRoutePlan) -> JSONArray): LocalRouteReadback? {
        val launch = rendered ?: return null
        val activity = plan.activitySnapshot(launch.order, wire)
        val rows = if (plan.subscriptions.isNotEmpty() && (activity != null || groups.length() > 0)) {
            describe(launch.plan)
        } else null
        return if (rendered === launch) LocalRouteReadback(groups, activity, rows) else null
    }

    private val updates = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            val plan = current ?: return
            val name = intent.data?.schemeSpecificPart ?: return
            if (plan.containsPackage(name)) changed()
        }
    }

    private fun listen(enabled: Boolean) {
        if (enabled == listening) return
        if (enabled) {
            val filter = IntentFilter().apply {
                addAction(Intent.ACTION_PACKAGE_ADDED)
                addAction(Intent.ACTION_PACKAGE_REMOVED)
                addAction(Intent.ACTION_PACKAGE_REPLACED)
                addAction(Intent.ACTION_PACKAGE_CHANGED)
                addDataScheme("package")
            }
            ContextCompat.registerReceiver(context, updates, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
        } else context.unregisterReceiver(updates)
        listening = enabled
    }

    fun render(plan: LocalRoutePlan, network: Network, type: PhysicalTransport, generation: Long, epoch: Long): JSONObject {
        if (owner != generation || path != epoch || selected != network || current?.digest != plan.digest) reset()
        current = plan
        owner = generation
        path = epoch
        selected = network
        transport = type
        listen(plan.hasApplications)
        packages = plan.resolve(LocalRoutePlan.packages(context))
        projection.expired()
        val usedProof = projection.launch(proofDeadline(plan, network))
        rendered = null
        return plan.render(context.noBackupFilesDir, type == PhysicalTransport.CELLULAR, usedProof, packages) {
            rendered = Projection(plan, it)
        }
    }

    private fun proofDeadline(plan: LocalRoutePlan, network: Network): Long {
        if (plan.homeMode != "tls" || transport != PhysicalTransport.WIFI) return 0L
        val proof = checkNotNull(plan.proof)
        val ssid = wifi.current(network)
        if (sample != ssid) {
            sample = ssid
            home.observe(null)
        }
        handler.removeCallbacks(refresh)
        if (!plan.matches(ssid)) {
            // Android can restore location access without a Network callback.
            handler.postDelayed(refresh, 30_000L)
            return 0L
        }
        val scope = HomeProofScope(RouteScope(owner, path, 0, "local", plan.digest),
            network.networkHandle, 0, "local", 0)
        home.observe(scope)
        val attempt = home.begin(scope)
        if (attempt != null) {
            worker.value.check(attempt, proof, network) { verified, observed ->
                projection.finish(attempt, verified, observed)
                if (current != null) changed()
            }
        }
        val until = home.deadline(scope)
        val valid = until > 0L
        val delay = if (valid) (until - SystemClock.elapsedRealtime()).coerceIn(1_000L, HomeWiFiMonitor.REFRESH_MS)
            else 30_000L
        handler.postDelayed(refresh, delay)
        return until
    }

    fun needsReplacement(recheckPackages: Boolean): Boolean {
        val plan = current ?: return false
        val actual = selected ?: return true
        if (projection.expired() || !projection.retain(proofDeadline(plan, actual))) return true
        return recheckPackages && plan.hasApplications && packages != plan.resolve(LocalRoutePlan.packages(context))
    }

    fun expired() = projection.expired()
    fun captureDeadline() = projection.captureDeadline()
    fun allowsNewSocket(captured: Long = Long.MAX_VALUE) = projection.allows(captured)

    fun reset() {
        rendered = null
        current = null
        projection.reset()
        handler.removeCallbacks(refresh)
        wifi.close()
        listen(false)
        selected = null
        sample = null
        packages = emptyMap()
    }

    override fun close() {
        reset()
        if (worker.isInitialized()) worker.value.close()
    }
}
