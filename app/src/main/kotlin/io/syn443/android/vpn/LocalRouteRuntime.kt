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

/** Main-thread projection. A proof is bound to the exact Wi-Fi, source and physical path. */
internal class LocalRouteRuntime(
    private val context: Context,
    private val handler: Handler,
    private val changed: () -> Unit,
) : AutoCloseable {
    private val home = HomeWiFiMonitor(SystemClock::elapsedRealtime)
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
    private var usedProof = false
    // Publish the launch plan and rule order together. Do not retain a credential
    // or an address in the readback. TunnelService also brackets the entire read
    // (including the local journal) with session, host and network checks.
    private class Projection(val plan: LocalRoutePlan, val order: IntArray)
    @Volatile private var rendered: Projection? = null

    fun readback(plan: LocalRoutePlan, groups: JSONArray, wire: String,
                 describe: (LocalRoutePlan) -> JSONArray): LocalRouteReadback? {
        val launch = rendered ?: return null
        val flows = plan.activity(launch.order, wire)
        val rows = if (plan.subscriptions.isNotEmpty() && (flows != null || groups.length() > 0)) {
            describe(launch.plan)
        } else null
        return if (rendered === launch) LocalRouteReadback(groups, flows, rows) else null
    }

    @Volatile private var expiresAt = Long.MAX_VALUE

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
        usedProof = proofAvailable(plan, network)
        // The retiring direct projection was fenced. Its replacement has no
        // Wi-Fi exceptions until a fresh proof and may dial its tunnel now.
        if (!usedProof) expiresAt = Long.MAX_VALUE
        rendered = null
        return plan.render(context.noBackupFilesDir, type == PhysicalTransport.CELLULAR, usedProof, packages) {
            rendered = Projection(plan, it)
        }
    }

    private fun proofAvailable(plan: LocalRoutePlan, network: Network): Boolean {
        if (plan.homeMode != "tls" || transport != PhysicalTransport.WIFI) return false
        val proof = checkNotNull(plan.proof)
        val ssid = wifi.current(network)
        if (sample != ssid) {
            sample = ssid
            home.observe(null)
        }
        handler.removeCallbacks(refresh)
        if (!plan.matches(ssid)) {
            if (usedProof) expiresAt = 0L
            // Android can restore location access without a Network callback.
            handler.postDelayed(refresh, 30_000L)
            return false
        }
        val scope = HomeProofScope(RouteScope(owner, path, 0, "local", plan.digest),
            network.networkHandle, 0, "local", 0)
        home.observe(scope)
        val attempt = home.begin(scope)
        if (attempt != null) {
            worker.value.check(attempt, proof, network) { verified, observed ->
                home.finish(attempt, verified, observed)
                if (current != null) changed()
            }
        }
        val until = home.deadline(scope)
        val valid = until > 0L
        expiresAt = if (valid) until else if (usedProof) 0L else Long.MAX_VALUE
        val delay = if (valid) (until - SystemClock.elapsedRealtime()).coerceIn(1_000L, HomeWiFiMonitor.REFRESH_MS)
            else 30_000L
        handler.postDelayed(refresh, delay)
        return valid
    }

    fun needsReplacement(recheckPackages: Boolean): Boolean {
        val plan = current ?: return false
        val actual = selected ?: return true
        if (proofAvailable(plan, actual) != usedProof) return true
        return recheckPackages && plan.hasApplications && packages != plan.resolve(LocalRoutePlan.packages(context))
    }

    fun allowsNewSocket() = SystemClock.elapsedRealtime() < expiresAt

    fun reset() {
        rendered = null
        current = null
        home.observe(null)
        handler.removeCallbacks(refresh)
        wifi.close()
        listen(false)
        selected = null
        sample = null
        packages = emptyMap()
        expiresAt = Long.MAX_VALUE
        usedProof = false
    }

    override fun close() {
        reset()
        if (worker.isInitialized()) worker.value.close()
    }
}
