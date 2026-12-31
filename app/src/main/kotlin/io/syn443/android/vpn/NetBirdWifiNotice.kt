package io.syn443.android.vpn

import io.syn443.host.NativeDispatchOwner
import io.syn443.host.NativeDispatchOwner.DispatchReceipt
import org.json.JSONObject

/**
 * Only the controller handler arms, refreshes or clears the route projection.
 * A Binder reader sees a positive, redacted observation tied to one engine
 * reservation. Neither the LAN intervals nor the rendered plan leave the handler.
 */
internal class NetBirdWifiNotice(private val lifecycle: NativeDispatchOwner) {
    private class Projection(
        val owner: DispatchReceipt,
        val configuration: String,
        val routes: NetBirdWifiRoutes,
    )

    private class Warning(
        val owner: DispatchReceipt,
        val configuration: String,
        val link: PhysicalLinkReport,
    )

    private var projection: Projection? = null
    @Volatile private var warning: Warning? = null

    /** Call only after a complete render and admission, before TUN establishment. */
    fun arm(owner: DispatchReceipt, configuration: String, routes: NetBirdWifiRoutes?) {
        if (!lifecycle.current(owner, owner.generation)) return
        clear()
        if (routes != null && configuration.isNotEmpty()) projection = Projection(owner, configuration, routes)
    }

    fun clear() {
        warning = null
        projection = null
    }

    /** Re-evaluate the exact physical prefixes, even on an unchanged handle. */
    fun refresh(link: PhysicalLinkReport?, local: NetBirdWifiRoutes?): PhysicalLinkReport? {
        val active = projection?.takeIf { lifecycle.current(it.owner, it.owner.generation) }
        val visibleLink = link?.withOverlay(active?.routes, local)
        warning = if (active != null && visibleLink?.warnsAboutNetBird == true) {
            Warning(active.owner, active.configuration, visibleLink)
        } else null
        return visibleLink
    }

    /** Recheck after the service's own read in case ownership or the link changed. */
    fun visible(status: JSONObject, current: (DispatchReceipt, String, PhysicalLinkReport) -> Boolean): Boolean {
        val observed = warning ?: return false
        if (status.opt("desiredOn") != true || (status.has("resumeRequired") && status.opt("resumeRequired") != false)) return false
        when (status.opt("phase")) {
            "Starting", "Connecting", "Recovering", "Online", "Degraded" -> Unit
            else -> return false
        }
        val generation = status.vpnIntentGeneration() ?: return false
        val epoch = status.vpnNetworkEpoch() ?: return false
        if (generation <= 0L || epoch <= 0L || observed.link.epoch != epoch ||
            !lifecycle.current(observed.owner, generation)) return false
        return current(observed.owner, observed.configuration, observed.link) &&
            lifecycle.current(observed.owner, generation) && warning === observed
    }
}
