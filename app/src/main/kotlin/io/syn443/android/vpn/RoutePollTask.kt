package io.syn443.android.vpn

import io.syn443.host.RouteReportWindow
import org.json.JSONObject

/** Worker-confined lifetime of one admitted ordinary or mixed native check. */
internal abstract class RoutePollTask<T : Any>(
    private val owner: T,
    private val ownerSession: String,
    private val staticEpoch: Long?,
    private val key: String,
    started: Long,
) : Runnable {
    private val window = RouteReportWindow(key, started)

    fun observe(state: JSONObject, now: Long): RouteReportWindow.Decision =
        window.accept(state.optString("request"), state.optBoolean("running"), now)

    fun canCancel(
        raw: String, runtime: T, session: String, epoch: Long,
        readStatus: () -> String?, now: () -> Long,
    ): Boolean {
        // A mixed-static probe belongs to the adaptive scheduler. Only the
        // controller issues cancellation for a user-owned static request.
        if (staticEpoch != epoch || owner !== runtime || ownerSession != session) return false
        // Match the single canonical frame, including rejection of duplicate keys.
        if (!requestId.matches(key) || raw != JSONObject().put(CANCEL, key).toString()) return false
        // A native batch can finish between polls. Leave its final receipt
        // available to the next regular poll instead of wiping it on cancel.
        val status = runCatching { JSONObject(readStatus() ?: return false) }.getOrNull() ?: return false
        if (status.opt("request") != key || status.opt("running") != true) return false
        return observe(status, now()) == RouteReportWindow.Decision.PUBLISH_AND_POLL
    }

    companion object {
        const val CANCEL = "cancelStaticRouteRequest"
        const val CANCELLED = "cancelledStaticRouteRequest"
        private val requestId = Regex("[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}")
    }
}
