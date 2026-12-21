package io.syn443.android.vpn

import org.json.JSONObject

/** One controller-selected static route. The native runner only accepts the inner check. */
internal object AddressedStaticHandoff {
    const val KIND = "addressed-static"
    const val MAX_BODY = 32_768
    const val MAX_FRAME = MAX_BODY + 128
    private val fields = setOf("kind", "check", AdaptiveHandoff.DEADLINE)
    private val requestId = Regex("[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}")
    private val routeId = Regex("route-[1-9][0-9]?")

    fun payload(raw: String, frame: JSONObject, receivedAt: Long): String? {
        if (frame.opt("kind") != KIND || frame.keys().asSequence().toSet() != fields ||
            !AdaptiveHandoff.withinDeadline(frame, receivedAt)) return null
        val check = frame.optJSONObject("check") ?: return null
        val key = check.opt("request") as? String ?: return null
        if (check.length() != 2 || !requestId.matches(key)) return null
        val routes = check.optJSONArray("routes") ?: return null
        if (routes.length() != 1) return null
        val route = routes.optJSONObject(0) ?: return null
        if (route.length() != 3 || !routeId.matches(route.opt("id") as? String ?: return null) ||
            route.opt("outbound") !is String) return null
        if (route.optJSONObject("profile") == null && (route.optJSONArray("checks")?.length() ?: 0) !in 1..4)
            return null
        // Both endpoints use JSONObject. Reject duplicate fields or trailing data
        // rather than forwarding a different request after JSON normalization.
        if (raw != frame.toString()) return null
        return check.toString().takeIf { it.toByteArray(Charsets.UTF_8).size <= MAX_BODY }
    }

    fun allowed(frame: JSONObject, receivedAt: Long, now: Long, lease: Long): Boolean =
        now >= receivedAt && AdaptiveHandoff.withinDeadline(frame, now) && PeerStartGate.liveLease(lease, now)
}
