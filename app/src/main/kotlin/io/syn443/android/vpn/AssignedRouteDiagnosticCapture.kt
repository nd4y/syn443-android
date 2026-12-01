package io.syn443.android.vpn

import io.syn443.identity.SessionReply
import io.syn443.identity.TimeWindow
import io.syn443.identity.TrustedTime
import io.syn443.policy.Payload
import io.syn443.policy.Policy
import io.syn443.policy.RouteCheckProfile
import io.syn443.policy.Verified
import io.syn443.policy.VerifiedAssignedRouteDiagnosticPermit
import kotlinx.serialization.encodeToString
import kotlinx.serialization.decodeFromString
import org.json.JSONObject

/** Explicit private dependency, not a new LoginController/Provider admission API.
 * A future caller supplies the committed protected assignment/session and an
 * already-ready engine. Its memory-only fence must revoke on any authority change. */
internal class AssignedRouteDiagnosticCapture private constructor(
    val session: SessionReply,
    val engine: AssignedRouteDiagnosticEngine,
    private val active: Verified,
    val boot: Int,
    val created: Long,
    val deadline: Long,
    private val attached: () -> Boolean,
    private val clock: () -> Clock,
) {
    data class Clock(val boot: Int, val elapsed: Long)
    private var last = created

    @Synchronized fun now(): Long {
        val value = clock()
        require(value.boot == boot && value.elapsed in created until deadline && value.elapsed >= last)
        last = value.elapsed
        return value.elapsed
    }
    fun window(anchor: TrustedTime = session.time): TimeWindow = anchor.window(boot, now())
    /** Conservative monotonic cleanup cutoff; no timer can extend signed authority. */
    fun cutoff(permit: VerifiedAssignedRouteDiagnosticPermit? = null, anchor: TrustedTime = session.time): Long {
        require(current(permit, anchor))
        var low = now()
        var high = deadline
        while (low < high) {
            val middle = low + (high - low + 1) / 2
            val allowed = runCatching {
                val interval = anchor.window(boot, middle)
                interval.upperMs < session.session.accessUntilMs && interval.upperMs < active.payload.offlineUntilMs &&
                    (permit == null || permit.matchesActivePolicy(active, session.session.deviceId, session.keyThumbprint,
                        interval.lowerMs, interval.upperMs))
            }.getOrDefault(false)
            if (allowed) low = middle else high = middle - 1
        }
        require(low > now())
        return low
    }
    fun current(permit: VerifiedAssignedRouteDiagnosticPermit? = null, anchor: TrustedTime = session.time): Boolean = runCatching {
        val interval = window(anchor)
        require(attached() && engine.attached() && interval.upperMs < session.session.accessUntilMs &&
            interval.upperMs < active.payload.offlineUntilMs && interval.lowerMs >= active.payload.notBeforeMs)
        if (permit != null) {
            require(permit.matchesActivePolicy(active, session.session.deviceId, session.keyThumbprint, interval.lowerMs, interval.upperMs))
            require(RouteSnapshot.resolveAssignedRoute(engine.scope, permit.route, active, session.session.deviceId,
                session.keyThumbprint, interval.lowerMs, interval.upperMs) != null)
        }
        attached() && engine.attached() && now() < deadline
    }.getOrDefault(false)

    fun profile(permit: VerifiedAssignedRouteDiagnosticPermit, anchor: TrustedTime): RouteCheckProfile {
        require(current(permit, anchor))
        val rows = JSONObject(active.engineConfig).getJSONArray("route_checks")
        val row = (0 until rows.length()).map { rows.getJSONObject(it) }
            .single { it.getString("outbound") == permit.route.outboundTag }
        val profile = checkNotNull(RouteCheckPlans.profile(row))
        require(profile.id == permit.route.profileId && profile.revision == permit.route.profileRevision && current(permit, anchor))
        return RouteCheckProfile.decode(profile.wireJson())
    }
    fun execution(permit: VerifiedAssignedRouteDiagnosticPermit, anchor: TrustedTime): AssignedRouteDiagnosticAuthority? {
        if (!current(permit, anchor)) return null
        return AssignedRouteDiagnosticAuthority.capture(permit, active, engine.scope.activation,
            session.session.deviceId, session.keyThumbprint, boot, anchor, now(), deadline) { current(permit, anchor) }
    }
    override fun toString() = "AssignedRouteDiagnosticCapture([redacted])"

    companion object {
        fun capture(session: SessionReply, active: Verified, engine: AssignedRouteDiagnosticEngine,
                    boot: Int, managedDeadline: Long, attached: () -> Boolean,
                    clock: () -> Clock): AssignedRouteDiagnosticCapture? = runCatching {
            val now = clock()
            require(now.boot == boot && boot >= 0 && now.elapsed in 0L..Long.MAX_VALUE - 900_000 && managedDeadline > now.elapsed)
            require(active.payload.schemaVersion == 2 && active.payload.operation == "configure" &&
                active.payload.targetDevice == session.session.deviceId && active.payload.keyThumbprint == session.keyThumbprint &&
                active.payload.contentHash == engine.scope.config && Policy.hash(active.engineConfig) == engine.scope.config)
            val owned = active.copy(payload = Policy.json.decodeFromString<Payload>(Policy.json.encodeToString(active.payload)))
            AssignedRouteDiagnosticCapture(session, engine, owned, boot, now.elapsed,
                minOf(managedDeadline, now.elapsed + 900_000), attached, clock).also { require(it.current()) }
        }.getOrNull()
    }
}
