package io.syn443.android.vpn

import io.syn443.identity.AdminSession
import io.syn443.identity.AssignmentPermit
import io.syn443.identity.Identity
import io.syn443.identity.RouteAdvisoryResetScope
import io.syn443.policy.Canonical
import io.syn443.recovery.RouteScope
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

internal data class AdvisoryRouteCandidate(
    val scope: RouteScope,
    val group: String,
    val path: String,
    val label: String,
    val hops: String,
    val selection: Long,
    val nativeEpoch: Long,
    val nativeScope: String,
    val policyScope: String,
    val policyRevision: Long,
) {
    override fun toString() = "AdvisoryRouteCandidate([redacted])"
}

internal data class AdvisoryAssignment(
    val permit: AssignmentPermit,
    val device: String,
    val jkt: String,
    val boot: Int,
    val activation: Long,
    val revision: Long,
    val securityEpoch: Long,
    val revocationFloor: Long,
) {
    override fun toString() = "AdvisoryAssignment([redacted])"
}

/** Process-local prepared scope. Only its digest and device/key binding leave the controller. */
internal class RouteAdvisoryTarget(
    internal val route: AdvisoryRouteCandidate,
    private val assignment: AdvisoryAssignment,
) {
    private val digest by lazy {
        Identity.hash(Canonical.encode(buildJsonObject {
            put("purpose", "route.health.advisory-reset.authorize")
            put("boot", assignment.boot)
            put("revision", assignment.revision)
            put("securityEpoch", assignment.securityEpoch)
            put("revocationFloor", assignment.revocationFloor)
            put("intent", route.scope.intent)
            put("network", route.scope.network)
            put("activation", route.scope.activation)
            put("engine", route.scope.engine)
            put("config", route.scope.config)
            put("group", route.group)
            put("path", route.path)
            put("selection", route.selection)
            put("nativeEpoch", route.nativeEpoch)
            put("nativeScope", route.nativeScope)
            put("policyScope", route.policyScope)
        }).encodeToByteArray())
    }

    fun matches(current: AdvisoryAssignment): Boolean = assignment.permit === current.permit && assignment == current

    fun review(screen: Any, admin: AdminSession): RouteAdvisoryResetScope =
        RouteAdvisoryResetScope(screen, admin, assignment.permit, assignment.device, assignment.jkt, digest, assignment.boot)

    override fun toString() = "RouteAdvisoryTarget([redacted])"
}
