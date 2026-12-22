package io.syn443.android.vpn

import io.syn443.decision.NetworkMode
import io.syn443.health.Batch
import io.syn443.health.Outcome
import io.syn443.policy.Check
import io.syn443.recovery.PhysicalCandidate
import io.syn443.recovery.PhysicalProbeContext
import io.syn443.recovery.PhysicalTransport

/** A mandatory probe can establish that the current tunnel is usable.
 * It never replaces the separate direct management check. */
internal data class WifiReturnBatch(
    val fence: OverlayHandoff.Fence,
    val ticket: AssignedPolicyRuntime.Ticket,
) {
    override fun toString() = "WifiReturnBatch([redacted])"

    fun confirms(live: WifiReturnBatch?, synthetic: Boolean, targets: List<Check>, result: Batch): Boolean {
        val (scope, choice) = fence
        if (synthetic || this != live || scope.transport != PhysicalTransport.WIFI ||
            scope.route.activation != ticket.activation || choice.source != "automatic" || choice.until != 0L ||
            choice.stamp.isBlank() || (choice.effective != NetworkMode.WIFI && choice.effective != NetworkMode.HOME_WIFI) ||
            (choice.effective == NetworkMode.HOME_WIFI) != (scope.homeUntil > 0L)) return false
        return targets.size in 1..8 && targets.all { it.required && it.type == "https_204" } &&
            result.observations.size == targets.size && result.complete &&
            result.observations.all { it.outcome == Outcome.PASS && it.failure == null }
    }

    companion object {
        fun usable(selected: PhysicalCandidate?, live: PhysicalCandidate?, link: PhysicalLinkReport?,
                   epoch: Long, handle: Long): Boolean =
            epoch > 0 && handle > 0 && selected != null && selected == live &&
                selected.handle == handle && selected.transport == PhysicalTransport.WIFI &&
                selected.validated && !selected.captive && link?.epoch == epoch &&
                link.transport == PhysicalTransport.WIFI && link.families.ipv4Address && link.families.ipv4Default

        // A capabilities-only change increments the controller epoch as well.
        // An eligible detoured owner needs a native acknowledgement of that
        // exact epoch. A new link already has its own network-change path.
        fun needsUpdate(old: PhysicalProbeContext?, next: PhysicalProbeContext?, detoured: Boolean,
                        keyless: Boolean, granted: Boolean): Boolean {
            if (!detoured || !keyless || !granted || old == null || next == null ||
                old == next || PhysicalProbeContext.pathChanged(old, next)) return false
            val network = next.network
            return old.network.transport == PhysicalTransport.WIFI && network.transport == PhysicalTransport.WIFI &&
                network.validated && !network.captive
        }
    }
}
