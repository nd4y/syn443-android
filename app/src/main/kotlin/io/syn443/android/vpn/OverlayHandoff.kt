package io.syn443.android.vpn

import io.syn443.decision.NetworkMode
import io.syn443.host.HostFence
import io.syn443.host.NativeDispatchOwner
import io.syn443.policy.Policy
import io.syn443.policy.RestrictedNetBirdPolicy
import io.syn443.recovery.PhysicalTransport

/**
 * One in-memory transition for an already enrolled peer. The controller owns
 * this object for one admission. It keeps the retiring owner pinned until
 * handoff, supplies current observations, and invalidates on stop or rotation.
 * A timeout, an absent detector or a failed VLESS probe never implies Direct.
 */
internal class OverlayHandoff(
    private val elapsed: () -> Long,
    private val current: () -> Fence?,
    private val owner: Owner,
) {
    data class Fence(val scope: CellularModeScope, val choice: ManagedNetworkMode.View) {
        // The network reported by Android is not a successful path check.
        // An observation cannot cross transports, even for the same handle.
        fun matchesSource(detector: CellularHandoffEvidence, proof: CellularModeEvidence.Proof,
                          viaVless: Boolean, now: Long): Boolean {
            if (now < 0L || now >= proof.until || now >= scope.lease || !choice.validAt(now) ||
                choice.source != "automatic" || choice.effective != proof.mode || choice.until != 0L) return false
            return when (scope.transport) {
                PhysicalTransport.CELLULAR -> scope.homeUntil == 0L &&
                    (detector is CellularModeDetector || detector is CellularModeEvidence) &&
                    proof.mode == (if (viaVless) NetworkMode.CELLULAR else NetworkMode.CELLULAR_RESTRICTED)
                PhysicalTransport.WIFI -> viaVless && scope.requireHandoffConfirmation &&
                    detector is WifiReturnEvidence && choice.validUntil == scope.lease && when (proof.mode) {
                        NetworkMode.WIFI -> scope.homeUntil == 0L
                        NetworkMode.HOME_WIFI -> scope.homeUntil > now && scope.homeUntil <= scope.lease &&
                            scope.homeUntil - now in 1L..HomeWiFiMonitor.VALID_MS
                        else -> false
                    }
                else -> false
            }
        }

        fun deadline(proof: CellularModeEvidence.Proof, limit: Long): Long {
            val until = minOf(limit, proof.until, scope.lease, choice.validUntil)
            return if (proof.mode == NetworkMode.HOME_WIFI) minOf(until, scope.homeUntil) else until
        }

        override fun toString() = "OverlayHandoff.Fence([redacted])"
    }

    /** Pinned before the management probe. A stop request, an old binder
     * callback, or a later owner reaching IDLE cannot satisfy this check. */
    class Owner(
        private val lease: OverlayOwnerLease,
        private val dispatch: NativeDispatchOwner,
        private val receipt: NativeDispatchOwner.DispatchReceipt,
        private val supervisor: HostFence,
        private val host: HostFence.Token,
        private val ticket: AssignedPolicyRuntime.Ticket,
        private val readTicket: () -> AssignedPolicyRuntime.Ticket?,
    ) {
        fun matches(scope: CellularModeScope, material: OverlayRuntimeMaterial, released: Boolean): Boolean {
            val route = scope.route
            if (receipt.generation != route.intent || receipt.reservedEpoch > route.network ||
                material !== lease.material || !lease.matches(route.engine) ||
                ticket.activation != route.activation || ticket.loginGeneration != material.loginGeneration ||
                ticket != readTicket()) return false
            if (released) return lease.released() && dispatch.releasedAfterReady(receipt, host) &&
                supervisor.idleAfter(host)
            val state = supervisor.snapshot()
            return state.phase == HostFence.Phase.RUNNING && state.token === host &&
                dispatch.running(receipt, host) && lease.current()
        }

        override fun toString() = "OverlayHandoff.Owner([redacted])"
    }

    /** The path verifier supplies this only after an authenticated exchange.
     * Scope includes the engine, physical continuity token and signed grant. */
    data class PathProof(
        val fence: Fence, val detection: CellularModeEvidence.Proof,
        val target: String, val sampledAt: Long, val until: Long,
    ) {
        override fun toString() = "OverlayHandoff.PathProof([redacted])"
    }

    private var active: Permit? = null
    private var draining: Permit? = null
    private var confirmedStop: Permit? = null
    private var rendering = false
    private var latest = -1L
    private var latestClock = -1L
    private var terminated = false

    @Synchronized fun invalidate() {
        active = null
        draining = null
        confirmedStop = null
        terminated = true
    }

    private fun now(): Long {
        val time = elapsed()
        if (time < 0 || time < latestClock) invalidate()
        latestClock = time
        return time
    }

    /** Apply the same checks before issuing IPC and before accepting its reply. */
    @Synchronized fun eligible(
        policy: AdaptivePolicyBinding, material: OverlayRuntimeMaterial,
        detector: CellularHandoffEvidence, viaVless: Boolean, fence: Fence,
    ): CellularModeEvidence.Proof? {
        val time = now()
        if (terminated || rendering || active != null || time < 0 || !material.available() || material.launchMode != "keyless") return null
        val plan = policy.restrictedNetBird ?: return null
        if (viaVless && plan.directReturnIPv4 == null) return null
        if (current() != fence) return null
        val (scope, choice) = fence
        val route = scope.route
        if (!owner.matches(scope, material, false)) return null
        val detection = detector.handoffProof(scope, time) ?: return null
        if (!fence.matchesSource(detector, detection, viaVless, time) ||
            (detection.mode == NetworkMode.HOME_WIFI && policy.homeProof == null) || choice.stamp.isBlank() ||
            choice.scope != ManagedNetworkMode.Scope(route.intent, route.network, route.engine, route.config,
                scope.policyAuthority, scope.boot)) return null
        if (scope.handle <= 0 || route.engine.isBlank() || route.intent <= 0 || route.network <= 0 ||
            route.activation <= 0 || route.config != material.configHash || route.config != policy.contentHash ||
            scope.policyRevision != policy.revision || scope.policyAuthority != policy.semanticAuthority ||
            scope.boot != policy.boot || scope.lease != policy.leaseDeadlineElapsed ||
            scope.grantHash != policy.cellularDetection?.contentHash) return null
        return detection
    }

    @Synchronized fun prepare(
        policy: AdaptivePolicyBinding, material: OverlayRuntimeMaterial,
        detector: CellularHandoffEvidence, viaVless: Boolean, proof: PathProof,
    ): Permit? {
        val detection = eligible(policy, material, detector, viaVless, proof.fence) ?: return null
        if (proof.detection !== detection) return null
        val plan = policy.restrictedNetBird ?: return null
        val targetVless = detection.mode == NetworkMode.CELLULAR_RESTRICTED
        val time = now()
        if (terminated) return null
        if (proof.target != (if (targetVless) plan.restrictedDetour else plan.overlayTag) ||
            proof.sampledAt <= latest || proof.sampledAt !in 0L..time ||
            proof.until <= time || proof.until - proof.sampledAt > MAX_PATH_AGE_MS) return null
        val until = proof.fence.deadline(detection, proof.until)
        if (time >= until) return null
        latest = proof.sampledAt
        return Permit(plan, material, detector, proof, targetVless, until).also { active = it }
    }

    /** Delivery may wait on the handler after a successful worker reply.
     * Recheck identity and owner independently of the network observation. */
    @Synchronized fun canDeliver(ticket: Permit): Boolean =
        active === ticket && draining == null && confirmedStop == null && ticket.valid(now(), released = false)

    /** Handler only, immediately before revoking the active dispatch. Keep
     * the exact vote without permitting a late result to renew its deadline. */
    @Synchronized fun beginStop(ticket: Permit): Boolean {
        if (active !== ticket) return false
        if (draining != null || !ticket.freeze(now())) {
            invalidate()
            return false
        }
        draining = ticket
        return true
    }

    /** A negative or indeterminate stop retires the whole controller. */
    @Synchronized fun stopped(ticket: Permit): Boolean {
        if (active !== ticket) return false
        if (draining !== ticket || confirmedStop != null || !ticket.valid(now())) {
            invalidate()
            return false
        }
        draining = null
        confirmedStop = ticket
        return true
    }

    inner class Permit internal constructor(
        private val plan: RestrictedNetBirdPolicy,
        private val original: OverlayRuntimeMaterial,
        private val detector: CellularHandoffEvidence,
        private val proof: PathProof,
        internal val targetVless: Boolean,
        private val until: Long,
    ) {
        internal val targetMode: NetworkMode get() = proof.detection.mode
        internal val sourceScope: CellularModeScope get() = proof.fence.scope

        // Once consumed, the old owner may no longer be IDLE. Keep the
        // signed time limit and original vote through dispatch and READY.
        internal fun validLaunchWindow(time: Long): Boolean = synchronized(this@OverlayHandoff) {
            val authorized = if (targetVless) {
                proof.detection.mode == NetworkMode.CELLULAR_RESTRICTED && proof.target == plan.restrictedDetour
            } else {
                plan.directReturnIPv4 != null && proof.target == plan.overlayTag
            }
            authorized && !terminated && time >= proof.sampledAt && time < until &&
                proof.fence.matchesSource(detector, proof.detection, !targetVless, time) &&
                detector.handoffProof(proof.fence.scope, time) === proof.detection &&
                current() == proof.fence && original.available()
        }

        internal fun resumeRouting(next: CellularModeScope, time: Long): Boolean = synchronized(this@OverlayHandoff) {
            if (active != null || rendering || !validLaunchWindow(time)) return false
            val before = proof.fence.scope
            when (detector) {
                is CellularModeDetector -> detector.resumeRouting(before, proof.detection, next)
                is CellularModeEvidence -> detector.resumeRouting(before, proof.detection, next, time)
                is WifiReturnEvidence -> detector.resumeRouting(before, proof.detection, next, time)
                else -> false
            }
        }

        internal fun freeze(time: Long): Boolean {
            if (active !== this || !valid(time, released = false)) return false
            return when (detector) {
                is CellularModeDetector -> detector.freezeForHandoff(proof.fence.scope, proof.detection)
                is CellularModeEvidence -> detector.freezeForHandoff(proof.fence.scope, proof.detection, time)
                is WifiReturnEvidence -> detector.freezeForHandoff(proof.fence.scope, proof.detection, time)
                else -> false
            }
        }

        internal fun valid(time: Long, released: Boolean = true) =
            validLaunchWindow(time) && owner.matches(sourceScope, original, released)

        fun consume(material: OverlayRuntimeMaterial, raw: String,
                    observations: List<() -> Unit> = emptyList(),
                    build: (RestrictedNetBirdPolicy, Boolean) -> String): String {
            synchronized(this@OverlayHandoff) {
                check(active === this) { "overlay_handoff_unavailable" }
                if (confirmedStop !== this || material !== original || !valid(now())) {
                    invalidate()
                    error("overlay_handoff_unavailable")
                }
                active = null
                confirmedStop = null
                rendering = true
            }
            // Rendering can throw or lose a lease. Never make a spent permit
            // usable again or return a result after revocation.
            return try {
                check(Policy.hash(raw) == material.configHash) { "overlay_handoff_unavailable" }
                val result = build(plan, targetVless)
                fun requireLive() = synchronized(this@OverlayHandoff) {
                    check(valid(now())) { "overlay_handoff_unavailable" }
                }
                // Only collect launch-local observations. The controller may
                // publish them together after a successful return. Never hold
                // the monitor across callbacks or proceed after a revocation.
                requireLive()
                for (observe in observations) {
                    try {
                        observe()
                    } catch (_: Exception) {
                        throw IllegalArgumentException("restricted_overlay_unavailable")
                    }
                    requireLive()
                }
                result
            } finally {
                synchronized(this@OverlayHandoff) { rendering = false }
            }
        }

        override fun toString() = "OverlayHandoff.Permit([redacted])"
    }

    private companion object {
        const val MAX_PATH_AGE_MS = 30_000L
    }
}
