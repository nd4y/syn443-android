package io.syn443.android.vpn

import io.syn443.decision.NetworkMode
import io.syn443.policy.Policy
import io.syn443.policy.RestrictedNetBirdPolicy

/**
 * One in-memory transition for an already enrolled peer. The controller owns
 * this object for one admission. It keeps the retiring owner pinned until
 * handoff, supplies current observations, and invalidates on stop or rotation.
 * A timeout, an absent detector or a failed VLESS probe never implies Direct.
 */
internal class OverlayHandoff(
    private val elapsed: () -> Long,
    private val current: () -> Fence?,
) {
    data class Fence(val scope: CellularModeScope, val choice: ManagedNetworkMode.View) {
        override fun toString() = "OverlayHandoff.Fence([redacted])"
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
    private var confirmedStop: Permit? = null
    private var rendering = false
    private var latest = -1L
    private var latestClock = -1L
    private var terminated = false

    @Synchronized fun invalidate() {
        active = null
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
        detector: CellularModeEvidence, viaVless: Boolean, fence: Fence,
    ): CellularModeEvidence.Proof? {
        val time = now()
        if (terminated || rendering || active != null || time < 0 || !material.available() || material.launchMode != "keyless") return null
        if (policy.restrictedNetBird == null) return null
        if (current() != fence) return null
        val (scope, choice) = fence
        val route = scope.route
        val detection = detector.proof(scope, time) ?: return null
        val targetVless = when (detection.mode) {
            NetworkMode.CELLULAR_RESTRICTED -> true
            NetworkMode.CELLULAR -> false
            else -> return null
        }
        if (viaVless == targetVless || choice.source != "automatic" || choice.effective != detection.mode ||
            !choice.validAt(time) || choice.stamp.isBlank() ||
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
        detector: CellularModeEvidence, viaVless: Boolean, proof: PathProof,
    ): Permit? {
        val detection = eligible(policy, material, detector, viaVless, proof.fence) ?: return null
        if (proof.detection !== detection) return null
        val plan = policy.restrictedNetBird ?: return null
        val (scope, choice) = proof.fence
        val targetVless = detection.mode == NetworkMode.CELLULAR_RESTRICTED
        val time = now()
        if (terminated) return null
        if (proof.target != (if (targetVless) plan.restrictedDetour else plan.overlayTag) ||
            proof.sampledAt <= latest || proof.sampledAt !in 0L..time ||
            proof.until <= time || proof.until - proof.sampledAt > MAX_PATH_AGE_MS) return null
        val until = minOf(proof.until, detection.until, scope.lease, choice.validUntil)
        if (time >= until) return null
        latest = proof.sampledAt
        return Permit(plan, material, detector, proof, targetVless, until).also { active = it }
    }

    /** A negative or indeterminate stop retires the whole controller. */
    @Synchronized fun stopped(ticket: Permit, confirmed: Boolean): Boolean {
        if (active !== ticket) return false
        if (!confirmed || confirmedStop != null || !ticket.valid(now())) {
            invalidate()
            return false
        }
        confirmedStop = ticket
        return true
    }

    inner class Permit internal constructor(
        private val plan: RestrictedNetBirdPolicy,
        private val original: OverlayRuntimeMaterial,
        private val detector: CellularModeEvidence,
        private val proof: PathProof,
        private val targetVless: Boolean,
        private val until: Long,
    ) {
        internal fun valid(time: Long) =
            !terminated && time >= proof.sampledAt && time < until &&
                detector.proof(proof.fence.scope, time) === proof.detection &&
                current() == proof.fence && original.available()

        fun consume(material: OverlayRuntimeMaterial, raw: String,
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
                synchronized(this@OverlayHandoff) {
                    check(valid(now())) { "overlay_handoff_unavailable" }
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
