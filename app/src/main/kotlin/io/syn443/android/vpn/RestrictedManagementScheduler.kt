package io.syn443.android.vpn

import io.syn443.decision.Decision
import io.syn443.decision.NetworkMode
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicBoolean

/**
 * One controller slot. Only the handler observes routing state or changes the
 * slot. Binder calls (including cancellation) use a serial worker. A worker
 * sees only the original immutable address, never a newer route or grant.
 */
internal class RestrictedManagementScheduler(
    private val budget: AdaptiveStartAdmission,
    private val worker: Executor,
    private val post: (Long, () -> Unit) -> Boolean,
    private val elapsed: () -> Long,
    private val requiredPending: () -> Boolean,
) {
    private class Attempt(
        val proof: CellularModeEvidence.Proof,
        val check: RestrictedManagementAdmission,
        val handoff: OverlayHandoff,
        val current: () -> Boolean,
        val deliver: (OverlayHandoff.Permit) -> Unit,
        val started: Long,
    ) {
        val revoked = AtomicBoolean()
        var granted = false
        var last = started
    }

    private var active: Attempt? = null
    private var spent: CellularModeEvidence.Proof? = null

    /** current is handler-only and must recapture the acknowledged native
     * owner, not merely check that the VPN service is still running. */
    fun schedule(
        policy: AdaptivePolicyBinding,
        material: OverlayRuntimeMaterial,
        detector: CellularHandoffEvidence,
        handoff: OverlayHandoff,
        current: () -> RestrictedManagementAdmission.Owner?,
        directSocket: DirectManagementSocket? = null,
        deliver: (OverlayHandoff.Permit) -> Unit,
    ): Boolean {
        if (active != null || requiredPending() || budget.invalidated()) return false
        val now = elapsed()
        if (now !in 0L..(Decision.MAX_TIME - TIMEOUT_MS) || !budget.canStart(now, true)) return false
        val address = current() ?: return false
        if (address.viaVless && directSocket == null) return false
        val proof = handoff.eligible(policy, material, detector, address.viaVless, address.fence) ?: return false
        val expected = if (address.viaVless) NetworkMode.CELLULAR else NetworkMode.CELLULAR_RESTRICTED
        if (proof.mode != expected || spent === proof) return false
        val request = RestrictedManagementAdmission(policy, material, detector, handoff, {
            // The handler may have renewed a decision for the same network
            // while this worker was queued. The charge belongs to this vote.
            address.takeIf { detector.handoffProof(it.fence.scope, elapsed()) === proof }
        }, elapsed, directSocket.takeIf { address.viaVless })
        val attempt = Attempt(proof, request, handoff, {
            address == current() && detector.handoffProof(address.fence.scope, elapsed()) === proof
        }, deliver, now)
        active = attempt
        // Even a missing storage callback must release the slot. Never burn a
        // second charge for the same observation after an accepted grant.
        if (!post(TIMEOUT_MS) { revoke(attempt) }) {
            active = null
            return false
        }
        spent = proof
        val queued = budget.request(now, routine = true) { grant ->
            if (active !== attempt || attempt.granted) return@request
            attempt.granted = true
            if (!grant.allowed && spent === proof) spent = null
            if (!grant.allowed || grant.observedAtMs < now || !valid(attempt)) {
                revoke(attempt)
                return@request
            }
            runStep(attempt, grant)
        }
        if (!queued && active === attempt) {
            if (spent === proof) spent = null
            revoke(attempt)
        }
        return queued
    }

    /** Call on changes of network, lease or owner and before required work. */
    fun refresh() {
        val attempt = active ?: return
        if (!valid(attempt)) revoke(attempt)
    }

    fun cancel() { active?.let(::revoke) }

    private fun valid(attempt: Attempt): Boolean {
        if (active !== attempt || attempt.revoked.get()) return false
        val now = elapsed()
        if (now !in attempt.last until (attempt.started + TIMEOUT_MS)) return false
        attempt.last = now
        return !requiredPending() && !budget.invalidated() && runCatching(attempt.current).getOrDefault(false)
    }

    private fun revoke(attempt: Attempt) {
        if (active !== attempt) return
        active = null
        attempt.revoked.set(true)
        // This operation only revokes the local capability. The worker drains
        // any remote object, including an in-flight begin that returns late.
        attempt.check.revoke()
        runCatching { worker.execute { release(attempt) } }
    }

    private fun release(attempt: Attempt) {
        attempt.check.close()
        attempt.handoff.invalidate()
    }

    private fun runStep(attempt: Attempt, grant: AdaptiveStartAdmission.Result? = null) {
        if (!valid(attempt)) return revoke(attempt)
        try {
            worker.execute {
                if (attempt.revoked.get()) return@execute
                val result = try {
                    if (grant == null) attempt.check.poll()
                    else if (attempt.check.begin(grant)) RestrictedManagementAdmission.Result.Pending
                    else RestrictedManagementAdmission.Result.Refused
                } catch (_: Exception) {
                    RestrictedManagementAdmission.Result.Refused
                }
                val waitMs = if (result === RestrictedManagementAdmission.Result.Pending) POLL_MS else 0L
                if (attempt.revoked.get() || !post(waitMs) { accept(attempt, result) }) {
                    attempt.revoked.set(true)
                    release(attempt)
                }
            }
        } catch (_: java.util.concurrent.RejectedExecutionException) {
            revoke(attempt)
        }
    }

    private fun accept(attempt: Attempt, result: RestrictedManagementAdmission.Result) {
        if (!valid(attempt)) return revoke(attempt)
        when (result) {
            RestrictedManagementAdmission.Result.Pending -> runStep(attempt)
            RestrictedManagementAdmission.Result.Refused -> revoke(attempt)
            is RestrictedManagementAdmission.Result.Ready -> {
                if (!attempt.handoff.canDeliver(result.permit)) return revoke(attempt)
                active = null
                attempt.deliver(result.permit)
            }
        }
    }

    private companion object {
        const val TIMEOUT_MS = 30_000L
        const val POLL_MS = 250L
    }
}
