package io.syn443.android.vpn

import android.os.Binder
import android.os.ParcelFileDescriptor
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import io.syn443.decision.AdaptiveProbeBudget
import io.syn443.decision.Decision
import io.syn443.decision.NetworkMode
import io.syn443.identity.ManagedOverlay
import io.syn443.policy.RestrictedNetBirdPolicy

/**
 * Controller-side check for either direction. Only a confirmed return from
 * VLESS can use the signed direct socket. All IPC stays on the worker.
 * A permit is still unusable until the retiring host has verifiably exited.
 */
internal class RestrictedManagementAdmission(
    private val policy: AdaptivePolicyBinding,
    private val material: OverlayRuntimeMaterial,
    private val detector: CellularHandoffEvidence,
    private val handoff: OverlayHandoff,
    private val current: () -> Owner?,
    private val elapsed: () -> Long,
    private val directSocket: DirectManagementSocket? = null,
) : AutoCloseable {
    data class Owner(
        val host: IEngineHost,
        val fence: OverlayHandoff.Fence,
        val epoch: Long,
        val nativeScope: String,
        val viaVless: Boolean,
    ) {
        override fun toString() = "RestrictedManagementAdmission.Owner([redacted])"
    }

    sealed interface Result {
        object Pending : Result
        object Refused : Result
        class Ready(val permit: OverlayHandoff.Permit) : Result
    }

    private val binder = Binder()
    private var started = false
    // begin and poll share one worker. Cancellation must never queue behind
    // a Binder transaction. Only one of cancellation and delivery may win.
    private val closed = AtomicBoolean()
    private var observed = -1L
    private var deadline = 0L
    private val request = AtomicReference<IRestrictedManagementCheck?>()
    private var proof: CellularModeEvidence.Proof? = null
    private var owner: Owner? = null

    private fun valid(now: Long): Boolean {
        val pinned = owner ?: return false
        return !closed.get() && now in observed until deadline && pinned == current() &&
            proof != null && detector.handoffProof(pinned.fence.scope, now) === proof &&
            handoff.eligible(policy, material, detector, pinned.viaVless, pinned.fence) === proof && !closed.get()
    }

    /** The host also verifies the owner, network, lease, and actual worker start. */
    @Synchronized fun begin(grant: AdaptiveStartAdmission.Result): Boolean {
        if (closed.get() || started) return false
        started = true
        val now = elapsed()
        if (!grant.allowed || grant.observedAtMs !in 0L..now || now > grant.latestStartMs ||
            grant.latestStartMs !in now..Decision.MAX_TIME ||
            grant.latestStartMs - grant.observedAtMs > AdaptiveProbeBudget.MAX_HANDOFF_MS) return false
        val plan = policy.restrictedNetBird ?: return false
        val bound = current() ?: return false
        val (scope, choice) = bound.fence
        val route = scope.route
        val detection = handoff.eligible(policy, material, detector, bound.viaVless, bound.fence) ?: return false
        if (bound.viaVless) {
            if (detection.mode != NetworkMode.CELLULAR || directSocket == null || plan.directReturnIPv4 == null) return false
        } else if (detection.mode != NetworkMode.CELLULAR_RESTRICTED ||
            !RestrictedManagementHost.validRequest(plan.overlayTag, material.namespace, plan.restrictedDetour,
                bound.epoch, bound.nativeScope)) return false
        observed = now
        deadline = minOf(now + 30_000L, scope.lease, choice.validUntil, detection.until)
        owner = bound
        proof = detection
        if (!valid(now)) return false
        var admitted = false
        try {
            if (bound.viaVless) {
                if (!beginDirect(bound, plan, grant)) return false
            } else {
                val remote = bound.host.beginRestrictedManagement(route.engine, binder, plan.overlayTag, material.namespace,
                    plan.restrictedDetour, bound.epoch, bound.nativeScope, deadline, grant.latestStartMs) ?: return false
                request.set(remote)
            }
            val after = elapsed()
            if (!valid(after)) return false
            observed = after
            admitted = true
            return true
        } catch (_: Exception) {
            return false
        } finally {
            // Even if the local dial lost its grant during IPC, a live remote
            // may already have been returned. Drain it on this worker.
            if (!admitted) close()
        }
    }

    private fun beginDirect(bound: Owner, plan: RestrictedNetBirdPolicy, grant: AdaptiveStartAdmission.Result): Boolean {
        val dial = directSocket ?: return false
        val address = plan.directReturnIPv4 ?: return false
        val scope = bound.fence.scope
        if (ManagedOverlay.managementOrigin(material.binding.address.managementURL) != plan.managementOrigin ||
            !RestrictedManagementHost.validDirectRequest(plan.overlayTag, material.namespace, plan.managementOrigin,
                address, bound.epoch, bound.nativeScope)) return false
        return dial.connect(plan, scope.handle, grant, deadline, { valid(elapsed()) }) { socket ->
            val descriptor = ParcelFileDescriptor.fromSocket(socket) ?: return@connect false
            descriptor.use {
                val before = elapsed()
                if (!it.fileDescriptor.valid() || !valid(before) ||
                    elapsed() !in before..minOf(grant.latestStartMs, deadline - 1) || closed.get()) return@use false
                val remote = bound.host.beginDirectReturn(scope.route.engine, binder, plan.overlayTag, material.namespace,
                    plan.managementOrigin, address, bound.epoch, bound.nativeScope, deadline, grant.latestStartMs,
                    it) ?: return@use false
                request.set(remote)
                true
            }
        }
    }

    @Synchronized fun poll(): Result {
        val remote = request.get() ?: return Result.Refused
        val before = elapsed()
        if (!valid(before)) return refuse()
        observed = before
        val status = runCatching { remote.take() }.getOrDefault(-1)
        val now = elapsed()
        if (!valid(now)) return refuse()
        observed = now
        if (status == 0) return Result.Pending
        if (status != 1) return refuse()
        val bound = checkNotNull(owner)
        val plan = checkNotNull(policy.restrictedNetBird)
        val target = if (bound.viaVless) plan.overlayTag else plan.restrictedDetour
        val path = OverlayHandoff.PathProof(bound.fence, checkNotNull(proof), target, now, deadline)
        if (!closed.compareAndSet(false, true)) return refuse()
        release()
        if (current() != owner) return Result.Refused
        val permit = handoff.prepare(policy, material, detector, bound.viaVless, path) ?: return Result.Refused
        return Result.Ready(permit)
    }

    private fun refuse(): Result {
        close()
        return Result.Refused
    }

    /** Handler-safe logical cancellation. close() drains the remote on a worker. */
    fun revoke() {
        closed.set(true)
        directSocket?.cancel()
    }

    override fun close() {
        revoke()
        release()
    }

    private fun release() {
        val remote = request.getAndSet(null)
        runCatching { remote?.cancel() }
    }
}
