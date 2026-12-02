package io.syn443.android.vpn

import io.syn443.identity.TrustedTime
import io.syn443.policy.Verified
import io.syn443.policy.VerifiedAssignedRouteDiagnosticPermit

/** One worker-captured committed assignment. The hot gate performs no journal,
 * key, network or wall-clock reads. A replacement authority never renews it. */
internal class AssignedRouteDiagnosticAuthority private constructor(
    val permit: VerifiedAssignedRouteDiagnosticPermit,
    private val active: Verified,
    val activation: Long,
    val device: String,
    val thumbprint: String,
    val created: Long,
    val deadline: Long,
    private val boot: Int,
    private val time: TrustedTime,
    private val ownerCurrent: () -> Boolean,
) {
    private val claimed = java.util.concurrent.atomic.AtomicBoolean()
    fun claim(now: Long) = current(now) && claimed.compareAndSet(false, true)

    fun current(now: Long): Boolean = runCatching {
        now in created until deadline && ownerCurrent() && time.window(boot, now).let {
            permit.matchesActivePolicy(active, device, thumbprint, it.lowerMs, it.upperMs)
        }
    }.getOrDefault(false)

    fun resolve(scope: io.syn443.recovery.RouteScope, now: Long): Boolean {
        if (scope.activation != activation || !current(now)) return false
        val window = time.window(boot, now)
        return RouteSnapshot.resolveAssignedRoute(scope, permit.route, active, device, thumbprint,
            window.lowerMs, window.upperMs) != null
    }

    override fun toString() = "AssignedRouteDiagnosticAuthority([redacted])"

    companion object {
        fun capture(permit: VerifiedAssignedRouteDiagnosticPermit, active: Verified,
                    activation: Long, device: String, thumbprint: String,
                    boot: Int, time: TrustedTime, now: Long, managedDeadline: Long,
                    ownerCurrent: () -> Boolean): AssignedRouteDiagnosticAuthority? = runCatching {
            require(now in 0L..Long.MAX_VALUE - 30_000 && managedDeadline > now && ownerCurrent())
            fun allowed(at: Long) = time.window(boot, at).let {
                permit.matchesActivePolicy(active, device, thumbprint, it.lowerMs, it.upperMs)
            }
            require(allowed(now))
            // Find a bounded BOOTTIME cutoff whose entire conservative clock
            // window still fits. Adding expiresAt-upper alone loses drift.
            var low = now
            var high = minOf(managedDeadline, now + 30_000)
            while (low < high) {
                val middle = low + (high - low + 1) / 2
                if (runCatching { allowed(middle) }.getOrDefault(false)) low = middle else high = middle - 1
            }
            require(low > now)
            AssignedRouteDiagnosticAuthority(permit, active, activation, device, thumbprint,
                now, low, boot, time, ownerCurrent).also { require(it.current(now)) }
        }.getOrNull()
    }
}
