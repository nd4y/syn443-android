package io.syn443.android.vpn

import android.net.Network
import android.os.Looper
import android.os.SystemClock
import io.syn443.decision.AdaptiveProbeBudget
import io.syn443.policy.RestrictedNetBirdPolicy
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.util.concurrent.ForkJoinPool
import java.util.concurrent.atomic.AtomicReference

/**
 * Worker-only TCP dial for one admitted check. The handoff may duplicate the
 * descriptor synchronously. It must not keep this Socket or send data on it.
 * A successful handoff alone says nothing about the peer's identity or health.
 */
internal class DirectManagementSocket(
    private val handle: Long,
    private val protect: (Socket) -> Boolean,
    private val bind: (Socket) -> Unit,
    private val elapsed: () -> Long,
    private val open: () -> Socket,
) {
    constructor(network: Network, protect: (Socket) -> Boolean, elapsed: () -> Long = SystemClock::elapsedRealtime) :
        this(network.networkHandle, protect, { network.bindSocket(it) }, elapsed, { Socket(Proxy.NO_PROXY) })

    private enum class Phase { NEW, PREPARING, CONNECTING, HANDOFF, DONE }
    private val phase = AtomicReference(Phase.NEW)
    private val active = AtomicReference<Socket?>()

    fun cancel() {
        // Never race descriptor duplication in protect, bind or handoff.
        // The worker owns cleanup outside the blocking connect, even when a
        // cancellation invalidates the result of an in-flight Binder call.
        if (phase.getAndSet(Phase.DONE) == Phase.CONNECTING) {
            runCatching { ForkJoinPool.commonPool().execute { release() } }
        }
    }

    private fun release() {
        // shutdownInput/Output would also affect a descriptor held by the host.
        active.getAndSet(null)?.let { runCatching { it.close() } }
    }

    fun connect(
        plan: RestrictedNetBirdPolicy,
        expectedHandle: Long,
        grant: AdaptiveStartAdmission.Result?,
        deadline: Long,
        current: () -> Boolean,
        handoff: (Socket) -> Boolean,
    ): Boolean {
        if (!phase.compareAndSet(Phase.NEW, Phase.PREPARING)) return false
        try {
            val literal = plan.directReturnIPv4 ?: return false
            if (handle <= 0 || expectedHandle != handle || grant == null || !grant.allowed ||
                grant.observedAtMs < 0 || grant.latestStartMs < grant.observedAtMs ||
                grant.latestStartMs - grant.observedAtMs > AdaptiveProbeBudget.MAX_HANDOFF_MS ||
                Looper.myLooper() == Looper.getMainLooper() || Thread.currentThread().name.startsWith("Binder:")) return false

            var observed = grant.observedAtMs
            fun sample(): Long {
                val now = elapsed()
                val state = phase.get()
                check(state != Phase.DONE && !Thread.currentThread().isInterrupted &&
                    now >= observed && RestrictedManagementHost.validWindow(now, deadline, grant.latestStartMs) &&
                    (state == Phase.HANDOFF || now < grant.latestStartMs))
                observed = now
                return now
            }
            fun guard(): Long {
                sample()
                check(current())
                return sample()
            }

            // The policy parser accepts only canonical, public IPv4 literals.
            val ip = InetAddress.getByAddress(literal.split('.').map { it.toInt().toByte() }.toByteArray())
            val target = InetSocketAddress(ip, 443)
            guard()
            val socket = open()
            active.set(socket)
            fun requireFreshSocket() {
                check(!socket.isClosed && !socket.isConnected)
                guard()
            }
            requireFreshSocket()
            // Socket(Proxy.NO_PROXY) is lazy. Like Network.bindSocket, read
            // a socket option to allocate the fd before VpnService.protect.
            socket.reuseAddress
            requireFreshSocket()
            if (!protect(socket)) return false
            requireFreshSocket()
            bind(socket)
            requireFreshSocket()
            if (!phase.compareAndSet(Phase.PREPARING, Phase.CONNECTING)) return false
            val remaining = minOf(deadline, grant.latestStartMs) - guard()
            if (remaining <= 0) return false // Socket.connect(..., 0) waits forever.
            socket.connect(target, remaining.toInt())
            if (!phase.compareAndSet(Phase.CONNECTING, Phase.HANDOFF)) return false
            if (!socket.isConnected || socket.isClosed || socket.inetAddress != ip || socket.port != 443) return false
            guard()
            if (!handoff(socket)) return false
            guard()
            return phase.compareAndSet(Phase.HANDOFF, Phase.DONE)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            return false
        } catch (_: Exception) {
            return false
        } finally {
            phase.set(Phase.DONE)
            release()
        }
    }

    override fun toString() = "DirectManagementSocket([redacted])"
}
