package io.syn443.android.vpn

import android.os.Binder
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Process
import android.os.SystemClock
import io.syn443.decision.AdaptiveProbeBudget
import io.syn443.decision.Decision
import io.syn443.policy.Policy
import io.syn443.policy.RestrictedNetBirdPolicy
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

internal interface RestrictedManagementNative {
    fun probe(): Boolean
    fun consume(): Boolean
    fun cancel()
}

/** One private control-path observation. It cannot switch a peer or stop the
 * engine. The controller still owns policy, detector and budget admission. */
internal class RestrictedManagementHost(
    private val owner: IBinder,
    private val deadline: Long,
    private val latestStartMs: Long,
    private val worker: Executor,
    private val current: () -> Boolean,
    private val retired: (RestrictedManagementHost) -> Unit,
    private val clock: () -> Long = SystemClock::elapsedRealtime,
    private val sameUid: () -> Boolean = { Binder.getCallingUid() == Process.myUid() },
) : IRestrictedManagementCheck.Stub(), AutoCloseable {
    private enum class Phase { NEW, PROBING, OBSERVED, CONSUMING, PASSED, CLOSED }

    private val created = clock()
    private val phase = AtomicReference(Phase.NEW)
    private val native = AtomicReference<RestrictedManagementNative?>()
    private val tasks = AtomicInteger()
    private val released = AtomicBoolean()
    private val main = Handler(Looper.getMainLooper())
    private val expiry = Runnable { close() }
    private val death = IBinder.DeathRecipient { close() }
    private var linked = false

    private fun live(): Boolean = phase.get() != Phase.CLOSED && owner.isBinderAlive &&
        clock() in created until deadline && current()

    fun begin(factory: () -> RestrictedManagementNative?): Boolean {
        if (!phase.compareAndSet(Phase.NEW, Phase.PROBING)) return false
        tasks.incrementAndGet()
        return try {
            check(sameUid() && validWindow(created, deadline, latestStartMs) && live())
            owner.linkToDeath(death, 0)
            linked = true
            check(live() && main.postDelayed(expiry, deadline - clock()))
            dispatch(Phase.PROBING, Phase.OBSERVED) {
                if (clock() > latestStartMs) return@dispatch false
                val handle = factory() ?: return@dispatch false
                native.set(handle)
                live() && clock() <= latestStartMs && handle.probe()
            }
        } catch (_: Exception) {
            close()
            false
        } finally {
            finished()
        }
    }

    // Factory lookup, TLS and final native leaf verification can all block.
    // Only cancellation may enter Go on a Binder or lifecycle thread.
    private fun dispatch(from: Phase, to: Phase, operation: () -> Boolean): Boolean {
        tasks.incrementAndGet()
        try {
            worker.execute {
                try {
                    if (!runCatching { live() && operation() && live() }.getOrDefault(false) ||
                        !phase.compareAndSet(from, to)) close()
                } finally {
                    finished()
                }
            }
        } catch (_: Exception) {
            close()
            finished()
            return false
        }
        return phase.get() != Phase.CLOSED
    }

    override fun take(): Int {
        if (!sameUid()) return -1
        if (!live()) { close(); return -1 }
        return when (phase.get()) {
            Phase.OBSERVED -> {
                if (phase.compareAndSet(Phase.OBSERVED, Phase.CONSUMING)) {
                    dispatch(Phase.CONSUMING, Phase.PASSED) { native.get()?.consume() == true }
                }
                if (phase.get() == Phase.CLOSED) -1 else 0
            }
            Phase.PASSED -> {
                if (!phase.compareAndSet(Phase.PASSED, Phase.CLOSED)) return -1
                val accepted = owner.isBinderAlive && clock() in created until deadline && current()
                releaseIfClosed()
                if (accepted) 1 else -1
            }
            Phase.PROBING, Phase.CONSUMING -> 0
            else -> -1
        }
    }

    override fun cancel() { if (sameUid()) close() }

    override fun close() {
        phase.set(Phase.CLOSED)
        releaseIfClosed()
    }

    private fun finished() {
        tasks.decrementAndGet()
        releaseIfClosed()
    }

    private fun releaseIfClosed() {
        if (phase.get() != Phase.CLOSED) return
        // A cancelled factory can return late. Its own finally cancels the
        // newly published handle. Retain the slot until all work has exited.
        runCatching { native.getAndSet(null)?.cancel() }
        if (tasks.get() == 0 && released.compareAndSet(false, true)) {
            main.removeCallbacks(expiry)
            if (linked) runCatching { owner.unlinkToDeath(death, 0) }
            retired(this)
        }
    }

    companion object {
        private val scopePattern = Regex("[a-f0-9]{64}")
        private const val PREFIX = "managed-netbird/"

        fun validRequest(tag: String, namespace: String, detour: String, nativeEpoch: Long, scope: String): Boolean =
            RestrictedNetBirdPolicy.isGraphTag(detour) && tag != detour && validPeer(tag, namespace, nativeEpoch, scope)

        fun validDirectRequest(tag: String, namespace: String, origin: String, address: String, nativeEpoch: Long,
                               scope: String): Boolean = validPeer(tag, namespace, nativeEpoch, scope) &&
            RestrictedNetBirdPolicy.validDirectReturnTarget(origin, address)

        private fun validPeer(tag: String, namespace: String, nativeEpoch: Long, scope: String): Boolean =
            RestrictedNetBirdPolicy.isGraphTag(tag) &&
                nativeEpoch in 1L..Decision.MAX_TIME && scopePattern.matches(scope) &&
                namespace.length == PREFIX.length + 43 && namespace.startsWith(PREFIX) &&
                runCatching { Policy.decode64(namespace.substring(PREFIX.length)).size == 32 }.getOrDefault(false)

        fun validWindow(now: Long, deadline: Long, latestStartMs: Long): Boolean =
            now >= 0 && deadline in 1L..Decision.MAX_TIME && deadline - now in 1L..30_000L &&
                latestStartMs in now..Decision.MAX_TIME && latestStartMs - now <= AdaptiveProbeBudget.MAX_HANDOFF_MS
    }
}
