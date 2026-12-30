package io.syn443.android.vpn

import io.syn443.host.NativeDispatchOwner.DispatchReceipt
import java.util.concurrent.atomic.AtomicLong

/** In-process evidence between two independently confirmed runtime captures.
 * Keep no assignment, controller callbacks or reference to the first capture. */
internal class LocalTrialRuntimePin private constructor(running: LocalTrialRuntime, val sampledMs: Long) {
    val owner: DispatchReceipt = running.owner
    val generation = running.generation
    val activation = running.activation
    val boot = running.boot
    // A dispatch may already have moved past the epoch reserved at startup.
    val networkEpoch = running.networkEpoch
    val baselineHash = running.baselineHash
    val requiredCount = running.requiredCount
    val leaseDeadlineMs = running.leaseDeadlineMs
    private val observed = AtomicLong(sampledMs)

    fun close() {
        observed.set(-1L)
    }

    /** Only the local lifetime. A new runtime must still pass matches(). */
    fun live(at: Long): Boolean {
        while (true) {
            val prior = observed.get()
            if (prior < 0L) return false
            if (at < prior || at >= leaseDeadlineMs) {
                close()
                return false
            }
            if (observed.compareAndSet(prior, at)) return true
        }
    }

    fun matches(running: LocalTrialRuntime, at: Long): Boolean {
        if (!live(at) || !running.current() || running.owner !== owner ||
            running.generation != generation || running.activation != activation || running.boot != boot ||
            running.networkEpoch != networkEpoch || running.baselineHash != baselineHash ||
            running.requiredCount != requiredCount || running.leaseDeadlineMs != leaseDeadlineMs ||
            !running.current()) {
            close()
            return false
        }
        // A concurrent close while checking the second snapshot always wins.
        return observed.get() >= 0L
    }

    override fun toString() = "LocalTrialRuntimePin([redacted])"

    companion object {
        fun capture(running: LocalTrialRuntime, at: Long): LocalTrialRuntimePin? {
            if (at < 0L || !running.current() || at >= running.leaseDeadlineMs) return null
            return LocalTrialRuntimePin(running, at).takeIf { running.current() }
        }
    }
}
