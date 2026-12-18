package io.syn443.android.vpn

import io.syn443.health.Batch
import io.syn443.health.Failure
import io.syn443.health.Outcome
import io.syn443.health.Stage
import io.syn443.recovery.PhysicalProbeContext
import io.syn443.recovery.PhysicalTransport

/** Handler-confined. Only the first validation of a delayed Wi-Fi path can yield a wake. */
internal class LateWifiValidation {
    private class Window(val path: PhysicalProbeContext, val since: Long) {
        private var owner: NetworkApplyTiming.Owner? = null
        private var activation: Long? = null
        var lastTimeout: Long? = null

        fun accepts(next: NetworkApplyTiming.Owner?, revision: Long): Boolean {
            if (revision < 0 || revision == Long.MAX_VALUE || activation?.let { it != revision } == true) return false
            activation = revision
            // A metrics-only notification need not have an owner yet. It cannot supply proof.
            if (next == null) return true
            val earlier = owner
            if (next.session.isBlank() || next.generation <= 0 || next.generation == Long.MAX_VALUE ||
                next.epoch <= 0 || next.epoch == Long.MAX_VALUE ||
                earlier != null && (next.session != earlier.session || next.generation != earlier.generation ||
                    next.epoch < earlier.epoch)) return false
            owner = next
            return true
        }
    }

    private var window: Window? = null
    private var lastElapsed = -1L
    private var lastAllowance: Long? = null

    private fun advance(now: Long): Boolean {
        if (now < 0 || now < lastElapsed || now > Long.MAX_VALUE - FRESH_MS) {
            window = null
            return false
        }
        lastElapsed = now
        return true
    }

    private fun eligible(path: PhysicalProbeContext): Boolean =
        path.network.handle > 0 && path.linkSignature.isNotBlank() &&
            path.network.transport == PhysicalTransport.WIFI && !path.network.captive

    /** Called on a physical change or owner retirement. The cooldown survives both. */
    fun pathChanged(path: PhysicalProbeContext?, now: Long) {
        window = if (advance(now) && path != null && eligible(path) && !path.network.validated)
            Window(path, now) else null
    }

    /** Caller supplies only current, real, mandatory Internet batches, including non-timeout results. */
    fun observed(owner: NetworkApplyTiming.Owner, activation: Long, batch: Batch, now: Long) {
        if (!advance(now)) return
        val active = window ?: return
        val row = batch.observations.singleOrNull()
        if (!active.accepts(owner, activation) || batch.outcomes.singleOrNull() != Outcome.FAIL ||
            row == null || row.outcome != Outcome.FAIL || row.failure != Failure.TIMEOUT ||
            (row.stage != Stage.CONNECT && row.stage != Stage.RESOLVE)) {
            window = null
            return
        }
        active.lastTimeout = now
    }

    fun validated(
        previous: PhysicalProbeContext?, current: PhysicalProbeContext?,
        owner: NetworkApplyTiming.Owner?, activation: Long, now: Long,
    ): Boolean {
        if (!advance(now)) return false
        val active = window ?: return false
        if (previous == null || current == null || !eligible(previous) || !eligible(current) ||
            previous.network.validated || PhysicalProbeContext.pathChanged(active.path, previous) ||
            PhysicalProbeContext.pathChanged(previous, current) || !active.accepts(owner, activation)) {
            window = null
            return false
        }
        if (!current.network.validated) return false
        // Consume even a premature, ownerless or rate-limited first validation.
        window = null
        val timeout = active.lastTimeout ?: return false
        if (owner == null || now - active.since < MIN_WAIT_MS || now - timeout > FRESH_MS ||
            lastAllowance?.let { now - it < COOLDOWN_MS } == true) return false
        lastAllowance = now
        return true
    }

    private companion object {
        const val MIN_WAIT_MS = 15_000L
        const val FRESH_MS = 45_000L
        const val COOLDOWN_MS = 30_000L
    }
}
