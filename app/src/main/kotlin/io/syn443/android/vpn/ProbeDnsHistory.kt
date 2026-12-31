package io.syn443.android.vpn

import io.syn443.health.Batch as ProbeResult
import io.syn443.health.Failure
import io.syn443.health.Outcome
import io.syn443.health.Stage

/**
 * One service-side marker for mandatory health checks on the current TUN.
 * A physical path token survives capability changes but not a link replacement.
 * No DNS name, answer, network handle or timestamp is retained.
 *
 * Only the service handler touches the history. Workers receive a Boolean.
 */
internal class ProbeDnsHistory {
    class Batch internal constructor(
        internal val path: PhysicalPathToken,
        internal val generation: Long,
        internal val activation: Long,
        internal val configHash: String,
        val refresh: Boolean,
    )

    private var last: Batch? = null
    private var pending = false

    fun prepare(
        path: PhysicalPathToken?,
        generation: Long,
        activation: Long,
        configHash: String,
        supervised: Boolean,
    ): Batch? {
        if (path == null || !supervised) return null
        val before = last
        val refresh = before != null && (pending || before.path !== path ||
            before.generation != generation || before.activation != activation || before.configHash != configHash)
        return Batch(path, generation, activation, configHash, refresh)
    }

    /** A rejected dispatch has consumed no lookup. */
    fun admitted(batch: Batch?) {
        if (batch == null) return
        last = batch
        pending = batch.refresh
    }

    /** Keep a failed lookup pending. A later TLS failure still proves DNS finished. */
    fun completed(batch: Batch?, result: ProbeResult) {
        if (batch == null || last !== batch || !pending || !result.complete ||
            result.observations.isEmpty() || result.observations.size != result.outcomes.size) return
        for (observation in result.observations) {
            if (observation.outcome == Outcome.PASS) continue
            if (observation.failure == Failure.DNS) return
            when (observation.stage) {
                Stage.CONNECT, Stage.TLS, Stage.REQUEST, Stage.RESPONSE -> continue
                else -> return
            }
        }
        pending = false
    }

    fun clear() {
        last = null
        pending = false
    }
}
