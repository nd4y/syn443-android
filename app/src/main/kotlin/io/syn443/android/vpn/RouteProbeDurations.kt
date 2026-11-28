package io.syn443.android.vpn

import org.json.JSONObject

/** Recent successful application probes for one concrete path and one route owner. */
internal class RouteProbeDurations private constructor(
    private val path: List<String>,
    private val samples: List<Sample>,
    private val priorAuthority: MeasurementContinuity? = null,
) {
    private data class Sample(val receipt: String?, val at: Long, val durationMs: Long)

    private val ordered = samples.sortedBy { it.durationMs }

    companion object {
        private const val WINDOW_MS = 15 * 60_000L
        private const val MAX_SAMPLES = 20

        fun append(previous: RouteProbeDurations?, path: List<String>, receipt: String, at: Long, durationMs: Long): RouteProbeDurations {
            val same = previous?.takeIf { it.path == path && at >= it.samples.last().at }
            if (same != null && same.samples.any { it.receipt == receipt }) return same
            val recent = same?.currentSamples().orEmpty().filter { at - it.at < WINDOW_MS }.takeLast(MAX_SAMPLES - 1)
            return RouteProbeDurations(path.toList(), recent + Sample(receipt, at, durationMs),
                same?.priorAuthority?.takeIf { it.valid })
        }
    }

    /** Snapshot only the measured durations and their original times. */
    fun measurementsOnly(): RouteProbeDurations = RouteProbeDurations(path, currentSamples().map { it.copy(receipt = null) })

    /** Keep bounded, chronological measurements and drop their old receipt IDs. */
    fun withPriorMeasurements(prior: RouteProbeDurations, authority: MeasurementContinuity): RouteProbeDurations {
        if (!authority.valid || path != prior.path || prior.samples.last().at >= samples.first().at) return this
        val recent = prior.samples.filter { samples.last().at - it.at < WINDOW_MS }
            .takeLast(MAX_SAMPLES - samples.size)
        if (recent.isEmpty()) return this
        return RouteProbeDurations(path, recent.map { it.copy(receipt = null) } + samples, authority)
    }

    private fun currentSamples() = if (priorAuthority?.valid != false) samples else samples.filter { it.receipt != null }

    fun summary(now: Long): JSONObject? {
        if (now < samples.last().at) return null
        val priorValid = priorAuthority?.valid != false
        val sorted = if (priorValid && now - samples.first().at < WINDOW_MS) ordered
            else ordered.filter { now - it.at < WINDOW_MS && (priorValid || it.receipt != null) }
        if (sorted.size < 2) return null
        fun percentile(percent: Int) = sorted[(sorted.size * percent + 99) / 100 - 1].durationMs
        return JSONObject().put("samples", sorted.size).put("p50Ms", percentile(50)).put("p95Ms", percentile(95))
    }
}
