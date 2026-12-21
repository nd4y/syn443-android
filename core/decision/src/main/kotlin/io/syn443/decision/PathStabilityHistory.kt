package io.syn443.decision

/** Recent, attributable checks within one live route coordinator and native owner. */
class PathStabilityHistory {
    enum class Quality { INSUFFICIENT, STEADY, DEGRADED }

    internal data class Sample(val at: Long, val success: Boolean)
    data class Assessment(val quality: Quality, val samples: Int)

    /** Frozen at the selected acknowledgement. Reading it cannot advance the live history clock. */
    class Snapshot internal constructor(
        private val capturedAt: Long,
        private val samples: List<Sample>,
        private val degradedAt: Long?,
    ) {
        fun at(now: Long): Assessment? {
            if (now !in capturedAt..Decision.MAX_TIME) return null
            val current = samples.filter { now - it.at < WINDOW_MS }
            val degraded = degradedAt != null && now - degradedAt < WINDOW_MS
            return Assessment(classify(current, degraded), current.size)
        }
    }

    // The last five still exclusively drive degradation, recovery and the UI.
    // Rank evidence lives and expires with the very same scoped owner/window.
    private data class Measurement(val attempt: Long, val at: Long, val latencyMs: Long?)
    private data class Rank(val latestBand: Long, val p95Band: Long, val confidence: Int)
    private class Window {
        val samples = ArrayDeque<Sample>(5)
        val measurements = ArrayDeque<Measurement>(20)
        var lastAttempt = 0L
        var degradedAt: Long? = null
        var resetAt: Long? = null

        fun expire(now: Long) {
            while (samples.isNotEmpty() && now - samples.first().at >= WINDOW_MS) samples.removeFirst()
            while (measurements.isNotEmpty() && now - measurements.first().at >= WINDOW_MS) measurements.removeFirst()
            if (degradedAt?.let { now - it >= WINDOW_MS } == true) degradedAt = null
        }

        fun quality(): Quality = classify(samples, degradedAt != null)

        fun steadyRank(): Rank? {
            val last = measurements.lastOrNull() ?: return null
            val latest = last.latencyMs ?: return null
            if (last.attempt != lastAttempt || quality() != Quality.STEADY) return null
            val successes = measurements.mapNotNull { it.latencyMs }.sorted()
            val trailing = measurements.takeLastWhile { it.latencyMs != null }.size
            if (Decision.stabilityClass(measurements.size.toLong(), trailing.toLong(),
                    (measurements.size - successes.size).toLong(), false) != 0) return null
            // A permitted loss at exactly 1/20 cannot lend pre-failure
            // confidence to a newly recovered path (nor demote its rival).
            val confidence = Decision.confidenceClass(successes.size.toLong())
            if (confidence != Decision.confidenceClass(trailing.toLong())) return null
            val p95 = successes[(95 * successes.size + 99) / 100 - 1]
            return Rank(Decision.latencyBand(latest), Decision.latencyBand(p95), confidence)
        }
    }

    private val windows = LinkedHashMap<PathHealthKey, Window>()
    private var clock = 0L

    fun clear() {
        windows.clear()
        clock = 0
    }

    fun observe(key: PathHealthKey, attempt: Long, sampledAt: Long, now: Long, verdict: ProbeVerdict): Boolean =
        record(key, attempt, sampledAt, now, verdict, null)

    /** A full, comparable native probe only. No extra samples are inferred from a selection ACK. */
    fun observeVerified(key: PathHealthKey, attempt: Long, sampledAt: Long, now: Long, latencyMs: Long): Boolean =
        latencyMs in 0..11_999 && record(key, attempt, sampledAt, now, ProbeVerdict.VERIFIED, latencyMs)

    private fun record(key: PathHealthKey, attempt: Long, sampledAt: Long, now: Long,
                       verdict: ProbeVerdict, latencyMs: Long?): Boolean {
        val success = when (verdict) {
            ProbeVerdict.VERIFIED -> true
            ProbeVerdict.CONFIRMED_PATH_FAILURE -> false
            else -> return false
        }
        if (now !in clock..Decision.MAX_TIME || sampledAt !in 0..now || now - sampledAt > MAX_SAMPLE_AGE_MS ||
            attempt !in 1..Decision.MAX_TIME) return false
        clock = now
        val previous = windows[key]
        if (previous != null && (attempt <= previous.lastAttempt ||
                previous.resetAt?.let { sampledAt <= it } == true ||
                previous.samples.lastOrNull()?.let { sampledAt < it.at } == true)) return false
        val window = previous ?: Window()
        if (previous == null && windows.size >= 64) {
            val oldest = windows.entries.firstOrNull { (_, entry) ->
                entry.expire(now)
                entry.degradedAt == null && entry.resetAt?.let { now - it > MAX_SAMPLE_AGE_MS } != false
            } ?: return false
            windows.remove(oldest.key)
        }
        window.expire(now)
        if (window.samples.size == 5) window.samples.removeFirst()
        window.samples.addLast(Sample(sampledAt, success))
        if (!success || latencyMs != null) {
            if (window.measurements.size == 20) window.measurements.removeFirst()
            window.measurements.addLast(Measurement(attempt, sampledAt, latencyMs))
        }
        window.lastAttempt = attempt
        if (!success && window.samples.count { !it.success } >= 3) window.degradedAt = sampledAt
        if (success && window.samples.size >= 3 && window.samples.takeLast(3).all(Sample::success)) {
            window.degradedAt = null
        }
        windows.remove(key)
        windows[key] = window
        return true
    }

    /** Drops only the current quality samples, preserving stale-result rejection for this path. */
    fun resetAdvisory(key: PathHealthKey, now: Long): Boolean {
        if (now !in clock..Decision.MAX_TIME) return false
        val window = windows[key] ?: return false
        clock = now
        window.samples.clear()
        window.measurements.clear()
        window.degradedAt = null
        window.resetAt = now
        return true
    }

    /** A rejected, late or unrelated sample must not inherit another attempt's confidence. */
    fun selectedSnapshot(key: PathHealthKey, attempt: Long, now: Long): Snapshot? {
        if (now !in clock..Decision.MAX_TIME) return null
        val window = windows[key] ?: return null
        if (window.lastAttempt != attempt || window.samples.lastOrNull()?.success != true) return null
        return Snapshot(now, window.samples.toList(), window.degradedAt)
    }

    fun quality(key: PathHealthKey, now: Long): Quality {
        if (now !in clock..Decision.MAX_TIME) return Quality.INSUFFICIENT
        clock = now
        val window = windows[key] ?: return Quality.INSUFFICIENT
        window.expire(now)
        return window.quality()
    }

    /** The caller must already have proved comparable setup and fresh, eligible ownership. */
    fun strongerConfidence(candidate: PathHealthKey, attempt: Long, active: PathHealthKey,
                           activeAt: Long, now: Long): Boolean {
        if (candidate.pathId == active.pathId || candidate.metricGroup != active.metricGroup ||
            candidate.intent != active.intent || now !in clock..Decision.MAX_TIME) return false
        val reserve = windows[candidate] ?: return false
        val current = windows[active] ?: return false
        if (reserve.lastAttempt != attempt || current.measurements.lastOrNull()?.at != activeAt ||
            now - activeAt !in 0..120_000) return false
        clock = now
        reserve.expire(now)
        current.expire(now)
        val sampled = reserve.measurements.lastOrNull()?.at ?: return false
        if (now - sampled > MAX_SAMPLE_AGE_MS) return false
        val a = reserve.steadyRank() ?: return false
        val b = current.steadyRank() ?: return false
        return a.latestBand == b.latestBand && a.p95Band == b.p95Band && a.confidence < b.confidence
    }

    private companion object {
        fun classify(samples: List<Sample>, degraded: Boolean): Quality {
            // Three attributed failures trigger recovery independently. Clearing that
            // alarm after three successes does not yet prove statistical stability.
            if (degraded) return Quality.DEGRADED
            val rank = Decision.stabilityClass(samples.size.toLong(),
                samples.takeLastWhile(Sample::success).size.toLong(), samples.count { !it.success }.toLong(), false)
            return if (rank == 0) Quality.STEADY else Quality.INSUFFICIENT
        }

        const val WINDOW_MS = 600_000L
        const val MAX_SAMPLE_AGE_MS = 30_000L
    }
}
