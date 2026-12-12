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

    private class Window {
        val samples = ArrayDeque<Sample>(5)
        var lastAttempt = 0L
        var degradedAt: Long? = null
        var resetAt: Long? = null

        fun expire(now: Long) {
            while (samples.isNotEmpty() && now - samples.first().at >= WINDOW_MS) samples.removeFirst()
            if (degradedAt?.let { now - it >= WINDOW_MS } == true) degradedAt = null
        }

        fun quality(): Quality = classify(samples, degradedAt != null)
    }

    private val windows = LinkedHashMap<PathHealthKey, Window>()
    private var clock = 0L

    fun clear() {
        windows.clear()
        clock = 0
    }

    fun observe(key: PathHealthKey, attempt: Long, sampledAt: Long, now: Long, verdict: ProbeVerdict): Boolean {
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

    private companion object {
        fun classify(samples: List<Sample>, degraded: Boolean): Quality = when {
            degraded -> Quality.DEGRADED
            samples.takeLast(3).let { it.size == 3 && it.all(Sample::success) } -> Quality.STEADY
            else -> Quality.INSUFFICIENT
        }

        const val WINDOW_MS = 600_000L
        const val MAX_SAMPLE_AGE_MS = 30_000L
    }
}
