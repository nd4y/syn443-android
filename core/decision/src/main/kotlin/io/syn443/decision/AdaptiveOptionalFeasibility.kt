package io.syn443.decision

/** Pure start-accounting model. FEASIBLE reserves nothing and grants no native,
 * route, lease or future-fault authority. There is deliberately no runtime caller. */
object AdaptiveOptionalFeasibility {
    private const val HOUR_MS = 3_600_000L
    enum class Result { FEASIBLE, INFEASIBLE, INVALID_SNAPSHOT }

    data class ReservedStart(val atMs: Long, val routine: Boolean) {
        override fun toString() = "ReservedStart([redacted])"
    }

    /** Complete coverage is a caller declaration about already-known, fixed,
     * not-yet-charged starts. An omitted unknown future event cannot be inferred.
     * A shorter coverage interval is representable but cannot prove feasibility. */
    class FixedSchedule(val observedAtMs: Long, val completeThroughMs: Long,
        reservations: List<ReservedStart>) {
        internal val starts: List<ReservedStart>
        init {
            require(observedAtMs in 0..(Decision.MAX_TIME - HOUR_MS))
            require(completeThroughMs in observedAtMs..(observedAtMs + HOUR_MS))
            val count = reservations.size
            require(count in 0..128)
            val copy = ArrayList<ReservedStart>(count)
            var previous = observedAtMs
            for (index in 0 until count) {
                val entry = reservations[index]
                require(entry.atMs > previous && entry.atMs <= completeThroughMs)
                copy.add(ReservedStart(entry.atMs, entry.routine))
                previous = entry.atMs
            }
            starts = java.util.Collections.unmodifiableList(copy)
        }
        override fun toString() = "FixedSchedule([redacted])"
    }

    /** The caller must independently bind both snapshots to the same boot/owner;
     * equal numeric clock values cannot prove that ownership. The exact captured
     * clock must match both immutable inputs. Never rebase a
     * different boot or discard prepaid future rows to make an insertion fit.
     * All original starts must first be feasible without the optional insertion.
     * Replaying at unchanged timestamps proves only the supplied full next hour:
     * the optional start expires at its inclusive end under the existing budget. */
    fun evaluate(checkpoint: AdaptiveProbeBudget.Checkpoint, nowMs: Long,
        schedule: FixedSchedule): Result {
        if (nowMs !in 0..(Decision.MAX_TIME - HOUR_MS) || checkpoint.clockSealed ||
            checkpoint.observedAtMs != nowMs || schedule.observedAtMs != nowMs ||
            schedule.completeThroughMs != nowMs + HOUR_MS) return Result.INVALID_SNAPSHOT
        val baseline = AdaptiveProbeBudget.restore(checkpoint, nowMs, sameBoot = true)
        for (start in schedule.starts)
            if (!baseline.start(start.atMs, start.routine)) return Result.INVALID_SNAPSHOT
        val candidate = AdaptiveProbeBudget.restore(checkpoint, nowMs, sameBoot = true)
        if (!candidate.start(nowMs, routine = true)) return Result.INFEASIBLE
        for (start in schedule.starts)
            if (!candidate.start(start.atMs, start.routine)) return Result.INFEASIBLE
        return Result.FEASIBLE
    }
}
