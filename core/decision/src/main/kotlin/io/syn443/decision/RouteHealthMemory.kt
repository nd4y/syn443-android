package io.syn443.decision

enum class ProbeVerdict {
    VERIFIED, CONFIRMED_PATH_FAILURE, PATH_AUTH_OR_CONFIGURATION,
    TARGET_FAILURE, COMMON_NETWORK_FAILURE, BUDGET_EXHAUSTED, CANCELLED, UNKNOWN,
}

data class PathHealthKey(val pathId: String, val intent: ExitClass, val metricGroup: String)
enum class PathReadiness { NO_EVIDENCE, VERIFIED, SUSPECT, QUARANTINED, REVALIDATE, HALF_OPEN, CONFIG_CHANGE_REQUIRED }
data class PathHealth(val readiness: PathReadiness, val retryAtMs: Long? = null)

/**
 * Local evidence scoped to an exact runtime context and comparison group.
 * The caller attributes a failure before recording it. A timeout at an
 * arbitrary destination, for example, is not a confirmed path failure.
 */
class RouteHealthMemory(private var context: Context) {
    private data class Trial(val attempt: Long, val untilMs: Long, val early: Boolean = false)
    private data class Entry(
        val attempt: Long,
        val observedAtMs: Long,
        val failures: Int,
        val retryAtMs: Long?,
        val requiresChange: Boolean,
        val trial: Trial? = null,
    )
    private data class FailureFence(
        val observedAtMs: Long,
        val failures: Int,
        val retryAtMs: Long?,
        val requiresChange: Boolean,
        val trialDeadlineMs: Long?,
    ) {
        fun withoutOwner() = Entry(
            0, observedAtMs, failures, retryAtMs, requiresChange,
            trialDeadlineMs?.let { Trial(attempt = 0, untilMs = it) },
        )
    }

    private val table = LinkedHashMap<PathHealthKey, Entry>(64)
    private var clock = 0L

    init { require(Decision.validContext(context)) }

    @Synchronized
    fun reset(next: Context) {
        require(Decision.validContext(next))
        if (context != next) {
            table.clear()
            context = next
        }
    }

    private fun validKey(key: PathHealthKey) = Decision.validId(key.pathId) && Decision.validId(key.metricGroup)

    private fun acceptsTime(nowMs: Long) = nowMs in clock..(Decision.MAX_TIME - 720_000)

    private fun advanceClock(nowMs: Long): Boolean {
        if (!acceptsTime(nowMs)) return false
        clock = nowMs
        return true
    }

    /** A changed native owner revokes positive evidence without forgiving compatible failure fences. */
    @Synchronized
    fun revokeVerified(current: Context, nowMs: Long): Boolean {
        if (current != context || !advanceClock(nowMs)) return false
        table.entries.removeAll { (_, entry) -> entry.failures == 0 && !entry.requiresChange }
        return true
    }

    /** The caller establishes compatibility. Copy failure fences, never positive evidence or old attempts. */
    @Synchronized
    fun forkFailureFences(current: Context, next: Context, nowMs: Long): RouteHealthMemory? {
        if (current != context || !Decision.validContext(next) || next.networkEpoch <= current.networkEpoch ||
            !advanceClock(nowMs)) return null
        val fork = RouteHealthMemory(next)
        fork.clock = nowMs
        for ((key, entry) in table) {
            if (entry.failures > 0 || entry.requiresChange) {
                val fence = FailureFence(
                    entry.observedAtMs, entry.failures, entry.retryAtMs, entry.requiresChange, entry.trial?.untilMs,
                )
                fork.table[key] = fence.withoutOwner()
            }
        }
        return fork
    }

    /** One half-open probe at a time. A late completion cannot open the fence. */
    @Synchronized
    fun beginRetry(current: Context, key: PathHealthKey, attempt: Long, nowMs: Long): Boolean =
        acquireRetry(current, key, attempt, nowMs) != null

    /** Exclusive monotonic deadline for the one accepted trial, shared with its native worker. */
    @Synchronized
    fun acquireRetry(current: Context, key: PathHealthKey, attempt: Long, nowMs: Long): Long? {
        if (current != context || !validKey(key) || attempt !in 1..Decision.MAX_TIME || !advanceClock(nowMs)) return null
        val old = table[key] ?: return null
        val retry = old.retryAtMs ?: return null
        if (nowMs < retry || attempt <= old.attempt || old.trial?.let { attempt <= it.attempt || nowMs < it.untilMs } == true) return null
        val trial = Trial(attempt, nowMs + 15_000)
        table[key] = old.copy(trial = trial)
        return trial.untilMs
    }

    /** One early probe per existing fence. A trial does not remove or shorten the fence. */
    @Synchronized
    internal fun beginEarlyRetry(current: Context, key: PathHealthKey, attempt: Long, nowMs: Long): Boolean {
        if (current != context || !validKey(key) || attempt !in 1..Decision.MAX_TIME || !advanceClock(nowMs)) return false
        val entry = table[key] ?: return false
        val retry = entry.retryAtMs ?: return false
        if (entry.requiresChange || entry.trial != null || nowMs >= retry || attempt <= entry.attempt) return false
        table[key] = entry.copy(trial = Trial(attempt, nowMs + 15_000, early = true))
        return true
    }

    @Synchronized
    internal fun ownsEarlySample(current: Context, key: PathHealthKey, attempt: Long, sampled: Long, nowMs: Long): Boolean {
        if (current != context || !validKey(key) || attempt !in 1..Decision.MAX_TIME || !advanceClock(nowMs)) return false
        val trial = table[key]?.trial ?: return false
        return trial.early && trial.attempt == attempt && sampled in trial.untilMs - 15_000..nowMs && nowMs < trial.untilMs
    }

    /** False means the result was not admitted and must not affect ranking. */
    @Synchronized
    fun record(current: Context, key: PathHealthKey, attempt: Long, nowMs: Long, verdict: ProbeVerdict): Boolean {
        if (current != context || !validKey(key) || attempt !in 1..Decision.MAX_TIME || !advanceClock(nowMs)) return false
        val old = table[key]
        if (old != null && (attempt <= old.attempt || old.requiresChange || old.retryAtMs != null &&
                old.trial?.let { attempt == it.attempt && nowMs < it.untilMs } != true)) return false
        val entry = when (verdict) {
            ProbeVerdict.VERIFIED -> Entry(attempt, nowMs, 0, null, false)
            ProbeVerdict.PATH_AUTH_OR_CONFIGURATION -> Entry(attempt, nowMs, 0, null, true)
            ProbeVerdict.CONFIRMED_PATH_FAILURE -> {
                val prior = if (old != null && nowMs - (old.retryAtMs ?: old.observedAtMs) < 120_000) old.failures else 0
                val failures = (prior + 1).coerceAtMost(7)
                val cooldownMs = when (failures) {
                    1 -> null
                    2 -> 30_000L
                    3 -> 60_000L
                    4 -> 120_000L
                    5 -> 240_000L
                    6 -> 480_000L
                    else -> 600_000L
                }
                val factor = 80 + ((key.pathId.hashCode().toLong() xor attempt xor current.networkEpoch) and Long.MAX_VALUE) % 41
                Entry(attempt, nowMs, failures, cooldownMs?.let { nowMs + (it * factor / 100).coerceIn(30_000, 600_000) }, false)
            }
            else -> return false
        }
        if (old == null && table.size == 64) {
            // Never evict an active fence to fit a new path.
            val oldest = table.entries.firstOrNull { (_, value) ->
                !value.requiresChange && value.retryAtMs?.let { nowMs < it } != true && value.trial?.let { nowMs < it.untilMs } != true
            } ?: return false
            table.remove(oldest.key)
        }
        table.remove(key)
        table[key] = entry
        return true
    }

    @Synchronized
    fun view(current: Context, key: PathHealthKey, nowMs: Long): PathHealth {
        if (current != context || !validKey(key) || !advanceClock(nowMs)) return PathHealth(PathReadiness.NO_EVIDENCE)
        return snapshot(key, nowMs)
    }

    /** A diagnostics read must not move the admission clock past an in-flight measurement. */
    @Synchronized
    internal fun inspect(current: Context, key: PathHealthKey, nowMs: Long): PathHealth {
        if (current != context || !validKey(key) || !acceptsTime(nowMs)) return PathHealth(PathReadiness.NO_EVIDENCE)
        return snapshot(key, nowMs)
    }

    private fun snapshot(key: PathHealthKey, nowMs: Long): PathHealth {
        val entry = table[key] ?: return PathHealth(PathReadiness.NO_EVIDENCE)
        if (entry.requiresChange) return PathHealth(PathReadiness.CONFIG_CHANGE_REQUIRED)
        val retry = entry.retryAtMs
        val trial = entry.trial
        return when {
            trial != null && nowMs < trial.untilMs -> PathHealth(PathReadiness.HALF_OPEN, trial.untilMs)
            retry != null && nowMs < retry -> PathHealth(PathReadiness.QUARANTINED, retry)
            retry != null || nowMs - entry.observedAtMs >= 120_000 -> PathHealth(PathReadiness.REVALIDATE, retry)
            entry.failures > 0 -> PathHealth(PathReadiness.SUSPECT)
            else -> PathHealth(PathReadiness.VERIFIED)
        }
    }
}
