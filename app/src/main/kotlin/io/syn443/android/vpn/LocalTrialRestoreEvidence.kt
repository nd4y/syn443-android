package io.syn443.android.vpn

import io.syn443.health.Batch
import io.syn443.health.Outcome
import io.syn443.health.Stage
import io.syn443.policy.Check
import java.util.concurrent.atomic.AtomicReference

/** One READY, one scheduled mandatory batch. Batch is positional and contains no IDs.
 * The caller supplies the actual CheckJob input and fences the owner and path. */
internal class LocalTrialRestoreEvidence(
    planned: List<Check>, private val readyMs: Long, private val deadlineMs: Long,
) {
    private val pending = AtomicReference(planned.takeIf { it.size in 1..8 }?.toList())

    fun complete(
        targets: List<Check>, result: Batch?, synthetic: Boolean, samePath: Boolean,
        started: Long, completed: Long, now: Long,
    ): BooleanArray? {
        val plan = pending.getAndSet(null) ?: return null
        if (synthetic || !samePath || readyMs < 0 || started < readyMs || completed < started ||
            completed - started >= BATCH_MS || !FinalTcpRecheck.freshResponse(completed, now) ||
            now >= deadlineMs || plan != targets || result == null ||
            result.outcomes.size != plan.size || result.observations.size != plan.size) return null

        val ids = HashSet<String>()
        val values = BooleanArray(plan.size)
        for ((index, check) in plan.withIndex()) {
            if (!check.required || !ID.matches(check.id) || !ids.add(check.id)) return null
            try {
                check.https204Uri()
            } catch (_: IllegalArgumentException) {
                return null
            }
            val row = result.observations[index]
            // CheckJob also reports FAIL for an exception after entering RESPONSE.
            // Only a completed HTTP verdict distinguishes a negative from no evidence.
            if (row.outcome != result.outcomes[index] || row.stage != Stage.RESPONSE || row.failure != null)
                return null
            values[index] = when (row.outcome) {
                Outcome.PASS -> true
                Outcome.FAIL -> false
                else -> return null
            }
        }
        return values
    }

    override fun toString() = "LocalTrialRestoreEvidence([redacted])"

    private companion object {
        val ID = Regex("[a-zA-Z0-9_-]{1,48}")
        const val BATCH_MS = 30_000L // PolicyChecks uses the standard CheckJob limit.
    }
}
