package io.syn443.android.vpn

import io.syn443.identity.TimeWindow
import io.syn443.identity.TrustedTime
import io.syn443.policy.TrustedTime as PolicyTime

/** Revalidate the ordinary assignment even after the trial's own deadline.
 * A cold restore has the durable bounds but no in-memory confirmation. */
internal object LocalTrialBaselineTime {
    fun project(
        saved: LocalTrialJournal.Binding, assignment: TrustedTime, observed: TrustedTime?,
        boot: Int, elapsedMs: Long,
    ): TimeWindow? {
        val window = saved.verifiedWindow
        val start = window.observedElapsedMs
        if (boot != window.boot || elapsedMs !in start until window.restoreDeadlineMs ||
            window.restoreDeadlineMs > PolicyTime.MAX) return null

        val originalUpper = saved.restoreUntilMs - (window.restoreDeadlineMs - start)
        if (originalUpper != saved.trialUntilMs - (window.trialDeadlineMs - start) ||
            originalUpper !in saved.createdAtMs until saved.trialUntilMs) return null

        return try {
            // The journal only retained a floor for the lower bound. The two
            // endpoints can be farther apart than one TrustedTime permits.
            fun point(utc: Long) = TrustedTime(boot, start, utc, utc).window(boot, elapsedMs)
            val floor = point(saved.createdAtMs).lowerMs
            val ceiling = point(originalUpper).upperMs
            val policy = assignment.window(boot, elapsedMs)
            val confirmation = observed?.window(boot, elapsedMs) ?: policy
            val lower = maxOf(floor, policy.lowerMs, confirmation.lowerMs)
            val upper = maxOf(ceiling, policy.upperMs, confirmation.upperMs)
            // Require a common instant, but never use a smaller upper bound
            // to gain additional time for the restoration.
            if (lower > minOf(ceiling, policy.upperMs, confirmation.upperMs) ||
                upper >= saved.restoreUntilMs || upper - lower > 51_000L) null
            else TimeWindow(lower, upper)
        } catch (_: IllegalArgumentException) {
            null
        } catch (_: ArithmeticException) {
            null
        }
    }
}
