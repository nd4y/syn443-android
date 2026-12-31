package io.syn443.android.vpn

import io.syn443.decision.AdaptiveProbeBudget
import io.syn443.decision.Decision
import java.util.concurrent.CompletableFuture

/** Only the read-only preview may be polled. A competing start can still win
 * between preview and request. Never retry a rejected or uncertain charge. */
internal object LocalTrialProbeAdmission {
    // Five seconds of spacing, one prepaid handoff and bounded scheduling slack.
    private const val WAIT_MS = 7_000L
    private const val POLL_MS = 100L

    fun reserve(
        budget: AdaptiveStartAdmission, startedMs: Long, deadlineMs: Long,
        current: () -> Boolean, confirmed: () -> Boolean,
        await: (CompletableFuture<AdaptiveStartAdmission.Result>, Long) -> AdaptiveStartAdmission.Result?,
        pause: (Long) -> Unit = { Thread.sleep(it) },
    ): Long? {
        LocalTrialPreflight.worker()
        if (startedMs < 0L || deadlineMs !in 1L..Decision.MAX_TIME || deadlineMs - startedMs !in 1L..20_000L)
            return null
        var last = startedMs
        fun live() = !Thread.currentThread().isInterrupted && !budget.invalidated() && current()
        fun sample(): Long? {
            if (!live()) return null
            val now = budget.currentTimeMs()
            if (now !in last until deadlineMs) return null
            last = now
            return now
        }

        try {
            var now = sample() ?: return null
            val until = minOf(deadlineMs, now + WAIT_MS)
            var remaining = WAIT_MS / POLL_MS
            while (!budget.canStart(now, routine = false)) {
                if (remaining-- <= 0L || !live()) return null
                pause(minOf(POLL_MS, until - now))
                now = sample() ?: return null
                if (now >= until) return null
            }

            // Re-read the same committed assignment, restart capacity and physical
            // network after waiting. This lookup can itself outlive the request.
            if (!live() || !confirmed()) return null
            val at = sample() ?: return null
            if (at >= until || !budget.canStart(at, routine = false) || !live()) return null
            val admission = CompletableFuture<AdaptiveStartAdmission.Result>()
            if (!budget.request(at, routine = false) { admission.complete(it) }) return null
            val outcome = await(admission, deadlineMs) ?: return null
            val received = sample() ?: return null
            val latest = minOf(outcome.latestStartMs, deadlineMs - 1L, received + AdaptiveProbeBudget.MAX_HANDOFF_MS)
            if (!outcome.allowed || outcome.observedAtMs < at || received !in outcome.observedAtMs..latest ||
                !TrialServiceHost.validWindow(received, deadlineMs, latest) || !live()) return null
            return latest
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            return null
        } catch (_: Exception) {
            return null
        }
    }
}
