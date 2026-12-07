package io.syn443.recovery

/** Backoff for validating a live path, using its owner's monotonic clock. */
class RequiredHealthBackoff {
    private var attempt = 0
    private var retryAtMs = 0L

    fun ready(nowMs: Long): Boolean = nowMs >= retryAtMs

    fun failed(nowMs: Long, jitter: Double) {
        val delayMs = Recovery.delay(attempt, jitter)
        retryAtMs = if (nowMs > Long.MAX_VALUE - delayMs) Long.MAX_VALUE else nowMs + delayMs
        attempt = (attempt + 1).coerceAtMost(30)
    }

    fun stable(durationMs: Long, successfulChecks: Int) {
        if (Recovery.hasStableHealth(durationMs, successfulChecks)) reset()
    }

    fun reset() {
        attempt = 0
        retryAtMs = 0
    }
}
