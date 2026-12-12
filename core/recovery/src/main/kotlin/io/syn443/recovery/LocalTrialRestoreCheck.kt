package io.syn443.recovery

/**
 * One fresh local health observation after the ordinary baseline has been
 * dispatched. No method grants permission to run, restore or publish anything.
 *
 * The controller supplies the exact new dispatch receipt by identity. At every
 * observation it supplies null instead if that receipt or the ordinary baseline
 * is no longer authorized. All times use the same boot's elapsed clock.
 */
class LocalTrialRestoreCheck<Owner : Any>(
    owner: Owner,
    private val boot: Int,
    private val networkEpoch: Long,
    dispatchedAtMs: Long,
    private val restoreDeadlineMs: Long,
    private val requiredCount: Int,
) {
    init {
        require(boot >= 0 && networkEpoch >= 0 && requiredCount in 1..8)
        // The original contract allows at most 120 s of trial plus 120 s of reserve.
        require(dispatchedAtMs >= 0 && restoreDeadlineMs > dispatchedAtMs &&
            restoreDeadlineMs - dispatchedAtMs <= 240_000L)
    }

    /** Correlates one batch started after READY. Only reference identity is meaningful. */
    class BatchReceipt internal constructor()

    enum class Result { STALE, UNVERIFIED, FAILED, PASSED }

    private var expected: Owner? = owner
    private var latestMs = dispatchedAtMs
    private var batch: BatchReceipt? = null

    /** The owner also calls this on timeout or a change of authority while waiting. */
    @Synchronized fun abandonIfInvalid(
        currentOwner: Owner?, currentBoot: Int, currentEpoch: Long, elapsedMs: Long,
    ): Boolean {
        if (expected == null) return false
        if (expected !== currentOwner || currentBoot != boot || currentEpoch != networkEpoch ||
            elapsedMs < latestMs || elapsedMs >= restoreDeadlineMs) {
            cancel()
            return true
        }
        latestMs = elapsedMs
        return false
    }

    /** A delayed READY from a different host cannot consume this owner's observation. */
    @Synchronized fun ready(
        reportingOwner: Owner, currentOwner: Owner?, currentBoot: Int, currentEpoch: Long, elapsedMs: Long,
    ): BatchReceipt? {
        if (expected !== reportingOwner ||
            abandonIfInvalid(currentOwner, currentBoot, currentEpoch, elapsedMs) || batch != null) return null
        return BatchReceipt().also { batch = it }
    }

    /** Pass null for any incomplete batch. A failed or incomplete attempt is final. */
    @Synchronized fun complete(
        receipt: BatchReceipt, currentOwner: Owner?, currentBoot: Int, currentEpoch: Long,
        elapsedMs: Long, requiredResults: BooleanArray?,
    ): Result {
        if (batch !== receipt) return Result.STALE
        if (abandonIfInvalid(currentOwner, currentBoot, currentEpoch, elapsedMs)) return Result.UNVERIFIED
        cancel()
        if (requiredResults == null || requiredResults.size != requiredCount) return Result.UNVERIFIED
        return if (requiredResults.all { it }) Result.PASSED else Result.FAILED
    }

    @Synchronized fun cancel() {
        expected = null
        batch = null
    }
}
