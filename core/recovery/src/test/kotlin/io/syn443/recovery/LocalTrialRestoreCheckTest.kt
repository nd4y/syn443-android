package io.syn443.recovery

import io.syn443.recovery.LocalTrialRestoreCheck.Result
import org.junit.Assert.*
import org.junit.Test

class LocalTrialRestoreCheckTest {
    // Deliberately value-equal across instances, as a reused generation alone is insufficient.
    private data class Owner(val generation: Long = 7)
    private val owner = Owner()
    private val pass = booleanArrayOf(true, true)

    private fun checkFor(count: Int = 2, start: Long = 100, deadline: Long = 35_100) =
        LocalTrialRestoreCheck(owner, 4, 8, start, deadline, count)

    @Test fun revokedNativeDispatchCannotAcknowledgeAHealthyBaseline() {
        val dispatcher = io.syn443.host.NativeDispatchOwner()
        val host = io.syn443.host.HostFence.Token("a".repeat(32), 1)
        val receipt = checkNotNull(dispatcher.reserve(7, 8))
        assertTrue(dispatcher.bind(receipt, host))
        assertTrue(dispatcher.dispatch(receipt, host, 7, 8, 8))
        val observation = LocalTrialRestoreCheck(receipt, 4, 8, 100, 35_100, 2)
        fun current() = receipt.takeIf { dispatcher.current(it, 7) }
        assertTrue(dispatcher.ready(receipt, host))
        val batch = checkNotNull(observation.ready(receipt, current(), 4, 8, 110))
        assertTrue(dispatcher.revoke(receipt))
        assertNull(current())
        assertEquals(Result.UNVERIFIED, observation.complete(batch, current(), 4, 8, 120, pass))
        assertEquals(Result.STALE, observation.complete(batch, receipt, 4, 8, 121, pass))
    }

    @Test fun freshCompleteBaselineCheckSucceedsOnceWithoutAPanelReply() {
        val check = checkFor()
        assertNull(check.ready(owner.copy(), owner, 4, 8, 110))
        val batch = checkNotNull(check.ready(owner, owner, 4, 8, 120))
        assertNull(check.ready(owner, owner, 4, 8, 121))
        assertEquals(Result.PASSED, check.complete(batch, owner, 4, 8, 35_099, pass))
        assertEquals(Result.STALE, check.complete(batch, owner, 4, 8, 35_099, pass))
        assertNull(check.ready(owner, owner, 4, 8, 35_099))
    }

    @Test fun foreignAndCancelledBatchesCannotReplaceTheCurrentObservation() {
        val old = checkFor()
        val stale = checkNotNull(old.ready(owner, owner, 4, 8, 120))
        old.cancel()
        old.cancel()
        assertEquals(Result.STALE, old.complete(stale, owner, 4, 8, 130, pass))
        val current = checkFor()
        assertEquals(Result.STALE, current.complete(stale, owner, 4, 8, 130, pass))
        val fresh = checkNotNull(current.ready(owner, owner, 4, 8, 140))
        assertEquals(Result.STALE, current.complete(stale, owner, 4, 8, 150, pass))
        assertEquals(Result.PASSED, current.complete(fresh, owner, 4, 8, 160, pass))
    }

    @Test fun ordinaryAuthorityBootNetworkAndElapsedClockMustStillMatch() {
        fun reject(current: Owner? = owner, boot: Int = 4, epoch: Long = 8, now: Long = 140) {
            val check = checkFor()
            val batch = checkNotNull(check.ready(owner, owner, 4, 8, 120))
            assertFalse(check.abandonIfInvalid(owner, 4, 8, 130))
            assertEquals(Result.UNVERIFIED, check.complete(batch, current, boot, epoch, now, pass))
            assertEquals(Result.STALE, check.complete(batch, owner, 4, 8, 141, pass))
            assertNull(check.ready(owner, owner, 4, 8, 142))
        }
        reject(current = null)
        reject(current = owner.copy())
        reject(boot = 5)
        reject(epoch = 9)
        reject(now = 129)
        reject(now = 35_100)
        reject(now = Long.MAX_VALUE)
    }

    @Test fun missingReadyAndSilentChecksExpireAtTheOriginalExclusiveCutoff() {
        val early = checkFor()
        assertNull(early.ready(owner, owner, 4, 8, 99))
        assertNull(early.ready(owner, owner, 4, 8, 100))
        val late = checkFor()
        assertNull(late.ready(owner, owner, 4, 8, 35_100))
        val silent = checkFor()
        assertFalse(silent.abandonIfInvalid(owner, 4, 8, 35_099))
        assertTrue(silent.abandonIfInvalid(owner, 4, 8, 35_100))
        assertFalse(silent.abandonIfInvalid(owner, 4, 8, 35_101))
        val waiting = checkFor()
        val batch = checkNotNull(waiting.ready(owner, owner, 4, 8, 35_099))
        assertTrue(waiting.abandonIfInvalid(owner, 4, 8, 35_100))
        assertEquals(Result.STALE, waiting.complete(batch, owner, 4, 8, 35_099, pass))
    }

    @Test fun aPartialMissingExtraOrFailedObservationCannotBeRetriedIntoSuccess() {
        fun expect(rows: BooleanArray?, expected: Result) {
            val check = checkFor()
            val batch = checkNotNull(check.ready(owner, owner, 4, 8, 100))
            assertEquals(expected, check.complete(batch, owner, 4, 8, 101, rows))
            assertEquals(Result.STALE, check.complete(batch, owner, 4, 8, 102, pass))
        }
        expect(null, Result.UNVERIFIED)
        expect(booleanArrayOf(), Result.UNVERIFIED)
        expect(booleanArrayOf(true), Result.UNVERIFIED)
        expect(booleanArrayOf(true, true, true), Result.UNVERIFIED)
        expect(booleanArrayOf(true, false), Result.FAILED)
        expect(booleanArrayOf(false, true), Result.FAILED)
    }

    @Test fun observationLimitsRejectInvalidClockAndEmptyOrOversizedBatches() {
        for (count in listOf(0, 9)) assertThrows(IllegalArgumentException::class.java) { checkFor(count) }
        for (deadline in listOf(0L, 100L, 240_101L, Long.MAX_VALUE))
            assertThrows(IllegalArgumentException::class.java) { checkFor(deadline = deadline) }
        assertThrows(IllegalArgumentException::class.java) { checkFor(start = -1) }
        assertThrows(IllegalArgumentException::class.java) { LocalTrialRestoreCheck(owner, -1, 8, 1, 2, 1) }
        assertThrows(IllegalArgumentException::class.java) { LocalTrialRestoreCheck(owner, 4, -1, 1, 2, 1) }
        for (count in listOf(1, 8)) {
            val check = checkFor(count, Long.MAX_VALUE - 240_000L, Long.MAX_VALUE)
            val batch = checkNotNull(check.ready(owner, owner, 4, 8, Long.MAX_VALUE - 1))
            assertEquals(Result.PASSED, check.complete(batch, owner, 4, 8, Long.MAX_VALUE - 1, BooleanArray(count) { true }))
        }
    }
}
