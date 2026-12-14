package io.syn443.android

import io.syn443.android.vpn.NetworkApplyBarrier
import io.syn443.android.vpn.NetworkApplyTiming
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkApplyBarrierTest {
    private val initial = NetworkApplyTiming.Owner("first", 3, 9)
    private val next = initial.copy(epoch = 10)

    @Test fun onlyCurrentNativeOwnerReleasesChecksOnce() {
        val barrier = NetworkApplyBarrier()
        assertFalse(barrier.accept(initial, initial, 0))
        barrier.sent(initial, 100)
        assertFalse(barrier.accept(initial, null, 100))
        assertFalse(barrier.accept(initial, initial, 99))
        for (stale in listOf(next, initial.copy(session = "other"), initial.copy(generation = 4))) {
            assertFalse(barrier.accept(stale, initial, 110))
            assertFalse(barrier.accept(stale, stale, 110))
            assertFalse(barrier.accept(initial, stale, 110))
        }
        assertTrue(barrier.accept(initial, initial, 111))
        assertFalse(barrier.accept(initial, initial, 112))
        assertFalse(barrier.expired(initial, 99_999))
    }

    @Test fun supersededOrStoppedPathCannotClaimOutstandingReceipt() {
        val barrier = NetworkApplyBarrier()
        barrier.sent(initial, 0)
        barrier.sent(next, 9000)
        assertFalse(barrier.accept(initial, initial, 9001))
        assertFalse(barrier.accept(initial, next, 9001))
        assertFalse(barrier.expired(initial, 15000))
        assertFalse(barrier.expired(next, 15000))
        barrier.cancel()
        assertFalse(barrier.accept(next, next, 15000))
        assertFalse(barrier.expired(next, 30000))
    }

    @Test fun capabilityChangeKeepsOneResetAndTheOriginalDeadline() {
        val barrier = NetworkApplyBarrier()
        assertFalse(barrier.advanceCapabilities(initial, next.epoch))
        barrier.sent(initial, 100)
        assertFalse(barrier.advanceCapabilities(initial.copy(session = "old"), next.epoch))
        assertFalse(barrier.advanceCapabilities(initial, initial.epoch))
        assertTrue(barrier.advanceCapabilities(initial, next.epoch))
        assertFalse(barrier.advanceCapabilities(initial, next.epoch + 1))
        assertFalse(barrier.accept(next, next, 120))
        assertFalse(barrier.accept(initial, initial, 120))
        assertTrue(barrier.accept(initial, next, 121))
        assertFalse(barrier.accept(initial, next, 121))
        barrier.sent(initial, 200)
        assertTrue(barrier.advanceCapabilities(initial, next.epoch))
        assertTrue(barrier.expired(next, 200 + NetworkApplyBarrier.TIMEOUT_MS))
        assertFalse(barrier.accept(initial, next, 200 + NetworkApplyBarrier.TIMEOUT_MS))
    }

    @Test fun missingReceiptTimesOutWithoutOpeningProbeAdmission() {
        val barrier = NetworkApplyBarrier()
        val until = 321L + NetworkApplyBarrier.TIMEOUT_MS
        barrier.sent(initial, 321)
        assertFalse(barrier.expired(initial, until - 1))
        assertFalse(barrier.expired(null, until))
        assertTrue(barrier.expired(initial, until))
        assertFalse(barrier.accept(initial, initial, until))
        barrier.cancel()
        barrier.sent(next, until)
        assertTrue(barrier.accept(next, next, until + NetworkApplyBarrier.TIMEOUT_MS - 1))
    }
}
