package io.syn443.recovery

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class HandoverRecoveryProbeTest {
    @Test fun oneEarlyConfirmationIsBoundToTheCurrentGenerationAndPath() {
        val retry = HandoverRecoveryProbe()
        val current = HandoverRecoveryProbe.Scope(7, 21, PhysicalTransport.CELLULAR)
        val staleGeneration = current.copy(generation = 6)
        val stalePath = current.copy(epoch = 20)
        assertFalse(retry.request(current, 5_000))

        retry.pathChanged(current)
        assertFalse(retry.request(staleGeneration, 5_000))
        assertFalse(retry.request(stalePath, 5_000))
        assertTrue(retry.request(current, 5_000))
        assertFalse(retry.request(current, 5_001))
        assertFalse(retry.dispatched(stalePath, 5_002))
        assertTrue(retry.dispatched(current, 5_003))
        assertFalse(retry.dispatched(current, 5_004))
    }

    @Test fun repeatedHandoverUsesOneEarlyConfirmationPerThirtySeconds() {
        val retry = HandoverRecoveryProbe()
        val first = HandoverRecoveryProbe.Scope(3, 10, PhysicalTransport.CELLULAR)
        retry.pathChanged(first)
        assertTrue(retry.request(first, 1_000))
        assertTrue(retry.dispatched(first, 2_000))

        val early = first.copy(epoch = 11)
        retry.pathChanged(early)
        assertFalse(retry.request(early, 31_999))
        assertFalse(retry.request(early, 32_000))

        val ready = first.copy(epoch = 12)
        retry.pathChanged(ready)
        assertTrue(retry.request(ready, 32_000))
    }

    @Test fun aReplacedOrAlreadyConfirmedPathCannotDispatchItsPendingProbe() {
        val retry = HandoverRecoveryProbe()
        val first = HandoverRecoveryProbe.Scope(9, 20, PhysicalTransport.CELLULAR)
        val replacement = first.copy(epoch = 21)
        retry.pathChanged(first)
        assertTrue(retry.request(first, 1_000))
        retry.pathChanged(replacement)
        assertFalse(retry.dispatched(first, 2_000))
        assertTrue(retry.request(replacement, 2_000))

        retry.clearPending() // A normally scheduled probe got there first.
        assertFalse(retry.dispatched(replacement, 2_001))
        retry.pathChanged(null)
        assertFalse(retry.request(replacement, 2_002))
    }

    @Test fun wifiAndCellularKeepSeparateThirtySecondBudgets() {
        val retry = HandoverRecoveryProbe()
        val wifi = HandoverRecoveryProbe.Scope(9, 20, PhysicalTransport.WIFI)
        val lte = wifi.copy(epoch = 21, transport = PhysicalTransport.CELLULAR)
        retry.pathChanged(wifi)
        assertTrue(retry.request(wifi, 1_000))
        assertTrue(retry.dispatched(wifi, 2_000))
        retry.pathChanged(lte)
        assertTrue(retry.request(lte, 3_000))
        assertTrue(retry.dispatched(lte, 4_000))
        val wifiReturn = wifi.copy(epoch = 22)
        retry.pathChanged(wifiReturn)
        assertFalse(retry.request(wifiReturn, 31_999))
        val nextWifiReturn = wifiReturn.copy(epoch = 23)
        retry.pathChanged(nextWifiReturn)
        assertTrue(retry.request(nextWifiReturn, 32_000))
    }

    @Test fun samePhysicalPathCarriesOnlyAnUnusedAllowanceToANewEpoch() {
        val retry = HandoverRecoveryProbe()
        val original = HandoverRecoveryProbe.Scope(9, 20, PhysicalTransport.WIFI)
        val newer = original.copy(epoch = 21)
        retry.pathChanged(original)
        assertTrue(retry.request(original, 1_000))
        retry.advanceEpoch(newer)
        assertFalse(retry.dispatched(original, 2_000))
        assertTrue(retry.request(newer, 2_000))
        assertTrue(retry.dispatched(newer, 3_000))
        retry.advanceEpoch(newer.copy(epoch = 22))
        assertFalse(retry.request(newer.copy(epoch = 22), 40_000))
        retry.pathChanged(original)
        val foreign = newer.copy(generation = 10)
        retry.advanceEpoch(foreign)
        assertFalse(retry.request(foreign, 40_000))
    }
}
