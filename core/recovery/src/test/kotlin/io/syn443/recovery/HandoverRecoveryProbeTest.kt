package io.syn443.recovery

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class HandoverRecoveryProbeTest {
    @Test fun oneClosedWifiHandshakeCanBeConfirmedAfterTheFirstSuccessOnly() {
        val wifi = HandoverRecoveryProbe.Scope(3, 9, PhysicalTransport.WIFI)
        val retry = HandoverRecoveryProbe()
        retry.pathChanged(wifi)
        retry.succeeded(wifi, true, 1_000)
        assertFalse(retry.request(wifi.copy(generation = 4), 9_000, true))
        assertFalse(retry.request(wifi.copy(epoch = 8), 9_000, true))
        assertTrue(retry.request(wifi, 10_606, true))
        assertTrue(retry.dispatched(wifi, 11_000))
        assertFalse(retry.request(wifi, 12_000, true))
        val next = wifi.copy(epoch = 10)
        retry.pathChanged(next)
        retry.succeeded(next, true, 14_000)
        assertFalse(retry.request(next, 23_000, true)) // same 30 s dispatch budget
    }

    @Test fun postSuccessConfirmationExpiresOnTimeReplacementOrAnyOtherResult() {
        val wifi = HandoverRecoveryProbe.Scope(5, 2, PhysicalTransport.WIFI)
        fun first(scope: HandoverRecoveryProbe.Scope = wifi, validated: Boolean = true) =
            HandoverRecoveryProbe().also { it.pathChanged(scope); it.succeeded(scope, validated, 1_000) }
        val lte = wifi.copy(transport = PhysicalTransport.CELLULAR)
        assertFalse(first(lte).request(lte, 2_000, true))
        assertFalse(first(validated = false).request(wifi, 2_000, true))
        assertFalse(first().request(wifi, 16_001, true))
        assertFalse(first().request(wifi, 999, true))
        val edge = first()
        assertTrue(edge.request(wifi, 11_000, true))
        assertTrue(edge.dispatched(wifi, 16_000, elapsedMs = 16_000))
        val delayed = first()
        assertTrue(delayed.request(wifi, 10_000, true))
        assertFalse(delayed.dispatched(wifi, 10_001, elapsedMs = 16_001))
        assertFalse(delayed.isPending(wifi))
        val different = first()
        assertFalse(different.request(wifi, 11_000))
        assertFalse(different.request(wifi, 12_000, true))
        val incomplete = first()
        incomplete.discardAfterSuccess()
        assertFalse(incomplete.request(wifi, 11_000, true))
        val twice = first()
        twice.succeeded(wifi, true, 10_000)
        assertFalse(twice.request(wifi, 11_000, true))
        val moved = first()
        val replacement = wifi.copy(epoch = 3)
        moved.advanceEpoch(replacement)
        assertFalse(moved.request(replacement, 11_000, true))
    }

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
