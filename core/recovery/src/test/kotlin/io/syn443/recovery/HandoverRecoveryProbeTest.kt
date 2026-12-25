package io.syn443.recovery

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class HandoverRecoveryProbeTest {
    @Test fun initialWifiSharesTheExistingTransportCooldown() {
        val wifi = HandoverRecoveryProbe.Scope(1, 4, PhysicalTransport.WIFI)
        val cellular = wifi.copy(transport = PhysicalTransport.CELLULAR)
        val budget = HandoverRecoveryProbe()
        assertFalse(budget.claimInitialWifi(wifi.copy(generation = 0), 1))
        assertFalse(budget.claimInitialWifi(wifi.copy(epoch = 0), 1))
        assertFalse(budget.claimInitialWifi(cellular, 1))
        assertFalse(budget.claimInitialWifi(wifi, -1))
        assertTrue(budget.claimInitialWifi(wifi, 1_000))
        assertFalse(budget.isPending(wifi))
        assertFalse(budget.claimInitialWifi(wifi.copy(generation = 2), 30_999))
        budget.pathChanged(cellular)
        assertTrue(budget.request(cellular, 2_000))
        assertTrue(budget.dispatched(cellular, 2_000, 2_000))
        budget.pathChanged(wifi)
        assertFalse(budget.request(wifi, 30_999))
        budget.pathChanged(wifi)
        assertTrue(budget.request(wifi, 31_000))
        assertTrue(budget.dispatched(wifi, 31_000, 31_000))
        budget.pathChanged(null)
        assertFalse(budget.claimInitialWifi(wifi, 60_999))
        assertTrue(budget.claimInitialWifi(wifi, 61_000))
    }

    @Test fun initialWifiDoesNotStealPendingOrSuccessfulHandover() {
        val wifi = HandoverRecoveryProbe.Scope(1, 4, PhysicalTransport.WIFI)
        val budget = HandoverRecoveryProbe()
        budget.pathChanged(wifi)
        assertFalse(budget.claimInitialWifi(wifi, 1_000))
        budget.succeeded(wifi, true, 2_000)
        assertFalse(budget.claimInitialWifi(wifi, 2_100))
        assertTrue(budget.request(wifi, 2_500, closedHandshake = true))
        assertFalse(budget.claimInitialWifi(wifi, 2_600))
        assertTrue(budget.dispatched(wifi, 7_500, 7_500))
        val fresh = HandoverRecoveryProbe()
        assertTrue(fresh.claimInitialWifi(wifi, 10_000))
        fresh.succeeded(wifi, true, 11_000)
        assertFalse(fresh.request(wifi, 12_000, closedHandshake = true))
    }

    @Test fun wifiFollowUpAlignsExistingTickWithoutAddingAnAttempt() {
        val wifi = HandoverRecoveryProbe.Scope(3, 9, PhysicalTransport.WIFI)
        fun firstSuccess() = HandoverRecoveryProbe().also {
            it.pathChanged(wifi)
            it.succeeded(wifi, true, 300)
        }
        // At 9.8 s the probe is not due. Tick processing takes another 50 ms.
        // With the default delay, a closed handshake leaves no room for the 5 s gap.
        val original = firstSuccess()
        val lateStart = 9_850L + 1_000
        assertTrue(original.request(wifi, lateStart + 378, true))
        assertFalse(original.dispatched(wifi, lateStart + 5_000))

        val aligned = firstSuccess()
        val delay = aligned.nextTickDelay(wifi, 0, 9_800, 9_850, 9_850, 1_000)
        assertEquals(150L, delay)
        assertFalse(aligned.isPending(wifi))
        val start = 9_850L + delay
        assertEquals(10_000L, start)
        assertTrue(aligned.request(wifi, start + 378, true))
        assertTrue(aligned.dispatched(wifi, start + 5_000))
        assertFalse(aligned.request(wifi, start + 6_000, true))
        val next = wifi.copy(epoch = 10)
        aligned.pathChanged(next)
        aligned.succeeded(next, true, 16_300)
        assertEquals(1_000L, aligned.nextTickDelay(next, 16_000, 25_800, 25_850, 25_850, 1_000))
        assertFalse(aligned.request(next, 26_000, true))
    }

    @Test fun wifiTickUsesOnlyAnUnspentCurrentWindow() {
        val wifi = HandoverRecoveryProbe.Scope(3, 9, PhysicalTransport.WIFI)
        val lte = wifi.copy(transport = PhysicalTransport.CELLULAR)
        val probe = HandoverRecoveryProbe()
        fun delay(scope: HandoverRecoveryProbe.Scope? = wifi, elapsed: Long = 9_850L) =
            probe.nextTickDelay(scope, 0, 9_800, 9_850, elapsed, 1_000)
        probe.pathChanged(lte)
        probe.succeeded(lte, true, 300)
        assertEquals(1_000L, delay(lte))
        probe.pathChanged(wifi)
        assertEquals(1_000L, delay())
        probe.succeeded(wifi, false, 300)
        assertEquals(1_000L, delay())
        probe.pathChanged(wifi)
        probe.succeeded(wifi, true, 300)
        assertEquals(1_000L, delay(null))
        assertEquals(1_000L, delay(wifi.copy(generation = 4)))
        assertEquals(1_000L, delay(wifi.copy(epoch = 10)))
        // The same uptime can represent different sleep durations.
        assertEquals(150L, delay(elapsed = 15_150))
        assertEquals(1_000L, delay(elapsed = 15_151))
        assertEquals(1_000L, delay(elapsed = 15_301))
        probe.succeeded(wifi, true, 15_302)
        assertEquals(1_000L, delay(elapsed = 15_303))
    }

    @Test fun wifiTickHandlesClockBoundariesWithoutPollingAnOverdueProbe() {
        val wifi = HandoverRecoveryProbe.Scope(3, 9, PhysicalTransport.WIFI)
        fun firstSuccess(at: Long) = HandoverRecoveryProbe().also {
            it.pathChanged(wifi)
            it.succeeded(wifi, true, at)
        }
        val probe = firstSuccess(300)
        assertEquals(1_000L, probe.nextTickDelay(wifi, 0, 8_000, 8_050, 8_050, 1_000))
        assertEquals(1L, probe.nextTickDelay(wifi, 0, 9_999, 10_010, 10_010, 1_000))
        assertEquals(1_000L, probe.nextTickDelay(wifi, 0, 10_000, 10_010, 10_010, 1_000))
        assertEquals(1_000L, probe.nextTickDelay(wifi, 0, 10_100, 10_110, 10_110, 1_000))
        assertEquals(1_000L, probe.nextTickDelay(wifi, 0, 9_800, 9_799, 9_850, 1_000))
        assertEquals(1_000L, probe.nextTickDelay(wifi, 0, 9_800, 9_850, 299, 1_000))
        assertEquals(1_000L, probe.nextTickDelay(wifi, Long.MIN_VALUE, 9_800, 9_850, 9_850, 1_000))
        for (end in listOf(Int.MAX_VALUE.toLong() + 1, Long.MAX_VALUE)) {
            val nearEnd = firstSuccess(end - 9_700)
            assertEquals(150L, nearEnd.nextTickDelay(wifi, end - 10_000, end - 200, end - 150, end - 150, 1_000))
            if (end == Long.MAX_VALUE) {
                assertEquals(1_000L, nearEnd.nextTickDelay(wifi, end - 9_999, end - 200, end - 150, end - 150, 1_000))
            }
        }
    }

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

    @Test fun firstCellularResponsePreflightRequiresAnUnusedCurrentPath() {
        val gate = HandoverRecoveryProbe()
        val path = HandoverRecoveryProbe.Scope(3, 10, PhysicalTransport.CELLULAR)
        val wifi = path.copy(transport = PhysicalTransport.WIFI)
        assertFalse(gate.canConfirmFirstCellularResponse(path, 1_000))
        gate.pathChanged(wifi)
        assertFalse(gate.canConfirmFirstCellularResponse(wifi, 1_000))
        gate.pathChanged(path)
        for (other in listOf(path.copy(epoch = 11), path.copy(generation = 4), wifi)) {
            assertFalse(gate.claimFirstCellularResponse(other, 2_000, 2_000))
        }
        assertTrue(gate.canConfirmFirstCellularResponse(path, 2_000))
        assertTrue(gate.canConfirmFirstCellularResponse(path, 5_000))
        assertTrue(gate.claimFirstCellularResponse(path, 7_000, 7_000))
        assertFalse(gate.isPending(path))
        assertFalse(gate.claimFirstCellularResponse(path, 37_000, 37_000))
        val next = path.copy(epoch = 11)
        gate.pathChanged(next)
        assertFalse(gate.canConfirmFirstCellularResponse(next, 36_999))
        assertTrue(gate.canConfirmFirstCellularResponse(next, 37_000))
        assertTrue(gate.request(next, 37_000))
        assertFalse(gate.claimFirstCellularResponse(next, 37_001, 37_001))
        assertTrue(gate.dispatched(next, 37_001))
        gate.pathChanged(path)
        gate.succeeded(path, false, 68_000)
        assertFalse(gate.claimFirstCellularResponse(path, 70_000, 70_000))
        assertFalse(gate.claimFirstCellularResponse(path, 70_000, 70_000, recoveredFirstTls = true))

        fun recovered() = HandoverRecoveryProbe().apply {
            pathChanged(path)
            succeeded(path, false, 14_500, recoveredFirstTls = true)
        }
        val one = recovered()
        assertFalse(one.canConfirmFirstCellularResponse(path, 15_000))
        assertFalse(one.claimFirstCellularResponse(path, 15_000, 15_000))
        for (other in listOf(next, path.copy(generation = 4), wifi))
            assertFalse(one.claimFirstCellularResponse(other, 15_000, 15_000, recoveredFirstTls = true))
        assertTrue(one.claimFirstCellularResponse(path, 15_000, 15_000, recoveredFirstTls = true))
        assertFalse(one.claimFirstCellularResponse(path, 15_001, 15_001, recoveredFirstTls = true))
        one.pathChanged(next)
        assertFalse(one.canConfirmFirstCellularResponse(next, 44_999))
        assertTrue(one.canConfirmFirstCellularResponse(next, 45_000))
        assertFalse(recovered().request(path, 15_000, closedHandshake = true))
        for (stale in listOf(14_499L, 24_500L)) {
            val expired = recovered()
            assertFalse(expired.claimFirstCellularResponse(path, 15_000, stale, recoveredFirstTls = true))
            assertFalse(expired.claimFirstCellularResponse(path, 15_001, 15_001, recoveredFirstTls = true))
        }
        val replaced = recovered()
        replaced.advanceEpoch(next)
        assertFalse(replaced.claimFirstCellularResponse(next, 15_000, 15_000, recoveredFirstTls = true))
        assertFalse(replaced.canConfirmFirstCellularResponse(next, 15_000))
        val repeated = recovered()
        repeated.succeeded(path, false, 14_700, recoveredFirstTls = true)
        assertFalse(repeated.claimFirstCellularResponse(path, 15_000, 15_000, recoveredFirstTls = true))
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
