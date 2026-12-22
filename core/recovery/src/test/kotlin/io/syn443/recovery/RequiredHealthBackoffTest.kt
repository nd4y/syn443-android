package io.syn443.recovery

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class RequiredHealthBackoffTest {
    private val lte = HandoverRecoveryProbe.Scope(8, 3, PhysicalTransport.CELLULAR)
    private val link = PhysicalProbeContext(PhysicalCandidate(11, PhysicalTransport.CELLULAR,
        validated = false, captive = false, metered = true), "same-link")

    @Test fun cellularConfirmationKeepsItsOriginalStartThroughTwoCapabilityChanges() {
        val probe = HandoverRecoveryProbe()
        val health = RequiredHealthBackoff()
        val next = lte.copy(epoch = 4)
        val final = next.copy(epoch = 5)
        val validated = link.copy(network = link.network.copy(validated = true))
        val unmetered = validated.copy(network = validated.network.copy(metered = false))
        probe.pathChanged(lte)
        health.failed(10_300, 0.5)
        assertNull(probe.resumeCellularAt(next, link, validated, health, 10_000, 10_400))
        assertTrue(probe.request(lte, 10_400))
        assertEquals(15_000L, probe.resumeCellularAt(next, link, validated, health, 10_000, 10_500))
        assertFalse(probe.isPending(lte))
        assertEquals(15_000L, probe.resumeCellularAt(final, validated, unmetered, health, 10_000, 14_900))
        assertFalse(probe.dispatched(next, 15_000))
        assertTrue(probe.dispatched(final, 15_000))
        assertFalse(probe.dispatched(final, 15_001))
        probe.pathChanged(final)
        assertFalse(probe.request(final, 44_999))
        probe.pathChanged(final)
        assertTrue(probe.request(final, 45_000))
    }

    @Test fun cellularWakeNeverInheritsAnotherOwnerPathOrPortalAndRespectsBackoff() {
        val probe = HandoverRecoveryProbe()
        val health = RequiredHealthBackoff()
        val next = lte.copy(epoch = 4)
        val current = link.copy(network = link.network.copy(validated = true))
        probe.pathChanged(lte)
        assertTrue(probe.request(lte, 28_000))
        health.failed(10_000, 0.5)
        health.failed(18_000, 0.5)
        health.failed(28_000, 0.5)
        fun resume(scope: HandoverRecoveryProbe.Scope = next, target: PhysicalProbeContext? = current,
                   now: Long = 28_500L) = probe.resumeCellularAt(scope, link, target, health, 25_000, now)
        for (other in listOf(lte, next.copy(generation = 9), next.copy(epoch = 5),
            next.copy(transport = PhysicalTransport.WIFI))) assertNull(resume(scope = other))
        for (other in listOf(null, link, current.copy(linkSignature = "other"),
            current.copy(network = current.network.copy(handle = 12)),
            current.copy(network = current.network.copy(transport = PhysicalTransport.WIFI)),
            current.copy(network = current.network.copy(captive = true)))) assertNull(resume(target = other))
        assertNull(resume(now = 24_999))
        assertNull(resume(now = 35_000))
        assertTrue(probe.isPending(lte))
        assertEquals(32_000L, resume())
        assertFalse(health.ready(31_999))
        assertTrue(probe.dispatched(next, 32_000))
    }

    @Test fun cellularConfirmationUsesOnlyAnOrdinaryTickWithinBackoffBounds() {
        val health = RequiredHealthBackoff()
        health.failed(10_500, 0.5)
        assertFalse(health.cellularConfirmationDue(0, 6_000))
        assertFalse(health.cellularConfirmationDue(10_000, 9_999))
        assertFalse(health.cellularConfirmationDue(10_000, 14_999))
        assertTrue(health.cellularConfirmationDue(10_000, 15_000))
        assertTrue(health.cellularConfirmationDue(10_000, 19_999))
        assertFalse(health.cellularConfirmationDue(10_000, 20_000))
        health.failed(20_500, 0.5)
        health.failed(30_500, 0.5)
        health.failed(40_500, 0.5)
        assertFalse(health.cellularConfirmationDue(40_000, 48_499))
        assertTrue(health.cellularConfirmationDue(40_000, 48_500))
        health.failed(50_500, 0.5)
        assertFalse(health.cellularConfirmationDue(50_000, 59_999))
        assertFalse(health.cellularConfirmationDue(50_000, 66_500))
    }

    @Test fun reserveWakePreservesBackoffSpacingAndPeriodicDeadline() {
        val health = RequiredHealthBackoff()
        health.failed(10_200, 0.5)
        // A worker admitted at the final 2,000 ms boundary still has
        // four seconds for the native reserve comparison.
        assertEquals(16_200L, health.reserveWakeAt(10_000, 10_200))
        assertEquals(18_100L, health.reserveWakeAt(10_000, 12_100))
        assertEquals(19_999L, health.reserveWakeAt(10_000, 13_999))
        assertNull(health.reserveWakeAt(10_000, 14_000))
        assertNull(health.reserveWakeAt(10_000, 20_000))
        assertNull(health.reserveWakeAt(0, 100))
        assertNull(health.reserveWakeAt(10_000, 9_999))
        assertNull(health.reserveWakeAt(Long.MAX_VALUE - 1, Long.MAX_VALUE))
        health.failed(21_000, 0.5)
        health.failed(31_000, 0.5)
        health.failed(41_000, 0.5)
        assertEquals(49_000L, health.reserveWakeAt(40_000, 41_000))
        assertFalse(health.ready(48_999))
        assertTrue(health.ready(49_000))
        assertNull(health.reserveWakeAt(39_000, 41_000))
    }

    @Test fun reserveWakeChargesDeliveryAndNativeTimeOnceOnTheUptimeClock() {
        val health = RequiredHealthBackoff()
        val sent = 10_200L
        fun wake(now: Long) = health.reserveWakeAt(10_000, now, sent)
        assertNull(wake(sent - 1))
        assertNull(health.reserveWakeAt(10_000, 10_200, 9_999))
        // Time in suspend belongs only to the IPC freshness check. Accidentally
        // passing either elapsed-realtime stamp here must not grant an early wake.
        assertNull(health.reserveWakeAt(10_000, 10_300, sent + 60_000))
        assertNull(wake(10_300 + 60_000))
        // Handler work before scheduling must neither shorten nor restart the window.
        for (now in listOf(sent, 12_200L, 13_999L, 16_199L, 16_200L)) assertEquals(16_200L, wake(now))
        assertEquals(16_201L, wake(16_201))
        assertEquals(19_999L, wake(19_999))
        assertNull(wake(20_000))
        // A long backoff crossing the ordinary tick leaves that tick in charge.
        repeat(4) { health.failed(12_200, 0.5) }
        assertNull(wake(13_000))
        assertFalse(health.ready(20_199))
        assertTrue(health.ready(20_200))
    }

    @Test fun firstWifiReserveKeepsOneHandoverAttemptUntilComparisonEnds() {
        val wifi = HandoverRecoveryProbe.Scope(1, 9, PhysicalTransport.WIFI)
        val probe = HandoverRecoveryProbe()
        val health = RequiredHealthBackoff()
        probe.pathChanged(wifi)
        health.failed(10_250, 0.5)
        // Elapsed time includes a minute of suspend. The handler runs on uptime.
        assertTrue(probe.request(wifi, 10_250, closedHandshake = true, elapsedMs = 70_250))
        val due = checkNotNull(health.protectWifiReserve(10_000, 10_300, 10_200))
        assertEquals(16_200L, due)
        assertFalse(health.ready(15_000))
        assertFalse(health.ready(due - 1))
        assertTrue(probe.isPending(wifi))
        assertTrue(health.ready(due))
        assertTrue(probe.dispatched(wifi, due, 76_200))
        assertFalse(probe.dispatched(wifi, due + 1, 76_201))
        val next = wifi.copy(epoch = 10)
        probe.pathChanged(next)
        assertFalse(probe.request(next, due + 29_999))
        probe.pathChanged(next)
        assertTrue(probe.request(next, due + 30_000))
    }

    @Test fun wifiReservePreservesOriginalWakeAcrossCapabilityChanges() {
        val wifi = HandoverRecoveryProbe.Scope(1, 9, PhysicalTransport.WIFI)
        val next = wifi.copy(epoch = 10)
        val probe = HandoverRecoveryProbe()
        val health = RequiredHealthBackoff()
        probe.pathChanged(wifi)
        health.failed(10_250, 0.5)
        assertTrue(probe.request(wifi, 10_250, closedHandshake = true))
        assertEquals(16_200L, health.protectWifiReserve(10_000, 10_300, 10_200))
        probe.advanceEpoch(next)
        assertFalse(probe.dispatched(wifi, 15_000))
        assertFalse(probe.isPending(next))
        assertEquals(16_200L, health.capabilityWakeAt(next, true, 10_000, 11_500))
        val final = next.copy(epoch = 11)
        probe.advanceEpoch(final)
        assertEquals(16_200L, health.capabilityWakeAt(final, true, 10_000, 16_199))
        assertNull(health.capabilityWakeAt(final, false, 10_000, 16_199))
        assertNull(health.capabilityWakeAt(final, true, 10_000, 16_200))
        health.reset()
        assertTrue(health.ready(11_500))

        // No earlier slot. Neither a replacement nor delayed handling can move
        // the periodic deadline or shorten an independently longer backoff.
        assertNull(health.protectWifiReserve(10_000, 14_500, 14_000))
        assertNull(health.capabilityWakeAt(final, true, 10_000, 15_000))
        assertFalse(health.ready(19_999))
        assertTrue(health.ready(20_000))
        repeat(4) { health.failed(12_200, 0.5) }
        assertNull(health.protectWifiReserve(10_000, 13_000, 12_200))
        assertFalse(health.ready(20_199))
        assertTrue(health.ready(20_200))

        health.reset()
        assertNull(health.protectWifiReserve(10_000, 10_300, 70_200))
        assertNull(health.protectWifiReserve(10_000, 70_300, 10_200))
        assertNull(health.protectWifiReserve(10_000, 10_300, 9_999))
        assertNull(health.protectWifiReserve(Long.MAX_VALUE - 1, Long.MAX_VALUE, Long.MAX_VALUE))
        assertTrue(health.ready(10_300))
    }

    @Test fun capabilityWakeUsesLaterOfProbeGapAndExistingBackoff() {
        val health = RequiredHealthBackoff()
        val wifi = HandoverRecoveryProbe.Scope(1, 9, PhysicalTransport.WIFI)
        health.failed(10_300, 0.5)
        assertEquals(15_000L, health.capabilityWakeAt(wifi, true, 10_000, 10_400))
        assertEquals(15_000L, health.capabilityWakeAt(wifi.copy(epoch = 10), true, 10_000, 11_299))
        assertFalse(health.ready(11_299))
        assertTrue(health.ready(11_300))
        assertNull(health.capabilityWakeAt(wifi, true, 10_000, 11_300))

        health.failed(18_000, 0.5)
        health.failed(28_000, 0.5)
        // Third failure ends 3s after the last start. Its existing 4s delay wins.
        assertEquals(32_000L, health.capabilityWakeAt(wifi, true, 25_000, 28_500))
        assertFalse(health.ready(31_999))
        assertTrue(health.ready(32_000))
    }

    @Test fun capabilityWakeDoesNotReplaceOrdinaryTickOrRenewAllowance() {
        val health = RequiredHealthBackoff()
        val wifi = HandoverRecoveryProbe.Scope(1, 9, PhysicalTransport.WIFI)
        val next = wifi.copy(epoch = 10)
        val handover = HandoverRecoveryProbe()
        handover.pathChanged(wifi)
        health.failed(10_300, 0.5)
        assertTrue(handover.request(wifi, 10_300))
        handover.advanceEpoch(next)
        assertFalse(handover.dispatched(wifi, 10_400))
        assertEquals(15_000L, health.capabilityWakeAt(next, true, 10_000, 10_400))
        assertFalse(handover.dispatched(next, 15_000))
        assertNull(health.capabilityWakeAt(null, true, 10_000, 10_400))
        assertNull(health.capabilityWakeAt(next, false, 10_000, 10_400))
        assertNull(health.capabilityWakeAt(next.copy(transport = PhysicalTransport.CELLULAR), true, 10_000, 10_400))
        assertNull(health.capabilityWakeAt(next, true, 10_000, 9_999))
        assertNull(health.capabilityWakeAt(next, true, 0, 10_400))

        // The normal tick owns a retry at or past its 10s boundary.
        repeat(3) { health.failed(22_000, 0.5) }
        assertNull(health.capabilityWakeAt(next, true, 20_000, 22_001))
        assertFalse(health.ready(29_999))
        assertTrue(health.ready(30_000))
        health.failed(Long.MAX_VALUE - 3, 0.5)
        assertNull(health.capabilityWakeAt(next, true, Long.MAX_VALUE - 3, Long.MAX_VALUE - 2))
    }

    @Test fun repeatedProbeTimeoutsLeaveTheFirstEngineRetryAtItsOwnDeadline() {
        val health = RequiredHealthBackoff()
        val running = Checkpoint(desiredOn = true, generation = 5, heavyWallMs = listOf(1_000))
        repeat(7) { health.failed(10_000, 0.5) }
        assertFalse(health.ready(69_999))
        assertTrue(health.ready(70_000))

        val disconnected = Recovery.failed(running, 10_000, 0.5)
        assertEquals(1, disconnected.attempt)
        assertEquals(11_000L, disconnected.nextWallMs)
        assertEquals(running.heavyWallMs, disconnected.heavyWallMs)
    }

    @Test fun freshPathAndSustainedSuccessResetOnlyHealthBackoff() {
        val health = RequiredHealthBackoff()
        health.failed(10_000, 0.5)
        health.stable(30_000, 2)
        health.stable(29_999, 3)
        assertFalse(health.ready(10_999))
        health.stable(30_000, 3)
        assertTrue(health.ready(10_000))
        health.failed(10_000, 0.5)
        assertFalse(health.ready(10_999))
        assertTrue(health.ready(11_000))
        health.reset()
        assertTrue(health.ready(10_000))
    }
}
