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

    @Test fun acknowledgedWifiTickKeepsFullComparisonGapAndIndependentBackoff() {
        val health = RequiredHealthBackoff()
        assertEquals(15_000L, health.confirmedWifiTickAt(10_000, 10_400, 10_800))
        assertEquals(16_401L, health.confirmedWifiTickAt(10_000, 10_400, 12_400))
        assertNull(health.confirmedWifiTickAt(10_000, 10_400, 12_401))
        assertEquals(19_999L, health.confirmedWifiTickAt(10_000, 14_000, 15_998))
        assertNull(health.confirmedWifiTickAt(10_000, 14_000, 15_999))
        assertNull(health.confirmedWifiTickAt(10_000, 9_999, 10_000))
        assertNull(health.confirmedWifiTickAt(10_000, 11_000, 10_999))
        assertNull(health.confirmedWifiTickAt(0, 100, 100))
        assertNull(health.confirmedWifiTickAt(Long.MAX_VALUE - 1, Long.MAX_VALUE, Long.MAX_VALUE))
        repeat(4) { health.failed(11_000, 0.5) }
        assertEquals(19_000L, health.confirmedWifiTickAt(10_000, 11_000, 11_001))
        assertFalse(health.ready(18_999))
        assertTrue(health.ready(19_000))
        health.failed(11_100, 0.5)
        assertNull(health.confirmedWifiTickAt(10_000, 11_100, 11_101))
        assertFalse(health.ready(20_000))
        health.reset()
        assertEquals(17_000L, health.scheduleReserve(10_000, 11_000, 11_000))
        assertNull(health.confirmedWifiTickAt(10_000, 11_000, 11_050))
        assertEquals(15_051L, health.confirmReserveDelivery(10_000, 11_000, 17_000, 11_050))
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

    @Test fun acknowledgedSteadyReserveKeepsCellularBackoffIndependent() {
        val health = RequiredHealthBackoff()
        val mobile = PhysicalTransport.CELLULAR
        health.failed(11_000, 0.5)
        assertEquals(17_000L, health.scheduleReserve(10_000, 11_050, 11_000, mobile))
        assertFalse(health.ready(11_999))
        assertFalse(health.ready(12_000))
        val validated = link.copy(network = link.network.copy(validated = true))
        val portal = validated.copy(network = validated.network.copy(captive = true))
        assertEquals(17_000L, health.cellularReserveWakeAt(link, validated, 10_000, 12_000))
        assertNull(health.cellularReserveWakeAt(link, portal, 10_000, 12_000))
        assertNull(health.cellularReserveWakeAt(link, PhysicalProbeContext(validated.network, "other-link"), 10_000, 12_000))
        assertNull(health.cellularReserveWakeAt(link, link, 10_000, 12_000))
        assertNull(health.confirmReserveDelivery(10_000, 11_000, 17_000, 11_130, PhysicalTransport.WIFI))
        assertEquals(15_131L, health.confirmReserveDelivery(10_000, 11_000, 17_000, 11_130, mobile))
        assertFalse(health.ready(12_000))
        assertEquals(15_131L, health.cellularReserveWakeAt(link, validated, 10_000, 12_000))
        assertFalse(health.ready(15_130))
        assertTrue(health.ready(15_131))
        assertNull(health.cellularReserveWakeAt(link, validated, 10_000, 15_131))
        assertNull(health.confirmReserveDelivery(10_000, 11_000, 17_000, 11_140, mobile))
        health.failed(19_000, 0.5)
        assertFalse(health.ready(20_999))
        assertTrue(health.ready(21_000))
    }

    @Test fun acknowledgedSteadyReserveCannotConsumeAnotherPath() {
        val health = RequiredHealthBackoff()
        val mobile = PhysicalTransport.CELLULAR
        assertEquals(17_000L, health.scheduleReserve(10_000, 11_100, 11_000, mobile))
        health.failed(11_120, 0.5)
        assertNull(health.confirmReserveDelivery(10_000, 11_000, 17_000, 11_130, mobile))
        assertEquals(17_500L, health.scheduleReserve(10_000, 11_500, 11_500, mobile))
        assertEquals(18_000L, health.scheduleReserve(10_000, 12_000, 12_000, PhysicalTransport.WIFI))
        assertNull(health.confirmReserveDelivery(10_000, 11_500, 17_500, 12_100, mobile))
        assertFalse(health.ready(17_999))
        assertEquals(17_500L, health.confirmReserveDelivery(10_000, 12_000, 18_000, 12_100, PhysicalTransport.WIFI))
        assertFalse(health.ready(17_499))
        assertTrue(health.ready(17_500))
        for (transport in listOf(mobile, PhysicalTransport.WIFI)) {
            val fresh = RequiredHealthBackoff()
            assertNull(fresh.scheduleReserve(10_000, 14_550, 14_500, transport))
            assertFalse(fresh.ready(20_499))
            assertTrue(fresh.ready(20_500))
            val delayed = RequiredHealthBackoff()
            assertNull(delayed.scheduleReserve(10_000, 20_100, 14_800, transport))
            assertFalse(delayed.ready(20_799))
            assertTrue(delayed.ready(20_800))
        }
    }

    @Test fun lateCellularAdmissionReleasesOnlyTheExistingTick() {
        val health = RequiredHealthBackoff()
        val mobile = PhysicalTransport.CELLULAR
        health.failed(14_550, 0.5)
        assertNull(health.scheduleReserve(10_000, 14_550, 14_500, mobile))
        assertFalse(health.ready(20_499))
        assertNull(health.confirmReserveDelivery(10_000, 14_500, 20_500, 14_600, mobile))
        assertNull(health.confirmReserveDelivery(10_000, 14_500, null, 14_600, PhysicalTransport.WIFI))
        assertNull(health.confirmReserveDelivery(10_000, 14_501, null, 14_600, mobile))
        assertEquals(18_601L, health.confirmReserveDelivery(10_000, 14_500, null, 14_600, mobile))
        assertNull(health.confirmReserveDelivery(10_000, 14_500, null, 14_601, mobile))
        assertFalse(health.cellularConfirmationDue(10_000, 18_600))
        assertTrue(health.cellularConfirmationDue(10_000, 18_601))
        assertFalse(health.cellularConfirmationDue(10_001, 18_601))
        assertFalse(health.ready(18_700))
        assertFalse(health.consumeCellularConfirmation(10_000, 18_600) { error("early claim") })
        assertTrue(health.consumeCellularConfirmation(10_000, 18_700) { true })
        assertFalse(health.consumeCellularConfirmation(10_000, 18_701) { error("duplicate claim") })
        assertFalse(health.cellularConfirmationDue(10_000, 20_000))
        assertFalse(health.ready(20_499))
        assertTrue(health.ready(20_500))

        for (issued in listOf(14_000L, 15_000L)) {
            val edge = RequiredHealthBackoff()
            assertNull(edge.scheduleReserve(10_000, issued, issued, mobile))
            assertEquals(19_999L, edge.confirmReserveDelivery(10_000, issued, null, 15_998, mobile))
            val late = RequiredHealthBackoff()
            assertNull(late.scheduleReserve(10_000, issued, issued, mobile))
            assertNull(late.confirmReserveDelivery(10_000, issued, null, 15_999, mobile))
            assertFalse(late.ready(issued + 5_999))
        }
    }

    @Test fun lateTickCannotReplaceAnotherReserveOrIndependentBackoff() {
        val mobile = PhysicalTransport.CELLULAR
        fun acknowledged() = RequiredHealthBackoff().apply {
            assertNull(scheduleReserve(10_000, 14_550, 14_500, mobile))
            assertEquals(18_601L, confirmReserveDelivery(10_000, 14_500, null, 14_600, mobile))
        }
        val missed = acknowledged()
        assertFalse(missed.consumeCellularConfirmation(10_000, 20_000) { error("periodic boundary") })
        assertFalse(missed.ready(20_499))
        val replaced = acknowledged()
        replaced.failed(18_600, 0.5)
        assertFalse(replaced.cellularConfirmationDue(10_000, 18_700))
        assertFalse(replaced.ready(19_599))
        val wifi = RequiredHealthBackoff()
        assertNull(wifi.scheduleReserve(10_000, 14_500, 14_500, PhysicalTransport.WIFI))
        assertNull(wifi.confirmReserveDelivery(10_000, 14_500, null, 14_600, PhysicalTransport.WIFI))
        val regular = RequiredHealthBackoff()
        assertEquals(19_999L, regular.scheduleReserve(10_000, 13_999, 13_999, mobile))
        assertNull(regular.confirmReserveDelivery(10_000, 13_999, null, 14_100, mobile))
        assertEquals(18_101L, regular.confirmReserveDelivery(10_000, 13_999, 19_999, 14_100, mobile))
        for (issued in listOf(15_001L, 20_000L)) {
            val late = RequiredHealthBackoff()
            assertNull(late.scheduleReserve(10_000, issued, issued, mobile))
            assertNull(late.confirmReserveDelivery(10_000, issued, null, issued, mobile))
            assertFalse(late.ready(issued + 5_999))
        }
        val longer = RequiredHealthBackoff()
        repeat(4) { longer.failed(14_500, 0.5) }
        assertNull(longer.scheduleReserve(10_000, 14_500, 14_500, mobile))
        assertNull(longer.confirmReserveDelivery(10_000, 14_500, null, 14_600, mobile))
        assertFalse(longer.ready(22_499))
        val edge = RequiredHealthBackoff()
        val start = Long.MAX_VALUE - 10_000
        assertNull(edge.scheduleReserve(start, start + 4_500, start + 4_500, mobile))
        assertNull(edge.confirmReserveDelivery(start, start + 4_500, null, start + 4_600, mobile))
        assertFalse(edge.ready(Long.MAX_VALUE - 1))
    }

    @Test fun wifiReserveAckShortensOnlyOneMatchingWake() {
        val health = RequiredHealthBackoff()
        val wifi = HandoverRecoveryProbe.Scope(1, 9, PhysicalTransport.WIFI)
        assertNull(health.confirmReserveDelivery(10_000, 11_000, 17_000, 11_400))
        assertEquals(17_000L, health.scheduleReserve(10_000, 11_300, 11_000))
        assertNull(health.confirmReserveDelivery(9_999, 11_000, 17_000, 11_400))
        assertNull(health.confirmReserveDelivery(10_000, 11_001, 17_000, 11_400))
        assertNull(health.confirmReserveDelivery(10_000, 11_000, 17_001, 11_400))
        assertFalse(health.ready(16_999))
        assertEquals(15_401L, health.confirmReserveDelivery(10_000, 11_000, 17_000, 11_400))
        assertNull(health.confirmReserveDelivery(10_000, 11_000, 17_000, 11_401))
        assertNull(health.confirmReserveDelivery(10_000, 11_000, 15_401, 11_401))
        assertEquals(15_401L, health.capabilityWakeAt(wifi, true, 10_000, 12_000))
        assertFalse(health.ready(15_400))
        assertTrue(health.ready(15_401))
    }

    @Test fun wifiReserveAckPreservesProbeGapAndIndependentBackoff() {
        val health = RequiredHealthBackoff()
        assertEquals(16_200L, health.scheduleReserve(10_000, 10_200, 10_200))
        assertEquals(15_000L, health.confirmReserveDelivery(10_000, 10_200, 16_200, 10_200))
        assertFalse(health.ready(14_999))
        assertTrue(health.ready(15_000))

        health.reset()
        repeat(3) { health.failed(12_000, 1.0) }
        assertEquals(18_000L, health.scheduleReserve(10_000, 12_000, 12_000))
        assertEquals(16_800L, health.confirmReserveDelivery(10_000, 12_000, 18_000, 12_010))
        assertFalse(health.ready(16_799))
        assertTrue(health.ready(16_800))
        // The fourth failure still carries its full eight-second delay.
        health.failed(16_800, 0.5)
        assertEquals(24_800L, health.scheduleReserve(16_000, 16_800, 16_800))
        assertNull(health.confirmReserveDelivery(16_000, 16_800, 24_800, 16_810))
        assertFalse(health.ready(24_799))
        assertTrue(health.ready(24_800))
    }

    @Test fun wifiReserveAckRejectsStaleAndOverflowingTimes() {
        for (now in listOf(Long.MIN_VALUE, 10_999L, 12_999L, 13_000L, 13_001L, 17_000L, Long.MAX_VALUE)) {
            val health = RequiredHealthBackoff()
            assertEquals(17_000L, health.scheduleReserve(10_000, 11_000, 11_000))
            assertNull(health.confirmReserveDelivery(10_000, 11_000, 17_000, now))
            assertFalse(health.ready(16_999))
            assertTrue(health.ready(17_000))
        }
        val health = RequiredHealthBackoff()
        assertEquals(17_000L, health.scheduleReserve(10_000, 11_000, 11_000))
        assertEquals(16_999L, health.confirmReserveDelivery(10_000, 11_000, 17_000, 12_998))

        val start = Long.MAX_VALUE - 10_000
        val sent = Long.MAX_VALUE - 6_001
        health.reset()
        assertEquals(Long.MAX_VALUE - 1, health.scheduleReserve(start, sent, sent))
        assertNull(health.confirmReserveDelivery(start, sent, Long.MAX_VALUE - 1, sent + 2_000))
        assertFalse(health.ready(Long.MAX_VALUE - 2))
        assertTrue(health.ready(Long.MAX_VALUE - 1))
        health.reset()
        assertNull(health.scheduleReserve(start + 1, sent, sent))
        assertNull(health.confirmReserveDelivery(start + 1, sent, Long.MAX_VALUE - 1, sent))
    }

    @Test fun wifiReserveAckCannotReviveReplacedProtection() {
        val health = RequiredHealthBackoff()
        fun protect() = assertEquals(17_000L, health.scheduleReserve(10_000, 11_000, 11_000))
        fun stale() = assertNull(health.confirmReserveDelivery(10_000, 11_000, 17_000, 11_900))
        protect()
        health.reset()
        stale()
        assertTrue(health.ready(11_900))
        protect()
        health.failed(11_100, 0.5)
        stale()
        assertFalse(health.ready(12_099))
        assertTrue(health.ready(12_100))
        protect()
        assertEquals(17_500L, health.scheduleReserve(10_100, 11_500, 11_500))
        stale()
        assertEquals(17_000L, health.confirmReserveDelivery(10_100, 11_500, 17_500, 11_901))
        assertFalse(health.ready(16_999))
        health.reset()
        protect()
        assertNull(health.scheduleReserve(10_000, 11_400, 11_500))
        stale()
        assertFalse(health.ready(16_999))
        health.reset()
        assertNull(health.scheduleReserve(10_000, 14_000, 14_000))
        assertNull(health.confirmReserveDelivery(10_000, 14_000, 20_000, 14_000))
        assertFalse(health.ready(19_999))
    }

    @Test fun firstWifiReserveKeepsOneHandoverAttemptUntilComparisonEnds() {
        val wifi = HandoverRecoveryProbe.Scope(1, 9, PhysicalTransport.WIFI)
        val probe = HandoverRecoveryProbe()
        val health = RequiredHealthBackoff()
        probe.pathChanged(wifi)
        health.failed(10_250, 0.5)
        // Elapsed time includes a minute of suspend. The handler runs on uptime.
        assertTrue(probe.request(wifi, 10_250, closedHandshake = true, elapsedMs = 70_250))
        val due = checkNotNull(health.scheduleReserve(10_000, 10_300, 10_200))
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
        assertEquals(16_200L, health.scheduleReserve(10_000, 10_300, 10_200))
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
        assertNull(health.scheduleReserve(10_000, 14_500, 14_000))
        assertNull(health.capabilityWakeAt(final, true, 10_000, 15_000))
        assertFalse(health.ready(19_999))
        assertTrue(health.ready(20_000))
        repeat(4) { health.failed(12_200, 0.5) }
        assertNull(health.scheduleReserve(10_000, 13_000, 12_200))
        assertFalse(health.ready(20_199))
        assertTrue(health.ready(20_200))

        health.reset()
        assertNull(health.scheduleReserve(10_000, 10_300, 70_200))
        assertNull(health.scheduleReserve(10_000, 70_300, 10_200))
        assertNull(health.scheduleReserve(10_000, 10_300, 9_999))
        assertNull(health.scheduleReserve(Long.MAX_VALUE - 1, Long.MAX_VALUE, Long.MAX_VALUE))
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
