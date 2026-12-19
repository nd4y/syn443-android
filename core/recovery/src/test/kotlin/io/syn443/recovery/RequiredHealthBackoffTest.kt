package io.syn443.recovery

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class RequiredHealthBackoffTest {
    @Test fun reserveWakePreservesBackoffSpacingAndPeriodicDeadline() {
        val health = RequiredHealthBackoff()
        health.failed(10_200, 0.5)
        assertEquals(15_000L, health.reserveWakeAt(10_000, 10_200))
        assertEquals(16_100L, health.reserveWakeAt(10_000, 12_100))
        assertEquals(19_999L, health.reserveWakeAt(10_000, 15_999))
        assertNull(health.reserveWakeAt(10_000, 16_000))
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
