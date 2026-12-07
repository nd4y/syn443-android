package io.syn443.recovery

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RequiredHealthBackoffTest {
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
