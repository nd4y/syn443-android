package io.syn443.android

import io.syn443.android.LocalRouteTrafficReadiness.Status
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class LocalRouteTrafficReadinessTest {
    private val off = Status(1L, "base", desiredOn = false, engineActive = false, networkEpoch = null)
    private val live = Status(2L, "base", desiredOn = true, engineActive = true, networkEpoch = 4L)

    private fun start() = LocalRouteTrafficReadiness(off, "base", 0L)
    private fun LocalRouteTrafficReadiness.sample(at: Long, status: Status = live, active: Boolean = true) =
        observe(at, status, active, status, at)

    @Test fun requiresThreeSeparatedSamplesAndTheFullQuietWindow() {
        val sparse = start()
        assertFalse(sparse.sample(0L))
        repeat(3) { assertFalse(sparse.sample(0L)) }
        assertFalse(sparse.sample(2_500L))
        assertTrue(sparse.sample(2_750L))

        val slow = start()
        assertFalse(slow.observe(0L, live, true, live, 100L))
        assertFalse(slow.sample(1_000L))
        assertFalse(slow.observe(2_599L, live, true, live, 2_800L))
        assertTrue(slow.sample(3_050L))
    }

    @Test fun startupAndPendingOwnerDoNotContributeStableTime() {
        val gate = start()
        assertFalse(gate.sample(0L, off, active = false))
        assertFalse(gate.sample(2_500L, live.copy(engineActive = null, networkEpoch = null), active = false))
        assertFalse(gate.sample(3_000L, live.copy(engineActive = false), active = false))
        assertFalse(gate.sample(4_000L))
        assertFalse(gate.sample(5_250L))
        assertFalse(gate.sample(6_500L, active = false))
        assertFalse(gate.sample(7_000L))
        assertFalse(gate.sample(8_250L))
        assertTrue(gate.sample(9_500L))
    }

    @Test fun epochChangeBeforeBaselineRestartsOnlyTheQuietWindow() {
        val gate = start()
        val second = live.copy(networkEpoch = 5L)
        val third = live.copy(networkEpoch = 6L)
        assertFalse(gate.sample(0L))
        assertFalse(gate.sample(1_250L))
        assertFalse(gate.sample(2_500L, second))
        assertFalse(gate.sample(3_750L, second))
        assertFalse(gate.observe(5_000L, second, true, third, 5_010L))
        assertFalse(gate.sample(5_500L, third))
        assertFalse(gate.sample(6_750L, third))
        assertTrue(gate.sample(8_000L, third))
        assertEquals(47_000L, gate.remaining(8_000L))
        gate.checkCurrent(third)
        assertThrows(IllegalStateException::class.java) { gate.checkCurrent(second) }
    }

    @Test fun aFrozenBaselineCannotCrossAnOwnerOrEpochChange() {
        val gate = start()
        assertThrows(IllegalStateException::class.java) { gate.checkCurrent(live) }
        assertFalse(gate.sample(0L))
        assertFalse(gate.sample(1_250L))
        assertTrue(gate.sample(2_500L))
        gate.checkCurrent(live)
        assertThrows(IllegalStateException::class.java) { gate.sample(3_000L) }
        for (invalid in listOf(
            off, live.copy(desiredOn = false), live.copy(generation = 3L), live.copy(configRevision = "other"),
            live.copy(engineActive = null), live.copy(engineActive = false), live.copy(networkEpoch = null),
            live.copy(networkEpoch = -1L), live.copy(networkEpoch = 5L),
        )) {
            assertThrows(IllegalStateException::class.java) { gate.checkCurrent(invalid) }
        }
        for (invalid in listOf(off, live.copy(generation = 3L), live.copy(configRevision = "other"))) {
            assertThrows(IllegalStateException::class.java) { start().observe(0L, live, true, invalid, 1L) }
        }
    }

    @Test fun elapsedRollbackAndTheOriginalStartDeadlineFailClosed() {
        val gate = start()
        assertFalse(gate.sample(49_000L))
        assertFalse(gate.sample(50_250L))
        val next = live.copy(networkEpoch = 5L)
        assertFalse(gate.sample(52_400L, next))
        assertFalse(gate.sample(53_650L, next))
        assertEquals(1L, gate.remaining(54_999L))
        assertThrows(IllegalStateException::class.java) { gate.observe(54_999L, next, true, next, 55_000L) }

        val rollback = start()
        assertFalse(rollback.sample(500L))
        assertThrows(IllegalStateException::class.java) { rollback.sample(499L) }
        assertThrows(IllegalStateException::class.java) { start().observe(100L, live, true, live, 99L) }
    }
}
