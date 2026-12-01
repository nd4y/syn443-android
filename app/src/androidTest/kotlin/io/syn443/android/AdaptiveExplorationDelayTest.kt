package io.syn443.android

import io.syn443.android.vpn.AdaptiveExplorationDelay
import io.syn443.decision.Decision
import org.junit.Assert.*
import org.junit.Test

class AdaptiveExplorationDelayTest {
    private fun due(at: Long = 301_000, network: Long = 2, activation: Long = 3,
        engine: Long = 1, group: Int = 0, attempt: Long = 6) =
        AdaptiveExplorationDelay.afterHandoff(at, network, activation, engine, group, attempt)

    @Test fun exactNumericInputsRepeatAndEveryPhaseOnlyDelaysOptionalWork() {
        val values = (1L..121L).map { due(attempt = it) }
        assertEquals(values, (1L..121L).map { due(attempt = it) })
        assertEquals((601_000L..721_000L step 1_000L).toSet(), values.toSet())
        assertEquals(703_000L, due())
    }

    @Test fun localEpochUptimeAndGroupOrdinalsSeparatePhasesWithoutIdentifiers() {
        assertEquals(16, (0..15).map { due(group = it) }.toSet().size)
        for (changed in listOf(due(at = 301_001), due(network = 3), due(activation = 4), due(engine = 2)))
            assertNotEquals(due(), changed)
        val maximum = Decision.MAX_TIME - 600_000
        val bounded = due(maximum, Decision.MAX_GENERATION, Decision.MAX_GENERATION,
            Decision.MAX_GENERATION, 15, Decision.MAX_TIME)
        assertTrue(bounded in (maximum + 300_000)..(maximum + 420_000))
    }

    @Test fun invalidClockEpochOrdinalAndAttemptCannotProduceADeadline() {
        val invalid = listOf<() -> Long>(
            { due(at = -1) }, { due(at = Decision.MAX_TIME - 599_999) },
            { due(network = -1) }, { due(activation = Decision.MAX_GENERATION + 1) },
            { due(engine = -1) }, { due(group = -1) }, { due(group = 16) },
            { due(attempt = 0) }, { due(attempt = Decision.MAX_TIME + 1) },
        )
        for (read in invalid) {
            try { read(); fail("Invalid local pacing context was accepted") }
            catch (_: IllegalArgumentException) { }
        }
    }
}
