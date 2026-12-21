package io.syn443.decision

import org.junit.Assert.*
import org.junit.Test

class PathStabilityHistoryTest {
    private val path = PathHealthKey("path-a", ExitClass.NON_RU, "web")
    private val pass = ProbeVerdict.VERIFIED
    private val fail = ProbeVerdict.CONFIRMED_PATH_FAILURE
    private val active = path.copy(pathId = "active")

    private fun measurements(count: Int = 10, baseline: Int = 5, failure: Int = 0,
                             latency: (Int) -> Long = { 124L }): PathStabilityHistory {
        val history = PathStabilityHistory()
        for (i in 1..baseline) {
            val at = 100L - baseline + i
            assertTrue(history.observeVerified(active, i.toLong(), at, at, 100))
        }
        for (i in 1..count) {
            val at = 200L + i
            if (i == failure) assertTrue(history.observe(path, i.toLong(), at, at, fail))
            else assertTrue(history.observeVerified(path, i.toLong(), at, at, latency(i)))
        }
        return history
    }

    @Test fun confidenceRequiresStableComparableWindowsAndExactAttempt() {
        fun wins(n: Int, baseline: Int) =
            measurements(n, baseline).strongerConfidence(path, n.toLong(), active, 100, 300)
        assertTrue(wins(10, 5))
        assertTrue(wins(10, 9))
        assertFalse(wins(10, 10))
        assertFalse(wins(9, 5))
        assertFalse(wins(10, 4))
        val history = measurements()
        assertFalse(history.strongerConfidence(path, 9, active, 100, 300))
        assertFalse(history.strongerConfidence(path, 10, active, 99, 300))
        assertFalse(history.strongerConfidence(path, 10, active.copy(metricGroup = "foreign"), 100, 300))
        assertFalse(history.strongerConfidence(path, 10, active.copy(intent = ExitClass.RU), 100, 300))
        assertTrue(history.strongerConfidence(path, 10, active, 100, 300))
        assertFalse(history.strongerConfidence(path, 10, active, 100, 299))
        assertTrue(history.strongerConfidence(path, 10, active, 100, 30_210))
        assertFalse(history.strongerConfidence(path, 10, active, 100, 30_211))
        val snapshot = checkNotNull(history.selectedSnapshot(path, 10, 30_211))
        assertEquals(PathStabilityHistory.Assessment(PathStabilityHistory.Quality.STEADY, 5), snapshot.at(30_211))
    }

    @Test fun confidenceUsesMeasuredP95AndLatestBandWithoutBorrowingPastLosses() {
        fun wins(history: PathStabilityHistory, n: Long = 10) =
            history.strongerConfidence(path, n, active, 100, 300)
        assertFalse(wins(measurements { if (it == 1) 125 else 124 }))
        assertTrue(wins(measurements(20) { if (it == 1) 125 else 124 }, 20))
        assertFalse(wins(measurements(20) { if (it == 20) 125 else 124 }, 20))
        assertFalse(wins(measurements(19, failure = 1), 19))
        assertTrue(wins(measurements(20, failure = 1), 20))
        assertFalse(wins(measurements(20, failure = 16), 20))
        assertTrue(wins(measurements(21, failure = 2), 21))
    }

    @Test fun confidenceIgnoresDuplicateStaleAndUntimedResultsAndExpiresAtTenMinutes() {
        val history = PathStabilityHistory()
        assertTrue(history.observeVerified(path, 1, 100, 100, 100))
        for (i in 1L..5L) {
            val at = 599_000L + i
            assertTrue(history.observeVerified(active, i, at, at, 100))
        }
        for (i in 2L..9L) {
            val at = 599_010L + i
            assertTrue(history.observeVerified(path, i, at, at, 100))
        }
        assertFalse(history.observeVerified(path, 9, 599_020, 599_020, 100))
        assertFalse(history.observeVerified(path, 10, 560_000, 599_020, 100))
        assertFalse(history.observeVerified(path, 10, 599_020, 599_020, 12_000))
        assertTrue(history.observe(path, 10, 599_020, 599_020, pass))
        assertFalse(history.strongerConfidence(path, 10, active, 599_005, 599_020))
        assertTrue(history.observeVerified(path, 11, 599_021, 599_021, 100))
        assertTrue(history.strongerConfidence(path, 11, active, 599_005, 600_099))
        assertFalse(history.strongerConfidence(path, 11, active, 599_005, 600_100))
        assertTrue(history.observeVerified(path, 12, 600_101, 600_101, 100))
        assertTrue(history.strongerConfidence(path, 12, active, 599_005, 600_101))
        assertTrue(history.resetAdvisory(path, 600_102))
        for (i in 13L..17L) {
            val at = 600_100L + i
            assertTrue(history.observeVerified(path, i, at, at, 100))
        }
        assertFalse(history.strongerConfidence(path, 17, active, 599_005, 600_117))
        history.clear()
        assertFalse(history.strongerConfidence(path, 17, active, 599_005, 600_117))
    }

    @Test fun threeAttributedFailuresAmongFiveRequireThreeFreshSuccessesForRecovery() {
        val history = PathStabilityHistory()
        val outcomes = listOf(fail, pass, fail, pass, fail, pass, pass, pass)
        val expected = listOf("INSUFFICIENT", "INSUFFICIENT", "INSUFFICIENT", "INSUFFICIENT",
            "DEGRADED", "DEGRADED", "DEGRADED", "STEADY")
        outcomes.forEachIndexed { i, outcome ->
            val at = 100L + i
            assertTrue(history.observe(path, at, at, at, outcome))
            assertEquals(expected[i], history.quality(path, at).name)
        }
        assertEquals(PathStabilityHistory.Quality.INSUFFICIENT, history.quality(path, 600_107))
    }

    @Test fun duplicateStaleCommonAndForeignOutcomesCannotRepairDegradedHistory() {
        val history = PathStabilityHistory()
        for (i in 1L..3L) assertTrue(history.observe(path, i, i, i, fail))
        for (verdict in ProbeVerdict.values().filter { it != pass && it != fail }) {
            assertFalse(history.observe(path, 4, 4, 4, verdict))
        }
        assertFalse(history.observe(path, 3, 4, 4, pass))
        assertFalse(history.observe(path, 4, 2, 4, pass))
        assertFalse(history.observe(path, 4, 4, 30_005, pass))
        val other = path.copy(metricGroup = "other")
        for (i in 30_006L..30_008L) assertTrue(history.observe(other, i, i, i, pass))
        assertEquals(PathStabilityHistory.Quality.DEGRADED, history.quality(path, 30_008))
        assertEquals(PathStabilityHistory.Quality.STEADY, history.quality(other, 30_008))
        history.clear()
        assertEquals(PathStabilityHistory.Quality.INSUFFICIENT, history.quality(path, 30_009))
    }

    @Test fun oldAndEvictedMeasurementsDoNotBecomePositiveEvidence() {
        val history = PathStabilityHistory()
        for (i in 1L..2L) assertTrue(history.observe(path, i, i, i, fail))
        for (i in 3L..6L) assertTrue(history.observe(path, i, i, i, pass))
        assertTrue(history.observe(path, 7, 7, 7, fail))
        assertEquals(PathStabilityHistory.Quality.INSUFFICIENT, history.quality(path, 7))
        for (i in 1..64) {
            val key = path.copy(pathId = "peer-$i")
            for (j in 1L..3L) assertTrue(history.observe(key, j, 10, 10, fail))
        }
        assertFalse(history.observe(path, 8, 11, 11, pass))
        assertEquals(PathStabilityHistory.Quality.DEGRADED, history.quality(path.copy(pathId = "peer-1"), 11))
        assertTrue(history.observe(path, 9, 600_011, 600_011, pass))
        assertEquals(PathStabilityHistory.Quality.INSUFFICIENT, history.quality(path, 600_011))
    }

    @Test fun selectedAssessmentRequiresItsExactSuccessAndAgesWithoutChangingLiveEvidence() {
        val history = PathStabilityHistory()
        for (at in 100L..102L) assertTrue(history.observe(path, at, at, at, fail))
        assertNull(history.selectedSnapshot(path, 102, 102))
        assertTrue(history.observe(path, 103, 103, 103, pass))
        assertNull(history.selectedSnapshot(path, 102, 103))
        assertNull(history.selectedSnapshot(path, 103, 102))
        assertNull(history.selectedSnapshot(path.copy(metricGroup = "other"), 103, 103))
        val snapshot = checkNotNull(history.selectedSnapshot(path, 103, 103))
        assertNull(snapshot.at(102))
        assertNull(snapshot.at(Long.MAX_VALUE))
        fun expect(now: Long, quality: PathStabilityHistory.Quality, samples: Int) {
            assertEquals(PathStabilityHistory.Assessment(quality, samples), snapshot.at(now))
        }
        expect(103, PathStabilityHistory.Quality.DEGRADED, 4)
        expect(600_101, PathStabilityHistory.Quality.DEGRADED, 2)
        expect(600_102, PathStabilityHistory.Quality.INSUFFICIENT, 1)
        expect(600_103, PathStabilityHistory.Quality.INSUFFICIENT, 0)
        // A read at a later clock must not advance or expire the live decision history.
        for (at in 104L..105L) assertTrue(history.observe(path, at, at, at, pass))
        val steady = checkNotNull(history.selectedSnapshot(path, 105, 105))
        history.clear()
        expect(105, PathStabilityHistory.Quality.DEGRADED, 4)
        assertEquals(PathStabilityHistory.Quality.STEADY, steady.at(600_102)?.quality)
        assertEquals(PathStabilityHistory.Quality.INSUFFICIENT, steady.at(600_103)?.quality)
        assertNull(history.selectedSnapshot(path, 105, 105))
    }

    @Test fun advisoryResetKeepsOtherPathsAndRejectsLateOrReplayedEvidence() {
        val history = PathStabilityHistory()
        val other = path.copy(metricGroup = "other")
        val neverObserved = path.copy(metricGroup = "missing")
        for (i in 1L..3L) {
            assertTrue(history.observe(path, i, i, i, fail))
            assertTrue(history.observe(other, i, i, i, pass))
        }
        assertFalse(history.resetAdvisory(path, 2))
        assertFalse(history.resetAdvisory(neverObserved, 4))
        assertEquals(PathStabilityHistory.Quality.DEGRADED, history.quality(path, 4))
        assertTrue(history.resetAdvisory(path, 5))
        assertEquals(PathStabilityHistory.Quality.INSUFFICIENT, history.quality(path, 5))
        assertEquals(PathStabilityHistory.Quality.STEADY, history.quality(other, 5))
        assertFalse(history.observe(path, 3, 6, 6, pass))
        assertFalse(history.observe(path, 4, 5, 6, pass))
        for (i in 6L..8L) assertTrue(history.observe(path, i, i, i, fail))
        assertEquals(PathStabilityHistory.Quality.DEGRADED, history.quality(path, 8))
    }
}
