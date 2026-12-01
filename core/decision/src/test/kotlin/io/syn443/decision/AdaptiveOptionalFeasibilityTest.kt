package io.syn443.decision

import io.syn443.decision.AdaptiveOptionalFeasibility.FixedSchedule
import io.syn443.decision.AdaptiveOptionalFeasibility.ReservedStart
import io.syn443.decision.AdaptiveOptionalFeasibility.Result.*
import org.junit.Assert.*
import org.junit.Test

class AdaptiveOptionalFeasibilityTest {
    private val hour = 3_600_000L
    private fun checkpoint(at: Long = 0) = AdaptiveProbeBudget.Checkpoint(at, false, emptyList())
    private fun schedule(at: Long = 0, starts: List<ReservedStart> = emptyList(), through: Long = at + hour) =
        FixedSchedule(at, through, starts)
    private fun result(starts: List<ReservedStart>, at: Long = 0,
        prior: AdaptiveProbeBudget.Checkpoint = checkpoint(at)) =
        AdaptiveOptionalFeasibility.evaluate(prior, at, schedule(at, starts))

    @Test fun idleAndFixedBaselineRemainAdmissibleWithoutMovingReservations() {
        assertEquals(FEASIBLE, result(emptyList()))
        val starts = listOf(ReservedStart(5_000, true), ReservedStart(35_000, false), ReservedStart(hour, true))
        val before = starts.toList()
        assertEquals(FEASIBLE, result(starts))
        assertEquals(before, starts)
        val replay = AdaptiveProbeBudget.restore(checkpoint(), 0, true)
        assertTrue(replay.start(0, true))
        for (start in starts) assertTrue(replay.start(start.atMs, start.routine))
        assertEquals(3, replay.checkpoint().entries.size) // The optional start expired exactly at hour.
    }

    @Test fun futureRoutineSaturationCannotDisplaceTheLastMandatoryStart() {
        val full = (0 until 96).map { ReservedStart(5_000 + it * 37_500L, true) }
        val baseline = AdaptiveProbeBudget()
        for (start in full) assertTrue(baseline.start(start.atMs, start.routine))
        assertEquals(INFEASIBLE, result(full))
        assertEquals(FEASIBLE, result(full.dropLast(1)))
        assertEquals(3_567_500L, full.last().atMs)
    }

    @Test fun minuteAndSpacingBoundariesRejectOnlyTheInsertedWork() {
        val six = (1..6).map { ReservedStart(it * 5_000L, true) }
        assertEquals(INFEASIBLE, result(six))
        assertEquals(FEASIBLE, result(six.dropLast(1) + ReservedStart(60_000, true)))
        assertEquals(INFEASIBLE, result(listOf(ReservedStart(4_999, false))))
        assertEquals(FEASIBLE, result(listOf(ReservedStart(5_000, false))))
    }

    @Test fun rollingHourExpiryAndExistingDebtRetainTheExactBoundary() {
        val budget = AdaptiveProbeBudget()
        repeat(95) { assertTrue(budget.start(10_000 + it * 37_500L, true)) }
        assertTrue(budget.canStart(hour, false))
        val before = budget.checkpoint()
        assertEquals(INFEASIBLE, result(listOf(ReservedStart(hour + 9_999, true)), hour, before))
        assertEquals(FEASIBLE, result(listOf(ReservedStart(hour + 10_000, true)), hour, before))
        assertEquals(before, budget.checkpoint())
    }

    @Test fun fixedNonRoutineReservationsKeepTheirMinuteAndHourlyCapacity() {
        val routine = (1..5).map { ReservedStart(it * 5_000L, true) }
        val twoRecovery = listOf(ReservedStart(30_000, false), ReservedStart(35_000, false))
        assertEquals(FEASIBLE, result(routine + twoRecovery))
        assertEquals(INFEASIBLE, result(routine + twoRecovery + ReservedStart(40_000, false)))
        val full = (1..128).map { ReservedStart(it * 25_000L, it <= 95) }
        assertEquals(FEASIBLE, result(full.dropLast(1)))
        assertEquals(INFEASIBLE, result(full)) // The final fixed recovery start must not be displaced.
        val baseline = AdaptiveProbeBudget()
        for (start in full) assertTrue(baseline.start(start.atMs, start.routine))
    }

    @Test fun prepaidFutureStartsKeepTheirOriginalSpacingAndOwnership() {
        val budget = AdaptiveProbeBudget()
        assertTrue(budget.reserve(1_000, true, 2_000))
        val before = budget.checkpoint()
        assertEquals(-1_000L, before.entries.single().ageMs)
        assertEquals(INFEASIBLE, result(emptyList(), 1_000, before))
        assertEquals(INVALID_SNAPSHOT, result(listOf(ReservedStart(6_999, false)), 1_000, before))
        assertEquals(INFEASIBLE, result(listOf(ReservedStart(7_000, false)), 1_000, before))
        assertEquals(before, budget.checkpoint())
    }

    @Test fun incompleteStaleSealedAndImpossibleSnapshotsDifferFromCapacityDenial() {
        val empty = checkpoint()
        for (now in listOf(-1L, 1L, Decision.MAX_TIME, Long.MAX_VALUE))
            assertEquals(INVALID_SNAPSHOT, AdaptiveOptionalFeasibility.evaluate(empty, now, schedule()))
        assertEquals(INVALID_SNAPSHOT, AdaptiveOptionalFeasibility.evaluate(checkpoint(1), 0, schedule()))
        assertEquals(INVALID_SNAPSHOT, AdaptiveOptionalFeasibility.evaluate(empty, 0, schedule(at = 1)))
        assertEquals(INVALID_SNAPSHOT, AdaptiveOptionalFeasibility.evaluate(empty, 0, schedule(through = hour - 1)))
        assertEquals(INVALID_SNAPSHOT, AdaptiveOptionalFeasibility.evaluate(
            AdaptiveProbeBudget.Checkpoint(0, true, emptyList()), 0, schedule()))
        assertEquals(INVALID_SNAPSHOT, result(listOf(ReservedStart(5_000, true), ReservedStart(9_999, false))))
        assertEquals(INVALID_SNAPSHOT, result((1..97).map { ReservedStart(it * 35_000L, true) }))
        assertEquals(INFEASIBLE, result(listOf(ReservedStart(4_999, true))))
        val maximum = Decision.MAX_TIME - hour
        assertEquals(FEASIBLE, result(listOf(ReservedStart(Decision.MAX_TIME, false)), maximum))
    }

    @Test fun malformedInventoriesAndTimeBoundsFailBeforeEvaluation() {
        val invalid = listOf<() -> FixedSchedule>(
            { schedule(at = -1) }, { schedule(at = Decision.MAX_TIME - hour + 1) },
            { schedule(through = -1) }, { schedule(through = hour + 1) },
            { schedule(starts = listOf(ReservedStart(0, true))) },
            { schedule(starts = listOf(ReservedStart(hour + 1, true))) },
            { schedule(starts = listOf(ReservedStart(10_000, true), ReservedStart(5_000, false))) },
            { schedule(starts = listOf(ReservedStart(5_000, true), ReservedStart(5_000, false))) },
            { schedule(starts = (1..129).map { ReservedStart(it * 5_000L, false) }) },
        )
        for (create in invalid) assertThrows(IllegalArgumentException::class.java) { create() }
    }

    @Test fun ownedInputsAndCallerBudgetRemainUnchangedAcrossRepeatedQueries() {
        val budget = AdaptiveProbeBudget()
        assertTrue(budget.start(0, false))
        assertTrue(budget.canStart(5_000, false))
        val before = budget.checkpoint()
        val supplied = arrayListOf(ReservedStart(10_000, true), ReservedStart(65_000, false))
        val fixed = schedule(5_000, supplied)
        val expected = fixed.starts.toList()
        supplied.clear()
        supplied.add(ReservedStart(5_001, true))
        assertThrows(UnsupportedOperationException::class.java) { (fixed.starts as MutableList<ReservedStart>).clear() }
        repeat(10) {
            assertEquals(FEASIBLE, AdaptiveOptionalFeasibility.evaluate(before, 5_000, fixed))
            assertEquals(before, budget.checkpoint())
            assertEquals(expected, fixed.starts)
        }
        assertEquals("FixedSchedule([redacted])", fixed.toString())
        assertEquals("ReservedStart([redacted])", expected.first().toString())
    }
}
