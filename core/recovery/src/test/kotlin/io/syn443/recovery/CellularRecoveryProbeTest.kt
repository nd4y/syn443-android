package io.syn443.recovery

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CellularRecoveryProbeTest {
    @Test fun oneEarlyConfirmationIsBoundToTheCurrentGenerationAndPath() {
        val retry = CellularRecoveryProbe()
        val current = CellularRecoveryProbe.Scope(7, 21)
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
        val retry = CellularRecoveryProbe()
        val first = CellularRecoveryProbe.Scope(3, 10)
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
        val retry = CellularRecoveryProbe()
        val first = CellularRecoveryProbe.Scope(9, 20)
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
}
