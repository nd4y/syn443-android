package io.syn443.identity

import org.junit.Assert.*
import org.junit.Test

class RefreshWriteGateTest {
    @Test fun abortWinsOnceAndRejectsEveryLateHeaderAttempt() {
        val gate=RefreshWriteGate()
        assertTrue(gate.abortBeforeHeaderWrite())
        assertFalse(gate.abortBeforeHeaderWrite())
        repeat(3) {
            assertEquals(DeliveryFailure.CANCELLED,assertThrows(DeliveryException::class.java) {
                gate.claimBeforeHeaderWrite()
            }.reason)
        }
    }
    @Test fun firstClaimRetainsUnknownAcrossNonceRetriesAndSubsequentFailures() {
        val gate=RefreshWriteGate()
        repeat(3) {gate.claimBeforeHeaderWrite();assertFalse(gate.abortBeforeHeaderWrite())}
    }
    @Test fun oneAttemptsAbortCannotAuthorizeOrCancelAnotherAttempt() {
        val abandoned=RefreshWriteGate();val current=RefreshWriteGate()
        assertTrue(abandoned.abortBeforeHeaderWrite())
        current.claimBeforeHeaderWrite()
        assertFalse(current.abortBeforeHeaderWrite())
        assertEquals(DeliveryFailure.CANCELLED,assertThrows(DeliveryException::class.java) {
            abandoned.claimBeforeHeaderWrite()
        }.reason)
    }
}
