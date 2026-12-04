package io.syn443.host

import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.Callable
import java.util.concurrent.Executors

class NativeDispatchOwnerTest {
    private val host = HostFence.Token("a".repeat(32), 1)
    private val otherHost = HostFence.Token("b".repeat(32), 1)
    private fun reserve(owner: NativeDispatchOwner, generation: Long = 4, epoch: Long = 7) =
        checkNotNull(owner.reserve(generation, epoch))
    private fun bind(owner: NativeDispatchOwner): NativeDispatchOwner.DispatchReceipt =
        reserve(owner).also { assertTrue(owner.bind(it, host)) }
    private fun dispatch(owner: NativeDispatchOwner): NativeDispatchOwner.DispatchReceipt =
        bind(owner).also { assertTrue(owner.dispatch(it, host, 4, 7, 7)) }

    @Test fun reservesOnePendingOwnerWithoutChargingOrStarting() {
        val owner = NativeDispatchOwner()
        assertNull(owner.reserve(-1, 0)); assertNull(owner.reserve(0, -1))
        val receipt = reserve(owner, 0, 0)
        assertEquals(0L, receipt.generation); assertEquals(0L, receipt.reservedEpoch)
        assertEquals("DispatchReceipt([redacted])", receipt.toString())
        assertTrue(owner.current(receipt, 0)); assertFalse(owner.current(receipt, 1))
        assertNull(owner.reserve(0, 0)); assertNull(owner.reserve(Long.MAX_VALUE, Long.MAX_VALUE))
        assertFalse(owner.release(receipt)); assertFalse(owner.dispatcherAborted(receipt))
        assertTrue(owner.revoke(receipt)); assertTrue(owner.dispatcherAborted(receipt)); assertTrue(owner.release(receipt))
        val maximum = reserve(owner, Long.MAX_VALUE, Long.MAX_VALUE)
        assertTrue(owner.bind(maximum, host))
        assertTrue(owner.dispatch(maximum, host, Long.MAX_VALUE, Long.MAX_VALUE, Long.MAX_VALUE))
    }

    @Test fun rejectsForeignAndForgedReceiptsAcrossEveryProof() {
        val owner = NativeDispatchOwner(); val foreign = NativeDispatchOwner()
        val other = reserve(foreign)
        val forged = NativeDispatchOwner.DispatchReceipt(owner, 4, 7)
        for (receipt in listOf(other, forged)) {
            assertFalse(owner.current(receipt, 4)); assertFalse(owner.bind(receipt, host))
            assertFalse(owner.dispatch(receipt, host, 4, 7, 7)); assertFalse(owner.ready(receipt, host))
            assertFalse(owner.revoke(receipt)); assertFalse(owner.dispatcherAborted(receipt))
            assertFalse(owner.confirmedExit(receipt, host, true)); assertFalse(owner.release(receipt))
        }
        assertTrue(foreign.current(other, 4))
    }

    @Test fun bindAndDispatchAreOneShotAndCarryExactHost() {
        val owner = NativeDispatchOwner(); val receipt = reserve(owner)
        assertFalse(owner.dispatch(receipt, host, 4, 7, 7)); assertFalse(owner.ready(receipt, host))
        assertTrue(owner.bind(receipt, host)); assertFalse(owner.bind(receipt, host))
        assertFalse(owner.bind(receipt, otherHost)); assertFalse(owner.dispatch(receipt, otherHost, 4, 7, 7))
        assertFalse(owner.ready(receipt, host))
        assertTrue(owner.dispatch(receipt, host, 4, 7, 7)); assertFalse(owner.dispatch(receipt, host, 4, 7, 7))
        assertFalse(owner.ready(receipt, otherHost)); assertTrue(owner.ready(receipt, host))
        assertFalse(owner.ready(receipt, host)); assertFalse(owner.release(receipt))
    }

    @Test fun currentGenerationAndDispatchEpochMustMatch() {
        val owner = NativeDispatchOwner(); val receipt = bind(owner)
        assertFalse(owner.dispatch(receipt, host, 3, 7, 7))
        assertFalse(owner.dispatch(receipt, host, 5, 7, 7))
        assertFalse(owner.dispatch(receipt, host, 4, 7, 8))
        assertFalse(owner.dispatch(receipt, host, 4, 8, 7))
        assertFalse(owner.dispatch(receipt, host, 4, 6, 6))
        assertTrue(owner.dispatch(receipt, host, 4, 8, 8))
    }

    @Test fun newNetworkAtDispatchDoesNotInvalidateOrdinaryBinding() {
        val owner = NativeDispatchOwner(); val receipt = bind(owner)
        assertTrue(owner.current(receipt, 4))
        assertTrue(owner.dispatch(receipt, host, 4, 19, 19))
        // Ordinary READY keeps its existing network-update path. It does not
        // claim that any probe captured at the reserved epoch is still valid.
        assertTrue(owner.ready(receipt, host)); assertEquals(7L, receipt.reservedEpoch)
    }

    @Test fun pendingRevocationNeedsExplicitDispatcherAbort() {
        val owner = NativeDispatchOwner(); val receipt = reserve(owner)
        assertTrue(owner.revoke(receipt)); assertTrue(owner.revoke(receipt))
        assertFalse(owner.current(receipt, 4)); assertFalse(owner.release(receipt))
        assertFalse(owner.bind(receipt, host)); assertFalse(owner.confirmedExit(receipt, host, true))
        assertNull(owner.reserve(5, 8))
        assertTrue(owner.dispatcherAborted(receipt)); assertTrue(owner.release(receipt))
        assertNotNull(owner.reserve(5, 8))
    }

    @Test fun boundAbortRequiresHostExitAndIdentityRelease() {
        val owner = NativeDispatchOwner(); val receipt = bind(owner)
        assertFalse(owner.confirmedExit(receipt, host, true))
        assertTrue(owner.revoke(receipt)); assertTrue(owner.dispatcherAborted(receipt))
        assertFalse(owner.release(receipt)); assertFalse(owner.confirmedExit(receipt, otherHost, true))
        assertFalse(owner.confirmedExit(receipt, host, false)); assertFalse(owner.release(receipt))
        assertTrue(owner.confirmedExit(receipt, host, true)); assertTrue(owner.release(receipt))
    }

    @Test fun transferredOwnerCannotReleaseFromPidOrTimeoutObservation() {
        val owner = NativeDispatchOwner(); val receipt = dispatch(owner)
        assertTrue(owner.revoke(receipt))
        // There is deliberately no timeout/PID/lock observer API. Even a true
        // exit proof alone cannot discard a still-pending dispatcher callback.
        assertTrue(owner.confirmedExit(receipt, host, true))
        repeat(20) { assertFalse(owner.release(receipt)); assertNull(owner.reserve(5, 8)) }
        assertTrue(owner.dispatcherAborted(receipt)); assertTrue(owner.release(receipt))
    }

    @Test fun lateBindAndReadyCannotReviveRevokedReceipt() {
        val owner = NativeDispatchOwner(); val receipt = dispatch(owner)
        assertTrue(owner.revoke(receipt))
        assertFalse(owner.dispatch(receipt, host, 4, 7, 7)); assertFalse(owner.ready(receipt, host))
        assertTrue(owner.dispatcherAborted(receipt)); assertTrue(owner.confirmedExit(receipt, host, true))
        assertTrue(owner.release(receipt))
        assertFalse(owner.bind(receipt, otherHost)); assertFalse(owner.ready(receipt, host))
        assertFalse(owner.current(receipt, 4))
    }

    @Test fun oldStopAndProofCannotRevokeOrReleaseReplacement() {
        val owner = NativeDispatchOwner(); val old = bind(owner)
        owner.revoke(old); owner.dispatcherAborted(old); owner.confirmedExit(old, host, true)
        assertTrue(owner.release(old))
        val replacement = reserve(owner, 5, 8)
        assertTrue(owner.bind(replacement, otherHost))
        assertFalse(owner.revoke(old)); assertFalse(owner.dispatcherAborted(old))
        assertFalse(owner.confirmedExit(old, otherHost, true)); assertTrue(owner.release(old))
        assertTrue(owner.current(replacement, 5)); assertFalse(owner.current(replacement, 4))
        assertNull(owner.reserve(6, 9)); assertTrue(owner.dispatch(replacement, otherHost, 5, 8, 8))
    }

    @Test fun ownedExitAndAbortProofsAreIdempotentInEitherOrder() {
        for (exitFirst in listOf(false, true)) {
            val owner = NativeDispatchOwner(); val receipt = dispatch(owner)
            owner.revoke(receipt)
            if (exitFirst) assertTrue(owner.confirmedExit(receipt, host, true))
            repeat(2) { assertTrue(owner.dispatcherAborted(receipt)) }
            repeat(2) { assertTrue(owner.confirmedExit(receipt, host, true)) }
            repeat(2) { assertTrue(owner.release(receipt)) }
            assertNotNull(owner.reserve(5, 8))
        }
    }

    @Test fun concurrentReservationsAndTerminalProofsHaveSingleWinner() {
        val owner = NativeDispatchOwner(); val pool = Executors.newFixedThreadPool(4)
        try {
            val receipts = pool.invokeAll((1..32).map { Callable { owner.reserve(4, 7) } }).mapNotNull { it.get() }
            assertEquals(1, receipts.size)
            val receipt = receipts.single(); assertTrue(owner.bind(receipt, host))
            val dispatches = pool.invokeAll((1..32).map { Callable { owner.dispatch(receipt, host, 4, 7, 7) } })
            assertEquals(1, dispatches.count { it.get() })
            assertTrue(owner.revoke(receipt))
            val proofs = pool.invokeAll((1..32).map { Callable {
                owner.dispatcherAborted(receipt); owner.confirmedExit(receipt, host, true); owner.release(receipt)
            } })
            assertTrue(proofs.all { it.get() }); assertNotNull(owner.reserve(5, 8))
        } finally { pool.shutdownNow() }
    }
}
