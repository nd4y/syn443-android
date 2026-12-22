package io.syn443.host

import org.junit.Assert.*
import org.junit.Test

class OverlayExitWitnessTest {
    private val fence = HostFence("a".repeat(32))
    private val dispatch = NativeDispatchOwner()
    private val receipt = checkNotNull(dispatch.reserve(4, 7))
    private val host = checkNotNull(fence.reserveStart(1).snapshot.token)

    private fun start() {
        assertTrue(dispatch.bind(receipt, host))
        assertTrue(dispatch.dispatch(receipt, host, 4, 7, 7))
        assertFalse(dispatch.running(receipt, host))
        assertTrue(dispatch.ready(receipt, host))
        assertEquals(HostFence.Phase.RUNNING, fence.started(host, 2).snapshot.phase)
        assertTrue(dispatch.running(receipt, host))
    }

    private fun retireDispatch() {
        assertTrue(dispatch.revoke(receipt))
        assertFalse(dispatch.running(receipt, host))
        assertTrue(dispatch.dispatcherAborted(receipt))
        assertFalse(dispatch.confirmedExit(receipt, host, false))
        assertFalse(dispatch.release(receipt))
        assertTrue(dispatch.confirmedExit(receipt, host, true))
        assertFalse(dispatch.releasedAfterReady(receipt, host))
        assertTrue(dispatch.release(receipt))
        assertTrue(dispatch.releasedAfterReady(receipt, host))
    }

    @Test fun readyExitRequiresOriginalTokenAndReceipt() {
        val other = checkNotNull(NativeDispatchOwner().reserve(4, 7))
        val copy = host.copy()
        assertEquals(host, copy)
        assertNotSame(host, copy)
        assertFalse(dispatch.running(receipt, host))
        start()
        assertFalse(dispatch.running(other, host))
        assertFalse(dispatch.running(receipt, copy))
        assertFalse(dispatch.releasedAfterReady(receipt, host))
        assertFalse(fence.idleAfter(host))
        assertEquals(HostFence.Phase.STOPPING, fence.requestStop(3).snapshot.phase)
        retireDispatch()
        assertFalse(dispatch.running(receipt, host))
        assertFalse(dispatch.releasedAfterReady(other, host))
        assertFalse(dispatch.releasedAfterReady(receipt, copy))
        assertFalse(fence.idleAfter(host))
        assertEquals(HostFence.Phase.IDLE, fence.confirmedExit(host, true, 4).snapshot.phase)
        assertTrue(fence.idleAfter(host))
        assertFalse(fence.idleAfter(copy))
        assertTrue(dispatch.releasedAfterReady(receipt, host))
    }

    @Test fun replacementPermanentlyRetiresBothExitWitnesses() {
        start()
        fence.requestStop(3)
        retireDispatch()
        fence.confirmedExit(host, true, 4)
        assertTrue(fence.idleAfter(host))

        // An aborted reservation counts even if it never obtained a host.
        val next = checkNotNull(dispatch.reserve(4, 7))
        assertFalse(dispatch.releasedAfterReady(receipt, host))
        assertTrue(dispatch.revoke(next))
        assertTrue(dispatch.dispatcherAborted(next))
        assertTrue(dispatch.release(next))
        assertTrue(dispatch.release(receipt))
        assertFalse(dispatch.releasedAfterReady(receipt, host))
        assertFalse(dispatch.releasedAfterReady(next, host))

        val replacement = checkNotNull(fence.reserveStart(5).snapshot.token)
        assertFalse(fence.idleAfter(host))
        assertEquals(HostFence.Phase.IDLE, fence.confirmedExit(replacement, true, 6).snapshot.phase)
        assertTrue(fence.idleAfter(replacement))
        assertFalse(fence.idleAfter(host))
        assertNotNull(fence.confirmedExit(host, true, 7).rejection)
        assertFalse(fence.idleAfter(host))
        assertTrue(fence.idleAfter(replacement))
    }

    @Test fun abortedOrUnreadyDispatchCannotProveReadyExit() {
        for (stage in listOf("reserved", "bound", "dispatched")) {
            val owner = NativeDispatchOwner()
            val pending = checkNotNull(owner.reserve(4, 7))
            if (stage != "reserved") assertTrue(owner.bind(pending, host))
            if (stage == "dispatched") assertTrue(owner.dispatch(pending, host, 4, 7, 7))
            assertFalse(owner.running(pending, host))
            assertTrue(owner.revoke(pending))
            assertTrue(owner.dispatcherAborted(pending))
            if (stage != "reserved") assertTrue(owner.confirmedExit(pending, host, true))
            assertTrue(owner.release(pending))
            assertFalse(stage, owner.releasedAfterReady(pending, host))
        }
    }

    @Test fun delayedIdentityReleaseCannotAuthorizeHandoff() {
        for (repeatExit in listOf(false, true)) {
            val supervisor = HostFence("b".repeat(32))
            val token = checkNotNull(supervisor.reserveStart(1).snapshot.token)
            supervisor.started(token, 2)
            supervisor.requestStop(3)
            assertEquals(HostFence.Phase.AWAITING_RELEASE, supervisor.confirmedExit(token, false, 4).snapshot.phase)
            assertFalse(supervisor.idleAfter(token))
            // A delayed release may unblock a normal restart. Neither form of
            // acknowledgement can turn an uncertain stop into a handoff.
            val result = if (repeatExit) supervisor.confirmedExit(token, true, 5)
                else supervisor.confirmedRelease(token, 5)
            assertEquals(HostFence.Phase.IDLE, result.snapshot.phase)
            assertFalse(supervisor.idleAfter(token))
            assertNotNull(supervisor.reserveStart(6).snapshot.token)
        }
    }
}
