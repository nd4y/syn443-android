package io.syn443.host

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NativeBindGuardTest {
    private val host = HostFence.Token("a".repeat(32), 1)

    @Test fun supersededReservationReleasesBeforeRegistration() {
        val owner = NativeDispatchOwner()
        assertFalse(NativeBindGuard.superseded(null, 5))
        val preparing = checkNotNull(owner.reserve(4, 7))
        // A route preparation error races the next Connect. No ServiceConnection,
        // host token or engine has been created for the reserved work.
        assertFalse(NativeBindGuard.acceptsCallback(null, preparing, null, preparing, true))
        assertFalse(NativeBindGuard.superseded(preparing, 4))
        assertTrue(NativeBindGuard.superseded(preparing, 5))
        assertTrue(owner.revoke(preparing))
        assertFalse(owner.bind(preparing, host))
        assertFalse(owner.release(preparing))
        assertTrue(owner.dispatcherAborted(preparing))
        assertTrue(owner.release(preparing))
        val replacement = checkNotNull(owner.reserve(5, 7))
        assertTrue(owner.bind(replacement, host))
        assertTrue(owner.dispatch(replacement, host, 5, 7, 7))
    }

    @Test fun repeatedConnectRetiresOnlyAfterExitProof() {
        val owner = NativeDispatchOwner()
        val connection = Any()
        val receipt = checkNotNull(owner.reserve(4, 7))
        assertTrue(owner.bind(receipt, host))

        // Connect again before the first service connection callback.
        assertTrue(NativeBindGuard.superseded(receipt, 5))
        assertTrue(owner.revoke(receipt))
        assertTrue(NativeBindGuard.acceptsCallback(connection, receipt, connection, receipt, true))
        assertFalse(owner.dispatch(receipt, host, 4, 7, 7))
        assertTrue(owner.dispatcherAborted(receipt))
        assertFalse(owner.confirmedExit(receipt, host, false))
        assertFalse(owner.release(receipt))
        assertNull(owner.reserve(5, 7))
        assertTrue(owner.confirmedExit(receipt, host, true))
        assertTrue(owner.release(receipt))
        checkNotNull(owner.reserve(5, 7))
    }

    @Test fun unchangedGenerationAllowsOriginalDispatch() {
        val owner = NativeDispatchOwner()
        val connection = Any()
        val receipt = checkNotNull(owner.reserve(4, 7))
        assertTrue(owner.bind(receipt, host))
        assertTrue(NativeBindGuard.acceptsCallback(connection, receipt, connection, receipt, true))
        assertFalse(NativeBindGuard.superseded(receipt, 4))
        // A new physical network epoch alone does not replace the intent.
        assertTrue(owner.dispatch(receipt, host, 4, 8, 8))
        assertFalse(owner.dispatch(receipt, host, 4, 8, 8))
    }

    @Test fun lateCallbackCannotRetireReplacement() {
        data class Connection(val label: String)
        val old = Connection("service")
        val replacement = old.copy()
        val owner = NativeDispatchOwner()
        val previous = checkNotNull(owner.reserve(4, 7))
        assertTrue(owner.revoke(previous))
        assertTrue(owner.dispatcherAborted(previous))
        assertTrue(owner.release(previous))
        val active = checkNotNull(owner.reserve(5, 7))
        assertTrue(owner.bind(active, host))

        // Even when the replacement itself is stale, only its exact registration
        // can request retirement. Structural equality must not be sufficient.
        assertTrue(NativeBindGuard.superseded(active, 6))
        assertFalse(NativeBindGuard.acceptsCallback(replacement, active, old, previous, true))
        assertFalse(NativeBindGuard.acceptsCallback(replacement, active, old, active, true))
        assertFalse(NativeBindGuard.acceptsCallback(replacement, active, replacement, previous, true))
        assertFalse(NativeBindGuard.acceptsCallback(null, active, null, active, true))
        assertFalse(NativeBindGuard.acceptsCallback(replacement, null, replacement, null, true))
        assertFalse(NativeBindGuard.acceptsCallback(replacement, active, replacement, active, false))
        assertTrue(owner.current(active, 5))
        assertTrue(NativeBindGuard.acceptsCallback(replacement, active, replacement, active, true))
    }

    @Test fun pendingIdentityUsesOnlyTheOriginalStopWindow() {
        val owner = NativeDispatchOwner()
        val pending = checkNotNull(owner.reserve(4, 7))
        assertTrue(owner.bind(pending, host))
        assertTrue(owner.revoke(pending))
        assertTrue(NativeBindGuard.awaitingIdentity(true, 0))
        assertTrue(NativeBindGuard.awaitingIdentity(true, 2_999))
        assertFalse(NativeBindGuard.awaitingIdentity(false, 1))
        assertFalse(NativeBindGuard.awaitingIdentity(true, 3_000))
        // Expiry permits unbind only. It grants no dispatch or replacement.
        assertTrue(owner.dispatcherAborted(pending))
        assertFalse(owner.dispatch(pending, host, 4, 7, 7))
        assertFalse(owner.release(pending))
        assertNull(owner.reserve(5, 7))
        assertTrue(owner.confirmedExit(pending, host, true))
        assertTrue(owner.release(pending))
    }

    @Test fun deadBinderOrChangedProcessCannotAuthorizeTermination() {
        val known: (Int) -> Long? = { pid ->
            assertEquals(95, pid)
            101L
        }
        val live = { true }
        assertNull(NativeBindGuard.confirmedStartTicks(0, 42, live, known))
        assertNull(NativeBindGuard.confirmedStartTicks(42, 42, live, known))
        assertNull(NativeBindGuard.confirmedStartTicks(95, 42, { false }, known))
        assertNull(NativeBindGuard.confirmedStartTicks(95, 42, live) { null })
        assertNull(NativeBindGuard.confirmedStartTicks(95, 42, live) { 0L })
        var ticks = 101L
        assertNull(NativeBindGuard.confirmedStartTicks(95, 42, live) { ticks++ })
        var alive = true
        assertNull(NativeBindGuard.confirmedStartTicks(95, 42, { alive }) {
            alive = false
            101L
        })
        assertEquals(101L, NativeBindGuard.confirmedStartTicks(95, 42, live, known))
    }
}
