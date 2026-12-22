package io.syn443.host

import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NativeBindGuardTest {
    private val host = HostFence.Token("a".repeat(32), 1)

    @Test fun repeatedConnectRetiresOnlyAfterExitProof() {
        val owner = NativeDispatchOwner()
        val connection = Any()
        val receipt = checkNotNull(owner.reserve(4, 7))
        assertTrue(owner.bind(receipt, host))

        // Connect again before the first service connection callback.
        assertTrue(NativeBindGuard.superseded(connection, receipt, connection, receipt, 5))
        assertTrue(owner.revoke(receipt))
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
        assertFalse(NativeBindGuard.superseded(connection, receipt, connection, receipt, 4))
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
        assertFalse(NativeBindGuard.superseded(replacement, active, old, previous, 6))
        assertFalse(NativeBindGuard.superseded(replacement, active, old, active, 6))
        assertFalse(NativeBindGuard.superseded(replacement, active, replacement, previous, 6))
        assertFalse(NativeBindGuard.superseded(null, active, null, active, 6))
        assertFalse(NativeBindGuard.superseded(replacement, null, replacement, null, 6))
        assertTrue(owner.current(active, 5))
        assertTrue(NativeBindGuard.superseded(replacement, active, replacement, active, 6))
    }
}
