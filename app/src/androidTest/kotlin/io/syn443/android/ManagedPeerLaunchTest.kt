package io.syn443.android

import io.syn443.android.vpn.ManagedPeerLaunch
import io.syn443.android.vpn.ManagedNetworkMode
import io.syn443.decision.NetworkMode
import org.junit.Assert.*
import org.junit.Test

class ManagedPeerLaunchTest {
    private fun choice(mode: NetworkMode) = ManagedNetworkMode.View(
        ManagedNetworkMode.Scope(1, 2, "engine", "config", "authority", 1),
        mode, "automatic", emptyList(), 0, 0L, 300_000L, "decision")

    @Test fun heldPeerCannotSelectAnInitialPathFromAnUnknownOrManualMode() {
        val held = ManagedPeerLaunch.rendered(true, null)
        assertEquals(ManagedPeerLaunch.HELD, held)
        for (mode in NetworkMode.entries) {
            val view = choice(mode)
            assertNull(held.candidate(view, false))
            assertNull(held.candidate(view.copy(source = "manual"), true))
            assertNull(held.candidate(view.copy(until = 5_000L), true))
            assertNull(held.candidate(view.copy(stamp = ""), true))
        }
        assertNull(held.candidate(choice(NetworkMode.UNKNOWN), true))
        assertThrows(IllegalStateException::class.java) { ManagedPeerLaunch.rendered(true, false) }
        assertThrows(IllegalStateException::class.java) { ManagedPeerLaunch.rendered(true, true) }
    }

    @Test fun initialProbeAndLiveReplacementHaveDifferentPermittedDirections() {
        val direct = ManagedPeerLaunch.rendered(false, false)
        val detour = ManagedPeerLaunch.rendered(false, true)
        val held = ManagedPeerLaunch.rendered(true, null)
        assertSame(ManagedPeerLaunch.rendered(false, null), direct)
        assertFalse(direct.canCheckDirect)
        val restricted = choice(NetworkMode.CELLULAR_RESTRICTED)
        assertEquals(ManagedPeerLaunch.Target.VLESS, held.candidate(restricted, true))
        assertEquals(ManagedPeerLaunch.Target.VLESS, direct.candidate(restricted, false))
        assertNull(detour.candidate(restricted, true))
        for (mode in listOf(NetworkMode.CELLULAR, NetworkMode.WIFI, NetworkMode.HOME_WIFI)) {
            val view = choice(mode)
            assertNull(direct.candidate(view, true))
            assertNull(detour.candidate(view, false))
            assertEquals(ManagedPeerLaunch.Target.DIRECT, held.candidate(view, true))
            assertEquals(ManagedPeerLaunch.Target.DIRECT, detour.candidate(view, true))
        }
    }
}
