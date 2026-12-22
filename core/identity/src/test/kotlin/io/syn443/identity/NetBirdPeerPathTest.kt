package io.syn443.identity

import org.junit.Assert.assertEquals
import org.junit.Test

class NetBirdPeerPathTest {
    @Test fun directAndRelayRequireConsistentPeerEvidence() {
        val candidates = listOf("host", "srflx", "prflx")
        for (local in candidates) for (remote in candidates) {
            assertEquals(NetBirdPeerPath.P2P, NetBirdPeerPath.classify("direct", "connected", false, local, remote))
            assertEquals(NetBirdPeerPath.UNKNOWN, NetBirdPeerPath.classify("vless", "connected", false, local, remote))
        }
        for (mode in listOf("direct", "vless")) {
            assertEquals(NetBirdPeerPath.RELAY, NetBirdPeerPath.classify(mode, "connected", true, "", ""))
            for (ice in listOf(null, "host", "relay", "unexpected")) {
                assertEquals(NetBirdPeerPath.UNKNOWN, NetBirdPeerPath.classify(mode, "connected", true, ice, ""))
                assertEquals(NetBirdPeerPath.UNKNOWN, NetBirdPeerPath.classify(mode, "connected", true, "", ice))
            }
        }
        for (ice in listOf(null, "", "relay", "HOST", "unknown")) {
            assertEquals(NetBirdPeerPath.UNKNOWN, NetBirdPeerPath.classify("direct", "connected", false, ice, "host"))
            assertEquals(NetBirdPeerPath.UNKNOWN, NetBirdPeerPath.classify("direct", "connected", false, "host", ice))
        }
    }

    @Test fun missingFlagsAndInactivePeersNeverProveAPath() {
        for (mode in listOf(null, "", "DIRECT", "other")) {
            assertEquals(NetBirdPeerPath.UNKNOWN, NetBirdPeerPath.classify(mode, "connected", true, "", ""))
            assertEquals(NetBirdPeerPath.UNKNOWN, NetBirdPeerPath.classify(mode, "connected", false, "host", "host"))
        }
        for (state in listOf("connecting", "disconnected")) {
            assertEquals(NetBirdPeerPath.INACTIVE, NetBirdPeerPath.classify("direct", state, false, "", ""))
            assertEquals(NetBirdPeerPath.UNKNOWN, NetBirdPeerPath.classify("direct", state, true, "", ""))
            assertEquals(NetBirdPeerPath.UNKNOWN, NetBirdPeerPath.classify("direct", state, false, "", "host"))
        }
        for (state in listOf(null, "connected", "connecting", "disconnected", "future")) {
            assertEquals(NetBirdPeerPath.UNKNOWN, NetBirdPeerPath.classify("direct", state, null, "", ""))
            assertEquals(NetBirdPeerPath.UNKNOWN, NetBirdPeerPath.classify("direct", state, null, "host", "host"))
        }
        assertEquals(NetBirdPeerPath.UNKNOWN, NetBirdPeerPath.classify("direct", null, false, "host", "host"))
        assertEquals(NetBirdPeerPath.UNKNOWN, NetBirdPeerPath.classify("vless", "future", true, "", ""))
    }
}
