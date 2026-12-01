package io.syn443.android

import android.os.Binder
import android.os.ParcelFileDescriptor
import io.syn443.android.vpn.PhysicalIdentityRoute
import io.syn443.android.vpn.PhysicalNetworks
import io.syn443.android.vpn.PhysicalSnapshot
import io.syn443.android.vpn.RuntimeObservationCapture
import io.syn443.android.vpn.SupportStatusForeground
import io.syn443.android.vpn.SupportStatusVpnIntent
import io.syn443.android.vpn.reviewFields
import io.syn443.android.vpn.supportStatusRegistered
import io.syn443.identity.DeliveryException
import io.syn443.identity.LoginIntent
import io.syn443.identity.LoginPhase
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.net.InetAddress
import java.net.Socket

class SupportStatusForegroundTest {
    private val login = LoginIntent(
        phase = LoginPhase.PROVISIONING, maybeRegistered = true, deviceId = "synthetic-device",
        keyAlias = "synthetic-key", sessionGeneration = 4L,
    )
    private val off = SupportStatusVpnIntent(12L, false)

    @Test fun foregroundWriterLossRejectsBothDispatchEdgesEvenWithoutRevoke() {
        // Both edges use the production guard. Exercise loss before headers and
        // loss between the accepted header edge and the body edge separately.
        repeat(2) { beforeAllowedCalls ->
            val owner = Binder()
            val other = Binder()
            val (reader, writer) = ParcelFileDescriptor.createPipe()
            val id = "f".repeat(32)
            SupportStatusForeground(id, owner, reader, login, off, 1, 100, 200, retire = {}).use { request ->
                try {
                    request.attach()
                    assertTrue(request.matches(id, owner))
                    assertFalse(request.matches(id, owner, io.syn443.android.vpn.ForegroundSupportKind.RECONNECT))
                    assertFalse(request.matches(id, other))
                    assertFalse(request.matches("e".repeat(32), owner))
                    repeat(beforeAllowedCalls) { request.requireDispatch(1, { off }, { true }, {}) }
                    assertThrows(IllegalArgumentException::class.java) {
                        request.requireDispatch(1, { off }, {
                            // Closing during the last other authorization check
                            // must be observed even before the watch callback runs.
                            writer.close()
                            true
                        }, {})
                    }
                    assertFalse(request.open())
                } finally {
                    runCatching { writer.close() }
                }
            }
        }
    }

    @Test fun registeredOffDispatchRejectsReplacedVpnBootSessionOrRoute() {
        assertTrue(supportStatusRegistered(login))
        assertTrue(supportStatusRegistered(login.copy(phase = LoginPhase.POLICY_CACHED)))
        assertFalse(supportStatusRegistered(login.copy(phase = LoginPhase.REFRESHING)))
        assertFalse(supportStatusRegistered(login.copy(phase = LoginPhase.NEEDS_REAUTH)))
        assertFalse(supportStatusRegistered(login.copy(maybeRegistered = false)))
        assertFalse(supportStatusRegistered(login.copy(sessionGeneration = -1)))
        val first = PhysicalSnapshot(1, true, true, true, "synthetic-a")
        var available = listOf(first)
        val route = PhysicalIdentityRoute.capture(object : PhysicalNetworks {
            override fun snapshots() = available
            override fun resolve(handle: Long, host: String): List<InetAddress> = error("No DNS in admission")
            override fun bind(handle: Long, socket: Socket) = error("No socket in admission")
        })
        val (reader, writer) = ParcelFileDescriptor.createPipe()
        writer.use {
            SupportStatusForeground("c".repeat(32), Binder(), reader, login, off, 1, 100, 200, retire = {}).use { request ->
                request.attach()
                request.requireDispatch(1, { off }, { true }, route::check)
                assertThrows(IllegalArgumentException::class.java) {
                    request.requireDispatch(1, { off.copy(generation = 13) }, { true }, route::check)
                }
                assertThrows(IllegalArgumentException::class.java) {
                    request.requireDispatch(1, { off.copy(desiredOn = true) }, { true }, route::check)
                }
                assertThrows(IllegalArgumentException::class.java) {
                    request.requireDispatch(2, { off }, { true }, route::check)
                }
                assertThrows(IllegalArgumentException::class.java) {
                    request.requireDispatch(1, { off }, { false }, route::check)
                }
                available = listOf(first.copy(handle = 2))
                assertThrows(DeliveryException::class.java) {
                    request.requireDispatch(1, { off }, { true }, route::check)
                }
            }
        }
    }

    @Test fun supportPreviewContainsOnlyCoarseRuntimeFacts() {
        val status = JSONObject().put("desiredOn", false).put("engineStateKnown", true)
            .put("engineActive", false).put("process", "synthetic-hidden").put("peer", "synthetic-peer")
        val offSnapshot = RuntimeObservationCapture.supportSnapshot(status, 0, "wifi", 42)
        val preview = offSnapshot.reviewFields()
        assertEquals(
            setOf("build", "phase", "policyRevision", "engineKnown", "engineActive", "network"),
            preview.keys().asSequence().toSet(),
        )
        assertEquals("off", preview.getString("phase"))
        assertEquals(0L, preview.getLong("policyRevision"))
        assertTrue(preview.getBoolean("engineKnown"))
        assertFalse(preview.getBoolean("engineActive"))
        status.put("desiredOn", true).put("phase", "Online").put("engineActive", true)
        val noAuthority = RuntimeObservationCapture.supportSnapshot(status, 0, "wifi", 42)
        assertEquals("unknown", noAuthority.phase)
        assertFalse(noAuthority.engineKnown)
        assertFalse(noAuthority.engineActive)
        val ready = RuntimeObservationCapture.supportSnapshot(status, 7, "wifi", 42)
        assertEquals("online", ready.phase)
        assertEquals(7L, ready.policyRevision)
        assertTrue(ready.engineKnown)
        assertTrue(ready.engineActive)
    }
}
