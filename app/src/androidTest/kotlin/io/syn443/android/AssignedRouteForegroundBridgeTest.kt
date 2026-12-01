package io.syn443.android

import android.os.Binder
import android.os.ParcelFileDescriptor
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.vpn.*
import io.syn443.identity.DeliveryException
import io.syn443.identity.DeliveryFailure
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.util.ArrayDeque

class AssignedRouteForegroundBridgeTest {
    private class Fixture : AutoCloseable {
        val signed = AssignedRouteRequestFixture()
        val pipe = ParcelFileDescriptor.createPipe()
        val queue = ArrayDeque<() -> Unit>()
        val id = "1".repeat(32)
        lateinit var resident: AssignedRouteResidentOwner
        val bridge = AssignedRouteForegroundBridge { owner, input ->
            resident = AssignedRouteResidentOwner(owner, input, { signed.identityCurrent },
                enqueue = { queue.add(it); true }, prepare = { read ->
                    val request = AssignedRouteDiagnosticRequest(signed.capture,
                        AssignedRouteDiagnosticTransport(signed.protocol, signed.session), signed.journal, owner, read, signed.slot)
                    AssignedRouteResidentOwner.Prepared(request, { request.available() }) { check(signed.identityCurrent) }
                }, retired = { signed.identityCurrent = false }, clock = { signed.now })
            resident.takeIf { it.attach() }
        }
        fun call(method: String, revision: Long = 0) = bridge.call(method, id, signed.screen, revision,
            if (method == AssignedRouteForegroundBridge.CHECK) ParcelFileDescriptor.dup(pipe[0].fileDescriptor) else null)
        fun drain() = queue.removeFirst().invoke()
        fun offer(): JSONObject {
            assertEquals("checking", call(AssignedRouteForegroundBridge.CHECK).getString("state")); drain()
            return call(AssignedRouteForegroundBridge.STATE).also { assertEquals("offer", it.getString("state")) }
        }
        fun preview(): JSONObject {
            val offer = offer(); call(AssignedRouteForegroundBridge.RUN, offer.getLong("revision")); drain()
            signed.now = 1200; signed.native.state = "completed"
            call(AssignedRouteForegroundBridge.STATE); drain()
            return call(AssignedRouteForegroundBridge.STATE).also { assertEquals("preview", it.getString("state")) }
        }
        override fun close() {
            if (::resident.isInitialized) resident.close()
            InstrumentationRegistry.getInstrumentation().waitForIdleSync()
            pipe.forEach { runCatching { it.close() } }; signed.close()
        }
    }

    @Test fun exactOrdinalPreviewMatchesExplicitSentBytesAndManualRetry() = Fixture().use { f ->
        f.signed.native.outcome = "UNKNOWN"
        f.signed.native.observations = listOf("UNKNOWN" to "probe_unavailable", "SKIPPED" to "not_checked")
        val preview = f.preview()
        assertEquals(setOf("schemaVersion", "state", "revision", "remainingMs", "outcome", "checks", "observations"), preview.keys().asSequence().toSet())
        assertEquals("UNKNOWN", preview.getString("outcome")); assertEquals(2, preview.getInt("checks"))
        assertFalse(preview.toString().contains("connectivity")); assertFalse(preview.toString().contains("probe.example"))
        assertEquals(0, f.signed.sends)
        f.signed.beforeSend = { throw DeliveryException(DeliveryFailure.TRANSPORT) }
        f.call(AssignedRouteForegroundBridge.SEND, preview.getLong("revision")); f.drain()
        val uncertain = f.call(AssignedRouteForegroundBridge.STATE)
        assertEquals("uncertain", uncertain.getString("state"))
        val first = f.signed.bodies.single().copyOf()
        val body = JSONObject(first.toString(Charsets.UTF_8))
        assertEquals(preview.getString("outcome"), body.getString("outcome"))
        val displayed = preview.getJSONArray("observations"); val sent = body.getJSONArray("checks")
        assertEquals(displayed.length(), sent.length())
        for (index in 0 until sent.length()) {
            assertEquals(setOf("outcome", "code"), sent.getJSONObject(index).keys().asSequence().toSet())
            for (field in listOf("outcome", "code")) assertEquals(displayed.getJSONObject(index).getString(field), sent.getJSONObject(index).getString(field))
        }
        f.signed.beforeSend = {}
        f.call(AssignedRouteForegroundBridge.SEND, uncertain.getLong("revision")); f.drain()
        assertEquals("stored", f.call(AssignedRouteForegroundBridge.STATE).getString("state"))
        assertArrayEquals(first, f.signed.bodies.last()); assertEquals(1, f.signed.native.starts)
        f.call(AssignedRouteForegroundBridge.SEND, uncertain.getLong("revision")); assertEquals(2, f.signed.sends)
    }

    @Test fun foreignOwnerRequestAndStaleRevisionCannotRunSendOrCloseCurrentChoice() = Fixture().use { f ->
        val offer = f.offer(); val revision = offer.getLong("revision")
        assertEquals("unavailable", f.bridge.call(AssignedRouteForegroundBridge.RUN, f.id, Binder(), revision).getString("state"))
        assertEquals("unavailable", f.bridge.call(AssignedRouteForegroundBridge.CLOSE, "2".repeat(32), f.signed.screen, revision).getString("state"))
        assertEquals("unavailable", f.call(AssignedRouteForegroundBridge.RUN, revision - 1).getString("state"))
        assertEquals(0, f.signed.creates); assertTrue(f.queue.isEmpty())
        f.call(AssignedRouteForegroundBridge.RUN, revision)
        f.call(AssignedRouteForegroundBridge.RUN, revision); assertEquals(1, f.queue.size)
        f.drain(); assertEquals(1, f.signed.native.starts)
        f.call(AssignedRouteForegroundBridge.CLOSE)
        assertEquals("unavailable", f.call(AssignedRouteForegroundBridge.STATE).getString("state"))
        assertEquals("unavailable", f.call(AssignedRouteForegroundBridge.CHECK).getString("state"))
        assertEquals(1, f.signed.fetches)
    }

    @Test fun foregroundExpiryAndCurrentAuthorityLossClearRowsBeforeAnySend() {
        val losses: List<(Fixture) -> Unit> = listOf({ it.pipe[1].close() }, { it.signed.identityCurrent = false },
            { it.signed.now = 61_000 }, { it.signed.runtimeCurrent = false })
        losses.forEach { lose -> Fixture().use { f ->
            val preview = f.preview(); lose(f)
            val denied = f.call(AssignedRouteForegroundBridge.STATE)
            assertEquals(setOf("schemaVersion", "state", "revision"), denied.keys().asSequence().toSet())
            assertEquals("unavailable", denied.getString("state"))
            f.call(AssignedRouteForegroundBridge.SEND, preview.getLong("revision")); assertEquals(0, f.signed.sends)
        } }
    }

    @Test fun missingExistingControllerCapabilityCannotFetchOrInitializeOnStateRead() {
        var attachments = 0
        val bridge = AssignedRouteForegroundBridge { _, input -> attachments++; input.close(); null }
        val id = "3".repeat(32); val owner = Binder()
        assertEquals("unavailable", bridge.call(AssignedRouteForegroundBridge.STATE, id, owner, 0).getString("state"))
        assertEquals(0, attachments)
        val pipe = ParcelFileDescriptor.createPipe()
        try {
            assertEquals("unavailable", bridge.call(AssignedRouteForegroundBridge.CHECK, id, owner, 0, pipe[0]).getString("state"))
            assertEquals(1, attachments)
        } finally { pipe.forEach { runCatching { it.close() } } }
    }
}
