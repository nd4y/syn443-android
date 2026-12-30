package io.syn443.android

import android.os.Bundle
import android.os.ParcelFileDescriptor
import android.util.Log
import bridge.Bridge
import bridge.Protector
import io.syn443.android.vpn.NetBirdCommandOwner
import io.syn443.android.vpn.OverlayViewRequest
import io.syn443.android.vpn.OverlayViewDelivery
import java.io.File
import java.util.concurrent.atomic.AtomicInteger
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.Description
import org.junit.runner.notification.Failure
import org.junit.runner.notification.RunListener

class NetBirdViewBridgeTest {
    @Test fun viewSlotsDeliverOnlyCurrentCachedPagesWithoutAnExtraHeartbeat() {
        var clock = 0L
        val delivery = OverlayViewDelivery { clock }
        val queue = mutableListOf<Pair<Long, Runnable>>()
        val requests = mutableListOf<String>()
        val sent = mutableListOf<String>()
        var raw = "{}"
        var owner = true
        var reads = 0
        fun next() {
            check(reads < 16)
            val entry = queue.minBy { it.first }
            queue.remove(entry)
            clock = maxOf(clock, entry.first)
            entry.second.run()
        }
        fun enqueue(section: String, request: String, onRead: () -> Unit = {}) =
            delivery.enqueue(OverlayViewRequest(section, 1, request),
                owns = { owner },
                ready = { true },
                select = { requests += request; true },
                read = { reads++; onRead(); raw },
                publish = { sent += request },
                remove = { task -> queue.removeAll { it.second === task } },
                post = { task, delay -> queue.add((clock + delay) to task) })

        assertTrue(enqueue("peers", "roster"))
        assertTrue(enqueue("diagnostics", "results"))
        assertFalse(enqueue("peers", "duplicate"))
        assertFalse(enqueue("diagnostics", "duplicate"))
        assertEquals(2, queue.size)
        assertTrue(requests.isEmpty())
        next(); next()
        assertEquals(listOf("roster", "results"), requests)
        assertEquals(0, reads)
        // The first user-visible snapshot still has the old peers and an
        // unconfirmed diagnostic header. A matching ID in the wrong section
        // is not a receipt.
        raw = """{"peer_state":{"view":{"request":"results"},"metadata_unknown":false},"diagnostics":{"view":{"request":"results"},"metadata_unknown":true}}"""
        next(); next()
        assertTrue(sent.isEmpty())
        assertFalse(enqueue("peers", "still-busy"))
        raw = """{"diagnostics":{"view":{"request":"results","page":0},"metadata_unknown":false}}"""
        next(); next()
        assertEquals(listOf("results"), sent)
        assertTrue(enqueue("diagnostics", "next-results"))
        next()
        // The roster changes between the tap and the next five-second sample.
        raw = """{"peer_state":{"view":{"request":"roster","page":0},"metadata_unknown":false}}"""
        while (queue.isNotEmpty() && queue.minOf { it.first } < 5_000L) {
            val saved = raw
            raw = "{}"
            next()
            raw = saved
        }
        while (queue.isNotEmpty()) next()
        assertEquals(listOf("results", "roster"), sent)
        assertEquals(4 + 2 + 4, reads)
        assertEquals(listOf("roster", "results", "next-results"), requests)
        // Rotation during a cached read invalidates even an exact echo.
        val before = reads
        raw = """{"peer_state":{"view":{"request":"old-owner"},"metadata_unknown":false}}"""
        assertTrue(enqueue("peers", "old-owner") { owner = false })
        next(); next()
        assertEquals(before + 1, reads)
        assertEquals(listOf("results", "roster"), sent)
        assertTrue(queue.isEmpty())
        owner = true
        assertTrue(enqueue("peers", "late"))
        clock += 8_000
        next()
        assertEquals(listOf("roster", "results", "next-results", "old-owner"), requests)
        assertTrue(queue.isEmpty())
    }

    @Test fun newNetworkReplacesOnlyRetiredPeerPage() = verifyPageHandover("peers", "peer_state")

    @Test fun newNetworkReplacesOnlyRetiredDiagnosticPage() = verifyPageHandover("diagnostics", "diagnostics")

    private fun verifyPageHandover(section: String, key: String) {
        var clock = 0L
        val delivery = OverlayViewDelivery { clock }
        val queue = mutableListOf<Pair<Long, Runnable>>()
        val selected = mutableListOf<String>()
        val reads = mutableListOf<String>()
        val sent = mutableListOf<String>()
        var network = 0
        var ready = true
        fun receipt(id: String) =
            """{"$key":{"view":{"request":"$id","page":1},"metadata_unknown":false}}"""
        fun enqueue(id: String, owner: Int = network, onRead: () -> Unit = {}) =
            delivery.enqueue(OverlayViewRequest(section, 1, id),
                owns = { owner == network },
                ready = { ready },
                select = { selected += id; true },
                read = { reads += id; onRead(); receipt(id) },
                publish = { sent += it },
                remove = { task -> queue.removeAll { it.second === task } },
                post = { task, delay -> queue.add(delay to task) })
        fun next(expectedDelay: Long) {
            val (delay, callback) = queue.single()
            assertEquals(expectedDelay, delay)
            queue.clear()
            clock += delay
            callback.run()
        }

        assertTrue(enqueue("page-a"))
        next(0L)
        val lateA = queue.single().second
        network++
        ready = false // Applying the new network precedes B on the serial worker.
        assertTrue(enqueue("page-b"))
        assertFalse(enqueue("page-c"))
        ready = true
        next(0L)
        lateA.run() // removeCallbacks cannot recall a callback already dispatched.
        assertTrue(reads.isEmpty())
        assertTrue(sent.isEmpty())
        assertFalse(enqueue("page-c"))
        next(500L)
        assertEquals(listOf("page-a", "page-b"), selected)
        assertEquals(listOf("page-b"), reads)
        assertEquals(listOf(receipt("page-b")), sent)
        assertTrue(queue.isEmpty())
        assertFalse(enqueue("page-a", owner = 0))

        // Even an exact late result cannot publish or release its successor.
        assertTrue(enqueue("reading") {
            network++
            assertTrue(enqueue("successor"))
        })
        next(0L)
        next(500L)
        assertFalse(enqueue("duplicate"))
        assertEquals(listOf(receipt("page-b")), sent)
        next(0L)
        // Repeated rotations must replace the worker callback, not just
        // prevent publication while an unbounded queue of old reads grows.
        repeat(32) {
            network++
            assertTrue(enqueue("rotation-$it"))
            next(0L)
        }
        next(500L)
        assertEquals(listOf("page-b", "reading", "rotation-31"), reads)
        assertEquals(listOf(receipt("page-b"), receipt("rotation-31")), sent)
        assertTrue(queue.isEmpty())
    }

    @Test fun viewSlotsReleaseAfterRejectedDispatchOrReadFailure() {
        val delivery = OverlayViewDelivery { 1L }
        val request = OverlayViewRequest("peers", 0, "test")
        val queue = mutableListOf<Runnable>()
        var selected = 0
        var reads = 0
        var published = 0
        fun enqueue(failure: String) = delivery.enqueue(request,
            owns = { true },
            ready = { failure != "retired" },
            select = { selected++; failure != "select" },
            read = {
                reads++
                if (failure == "read") error("engine retired")
                """{"peer_state":{"view":{"request":"test"},"metadata_unknown":false}}"""
            },
            publish = { if (failure == "publish") error("controller retired"); published++ },
            remove = { task -> queue.remove(task) },
            post = { task, delay ->
                when {
                    failure == "post" -> false
                    failure == "follow" && delay > 0L -> false
                    else -> queue.add(task)
                }
            })
        assertFalse(enqueue("post"))
        for (case in listOf("retired", "select", "follow", "read", "publish", "ok")) {
            assertTrue(enqueue(case))
            assertFalse(enqueue("duplicate"))
            repeat(2) { if (queue.isNotEmpty()) queue.removeAt(0).run() }
            assertTrue(queue.isEmpty())
        }
        assertEquals(5, selected)
        assertEquals(3, reads)
        assertEquals(1, published)
    }

    @Test fun nativeViewBridgeExistsAndInactiveQueryStartsNoEngineOrProbe() {
        val valid = """{"kind":"overlay-view","section":"peers","page":0,"request":"view-test"}"""
        assertEquals(OverlayViewRequest("peers", 0, "view-test"), OverlayViewRequest.parse(valid))
        assertEquals(63, OverlayViewRequest.parse(valid.replace("\"page\":0", "\"page\":63"))?.page)
        val invalid = listOf(valid + "{}", valid.replace("\"page\":0", "\"page\":64"),
            valid.replace("\"page\":0", "\"page\":\"0\""), valid.replace("\"page\":0", "\"page\":01"),
            valid.replace("\"page\":0", "\"page\":-1"), valid.replace("\"page\":0", "\"page\":0.0"),
            valid.replace("\"request\":\"view-test\"", "\"page\":0"), valid.replace("peers", "other"),
            valid.replace("view-test", "a".repeat(65)), valid.replace("view-test", "é"),
            valid.replace("\"kind\"", "kind"), valid.replace("\"request\"", "\"unknown\""),
            valid.replace("\"request\":\"view-test\"", "\"request\":true"), " ".repeat(1025), "{}")
        for (raw in invalid) assertNull("malformed local view accepted", OverlayViewRequest.parse(raw))
        assertNull(OverlayViewRequest.parse(null))

        fun status() = JSONObject().put("desiredOn", true).put("generation", 0).put("networkEpoch", 0L)
        val frame = status()
        val displayed = checkNotNull(NetBirdCommandOwner.read(frame))
        frame.put("networkEpoch", 1L)
        val extras = displayed.viewExtras()
        assertFalse(checkNotNull(NetBirdCommandOwner.read(frame)).acceptsView(extras, shell = false))
        assertTrue(displayed.acceptsView(extras, shell = false))
        assertFalse(displayed.acceptsView(null, shell = false))
        assertFalse(displayed.acceptsView(Bundle(), shell = false))
        assertTrue(displayed.acceptsView(null, shell = true))
        assertTrue(displayed.acceptsView(Bundle(), shell = true))
        assertFalse(displayed.acceptsView(extras, shell = true))
        assertFalse(displayed.acceptsView(Bundle(extras).apply { putLong("page", 0) }, shell = false))
        for (field in listOf("generation", "networkEpoch")) {
            assertFalse(displayed.acceptsView(Bundle(extras).apply { remove(field) }, shell = false))
            assertFalse(displayed.acceptsView(Bundle(extras).apply { putInt(field, 0) }, shell = false))
            assertFalse(displayed.acceptsView(Bundle(extras).apply { putString(field, "0") }, shell = false))
            assertNull(NetBirdCommandOwner.read(status().apply { remove(field) }))
            for (bad in listOf(-1L, 0.0, "0", true, JSONObject.NULL)) {
                assertNull(NetBirdCommandOwner.read(status().put(field, bad)))
            }
            val changed = checkNotNull(NetBirdCommandOwner.read(status().put(field, Long.MAX_VALUE)))
            assertFalse(changed.acceptsView(extras, shell = false))
            assertTrue(changed.acceptsView(changed.viewExtras(), shell = false))
        }
        assertNull(NetBirdCommandOwner.read(status().put("desiredOn", false)))
        assertNull(NetBirdCommandOwner.read(status().put("desiredOn", "true")))

        // Construct through the packaged public API, without starting an engine,
        // opening a TUN, acquiring a managed owner or using a managed lease.
        val protects = AtomicInteger()
        val dns = AtomicInteger()
        val interfaces = AtomicInteger()
        val protector = object : Protector {
            override fun protect(socket: Int) {
                protects.incrementAndGet()
                error("unexpected synthetic protect call")
            }
            override fun exchangeDNS(query: ByteArray): ByteArray {
                dns.incrementAndGet()
                error("unexpected synthetic DNS call")
            }
            override fun physicalInterfaces(): String {
                interfaces.incrementAndGet()
                error("unexpected synthetic interface call")
            }
        }
        ParcelFileDescriptor.open(File("/dev/null"), ParcelFileDescriptor.MODE_READ_WRITE).use { fd ->
            NetBirdTestProgress.phase(NetBirdBridgePhase.CONSTRUCT)
            val runtime = Bridge.newRuntime(
                """{"log":{"disabled":true},"inbounds":[],"outbounds":[{"type":"direct","tag":"synthetic-direct"}],"route":{"final":"synthetic-direct"}}""",
                "", fd.fd, protector, "synthetic-inactive", 1, 0L,
            )
            try {
                NetBirdTestProgress.phase(NetBirdBridgePhase.LOOKUP)
                // Call the packaged JNI method in an idle process before querying
                // the view. No other runtime should be closing on this fixture.
                assertEquals(0, runtime.retirementStack())
                assertNull(runtime.newRestrictedManagementCheck(
                    "Mesh", "managed-netbird/" + "A".repeat(43), "Exit", 1L, "a".repeat(64),
                    android.os.SystemClock.elapsedRealtime() + 1_000L,
                ))
                assertNull(runtime.newDirectReturnCheck(
                    "Mesh", "managed-netbird/" + "A".repeat(43), "https://mesh.example", "8.8.8.8",
                    1L, "a".repeat(64), android.os.SystemClock.elapsedRealtime() + 1_000L,
                ))
                val method = runtime.javaClass.getMethod("netBirdView", String::class.java)
                assertEquals(Boolean::class.javaPrimitiveType, method.returnType)
                for ((phase, raw) in listOf(
                    NetBirdBridgePhase.VIEW_PEERS to valid,
                    NetBirdBridgePhase.DIAGNOSTICS to valid.replace("peers", "diagnostics"),
                    NetBirdBridgePhase.INVALID to "{}",
                )) {
                    NetBirdTestProgress.phase(phase)
                    assertEquals(false, method.invoke(runtime, raw))
                }
            } finally {
                NetBirdTestProgress.phase(NetBirdBridgePhase.CLOSE)
                runtime.close()
            }
        }
        assertEquals(0, protects.get())
        assertEquals(0, dns.get())
        assertEquals(0, interfaces.get())
    }
}

internal enum class NetBirdBridgePhase(val label: String) {
    CONSTRUCT("construct"), LOOKUP("lookup"), VIEW_PEERS("view_peers"),
    DIAGNOSTICS("diagnostics"), INVALID("invalid"), CLOSE("close"),
}

/** Test APK diagnostics only. FINISH is a lifecycle event, never PASS evidence. */
class NetBirdTestProgress : RunListener() {
    override fun testStarted(description: Description) = event("START", description)
    override fun testFinished(description: Description) = event("FINISH", description)
    override fun testFailure(failure: Failure) = event("FAIL", failure.description)
    override fun testAssumptionFailure(failure: Failure) = event("FAIL", failure.description)
    override fun testIgnored(description: Description) = event("FAIL", description)

    private fun event(event: String, description: Description) {
        val type = description.className ?: return
        val method = description.methodName ?: return
        if (method !in methods[type].orEmpty()) return
        Log.i(TAG, "SYN443_TEST_PROGRESS $event $type#$method")
    }

    companion object {
        private const val TAG = "Syn443TestProgress"
        private const val BRIDGE = "io.syn443.android.NetBirdViewBridgeTest#nativeViewBridgeExistsAndInactiveQueryStartsNoEngineOrProbe"
        private val methods = mapOf(
            "io.syn443.android.NetBirdReportTest" to setOf(
                "unknownConnectionFieldsNeverBecomeDisconnectedZeroPeersOrVless",
                "knownAndLegacySnapshotsRetainExplicitConnectionAndProxyLabels",
                "pagedPeerCountsDistinguishDisplayedRetainedAndOmittedRows",
                "completedPartialCancelledAndUnknownCoverageNeverClaimAllChecked",
                "malformedPagesFieldsUtf8AndOverLimitPayloadsFailBounded",
            ),
            "io.syn443.android.NetBirdPagingUiTest" to setOf(
                "onlyCurrentViewResponseCompletesPendingPageWithoutExtraCommands",
                "peerAndDiagnosticPagingControlsRespectBoundsAndOutstandingRequests",
            ),
            "io.syn443.android.NetBirdViewBridgeTest" to setOf(
                "nativeViewBridgeExistsAndInactiveQueryStartsNoEngineOrProbe",
            ),
        )

        internal fun phase(phase: NetBirdBridgePhase) {
            Log.i(TAG, "SYN443_TEST_PROGRESS PHASE $BRIDGE ${phase.label}")
        }
    }
}
