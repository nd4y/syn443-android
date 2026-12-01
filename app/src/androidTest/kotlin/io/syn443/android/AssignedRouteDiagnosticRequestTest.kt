package io.syn443.android

import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.vpn.*
import io.syn443.identity.DeliveryException
import io.syn443.identity.DeliveryFailure
import io.syn443.identity.Identity
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit

class AssignedRouteDiagnosticRequestTest {
    @Test fun explicitCheckRunAndSendKeepDurableAdmissionBeforeNativeEffects() = AssignedRouteRequestFixture().use { f ->
        val (request, _) = f.request()
        val before = RouteSnapshot.read(true, true, f.scope).toString()
        assertEquals(0, f.fetches); assertEquals(0, f.creates); assertNull(request.choice())
        assertTrue(request.check()); assertFalse(request.check()); assertEquals(1, f.fetches)
        assertEquals(0, f.storage.writes); assertEquals(0, f.creates)
        assertFalse(request.run(AssignedRouteDiagnosticRequest.RunChoice()))
        val selected = checkNotNull(request.choice())
        assertTrue(request.run(selected)); assertFalse(request.run(selected))
        assertEquals(1, f.storage.writes); assertEquals(1, f.creates); assertEquals(1, f.native.starts)
        assertEquals(0, f.sends); assertNull(request.preview())
        f.now = 1200; f.native.state = "completed"; assertTrue(request.poll())
        val preview = checkNotNull(request.preview()); assertEquals(2, preview.checkCount)
        assertEquals(0, f.sends); assertTrue(request.submit(preview)); assertFalse(request.submit(preview))
        assertEquals(AssignedRouteDiagnosticRequest.Phase.STORED, request.phase()); assertNotNull(request.receipt())
        val result = JSONObject(f.bodies.single().toString(Charsets.UTF_8))
        assertEquals(setOf("schemaVersion", "action", "commandId", "requestHash", "permitHash", "outcome", "checks"), result.keys().asSequence().toSet())
        assertFalse(result.toString().contains("connectivity")); assertFalse(result.toString().contains("probe.example"))
        assertEquals(before, RouteSnapshot.read(true, true, f.scope).toString())
    }

    @Test fun reopeningTheAttemptJournalCannotRunTheSameCommandWithANewOwner() = AssignedRouteRequestFixture().use { f ->
        val (first, _) = f.request(); assertTrue(first.check()); assertTrue(first.run(checkNotNull(first.choice())))
        first.close()
        val (replacement, _) = f.request(AssignedRouteAttemptJournal(f.storage))
        assertTrue(replacement.check()); assertFalse(replacement.run(checkNotNull(replacement.choice())))
        assertEquals(1, f.creates); assertEquals(1, f.native.starts); assertEquals(1, f.storage.writes)
        assertEquals(AssignedRouteDiagnosticRequest.Phase.UNAVAILABLE, replacement.phase())
    }

    @Test fun cancelledBlockedJournalKeepsItsSlotAndConsumesNoNativeEffect() = AssignedRouteRequestFixture().use { f ->
        val (request, _) = f.request(); assertTrue(request.check()); val choice = checkNotNull(request.choice())
        val entered = CountDownLatch(1); val release = CountDownLatch(1)
        f.storage.beforeWrite = { entered.countDown(); check(release.await(5, TimeUnit.SECONDS)) }
        val task = FutureTask { request.run(choice) }; Thread(task, "synthetic-diagnostic-journal").start()
        val (replacement, _) = f.request()
        try {
            assertTrue(entered.await(5, TimeUnit.SECONDS)); request.close()
            assertFalse(replacement.check()); assertEquals(0, f.creates)
        } finally { release.countDown(); assertFalse(task.get(5, TimeUnit.SECONDS)) }
        assertEquals(1, f.storage.record.entries.size); f.storage.beforeWrite = {}
        assertTrue(replacement.check()); assertFalse(replacement.run(checkNotNull(replacement.choice())))
        assertEquals(0, f.creates)
    }

    @Test fun delayedNativePreparationClosesItsLateHandleWithoutReleasingSlotEarly() = AssignedRouteRequestFixture().use { f ->
        val (request, _) = f.request(); assertTrue(request.check()); val choice = checkNotNull(request.choice())
        val entered = CountDownLatch(1); val release = CountDownLatch(1)
        f.beforeCreate = { entered.countDown(); check(release.await(5, TimeUnit.SECONDS)) }
        val task = FutureTask { request.run(choice) }; Thread(task, "synthetic-diagnostic-create").start()
        val (replacement, _) = f.request()
        try {
            assertTrue(entered.await(5, TimeUnit.SECONDS)); request.close()
            assertFalse(replacement.check()); assertEquals(0, f.native.starts)
        } finally { release.countDown(); assertFalse(task.get(5, TimeUnit.SECONDS)) }
        assertTrue(f.native.cancels > 0); assertEquals(0, f.native.starts)
        assertTrue(replacement.check()); assertFalse(replacement.run(checkNotNull(replacement.choice())))
    }

    @Test fun foregroundBinderPolicySessionNetworkBootAndClockLossDiscardPreview() {
        val changes: List<(AssignedRouteRequestFixture, java.io.Closeable) -> Unit> = listOf(
            { _, writer -> writer.close() }, { f, _ -> f.screen.die() },
            { f, _ -> f.identityCurrent = false }, { f, _ -> f.runtimeCurrent = false },
            { f, _ -> RouteSnapshot.owner(f.scope.copy(network = 99)) },
            { f, _ -> f.boot++ }, { f, _ -> f.now-- },
        )
        for (change in changes) AssignedRouteRequestFixture().use { f ->
            val (request, writer) = f.request(); val preview = f.completed(request)
            change(f, writer)
            assertEquals(AssignedRouteDiagnosticRequest.Phase.UNAVAILABLE, request.phase())
            assertNull(request.preview()); assertFalse(request.submit(preview)); assertEquals(0, f.sends)
        }
    }

    @Test fun fullSignedProfileOrderAndCountAreRequiredBeforeRemoteProjection() {
        for (ids in listOf(listOf("b", "a"), listOf("a"), listOf("a", "foreign"))) AssignedRouteRequestFixture().use { f ->
            val (request, _) = f.request(); assertTrue(request.check()); assertTrue(request.run(checkNotNull(request.choice())))
            f.native.partial = true; assertTrue(request.poll()); assertNull(request.preview())
            f.native.partial = false; f.native.leafIDs = ids; f.native.state = "completed"; f.now = 1200
            assertFalse(request.poll()); assertNull(request.preview()); assertEquals(0, f.sends)
            assertEquals(AssignedRouteDiagnosticRequest.Phase.UNAVAILABLE, request.phase())
        }
    }

    @Test fun completedSubmissionOutlivesOnlyNativeLeaseAndNeverTheSignedPermit() = AssignedRouteRequestFixture().use { f ->
        val (request, _) = f.request(); val preview = f.completed(request)
        f.now = 40_000
        assertSame(preview, request.preview()); assertTrue(request.submit(preview)); assertEquals(1, f.native.starts)
        f.now = 61_000
        assertEquals(AssignedRouteDiagnosticRequest.Phase.UNAVAILABLE, request.phase()); assertNull(request.receipt())
        assertFalse(request.submit(preview)); assertEquals(1, f.sends)
    }

    @Test fun uncertainSendRequiresTheSameFrozenPreviewAndNeverRunsAgain() = AssignedRouteRequestFixture().use { f ->
        val (request, _) = f.request(); val preview = f.completed(request)
        f.beforeSend = { throw DeliveryException(DeliveryFailure.TRANSPORT) }
        assertFalse(request.submit(preview)); assertEquals(1, f.sends)
        assertEquals(AssignedRouteDiagnosticRequest.Phase.UNCERTAIN, request.phase()); assertNull(request.receipt())
        assertSame(preview, request.preview())
        assertFalse(request.submit(AssignedRouteDiagnosticRequest.Preview(preview.submission, preview.outcome, preview.observations())))
        f.beforeSend = {}; assertTrue(request.submit(preview))
        assertArrayEquals(f.bodies[0], f.bodies[1]); assertEquals(1, f.native.starts); assertEquals(1, f.storage.writes)
    }

    @Test fun cancellationDuringSendRejectsTheLateReceiptAndKeepsOtherWorkBlocked() = AssignedRouteRequestFixture().use { f ->
        val (request, _) = f.request(); val preview = f.completed(request)
        val entered = CountDownLatch(1); val release = CountDownLatch(1)
        f.beforeSend = { entered.countDown(); check(release.await(5, TimeUnit.SECONDS)) }
        val task = FutureTask { request.submit(preview) }; Thread(task, "synthetic-diagnostic-send").start()
        val (replacement, _) = f.request()
        try {
            assertTrue(entered.await(5, TimeUnit.SECONDS)); request.close()
            assertFalse(replacement.check()); assertNull(request.receipt())
        } finally { release.countDown(); assertFalse(task.get(5, TimeUnit.SECONDS)) }
        assertNull(request.receipt()); assertNull(request.preview()); assertTrue(replacement.check())
        assertFalse(replacement.run(checkNotNull(replacement.choice())))
    }

    @Test fun mainThreadAndUnavailableCaptureCannotFetchOrStartAnyRuntime() = AssignedRouteRequestFixture().use { f ->
        val wrongSession = f.session.copy(session = f.session.session.copy(accessToken = Identity.random()))
        val pipe = android.os.ParcelFileDescriptor.createPipe()
        try {
            assertThrows(IllegalArgumentException::class.java) {
                AssignedRouteDiagnosticRequest(f.capture, AssignedRouteDiagnosticTransport(f.protocol, wrongSession),
                    f.journal, f.screen, pipe[0], f.slot)
            }
        } finally { pipe.forEach { it.close() } }
        val (request, _) = f.request()
        InstrumentationRegistry.getInstrumentation().runOnMainSync { assertFalse(request.check()) }
        assertEquals(0, f.fetches); assertEquals(0, f.creates)
        f.runtimeCurrent = false
        assertFalse(request.check()); assertEquals(0, f.fetches); assertEquals(0, f.storage.writes)
    }
}
