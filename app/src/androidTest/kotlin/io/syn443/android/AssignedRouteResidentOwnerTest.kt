package io.syn443.android

import android.os.ParcelFileDescriptor
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.vpn.*
import io.syn443.identity.IdentityScope
import org.junit.Assert.*
import org.junit.Test
import java.util.ArrayDeque
import java.util.concurrent.CountDownLatch
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit

class AssignedRouteResidentOwnerTest {
    private class Fixture : AutoCloseable {
        val signed = AssignedRouteRequestFixture()
        val pipe = ParcelFileDescriptor.createPipe()
        val queue = ArrayDeque<() -> Unit>()
        var admitted = true
        @Volatile var present = true
        @Volatile var authorized = true
        var preparations = 0
        var checks = 0
        var beforePrepare: () -> Unit = {}
        var request: AssignedRouteDiagnosticRequest? = null
        val owner = AssignedRouteResidentOwner(signed.screen, pipe[0], { present },
            enqueue = { action -> if (admitted) { queue.add(action); true } else false },
            prepare = { read ->
                preparations++; beforePrepare()
                val value = AssignedRouteDiagnosticRequest(signed.capture,
                    AssignedRouteDiagnosticTransport(signed.protocol, signed.session), signed.journal,
                    signed.screen, read, signed.slot)
                request = value
                AssignedRouteResidentOwner.Prepared(value, { present && value.available() }) {
                    checks++; check(authorized && present)
                }
            }, retired = { present = false; signed.identityCurrent = false }, clock = { signed.now })
        init { check(owner.attach()) }
        fun drain() { queue.removeFirst().invoke() }
        fun offer() { assertTrue(owner.check()); drain(); assertEquals(AssignedRouteDiagnosticRequest.Phase.OFFER, owner.view().phase) }
        fun run() { offer(); assertTrue(owner.run(checkNotNull(owner.runChoice()))); drain() }
        fun preview() {
            run(); signed.now = 1200; signed.native.state = "completed"
            assertTrue(owner.poll()); drain(); assertNotNull(owner.sendChoice())
        }
        override fun close() {
            owner.close()
            InstrumentationRegistry.getInstrumentation().waitForIdleSync()
            pipe.forEach { runCatching { it.close() } }
            signed.close()
        }
    }

    @Test fun residentAttachmentRequiresSeparateCheckRunAndExactSendWithoutPublicEffects() = Fixture().use { f ->
        val before = RouteSnapshot.read(true, true, f.signed.scope).toString()
        assertEquals(0, f.preparations); assertEquals(0, f.signed.fetches)
        assertEquals(AssignedRouteDiagnosticRequest.Phase.PENDING, f.owner.view().phase)
        f.offer(); assertFalse(f.owner.check()); assertEquals(1, f.preparations)
        assertEquals(0, f.signed.creates); assertEquals(0, f.signed.sends)
        assertFalse(f.owner.run(AssignedRouteDiagnosticRequest.RunChoice()))
        assertTrue(f.owner.run(checkNotNull(f.owner.runChoice()))); f.drain()
        assertEquals(1, f.signed.storage.writes); assertEquals(1, f.signed.native.starts)
        f.signed.now = 1200; f.signed.native.state = "completed"
        assertTrue(f.owner.poll()); f.drain()
        val preview = checkNotNull(f.owner.sendChoice())
        assertEquals(2, f.owner.view().checks); assertEquals(0, f.signed.sends)
        assertTrue(f.owner.send(preview)); f.drain()
        assertEquals(AssignedRouteDiagnosticRequest.Phase.STORED, f.owner.view().phase)
        assertFalse(f.owner.send(preview)); assertEquals(1, f.signed.sends)
        assertTrue(f.checks > 3)
        assertEquals(before, RouteSnapshot.read(true, true, f.signed.scope).toString())
    }

    @Test fun busyOrRejectedWorkerNeverSchedulesAutomaticCheckOrRepeatNativeStart() = Fixture().use { f ->
        f.admitted = false
        assertFalse(f.owner.check()); assertTrue(f.queue.isEmpty()); assertEquals(0, f.preparations)
        f.admitted = true
        assertTrue(f.owner.check()); assertFalse(f.owner.check()); assertEquals(1, f.queue.size)
        f.drain(); assertFalse(f.owner.check()); assertEquals(1, f.signed.fetches)
        val choice = checkNotNull(f.owner.runChoice())
        assertTrue(f.owner.run(choice)); assertFalse(f.owner.run(choice)); f.drain()
        assertFalse(f.owner.run(choice)); assertEquals(1, f.signed.native.starts)
    }

    @Test fun cancelledQueuedCheckNeverOpensSourcesOrCreatesAnEngine() = Fixture().use { f ->
        assertTrue(f.owner.check()); f.owner.close()
        assertEquals(AssignedRouteDiagnosticRequest.Phase.UNAVAILABLE, f.owner.view().phase)
        f.drain()
        assertEquals(0, f.preparations); assertEquals(0, f.signed.fetches); assertEquals(0, f.signed.creates)
        assertFalse(f.owner.check()); assertNull(f.owner.runChoice()); assertNull(f.owner.sendChoice())
    }

    @Test fun latePreparationAfterCloseRetiresItsRequestWithoutFetchingAnOffer() = Fixture().use { f ->
        val entered = CountDownLatch(1); val release = CountDownLatch(1)
        f.beforePrepare = { entered.countDown(); check(release.await(5, TimeUnit.SECONDS)) }
        assertTrue(f.owner.check())
        val task = FutureTask { f.drain() }; Thread(task, "synthetic-resident-prepare").start()
        try {
            assertTrue(entered.await(5, TimeUnit.SECONDS)); f.owner.close()
            assertEquals(AssignedRouteDiagnosticRequest.Phase.UNAVAILABLE, f.owner.view().phase)
        } finally { release.countDown(); task.get(5, TimeUnit.SECONDS) }
        InstrumentationRegistry.getInstrumentation().waitForIdleSync()
        assertFalse(checkNotNull(f.request).available()); assertEquals(0, f.signed.fetches)
        assertNull(f.owner.runChoice()); assertNull(f.owner.sendChoice())
    }

    @Test fun cancellationDuringNativePrepareKeepsBusyUntilExitAndClosesLateHandle() = Fixture().use { f ->
        f.offer(); val entered = CountDownLatch(1); val release = CountDownLatch(1)
        f.signed.beforeCreate = { entered.countDown(); check(release.await(5, TimeUnit.SECONDS)) }
        assertTrue(f.owner.run(checkNotNull(f.owner.runChoice())))
        val task = FutureTask { f.drain() }; Thread(task, "synthetic-resident-native").start()
        try {
            assertTrue(entered.await(5, TimeUnit.SECONDS)); f.owner.close()
            assertFalse(f.owner.poll()); assertEquals(0, f.signed.native.starts)
            assertEquals(AssignedRouteDiagnosticRequest.Phase.UNAVAILABLE, f.owner.view().phase)
        } finally { release.countDown(); task.get(5, TimeUnit.SECONDS) }
        InstrumentationRegistry.getInstrumentation().waitForIdleSync()
        assertEquals(1, f.signed.native.cancels); assertEquals(0, f.signed.native.starts)
        assertEquals(1, f.signed.storage.writes)
    }

    @Test fun foregroundSessionRuntimeBootAndClockLossSuppressResidentPreview() {
        val losses: List<(Fixture) -> Unit> = listOf(
            { it.pipe[1].close() }, { it.signed.screen.die() }, { it.signed.identityCurrent = false },
            { it.signed.runtimeCurrent = false }, { it.signed.boot++ }, { it.signed.now-- },
            { it.signed.now = 61_000 }, { it.present = false })
        losses.forEach { lose -> Fixture().use { f ->
            f.preview(); val choice = checkNotNull(f.owner.sendChoice()); lose(f)
            assertEquals(AssignedRouteDiagnosticRequest.Phase.UNAVAILABLE, f.owner.view().phase)
            assertNull(f.owner.sendChoice()); assertFalse(f.owner.send(choice)); assertEquals(0, f.signed.sends)
        } }
    }

    @Test fun durableReauthorizationDenialPreventsNativeEffectWithLiveMemoryFence() = Fixture().use { f ->
        f.offer(); val choice = checkNotNull(f.owner.runChoice()); f.authorized = false
        assertTrue(f.owner.run(choice)); f.drain()
        assertEquals(AssignedRouteDiagnosticRequest.Phase.UNAVAILABLE, f.owner.view().phase)
        assertEquals(0, f.signed.storage.writes); assertEquals(0, f.signed.creates)
    }

    @Test fun transportRegistrationFailureAlwaysReleasesOnlyItsExactScope() = AssignedRouteRequestFixture().use { f ->
        val foreign = IdentityScope(); val scope = IdentityScope()
        var registered: IdentityScope? = foreign
        var released = 0
        val transport = AssignedRouteDiagnosticTransport(f.protocol, f.session,
            attach = { check(registered == null); registered = it; error("synthetic_current_lost") },
            release = { released++; if (registered === it) registered = null })
        assertThrows(IllegalStateException::class.java) { transport.offer(scope) { _, _ -> } }
        assertSame(foreign, registered); assertEquals(1, released); assertEquals(0, f.fetches)
        registered = null
        assertThrows(IllegalStateException::class.java) { transport.offer(scope) { _, _ -> } }
        assertNull(registered); assertEquals(2, released); assertEquals(0, f.fetches)
        assertNotNull(f.protocol.supportRouteDiagnosticOffer(f.session, foreign) { _, _ -> })
        assertNotNull(f.protocol.supportRouteDiagnosticOffer(f.session, scope) { _, _ -> })
        assertEquals(2, f.fetches)
        foreign.cancel(); scope.cancel()
    }
}
