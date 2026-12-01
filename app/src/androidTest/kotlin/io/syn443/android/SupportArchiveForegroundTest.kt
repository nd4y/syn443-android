package io.syn443.android

import android.os.Binder
import android.os.IBinder
import android.os.ParcelFileDescriptor
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.support.*
import io.syn443.identity.Identity
import io.syn443.identity.TrustedTime
import io.syn443.policy.Canonical
import io.syn443.policy.VerifiedSupportArchivePermit
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit

/** Fake passive suppliers, real ephemeral permit signatures and foreground
 * pipes. No Context, source probing, filesystem, network, key or native calls. */
class SupportArchiveForegroundTest {
    private class Queue : Executor {
        private val tasks = java.util.ArrayDeque<Runnable>()
        var reject = false
        @Synchronized override fun execute(command: Runnable) {
            if (reject) throw RejectedExecutionException()
            check(tasks.isEmpty()); tasks.add(command)
        }
        @Synchronized fun size() = tasks.size
        fun runNext() { val task = synchronized(this) { tasks.removeFirst() }; task.run() }
    }

    private class Screen : IBinder by Binder() {
        @Volatile var alive = true
        @Volatile var death: IBinder.DeathRecipient? = null
        override fun isBinderAlive() = alive
        override fun linkToDeath(recipient: IBinder.DeathRecipient, flags: Int) { check(alive); death = recipient }
        override fun unlinkToDeath(recipient: IBinder.DeathRecipient, flags: Int): Boolean {
            if (death !== recipient) return false
            death = null; return true
        }
        fun die() { alive = false; death?.binderDied() }
    }

    private data class Offered(val choice: SupportArchiveForeground.Choice, val screen: Screen, val writer: ParcelFileDescriptor)

    private class Fixture : AutoCloseable {
        val utc = 1_800_000_003_000L
        val device = "syntheticArchive01"
        val thumb = Identity.hash("synthetic-archive-key".toByteArray())
        val scope = SupportArchiveScope(1, 2, 3, 4, false, Identity.hash("synthetic-physical-route".toByteArray()),
            1, device, thumb, utc + 600_000)
        @Volatile var currentScope = scope
        @Volatile var boot = 1
        @Volatile var elapsed = 1000L
        val time = TrustedTime(1, 1000, utc, utc)
        val queue = Queue()
        @Volatile var captures = 0
        var beforeCapture: () -> Unit = {}
        var afterCapture: () -> Unit = {}
        var onCurrent: () -> Unit = {}
        var sourceFails = false
        var localOnly = false
        var emitted: DiagnosticArchive.Result? = null
        private val pipes = mutableListOf<ParcelFileDescriptor>()
        val permit: VerifiedSupportArchivePermit
        val controller: SupportArchiveForeground
        init {
            val key = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
            val command = buildJsonObject {
                put("schemaVersion", 1); put("action", "diagnostic.archive.upload.v1")
                put("commandId", Identity.hash("synthetic-archive-command".toByteArray()))
                put("targetDevice", device); put("keyThumbprint", thumb)
                put("authorizationBinding", Identity.hash("synthetic-archive-authority".toByteArray()))
                put("securityEpoch", 12); put("revocationFloor", 6)
                put("requestedAtMs", utc - 3000); put("expiresAtMs", utc + 57_000)
            }
            val claims = buildJsonObject {
                for ((name, value) in command) if (name != "action" && name != "expiresAtMs") put(name, value)
                put("audience", "syn443-support-archive"); put("scope", "diagnostic.archive.upload.v1")
                put("requestHash", Identity.hash(Canonical.encode(command).toByteArray()))
                put("issuedAtMs", utc - 1000); put("expiresAtMs", utc + 55_000)
            }
            val header = buildJsonObject { put("alg", "ES256"); put("kid", "test-root"); put("typ", "syn443-support-archive+jws") }
            val input = Identity.encode(Canonical.encode(header).toByteArray()) + "." + Identity.encode(Canonical.encode(claims).toByteArray())
            val der = Signature.getInstance("SHA256withECDSA").run { initSign(key.private); update(input.toByteArray()); sign() }
            permit = VerifiedSupportArchivePermit.verify(input + "." + Identity.encode(Identity.derToRaw(der)),
                Canonical.encode(command), mapOf("test-root" to Base64.getEncoder().encodeToString(key.public.encoded)),
                device, thumb, utc, utc)
            controller = SupportArchiveForeground.testing(queue, { SupportArchiveForeground.Clock(boot, elapsed) }) {
                captures++; beforeCapture()
                if (sourceFails) error("synthetic unavailable source")
                val parts = SupportBundleSources.capture(
                    state = { JSONObject().put("generation", 3).put("networkEpoch", 4).put("phase", "Off") },
                    overlay = { null }, checks = { error("forbidden local checks") }, exits = { null },
                    versionName = "synthetic", versionCode = 1, sdk = 29,
                    journal = { error("forbidden local journal") }, readyConfig = { error("forbidden local config") },
                    includeLocalDetails = false,
                ).map {
                    if (localOnly && it.name == DiagnosticArchive.Name.EVENTS) DiagnosticArchive.Component(it.name,
                        "{}".toByteArray(), DiagnosticArchive.State.AVAILABLE, DiagnosticArchive.Reason.PROJECTION_ONLY) else it
                }
                DiagnosticArchive.create(parts).also { emitted = it; afterCapture() }
            }
        }

        fun offer(captured: SupportArchiveScope = currentScope): Offered {
            val screen = Screen()
            val pipe = ParcelFileDescriptor.createPipe(); pipes += pipe
            val choice = checkNotNull(controller.offer(permit, captured, time, screen, pipe[0]) {
                onCurrent(); it == currentScope
            })
            return Offered(choice, screen, pipe[1])
        }

        fun preview(offered: Offered): SupportArchiveForeground.Preview {
            assertTrue(offered.choice.prepare()); queue.runNext()
            return checkNotNull(offered.choice.preview())
        }

        override fun close() {
            controller.close()
            while (queue.size() > 0) queue.runNext()
            pipes.forEach { runCatching { it.close() } }
            emitted?.close()
        }
    }

    @Test fun offerCollectsOnlyAfterOwnChoiceAndExactPreviewConfirmsOnceWithoutRecapture() {
        Fixture().use { f ->
            for (scope in listOf(f.scope.copy(device = "anotherArchive01"), f.scope.copy(sessionUntilMs = Long.MAX_VALUE))) {
                val denied = ParcelFileDescriptor.createPipe()
                try {
                    assertNull(f.controller.offer(f.permit, scope, f.time, Binder(), denied[0]) { true })
                    assertFalse(denied[0].fileDescriptor.valid())
                } finally { denied.forEach { runCatching { it.close() } } }
            }
            val offered = f.offer()
            assertEquals(SupportArchiveForeground.State.OFFER, offered.choice.state())
            assertNull(offered.choice.preview()); assertEquals(0, f.captures); assertEquals(0, f.queue.size())
            assertFalse(SupportArchiveForeground.Choice(f.controller).prepare())
            assertTrue(offered.choice.prepare()); assertFalse(offered.choice.prepare())
            assertEquals(0, f.captures); assertEquals(SupportArchiveForeground.State.PREPARING, offered.choice.state())
            f.queue.runNext()
            val preview = checkNotNull(offered.choice.preview())
            assertSame(preview, offered.choice.preview()); assertEquals(1, f.captures)
            val original = preview.manifestBytes()
            assertFalse(JSONObject(original.toString(Charsets.UTF_8)).getBoolean("complete"))
            preview.manifestBytes().fill(0)
            assertArrayEquals(original, preview.manifestBytes())
            assertTrue(preview.archiveBytes() in 22..DiagnosticArchive.MAX_ARCHIVE)
            assertThrows(IllegalStateException::class.java) { checkNotNull(f.emitted).bytes }
            assertTrue(preview.confirm()); assertFalse(preview.confirm())
            assertEquals(SupportArchiveForeground.State.CONFIRMED, offered.choice.state())
            assertEquals(1, f.captures); assertFalse(offered.choice.prepare())
        }
    }

    @Test fun replacementBackAndOwnerDeathRevokeRetainedViewsWithoutBackgroundCapture() {
        Fixture().use { f ->
            val old = f.offer(); val view = f.preview(old)
            val next = f.offer()
            assertEquals(SupportArchiveForeground.State.UNAVAILABLE, old.choice.state())
            assertFalse(view.confirm()); assertThrows(IllegalStateException::class.java) { view.manifestBytes() }
            old.choice.close(); old.screen.die()
            assertEquals(SupportArchiveForeground.State.OFFER, next.choice.state())
            assertEquals(1, f.captures)
            next.choice.close()
            assertFalse(next.choice.prepare()); assertNull(next.choice.preview())
        }
        Fixture().use { f ->
            val offered = f.offer(); val view = f.preview(offered)
            offered.screen.die()
            assertFalse(view.confirm()); assertThrows(IllegalStateException::class.java) { view.archiveBytes() }
        }
    }

    @Test fun blockedCancelledCaptureHoldsItsSlotUntilTheActualWorkerFinally() {
        Fixture().use { f ->
            val entered = CountDownLatch(1); val release = CountDownLatch(1)
            f.beforeCapture = { entered.countDown(); check(release.await(5, TimeUnit.SECONDS)) }
            val old = f.offer(); assertTrue(old.choice.prepare())
            val worker = Thread { f.queue.runNext() }.also { it.start() }
            val replacement: Offered
            try {
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                old.choice.close(); replacement = f.offer()
                assertFalse(replacement.choice.prepare()); assertTrue(worker.isAlive)
                assertEquals(1, f.captures); assertEquals(0, f.queue.size())
            } finally { release.countDown(); worker.join(5000) }
            assertFalse(worker.isAlive)
            assertThrows(IllegalStateException::class.java) { checkNotNull(f.emitted).bytes }
            assertNull(old.choice.preview())
            f.beforeCapture = {}
            assertTrue(replacement.choice.prepare()); f.queue.runNext()
            assertNotNull(replacement.choice.preview()); assertEquals(2, f.captures)
        }
    }

    @Test fun queuedCancellationAndExecutorRejectionDoNotLoseOrPrematurelyReleaseCapacity() {
        Fixture().use { f ->
            val old = f.offer(); assertTrue(old.choice.prepare()); old.choice.close()
            val replacement = f.offer()
            assertFalse(replacement.choice.prepare()); assertEquals(1, f.queue.size())
            f.queue.runNext()
            assertEquals(0, f.captures)
            assertTrue(replacement.choice.prepare()); f.queue.runNext(); assertEquals(1, f.captures)
        }
        Fixture().use { f ->
            f.queue.reject = true
            val rejected = f.offer(); assertFalse(rejected.choice.prepare())
            assertEquals(SupportArchiveForeground.State.UNAVAILABLE, rejected.choice.state())
            f.queue.reject = false
            val accepted = f.offer(); assertTrue(accepted.choice.prepare()); f.queue.runNext()
            assertNotNull(accepted.choice.preview()); assertEquals(1, f.captures)
        }
    }

    @Test fun changedSessionRouteGenerationAndBootRejectCaptureAndLatePublication() {
        for (change in listOf<(SupportArchiveScope) -> SupportArchiveScope>(
            { it.copy(loginGeneration = it.loginGeneration + 1) }, { it.copy(sessionGeneration = it.sessionGeneration + 1) },
            { it.copy(intentGeneration = it.intentGeneration + 1) }, { it.copy(networkEpoch = it.networkEpoch + 1) },
            { it.copy(desiredOn = !it.desiredOn) }, { it.copy(routeStamp = Identity.hash("another-synthetic-route".toByteArray())) },
        )) Fixture().use { f ->
            val offered = f.offer(); assertTrue(offered.choice.prepare())
            f.currentScope = change(f.scope); f.queue.runNext()
            assertEquals(0, f.captures); assertNull(offered.choice.preview())
        }
        Fixture().use { f ->
            val offered = f.offer(); f.afterCapture = { f.currentScope = f.scope.copy(sessionGeneration = 8) }
            assertTrue(offered.choice.prepare()); f.queue.runNext()
            assertNull(offered.choice.preview()); assertEquals(SupportArchiveForeground.State.UNAVAILABLE, offered.choice.state())
            assertThrows(IllegalStateException::class.java) { checkNotNull(f.emitted).bytes }
        }
        Fixture().use { f ->
            val offered = f.offer(); val preview = f.preview(offered)
            f.boot = 2
            assertFalse(preview.confirm()); assertThrows(IllegalStateException::class.java) { preview.manifestBytes() }
        }
    }

    @Test fun originalSignedAndSessionDeadlinesRejectExpiryAndBackwardMonotonicClock() {
        Fixture().use { f ->
            val offered = f.offer(); val preview = f.preview(offered)
            f.elapsed = 55_989
            assertEquals(f.permit.expiresAtMs, f.time.window(f.boot, f.elapsed).upperMs)
            assertFalse(preview.confirm()); assertNull(offered.choice.preview())
            f.elapsed = 1000
            assertFalse(preview.confirm()); assertEquals(SupportArchiveForeground.State.UNAVAILABLE, offered.choice.state())
        }
        Fixture().use { f ->
            f.currentScope = f.scope.copy(sessionUntilMs = f.utc + 1000)
            val offered = f.offer(); val preview = f.preview(offered)
            f.elapsed = 1999
            assertEquals(f.currentScope.sessionUntilMs, f.time.window(f.boot, f.elapsed).upperMs)
            assertFalse(preview.confirm()); assertNull(offered.choice.preview())
        }
        Fixture().use { f ->
            val offered = f.offer(); f.elapsed = 1500
            assertEquals(SupportArchiveForeground.State.OFFER, offered.choice.state())
            f.elapsed = 1499
            assertFalse(offered.choice.prepare()); assertEquals(0, f.captures)
        }
    }

    @Test fun foreignChangedAndRepeatedPreviewCannotConfirmOrCreateAnotherArchive() {
        Fixture().use { f ->
            val offered = f.offer(); val exact = f.preview(offered)
            val forged = SupportArchiveForeground.Preview(f.controller, offered.choice)
            assertFalse(forged.confirm()); assertThrows(IllegalStateException::class.java) { forged.manifestBytes() }
            assertTrue(exact.confirm()); assertFalse(exact.confirm()); assertEquals(1, f.captures)
            val next = f.offer()
            assertFalse(exact.confirm()); assertEquals(SupportArchiveForeground.State.OFFER, next.choice.state())
            assertEquals(1, f.captures)
        }
    }

    @Test fun failedSourcesAndLocalOnlyArchiveNeverProducePreviewAndCloseEmittedBytes() {
        Fixture().use { f ->
            f.sourceFails = true
            val failed = f.offer(); assertTrue(failed.choice.prepare()); f.queue.runNext()
            assertNull(failed.choice.preview()); assertEquals(SupportArchiveForeground.State.UNAVAILABLE, failed.choice.state())
            f.sourceFails = false
            val replacement = f.offer(); assertNotNull(f.preview(replacement))
        }
        Fixture().use { f ->
            f.localOnly = true
            val failed = f.offer(); assertTrue(failed.choice.prepare()); f.queue.runNext()
            assertNull(failed.choice.preview())
            assertThrows(IllegalStateException::class.java) { checkNotNull(f.emitted).bytes }
        }
    }

    @Test fun confirmationRechecksForegroundAndExposesNoZipOrConfirmationOutputSurface() {
        Fixture().use { f ->
            val offered = f.offer(); val preview = f.preview(offered)
            var checks = 0
            f.onCurrent = { if (++checks == 2) offered.writer.close() }
            assertFalse(preview.confirm())
            assertEquals(SupportArchiveForeground.State.UNAVAILABLE, offered.choice.state())
            assertThrows(IllegalStateException::class.java) { preview.manifestBytes() }
            val methods = SupportArchiveForeground.Preview::class.java.declaredMethods
            assertEquals(setOf("manifestBytes"), methods.filter { it.returnType == ByteArray::class.java }.map { it.name }.toSet())
            assertEquals(Int::class.javaPrimitiveType, methods.single { it.name == "archiveBytes" }.returnType)
            assertFalse(methods.any { it.returnType == SupportArchivePreview.Confirmation::class.java })
            assertEquals(1, f.captures)
        }
    }

    @Test fun mainThreadCannotStartCollectionReadBytesOrConfirmAndCloseRevokesQueuedWork() {
        Fixture().use { f ->
            val offered = f.offer()
            InstrumentationRegistry.getInstrumentation().runOnMainSync {
                assertFalse(offered.choice.prepare()); assertNull(offered.choice.preview())
            }
            val preview = f.preview(offered)
            InstrumentationRegistry.getInstrumentation().runOnMainSync {
                assertFalse(preview.confirm())
                assertThrows(IllegalArgumentException::class.java) { preview.manifestBytes() }
            }
            f.controller.close()
            assertNull(offered.choice.preview()); assertFalse(preview.confirm())
        }
        Fixture().use { f ->
            val offered = f.offer(); assertTrue(offered.choice.prepare())
            f.controller.close(); f.queue.runNext()
            assertEquals(0, f.captures); assertNull(offered.choice.preview())
        }
    }
}
