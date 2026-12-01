package io.syn443.android

import android.os.Binder
import android.os.IBinder
import android.os.ParcelFileDescriptor
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.support.*
import io.syn443.android.vpn.*
import io.syn443.identity.*
import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import kotlinx.serialization.json.*
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Base64
import java.util.Locale
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit

/** Actual private owner/capture/wire/AuthProtocol, synthetic keys, passive sources,
 * physical inventory and exchange. This is not the LoginController joined fixture. */
class SupportArchiveRequestTest {
    internal class Queue : Executor {
        private val tasks = java.util.ArrayDeque<Runnable>()
        @Synchronized override fun execute(command: Runnable) { check(tasks.isEmpty()); tasks.add(command) }
        @Synchronized fun size() = tasks.size
        fun runNext() { synchronized(this) { tasks.removeFirst() }.run() }
    }
    internal class Screen : IBinder by Binder() {
        @Volatile var alive = true
        private val deaths = mutableListOf<IBinder.DeathRecipient>()
        private val detached = CountDownLatch(1)
        override fun isBinderAlive() = alive
        @Synchronized override fun linkToDeath(recipient: IBinder.DeathRecipient, flags: Int) { check(alive); deaths += recipient }
        @Synchronized override fun unlinkToDeath(recipient: IBinder.DeathRecipient, flags: Int): Boolean {
            val removed = deaths.remove(recipient)
            if (removed && deaths.isEmpty()) detached.countDown()
            return removed
        }
        fun die() { alive = false; synchronized(this) { deaths.toList() }.forEach { it.binderDied() } }
        @Synchronized fun listeners() = deaths.size
        fun awaitDetached() = detached.await(5, TimeUnit.SECONDS)
    }
    internal class Fixture : AutoCloseable {
        val utc = 1_800_000_003_000L
        @Volatile var boot = 1
        @Volatile var elapsed = 1000L
        val pair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val key = object : ProofKey {
            override val publicKey = pair.public as ECPublicKey
            override fun sign(input: ByteArray) = Signature.getInstance("SHA256withECDSA").run {
                initSign(pair.private); update(input); sign()
            }
        }
        val bootstrap = Bootstrap("synthetic-archive", "https://issuer.example.invalid", "syn443-android",
            "https://api.example.invalid", mapOf("test-root" to Base64.getEncoder().encodeToString(pair.public.encoded)))
        val session = SessionReply(DeviceSession("syntheticArchive01", Identity.hash("access".toByteArray()),
            Identity.hash("refresh".toByteArray()), utc + 600_000, utc + 900_000, 2, "synthetic-archive-nonce"),
            TrustedTime(1, 1000, utc, utc), Identity.bootstrapAuthority(bootstrap), Identity.thumbprint(key.publicKey))
        val login = LoginIntent(generation = 1, sessionGeneration = 2, reauthRevision = 3,
            deviceId = session.session.deviceId, thumbprint = session.keyThumbprint)
        val scope = SupportArchiveScope(1, 2, 3, 4, false, Identity.hash("physical".toByteArray()), 1,
            login.deviceId, login.thumbprint, utc + 600_000)
        @Volatile var currentScope = scope
        @Volatile var signature = "synthetic-link-A"
        val physical = PhysicalIdentityRoute.capture(object : PhysicalNetworks {
            override fun snapshots() = listOf(PhysicalSnapshot(1, true, true, true, signature))
            override fun resolve(handle: Long, host: String): List<InetAddress> = error("no real DNS")
            override fun bind(handle: Long, socket: Socket): Unit = error("no real sockets")
        })
        val collect = Queue()
        val sends = Queue()
        val choices = SupportArchiveFirstChoices()
        @Volatile var active: SupportArchiveRequest? = null
        var captures = 0
        var uploads = 0
        var beforeCapture: () -> Unit = {}
        var beforeUpload: () -> Unit = {}
        var retainedFrame: SupportArchiveUploadWire? = null
        var lastTransport: IdentityScope? = null
        var sentBytes: ByteArray? = null
        var badReceipt = false
        var afterCurrent: () -> Unit = {}
        private val resources = mutableListOf<AutoCloseable>()
        val capture = SupportArchiveForeground.testing(collect, { SupportArchiveForeground.Clock(boot, elapsed) }) {
            captures++; beforeCapture()
            DiagnosticArchive.create(SupportBundleSources.capture(
                state = { JSONObject().put("generation", 3).put("networkEpoch", 4).put("phase", "Off") },
                overlay = { null }, checks = { error("local checks forbidden") }, exits = { null },
                versionName = "synthetic", versionCode = 1, sdk = 29,
                journal = { error("journal forbidden") }, readyConfig = { error("config forbidden") }, includeLocalDetails = false,
            ))
        }

        fun reply(body: String) = Reply(200, mapOf("content-type" to listOf("application/json"), "date" to listOf(
            DateTimeFormatter.ofPattern("EEE, dd MMM uuuu HH:mm:ss 'GMT'", Locale.US).withZone(ZoneOffset.UTC)
                .format(Instant.ofEpochMilli(utc + elapsed - 1000)))), body.toByteArray())
        fun protocol(exchange: IdentityExchange) = AuthProtocol(bootstrap, key, exchange, { boot }, { elapsed })
        fun offer(index: Int = 0, issuedOffset: Long = 0, securityEpoch: Int = 12, permitExpiryOffset: Long = 55_000,
                  transport: IdentityScope = IdentityScope()): SupportArchiveOffer {
            val command = buildJsonObject {
                put("schemaVersion", 1); put("action", "diagnostic.archive.upload.v1")
                put("commandId", Identity.hash("synthetic-command-$index".toByteArray()))
                put("targetDevice", login.deviceId); put("keyThumbprint", login.thumbprint)
                put("authorizationBinding", Identity.hash("synthetic-authority".toByteArray()))
                put("securityEpoch", securityEpoch); put("revocationFloor", 6)
                put("requestedAtMs", utc - 3000); put("expiresAtMs", utc + 57_000)
            }
            val claims = buildJsonObject {
                command.forEach { (name, value) -> if (name !in setOf("action", "expiresAtMs")) put(name, value) }
                put("audience", "syn443-support-archive"); put("scope", "diagnostic.archive.upload.v1")
                put("requestHash", Identity.hash(Canonical.encode(command).toByteArray()))
                put("issuedAtMs", utc - 1000 + issuedOffset); put("expiresAtMs", utc + permitExpiryOffset)
            }
            val header = buildJsonObject { put("alg", "ES256"); put("kid", "test-root"); put("typ", "syn443-support-archive+jws") }
            val input = Identity.encode(Canonical.encode(header).toByteArray()) + "." + Identity.encode(Canonical.encode(claims).toByteArray())
            val compact = input + "." + Identity.encode(Identity.derToRaw(key.sign(input.toByteArray())))
            return checkNotNull(protocol(IdentityExchange { _, _, _, _, _, _ -> reply(Canonical.encode(buildJsonObject {
                put("command", command); put("permit", compact)
            })) }).supportArchiveOffer(session, transport) { _, _ -> })
        }
        fun request(accepted: SupportArchiveOffer? = offer(), accept: Boolean = true,
                    screen: Screen = Screen(), pipe: Array<ParcelFileDescriptor> = ParcelFileDescriptor.createPipe()): Pair<SupportArchiveRequest, Screen> {
            resources += pipe
            val fence = DiagnosticWindowSendFence(pipe[0])
            lateinit var request: SupportArchiveRequest
            request = SupportArchiveRequest("a".repeat(32), login, LoginPayload(bootstrap, session = session), scope,
                physical, screen, pipe[0], fence, capture, { SupportArchiveForeground.Clock(boot, elapsed) },
                canCurrent = { expected ->
                    val valid = active === request && currentScope == expected && runCatching { physical.check() }.isSuccess
                    afterCurrent(); valid
                }, remember = { permit -> choices.remember(login, permit) },
                schedule = { block -> if (sends.size() != 0) false else { sends.execute(block); true } },
                upload = { owner, exact, frame ->
                    retainedFrame = frame
                    val transport = IdentityScope()
                    lastTransport = transport
                    try {
                        owner.registerTransport(transport)
                        protocol(IdentityExchange { method, url, headers, body, _, _ ->
                            uploads++; assertEquals("POST", method)
                            assertEquals(bootstrap.apiOrigin + SupportArchiveDelivery.UPLOAD_PATH, url)
                            val raw = checkNotNull(body); sentBytes = raw.copyOf()
                            val proof = Canonical.parse(Policy.utf8(Policy.decode64(headers.getValue("DPoP").split('.')[1]))).jsonObject
                            assertEquals(Identity.hash(raw), proof.getValue("req_hash").jsonPrimitive.content)
                            beforeUpload()
                            reply(Canonical.encode(buildJsonObject {
                                put("schemaVersion", 1); put("action", "diagnostic.archive.upload.v1"); put("state", "stored")
                                put("commandId", exact.permit.commandId); put("requestHash", exact.permit.requestHash)
                                put("uploadHash", if (badReceipt) Identity.hash("wrong-frame".toByteArray()) else frame.uploadHash)
                                put("acceptedAtMs", utc)
                            }))
                        }).supportArchiveUpload(exact, frame, session, transport) { _, _ -> owner.requireCurrent() }
                    } finally { owner.releaseTransport(transport) }
                }, retired = { if (active === it) active = null })
            val previous = active; active = request; previous?.close()
            resources += request
            request.attach()
            if (accept) request.accept(accepted)
            return request to screen
        }
        fun prepared(request: SupportArchiveRequest): SupportArchiveForeground.Preview {
            assertTrue(request.prepare()); collect.runNext(); return checkNotNull(request.preview())
        }
        fun writer() = resources.filterIsInstance<ParcelFileDescriptor>().last()
        override fun close() {
            resources.asReversed().forEach { runCatching { it.close() } }; capture.close()
            while (collect.size() > 0) collect.runNext()
            while (sends.size() > 0) sends.runNext()
            sentBytes?.fill(0)
        }
    }

    @Test fun exactPreparedPreviewRequiresSeparateConfirmationAndSendThroughEnrolledProtocol(): Unit = Fixture().use { f ->
        val (request, _) = f.request()
        assertEquals(0, f.captures); assertEquals(0, f.uploads)
        val preview = f.prepared(request)
        val manifest = preview.manifestBytes()
        assertFalse(request.send(preview)); assertEquals(0, f.sends.size())
        assertTrue(request.confirm(preview)); assertFalse(request.confirm(preview))
        assertEquals(0, f.uploads); assertTrue(request.send(preview)); assertFalse(request.send(preview))
        f.sends.runNext()
        assertEquals("stored", request.view().getString("state")); assertEquals(f.utc, request.view().getLong("acceptedAtMs"))
        assertEquals(1, f.captures); assertEquals(1, f.uploads)
        val raw = checkNotNull(f.sentBytes); val header = ByteBuffer.wrap(raw)
        val confirmationSize = header.getInt(12); val manifestSize = header.getInt(16)
        assertArrayEquals(manifest, raw.copyOfRange(24 + confirmationSize, 24 + confirmationSize + manifestSize))
        assertFalse(request.send(preview)); assertNull(request.preview())
        assertThrows(IllegalStateException::class.java) { checkNotNull(f.retainedFrame).writeTo(ByteArrayOutputStream()) }
    }

    @Test fun backDuringActualUploadCancelsOnlyOwnedScopeAndLateReceiptNeverBecomesStored() = Fixture().use { f ->
        val (request, screen) = f.request(); val preview = f.prepared(request); assertTrue(request.confirm(preview))
        val entered = CountDownLatch(1); val release = CountDownLatch(1)
        f.beforeUpload = { entered.countDown(); check(release.await(5, TimeUnit.SECONDS)) }
        assertTrue(request.send(preview))
        val task = FutureTask { f.sends.runNext() }; Thread(task, "synthetic-archive-upload").start()
        try {
            assertTrue(entered.await(5, TimeUnit.SECONDS)); f.writer().close()
            // The pipe guard revokes synchronously. Its main-queue callback may
            // have won close() and still be finishing its two listener removals.
            assertEquals("unavailable", request.view().getString("state"))
            assertTrue("owned death listeners did not detach", screen.awaitDetached())
            assertEquals(0, screen.listeners())
        } finally { release.countDown(); task.get(5, TimeUnit.SECONDS) }
        assertEquals(1, f.uploads); assertFalse(request.view().has("acceptedAtMs")); assertFalse(request.send(preview))
        assertThrows(IllegalStateException::class.java) { preview.manifestBytes() }
        assertEquals(AuthFailure.CANCELLED, assertThrows(AuthException::class.java) {
            f.offer(transport = checkNotNull(f.lastTransport))
        }.reason)
        assertNotNull(f.offer(2)) // An independent scope remains live.
    }

    @Test fun failureWrongReceiptAndRepeatedSendRemainUncertainWithoutRecaptureOrRetry() {
        for (badReceipt in listOf(false, true)) Fixture().use { f ->
            val (request, _) = f.request(); val preview = f.prepared(request); assertTrue(request.confirm(preview))
            f.badReceipt = badReceipt
            if (!badReceipt) f.beforeUpload = { error("synthetic lost response after possible commit") }
            assertTrue(request.send(preview)); f.sends.runNext()
            assertEquals("delivery_unknown", request.view().getString("state")); assertFalse(request.view().has("acceptedAtMs"))
            assertFalse(request.send(preview)); assertEquals(1, f.captures); assertEquals(1, f.uploads)
            assertThrows(IllegalStateException::class.java) { preview.manifestBytes() }
        }
    }

    @Test fun pendingAndPreparedOwnersRejectSessionRouteBootRollbackAndExactExpiry() {
        for (change in 0..5) Fixture().use { f ->
            val (request, _) = f.request(accept = false)
            when (change) {
                0 -> f.currentScope = f.scope.copy(sessionGeneration = 3)
                1 -> f.currentScope = f.scope.copy(intentGeneration = 4)
                2 -> f.signature = "synthetic-link-B"
                3 -> f.boot = 2
                4 -> { f.elapsed = 1500; assertTrue(request.current()); f.elapsed = 1499 }
                5 -> f.elapsed = 46_000
            }
            assertEquals("unavailable", request.view().getString("state")); assertFalse(request.prepare())
            assertEquals(0, f.captures); assertEquals(0, f.uploads)
        }
        Fixture().use { f ->
            val (request, _) = f.request(); val preview = f.prepared(request); assertTrue(request.confirm(preview))
            f.elapsed = 56_000
            assertFalse(request.send(preview)); assertEquals(0, f.sends.size()); assertEquals("unavailable", request.view().getString("state"))
        }
    }

    @Test fun lateCaptureAndQueuedSendAfterOwnerDeathCannotPublishOrBorrowReplacement() = Fixture().use { f ->
        val (old, screen) = f.request(); assertTrue(old.prepare())
        f.beforeCapture = { screen.die() }; f.collect.runNext()
        assertNull(old.preview()); assertEquals("unavailable", old.view().getString("state")); assertEquals(0, screen.listeners())
        f.beforeCapture = {}
        val (next, _) = f.request(f.offer(1)); val preview = f.prepared(next)
        assertTrue(next.confirm(preview)); assertTrue(next.send(preview)); next.close(); f.sends.runNext()
        assertEquals(0, f.uploads); assertNull(next.preview()); assertFalse(old.confirm(preview))
        val (fresh, _) = f.request(f.offer(2)); assertEquals("offer", fresh.view().getString("state"))
    }

    @Test fun firstChoiceTombstonesSurviveEarlierPermitExpiryAndFailClosedForTheCapturedSession() = Fixture().use { f ->
        val first = f.offer(); val choices = SupportArchiveFirstChoices()
        assertTrue(choices.remember(f.login, first.permit))
        val repeated = f.offer(issuedOffset = 1000)
        assertEquals(first.permit.commandId, repeated.permit.commandId)
        assertNotEquals(first.permit.permitHash, repeated.permit.permitHash)
        assertFalse(choices.remember(f.login, repeated.permit))
        val changedCommand = f.offer(securityEpoch = 13)
        assertNotEquals(first.permit.requestHash, changedCommand.permit.requestHash)
        assertFalse(choices.remember(f.login, changedCommand.permit))
        for (i in 1..15) assertTrue(choices.remember(f.login, f.offer(i).permit))
        val extra = f.offer(16)
        val longer = f.offer(permitExpiryOffset = 57_000)
        assertEquals(first.permit.requestHash, longer.permit.requestHash)
        assertFalse(choices.remember(f.login, extra.permit))
        // The original command lasts 2 seconds beyond this permit. Advancing
        // through permit expiry must not free capacity or admit another choice.
        f.elapsed = 56_000
        assertEquals(first.permit.expiresAtMs, f.utc + f.elapsed - 1000)
        val window = f.session.time.window(f.boot, f.elapsed)
        assertFalse(first.permit.current(window.lowerMs, window.upperMs))
        assertTrue(longer.permit.current(window.lowerMs, window.upperMs))
        assertFalse(choices.remember(f.login, longer.permit))
        assertFalse(choices.remember(f.login, first.permit))
        assertFalse(choices.remember(f.login, extra.permit))
        assertTrue(choices.remember(f.login.copy(reauthRevision = 4), first.permit))
        assertFalse(choices.remember(f.login.copy(reauthRevision = 4), first.permit))
    }

    @Test fun mainThreadForeignPreviewNoOfferAndReplacementExposeNoArchiveOutput() = Fixture().use { f ->
        val (empty, _) = f.request(null)
        assertEquals("no_offer", empty.view().getString("state")); assertFalse(empty.prepare()); assertEquals(0, f.captures)
        val (request, _) = f.request(); val preview = f.prepared(request)
        Fixture().use { other ->
            val foreign = other.prepared(other.request().first)
            assertFalse(request.confirm(foreign)); assertFalse(request.send(foreign))
        }
        InstrumentationRegistry.getInstrumentation().runOnMainSync { assertFalse(request.prepare()) }
        assertEquals("unavailable", request.view().getString("state")); assertFalse(request.confirm(preview))
        assertFalse(SupportArchiveRequest::class.java.declaredMethods.any { it.returnType == ByteArray::class.java })
        assertEquals(0, f.uploads)
    }
}
