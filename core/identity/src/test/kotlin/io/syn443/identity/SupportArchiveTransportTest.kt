package io.syn443.identity

import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import java.security.Signature
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Locale
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test

class SupportArchiveTransportTest {
    private companion object {
        const val AUTHORITY = "/v1/device/support-archive/authority"
        const val OFFER = "/v1/device/support-archive/offer"
        const val UPLOAD = "/v1/device/support-archive/upload"
    }

    private class Fixture(ttl: Long = 60_000L, access: Long = 600_000L) {
        private fun vector(name: String) = Json.parseToJsonElement(
            checkNotNull(javaClass.getResourceAsStream("/" + name)).use { it.readBytes().decodeToString() }
        ).jsonObject

        val keys = SupportStatusTransportFixture()
        var elapsed = 1000L
        var boot = 2
        var foreground = true
        var fences = 0
        var policy = 3L
        var owner = 1L
        val scope = IdentityScope()
        private val documents = vector("support-archive-authorization-vectors.json").getValue("documents").jsonObject
        private val original = documents.getValue("command").jsonObject
        private val requested = original.getValue("requestedAtMs").jsonPrimitive.long
        val now = requested + 10_000L
        val command = JsonObject(original + mapOf(
            "keyThumbprint" to JsonPrimitive(keys.current.keyThumbprint),
            "expiresAtMs" to JsonPrimitive(requested + ttl)))
        val claims = JsonObject(documents.getValue("permit").jsonObject + mapOf(
            "keyThumbprint" to command.getValue("keyThumbprint"),
            "requestHash" to JsonPrimitive(Identity.hash(Canonical.encode(command).toByteArray())),
            "expiresAtMs" to JsonPrimitive(requested + ttl - 2000L)))
        val current = keys.current.copy(
            session = keys.current.session.copy(deviceId = command.getValue("targetDevice").jsonPrimitive.content,
                accessUntilMs = now + access, refreshUntilMs = now + 900_000L),
            time = TrustedTime(boot, elapsed, now, now + 1000L))
        val authority = buildJsonObject {
            put("schemaVersion", 1)
            put("deviceId", current.session.deviceId)
            put("keyThumbprint", current.keyThumbprint)
            put("authorizationBinding", command.getValue("authorizationBinding"))
            put("revocationFloor", command.getValue("revocationFloor"))
            put("securityEpoch", command.getValue("securityEpoch"))
            put("sessionGeneration", current.session.generation)
            put("untilMs", minOf(requested + ttl, current.session.accessUntilMs))
        }

        fun offerDocument(payload: JsonObject = claims, purpose: String = "syn443-support-archive+jws") =
            buildJsonObject {
                put("command", command)
                put("permit", keys.sign(payload, buildJsonObject {
                    put("alg", "ES256"); put("kid", "test-root"); put("typ", purpose)
                }))
            }

        fun archive() = RemoteSupportArchive.create(mapOf("health.json" to
            vector("support-archive-android-vector.json").getValue("healthUtf8").jsonPrimitive.content.toByteArray()))

        fun receipt(body: ByteArray) = buildJsonObject {
            put("acceptedAtMs", now)
            put("action", "diagnostic.archive.upload.v1")
            put("commandId", command.getValue("commandId"))
            put("requestHash", claims.getValue("requestHash"))
            put("schemaVersion", 1)
            put("state", "stored")
            put("uploadHash", Identity.hash(body))
        }

        fun reply(text: String, status: Int = 200, extra: Map<String, List<String>> = emptyMap()) =
            Reply(status, mapOf("content-type" to listOf("application/json"), "date" to listOf(
                DateTimeFormatter.ofPattern("EEE, dd MMM uuuu HH:mm:ss 'GMT'", Locale.US)
                    .withZone(ZoneOffset.UTC).format(Instant.ofEpochMilli(now + elapsed - 1000))
            )) + extra, text.toByteArray())

        fun challenge(value: String) = reply("""{"code":"use_dpop_nonce"}""", 401,
            mapOf("dpop-nonce" to listOf(value)))

        var intercept: (String, ByteArray) -> Reply? = { _, _ -> null }
        var beforeBody: (String) -> Unit = {}
        var afterSign: () -> Unit = {}
        var admitWrite = true
        val writes = mutableListOf<String>()
        val nonces = mutableListOf<String>()
        val borrowed = mutableListOf<ByteArray>()
        val frames = mutableListOf<ByteArray>()
        val budgets = mutableListOf<Long>()
        private val proofs = mutableSetOf<String>()
        private val device = object : ProofKey by keys.key {
            override fun sign(input: ByteArray) = keys.key.sign(input).also { afterSign() }
        }

        val client = AuthProtocol(keys.bootstrap, device, IdentityExchange { method, url, headers, raw, child, limit ->
            val body = checkNotNull(raw)
            borrowed.add(body)
            val path = url.removePrefix(keys.bootstrap.apiOrigin)
            assertTrue(path in setOf(AUTHORITY, OFFER, UPLOAD))
            assertEquals("POST", method)
            assertEquals(keys.bootstrap.apiOrigin + path, url)
            assertEquals(setOf("Content-Type", "Authorization", "DPoP"), headers.keys)
            assertEquals("DPoP " + current.session.accessToken, headers["Authorization"])
            assertEquals(if (path == OFFER) 4096 else 1024, limit)
            if (path == UPLOAD) {
                assertEquals("application/vnd.syn443.support-archive.v1", headers["Content-Type"])
                assertTrue(body.size in 48..541_720)
            } else {
                assertEquals("application/json", headers["Content-Type"])
                assertArrayEquals("{}".toByteArray(), body)
            }
            val fragments = headers.getValue("DPoP").split('.')
            assertTrue(Signature.getInstance("SHA256withECDSAinP1363Format").run {
                initVerify(keys.key.publicKey)
                update((fragments[0] + "." + fragments[1]).toByteArray(Charsets.US_ASCII))
                verify(Policy.decode64(fragments[2]))
            })
            val proof = Identity.objectJSON(Policy.utf8(Policy.decode64(fragments[1])))
            assertEquals(JsonPrimitive(method), proof["htm"])
            assertEquals(JsonPrimitive(url), proof["htu"])
            assertEquals(JsonPrimitive(Identity.hash(body)), proof["req_hash"])
            assertEquals(JsonPrimitive(Identity.hash(current.session.accessToken.toByteArray())), proof["ath"])
            assertTrue(proofs.add(proof.getValue("jti").jsonPrimitive.content))
            nonces.add(proof.getValue("nonce").jsonPrimitive.content)
            budgets.add(child.archiveTimeout(20_000L))
            if (admitWrite) child.admitRequestWrite()
            beforeBody(path)
            child.checkDispatch()
            writes.add(path)
            if (path == UPLOAD) frames.add(body.copyOf())
            intercept(path, body) ?: when (path) {
                AUTHORITY -> reply(Canonical.encode(authority))
                OFFER -> reply(Canonical.encode(offerDocument()))
                UPLOAD -> reply(Canonical.encode(receipt(body)))
                else -> error("unexpected path")
            }
        }, { boot }, { elapsed })

        fun fetch(operation: IdentityScope = scope): SupportArchiveOffer? {
            val expected = owner to policy
            return client.supportArchiveOffer(current, operation) { epoch, tick ->
                fences++
                require(epoch == boot && tick == elapsed && foreground && expected == (owner to policy))
            }
        }

        fun offer() = checkNotNull(fetch())
        fun prepare() = offer().let { it.confirm(it.preview(::archive)) }
        fun send(value: SupportArchiveSubmission) = client.supportArchiveUpload(current, value)
        fun assertClean() = assertTrue(borrowed.all { data -> data.all { it == 0.toByte() } })
    }

    @Test fun archiveTransportBindsExactBodyAndFreshAuthorityOnEveryNonceRetry() {
        val f = Fixture()
        // Exercise all twelve possible POSTs. A challenge never authorizes replay by itself.
        val expected = listOf(AUTHORITY, AUTHORITY, OFFER, AUTHORITY, AUTHORITY, OFFER,
            AUTHORITY, AUTHORITY, UPLOAD, AUTHORITY, AUTHORITY, UPLOAD)
        val challenges = setOf(1, 3, 4, 7, 9, 10)
        var nonce = f.current.session.nonce
        f.intercept = { _, _ ->
            assertEquals(nonce, f.nonces.last())
            if (f.writes.size in challenges) {
                nonce = "challenge-" + f.writes.size
                f.challenge(nonce)
            } else null
        }
        val offer = f.offer()
        assertEquals(f.keys.bootstrap.apiOrigin, offer.recipient)
        val initialCount = f.fences
        assertTrue(offer.remainingMs() in 46_900L..47_000L)
        assertEquals(initialCount, f.fences)
        val preview = offer.preview(f::archive)
        val previewCount = f.fences
        assertTrue(offer.remainingMs() in 46_900L..47_000L)
        assertEquals(previewCount, f.fences)
        val permit = offer.permit
        val expectedUpload = RemoteArchiveUpload(preview.archive, permit.commandId, permit.requestHash,
            permit.permitHash, permit.issuedAtMs, permit.expiresAtMs)
        val expectedFrame = expectedUpload.body(expectedUpload.declaration(f.now), f.now)
        val approval = offer.confirm(preview)
        assertEquals(0L, offer.remainingMs())
        assertEquals(expected.take(6), f.writes)
        val receipt = f.send(approval)
        assertEquals(f.now, receipt.acceptedAtMs)
        assertEquals(expected, f.writes)
        assertEquals(120_000L, f.budgets.sum())
        assertEquals(2, f.frames.size)
        f.frames.forEach { assertArrayEquals(expectedFrame, it) }
        listOf(offer.session, offer, preview, approval, receipt).forEach {
            assertEquals(it.javaClass.simpleName + "([redacted])", it.toString())
        }
        assertThrows(AuthException::class.java) { f.send(approval) }
        assertEquals(expected, f.writes)
        f.assertClean()
    }

    @Test fun archiveAuthorityRejectsMalformedForeignAndExpiredReplies() {
        val f = Fixture()
        val changes = listOf(
            "schemaVersion" to JsonPrimitive(2), "deviceId" to JsonPrimitive("syntheticOther"),
            "keyThumbprint" to JsonPrimitive("A".repeat(43)), "sessionGeneration" to JsonPrimitive(8),
            "authorizationBinding" to JsonPrimitive("A".repeat(42) + "B"), "authorizationBinding" to JsonNull,
            "revocationFloor" to JsonPrimitive(0), "securityEpoch" to JsonPrimitive("12"),
            "securityEpoch" to JsonPrimitive(9_007_199_254_740_992L), "untilMs" to JsonPrimitive(f.now + 1000),
            "untilMs" to JsonPrimitive(f.current.session.accessUntilMs + 1),
            "unknown" to JsonPrimitive(true))
        val malformed = changes.map { Canonical.encode(JsonObject(f.authority + it)) } +
            listOf(Canonical.encode(JsonObject(f.authority - "deviceId")), Canonical.encode(f.authority) + "\n",
                "{}".repeat(513))
        malformed.forEach { value ->
            f.intercept = { _, _ -> f.reply(value) }
            assertThrows(AuthException::class.java) { f.fetch(IdentityScope()) }
        }
        assertEquals(List(malformed.size) { AUTHORITY }, f.writes)
        f.assertClean()
    }

    @Test fun archiveOfferRejectsMissingOrMalformedAuthorityAndPermit() {
        val f = Fixture()
        val invalid = listOf(
            f.reply("", 204),
            f.reply("""{"code":"reauthentication_required"}""", 409),
            f.reply("{}", 401),
            f.reply(Canonical.encode(f.authority), extra = mapOf("content-type" to listOf("text/html"))))
        invalid.forEach { response ->
            f.intercept = { _, _ -> response }
            assertThrows(AuthException::class.java) { f.fetch(IdentityScope()) }
        }
        f.intercept = { _, _ -> f.challenge("repeat") }
        assertThrows(AuthException::class.java) { f.fetch(IdentityScope()) }
        assertEquals(List(invalid.size + 2) { AUTHORITY }, f.writes)
        val offers = listOf(f.reply("{}", 204), f.reply(" ".repeat(4097)), f.reply("{}"),
            f.reply(Canonical.encode(f.offerDocument(purpose = "syn443-support-status+jws"))),
            f.reply(Canonical.encode(f.offerDocument(JsonObject(f.claims + ("securityEpoch" to JsonPrimitive(99)))))))
        offers.forEach { response ->
            f.intercept = { path, _ -> if (path == OFFER) response else null }
            assertThrows(AuthException::class.java) { f.fetch(IdentityScope()) }
        }
        f.intercept = { path, _ -> if (path == OFFER) f.reply("", 204) else null }
        assertNull(f.fetch())
        assertThrows(DeliveryException::class.java) { f.scope.ensureActive() }
        assertTrue(f.frames.isEmpty())
        f.assertClean()
    }

    @Test fun archiveSubmissionRequiresOneCurrentReviewedPreview() {
        val f = Fixture()
        val cancelled = f.offer()
        cancelled.close()
        assertEquals(0L, cancelled.remainingMs())
        var collections = 0
        assertThrows(IllegalArgumentException::class.java) { cancelled.preview { collections++; f.archive() } }
        assertEquals(0, collections)
        val first = checkNotNull(f.fetch(IdentityScope()))
        val seen = first.preview(f::archive)
        // A byte-identical object reconstructed from storage cannot approve this review.
        assertThrows(IllegalArgumentException::class.java) { first.confirm(SupportArchivePreview(seen.archive)) }
        assertThrows(IllegalArgumentException::class.java) { first.confirm(seen) }
        val second = checkNotNull(f.fetch(IdentityScope()))
        second.preview(f::archive)
        assertThrows(IllegalArgumentException::class.java) { second.confirm(seen) }
        val third = checkNotNull(f.fetch(IdentityScope()))
        val preview = third.preview(f::archive)
        val submitted = third.confirm(preview)
        assertThrows(IllegalArgumentException::class.java) { third.confirm(preview) }
        assertThrows(AuthException::class.java) { f.send(submitted) }
        val prior = checkNotNull(f.fetch(IdentityScope())).let { it.confirm(it.preview(f::archive)) }
        val next = checkNotNull(f.fetch(IdentityScope()))
        assertThrows(AuthException::class.java) { f.send(prior) }
        assertEquals(List(6) { listOf(AUTHORITY, OFFER) }.flatten(), f.writes)
        assertEquals(f.now, f.send(next.confirm(next.preview(f::archive))).acceptedAtMs)
        assertEquals(1, f.frames.size)
        f.assertClean()
    }

    @Test fun archiveUploadFencesRevokedAuthorityAndSessionBeforeEveryWrite() {
        val f = Fixture()
        val changes = listOf(
            "authorizationBinding" to JsonPrimitive("A".repeat(43)), "securityEpoch" to JsonPrimitive(13),
            "revocationFloor" to JsonPrimitive(7), "sessionGeneration" to JsonPrimitive(8),
            "untilMs" to JsonPrimitive(f.now + 20_000L))
        changes.forEach { change ->
            val offer = checkNotNull(f.fetch(IdentityScope()))
            val confirmed = offer.confirm(offer.preview(f::archive))
            f.intercept = { path, _ ->
                if (path == AUTHORITY) f.reply(Canonical.encode(JsonObject(f.authority + change))) else null
            }
            assertThrows(AuthException::class.java) { f.send(confirmed) }
            assertEquals(AUTHORITY, f.writes.last())
            f.intercept = { _, _ -> null }
        }
        val stale = f.prepare()
        val priorWrites = f.writes.size
        val replacement = f.current.copy(session = f.current.session.copy(generation = 8L))
        assertThrows(AuthException::class.java) { f.client.supportArchiveUpload(replacement, stale) }
        assertThrows(AuthException::class.java) { f.send(stale) }
        assertEquals(priorWrites, f.writes.size)
        assertTrue(f.frames.isEmpty())
        val live = checkNotNull(f.fetch(IdentityScope())).let { it.confirm(it.preview(f::archive)) }
        f.intercept = { path, _ -> when {
            path == UPLOAD -> f.challenge("next-upload")
            f.frames.isNotEmpty() -> f.reply(Canonical.encode(JsonObject(f.authority + changes.first())))
            else -> null
        } }
        assertThrows(AuthException::class.java) { f.send(live) }
        assertEquals(listOf(AUTHORITY, UPLOAD, AUTHORITY), f.writes.takeLast(3))
        assertEquals(1, f.frames.size)
        f.assertClean()

        val late = Fixture()
        val approval = late.prepare()
        late.beforeBody = { if (it == UPLOAD) late.policy++ }
        assertThrows(AuthException::class.java) { late.send(approval) }
        assertTrue(late.frames.isEmpty())
        late.assertClean()
    }

    @Test fun archiveUploadRejectsExpiredLostOrUncorrelatedReceipt() {
        val f = Fixture()
        val errors = listOf<(ByteArray) -> Reply>(
            { throw DeliveryException(DeliveryFailure.EOF) },
            { f.reply("", 204) },
            { f.reply(" ".repeat(1025)) },
            { f.reply(Canonical.encode(JsonObject(f.receipt(it) + ("uploadHash" to JsonPrimitive("A".repeat(43)))))) },
            { f.reply(Canonical.encode(JsonObject(f.receipt(it) + ("acceptedAtMs" to JsonPrimitive(f.now + 2000))))) },
            { f.elapsed += 48_000L; f.reply(Canonical.encode(f.receipt(it))) },
        )
        errors.forEachIndexed { index, invalid ->
            val offer = checkNotNull(f.fetch(IdentityScope()))
            val submitted = offer.confirm(offer.preview(f::archive))
            f.intercept = { path, body -> if (path == UPLOAD) invalid(body) else null }
            assertThrows(AuthException::class.java) { f.send(submitted) }
            assertThrows(AuthException::class.java) { f.send(submitted) }
            assertEquals(index + 1, f.frames.size)
            f.assertClean()
        }
        val expiring = Fixture()
        val nearExpiry = expiring.prepare()
        expiring.elapsed += 45_000L
        assertEquals(expiring.now, expiring.send(nearExpiry).acceptedAtMs)
        assertTrue(expiring.budgets.takeLast(2).all { it in 1L..2000L })
        val long = Fixture(ttl = 300_000L)
        val limited = long.prepare()
        long.elapsed += 119_000L
        long.intercept = { path, _ -> if (path == AUTHORITY) long.elapsed += 1000L; null }
        assertThrows(AuthException::class.java) { long.send(limited) }
        assertEquals(1000L, long.budgets.last())
        assertTrue(long.frames.isEmpty())
        val short = Fixture(access = 3000L)
        short.intercept = { _, _ -> short.elapsed += 2000L; null }
        assertThrows(AuthException::class.java) { short.fetch() }
        assertEquals(listOf(AUTHORITY), short.writes)
        assertTrue(short.budgets.all { it in 1L..2000L })
        assertTrue(short.frames.isEmpty())
    }

    @Test fun archiveOwnerLossCancellationAndPolicyChangesRetireTheReview() {
        val losses = listOf<Fixture.() -> Unit>(
            { foreground = false }, { policy++ }, { owner++ }, { boot++ },
            { elapsed += 48_000L }, { scope.cancel() })
        losses.forEach { lose ->
            val f = Fixture()
            val offer = f.offer()
            val preview = offer.preview(f::archive)
            f.lose()
            assertThrows(Exception::class.java) { offer.confirm(preview) }
            assertThrows(DeliveryException::class.java) { f.scope.ensureActive() }
            assertEquals(listOf(AUTHORITY, OFFER), f.writes)
        }
        val cancelled = Fixture()
        val dialog = cancelled.offer()
        assertThrows(DeliveryException::class.java) {
            dialog.preview { cancelled.scope.cancel(); cancelled.archive() }
        }
        val expired = Fixture(ttl = 300_000L)
        val limited = expired.offer()
        assertEquals(120_000L, limited.remainingMs())
        expired.elapsed += 120_000L
        assertEquals(0L, limited.remainingMs())
        assertThrows(IllegalArgumentException::class.java) { limited.preview(expired::archive) }
        val detached = Fixture()
        val closed = detached.offer()
        detached.scope.cancel()
        assertEquals(0L, closed.remainingMs())
        val signed = Fixture()
        signed.afterSign = { signed.scope.cancel() }
        assertThrows(AuthException::class.java) { signed.fetch() }
        assertTrue(signed.writes.isEmpty())
        val declined = Fixture()
        declined.foreground = false
        assertThrows(AuthException::class.java) { declined.fetch() }
        assertTrue(declined.writes.isEmpty())
        val noWrite = Fixture()
        noWrite.admitWrite = false
        assertThrows(AuthException::class.java) { noWrite.fetch() }
        assertEquals(listOf(AUTHORITY), noWrite.writes)
        val lost = Fixture()
        val submitted = lost.prepare()
        lost.intercept = { path, _ -> if (path == UPLOAD) lost.foreground = false; null }
        assertThrows(AuthException::class.java) { lost.send(submitted) }
        assertEquals(1, lost.frames.size)
        lost.assertClean()
    }
}
