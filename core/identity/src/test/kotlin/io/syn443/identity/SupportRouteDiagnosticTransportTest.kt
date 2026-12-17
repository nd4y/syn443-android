package io.syn443.identity

import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test
import java.security.Signature
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Locale

class SupportRouteDiagnosticTransportTest {
    internal class Fixture(apiOrigin: String = "https://api.example.invalid") {
        private val keys = SupportStatusTransportFixture(apiOrigin)
        val key = keys.key
        val bootstrap = keys.bootstrap
        var boot = 2
        var elapsed = 1000L
        private val vector = Json.parseToJsonElement(checkNotNull(
            javaClass.getResourceAsStream("/support-assigned-route-diagnostic-vectors.json")
        ).use { it.readBytes().toString(Charsets.UTF_8) }).jsonObject.getValue("cases").jsonArray.first().jsonObject
        val command = JsonObject(vector.getValue("command").jsonObject +
            ("keyThumbprint" to JsonPrimitive(Identity.thumbprint(key.publicKey))))
        val claims = JsonObject(vector.getValue("permit").jsonObject + mapOf(
            "keyThumbprint" to command.getValue("keyThumbprint"),
            "requestHash" to JsonPrimitive(Identity.hash(Canonical.encode(command).toByteArray(Charsets.UTF_8))),
        ))
        val now = vector.getValue("nowMs").jsonPrimitive.long
        val expiry = claims.getValue("expiresAtMs").jsonPrimitive.long
        val current = keys.current.copy(
            session = keys.current.session.copy(deviceId = command.getValue("targetDevice").jsonPrimitive.content,
                accessUntilMs = now + 600_000, refreshUntilMs = now + 900_000),
            time = TrustedTime(boot, elapsed, now, now + 1000),
        )
        fun client(exchange: IdentityExchange, proofKey: ProofKey = key) =
            AuthProtocol(bootstrap, proofKey, exchange, { boot }, { elapsed })
        fun offerDocument(payload: JsonObject = claims, original: JsonObject = command,
                          type: String = "syn443-support-route-diagnostic+jws") = buildJsonObject {
            put("command", original)
            put("permit", keys.sign(payload, buildJsonObject {
                put("alg", "ES256"); put("kid", "test-root"); put("typ", type)
            }))
        }
        fun reply(document: String, status: Int = 200, extra: Map<String, List<String>> = emptyMap()): Reply =
            Reply(status, mapOf("content-type" to listOf("application/json"), "date" to listOf(
                DateTimeFormatter.ofPattern("EEE, dd MMM uuuu HH:mm:ss 'GMT'", Locale.US)
                    .withZone(ZoneOffset.UTC).format(Instant.ofEpochMilli(now + elapsed - 1000))
            )) + extra, document.toByteArray(Charsets.UTF_8))
        fun offer() = requireNotNull(client(IdentityExchange { _, _, _, _, _, _ ->
            reply(Canonical.encode(offerDocument()))
        }).supportRouteDiagnosticOffer(current, IdentityScope()) { _, _ -> })
        fun submission() = SupportRouteDiagnosticSubmission.prepare(offer(), SupportRouteDiagnosticOutcome.TRUE,
            listOf(SupportRouteDiagnosticCheck(SupportRouteDiagnosticCheckOutcome.TRUE, SupportRouteDiagnosticCode.OK)),
            1, current.time.window(boot, elapsed))
        fun receipt(submission: SupportRouteDiagnosticSubmission) = buildJsonObject {
            put("schemaVersion", 1); put("action", SupportRouteDiagnosticDelivery.ACTION)
            put("commandId", submission.offer.permit.commandId); put("requestHash", submission.offer.permit.requestHash)
            put("resultHash", submission.resultHash); put("acceptedAtMs", now)
        }
        fun proof(method: String, url: String, path: String, headers: Map<String, String>, body: ByteArray): JsonObject {
            assertEquals("POST", method)
            assertEquals(bootstrap.apiOrigin + path, url)
            assertEquals("DPoP " + current.session.accessToken, headers["Authorization"])
            val parts = headers.getValue("DPoP").split('.')
            assertTrue(Signature.getInstance("SHA256withECDSAinP1363Format").run {
                initVerify(key.publicKey); update((parts[0] + "." + parts[1]).toByteArray(Charsets.US_ASCII))
                verify(Policy.decode64(parts[2]))
            })
            return Identity.objectJSON(Policy.utf8(Policy.decode64(parts[1]))).also {
                assertEquals(JsonPrimitive(method), it["htm"]); assertEquals(JsonPrimitive(url), it["htu"])
                assertEquals(JsonPrimitive(Identity.hash(body)), it["req_hash"])
                assertEquals(JsonPrimitive(Identity.hash(current.session.accessToken.toByteArray(Charsets.US_ASCII))), it["ath"])
            }
        }
    }

    private fun failure(reason: AuthFailure, run: () -> Unit) {
        assertEquals(reason, assertThrows(AuthException::class.java) { run() }.reason)
    }

    @Test fun routeOfferBindsEmptyPostCurrentDeviceAndPortablePolicy() {
        val f = Fixture()
        var returned: ByteArray? = null
        val offer = requireNotNull(f.client(IdentityExchange { method, url, headers, body, _, limit ->
            assertEquals(4096, limit); assertArrayEquals("{}".toByteArray(), body)
            f.proof(method, url, SupportRouteDiagnosticDelivery.OFFER_PATH, headers, requireNotNull(body))
            f.reply(Canonical.encode(f.offerDocument())).also { returned = it.body }
        }).supportRouteDiagnosticOffer(f.current, IdentityScope()) { _, _ -> })
        assertTrue(offer.matches(f.current))
        assertEquals(f.claims.getValue("requestHash").jsonPrimitive.content, offer.permit.requestHash)
        assertEquals("SupportRouteDiagnosticOffer([redacted])", offer.toString())
        assertTrue(requireNotNull(returned).all { it == 0.toByte() })
    }

    @Test fun routeOfferRejectsMalformedForeignPurposeAndNonemptyNoOffer() {
        val f = Fixture()
        assertNull(f.client(IdentityExchange { _, _, _, _, _, _ -> f.reply("", 204) })
            .supportRouteDiagnosticOffer(f.current, IdentityScope()) { _, _ -> })
        val wrongDevice = JsonObject(f.claims + ("targetDevice" to JsonPrimitive("synthetic-foreign")))
        val changedRoute = JsonObject(f.command + ("routeRef" to JsonObject(
            f.command.getValue("routeRef").jsonObject + ("profileRevision" to JsonPrimitive(5)))))
        for (response in listOf(f.reply("{}", 204), f.reply("null"), f.reply(" ".repeat(4097)),
            f.reply(Canonical.encode(JsonObject(f.offerDocument() + ("extra" to JsonPrimitive(1))))),
            f.reply(Canonical.encode(f.offerDocument(type = "syn443-support-status+jws"))),
            f.reply(Canonical.encode(f.offerDocument(payload = wrongDevice))),
            f.reply(Canonical.encode(f.offerDocument(original = changedRoute))),
            f.reply("{\"command\":{},\"command\":{},\"permit\":\"x\"}"))) {
            failure(AuthFailure.INVALID_REPLY) { f.client(IdentityExchange { _, _, _, _, _, _ -> response })
                .supportRouteDiagnosticOffer(f.current, IdentityScope()) { _, _ -> } }
        }
    }

    @Test fun routeResultOnlyEncodesClosedOrdinalChecksAndOwnsSelectedBytes() {
        val f = Fixture(); val offer = f.offer()
        val checks = mutableListOf(SupportRouteDiagnosticCheck(SupportRouteDiagnosticCheckOutcome.TRUE, SupportRouteDiagnosticCode.OK),
            SupportRouteDiagnosticCheck(SupportRouteDiagnosticCheckOutcome.SKIPPED, SupportRouteDiagnosticCode.NOT_CHECKED))
        val submission = SupportRouteDiagnosticSubmission.prepare(offer, SupportRouteDiagnosticOutcome.TRUE, checks, 2,
            f.current.time.window(f.boot, f.elapsed))
        val original = submission.body(); checks.clear(); submission.body().fill(0)
        assertArrayEquals(original, submission.body())
        val document = Identity.objectJSON(Policy.utf8(original))
        assertEquals(setOf("schemaVersion", "action", "commandId", "requestHash", "permitHash", "outcome", "checks"), document.keys)
        assertEquals(JsonArray(listOf(buildJsonObject { put("outcome", "TRUE"); put("code", "ok") },
            buildJsonObject { put("outcome", "SKIPPED"); put("code", "not_checked") })), document["checks"])
        assertEquals(Identity.hash(original), submission.resultHash)
        assertEquals("SupportRouteDiagnosticSubmission([redacted])", submission.toString())
        assertEquals("SupportRouteDiagnosticCheck([redacted])",
            SupportRouteDiagnosticCheck(SupportRouteDiagnosticCheckOutcome.UNKNOWN, SupportRouteDiagnosticCode.CANCELLED).toString())
        val four = List(4) { SupportRouteDiagnosticCheck(SupportRouteDiagnosticCheckOutcome.SKIPPED, SupportRouteDiagnosticCode.NOT_CHECKED) }
        val unknown = SupportRouteDiagnosticSubmission.prepare(offer, SupportRouteDiagnosticOutcome.UNKNOWN, four, 4,
            f.current.time.window(f.boot, f.elapsed))
        assertEquals(4, Identity.objectJSON(Policy.utf8(unknown.body())).getValue("checks").jsonArray.size)
        assertThrows(IllegalArgumentException::class.java) {
            SupportRouteDiagnosticSubmission.prepare(offer, SupportRouteDiagnosticOutcome.TRUE, four, 4,
                f.current.time.window(f.boot, f.elapsed))
        }
        for (count in listOf(0, 2, 5)) assertThrows(IllegalArgumentException::class.java) {
            SupportRouteDiagnosticSubmission.prepare(offer, SupportRouteDiagnosticOutcome.TRUE,
                listOf(SupportRouteDiagnosticCheck(SupportRouteDiagnosticCheckOutcome.TRUE, SupportRouteDiagnosticCode.OK)), count,
                f.current.time.window(f.boot, f.elapsed))
        }
        assertThrows(IllegalArgumentException::class.java) {
            SupportRouteDiagnosticSubmission.prepare(offer, SupportRouteDiagnosticOutcome.FALSE,
                listOf(SupportRouteDiagnosticCheck(SupportRouteDiagnosticCheckOutcome.TRUE, SupportRouteDiagnosticCode.OK)), 1,
                f.current.time.window(f.boot, f.elapsed))
        }
        assertThrows(IllegalArgumentException::class.java) {
            SupportRouteDiagnosticSubmission.prepare(offer, SupportRouteDiagnosticOutcome.UNKNOWN,
                listOf(SupportRouteDiagnosticCheck(SupportRouteDiagnosticCheckOutcome.UNKNOWN, SupportRouteDiagnosticCode.CANCELLED)), 1,
                TimeWindow(f.expiry, f.expiry))
        }
    }

    @Test fun routeCheckCodesMatchTheClosedServerOutcomeVocabulary() {
        val falseCodes = setOf("dial_failed", "check_timeout", "tls_failed", "ssh_banner_mismatch", "request_failed",
            "response_failed", "http_response_mismatch", "exit_evidence_invalid", "exit_ip_mismatch", "exit_country_mismatch")
        val unknownCodes = setOf("probe_unavailable", "cancelled", "check_timeout", "unsupported", "outbound_unavailable")
        for (outcome in SupportRouteDiagnosticCheckOutcome.entries) for (code in SupportRouteDiagnosticCode.entries) {
            val allowed = when (outcome) {
                SupportRouteDiagnosticCheckOutcome.TRUE -> code.wire == "ok"
                SupportRouteDiagnosticCheckOutcome.FALSE -> code.wire in falseCodes
                SupportRouteDiagnosticCheckOutcome.UNKNOWN -> code.wire in unknownCodes
                SupportRouteDiagnosticCheckOutcome.SKIPPED -> code.wire == "not_checked"
            }
            if (allowed) assertEquals(code, SupportRouteDiagnosticCheck(outcome, code).code)
            else assertThrows(IllegalArgumentException::class.java) { SupportRouteDiagnosticCheck(outcome, code) }
        }
    }

    @Test fun routeResultNonceRetryUsesExactBodyFreshProofAndMatchedReceipt() {
        val f = Fixture(); val submission = f.submission(); val expected = submission.body()
        val proofs = mutableListOf<JsonObject>(); var borrowed: ByteArray? = null
        val client = f.client(IdentityExchange { method, url, headers, body, _, limit ->
            assertEquals(1024, limit); assertArrayEquals(expected, body); borrowed = body
            proofs += f.proof(method, url, SupportRouteDiagnosticDelivery.RESULT_PATH, headers, requireNotNull(body))
            if (proofs.size == 1) f.reply("""{"code":"use_dpop_nonce"}""", 401, mapOf("dpop-nonce" to listOf("synthetic-route-nonce")))
            else f.reply(Canonical.encode(f.receipt(submission)))
        })
        val receipt = client.supportRouteDiagnosticResult(submission, f.current, IdentityScope()) { _, _ -> }
        assertEquals(submission.offer.permit.commandId, receipt.commandId)
        assertEquals(submission.offer.permit.requestHash, receipt.requestHash)
        assertEquals(submission.resultHash, receipt.resultHash); assertEquals(f.now, receipt.acceptedAtMs)
        assertEquals("SupportRouteDiagnosticReceipt([redacted])", receipt.toString())
        assertEquals(listOf(JsonPrimitive(f.current.session.nonce), JsonPrimitive("synthetic-route-nonce")), proofs.map { it["nonce"] })
        assertNotEquals(proofs[0]["jti"], proofs[1]["jti"])
        assertTrue(requireNotNull(borrowed).all { it == 0.toByte() }); assertArrayEquals(expected, submission.body())
    }

    @Test fun routeLostReplyNeedsExplicitRetryOfTheSameFrozenResult() {
        val f = Fixture(); val submission = f.submission(); val bodies = mutableListOf<ByteArray>(); var calls = 0
        val client = f.client(IdentityExchange { _, _, _, body, _, _ ->
            bodies += requireNotNull(body).copyOf(); calls++
            if (calls == 1) throw DeliveryException(DeliveryFailure.TRANSPORT)
            f.reply(Canonical.encode(f.receipt(submission)))
        })
        failure(AuthFailure.TRANSPORT) { client.supportRouteDiagnosticResult(submission, f.current, IdentityScope()) { _, _ -> } }
        assertEquals(1, calls)
        client.supportRouteDiagnosticResult(submission, f.current, IdentityScope()) { _, _ -> }
        assertEquals(2, calls); assertArrayEquals(bodies[0], bodies[1])
        f.elapsed += f.expiry - f.now
        failure(AuthFailure.INVALID_REPLY) { client.supportRouteDiagnosticResult(submission, f.current, IdentityScope()) { _, _ -> } }
        assertEquals(2, calls)
    }

    @Test fun routeReceiptRejectsSubstitutionOpenFieldsAmbiguousTimeAndLateAcceptance() {
        val f = Fixture(); val submission = f.submission(); val receipt = f.receipt(submission)
        val alternatives = listOf("action" to JsonPrimitive("runtime.status.v1"),
            "commandId" to JsonPrimitive(Identity.hash("foreign-command".toByteArray())),
            "requestHash" to receipt.getValue("resultHash"), "resultHash" to receipt.getValue("requestHash"),
            "acceptedAtMs" to JsonPrimitive(f.now - 1), "acceptedAtMs" to JsonPrimitive(f.now + 4000),
            "acceptedAtMs" to JsonPrimitive(f.expiry), "acceptedAtMs" to JsonPrimitive(f.now.toString()),
            "acceptedAtMs" to JsonPrimitive(1.5), "extra" to JsonPrimitive("synthetic"))
        for ((field, value) in alternatives) {
            failure(AuthFailure.INVALID_REPLY) { f.client(IdentityExchange { _, _, _, _, _, _ ->
                f.reply(Canonical.encode(JsonObject(receipt + (field to value))))
            }).supportRouteDiagnosticResult(submission, f.current, IdentityScope()) { _, _ -> } }
        }
        for (response in listOf(f.reply("", 204), f.reply(" ".repeat(1025)),
            f.reply(Canonical.encode(receipt).dropLast(1) + ",\"acceptedAtMs\":${f.now}}"))) {
            failure(AuthFailure.INVALID_REPLY) { f.client(IdentityExchange { _, _, _, _, _, _ -> response })
                .supportRouteDiagnosticResult(submission, f.current, IdentityScope()) { _, _ -> } }
        }
    }

    @Test fun routeOwnerLossDuringSigningNonceRetryAndReadbackCannotPublish() {
        val f = Fixture(); val submission = f.submission(); var live = true; var calls = 0
        fun fence() { if (!live) throw AuthException(AuthFailure.CANCELLED) }
        val key = object : ProofKey {
            override val publicKey get() = f.key.publicKey
            override fun sign(input: ByteArray) = f.key.sign(input).also { live = false }
        }
        failure(AuthFailure.CANCELLED) { f.client(IdentityExchange { _, _, _, _, _, _ -> calls++; f.reply("", 204) }, key)
            .supportRouteDiagnosticOffer(f.current, IdentityScope()) { _, _ -> fence() } }
        assertEquals(0, calls); live = true
        failure(AuthFailure.CANCELLED) { f.client(IdentityExchange { _, _, _, _, _, _ ->
            calls++; live = false
            f.reply("""{"code":"use_dpop_nonce"}""", 401, mapOf("dpop-nonce" to listOf("synthetic-route-nonce")))
        }).supportRouteDiagnosticResult(submission, f.current, IdentityScope()) { _, _ -> fence() } }
        assertEquals(1, calls); live = true
        failure(AuthFailure.CANCELLED) { f.client(IdentityExchange { _, _, _, _, _, _ ->
            calls++; live = false; f.reply(Canonical.encode(f.receipt(submission)))
        }).supportRouteDiagnosticResult(submission, f.current, IdentityScope()) { _, _ -> fence() } }
        assertEquals(2, calls)
    }

    @Test fun routeSessionReplacementBootRollbackAndExpiryFenceEveryDispatch() {
        val f = Fixture(); val submission = f.submission(); var calls = 0
        val client = f.client(IdentityExchange { _, _, _, _, _, _ -> calls++; f.reply(Canonical.encode(f.receipt(submission))) })
        for (current in listOf(f.current.copy(session = f.current.session.copy(generation = 8)),
            f.current.copy(session = f.current.session.copy(deviceId = "synthetic-other-device")),
            f.current.copy(keyThumbprint = Identity.hash("other-key".toByteArray())), f.current.copy(authority = "other"))) {
            failure(AuthFailure.INVALID_REPLY) { client.supportRouteDiagnosticResult(submission, current, IdentityScope()) { _, _ -> } }
        }
        f.boot++
        failure(AuthFailure.INVALID_REPLY) { client.supportRouteDiagnosticResult(submission, f.current, IdentityScope()) { _, _ -> } }
        f.boot--; f.elapsed--
        failure(AuthFailure.INVALID_REPLY) { client.supportRouteDiagnosticResult(submission, f.current, IdentityScope()) { _, _ -> } }
        f.elapsed = 1000
        failure(AuthFailure.SESSION_EXPIRED) { client.supportRouteDiagnosticOffer(f.current.copy(
            session = f.current.session.copy(accessUntilMs = f.now)), IdentityScope()) { _, _ -> } }
        var checks = 0
        failure(AuthFailure.INVALID_REPLY) { client.supportRouteDiagnosticResult(submission, f.current, IdentityScope()) { _, _ ->
            if (++checks == 2) f.elapsed += f.expiry - f.now
        } }
        assertEquals(0, calls)
    }

    @Test fun routeDeadlineAtNonceAndReadbackRejectsWithoutRenewal() {
        val f = Fixture(); val submission = f.submission(); var calls = 0
        failure(AuthFailure.INVALID_REPLY) { f.client(IdentityExchange { _, _, _, _, _, _ ->
            calls++; f.elapsed += f.expiry - f.now
            f.reply("""{"code":"use_dpop_nonce"}""", 401, mapOf("dpop-nonce" to listOf("synthetic-route-nonce")))
        }).supportRouteDiagnosticResult(submission, f.current, IdentityScope()) { _, _ -> } }
        assertEquals(1, calls); f.elapsed = 1000
        failure(AuthFailure.INVALID_REPLY) { f.client(IdentityExchange { _, _, _, _, _, _ ->
            calls++; val reply = f.reply(Canonical.encode(f.receipt(submission))); f.elapsed += f.expiry - f.now; reply
        }).supportRouteDiagnosticResult(submission, f.current, IdentityScope()) { _, _ -> } }
        assertEquals(2, calls)
    }

    @Test fun routeCancelledScopeAndHttpFailuresNeverStartAnAutomaticRetry() {
        val f = Fixture(); val submission = f.submission(); var calls = 0
        val stopped = IdentityScope().also { it.cancel() }
        failure(AuthFailure.CANCELLED) { f.client(IdentityExchange { _, _, _, _, _, _ -> calls++; f.reply("", 204) })
            .supportRouteDiagnosticOffer(f.current, stopped) { _, _ -> } }
        assertEquals(0, calls)
        for ((status, reason) in listOf(403 to AuthFailure.ACCESS_DENIED, 409 to AuthFailure.CONFLICT,
            429 to AuthFailure.THROTTLED, 503 to AuthFailure.UNAVAILABLE)) {
            val before = calls
            failure(reason) { f.client(IdentityExchange { _, _, _, _, _, _ -> calls++; f.reply("{}", status) })
                .supportRouteDiagnosticResult(submission, f.current, IdentityScope()) { _, _ -> } }
            assertEquals(before + 1, calls)
        }
        val scope = IdentityScope()
        failure(AuthFailure.CANCELLED) { f.client(IdentityExchange { _, _, _, _, _, _ ->
            calls++; scope.cancel(); f.reply(Canonical.encode(f.receipt(submission)))
        }).supportRouteDiagnosticResult(submission, f.current, scope) { _, _ -> } }
    }
}
