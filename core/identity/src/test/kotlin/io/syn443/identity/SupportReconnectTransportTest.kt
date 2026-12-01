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

class SupportReconnectTransportTest {
    internal class Fixture(apiOrigin: String = "https://api.example.invalid") {
        private val keys = SupportStatusTransportFixture(apiOrigin)
        val key = keys.key
        val bootstrap = keys.bootstrap
        var boot = 2
        var elapsed = 1000L
        private val documents = Json.parseToJsonElement(checkNotNull(
            javaClass.getResourceAsStream("/support-reconnect-vectors.json")
        ).use { it.readBytes().toString(Charsets.UTF_8) }).jsonObject.getValue("documents").jsonObject
        val command = JsonObject(documents.getValue("command").jsonObject +
            ("keyThumbprint" to JsonPrimitive(Identity.thumbprint(key.publicKey))))
        val now = command.getValue("requestedAtMs").jsonPrimitive.long + 10_000
        val claims = JsonObject(documents.getValue("permit").jsonObject + mapOf(
            "keyThumbprint" to command.getValue("keyThumbprint"),
            "requestHash" to JsonPrimitive(Identity.hash(Canonical.encode(command).toByteArray(Charsets.UTF_8))),
        ))
        val expiry = claims.getValue("expiresAtMs").jsonPrimitive.long
        val current = keys.current.copy(
            session = keys.current.session.copy(deviceId = command.getValue("targetDevice").jsonPrimitive.content,
                accessUntilMs = now + 600_000, refreshUntilMs = now + 900_000),
            time = TrustedTime(boot, elapsed, now, now + 1000),
        )

        fun client(exchange: IdentityExchange, proofKey: ProofKey = key) =
            AuthProtocol(bootstrap, proofKey, exchange, { boot }, { elapsed })

        fun offerDocument(
            payload: JsonObject = claims,
            type: String = "syn443-support-reconnect+jws",
        ) = buildJsonObject {
            put("command", command)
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
        }).supportReconnectOffer(current, IdentityScope()) { _, _ -> })

        fun receipt(submission: SupportReconnectSubmission) = JsonObject(documents.getValue("receipt").jsonObject +
            mapOf("requestHash" to claims.getValue("requestHash"),
                "state" to JsonPrimitive(submission.disposition.wire),
                "resultHash" to JsonPrimitive(submission.resultHash), "acceptedAtMs" to JsonPrimitive(now)))

        fun checkProof(method: String, url: String, path: String, headers: Map<String, String>, body: ByteArray): JsonObject {
            assertEquals("POST", method)
            assertEquals(bootstrap.apiOrigin + path, url)
            assertEquals("DPoP " + current.session.accessToken, headers["Authorization"])
            val parts = headers.getValue("DPoP").split('.')
            assertTrue(Signature.getInstance("SHA256withECDSAinP1363Format").run {
                initVerify(key.publicKey)
                update((parts[0] + "." + parts[1]).toByteArray(Charsets.US_ASCII))
                verify(Policy.decode64(parts[2]))
            })
            return Identity.objectJSON(Policy.utf8(Policy.decode64(parts[1]))).also {
                assertEquals(JsonPrimitive(method), it["htm"])
                assertEquals(JsonPrimitive(url), it["htu"])
                assertEquals(JsonPrimitive(Identity.hash(body)), it["req_hash"])
                assertEquals(JsonPrimitive(Identity.hash(current.session.accessToken.toByteArray(Charsets.US_ASCII))), it["ath"])
            }
        }
    }

    private fun failure(reason: AuthFailure, run: () -> Unit) =
        assertEquals(reason, assertThrows(AuthException::class.java) { run() }.reason)

    @Test fun reconnectOfferBindsEmptyPostAndAdmitsOnlyTheCurrentDevice() {
        val f = Fixture()
        val client = f.client(IdentityExchange { method, url, headers, body, _, maxBody ->
            assertEquals(4096, maxBody)
            assertArrayEquals("{}".toByteArray(), body)
            f.checkProof(method, url, SupportReconnectDelivery.OFFER_PATH, headers, requireNotNull(body))
            f.reply(Canonical.encode(f.offerDocument()))
        })
        val offer = requireNotNull(client.supportReconnectOffer(f.current, IdentityScope()) { _, _ -> })
        assertTrue(offer.matches(f.current))
        assertEquals("SupportReconnectOffer([redacted])", offer.toString())
        assertEquals(offer.permit.requestHash, f.claims.getValue("requestHash").jsonPrimitive.content)
    }

    @Test fun reconnectNoOfferAndMalformedSignedReplyDoNotCreateAnOffer() {
        val f = Fixture()
        var response = f.reply("", 204)
        val client = f.client(IdentityExchange { _, _, _, _, _, _ -> response })
        assertNull(client.supportReconnectOffer(f.current, IdentityScope()) { _, _ -> })
        val signed = f.offerDocument()
        val wrongPurpose = f.offerDocument(type = "syn443-support-status+jws")
        val foreign = f.offerDocument(JsonObject(f.claims + ("targetDevice" to JsonPrimitive("syntheticForeignDevice"))))
        for (bad in listOf(f.reply("{}", 204), f.reply("null"), f.reply(" ".repeat(4097)),
            f.reply(Canonical.encode(JsonObject(signed + ("extra" to JsonPrimitive(1))))),
            f.reply(Canonical.encode(wrongPurpose)), f.reply(Canonical.encode(foreign)))) {
            response = bad
            failure(AuthFailure.INVALID_REPLY) { client.supportReconnectOffer(f.current, IdentityScope()) { _, _ -> } }
        }
    }

    @Test fun reconnectResultBindsExactBytesAcrossNonceRetryAndChecksReceipt() {
        val f = Fixture()
        val submission = SupportReconnectSubmission.prepare(f.offer(), SupportReconnectDisposition.DISMISSED)
        val expected = submission.body()
        val proofs = mutableListOf<JsonObject>()
        val client = f.client(IdentityExchange { method, url, headers, body, _, maxBody ->
            assertEquals(1024, maxBody)
            assertArrayEquals(expected, body)
            proofs += f.checkProof(method, url, SupportReconnectDelivery.RESULT_PATH, headers, requireNotNull(body))
            if (proofs.size == 1) f.reply("""{"code":"use_dpop_nonce"}""", 401,
                mapOf("dpop-nonce" to listOf("synthetic-reconnect-nonce")))
            else f.reply(Canonical.encode(f.receipt(submission)))
        })
        val receipt = client.supportReconnectResult(submission, f.current, IdentityScope()) { _, _ -> }
        assertEquals(SupportReconnectDisposition.DISMISSED, receipt.disposition)
        assertEquals(f.now, receipt.acceptedAtMs)
        assertEquals("SupportReconnectReceipt([redacted])", receipt.toString())
        assertEquals("SupportReconnectSubmission([redacted])", submission.toString())
        assertEquals(listOf(JsonPrimitive(f.current.session.nonce), JsonPrimitive("synthetic-reconnect-nonce")),
            proofs.map { it["nonce"] })
        assertNotEquals(proofs[0]["jti"], proofs[1]["jti"])
    }

    @Test fun reconnectResultRejectsWrongActionDispositionHashAndAcceptanceTime() {
        val f = Fixture()
        val submission = SupportReconnectSubmission.prepare(f.offer(), SupportReconnectDisposition.ACKNOWLEDGED)
        val receipt = f.receipt(submission)
        var response = f.reply(Canonical.encode(receipt))
        val client = f.client(IdentityExchange { _, _, _, _, _, _ -> response })
        for ((field, value) in listOf(
            "action" to JsonPrimitive("runtime.status.v1"), "state" to JsonPrimitive("dismissed"),
            "requestHash" to receipt.getValue("resultHash"), "resultHash" to receipt.getValue("requestHash"),
            "acceptedAtMs" to JsonPrimitive(f.now - 60_000), "acceptedAtMs" to JsonPrimitive(f.now + 4000),
            "acceptedAtMs" to JsonPrimitive(f.expiry), "extra" to JsonPrimitive("synthetic"),
        )) {
            response = f.reply(Canonical.encode(JsonObject(receipt + (field to value))))
            failure(AuthFailure.INVALID_REPLY) { client.supportReconnectResult(submission, f.current, IdentityScope()) { _, _ -> } }
        }
    }

    @Test fun reconnectOwnerLossDuringSigningOrNonceRetryFencesFurtherWrites() {
        val f = Fixture()
        val submission = SupportReconnectSubmission.prepare(f.offer(), SupportReconnectDisposition.ACKNOWLEDGED)
        var live = true
        var writes = 0
        val signingOwnerLoss = object : ProofKey {
            override val publicKey get() = f.key.publicKey
            override fun sign(input: ByteArray): ByteArray = f.key.sign(input).also { live = false }
        }
        val client = f.client(IdentityExchange { _, _, _, _, _, _ -> writes++; f.reply("", 204) }, signingOwnerLoss)
        fun fence() { if (!live) throw AuthException(AuthFailure.CANCELLED) }
        failure(AuthFailure.CANCELLED) { client.supportReconnectOffer(f.current, IdentityScope()) { _, _ -> fence() } }
        assertEquals(0, writes)
        live = true
        val nonce = f.client(IdentityExchange { _, _, _, _, _, _ ->
            writes++
            live = false
            f.reply("""{"code":"use_dpop_nonce"}""", 401, mapOf("dpop-nonce" to listOf("synthetic-reconnect-nonce")))
        })
        failure(AuthFailure.CANCELLED) { nonce.supportReconnectResult(submission, f.current, IdentityScope()) { _, _ -> fence() } }
        assertEquals(1, writes)
    }

    @Test fun reconnectSessionReplacementAndExpiryAtDispatchOrReadbackFailClosed() {
        val f = Fixture()
        val submission = SupportReconnectSubmission.prepare(f.offer(), SupportReconnectDisposition.ACKNOWLEDGED)
        var writes = 0
        val reply = f.reply(Canonical.encode(f.receipt(submission)))
        val client = f.client(IdentityExchange { _, _, _, _, _, _ -> writes++; reply })
        failure(AuthFailure.INVALID_REPLY) {
            client.supportReconnectResult(submission, f.current.copy(session = f.current.session.copy(generation = 8)),
                IdentityScope()) { _, _ -> }
        }
        failure(AuthFailure.SESSION_EXPIRED) {
            client.supportReconnectOffer(f.current.copy(session = f.current.session.copy(accessUntilMs = f.now)),
                IdentityScope()) { _, _ -> }
        }
        var checks = 0
        failure(AuthFailure.INVALID_REPLY) {
            client.supportReconnectResult(submission, f.current, IdentityScope()) { _, _ ->
                if (++checks == 2) f.elapsed += f.expiry - f.now
            }
        }
        assertEquals(0, writes)
        f.elapsed = 1000
        failure(AuthFailure.INVALID_REPLY) {
            client.supportReconnectResult(submission, f.current, IdentityScope()) { _, _ ->
                if (writes > 0) f.elapsed += f.expiry - f.now
            }
        }
        assertEquals(1, writes)
    }
}
