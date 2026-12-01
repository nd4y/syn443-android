package io.syn443.identity

import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test
import java.security.Signature

class SupportStatusTransportTest {
    private fun failure(reason: AuthFailure, block: () -> Unit) {
        assertEquals(reason, assertThrows(AuthException::class.java) { block() }.reason)
    }
    private fun reply(f: SupportStatusTransportFixture, status: Int = 200, body: String,
                      contentType: String = "application/json") = Reply(status,
        f.offerReply().headers + ("content-type" to listOf(contentType)), body.toByteArray(Charsets.UTF_8))
    private fun proof(f: SupportStatusTransportFixture, headers: Map<String, String>, path: String, body: ByteArray): JsonObject {
        assertEquals("DPoP " + f.current.session.accessToken, headers["Authorization"])
        assertEquals("application/json", headers["Content-Type"])
        val parts = headers.getValue("DPoP").split('.')
        assertTrue(Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initVerify(f.key.publicKey); update((parts[0] + "." + parts[1]).toByteArray(Charsets.US_ASCII))
            verify(Policy.decode64(parts[2]))
        })
        return Identity.objectJSON(Policy.utf8(Policy.decode64(parts[1]))).also {
            assertEquals("POST", it.getValue("htm").jsonPrimitive.content)
            assertEquals(f.bootstrap.apiOrigin + path, it.getValue("htu").jsonPrimitive.content)
            assertEquals(Identity.hash(body), it.getValue("req_hash").jsonPrimitive.content)
            assertEquals(Identity.hash(f.current.session.accessToken.toByteArray(Charsets.US_ASCII)), it.getValue("ath").jsonPrimitive.content)
        }
    }

    @Test fun explicitOfferBindsTheEmptyPostAndVerifiesTheCurrentSessionWithoutVpnPolicy() {
        val f = SupportStatusTransportFixture()
        var calls = 0
        val client = f.protocol(IdentityExchange { method, url, headers, body, _, limit ->
            calls++
            assertEquals("POST", method); assertEquals(f.bootstrap.apiOrigin + SupportStatusDelivery.OFFER_PATH, url)
            assertEquals(4096, limit); assertArrayEquals("{}".toByteArray(), body)
            val claims = proof(f, headers, SupportStatusDelivery.OFFER_PATH, requireNotNull(body))
            assertEquals(f.current.session.nonce, claims.getValue("nonce").jsonPrimitive.content)
            f.offerReply()
        })
        val offered = requireNotNull(client.supportStatusOffer(f.current, IdentityScope()) { _, _ -> })
        assertTrue(offered.matches(f.current))
        assertTrue(offered.permit.matchesSession(f.current.session.deviceId, f.current.keyThumbprint))
        assertEquals("SupportStatusOffer([redacted])", offered.toString())
        assertEquals(1, calls)
    }

    @Test fun absentOffersAndMalformedClosedRepliesNeverCreateAnAuthority() {
        val f = SupportStatusTransportFixture()
        var response = reply(f, 204, "")
        val client = f.protocol(IdentityExchange { _, _, _, _, _, _ -> response })
        assertNull(client.supportStatusOffer(f.current, IdentityScope()) { _, _ -> })
        val original = Identity.objectJSON(Policy.utf8(f.offerReply().body))
        val invalid = listOf(reply(f, 204, "{}"), reply(f, body = ""), reply(f, body = "null"), reply(f, body = "[]"),
            reply(f, body = Canonical.encode(JsonObject(original - "permit"))),
            reply(f, body = Canonical.encode(JsonObject(original + ("extra" to JsonPrimitive(1))))),
            reply(f, body = Canonical.encode(JsonObject(original + ("command" to JsonPrimitive("{}"))))),
            reply(f, body = Canonical.encode(JsonObject(original + ("permit" to JsonPrimitive("unsigned"))))),
            reply(f, body = Policy.utf8(f.offerReply().body), contentType = "application/jose"),
            reply(f, body = " ".repeat(4097)), reply(f, body = Policy.utf8(f.offerReply().body) + "{}"))
        for (bad in invalid) {
            response = bad
            failure(AuthFailure.INVALID_REPLY) { client.supportStatusOffer(f.current, IdentityScope()) { _, _ -> } }
        }
        response = reply(f, 403, "{}")
        failure(AuthFailure.ACCESS_DENIED) { client.supportStatusOffer(f.current, IdentityScope()) { _, _ -> } }
    }

    @Test fun signedExpiredOrForeignOffersAndLateOwnerLossCannotBePublished() {
        val f = SupportStatusTransportFixture()
        val original = Identity.objectJSON(Policy.utf8(f.offerReply().body))
        var response = f.offerReply()
        var live = true
        val client = f.protocol(IdentityExchange { _, _, _, _, _, _ -> response })
        for ((field, value) in listOf("expiresAtMs" to JsonPrimitive(f.now),
            "issuedAtMs" to JsonPrimitive(f.now + 1), "targetDevice" to JsonPrimitive("another-device"),
            "keyThumbprint" to JsonPrimitive(Identity.hash("other-key".toByteArray())))) {
            val claims = JsonObject(f.claims + (field to value))
            response = reply(f, body = Canonical.encode(JsonObject(original + ("permit" to JsonPrimitive(f.sign(claims))))))
            failure(AuthFailure.INVALID_REPLY) { client.supportStatusOffer(f.current, IdentityScope()) { _, _ -> } }
        }
        response = f.offerReply()
        val late = f.protocol(IdentityExchange { _, _, _, _, _, _ -> live = false; response })
        failure(AuthFailure.CANCELLED) { late.supportStatusOffer(f.current, IdentityScope()) { _, _ -> if (!live) throw AuthException(AuthFailure.CANCELLED) } }
        failure(AuthFailure.SESSION_EXPIRED) { client.supportStatusOffer(f.current.copy(session = f.current.session.copy(accessUntilMs = f.now)), IdentityScope()) { _, _ -> } }
        failure(AuthFailure.INVALID_REPLY) { client.supportStatusOffer(f.current.copy(authority = "other-authority"), IdentityScope()) { _, _ -> } }
    }

    @Test fun immutableResultRetriesBindTheExactBytesAndKeepTheOriginalCompletedReceipt() {
        val f = SupportStatusTransportFixture()
        val original = f.result.body()
        val proofs = mutableListOf<String>()
        var calls = 0
        val client = f.protocol(IdentityExchange { method, url, headers, body, _, limit ->
            calls++
            assertEquals("POST", method); assertEquals(f.bootstrap.apiOrigin + SupportStatusDelivery.RESULT_PATH, url)
            assertEquals(1024, limit); assertArrayEquals(original, body)
            val claims = proof(f, headers, SupportStatusDelivery.RESULT_PATH, requireNotNull(body))
            proofs += claims.getValue("jti").jsonPrimitive.content
            if (calls == 1) reply(f, 401, """{"code":"use_dpop_nonce"}""").copy(
                headers = f.offerReply().headers + ("dpop-nonce" to listOf("synthetic-new-nonce"))) else f.receiptReply()
        })
        val first = client.supportStatusResult(f.result, f.current, IdentityScope()) { _, _ -> }
        f.result.body().fill(0) // A consumer cannot mutate the retained prepared body.
        val second = client.supportStatusResult(f.result, f.current, IdentityScope()) { _, _ -> }
        assertEquals(3, calls); assertEquals(3, proofs.toSet().size)
        assertArrayEquals(original, f.result.body())
        assertEquals(f.result.commandId, first.commandId); assertEquals(f.result.requestHash, first.requestHash)
        assertEquals(f.result.resultHash, first.resultHash); assertEquals(f.now, first.acceptedAtMs)
        assertEquals(first.acceptedAtMs, second.acceptedAtMs)
        assertEquals("SupportStatusResult([redacted])", f.result.toString())
        assertEquals("SupportStatusReceipt([redacted])", first.toString())
    }

    @Test fun changedMalformedOrUncorrelatedReceiptsCannotConfirmThePreparedResult() {
        val f = SupportStatusTransportFixture()
        var response = f.receiptReply()
        val client = f.protocol(IdentityExchange { _, _, _, _, _, _ -> response })
        val original = Identity.objectJSON(Policy.utf8(response.body))
        val variants = listOf(JsonObject(original - "acceptedAtMs"), JsonObject(original + ("extra" to JsonPrimitive(0)))) +
            listOf("schemaVersion" to JsonPrimitive(2), "state" to JsonPrimitive("requested"),
                "commandId" to JsonPrimitive(Identity.hash("other-command".toByteArray())),
                "requestHash" to JsonPrimitive(Identity.hash("other-request".toByteArray())),
                "resultHash" to JsonPrimitive(Identity.hash("other-result".toByteArray())),
                "acceptedAtMs" to JsonPrimitive(f.now.toString()), "acceptedAtMs" to JsonPrimitive(0),
                "acceptedAtMs" to JsonPrimitive(f.offer.permit.expiresAtMs)).map { JsonObject(original + it) }
        for (bad in variants) {
            response = reply(f, body = Canonical.encode(bad))
            failure(AuthFailure.INVALID_REPLY) { client.supportStatusResult(f.result, f.current, IdentityScope()) { _, _ -> } }
        }
        for (bad in listOf(reply(f, 204, ""), reply(f, body = "null"), reply(f, body = " ".repeat(1025)),
            reply(f, body = Policy.utf8(f.receiptReply().body) + "{}"))) {
            response = bad
            failure(AuthFailure.INVALID_REPLY) { client.supportStatusResult(f.result, f.current, IdentityScope()) { _, _ -> } }
        }
    }

    @Test fun ownerRevocationDuringSigningAndSessionOrTimeChangesBlockDispatch() {
        val f = SupportStatusTransportFixture()
        var live = true
        var sent = 0
        val wrapped = object : ProofKey {
            override val publicKey get() = f.key.publicKey
            override fun sign(input: ByteArray): ByteArray = f.key.sign(input).also { live = false }
        }
        val client = AuthProtocol(f.bootstrap, wrapped, IdentityExchange { _, _, _, _, _, _ -> sent++; f.offerReply() }, { f.boot }, { f.elapsed })
        failure(AuthFailure.CANCELLED) { client.supportStatusOffer(f.current, IdentityScope()) { _, _ -> if (!live) throw AuthException(AuthFailure.CANCELLED) } }
        assertEquals(0, sent)
        val ordinary = f.protocol(IdentityExchange { _, _, _, _, _, _ -> sent++; f.receiptReply() })
        failure(AuthFailure.INVALID_REPLY) { ordinary.supportStatusResult(f.result, f.current.copy(session = f.current.session.copy(generation = 8)), IdentityScope()) { _, _ -> } }
        f.elapsed += 120_000
        failure(AuthFailure.INVALID_REPLY) { ordinary.supportStatusResult(f.result, f.current, IdentityScope()) { _, _ -> } }
        f.elapsed += 180_000
        failure(AuthFailure.INVALID_REPLY) { ordinary.supportStatusResult(f.result, f.current, IdentityScope()) { _, _ -> } }
        assertEquals(0, sent)
        for (bad in listOf(SupportStatusSnapshot(0, "off", 0, true, false, "none"),
            SupportStatusSnapshot(1, "off", 0, false, false, "none"), SupportStatusSnapshot(1, "online", 0, true, false, "none"),
            SupportStatusSnapshot(1, "recovering", 0, true, true, "none"), SupportStatusSnapshot(1, "unknown", 1, false, true, "none"),
            SupportStatusSnapshot(1, "unknown", -1, false, false, "none"), SupportStatusSnapshot(1, "unknown", 0, false, false, "endpoint")))
            assertThrows(IllegalArgumentException::class.java) { SupportStatusResult.capture(f.offer, bad, TimeWindow(f.now, f.now + 1000)) }
    }
}
