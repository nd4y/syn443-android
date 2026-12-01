package io.syn443.identity

import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Locale

class SupportArchiveTransportTest {
    private class Fixture {
        private val keys = SupportStatusTransportFixture()
        val key = keys.key
        val origin = keys.bootstrap.apiOrigin
        var elapsed = 1000L
        private val documents = Json.parseToJsonElement(checkNotNull(javaClass.getResourceAsStream(
            "/support-archive-authorization-vectors.json")).use { it.readBytes().toString(Charsets.UTF_8) })
            .jsonObject.getValue("documents").jsonObject
        private val command = JsonObject(documents.getValue("command").jsonObject +
            ("keyThumbprint" to JsonPrimitive(Identity.thumbprint(key.publicKey))))
        private val claims = JsonObject(documents.getValue("permit").jsonObject + mapOf(
            "keyThumbprint" to command.getValue("keyThumbprint"),
            "requestHash" to JsonPrimitive(Identity.hash(Canonical.encode(command).toByteArray(Charsets.UTF_8))),
        ))
        val now = claims.getValue("issuedAtMs").jsonPrimitive.long + 2000
        val current = keys.current.copy(session = keys.current.session.copy(
            deviceId = command.getValue("targetDevice").jsonPrimitive.content,
            accessUntilMs = now + 600_000, refreshUntilMs = now + 900_000),
            time = TrustedTime(2, elapsed, now, now + 1000))

        fun protocol(exchange: IdentityExchange, proofKey: ProofKey = key) =
            AuthProtocol(keys.bootstrap, proofKey, exchange, { 2 }, { elapsed })

        fun offerWire(type: String = "syn443-support-archive+jws") = buildJsonObject {
            put("command", command)
            put("permit", keys.sign(claims, buildJsonObject {
                put("alg", "ES256"); put("kid", "test-root"); put("typ", type)
            }))
        }

        fun reply(body: String, status: Int = 200, headers: Map<String, List<String>> = emptyMap()) = Reply(status,
            mapOf("content-type" to listOf("application/json"), "date" to listOf(
                DateTimeFormatter.ofPattern("EEE, dd MMM uuuu HH:mm:ss 'GMT'", Locale.US).withZone(ZoneOffset.UTC)
                    .format(Instant.ofEpochMilli(now + elapsed - 1000)))) + headers, body.toByteArray(Charsets.UTF_8))

        fun offer() = requireNotNull(protocol(IdentityExchange { _, _, _, _, _, _ ->
            reply(Canonical.encode(offerWire()))
        }).supportArchiveOffer(current, IdentityScope()) { _, _ -> })

        fun frame(offer: SupportArchiveOffer, size: Int = 22): SupportArchiveUploadWire {
            val permit = offer.permit
            val manifest = "{}".toByteArray(Charsets.US_ASCII)
            // This fixture exercises bytes and proofs. ZIP projection has separate interop tests.
            val zip = ByteArray(size) { it.toByte() }
            val confirmation = JsonObject(documents.getValue("confirmation").jsonObject + mapOf(
                "commandId" to JsonPrimitive(permit.commandId), "requestHash" to JsonPrimitive(permit.requestHash),
                "permitHash" to JsonPrimitive(permit.permitHash), "archiveBytes" to JsonPrimitive(size),
                "zipSha256" to JsonPrimitive(hex(zip)), "manifestSha256" to JsonPrimitive(hex(manifest)),
            ))
            return SupportArchiveUploadWire.prepare(Canonical.encode(confirmation).toByteArray(Charsets.UTF_8),
                manifest, zip, permit.issuedAtMs, permit.expiresAtMs)
        }

        fun receipt(offer: SupportArchiveOffer, hash: String) = Canonical.encode(buildJsonObject {
            put("schemaVersion", 1); put("action", "diagnostic.archive.upload.v1"); put("state", "stored")
            put("commandId", offer.permit.commandId); put("requestHash", offer.permit.requestHash)
            put("uploadHash", hash); put("acceptedAtMs", now)
        })

        fun proof(headers: Map<String, String>, method: String, url: String, body: ByteArray): JsonObject {
            assertEquals("DPoP " + current.session.accessToken, headers["Authorization"])
            val parts = headers.getValue("DPoP").split('.')
            return Identity.objectJSON(Policy.utf8(Policy.decode64(parts[1]))).also {
                assertEquals(JsonPrimitive(method), it["htm"])
                assertEquals(JsonPrimitive(url), it["htu"])
                assertEquals(JsonPrimitive(Identity.hash(body)), it["req_hash"])
            }
        }

        private fun hex(raw: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(raw)
            .joinToString("") { "%02x".format(it.toInt() and 255) }
    }

    @Test fun archiveOfferUsesExactEmptyPostAndOnlyExposesCurrentPermit() {
        val f = Fixture()
        var requests = 0
        val protocol = f.protocol(IdentityExchange { method, url, headers, body, _, responseLimit ->
            requests++
            assertEquals(f.origin + SupportArchiveDelivery.OFFER_PATH, url)
            assertEquals(SupportArchiveDelivery.MAX_OFFER_BYTES, responseLimit)
            assertEquals("application/json", headers["Content-Type"])
            assertArrayEquals(byteArrayOf(123, 125), body)
            f.proof(headers, "POST", url, requireNotNull(body))
            assertEquals("POST", method)
            f.reply(Canonical.encode(f.offerWire()))
        })
        val offer = requireNotNull(protocol.supportArchiveOffer(f.current, IdentityScope()) { _, _ -> })
        assertTrue(offer.matches(f.current))
        assertEquals(1, requests)
        assertEquals("SupportArchiveOffer([redacted])", offer.toString())
    }

    @Test fun archiveNoOfferAndWrongPurposeNeverProduceReview() {
        val f = Fixture()
        var response = f.reply("", 204)
        val protocol = f.protocol(IdentityExchange { _, _, _, _, _, _ -> response })
        assertNull(protocol.supportArchiveOffer(f.current, IdentityScope()) { _, _ -> })
        val unexpectedApproval = JsonObject(f.offerWire() + ("approval" to JsonPrimitive("synthetic")))
        val invalid = listOf(
            f.reply("{}", 204), f.reply("null"), f.reply(" ".repeat(4097)),
            f.reply(Canonical.encode(f.offerWire("syn443-support-status+jws"))),
            f.reply(Canonical.encode(unexpectedApproval)),
            f.reply(Canonical.encode(f.offerWire()), 201),
        )
        for (wrong in invalid) {
            response = wrong
            assertEquals(AuthFailure.INVALID_REPLY, assertThrows(AuthException::class.java) {
                protocol.supportArchiveOffer(f.current, IdentityScope()) { _, _ -> }
            }.reason)
        }
    }

    @Test fun archiveUploadSignsTheFullFrameAcrossTheNonceRetryAndCorrelatesReceipt() {
        val f = Fixture()
        val offer = f.offer()
        f.frame(offer, 400_000).use { frame ->
            val expected = ByteArrayOutputStream().also { frame.writeTo(it) }.toByteArray()
            val proofs = mutableListOf<JsonObject>()
            val protocol = f.protocol(IdentityExchange { method, url, headers, body, _, responseLimit ->
                assertEquals(f.origin + SupportArchiveDelivery.UPLOAD_PATH, url)
                assertEquals(SupportArchiveUploadWire.MAX_RECEIPT_BYTES, responseLimit)
                assertEquals(SupportArchiveDelivery.UPLOAD_MEDIA_TYPE, headers["Content-Type"])
                assertArrayEquals(expected, body)
                proofs += f.proof(headers, method, url, requireNotNull(body))
                if (proofs.size == 1) f.reply("""{"code":"use_dpop_nonce"}""", 401,
                    mapOf("dpop-nonce" to listOf("synthetic-archive-next-nonce")))
                else f.reply(f.receipt(offer, frame.uploadHash))
            })
            val receipt = protocol.supportArchiveUpload(offer, frame, f.current, IdentityScope()) { _, _ -> }
            assertEquals(frame.uploadHash, receipt.uploadHash)
            assertEquals(f.now, receipt.acceptedAtMs)
            assertEquals(listOf(JsonPrimitive(f.current.session.nonce), JsonPrimitive("synthetic-archive-next-nonce")),
                proofs.map { it["nonce"] })
            assertNotEquals(proofs[0]["jti"], proofs[1]["jti"])
        }
    }

    @Test fun archiveSessionOwnerAndPermitCutoffFenceEveryDispatchAndReadback() {
        val f = Fixture()
        val offer = f.offer()
        f.frame(offer).use { frame ->
            var writes = 0
            var owner = true
            val fence: (Int, Long) -> Unit = { _, _ -> if (!owner) throw AuthException(AuthFailure.CANCELLED) }
            val noWire = f.protocol(IdentityExchange { _, _, _, _, _, _ -> writes++; error("unexpected write") })
            val moved = f.current.copy(session = f.current.session.copy(generation = f.current.session.generation + 1))
            assertThrows(AuthException::class.java) { noWire.supportArchiveUpload(offer, frame, moved, IdentityScope(), fence) }
            f.frame(f.offer()).use { other ->
                assertThrows(AuthException::class.java) { noWire.supportArchiveUpload(offer, other, f.current, IdentityScope(), fence) }
            }
            owner = false
            assertEquals(AuthFailure.CANCELLED, assertThrows(AuthException::class.java) {
                noWire.supportArchiveUpload(offer, frame, f.current, IdentityScope(), fence)
            }.reason)
            assertEquals(0, writes)
            owner = true
            val nonce = f.protocol(IdentityExchange { _, _, _, _, _, _ ->
                writes++; owner = false
                f.reply("""{"code":"use_dpop_nonce"}""", 401, mapOf("dpop-nonce" to listOf("synthetic-next-nonce")))
            })
            assertEquals(AuthFailure.CANCELLED, assertThrows(AuthException::class.java) {
                nonce.supportArchiveUpload(offer, frame, f.current, IdentityScope(), fence)
            }.reason)
            assertEquals(1, writes)
            owner = true
            val invalidReceipt = f.protocol(IdentityExchange { _, _, _, _, _, _ -> writes++; f.reply(f.receipt(offer,
                Identity.hash("foreign-fixture".toByteArray()))) })
            assertEquals(AuthFailure.INVALID_REPLY, assertThrows(AuthException::class.java) {
                invalidReceipt.supportArchiveUpload(offer, frame, f.current, IdentityScope(), fence)
            }.reason)
            val missingReceipt = f.protocol(IdentityExchange { _, _, _, _, _, _ -> writes++; f.reply("", 204) })
            assertEquals(AuthFailure.INVALID_REPLY, assertThrows(AuthException::class.java) {
                missingReceipt.supportArchiveUpload(offer, frame, f.current, IdentityScope(), fence)
            }.reason)
            f.elapsed += offer.permit.expiresAtMs - f.now
            assertThrows(AuthException::class.java) { noWire.supportArchiveUpload(offer, frame, f.current, IdentityScope(), fence) }
            assertEquals(3, writes)
        }
    }

    @Test fun archiveRequestLimitsAreReservedForExactDevicePaths() {
        val f = Fixture()
        val bytes = ByteArray(400_000)
        val limit = SupportArchiveUploadWire.MAX_UPLOAD_BYTES
        assertTrue(Identity.proof(f.key.publicKey, f.key::sign, "POST", f.origin + SupportArchiveDelivery.UPLOAD_PATH,
            f.now / 1000, body = bytes, maxBody = limit).isNotEmpty())
        for (path in listOf("/v1/device/policy", "/v1/device/support-archive/uplo%61d", SupportArchiveDelivery.UPLOAD_PATH+"?a=1")) {
            assertThrows(IllegalArgumentException::class.java) {
                Identity.proof(f.key.publicKey, f.key::sign, "POST", f.origin + path, f.now / 1000,
                    body = bytes, maxBody = limit)
            }
        }
        BoundedHttp().use { http ->
            val url = f.origin + SupportArchiveDelivery.UPLOAD_PATH
            val headers = mapOf("Content-Type" to SupportArchiveDelivery.UPLOAD_MEDIA_TYPE)
            assertThrows(IllegalArgumentException::class.java) {
                http.exchange("POST", url, headers, bytes,
                    maxBody = SupportArchiveUploadWire.MAX_RECEIPT_BYTES, maxRequestBody = limit)
            }
            val route = object : HttpRoute {
                override fun resolve(host: String): List<java.net.InetAddress> = error("fixture must not resolve")
                override fun bind(socket: java.net.Socket) { error("fixture must not bind") }
                override fun check() { error("fixture must not open a socket") }
            }
            for (forbidden in listOf("Origin" to "https://fixture.example.invalid", "Content-Encoding" to "gzip")) {
                assertThrows(IllegalArgumentException::class.java) {
                    http.exchange("POST", url, headers + forbidden, bytes, route = route,
                        maxBody = SupportArchiveUploadWire.MAX_RECEIPT_BYTES, maxRequestBody = limit)
                }
            }
            val cancelled = BoundedHttp.Scope().apply { cancel() }
            assertThrows(DeliveryException::class.java) {
                http.exchange("POST", url, headers, bytes, scope = cancelled, route = route,
                    maxBody = SupportArchiveUploadWire.MAX_RECEIPT_BYTES, maxRequestBody = limit)
            }
        }
    }
}
