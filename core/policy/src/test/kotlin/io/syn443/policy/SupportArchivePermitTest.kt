package io.syn443.policy

import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64

/** Draft public model vectors plus real ephemeral ES256 signatures, with no account or VPN. */
class SupportArchivePermitTest {
    private val vectors = Json.parseToJsonElement(checkNotNull(javaClass.getResourceAsStream("/support-archive-authorization-vectors.json"))
        .use { it.readBytes().toString(Charsets.UTF_8) }).jsonObject
    private val documents = vectors.getValue("documents").jsonObject
    private val command = documents.getValue("command").jsonObject
    private val permit = documents.getValue("permit").jsonObject
    private val now = 1_800_000_003_000L
    private val device = command.getValue("targetDevice").jsonPrimitive.content
    private val thumb = command.getValue("keyThumbprint").jsonPrimitive.content
    private val key = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    private val roots = mapOf("test-root" to Base64.getEncoder().encodeToString(key.public.encoded))
    private val header = buildJsonObject { put("alg", "ES256"); put("kid", "test-root"); put("typ", "syn443-support-archive+jws") }
    private fun encode(raw: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(raw)
    private fun hash(raw: String) = encode(MessageDigest.getInstance("SHA-256").digest(raw.toByteArray(Charsets.UTF_8)))
    private fun changed(document: JsonObject, field: String, value: JsonElement) = JsonObject(document + (field to value))
    private fun sign(claims: JsonObject = permit, protected: JsonObject = header) = signText(Canonical.encode(claims), Canonical.encode(protected))
    private fun signText(claims: String, protected: String = Canonical.encode(header)): String {
        val input = encode(protected.toByteArray(Charsets.UTF_8)) + "." + encode(claims.toByteArray(Charsets.UTF_8))
        return input + "." + encode(Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initSign(key.private); update(input.toByteArray(Charsets.US_ASCII)); sign()
        })
    }
    private fun rebound(original: JsonObject) = JsonObject(permit.toMutableMap().apply {
        for (name in command.keys - setOf("action", "expiresAtMs")) {
            original[name]?.let { put(name, it) } ?: remove(name)
        }
        put("requestHash", JsonPrimitive(hash(Canonical.encode(original))))
    })
    private fun verify(raw: String = sign(), original: String = Canonical.encode(command),
                       lower: Long = now, upper: Long = now, currentDevice: String = device, currentKey: String = thumb) =
        VerifiedSupportArchivePermit.verify(raw, original, roots, currentDevice, currentKey, lower, upper)
    private fun invalid(block: () -> Unit) {
        assertEquals("support_archive_permit_invalid", assertThrows(IllegalArgumentException::class.java) { block() }.message)
    }

    @Test fun sharedArchiveVectorBindsOriginalPurposeSubjectAndCanonicalHashes() {
        val raw = sign()
        val accepted = verify(raw)
        assertEquals(vectors.getValue("hashes").jsonObject.getValue("command").jsonPrimitive.content, accepted.requestHash)
        assertEquals(hash(raw), accepted.permitHash)
        assertEquals(command.getValue("commandId").jsonPrimitive.content, accepted.commandId)
        assertTrue(accepted.matchesSession(device, thumb))
        assertFalse(accepted.matchesSession("another-device", thumb))
        assertFalse(accepted.matchesSession(device, encode(ByteArray(32) { 7 })))
        assertEquals("VerifiedSupportArchivePermit([redacted])", accepted.toString())
        val reordered = " " + JsonObject(command.entries.reversed().associate { it.key to it.value }) + "\n"
        assertEquals(accepted.requestHash, verify(raw, reordered).requestHash)
        assertEquals(vectors.getValue("hashes").jsonObject.getValue("confirmation").jsonPrimitive.content,
            hash(Canonical.encode(documents.getValue("confirmation"))))
    }

    @Test fun statusReconnectApprovalAndUntrustedSignaturesCannotBecomeArchiveRequests() {
        for (type in listOf("syn443-support-status+jws", "syn443-support-reconnect+jws", "syn443-support-archive-approval+jws", "syn443-policy+jws"))
            invalid { verify(sign(protected = changed(header, "typ", JsonPrimitive(type)))) }
        for ((field, value) in listOf("alg" to "HS256", "kid" to "unknown-root"))
            invalid { verify(sign(protected = changed(header, field, JsonPrimitive(value)))) }
        invalid { verify(sign(protected = changed(header, "jwk", JsonObject(emptyMap())))) }
        for ((field, value) in listOf("audience" to "syn443-support-status", "scope" to "runtime.status.v1"))
            invalid { verify(sign(changed(permit, field, JsonPrimitive(value)))) }
        invalid { VerifiedSupportArchivePermit.verify(sign(), Canonical.encode(command), emptyMap(), device, thumb, now, now) }
        val other = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        invalid { VerifiedSupportArchivePermit.verify(sign(), Canonical.encode(command),
            mapOf("test-root" to Base64.getEncoder().encodeToString(other.public.encoded)), device, thumb, now, now) }
        val parts = sign().split('.')
        val signature = Base64.getUrlDecoder().decode(parts[2]).apply { this[0] = (this[0].toInt() xor 1).toByte() }
        invalid { verify(parts[0]+"."+parts[1]+"."+encode(signature)) }
        invalid { verify(sign()+"x".repeat(2048)) }
        invalid { verify(Canonical.encode(permit)) }
        invalid { verify(signText(" "+Canonical.encode(permit))) }
        invalid { verify(signText(Canonical.encode(permit), " "+Canonical.encode(header))) }
    }

    @Test fun closedArchiveDocumentsRejectUnknownNullDuplicateAndNumericSubstitutions() {
        for (field in command.keys) {
            val missing = JsonObject(command-field)
            invalid { verify(sign(rebound(missing)), Canonical.encode(missing)) }
            val nulled = changed(command, field, JsonNull)
            invalid { verify(sign(rebound(nulled)), Canonical.encode(nulled)) }
        }
        for (field in permit.keys) {
            invalid { verify(sign(JsonObject(permit-field))) }
            invalid { verify(sign(changed(permit, field, JsonNull))) }
        }
        for (field in listOf("text", "parameters", "endpoint", "desiredOn", "Action")) {
            val extra = changed(command, field, JsonPrimitive("untrusted"))
            invalid { verify(sign(rebound(extra)), Canonical.encode(extra)) }
            invalid { verify(sign(changed(permit, field, JsonPrimitive("untrusted")))) }
        }
        val compact = Canonical.encode(command)
        val atLimit = compact + " ".repeat(1024-compact.toByteArray(Charsets.UTF_8).size)
        verify(original = atLimit)
        invalid { verify(original = atLimit+" ") }
        for (raw in listOf(compact+"{}", compact.replaceFirst("\"securityEpoch\":12", "\"securityEpoch\":12e0"),
            compact.replaceFirst("\"securityEpoch\":12", "\"securityEpoch\":12.0"),
            compact.replaceFirst("\"schemaVersion\":1", "\"schemaVersion\":1,\"schemaVersion\":1")))
            invalid { verify(original = raw) }
        invalid { verify(signText(Canonical.encode(permit).replaceFirst("\"schemaVersion\":1", "\"schemaVersion\":1,\"schemaVersion\":1"))) }
        invalid { verify(sign(changed(permit, "text", JsonPrimitive("x".repeat(1024))))) }
    }

    @Test fun archiveRequiresPositiveAuthorityWholeSecondTtlAndCanonicalIdentifiers() {
        val requested = command.getValue("requestedAtMs").jsonPrimitive.long
        for (ttl in listOf(60_000L, 900_000L)) {
            val original = changed(command, "expiresAtMs", JsonPrimitive(requested+ttl))
            verify(sign(changed(rebound(original), "expiresAtMs", JsonPrimitive(requested+ttl))), Canonical.encode(original))
        }
        for (ttl in listOf(59_999L, 900_001L, 300_001L, -1L)) {
            val original = changed(command, "expiresAtMs", JsonPrimitive(requested+ttl))
            invalid { verify(sign(rebound(original)), Canonical.encode(original)) }
        }
        for (field in listOf("securityEpoch", "revocationFloor")) for (value in listOf(0L, -1L)) {
            val original = changed(command, field, JsonPrimitive(value))
            invalid { verify(sign(rebound(original)), Canonical.encode(original)) }
        }
        for (field in listOf("securityEpoch", "revocationFloor")) {
            val compact = Canonical.encode(command)
            invalid { verify(original = compact.replaceFirst("\"$field\":"+command.getValue(field), "\"$field\":9007199254740992")) }
        }
        for (field in listOf("schemaVersion", "securityEpoch", "revocationFloor", "requestedAtMs", "expiresAtMs")) {
            val original = changed(command, field, JsonPrimitive(command.getValue(field).jsonPrimitive.content))
            invalid { verify(sign(rebound(original)), Canonical.encode(original)) }
        }
        for (field in listOf("commandId", "keyThumbprint", "authorizationBinding")) {
            val original = changed(command, field, JsonPrimitive("A".repeat(42)+"B"))
            invalid { verify(sign(rebound(original)), Canonical.encode(original)) }
        }
        for (size in listOf(8, 64)) {
            val original = changed(command, "targetDevice", JsonPrimitive("d".repeat(size)))
            verify(sign(rebound(original)), Canonical.encode(original), currentDevice = "d".repeat(size))
        }
        for (bad in listOf("short", "d".repeat(65), "device/invalid", "устройство")) {
            val original = changed(command, "targetDevice", JsonPrimitive(bad))
            invalid { verify(sign(rebound(original)), Canonical.encode(original), currentDevice = bad) }
        }
    }

    @Test fun exactCommandAndWholeTrustedIntervalCannotBeBorrowedOrExtended() {
        invalid { verify(currentDevice = "another-device") }
        invalid { verify(currentKey = encode(ByteArray(32) { 8 })) }
        for (field in command.keys-setOf("action", "schemaVersion", "expiresAtMs")) {
            val value = permit.getValue(field)
            val different = if (value.jsonPrimitive.isString) JsonPrimitive("different") else JsonPrimitive(value.jsonPrimitive.long+1)
            invalid { verify(sign(changed(permit, field, different))) }
        }
        invalid { verify(sign(changed(permit, "requestHash", JsonPrimitive(encode(ByteArray(32) { 9 }))))) }
        invalid { verify(sign(changed(permit, "issuedAtMs", JsonPrimitive(command.getValue("requestedAtMs").jsonPrimitive.long-1)))) }
        invalid { verify(sign(changed(permit, "expiresAtMs", JsonPrimitive(command.getValue("expiresAtMs").jsonPrimitive.long+1)))) }
        val accepted = verify()
        assertTrue(accepted.current(accepted.issuedAtMs, accepted.issuedAtMs))
        assertTrue(accepted.current(accepted.expiresAtMs-1, accepted.expiresAtMs-1))
        assertTrue(accepted.current(now, now+50_000))
        for ((lower, upper) in listOf(0L to now, now to now-1, accepted.issuedAtMs-1 to now,
            now to accepted.expiresAtMs, now to now+50_001, now to Long.MAX_VALUE)) {
            assertFalse(accepted.current(lower, upper))
            invalid { verify(lower = lower, upper = upper) }
        }
        val rotated = JsonObject(command+mapOf("authorizationBinding" to JsonPrimitive(encode(ByteArray(32) { 9 })),
            "securityEpoch" to JsonPrimitive(13), "revocationFloor" to JsonPrimitive(7)))
        assertNotEquals(accepted.requestHash, verify(sign(rebound(rotated)), Canonical.encode(rotated)).requestHash)
    }
}
