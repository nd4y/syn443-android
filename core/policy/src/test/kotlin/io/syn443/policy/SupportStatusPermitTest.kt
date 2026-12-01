package io.syn443.policy

import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64

/** Shared public data vectors plus real synthetic signatures; no account, policy or transport. */
class SupportStatusPermitTest {
    // The corpus includes fractional and out-of-range values for mutation tests.
    private val vectors = Json.parseToJsonElement(checkNotNull(javaClass.getResourceAsStream("/support-status-vectors.json"))
        .use { it.readBytes().toString(Charsets.UTF_8) }).jsonObject
    private val documents = vectors.getValue("documents").jsonObject
    private val command = documents.getValue("command").jsonObject
    private val permit = documents.getValue("permit").jsonObject
    private val now = vectors.getValue("nowMs").jsonPrimitive.long
    private val device = command.getValue("targetDevice").jsonPrimitive.content
    private val thumbprint = command.getValue("keyThumbprint").jsonPrimitive.content
    private val key = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    private val roots = mapOf("test-root" to Base64.getEncoder().encodeToString(key.public.encoded))
    private val header = buildJsonObject { put("alg", "ES256"); put("kid", "test-root"); put("typ", "syn443-support-status+jws") }
    private fun enc(bytes: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    private fun hash(raw: String) = enc(MessageDigest.getInstance("SHA-256").digest(raw.toByteArray(Charsets.UTF_8)))
    private fun sign(claims: JsonObject = permit, protected: JsonObject = header): String =
        signText(Canonical.encode(claims), Canonical.encode(protected))
    private fun signText(claims: String, protected: String = Canonical.encode(header)): String {
        val input = enc(protected.toByteArray(Charsets.UTF_8)) + "." + enc(claims.toByteArray(Charsets.UTF_8))
        return input + "." + enc(Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initSign(key.private); update(input.toByteArray(Charsets.US_ASCII)); sign()
        })
    }
    private fun verify(raw: String = sign(), original: JsonObject = command, lower: Long = now, upper: Long = now,
                       currentDevice: String = device, currentKey: String = thumbprint) =
        VerifiedSupportStatusPermit.verify(raw, Canonical.encode(original), roots, currentDevice, currentKey, lower, upper)
    private fun invalid(block: () -> Unit) {
        val failure = assertThrows(IllegalArgumentException::class.java) { block() }
        assertEquals("support_status_permit_invalid", failure.message)
    }
    private fun changed(document: JsonObject, name: String, value: JsonElement) = JsonObject(document + (name to value))
    private fun rebound(original: JsonObject): JsonObject = JsonObject(permit.toMutableMap().apply {
        for (name in command.keys - setOf("action", "expiresAtMs")) {
            original[name]?.let { put(name, it) } ?: remove(name)
        }
        put("requestHash", JsonPrimitive(hash(Canonical.encode(original))))
    })
    private fun patch(document: JsonObject, operations: JsonArray): JsonObject = JsonObject(document.toMutableMap().apply {
        for (entry in operations) {
            val operation = entry.jsonObject
            val name = operation.getValue("path").jsonPrimitive.content.removePrefix("/")
            require(name.isNotEmpty() && '/' !in name && '~' !in name)
            when (operation.getValue("op").jsonPrimitive.content) {
                "replace" -> { require(containsKey(name)); put(name, operation.getValue("value")) }
                "add" -> put(name, operation.getValue("value"))
                "remove" -> { require(containsKey(name)); remove(name) }
                else -> error("unsupported_public_vector_patch")
            }
        }
    })

    @Test fun sharedPermitVectorsBindTheOriginalCommandAndCurrentSessionWithoutVpnPolicy() {
        val cases = vectors.getValue("cases").jsonArray.map { it.jsonObject }
            .filter { it.getValue("document").jsonPrimitive.content == "permit" }
        assertEquals(setOf("valid-permit", "diagnostic-permit-substitution", "diagnostic-scope-substitution",
            "permit-mismatched-commandId", "permit-mismatched-requestHash", "permit-mismatched-targetDevice",
            "permit-mismatched-keyThumbprint", "permit-mismatched-authorizationBinding", "permit-mismatched-securityEpoch",
            "permit-mismatched-revocationFloor", "permit-mismatched-requestedAtMs", "permit-issued-in-future",
            "permit-expired", "permit-extending-command"), cases.map { it.getValue("name").jsonPrimitive.content }.toSet())
        assertEquals(14, cases.size)
        for (case in cases) {
            val claims = patch(permit, case.getValue("patch").jsonArray)
            val result = runCatching { verify(sign(claims)) }
            assertEquals(case.getValue("name").jsonPrimitive.content, case.getValue("modelValid").jsonPrimitive.boolean, result.isSuccess)
        }
        val raw = sign()
        val accepted = verify(raw)
        val reordered = " " + JsonObject(command.entries.reversed().associate { it.key to it.value }).toString() + "\n"
        assertEquals(accepted.requestHash, VerifiedSupportStatusPermit.verify(raw, reordered, roots, device, thumbprint, now, now).requestHash)
        assertEquals(vectors.getValue("hashes").jsonObject.getValue("command").jsonPrimitive.content, accepted.requestHash)
        assertEquals(hash(raw), accepted.permitHash)
        assertEquals(command.getValue("commandId").jsonPrimitive.content, accepted.commandId)
        assertTrue(accepted.matchesSession(device, thumbprint))
        assertFalse(accepted.matchesSession("another-device", thumbprint))
        assertFalse(accepted.matchesSession(device, enc(ByteArray(32) { 9 })))
        assertEquals("VerifiedSupportStatusPermit([redacted])", accepted.toString())
        val result = documents.getValue("result")
        assertEquals(vectors.getValue("hashes").jsonObject.getValue("result").jsonPrimitive.content, hash(Canonical.encode(result)))
    }

    @Test fun signatureTypeRootAndCanonicalSubstitutionCannotBecomeAStatusPermit() {
        invalid { verify(sign(protected = changed(header, "alg", JsonPrimitive("HS256")))) }
        for (type in listOf("syn443-policy+jws", "syn443-diagnostic-window+jws", "syn443-support-status-approval+jws"))
            invalid { verify(sign(protected = changed(header, "typ", JsonPrimitive(type)))) }
        invalid { verify(sign(protected = changed(header, "kid", JsonPrimitive("unknown-root")))) }
        invalid { verify(sign(protected = changed(header, "jwk", JsonObject(emptyMap())))) }
        val raw = sign()
        invalid { VerifiedSupportStatusPermit.verify(raw, Canonical.encode(command), emptyMap(), device, thumbprint, now, now) }
        val other = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        invalid { VerifiedSupportStatusPermit.verify(raw, Canonical.encode(command),
            mapOf("test-root" to Base64.getEncoder().encodeToString(other.public.encoded)), device, thumbprint, now, now) }
        val parts = raw.split('.')
        val tampered = Base64.getUrlDecoder().decode(parts[2]).apply { this[0] = (this[0].toInt() xor 1).toByte() }
        invalid { verify(parts[0] + "." + parts[1] + "." + enc(tampered)) }
        invalid { verify(raw + "x".repeat(2048)) }
        invalid { verify(Canonical.encode(permit)) }
        invalid { verify(signText(" " + Canonical.encode(permit))) }
        invalid { verify(signText(Canonical.encode(permit), " " + Canonical.encode(header))) }
        invalid { verify(signText(Canonical.encode(permit).replaceFirst("\"schemaVersion\":1", "\"schemaVersion\":1,\"schemaVersion\":1"))) }
    }

    @Test fun closedOriginalCommandAndPermitRejectMissingNullUnknownAndUnboundedData() {
        for (field in command.keys) {
            val missing = JsonObject(command - field)
            invalid { verify(sign(rebound(missing)), missing) }
            val nulled = changed(command, field, JsonNull)
            invalid { verify(sign(rebound(nulled)), nulled) }
        }
        val extra = changed(command, "parameters", JsonObject(emptyMap()))
        invalid { verify(sign(rebound(extra)), extra) }
        for (field in permit.keys) {
            invalid { verify(sign(JsonObject(permit - field))) }
            invalid { verify(sign(changed(permit, field, JsonNull))) }
        }
        invalid { verify(sign(changed(permit, "extra", JsonPrimitive("x")))) }
        invalid { verify(sign(changed(permit, "extra", JsonPrimitive("x".repeat(700))))) }
        val compact = Canonical.encode(command)
        val atLimit = compact + " ".repeat(1024 - compact.toByteArray(Charsets.UTF_8).size)
        VerifiedSupportStatusPermit.verify(sign(), atLimit, roots, device, thumbprint, now, now)
        invalid { VerifiedSupportStatusPermit.verify(sign(), atLimit + " ", roots, device, thumbprint, now, now) }
        for (raw in listOf(compact + "{}", compact.replaceFirst("\"securityEpoch\":0", "\"securityEpoch\":0e0"),
            compact.replaceFirst("\"securityEpoch\":0", "\"securityEpoch\":0.0"),
            compact.replaceFirst("\"securityEpoch\":0", "\"securityEpoch\":9007199254740992"),
            compact.replaceFirst("\"schemaVersion\":1", "\"schemaVersion\":1,\"schemaVersion\":1")))
            invalid { VerifiedSupportStatusPermit.verify(sign(), raw, roots, device, thumbprint, now, now) }
    }

    @Test fun originalCommandIdentifiersAndWholeSecondTtlRespectSharedBoundaries() {
        for (ttl in listOf(60_000L, 900_000L)) {
            val original = changed(command, "expiresAtMs", JsonPrimitive(1_000_000L + ttl))
            val claims = changed(rebound(original), "expiresAtMs", JsonPrimitive(1_000_000L + ttl))
            verify(sign(claims), original)
        }
        for (ttl in listOf(59_999L, 900_001L, 300_001L, -1L)) {
            val original = changed(command, "expiresAtMs", JsonPrimitive(1_000_000L + ttl))
            invalid { verify(sign(rebound(original)), original) }
        }
        for (field in listOf("schemaVersion", "securityEpoch", "revocationFloor", "requestedAtMs", "expiresAtMs")) {
            val original = changed(command, field, JsonPrimitive(command.getValue(field).jsonPrimitive.content))
            invalid { verify(sign(rebound(original)), original) }
        }
        for (field in listOf("commandId", "keyThumbprint", "authorizationBinding")) {
            val original = changed(command, field, JsonPrimitive("A".repeat(42) + "B"))
            invalid { verify(sign(rebound(original)), original) }
        }
        for (length in listOf(8, 64)) {
            val original = changed(command, "targetDevice", JsonPrimitive("d".repeat(length)))
            verify(sign(rebound(original)), original, currentDevice = "d".repeat(length))
        }
        for (bad in listOf("d".repeat(7), "d".repeat(65), "device/invalid", "устройство")) {
            val original = changed(command, "targetDevice", JsonPrimitive(bad))
            invalid { verify(sign(rebound(original)), original, currentDevice = bad) }
        }
    }

    @Test fun currentSessionAndWholeTrustedTimeWindowCannotBeBorrowedOrExtended() {
        invalid { verify(currentDevice = "another-device") }
        invalid { verify(currentKey = enc(ByteArray(32) { 9 })) }
        val accepted = verify()
        assertTrue(accepted.current(accepted.issuedAtMs, accepted.issuedAtMs))
        assertTrue(accepted.current(accepted.expiresAtMs - 1, accepted.expiresAtMs - 1))
        assertTrue(accepted.current(now, now + 50_000))
        for ((lower, upper) in listOf(0L to now, now to now - 1, accepted.issuedAtMs - 1 to now,
            now to accepted.expiresAtMs, now to now + 50_001, now to Long.MAX_VALUE)) {
            assertFalse(accepted.current(lower, upper))
            invalid { verify(lower = lower, upper = upper) }
        }
        invalid { verify(sign(changed(permit, "issuedAtMs", JsonPrimitive(999_999)))) }
        invalid { verify(sign(changed(permit, "issuedAtMs", permit.getValue("expiresAtMs")))) }
    }

    @Test fun opaqueCommandBindingsMayRotateTogetherButNeverClaimCurrentAccountAuthority() {
        val original = JsonObject(command + mapOf("authorizationBinding" to JsonPrimitive(enc(ByteArray(32) { 9 })),
            "securityEpoch" to JsonPrimitive(7), "revocationFloor" to JsonPrimitive(4)))
        val accepted = verify(sign(rebound(original)), original)
        assertTrue(accepted.matchesSession(device, thumbprint))
        assertNotEquals(verify().requestHash, accepted.requestHash)
    }
}
