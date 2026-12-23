package io.syn443.policy

import io.syn443.policy.VerifiedSupportArchivePermit.Authority
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64

/** Public authorization vectors and ephemeral POLICY signatures. No archive is collected or sent. */
class SupportArchivePermitTest {
    private val vectors = Json.parseToJsonElement(checkNotNull(
        javaClass.getResourceAsStream("/support-archive-authorization-vectors.json")
    ).use { it.readBytes().toString(Charsets.UTF_8) }).jsonObject
    private val documents = vectors.getValue("documents").jsonObject
    private val command = documents.getValue("command").jsonObject
    private val permit = documents.getValue("permit").jsonObject
    private val requested = 1_800_000_000_000L
    private val issued = requested + 2_000
    private val expiry = requested + 58_000
    private val authority = Authority("syntheticArchive01", "A".repeat(43),
        command.getValue("authorizationBinding").jsonPrimitive.content, 12, 6, requested + 60_000)
    private fun keyPair(curve: String = "secp256r1") = KeyPairGenerator.getInstance("EC").apply {
        initialize(ECGenParameterSpec(curve))
    }.generateKeyPair()
    private val key = keyPair()
    private val roots = mapOf("test-root" to Base64.getEncoder().encodeToString(key.public.encoded))
    private val header = buildJsonObject {
        put("alg", "ES256"); put("kid", "test-root"); put("typ", "syn443-support-archive+jws")
    }
    private fun encode(bytes: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    private fun hash(raw: String) = encode(MessageDigest.getInstance("SHA-256").digest(raw.toByteArray()))
    private fun changed(doc: JsonObject, field: String, value: JsonElement) = JsonObject(doc + (field to value))
    private fun sign(payload: String = Canonical.encode(permit), protected: String = Canonical.encode(header)): String {
        val input = encode(protected.toByteArray()) + "." + encode(payload.toByteArray())
        return input + "." + encode(Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initSign(key.private); update(input.toByteArray(Charsets.US_ASCII)); sign()
        })
    }
    private fun offer(compact: String = sign(), original: JsonObject = command) =
        Canonical.encode(buildJsonObject { put("command", original); put("permit", compact) })

    // Re-sign the command hash and all repeated fields so a shape error cannot hide behind a bad signature.
    private fun rebound(original: JsonObject, claims: JsonObject = permit): String {
        val updated = JsonObject(claims.toMutableMap().apply {
            for (field in command.keys - setOf("action", "expiresAtMs")) {
                original[field]?.let { put(field, it) } ?: remove(field)
            }
            put("requestHash", JsonPrimitive(hash(Canonical.encode(original))))
        })
        return offer(sign(Canonical.encode(updated)), original)
    }
    private fun verify(raw: String = offer(), current: Authority = authority, lower: Long = issued,
                       upper: Long = lower, method: String = "POST", path: String = "/v1/device/support-archive/offer",
                       keys: Map<String, String> = roots) =
        VerifiedSupportArchivePermit.verifyOffer(raw, keys, current, lower, upper, method, path)

    private fun invalid(block: () -> Unit) {
        val error = assertThrows(IllegalArgumentException::class.java) { block() }
        assertEquals("support_archive_permit_invalid", error.message)
        assertNull(error.cause)
    }

    @Test fun archivePolicyVerifiesSharedVectorsAndRedactsAuthority() {
        val compact = sign()
        val verified = verify(offer(compact))
        assertEquals(command.getValue("commandId").jsonPrimitive.content, verified.commandId)
        assertEquals(vectors.getValue("hashes").jsonObject.getValue("command").jsonPrimitive.content, verified.requestHash)
        assertEquals(hash(compact), verified.permitHash)
        assertEquals(issued, verified.issuedAtMs)
        assertEquals(expiry, verified.expiresAtMs)
        assertEquals("VerifiedSupportArchivePermit([redacted])", verified.toString())
        assertEquals("SupportArchiveAuthority([redacted])", authority.toString())
        val examples = vectors.getValue("checks").jsonArray.map { it.jsonObject }
            .filter { it["kind"] == JsonPrimitive("permit") }
        assertTrue(examples.size >= 11)
        for (example in examples) {
            val body = offer(sign(example.getValue("wire").jsonPrimitive.content))
            val now = example.getValue("nowMs").jsonPrimitive.long
            if (example.getValue("valid").jsonPrimitive.boolean) assertEquals(verified.requestHash, verify(body, lower = now).requestHash)
            else invalid { verify(body, lower = now) }
        }
    }

    @Test fun archiveOfferRequiresExactPostRouteAndCanonicalEnvelope() {
        val raw = offer()
        val path = "/v1/device/support-archive/offer"
        assertEquals("/v1/device/support-archive/upload", VerifiedSupportArchivePermit.UPLOAD_PATH)
        for (other in listOf(VerifiedSupportArchivePermit.UPLOAD_PATH, "/v1/device/support-status/offer",
                "/v1/admin/support-archive/download", "$path/", "$path?next=1", "https://example.invalid$path")) {
            invalid { verify(raw, path = other) }
        }
        for (method in listOf("GET", "post", "POST ")) invalid { verify(raw, method = method) }
        for (other in listOf("", "{}", " $raw", raw + "\n", raw + raw, "a".repeat(4097),
                raw.replaceFirst("{", "{\"approval\":true,"), raw.replaceFirst("{", "{\"permit\":null,"),
                raw.replaceFirst("\"command\":{", "\"command\":{\"action\":false,"), offer("a".repeat(2049)))) {
            invalid { verify(other) }
        }
        for (field in listOf("url", "path", "requestedBy", "approval", "consent", "collection", "retention")) {
            invalid { verify(rebound(changed(command, field, JsonPrimitive("extra")))) }
            invalid { verify(offer(sign(Canonical.encode(changed(permit, field, JsonPrimitive("extra")))))) }
        }
    }

    @Test fun archivePermitRejectsWrongRootsSignaturesAndCrossPurpose() {
        val compact = sign()
        val foreign = Base64.getEncoder().encodeToString(keyPair().public.encoded)
        val wrongCurve = Base64.getEncoder().encodeToString(keyPair("secp384r1").public.encoded)
        verify(offer(compact), keys = roots + ("rotating" to foreign))
        for (keys in listOf(emptyMap(), mapOf("test-root" to foreign), mapOf("other" to foreign),
                roots + ("rotating" to wrongCurve), roots + ("rotating" to "bad"), roots + ("bad/id" to foreign))) {
            invalid { verify(offer(compact), keys = keys) }
        }
        invalid { verify(offer(compact.substringBeforeLast('.') + "." + encode(ByteArray(64)))) }
        invalid { verify(offer(sign(" " + Canonical.encode(permit)))) }
        invalid { verify(offer(sign(protected = Canonical.encode(header) + " "))) }
        for (type in listOf("syn443-support-archive-approval+jws", "syn443-support-status+jws", "syn443-support-reconnect+jws")) {
            invalid { verify(offer(sign(protected = Canonical.encode(changed(header, "typ", JsonPrimitive(type)))))) }
        }
        invalid { verify(offer(sign(protected = Canonical.encode(changed(header, "alg", JsonPrimitive("none")))))) }
        invalid { verify(rebound(changed(command, "action", JsonPrimitive("runtime.reconnect.suggest.v1")))) }
    }

    @Test fun archivePermitRequiresFreshExactDeviceAuthority() {
        val raw = offer()
        val verified = verify(raw)
        val other = encode(ByteArray(32) { 7 })
        assertTrue(verified.matchesAuthority(authority.copy(untilMs = expiry)))
        for (current in listOf(authority.copy(device = "other-device"), authority.copy(thumbprint = other),
                authority.copy(authorizationBinding = other), authority.copy(securityEpoch = 13),
                authority.copy(revocationFloor = 7), authority.copy(untilMs = expiry - 1), authority.copy(untilMs = Long.MAX_VALUE))) {
            assertFalse(verified.matchesAuthority(current))
            invalid { verify(raw, current) }
        }
        for (name in listOf("commandId", "keyThumbprint", "authorizationBinding")) {
            val bad = "A".repeat(42) + "B"
            val current = when (name) {
                "keyThumbprint" -> authority.copy(thumbprint = bad)
                "authorizationBinding" -> authority.copy(authorizationBinding = bad)
                else -> authority
            }
            invalid { verify(rebound(changed(command, name, JsonPrimitive(bad))), current) }
        }
        for (device in listOf("short", "d".repeat(65), "device/path")) {
            invalid { verify(rebound(changed(command, "targetDevice", JsonPrimitive(device))), authority.copy(device = device)) }
        }
        for (field in listOf("securityEpoch", "revocationFloor")) {
            val current = if (field == "securityEpoch") authority.copy(securityEpoch = 0) else authority.copy(revocationFloor = 0)
            invalid { verify(rebound(changed(command, field, JsonPrimitive(0))), current) }
            invalid { verify(rebound(changed(command, field, JsonPrimitive(command.getValue(field).jsonPrimitive.content)))) }
        }
    }

    @Test fun archivePermitEnforcesOriginalCommandAndConservativeDeadline() {
        val raw = offer()
        val verified = verify(raw)
        for ((lower, upper) in listOf(issued to issued + 50_000, expiry - 1 to expiry - 1)) {
            assertTrue(verified.current(lower, upper))
            verify(raw, lower = lower, upper = upper)
        }
        for ((lower, upper) in listOf(issued - 1 to issued, issued to issued - 1, issued to issued + 50_001,
                expiry - 1 to expiry, Long.MIN_VALUE to Long.MAX_VALUE)) {
            assertFalse(verified.current(lower, upper))
            invalid { verify(raw, lower = lower, upper = upper) }
        }
        for (ttl in listOf(59_000, 60_001, 901_000)) {
            invalid { verify(rebound(changed(command, "expiresAtMs", JsonPrimitive(requested + ttl)))) }
        }
        val longer = changed(command, "expiresAtMs", JsonPrimitive(requested + 900_000))
        invalid { verify(offer(original = longer)) }
        verify(rebound(longer))
        invalid { verify(rebound(command, changed(permit, "issuedAtMs", JsonPrimitive(requested - 1)))) }
        invalid { verify(rebound(command, changed(permit, "expiresAtMs", JsonPrimitive(issued)))) }
        invalid { verify(rebound(command, changed(permit, "expiresAtMs", JsonPrimitive(requested + 60_001))),
            authority.copy(untilMs = requested + 900_000)) }
    }
}
