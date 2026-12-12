package io.syn443.policy

import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64

/** Synthetic shared documents and per-test, in-memory ES256 roots only. */
class LocalTrialPermitTest {
    private val vectors = Json.parseToJsonElement(
        checkNotNull(javaClass.getResourceAsStream("/local-trial-vectors.json")).use { it.readBytes().toString(Charsets.UTF_8) }
    ).jsonObject
    private val documents = vectors.getValue("documents").jsonObject
    private val trial = documents.getValue("trial").jsonObject
    private val permit = documents.getValue("permit").jsonObject
    private val window = vectors.getValue("window").jsonObject
    private val lower = window.ms("lowerMs")
    private val upper = window.ms("upperMs")
    private val created = trial.ms("createdAtMs")
    private val binding = evidence(trial)
    private fun generate(curve: String) = KeyPairGenerator.getInstance("EC").apply {
        initialize(ECGenParameterSpec(curve))
    }.generateKeyPair()
    private val key = generate("secp256r1")
    private val encodedRoot = Base64.getEncoder().encodeToString(key.public.encoded)
    private val roots = mapOf("test-policy" to encodedRoot)
    private val header = buildJsonObject {
        put("alg", "ES256")
        put("kid", "test-policy")
        put("typ", "syn443-local-trial+jws")
    }

    private fun JsonObject.str(name: String) = getValue(name).jsonPrimitive.content
    private fun JsonObject.ms(name: String) = getValue(name).jsonPrimitive.long
    private fun JsonObject.with(name: String, value: JsonElement) = JsonObject(this + (name to value))
    private fun evidence(t: JsonObject) = LocalTrialBinding(
        t.str("trialId"), t.str("targetDevice"), t.str("keyThumbprint"), t.str("serviceAuthority"),
        t.str("authorizationBinding"), t.ms("securityEpoch"), t.ms("revocationFloor"),
        t.ms("baselinePolicyRevision"), t.str("baselineEnvelopeHash"), t.str("baselineContentHash"),
        t.str("candidateContentHash"), t.str("proposalHash"),
        created - 1000, created + 300_000, created - 1000, created + 300_000, created + 300_000,
    )

    private fun encode(raw: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(raw)
    private fun hash(raw: String) = encode(MessageDigest.getInstance("SHA-256").digest(raw.toByteArray(Charsets.UTF_8)))
    private fun rebound(t: JsonObject) =
        permit.with("trial", t).with("trialHash", JsonPrimitive(hash(Canonical.encode(t))))
    private fun sign(claims: JsonObject = permit, protected: JsonObject = header) =
        signText(Canonical.encode(claims), Canonical.encode(protected))
    private fun signText(body: String, protected: String = Canonical.encode(header)): String {
        val input = encode(protected.toByteArray(Charsets.UTF_8)) + "." + encode(body.toByteArray(Charsets.UTF_8))
        return input + "." + encode(Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initSign(key.private)
            update(input.toByteArray(Charsets.US_ASCII))
            sign()
        })
    }

    private fun verify(raw: String = sign(), expected: String = Canonical.encode(trial),
                       keys: Map<String, String> = roots, current: LocalTrialBinding = binding,
                       low: Long = lower, high: Long = upper) =
        VerifiedLocalTrialPermit.verify(raw, expected, keys, current, low, high)

    private fun invalid(block: () -> Unit) {
        val error = assertThrows(IllegalArgumentException::class.java) { block() }
        assertEquals("local_trial_permit_invalid", error.message)
        assertNull(error.cause)
    }

    private fun patched(original: JsonObject, patches: JsonArray): JsonObject {
        var result = original
        for (entry in patches) {
            val patch = entry.jsonObject
            val path = patch.str("path").removePrefix("/").split('/')
            check(path.size == 1 || path.size == 2 && path.first() == "trial")
            val target = if (path.size == 1) result else result.getValue("trial").jsonObject
            val name = path.last()
            val changed = when (patch.str("op")) {
                "remove" -> JsonObject(target - name)
                "add", "replace" -> target.with(name, patch.getValue("value"))
                else -> error("unexpected synthetic patch")
            }
            result = if (path.size == 1) changed else result.with("trial", changed)
        }
        return result
    }

    @Test fun sharedTrialVectorsMatchClosedPolicyModel() {
        val cases = vectors.getValue("cases").jsonArray.map { it.jsonObject }
        assertEquals(36, cases.size)
        assertEquals(cases.size, cases.map { it.str("name") }.toSet().size)
        for (case in cases) {
            val name = case.str("document")
            val original = documents.getValue(name).jsonObject
            val changed = patched(original, case.getValue("patch").jsonArray)
            val reviewed = if (name == "trial") changed else trial
            val claims = if (name == "trial") rebound(changed) else changed
            val raw = sign(claims)
            val expected = Canonical.encode(reviewed)
            if (case.getValue("modelValid").jsonPrimitive.boolean) {
                val checked = verify(raw, expected, current = evidence(reviewed))
                assertEquals(case.str("name"), hash(expected), checked.trialHash)
                assertEquals(reviewed.ms("trialUntilMs"), checked.trialUntilMs)
                assertEquals(reviewed.ms("restoreUntilMs"), checked.restoreUntilMs)
            } else {
                invalid { verify(raw, expected) }
            }
        }
        val raw = sign()
        val checked = verify(raw, " " + JsonObject(trial.entries.reversed().associate { it.key to it.value }) + "\n")
        assertEquals(vectors.getValue("hashes").jsonObject.str("trial"), checked.trialHash)
        assertEquals(hash(raw), checked.permitHash)
        assertEquals(binding.trialId, checked.trialId)
        assertEquals(binding.baselineContentHash, checked.baselineContentHash)
        assertEquals(binding.baselineEnvelopeHash, checked.baselineEnvelopeHash)
        assertEquals(binding.baselinePolicyRevision, checked.baselinePolicyRevision)
        assertEquals(binding.candidateContentHash, checked.candidateContentHash)
        assertEquals("VerifiedLocalTrialPermit([redacted])", checked.toString())
        assertEquals("LocalTrialBinding([redacted])", binding.toString())
    }

    @Test fun signedTrialRequiresDistinctPurposeAndTrustedRoots() {
        val raw = sign()
        val eight = roots + (1..7).associate { "extra-$it" to encodedRoot }
        verify(raw, keys = eight)
        invalid { verify(raw, keys = emptyMap()) }
        invalid { verify(raw, keys = eight + ("ninth" to encodedRoot)) }
        val other = Base64.getEncoder().encodeToString(generate("secp256r1").public.encoded)
        invalid { verify(raw, keys = mapOf("test-policy" to other)) }
        val offCurve = key.public.encoded.apply { fill(0, size - 64, size) }
        for (extra in listOf("not base64", "", "A".repeat(4097), Base64.getEncoder().encodeToString(offCurve),
            Base64.getEncoder().encodeToString(generate("secp384r1").public.encoded))) {
            invalid { verify(raw, keys = roots + ("unused" to extra)) }
        }
        invalid { verify(raw, keys = roots + ("bad kid" to encodedRoot)) }
        for (type in listOf("syn443-policy+jws", "syn443-local-trial-approval+jws", "syn443-support-reconnect+jws")) {
            invalid { verify(sign(protected = header.with("typ", JsonPrimitive(type)))) }
        }
        for ((field, value) in listOf("alg" to "HS256", "kid" to "other")) {
            invalid { verify(sign(protected = header.with(field, JsonPrimitive(value)))) }
        }
        invalid { verify(sign(protected = header.with("jwk", JsonObject(emptyMap())))) }
        val parts = raw.split('.')
        val signature = Policy.decode64(parts[2]).apply { this[31] = (this[31].toInt() xor 1).toByte() }
        invalid { verify(parts[0] + "." + parts[1] + "." + encode(signature)) }
        invalid { verify(parts[0] + "." + parts[1] + "." + encode(ByteArray(64))) }
        invalid { verify(raw + "=") }
        invalid { verify(Canonical.encode(permit)) }
        assertThrows(IllegalArgumentException::class.java) { Policy.verify(raw, roots, binding.ownDevice, lower) }
    }

    @Test fun trialRejectsIncompleteOrNoncanonicalSignedDocuments() {
        for (name in trial.keys) {
            for (changed in listOf(JsonObject(trial - name), trial.with(name, JsonNull))) {
                invalid { verify(sign(rebound(changed)), Canonical.encode(changed)) }
            }
        }
        for (name in permit.keys) {
            invalid { verify(sign(JsonObject(permit - name))) }
            invalid { verify(sign(permit.with(name, JsonNull))) }
        }
        for (name in listOf("schemaVersion", "issuedAtMs")) {
            invalid { verify(sign(permit.with(name, JsonPrimitive(permit.str(name))))) }
        }
        val claims = Canonical.encode(permit)
        val original = Canonical.encode(trial)
        val duplicate = "\"schemaVersion\":1,\"schemaVersion\":1"
        invalid { verify(signText(" " + claims)) }
        invalid { verify(signText(claims, " " + Canonical.encode(header))) }
        invalid { verify(signText(claims.replaceFirst("\"schemaVersion\":1", duplicate))) }
        invalid { verify(signText(claims.replaceFirst("\"securityEpoch\":3", "\"securityEpoch\":3,\"securityEpoch\":3"))) }
        invalid { verify(expected = original.replaceFirst("\"schemaVersion\":1", duplicate)) }
        invalid { verify(expected = original.replaceFirst("\"securityEpoch\":3", "\"securityEpoch\":3.0")) }
        invalid { verify(expected = "") }
        verify(expected = original.padEnd(2048))
        invalid { verify(expected = original.padEnd(2049)) }
        invalid { verify(raw = "x".repeat(4097)) }
        val large = sign(permit.with("extra", JsonPrimitive("x".repeat(1100))))
        assertTrue(large.length < 4096)
        invalid { verify(large) }
    }

    @Test fun trialRequiresExactIndependentCurrentBinding() {
        val raw = sign()
        val result = verify(raw)
        val other = hash("other synthetic binding")
        val hex = Policy.hash("other synthetic bytes")
        val b = binding
        for (changed in listOf(
            b.copy(trialId = other), b.copy(ownDevice = "anotherDevice"), b.copy(keyThumbprint = other),
            b.copy(serviceAuthority = other), b.copy(authorizationBinding = other), b.copy(proposalHash = other),
            b.copy(securityEpoch = b.securityEpoch + 1), b.copy(revocationFloor = b.revocationFloor + 1),
            b.copy(baselinePolicyRevision = b.baselinePolicyRevision + 1), b.copy(baselineEnvelopeHash = other),
            b.copy(baselineContentHash = hex), b.copy(candidateContentHash = hex),
        )) {
            assertFalse(result.current(changed, lower, upper))
            invalid { verify(raw, current = changed) }
        }
        val changed = trial.with("trialUntilMs", JsonPrimitive(result.trialUntilMs - 1000))
        verify(sign(rebound(changed)), Canonical.encode(changed))
        invalid { verify(raw, Canonical.encode(changed)) }
        invalid { verify(sign(rebound(changed))) }
    }

    @Test fun trialEnforcesOriginalClockAndRestoreCeilings() {
        val raw = sign()
        val result = verify(raw)
        assertEquals(created, result.createdAtMs)
        assertEquals(permit.ms("issuedAtMs"), result.issuedAtMs)
        assertTrue(result.current(binding, result.issuedAtMs, result.trialUntilMs - 1))
        for ((lo, hi) in listOf(0L to upper, lower to (lower - 1), (result.issuedAtMs - 1) to upper,
            lower to result.trialUntilMs, result.trialUntilMs to result.trialUntilMs,
            lower to Long.MAX_VALUE, Long.MIN_VALUE to lower)) {
            assertFalse(result.current(binding, lo, hi))
            invalid { verify(raw, low = lo, high = hi) }
        }
        invalid { verify(sign(permit.with("issuedAtMs", JsonPrimitive(lower + 1)))) }
        verify(sign(permit.with("issuedAtMs", JsonPrimitive(created))), low = created, high = created)
        val until = result.trialUntilMs
        val restore = result.restoreUntilMs
        val exact = binding.copy(trialAuthorityNotBeforeMs = created, baselineNotBeforeMs = created,
            trialAuthorityUntilMs = until + 1, baselineOfflineUntilMs = restore + 1, baselineAuthorityUntilMs = restore + 1)
        verify(raw, current = exact)
        for (changed in listOf(
            exact.copy(trialAuthorityNotBeforeMs = 0), exact.copy(trialAuthorityNotBeforeMs = created + 1),
            exact.copy(baselineNotBeforeMs = 0), exact.copy(baselineNotBeforeMs = created + 1),
            exact.copy(trialAuthorityUntilMs = until), exact.copy(trialAuthorityUntilMs = TrustedTime.MAX + 1),
            exact.copy(baselineOfflineUntilMs = restore), exact.copy(baselineOfflineUntilMs = Long.MAX_VALUE),
            exact.copy(baselineAuthorityUntilMs = restore), exact.copy(baselineAuthorityUntilMs = TrustedTime.MAX + 1),
        )) {
            invalid { verify(raw, current = changed) }
        }
    }

    @Test fun trialRejectsInvalidSignedDomainEvenWithMatchingExpected() {
        fun checkTrial(t: JsonObject) = verify(sign(rebound(t)), Canonical.encode(t), current = evidence(t))
        for (length in listOf(8, 64)) checkTrial(trial.with("targetDevice", JsonPrimitive("d".repeat(length))))
        for (value in listOf("short", "d".repeat(65), "has spaces", "неверный")) {
            invalid { checkTrial(trial.with("targetDevice", JsonPrimitive(value))) }
        }
        for (name in listOf("trialId", "keyThumbprint", "serviceAuthority", "authorizationBinding", "proposalHash", "baselineEnvelopeHash")) {
            invalid { checkTrial(trial.with(name, JsonPrimitive("A".repeat(42) + "B"))) }
        }
        for (name in listOf("baselineContentHash", "candidateContentHash")) {
            invalid { checkTrial(trial.with(name, JsonPrimitive("A".repeat(64)))) }
        }
        for (name in listOf("securityEpoch", "revocationFloor", "baselinePolicyRevision", "trialUntilMs", "restoreUntilMs")) {
            invalid { checkTrial(trial.with(name, JsonPrimitive(trial.str(name)))) }
        }
        checkTrial(trial.with("securityEpoch", JsonPrimitive(0)).with("revocationFloor", JsonPrimitive(0)))
        checkTrial(trial.with("baselinePolicyRevision", JsonPrimitive(TrustedTime.MAX)))
        invalid { checkTrial(trial.with("securityEpoch", JsonPrimitive(TrustedTime.MAX + 1))) }
        invalid { checkTrial(trial.with("revocationFloor", JsonPrimitive(binding.baselinePolicyRevision + 1))) }
        invalid { checkTrial(trial.with("baselinePolicyRevision", JsonPrimitive(0))) }
    }

    @Test fun trialMatchesOnlyBoundedExactUtf8Candidate() {
        val checked = verify()
        val original = vectors.str("compiledCandidate").toByteArray(Charsets.UTF_8)
        val copy = original.copyOf()
        assertTrue(checked.matchesCandidate(original))
        assertArrayEquals(copy, original)
        assertFalse(checked.matchesCandidate(original + byteArrayOf(10)))
        fun matches(bytes: ByteArray): Boolean {
            val hex = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
            val changed = trial.with("candidateContentHash", JsonPrimitive(hex))
            return verify(sign(rebound(changed)), Canonical.encode(changed), current = evidence(changed)).matchesCandidate(bytes)
        }
        assertTrue(matches("тест".toByteArray(Charsets.UTF_8)))
        assertTrue(matches(ByteArray(262_144) { 0x61 }))
        assertFalse(matches(ByteArray(262_145) { 0x61 }))
        assertFalse(matches(byteArrayOf(0xc0.toByte(), 0x80.toByte())))
        assertFalse(matches(byteArrayOf()))
    }
}
