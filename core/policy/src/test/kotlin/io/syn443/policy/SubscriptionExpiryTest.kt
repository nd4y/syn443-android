package io.syn443.policy

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.encodeToJsonElement
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64

class SubscriptionExpiryTest {
    private val now = 1_800_000_000_000L
    private val type = "syn443-subscription-expiry+jws"
    private val kid = "fixture-policy"
    private val key = generateKey()
    private val roots = mapOf(kid to publicKey(key))
    private val engine = """{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}"""
    private val payload = Payload(
        2, 5, 0, 0, "device-example", "syn443-device", now - 1000, now - 1000, now + 300_000, now + 600_000,
        listOf("engine-config.v1", "tun.lease.v1", "policy.keybound.v2"), Policy.BASELINE_ALGORITHM,
        encode(engine.toByteArray()), Policy.hash(engine),
        Gate(30, false, listOf(Check("internet", "https_204", "https://health.example.org/generate_204"))),
        keyThumbprint = encode(ByteArray(32) { 7 }),
    )

    private fun generateKey() = KeyPairGenerator.getInstance("EC").apply {
        initialize(ECGenParameterSpec("secp256r1"))
    }.generateKeyPair()

    private fun publicKey(pair: KeyPair) = Base64.getEncoder().encodeToString(pair.public.encoded)
    private fun encode(bytes: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    private fun header(id: String = kid, purpose: String = type) =
        """{"alg":"ES256","kid":"$id","typ":"$purpose"}"""

    private fun sign(body: String, protected: String = header(), pair: KeyPair = key): String {
        val input = encode(protected.toByteArray()) + "." + encode(body.toByteArray())
        val signature = Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initSign(pair.private)
            update(input.toByteArray(Charsets.US_ASCII))
            sign()
        }
        return input + "." + encode(signature)
    }

    private fun verified(value: Payload = payload): Verified {
        val bundle = sign(Canonical.encode(Policy.json.encodeToJsonElement(value)), header(purpose = "syn443-policy+jws"))
        return if (value.schemaVersion == 1) Policy.verify(bundle, roots, value.targetDevice, now)
        else Policy.verifyBound(bundle, roots, value.targetDevice, value.keyThumbprint, now)
    }

    private fun claims(policy: Verified) = buildJsonObject {
        put("schemaVersion", 1)
        put("policySha256", Policy.hash(policy.envelope))
        put("targetDevice", policy.payload.targetDevice)
        put("keyThumbprint", policy.payload.keyThumbprint)
        put("policyRevision", policy.payload.revision)
        put("expiresAtMs", policy.payload.offlineUntilMs)
    }

    private fun rejected(
        raw: String, policy: Verified, keys: Map<String, String> = roots, lower: Long = now, upper: Long = now,
    ) {
        val failure = assertThrows(IllegalArgumentException::class.java) {
            SubscriptionExpiry.verify(raw, policy, keys, lower, upper)
        }
        assertEquals("invalid_subscription_expiry", failure.message)
        assertNull(failure.cause)
    }

    @Test fun acceptsOnlyTheBoundConfigurationWithinTheWholeClockWindow() {
        val policy = verified()
        val receipt = sign(Canonical.encode(claims(policy)))
        val start = payload.notBeforeMs
        val end = payload.offlineUntilMs
        assertEquals(end, SubscriptionExpiry.verify(receipt, policy, roots, start, start))
        assertEquals(end, SubscriptionExpiry.verify(receipt, policy, roots, start, end - 1))
        rejected(receipt, policy, lower = start - 1)
        rejected(receipt, policy, upper = end)
        rejected(receipt, policy, lower = end, upper = end)
        rejected(receipt, policy, lower = now + 1)
        assertThrows(IllegalArgumentException::class.java) {
            Policy.verifyBound(receipt, roots, payload.targetDevice, payload.keyThumbprint, now)
        }
    }

    @Test fun rejectsSignerAliasChangedKeyAndReissuedPolicy() {
        val policy = verified()
        val body = Canonical.encode(claims(policy))
        val receipt = sign(body)
        val other = generateKey()
        val trusted = roots + mapOf("alias" to publicKey(key), "other" to publicKey(other))
        rejected(sign(body, header(id = "alias")), policy, trusted)
        rejected(sign(body, header(id = "other"), other), policy, trusted)
        rejected(sign(body, pair = other), policy, roots)
        rejected(sign(body, pair = other), policy, mapOf(kid to publicKey(other)))
        rejected(receipt, policy, emptyMap())
        rejected(receipt, policy, mapOf(kid to "invalid"))
        // Same audience, device, key, revision and expiry. Only the exact compact binding can distinguish these.
        rejected(receipt, verified(payload.copy(issuedAtMs = payload.issuedAtMs - 1)))
        rejected(receipt, policy.copy(payload = payload.copy(refreshAfterMs = now)))
        rejected(receipt, policy.copy(engineConfig = "{}"))
    }

    @Test fun rejectsChangedClaimsNoncanonicalDocumentsAndMalformedCompacts() {
        val policy = verified()
        val valid = claims(policy)
        val body = Canonical.encode(valid)
        fun reject(value: JsonObject) = rejected(sign(Canonical.encode(value)), policy)
        for (field in valid.keys) reject(JsonObject(valid - field))
        for ((field, value) in listOf(
            "schemaVersion" to JsonPrimitive(2), "schemaVersion" to JsonPrimitive("1"),
            "policySha256" to JsonPrimitive("F".repeat(64)),
            "targetDevice" to JsonPrimitive("other-device"),
            "keyThumbprint" to JsonPrimitive(encode(ByteArray(32))),
            "policyRevision" to JsonPrimitive(payload.revision + 1),
            "policyRevision" to JsonPrimitive(payload.revision.toString()),
            "expiresAtMs" to JsonPrimitive(payload.offlineUntilMs - 1000),
            "expiresAtMs" to JsonPrimitive(payload.offlineUntilMs + 1000),
            "expiresAtMs" to JsonPrimitive(payload.offlineUntilMs.toString()),
            "extra" to JsonPrimitive(false),
        )) reject(JsonObject(valid + (field to value)))
        val receipt = sign(body)
        for (raw in listOf(
            "", policy.envelope, receipt + ".", receipt + "=", "x".repeat(2049), "ю" + receipt.drop(1),
            sign(body, header(purpose = "syn443-measurement-scope+jws")),
            sign(body, header().replace("ES256", "none")),
            sign(body, " " + header()), sign(" " + body),
            sign(body.replaceFirst("{", """{"schemaVersion":1,""")),
        )) rejected(raw, policy)
    }

    @Test fun rejectsUnboundReleaseAndFractionalExpiry() {
        for (value in listOf(
            payload.copy(schemaVersion = 1, keyThumbprint = "", requiredCapabilities = payload.requiredCapabilities.take(2)),
            payload.copy(operation = "release"),
            payload.copy(offlineUntilMs = payload.offlineUntilMs + 1),
        )) {
            val policy = verified(value)
            rejected(sign(Canonical.encode(claims(policy))), policy)
        }
    }
}
