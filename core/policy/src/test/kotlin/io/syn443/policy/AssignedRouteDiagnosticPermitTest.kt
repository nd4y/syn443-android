package io.syn443.policy

import kotlinx.serialization.json.*
import kotlinx.serialization.encodeToString
import org.junit.Assert.*
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64

/** Draft public model vectors plus real ephemeral ES256 signatures, with no account or VPN. */
class AssignedRouteDiagnosticPermitTest {
    private val vectors = Json.parseToJsonElement(checkNotNull(javaClass.getResourceAsStream("/support-assigned-route-diagnostic-vectors.json"))
        .use { it.readBytes().toString(Charsets.UTF_8) }).jsonObject
    private val cases = vectors.getValue("cases").jsonArray
    private val first = cases.first().jsonObject
    private val command = first.getValue("command").jsonObject
    private val permit = first.getValue("permit").jsonObject
    private val now = first.getValue("nowMs").jsonPrimitive.long
    private val device = command.getValue("targetDevice").jsonPrimitive.content
    private val thumb = command.getValue("keyThumbprint").jsonPrimitive.content
    private val key = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    private val roots = mapOf("test-root" to Base64.getEncoder().encodeToString(key.public.encoded))
    private val header = buildJsonObject { put("alg", "ES256"); put("kid", "test-root"); put("typ", "syn443-support-route-diagnostic+jws") }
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
        for (name in command.keys - setOf("action", "expiresAtMs", "routeRef")) {
            original[name]?.let { put(name, it) } ?: remove(name)
        }
        put("requestHash", JsonPrimitive(hash(Canonical.encode(original))))
    })
    private fun verify(raw: String = sign(), original: String = Canonical.encode(command),
                       lower: Long = now, upper: Long = now, currentDevice: String = device, currentKey: String = thumb) =
        VerifiedAssignedRouteDiagnosticPermit.verify(raw, original, roots, currentDevice, currentKey, lower, upper)
    private fun invalid(block: () -> Unit) {
        assertEquals("assigned_route_diagnostic_permit_invalid", assertThrows(IllegalArgumentException::class.java) { block() }.message)
    }

    @Test fun sharedGoVectorsPreserveRecursiveHashesWholeSecondTtlsAndSafeIntegerLimits() {
        assertEquals(3, cases.size)
        for (value in cases) {
            val row = value.jsonObject
            val original = row.getValue("command").jsonObject
            val claims = row.getValue("permit").jsonObject
            val at = row.getValue("nowMs").jsonPrimitive.long
            val raw = sign(claims)
            val accepted = verify(raw, Canonical.encode(original), lower = at, upper = at)
            assertEquals(row.getValue("expectedCommandHash").jsonPrimitive.content, accepted.requestHash)
            assertEquals(hash(raw), accepted.permitHash)
            assertEquals(original.getValue("commandId").jsonPrimitive.content, accepted.commandId)
            assertEquals(claims.getValue("issuedAtMs").jsonPrimitive.long, accepted.issuedAtMs)
            assertEquals(claims.getValue("expiresAtMs").jsonPrimitive.long, accepted.expiresAtMs)
            val reference = original.getValue("routeRef").jsonObject
            assertEquals(reference.getValue("profileRevision").jsonPrimitive.long, accepted.route.profileRevision)
            assertEquals(reference.getValue("policyRevision").jsonPrimitive.long, accepted.route.policyRevision)
            val nestedReversed = JsonObject(reference.entries.reversed().associate { it.key to it.value })
            val reordered = JsonObject((original + ("routeRef" to nestedReversed)).entries.reversed().associate { it.key to it.value })
            assertEquals(accepted.requestHash, verify(raw, " " + reordered + "\n", lower = at, upper = at).requestHash)
            assertTrue(accepted.matchesSession(device, thumb))
            assertFalse(accepted.matchesSession("another-device", thumb))
            assertFalse(accepted.matchesSession(device, encode(ByteArray(32) { 7 })))
            assertEquals("VerifiedAssignedRouteDiagnosticPermit([redacted])", accepted.toString())
        }
    }

    @Test fun otherPurposesAndUntrustedSignaturesCannotBecomeRouteDiagnosticPermits() {
        for (type in listOf("syn443-support-status+jws", "syn443-support-reconnect+jws", "syn443-support-archive+jws", "syn443-support-route-diagnostic-approval+jws", "syn443-policy+jws"))
            invalid { verify(sign(protected = changed(header, "typ", JsonPrimitive(type)))) }
        for ((field, value) in listOf("alg" to "HS256", "kid" to "unknown-root"))
            invalid { verify(sign(protected = changed(header, field, JsonPrimitive(value)))) }
        invalid { verify(sign(protected = changed(header, "jwk", JsonObject(emptyMap())))) }
        invalid { verify(sign(changed(permit, "routeRef", command.getValue("routeRef")))) }
        val wrongAction = changed(command, "action", JsonPrimitive("diagnostic.archive.upload.v1"))
        invalid { verify(sign(rebound(wrongAction)), Canonical.encode(wrongAction)) }
        for ((field, value) in listOf("audience" to "syn443-support-status", "scope" to "runtime.status.v1"))
            invalid { verify(sign(changed(permit, field, JsonPrimitive(value)))) }
        invalid { VerifiedAssignedRouteDiagnosticPermit.verify(sign(), Canonical.encode(command), emptyMap(), device, thumb, now, now) }
        val other = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        invalid { VerifiedAssignedRouteDiagnosticPermit.verify(sign(), Canonical.encode(command),
            mapOf("test-root" to Base64.getEncoder().encodeToString(other.public.encoded)), device, thumb, now, now) }
        val parts = sign().split('.')
        val signature = Base64.getUrlDecoder().decode(parts[2]).apply { this[0] = (this[0].toInt() xor 1).toByte() }
        invalid { verify(parts[0]+"."+parts[1]+"."+encode(signature)) }
        invalid { verify(sign()+"x".repeat(2048)) }
        invalid { verify(Canonical.encode(permit)) }
        invalid { verify(signText(" "+Canonical.encode(permit))) }
        invalid { verify(signText(Canonical.encode(permit), " "+Canonical.encode(header))) }
    }

    @Test fun closedDiagnosticDocumentsRejectUnknownNullDuplicateAndNumericSubstitutions() {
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
        for (raw in listOf(compact+"{}", compact.replaceFirst("\"securityEpoch\":2", "\"securityEpoch\":2e0"),
            compact.replaceFirst("\"securityEpoch\":2", "\"securityEpoch\":2.0"),
            compact.replaceFirst("\"schemaVersion\":1", "\"schemaVersion\":1,\"schemaVersion\":1")))
            invalid { verify(original = raw) }
        invalid { verify(signText(Canonical.encode(permit).replaceFirst("\"schemaVersion\":1", "\"schemaVersion\":1,\"schemaVersion\":1"))) }
        invalid { verify(sign(changed(permit, "text", JsonPrimitive("x".repeat(1024))))) }
    }

    @Test fun diagnosticRequiresPositiveAuthorityWholeSecondTtlAndCanonicalIdentifiers() {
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
        for (field in command.keys-setOf("action", "schemaVersion", "expiresAtMs", "routeRef")) {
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
    @Test fun nestedRouteReferenceRejectsLooseShapeAndEveryDigestSubstitution() {
        val reference = command.getValue("routeRef").jsonObject
        fun original(ref: JsonElement) = changed(command, "routeRef", ref)
        for (name in reference.keys) {
            for (ref in listOf(JsonObject(reference-name), changed(reference, name, JsonNull),
                JsonObject(reference-name+(name.replaceFirstChar { it.uppercase() } to reference.getValue(name))))) {
                val modified = original(ref)
                invalid { verify(sign(rebound(modified)), Canonical.encode(modified)) }
            }
            val old = reference.getValue(name).jsonPrimitive
            val next = if (!old.isString) JsonPrimitive(old.long+1)
                else JsonPrimitive(if (name == "contentHash") "1".repeat(64) else "another-profile")
            val modified = original(changed(reference, name, next))
            // Same signature cannot borrow even one changed member of the nested reference.
            invalid { verify(original = Canonical.encode(modified)) }
            assertNotEquals(verify().requestHash,
                verify(sign(rebound(modified)), Canonical.encode(modified)).requestHash)
        }
        for (ref in listOf<JsonElement>(JsonArray(emptyList()), JsonPrimitive("reference"),
            changed(reference, "endpoint", JsonPrimitive("https://target.example.invalid/")),
            changed(reference, "leafId", JsonPrimitive("tcp")),
            changed(reference, "outboundTag", JsonPrimitive("https://target.example.invalid/")),
            changed(reference, "contentHash", JsonPrimitive("A".repeat(64))))) {
            val modified = original(ref)
            invalid { verify(sign(rebound(modified)), Canonical.encode(modified)) }
        }
        for (field in listOf("policyRevision", "profileRevision")) for (bad in listOf<JsonElement>(
            JsonPrimitive(0), JsonPrimitive(9_007_199_254_740_992L), JsonPrimitive("4"))) {
            val modified = original(changed(reference, field, bad))
            invalid { verify(sign(rebound(modified)), Canonical.encode(modified)) }
        }
        val raw = Canonical.encode(command)
        for (replacement in listOf("\"profileRevision\":4.0", "\"profileRevision\":4e0",
            "\"profileRevision\":4,\"profileRevision\":4")) {
            invalid { verify(original = raw.replace("\"profileRevision\":4", replacement)) }
        }
    }

    @Test fun currentSignedPolicyMustMatchSubjectReferenceAuthorityAndEntirePermitCutoff() {
        val reference = command.getValue("routeRef").jsonObject
        val outbound = reference.getValue("outboundTag").jsonPrimitive.content
        val profileID = reference.getValue("profileId").jsonPrimitive.content
        val profileRevision = reference.getValue("profileRevision").jsonPrimitive.long
        val profile = """{"schemaVersion":2,"id":"$profileID","revision":$profileRevision,"deadlineMs":12000,"leaves":[{"id":"tcp","check":{"method":"tcp","target":"a.example.invalid:443"}}],"gates":[],"stages":[{"leaf":"tcp"}]}"""
        val engine = """{"outbounds":[{"type":"http","tag":"$outbound","server":"192.0.2.1","server_port":443}],"route":{"final":"$outbound"},"route_checks":[{"outbound":"$outbound","required":true,"profile":$profile}]}"""
        val payload = Payload(2, reference.getValue("policyRevision").jsonPrimitive.long, 2, 1, device, "syn443-device",
            now-5000, now-5000, now+300_000, now+600_000,
            listOf("engine-config.v1", "tun.lease.v1", "policy.keybound.v2", "route.health.v1", Policy.ROUTE_CHECK_PLAN),
            Policy.BASELINE_ALGORITHM, encode(engine.toByteArray()), Policy.hash(engine),
            Gate(30, false, listOf(Check("internet", "https_204", "https://health.example.invalid/generate_204"))), keyThumbprint = thumb)
        fun active(value: Payload = payload): Verified {
            val protected = changed(header, "typ", JsonPrimitive("syn443-policy+jws"))
            val raw = signText(Canonical.encode(Canonical.parse(Policy.json.encodeToString(value))), Canonical.encode(protected))
            return Policy.verifyBound(raw, roots, value.targetDevice, value.keyThumbprint, now)
        }
        val original = changed(command, "routeRef", changed(reference, "contentHash", JsonPrimitive(payload.contentHash)))
        val accepted = verify(sign(rebound(original)), Canonical.encode(original))
        val current = active()
        fun matches(candidate: Verified = current, currentDevice: String = device, currentKey: String = thumb,
                    lower: Long = now, upper: Long = now) =
            accepted.matchesActivePolicy(candidate, currentDevice, currentKey, lower, upper)
        assertTrue(matches())
        assertFalse(matches(active(payload.copy(revision = payload.revision+1))))
        assertFalse(matches(active(payload.copy(securityEpoch = 3))))
        assertFalse(matches(active(payload.copy(revocationFloor = 2))))
        assertFalse(matches(active(payload.copy(targetDevice = "another-device"))))
        assertFalse(matches(active(payload.copy(keyThumbprint = encode(ByteArray(32) { 7 })))))
        val otherEngine = engine.replace("a.example.invalid", "b.example.invalid")
        assertFalse(matches(active(payload.copy(engineConfigB64 = encode(otherEngine.toByteArray()), contentHash = Policy.hash(otherEngine)))))
        assertFalse(matches(active(payload.copy(refreshAfterMs = now+10_000, offlineUntilMs = now+20_000))))
        assertFalse(matches(currentDevice = "another-device"))
        assertFalse(matches(currentKey = encode(ByteArray(32) { 7 })))
        assertFalse(matches(lower = now+1))
        assertFalse(matches(upper = now+50_001))
        assertFalse(matches(upper = accepted.expiresAtMs))
        assertTrue(matches(lower = accepted.expiresAtMs-1, upper = accepted.expiresAtMs-1))
    }

}
