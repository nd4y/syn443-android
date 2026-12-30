package io.syn443.identity

import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class AdminInvitationWireTest {
    private val wire = AdminInvitationWire
    private val id = Identity.hash("fixture-invitation".toByteArray())
    private val owner = Identity.hash("fixture-owner".toByteArray())
    private val grant = Identity.hash("fixture-grant".toByteArray())
    private val thumb = Identity.hash("fixture-phone".toByteArray())
    private val device = Identity.hash("fixture-device".toByteArray())
    private val code = Identity.hash("fixture-link".toByteArray())
    private val nonCanonical = "A".repeat(42) + "B"
    private val request = Identity.random()
    private val expires = 1_800_000_600L
    private val link = "syn443://enroll/v1?bootstrap=fixture.signed.descriptor&code=$code" +
        "&origin=https%3A%2F%2Fapi.example.invalid&service=Fixture_1"

    private fun reject(block: () -> Unit) {
        val error = assertThrows(IllegalArgumentException::class.java) { block() }
        assertFalse(listOf(code, grant, thumb, owner, id).any { error.message.orEmpty().contains(it) })
    }

    private fun JsonObject.bytes() = Canonical.encode(this).toByteArray()

    private fun duplicate(body: ByteArray, field: String) =
        """{"$field":false,""".toByteArray() + body.copyOfRange(1, body.size)

    @Test fun recipientReadSendsOnlyTheCanonicalOwner() {
        assertEquals(1024, wire.RECIPIENT_LIMIT)
        val raw = wire.recipient(owner, request)
        assertTrue(raw.size in 1..1024)
        val envelope = Identity.objectJSON(Policy.utf8(raw))
        assertEquals(setOf("version", "action", "requestId", "payload"), envelope.keys)
        assertEquals(JsonPrimitive(1), envelope["version"])
        assertEquals(JsonPrimitive("invite.recipient.get"), envelope["action"])
        assertTrue(envelope["requestId"] == JsonPrimitive(request))
        assertTrue(envelope["payload"] == buildJsonObject { put("owner", owner) })
        assertTrue(raw.contentEquals(envelope.bytes()))
        for (invalid in listOf("", owner.dropLast(1), owner + "A", nonCanonical, owner.dropLast(1) + "+")) {
            reject { wire.recipient(invalid, request) }
            reject { wire.recipient(owner, invalid) }
        }
    }

    private fun recipientReply(observed: Long = expires - 600, maximum: Long = expires,
                               service: String = "Fixture_1", revision: Long = 2L) = buildJsonObject {
        put("owner", owner)
        put("grantHash", grant)
        put("observedAt", observed)
        put("maximumExpires", maximum)
        put("serviceId", service)
        put("bootstrapRevision", revision)
    }

    @Test fun recipientBindsOwnerAndAcceptsOnlyTheBoundedServiceWindow() {
        val max = 9_007_199_254_740_991L
        fun check(observed: Long, maximum: Long, service: String, revision: Long) {
            val raw = recipientReply(observed, maximum, service, revision).bytes()
            val padded = raw + " ".repeat(1024 - raw.size).toByteArray()
            val result = wire.recipient(padded, owner)
            assertTrue(result.owner == owner && result.grantHash == grant)
            assertEquals(observed, result.observedAt)
            assertEquals(maximum, result.maximumExpires)
            assertEquals(service, result.serviceId)
            assertEquals(revision, result.bootstrapRevision)
            assertEquals("AdminInvitationRecipient([redacted])", result.toString())
            reject { wire.recipient(padded + byteArrayOf(32), owner) }
        }
        check(1, 2, "a", 1)
        check(expires - 600, expires, "Fixture_1", 2)
        check(max - 1, max, "-".repeat(64), max)
        for ((start, end) in listOf(0L to 1L, 3L to 2L, 3L to 3L, 1L to 602L, max to max + 1)) {
            reject { wire.recipient(recipientReply(start, end).toString().toByteArray(), owner) }
        }
    }

    @Test fun recipientRejectsMalformedForeignAndExtendedReplies() {
        val fields = recipientReply()
        val raw = fields.bytes()
        reject { wire.recipient(raw, id) }
        reject { wire.recipient(raw, nonCanonical) }
        reject { wire.recipient(byteArrayOf(), owner) }
        reject { wire.recipient(raw + raw, owner) }
        reject { wire.recipient(raw + byteArrayOf(0xc3.toByte()), owner) }
        reject { wire.recipient("[]".toByteArray(), owner) }
        fun invalid(field: String, value: JsonElement) = reject {
            wire.recipient(JsonObject(fields + (field to value)).toString().toByteArray(), owner)
        }
        for (field in fields.keys) {
            reject { wire.recipient(duplicate(raw, field), owner) }
            reject { wire.recipient(JsonObject(fields - field).bytes(), owner) }
            invalid(field, JsonNull)
            invalid(field, JsonPrimitive(false))
        }
        for (field in listOf("observedAt", "maximumExpires", "bootstrapRevision")) {
            invalid(field, JsonPrimitive(fields.getValue(field).toString()))
            invalid(field, JsonPrimitive(0))
            invalid(field, JsonPrimitive(-1))
            invalid(field, JsonPrimitive(9_007_199_254_740_992L))
            invalid(field, JsonPrimitive(1.5))
        }
        for (field in listOf("owner", "grantHash")) invalid(field, JsonPrimitive(nonCanonical))
        for (service in listOf("", "a/b", "a ", "a".repeat(65))) invalid("serviceId", JsonPrimitive(service))
        for (extra in listOf("id", "expires", "link", "requestId")) invalid(extra, JsonPrimitive(code))
        reject { wire.recipient(buildJsonObject { put("recipient", fields) }.bytes(), owner) }
    }

    @Test fun requestsUseClosedVersionOneEnvelopesAndPreservePairingDigits() {
        fun expect(action: String, payload: String, actual: ByteArray) {
            val reply = Identity.objectJSON(Policy.utf8(actual))
            assertEquals(setOf("version", "action", "requestId", "payload"), reply.keys)
            assertEquals(JsonPrimitive(1), reply["version"])
            assertEquals(JsonPrimitive(action), reply["action"])
            assertTrue(JsonPrimitive(request) == reply["requestId"])
            assertTrue(Canonical.parse(payload) == reply["payload"])
            assertTrue(actual.contentEquals(reply.bytes()))
        }
        expect("invite.issue",
            """{"owner":"$owner","grantHash":"$grant","serviceId":"Fixture_1","bootstrapRevision":2,"expires":$expires}""",
            wire.issue(owner, grant, "Fixture_1", 2, expires, request))
        expect("invite.get", """{"id":"$id","version":1}""", wire.get(id, request))
        expect("invite.approve", """{"id":"$id","version":2,"thumbprint":"$thumb","pairCode":"000042"}""",
            wire.approve(id, 2, thumb, "000042", request))
        expect("invite.revoke", """{"id":"$id","version":3}""", wire.revoke(id, 3, request))

        val max = 9_007_199_254_740_991L
        wire.issue(owner, grant, "-".repeat(64), max, max, request)
        wire.revoke(id, max, request)
        for (invalid in listOf("", id.dropLast(1), id + "A", nonCanonical, id.dropLast(1) + "+")) {
            reject { wire.issue(invalid, grant, "a", 1, expires, request) }
            reject { wire.issue(owner, invalid, "a", 1, expires, request) }
            reject { wire.get(invalid, request) }
            reject { wire.approve(id, 2, invalid, "000042", request) }
            reject { wire.approve(invalid, 2, thumb, "000042", request) }
            reject { wire.revoke(invalid, 1, request) }
            reject { wire.get(id, invalid) }
            reject { wire.issue(owner, grant, "a", 1, expires, invalid) }
            reject { wire.approve(id, 2, thumb, "000042", invalid) }
            reject { wire.revoke(id, 1, invalid) }
        }
        for (number in listOf(-1L, 0L, max + 1)) {
            reject { wire.issue(owner, grant, "a", number, expires, request) }
            reject { wire.issue(owner, grant, "a", 1, number, request) }
            reject { wire.approve(id, number, thumb, "000042", request) }
            reject { wire.revoke(id, number, request) }
        }
        for (service in listOf("", "a/b", "a ", "a".repeat(65))) {
            reject { wire.issue(owner, grant, service, 1, expires, request) }
        }
        for (invalid in listOf("12345", "1234567", "12 456", "１２３４５６", "12345\n")) {
            reject { wire.approve(id, 2, thumb, invalid, request) }
        }
    }

    @Test fun issueReplyAuthenticatesOnlyTheBoundClosedLink() {
        val body = buildJsonObject {
            put("id", id)
            put("version", 1)
            put("expires", expires)
            put("link", link)
        }
        val raw = Canonical.encode(body).replace("&", "\\u0026").toByteArray()
        val limit = raw + " ".repeat(12_288 - raw.size).toByteArray()
        var calls = 0
        fun open(bytes: ByteArray, target: String = owner, deadline: Long = expires) =
            wire.issued(bytes, target, deadline) {
                calls++
                assertTrue(it == link)
            }
        val result = open(limit)
        assertEquals(1, calls)
        assertTrue(result.link == link && result.owner == owner && result.id == id)
        assertEquals(expires, result.expires)
        assertEquals(1L, result.version)
        assertEquals("issued", result.state)
        assertTrue(result.thumbprint.isEmpty() && result.device.isEmpty() && result.problem.isEmpty())
        assertEquals("AdminInvitationResult([redacted])", result.toString())

        reject { open(limit + byteArrayOf(32)) }
        reject { open(byteArrayOf()) }
        reject { open(raw, nonCanonical) }
        reject { open(raw, deadline = expires + 1) }
        reject { open(raw, deadline = 0) }
        reject { open(duplicate(raw, "link")) }
        reject { open(raw + raw) }
        for (field in body.keys) {
            reject { open(JsonObject(body - field).bytes()) }
            reject { open(JsonObject(body + (field to JsonNull)).bytes()) }
        }
        fun invalid(field: String, value: JsonElement) = reject { open(JsonObject(body + (field to value)).bytes()) }
        invalid("owner", JsonPrimitive(owner))
        invalid("id", JsonPrimitive(nonCanonical))
        invalid("version", JsonPrimitive(2))
        invalid("version", JsonPrimitive("1"))
        invalid("expires", JsonPrimitive(expires.toString()))
        for (bad in listOf("", "https://api.example.invalid", link + "&extra=1", link + "&code=$code",
            link.replace("origin=", "origin=%ZZ"), link + "a".repeat(8192))) {
            invalid("link", JsonPrimitive(bad))
        }
        assertEquals(1, calls)
        assertThrows(IllegalStateException::class.java) {
            wire.issued(raw, owner, expires) { throw IllegalStateException("untrusted fixture") }
        }
    }

    private fun snapshot(state: String, fingerprint: String, deviceId: String, error: String? = null) =
        buildJsonObject {
            put("id", id)
            put("owner", owner)
            put("version", 4)
            put("expires", expires)
            put("state", state)
            put("thumbprint", fingerprint)
            put("device", deviceId)
            if (error != null) put("error", error)
        }

    @Test fun viewsRetainDeviceHistoryAndExposeOnlyKnownProvisioningProblems() {
        fun check(state: String, fingerprint: String = "", deviceId: String = "", error: String? = null,
                  problem: String = "") {
            val result = wire.view(snapshot(state, fingerprint, deviceId, error).bytes(), id)
            assertTrue(result.id == id && result.owner == owner)
            assertEquals(4L, result.version)
            assertEquals(expires, result.expires)
            assertEquals(state, result.state)
            assertTrue(result.thumbprint == fingerprint && result.device == deviceId)
            assertTrue(result.problem == problem && result.link.isEmpty())
            assertEquals("AdminInvitationResult([redacted])", result.toString())
        }
        check("issued")
        check("pending_approval", thumb)
        check("provisioning", thumb)
        check("provisioning", thumb, device)
        for (known in listOf("authorization_changed", "unsupported_capabilities", "temporarily_unavailable")) {
            check("provisioning", thumb, error = known, problem = known)
        }
        check("provisioning", thumb, device, "unrecognized-$code", "unknown")
        check("ready", thumb, device)
        check("completed", thumb, device, "temporarily_unavailable")
        for (state in listOf("expired", "revoked")) {
            check(state)
            check(state, thumb)
            check(state, thumb, device, "authorization_changed")
        }
    }

    @Test fun statusRejectsForeignMalformedOrContradictoryFields() {
        val fields = snapshot("pending_approval", thumb, "")
        val raw = fields.bytes()
        val limit = raw + " ".repeat(2048 - raw.size).toByteArray()
        assertEquals("pending_approval", wire.view(limit, id).state)
        reject { wire.view(limit + byteArrayOf(32), id) }
        reject { wire.view(byteArrayOf(), id) }
        reject { wire.view(raw, owner) }
        reject { wire.view(raw, nonCanonical) }
        reject { wire.view(duplicate(raw, "id"), id) }
        reject { wire.view("[]".toByteArray(), id) }
        reject { wire.view(raw + byteArrayOf(0xc3.toByte()), id) }
        reject { wire.view(Policy.utf8(raw).replace("\"version\":4", "\"version\":4.0").toByteArray(), id) }
        fun invalid(field: String, value: JsonElement) = reject {
            wire.view(JsonObject(fields + (field to value)).bytes(), id)
        }
        for (field in fields.keys) {
            reject { wire.view(JsonObject(fields - field).bytes(), id) }
            invalid(field, JsonNull)
            invalid(field, JsonPrimitive(false))
        }
        for (field in listOf("version", "expires")) {
            invalid(field, JsonPrimitive("4"))
            invalid(field, JsonPrimitive(0))
            invalid(field, JsonPrimitive(-1))
            invalid(field, JsonPrimitive(9_007_199_254_740_992L))
        }
        for (field in listOf("id", "owner", "device", "thumbprint")) invalid(field, JsonPrimitive(nonCanonical))
        for (field in listOf("link", "pairCode", "nonce", "ownerTag")) invalid(field, JsonPrimitive(code))
        invalid("error", JsonNull)
        invalid("error", JsonPrimitive(5))
        invalid("state", JsonPrimitive("verified"))
        for (bad in listOf(
            snapshot("issued", thumb, ""),
            snapshot("issued", "", device),
            snapshot("pending_approval", "", ""),
            snapshot("pending_approval", thumb, device),
            snapshot("provisioning", "", ""),
            snapshot("ready", thumb, ""),
            snapshot("completed", thumb, ""),
            snapshot("completed", "", device),
        )) {
            reject { wire.view(bad.bytes(), id) }
        }
    }
}
