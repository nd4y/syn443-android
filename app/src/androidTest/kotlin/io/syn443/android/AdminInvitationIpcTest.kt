package io.syn443.android

import android.os.Bundle
import android.os.Parcel
import android.text.SpannableString
import io.syn443.android.admin.AdminInvitationIpc
import io.syn443.android.admin.AdminInviteCommand
import io.syn443.android.admin.AdminInviteView
import io.syn443.identity.Identity
import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class AdminInvitationIpcTest {
    private val ipc = AdminInvitationIpc
    private val owner = Identity.hash("fixture-owner".toByteArray())
    private val grant = Identity.hash("fixture-grant".toByteArray())
    private val id = Identity.hash("fixture-invite".toByteArray())
    private val thumb = Identity.hash("fixture-phone".toByteArray())
    private val device = Identity.hash("fixture-device".toByteArray())
    private val code = Identity.hash("fixture-carrier".toByteArray())
    private val link = "syn443://enroll/v1?service=fixture&origin=https%3A%2F%2Fservice.example.invalid" +
        "&code=$code&bootstrap=a.b.c"
    private val handle = "ab09".repeat(8)
    private val pair = "000042"
    private val invalidDigest = "A".repeat(42) + "B"
    private val expires = 1_800_000_600L
    private val until = 305_000L
    private val review = AdminInviteView("review", owner, expires, until, handle, "fixture", 8)
    private val delivery = AdminInviteView("issued", owner, expires, until, id = id, version = 1, link = link)

    private fun reject(block: () -> Unit) {
        val error = assertThrows(IllegalArgumentException::class.java) { block() }
        assertNull(error.message)
        assertNull(error.cause)
    }

    private fun commands() = listOf(
        AdminInviteCommand("prepare", owner, grant, 1) to setOf("action", "owner", "grant", "minutes"),
        AdminInviteCommand("prepare", owner, grant, 10) to setOf("action", "owner", "grant", "minutes"),
        AdminInviteCommand("issue", handle = handle) to setOf("action", "handle"),
        AdminInviteCommand("get", id = id) to setOf("action", "id"),
        AdminInviteCommand("approve", handle = handle, pairCode = pair) to setOf("action", "handle", "pairCode"),
        AdminInviteCommand("revoke", handle = handle) to setOf("action", "handle"),
    )

    @Test fun commandsRoundTripOnlyTheirOwnTypedFields() {
        for ((command, keys) in commands()) {
            val bundle = ipc.request(command)
            assertEquals(keys, bundle.keySet())
            val parcel = Parcel.obtain()
            val decoded = try {
                parcel.writeBundle(bundle)
                parcel.setDataPosition(0)
                ipc.parse(checkNotNull(parcel.readBundle(AdminInviteCommand::class.java.classLoader)))
            } finally {
                parcel.recycle()
            }
            assertEquals(command.action, decoded.action)
            assertTrue(command.owner == decoded.owner && command.grant == decoded.grant)
            assertEquals(command.minutes, decoded.minutes)
            assertTrue(command.id == decoded.id && command.handle == decoded.handle && command.pairCode == decoded.pairCode)
            assertEquals("AdminInviteCommand([redacted])", decoded.toString())
        }
    }

    @Test fun commandsRejectInvalidValuesAndCrossActionFields() {
        for ((command, keys) in commands()) {
            val original = ipc.request(command)
            for (name in keys) {
                reject { ipc.parse(Bundle(original).apply { remove(name) }) }
                reject { ipc.parse(Bundle(original).apply { putString(name, null) }) }
                reject { ipc.parse(Bundle(original).apply { putLong(name, 1L) }) }
            }
            for (extra in listOf("generation", "screen", "operationId", "requestId", "link", "version")) {
                reject { ipc.parse(Bundle(original).apply { putString(extra, "") }) }
            }
        }
        val prepare = ipc.request(AdminInviteCommand("prepare", owner, grant, 5))
        reject { ipc.parse(Bundle(prepare).apply { putString("minutes", "5") }) }
        reject { ipc.parse(Bundle(prepare).apply { putDouble("minutes", 5.0) }) }
        reject { ipc.parse(Bundle(prepare).apply { putString("id", "") }) }
        reject { ipc.parse(Bundle(prepare).apply { putCharSequence("owner", SpannableString(owner)) }) }
        for (minutes in listOf(-1, 0, 11)) {
            reject { ipc.parse(Bundle(prepare).apply { putInt("minutes", minutes) }) }
            reject { ipc.request(AdminInviteCommand("prepare", owner, grant, minutes)) }
        }
        for (bad in listOf("", invalidDigest, id + "=", id.dropLast(1))) {
            reject { ipc.request(AdminInviteCommand("prepare", bad, grant, 5)) }
            reject { ipc.request(AdminInviteCommand("prepare", owner, bad, 5)) }
            reject { ipc.request(AdminInviteCommand("get", id = bad)) }
        }
        val approve = ipc.request(AdminInviteCommand("approve", handle = handle, pairCode = pair))
        for (bad in listOf("", handle.uppercase(), handle.drop(1), handle + "a", " $handle")) {
            reject { ipc.parse(Bundle(approve).apply { putString("handle", bad) }) }
            reject { ipc.request(AdminInviteCommand("issue", handle = bad)) }
        }
        for (bad in listOf("12345", "1234567", " 12345", "12345\n", "１２３４５６")) {
            reject { ipc.parse(Bundle(approve).apply { putString("pairCode", bad) }) }
        }
        reject { ipc.parse(Bundle(approve).apply { putString("action", "revoke") }) }
        reject { ipc.parse(Bundle(approve).apply { putString("action", "unknown") }) }
        reject { ipc.request(AdminInviteCommand("issue", handle = handle, id = id)) }
        reject { ipc.request(AdminInviteCommand("revoke", handle = handle, pairCode = pair)) }
        reject { ipc.request(AdminInviteCommand("get", owner = owner, id = id)) }
        reject { ipc.request(AdminInviteCommand("approve", grant = grant, handle = handle, pairCode = pair)) }
        reject { ipc.request(AdminInviteCommand("get", minutes = 1, id = id)) }
        reject { ipc.request(AdminInviteCommand("get", id = id, handle = handle)) }
        reject { ipc.request(AdminInviteCommand("unknown")) }
    }

    private fun snapshot(state: String, capability: String = "", fingerprint: String = "", boundDevice: String = "",
                         problem: String = "", deadline: Long = until, version: Long = 2, carrier: String = "") =
        AdminInviteView(state, owner, expires, deadline, capability, id = id, version = version,
            thumbprint = fingerprint, device = boundDevice, problem = problem, link = carrier)

    @Test fun invitationViewsSeparateReviewDeliveryAndReadOnlyHistory() {
        fun roundTrip(value: AdminInviteView) {
            val encoded = ipc.encode(value)
            val fields = Canonical.parse(Policy.utf8(encoded)).jsonObject
            assertEquals(setOf("state", "owner", "expires", "untilElapsedMs", "handle", "serviceId",
                "revision", "id", "version", "thumbprint", "device", "problem", "link"), fields.keys)
            val restored = ipc.decode(encoded)
            assertEquals(value.state, restored.state)
            assertEquals(value.version, restored.version)
            assertEquals(value.revision, restored.revision)
            assertEquals(value.expires, restored.expires)
            assertEquals(value.untilElapsedMs, restored.untilElapsedMs)
            assertTrue(value.owner == restored.owner && value.id == restored.id && value.handle == restored.handle)
            assertTrue(value.device == restored.device && value.thumbprint == restored.thumbprint)
            assertTrue(value.serviceId == restored.serviceId && value.problem == restored.problem && value.link == restored.link)
            assertEquals("AdminInviteView([redacted])", restored.toString())
            assertTrue(encoded.contentEquals(ipc.encode(restored)))
        }
        roundTrip(review)
        roundTrip(delivery)
        roundTrip(snapshot("issued", handle, version = 1))
        roundTrip(snapshot("pending_approval", handle, thumb))
        roundTrip(snapshot("provisioning", fingerprint = thumb, version = 3))
        for (error in listOf("authorization_changed", "unsupported_capabilities", "temporarily_unavailable", "unknown")) {
            roundTrip(snapshot("provisioning", handle, thumb, device, error, version = 4))
        }
        roundTrip(snapshot("ready", handle, thumb, device, version = 4))
        roundTrip(snapshot("completed", "", thumb, device, deadline = 0, version = 5))
        roundTrip(snapshot("revoked", "", thumb, device, version = 5))
        roundTrip(snapshot("expired", deadline = 0, version = 1))
        roundTrip(snapshot("expired", "", thumb, device, deadline = 0, version = 4))
        roundTrip(snapshot("issued", deadline = 0, version = 1))
        roundTrip(snapshot("pending_approval", "", thumb, deadline = 0))
        roundTrip(snapshot("provisioning", "", thumb, deadline = 0, version = 3))
        roundTrip(snapshot("ready", "", thumb, device, deadline = 0, version = 4))
    }

    @Test fun invitationViewsRejectMalformedOrContradictoryData() {
        val raw = ipc.encode(snapshot("pending_approval", handle, thumb))
        val fields = Canonical.parse(Policy.utf8(raw)).jsonObject
        fun invalid(key: String, value: JsonElement) = reject {
            ipc.decode(Canonical.encode(JsonObject(fields + (key to value))).toByteArray())
        }
        for (key in fields.keys) {
            reject { ipc.decode(Canonical.encode(JsonObject(fields - key)).toByteArray()) }
            invalid(key, JsonNull)
            invalid(key, JsonPrimitive(false))
        }
        for (key in listOf("expires", "untilElapsedMs", "revision", "version")) {
            invalid(key, JsonPrimitive(fields.getValue(key).toString()))
            invalid(key, JsonPrimitive(-1L))
            invalid(key, JsonPrimitive(9_007_199_254_740_992L))
        }
        for (key in listOf("pairCode", "grant", "requestId", "operationId", "generation")) {
            invalid(key, JsonPrimitive(grant))
        }
        for (key in listOf("owner", "id", "thumbprint", "device")) invalid(key, JsonPrimitive(invalidDigest))
        invalid("version", JsonPrimitive(0))
        invalid("expires", JsonPrimitive(0))
        invalid("untilElapsedMs", JsonPrimitive(0))
        invalid("handle", JsonPrimitive(handle.uppercase()))
        invalid("serviceId", JsonPrimitive("fixture"))
        invalid("state", JsonPrimitive("other"))
        invalid("link", JsonPrimitive(link))
        invalid("problem", JsonPrimitive("temporarily_unavailable"))
        invalid("device", JsonPrimitive(device))
        invalid("thumbprint", JsonPrimitive(""))
        assertEquals(16_384, ipc.MAX_BYTES)
        reject { ipc.decode(byteArrayOf()) }
        reject { ipc.decode(raw + " ".repeat(16_385 - raw.size).toByteArray()) }
        reject { ipc.decode(raw + byteArrayOf(0xc3.toByte())) }
        reject { ipc.decode(("""{"handle":"$handle",""").toByteArray() + raw.copyOfRange(1, raw.size)) }
        reject { ipc.decode(Policy.utf8(raw).replace("\"version\":2", "\"version\":2.0").toByteArray()) }
        reject { ipc.decode(Policy.utf8(raw).replace("\"revision\":0", "\"revision\":-0").toByteArray()) }
        for (bad in listOf(
            AdminInviteView("review", owner, expires, until, "", "fixture", 1),
            AdminInviteView("review", owner, expires, 0, handle, "fixture", 1),
            AdminInviteView("review", owner, expires, until, handle, "bad service", 1),
            AdminInviteView("review", owner, expires, until, handle, "fixture", 0),
            AdminInviteView("review", owner, expires, until, handle, "fixture", 1, id = id),
            AdminInviteView("review", owner, expires, until, handle, "fixture", 1, link = link),
            snapshot("issued", handle, version = 1, carrier = link),
            snapshot("issued", version = 1, deadline = 0, carrier = link),
            snapshot("issued", version = 2, carrier = link),
            snapshot("issued", version = 1, carrier = link + "&extra=1"),
            snapshot("issued", version = 1, carrier = link + "%ZZ"),
            snapshot("issued", fingerprint = thumb),
            snapshot("pending_approval", handle),
            snapshot("provisioning", handle, thumb, problem = grant),
            snapshot("provisioning", handle),
            snapshot("ready", handle, thumb),
            snapshot("completed", "", thumb),
            snapshot("completed", handle, thumb, device),
            snapshot("expired", handle),
            snapshot("revoked", handle, thumb),
        )) {
            reject { ipc.encode(bad) }
        }
    }
}
