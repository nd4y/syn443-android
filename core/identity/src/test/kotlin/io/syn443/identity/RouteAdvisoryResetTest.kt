package io.syn443.identity

import io.syn443.policy.Canonical
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test

class RouteAdvisoryResetTest {
    @Test fun exactOnlineBodyAndReceiptNeedSeparateConfirmationAndConsumeOnce() {
        val f = Fixture()
        val preview = f.prepare()
        assertTrue(f.control.calls.isEmpty())
        assertNull(f.mailbox.prepare(f.current(), f.boot, f.elapsed))
        assertNull(f.mailbox.confirm(preview, f.current(owner = Any()), f.boot, f.elapsed))
        val request = f.confirm(preview)
        assertNull(f.mailbox.confirm(preview, f.current(), f.boot, f.elapsed))
        f.mailbox.revoke(Any())
        assertTrue(f.control.calls.isEmpty())
        val result = f.authorize(request)
        val call = f.control.calls.single()
        val raw = checkNotNull(call.body)
        val envelope = Identity.objectJSON(raw.decodeToString())
        assertEquals(setOf("version", "action", "requestId", "payload"), envelope.keys)
        assertEquals(JsonPrimitive(1), envelope["version"])
        assertEquals(JsonPrimitive("route.health.advisory-reset.authorize"), envelope["action"])
        assertEquals(JsonPrimitive(request.nonce), envelope["requestId"])
        assertEquals(buildJsonObject {
            put("id", f.control.device)
            put("jkt", f.jkt)
            put("contextDigest", f.contextDigest)
        }, envelope["payload"])
        assertEquals(f.control.oauth.metadata.apiOrigin + AdminControl.PATH, call.url)
        assertEquals("POST", call.method)
        assertEquals("application/json", call.headers["Content-Type"])
        assertEquals("DPoP " + f.session.accessToken, call.headers["Authorization"])
        assertEquals(1024, call.max)
        assertFalse(call.headers.keys.any { it.equals("origin", true) })
        val claims = f.control.claims(call)
        assertEquals(JsonPrimitive(Identity.hash(raw)), claims["req_hash"])
        assertEquals(JsonPrimitive(Identity.hash(f.session.accessToken.toByteArray(Charsets.US_ASCII))), claims["ath"])
        assertEquals(JsonPrimitive(call.url), claims["htu"])
        assertEquals(JsonPrimitive("POST"), claims["htm"])
        AdminAuthFixture.failure(AdminFailure.CANCELLED) { f.authorize(request) }
        assertEquals(1, f.control.calls.size)
        assertTrue(f.mailbox.consume(result, f.current(), f.boot, f.elapsed))
        assertFalse(f.mailbox.consume(result, f.current(), f.boot, f.elapsed))
    }

    @Test fun ownerAssignmentScopeBootOrFreshnessLossCannotApplyOrStrandReplacement() {
        val f = Fixture()
        val loss: List<(Fixture) -> RouteAdvisoryResetScope> = listOf(
            { it.current(owner = Any()) },
            { it.current(assignment = Any()) },
            { it.current(digest = Identity.hash("next-route".encodeToByteArray())) },
            { it.current(admin = AdminControlFixture().login()) },
        )
        for (replacement in loss) {
            val result = f.authorize(f.confirm(f.prepare()))
            assertFalse(f.mailbox.consume(result, replacement(f), f.boot, f.elapsed))
            assertFalse(f.mailbox.consume(result, f.current(), f.boot, f.elapsed))
        }
        val rebound = f.authorize(f.confirm(f.prepare()))
        assertFalse(f.mailbox.consume(rebound, f.current(), f.boot + 1, f.elapsed))
        val abandoned = f.confirm(f.prepare())
        val old = f.authorize(abandoned)
        f.mailbox.revoke(f.screen)
        val replacement = f.authorize(f.confirm(f.prepare()))
        f.mailbox.abandon(abandoned)
        assertFalse(f.mailbox.consume(old, f.current(), f.boot, f.elapsed))
        assertTrue(f.mailbox.consume(replacement, f.current(), f.boot, f.elapsed))
        val shortLived = f.authorize(f.confirm(f.prepare()))
        f.control.oauth.elapsed += 25_000
        assertFalse(f.mailbox.consume(shortLived, f.current(), f.boot, f.elapsed))
        val invalid = f.confirm(f.prepare())
        f.mailbox.revoke(f.screen)
        val calls = f.control.calls.size
        AdminAuthFixture.failure(AdminFailure.CANCELLED) { f.authorize(invalid) }
        assertEquals(calls, f.control.calls.size)
        val unconfirmed = f.prepare()
        f.control.oauth.elapsed += 30_000
        assertNull(f.mailbox.confirm(unconfirmed, f.current(), f.boot, f.elapsed))
        assertNotNull(f.prepare())
    }

    @Test fun foreignExpiredOrMalformedReceiptsAndMfaDenialsCannotRetry() {
        val f = Fixture()
        val bad: List<(JsonObject) -> JsonObject> = listOf(
            { JsonObject(it + ("device" to JsonPrimitive("foreign-device"))) },
            { JsonObject(it + ("jkt" to JsonPrimitive(Identity.random()))) },
            { JsonObject(it + ("contextDigest" to JsonPrimitive(Identity.random()))) },
            { JsonObject(it + ("nonce" to JsonPrimitive(Identity.random()))) },
            { JsonObject(it + ("bodyHash" to JsonPrimitive(Identity.random()))) },
            { JsonObject(it + ("expiresAtMs" to JsonPrimitive(f.control.oauth.wall))) },
            { JsonObject(it + ("expiresAtMs" to JsonPrimitive(f.control.oauth.wall + 30_001))) },
            { JsonObject(it + ("issuedAtMs" to JsonPrimitive(f.control.oauth.wall.toString()))) },
            { JsonObject(it + ("issuedAtMs" to JsonPrimitive(f.control.oauth.wall + 5_000))) },
            { JsonObject(it + ("extra" to JsonPrimitive(true))) },
        )
        for (corrupt in bad) {
            f.control.handler = { call -> f.control.reply(Canonical.encode(corrupt(f.receipt(call)))) }
            AdminAuthFixture.failure(AdminFailure.INVALID_REPLY) { f.authorize(f.confirm(f.prepare())) }
            f.mailbox.revoke(f.screen)
        }
        f.control.handler = { f.control.reply("""{"code":"catalog_reauthentication_required"}""", 403) }
        val denied = f.confirm(f.prepare())
        AdminAuthFixture.failure(AdminFailure.REAUTHENTICATE) { f.authorize(denied) }
        AdminAuthFixture.failure(AdminFailure.CANCELLED) { f.authorize(denied) }
        f.mailbox.abandon(denied)
        val replayed = f.confirm(f.prepare())
        f.control.handler = { f.control.reply("""{"code":"catalog_revision_conflict"}""", 409) }
        AdminAuthFixture.failure(AdminFailure.CONFLICT) { f.authorize(replayed) }
        f.mailbox.abandon(replayed)
        val expectedCalls = bad.size + 2
        assertEquals(expectedCalls, f.control.calls.size)
        val revoked = f.confirm(f.prepare())
        f.control.signHook = { f.mailbox.revoke(f.screen) }
        AdminAuthFixture.failure(AdminFailure.CANCELLED) { f.authorize(revoked) }
        assertEquals(expectedCalls, f.control.calls.size)
    }

    private class Fixture {
        val control = AdminControlFixture()
        val session = control.login()
        val mailbox = RouteAdvisoryResetMailbox()
        val screen = Any()
        val activeAssignment = Any()
        val boot get() = control.oauth.boot
        val elapsed get() = control.oauth.elapsed
        val jkt = Identity.hash("target-device-key".encodeToByteArray())
        val contextDigest = Identity.hash("route-context".encodeToByteArray())

        init {
            control.handler = { call -> control.reply(Canonical.encode(receipt(call))) }
        }

        fun current(owner: Any = screen, assignment: Any = activeAssignment,
                    digest: String = contextDigest, admin: AdminSession = session) =
            RouteAdvisoryResetScope(owner, admin, assignment, control.device, jkt, digest, boot)

        fun prepare() = checkNotNull(mailbox.prepare(current(), boot, elapsed))
        fun confirm(preview: RouteAdvisoryResetMailbox.Preview) = checkNotNull(mailbox.confirm(preview, current(), boot, elapsed))
        fun authorize(request: RouteAdvisoryResetRequest) =
            control.client.authorizeRouteAdvisoryReset(request, session, IdentityScope())

        fun receipt(call: AdminControlFixture.Call): JsonObject {
            val body = checkNotNull(call.body)
            val wire = Identity.objectJSON(body.decodeToString())
            return buildJsonObject {
                put("device", control.device)
                put("jkt", jkt)
                put("contextDigest", contextDigest)
                put("nonce", wire.getValue("requestId"))
                put("bodyHash", Identity.hash(body))
                put("issuedAtMs", control.oauth.wall)
                put("expiresAtMs", control.oauth.wall + 24_000)
            }
        }
    }
}
