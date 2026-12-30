package io.syn443.identity

import io.syn443.policy.Canonical
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test

class AdminInvitationProtocolTest {
    private val owner = Identity.random()
    private val grant = Identity.random()
    private val id = Identity.random()
    private val key = Identity.random()

    private fun issued(draft: AdminInvitationIssue, link: String) = Canonical.encode(buildJsonObject {
        put("id", id); put("version", 1); put("expires", draft.expires); put("link", link)
    })

    private fun view(expires: Long, state: String = "pending_approval", version: Long = 2,
                     recipient: String = owner, thumb: String = key) = Canonical.encode(buildJsonObject {
        put("id", id); put("owner", recipient); put("version", version); put("expires", expires)
        put("state", state); put("thumbprint", thumb); put("device", "")
    })

    private fun verify(f: AdminControlFixture, s: AdminSession, name: String): JsonObject {
        val call = f.calls.last()
        val body = checkNotNull(call.body)
        val envelope = Identity.objectJSON(body.decodeToString())
        assertEquals(JsonPrimitive("invite." + name), envelope["action"])
        assertEquals(1, envelope.getValue("version").jsonPrimitive.int)
        assertEquals("POST", call.method)
        assertEquals(f.oauth.metadata.apiOrigin + "/v1/control/action", call.url)
        assertEquals("application/json", call.headers["Content-Type"])
        assertEquals("DPoP " + s.accessToken, call.headers["Authorization"])
        assertEquals("no-store", call.headers["Cache-Control"])
        assertEquals(when (name) { "issue" -> 12_288; "recipient.get" -> 1024; else -> 2048 }, call.max)
        val claims = f.claims(call)
        assertEquals(JsonPrimitive(Identity.hash(body)), claims["req_hash"])
        assertEquals(JsonPrimitive(Identity.hash(s.accessToken.toByteArray())), claims["ath"])
        assertEquals(JsonPrimitive(call.url), claims["htu"])
        assertEquals(JsonPrimitive("POST"), claims["htm"])
        return envelope.getValue("payload").jsonObject
    }

    private fun recipient(at: Long, until: Long = at + 600, service: String = "synthetic-service",
                          revision: Long = 1, target: String = owner) = Canonical.encode(buildJsonObject {
        put("owner", target); put("grantHash", grant); put("serviceId", service)
        put("bootstrapRevision", revision); put("observedAt", at); put("maximumExpires", until)
    })

    @Test fun lookupPinsServiceAndCapsTheDraftBeforeSeparateIssue() {
        val f = AdminControlFixture()
        val session = f.login()
        val now = f.oauth.wall / 1000L
        f.beforeWrite = { assertTrue(it.hasDispatchCheck); it.admitRequestWrite() }
        f.handler = { f.reply(recipient(now, now + 74)) }
        val draft = f.client.resolveInvitation(owner, 10, session, IdentityScope())
        assertEquals(1, f.calls.size)
        assertEquals(buildJsonObject { put("owner", owner) }, verify(f, session, "recipient.get"))
        val lookup = Identity.objectJSON(checkNotNull(f.calls.single().body).decodeToString())
        assertNotEquals(lookup["requestId"], JsonPrimitive(draft.requestId))
        assertEquals("synthetic-service", draft.serviceId)
        assertEquals(owner, draft.owner); assertEquals(grant, draft.grantHash)
        assertEquals(1L, draft.revision); assertEquals(now + 74, draft.expires)
        assertTrue(draft.untilElapsedMs - draft.createdElapsedMs in 1L..73_000L)
        val link = f.signedInvitation()
        f.handler = { f.reply(issued(draft, link)) }
        val issued = f.client.issueInvitation(draft, session, IdentityScope())
        assertEquals(2, f.calls.size)
        val sent = verify(f, session, "issue")
        assertEquals(JsonPrimitive(grant), sent["grantHash"])
        assertEquals(JsonPrimitive(now + 74), sent["expires"])
        assertEquals(link, issued.result.link)
        f.handler = { f.reply(recipient(now - 3)) }
        val shorter = f.client.resolveInvitation(owner, 1, session, IdentityScope())
        assertEquals(now + 57, shorter.expires)
        f.handler = { f.reply(recipient(now + 3)) }
        assertEquals(now + 60, f.client.resolveInvitation(owner, 1, session, IdentityScope()).expires)
        assertEquals(4, f.calls.size)
    }

    @Test fun lookupRejectsMismatchedServiceClockAndExpiredAuthority() {
        val f = AdminControlFixture(lifetime = 300)
        val session = f.login()
        val now = f.oauth.wall / 1000L
        fun resolve() = f.client.resolveInvitation(owner, 4, session, IdentityScope())
        for ((target, minutes) in listOf(owner to 0, owner to 11, "invalid" to 3))
            AdminAuthFixture.failure(AdminFailure.INVALID_CONFIGURATION) {
                f.client.resolveInvitation(target, minutes, session, IdentityScope())
            }
        AdminAuthFixture.failure(AdminFailure.CANCELLED) {
            f.client.resolveInvitation(owner, 1, session, IdentityScope().apply { cancel() })
        }
        assertTrue(f.calls.isEmpty())
        val bad = listOf(recipient(now, now + 300, "other-service"),
            recipient(now, now + 300, revision = 2), recipient(now, now + 300, target = Identity.random()),
            recipient(now, now + 301), recipient(now - 21, now + 300), recipient(now + 33, now + 300))
        for (invalid in bad) {
            f.handler = { f.reply(invalid) }
            AdminAuthFixture.failure(AdminFailure.INVALID_REPLY) { resolve() }
        }
        f.handler = { f.reply(recipient(now, now + 1)) }
        AdminAuthFixture.failure(AdminFailure.CANCELLED) { resolve() }
        f.handler = { f.reply("""{"code":"catalog_reauthentication_required"}""", 403) }
        AdminAuthFixture.failure(AdminFailure.REAUTHENTICATE) { resolve() }
        assertEquals(bad.size + 2, f.calls.size)
    }

    @Test fun expiredRecipientReadCannotDispatchOrExtendAnIssue() {
        val f = AdminControlFixture()
        val session = f.login()
        val now = f.oauth.wall / 1000L
        f.handler = { f.reply(recipient(now, now + 12)) }
        val draft = f.client.resolveInvitation(owner, 1, session, IdentityScope())
        f.beforeWrite = { f.oauth.elapsed = draft.untilElapsedMs; it.admitRequestWrite() }
        AdminAuthFixture.failure(AdminFailure.CANCELLED) { f.client.issueInvitation(draft, session, IdentityScope()) }
        assertEquals(1, f.calls.size)
        f.beforeWrite = { f.oauth.elapsed += 20_000; it.admitRequestWrite() }
        AdminAuthFixture.failure(AdminFailure.CANCELLED) {
            f.client.resolveInvitation(owner, 2, session, IdentityScope())
        }
        assertEquals(1, f.calls.size)
    }

    @Test fun signedServicePreviewAndExactIssueRecoveryUseFreshProofs() {
        val f = AdminControlFixture()
        val session = f.login()
        val draft = f.client.prepareInvitation(owner, grant, 10, session)
        assertEquals("AdminInvitationIssue([redacted])", draft.toString())
        assertEquals(owner, draft.owner); assertEquals(1L, draft.revision)
        assertEquals("synthetic-service", draft.serviceId)
        assertEquals(f.oauth.wall / 1000 + 600, draft.expires)
        assertTrue(draft.untilElapsedMs > draft.createdElapsedMs)
        assertTrue(f.calls.isEmpty())
        f.beforeWrite = { assertTrue(it.hasDispatchCheck); it.admitRequestWrite() }
        f.handler = { throw DeliveryException(DeliveryFailure.EOF) }
        fun issue() = f.client.issueInvitation(draft, session, IdentityScope())
        AdminAuthFixture.failure(AdminFailure.TRANSPORT) { issue() }
        val original = f.calls.single()
        val payload = verify(f, session, "issue")
        assertEquals(JsonPrimitive(draft.expires), payload["expires"])
        assertEquals(JsonPrimitive("synthetic-service"), payload["serviceId"])
        assertEquals(JsonPrimitive(grant), payload["grantHash"])
        val link = f.signedInvitation()
        f.oauth.elapsed += 2_500
        f.handler = { f.reply(issued(draft, link)) }
        f.signHook = { f.signHook = null; AdminAuthFixture.failure(AdminFailure.CANCELLED) { issue() } }
        val found = issue()
        assertEquals("AdminInvitationSnapshot([redacted])", found.toString())
        assertEquals(link, found.result.link)
        assertEquals(id, found.result.id)
        assertEquals(2, f.calls.size)
        assertArrayEquals(original.body, f.calls.last().body)
        assertNotEquals(f.claims(original)["jti"], f.claims(f.calls.last())["jti"])
        AdminAuthFixture.failure(AdminFailure.CANCELLED) { issue() }
        AdminAuthFixture.failure(AdminFailure.CANCELLED) { f.client.revokeInvitation(found, session, IdentityScope()) }
        assertEquals(2, f.calls.size)
    }

    @Test fun confirmationAndWithdrawalAreBoundToOneLiveResponse() {
        val f = AdminControlFixture()
        val session = f.login()
        val expires = f.oauth.wall / 1000 + 400
        fun read(response: String): AdminInvitationSnapshot {
            f.handler = { f.reply(response) }
            val snapshot = f.client.inspectInvitation(id, session, IdentityScope())
            assertEquals(JsonPrimitive(1), verify(f, session, "get")["version"])
            return snapshot
        }
        val pending = read(view(expires))
        assertTrue(pending.receivedElapsedMs < pending.untilElapsedMs)
        f.handler = { f.reply(view(expires, "provisioning", 3)) }
        val approved = f.client.approveInvitation(pending, "000012", session, IdentityScope())
        val payload = verify(f, session, "approve")
        assertEquals(JsonPrimitive("000012"), payload["pairCode"])
        assertEquals(JsonPrimitive(key), payload["thumbprint"])
        assertEquals(JsonPrimitive(2), payload["version"])
        assertEquals("provisioning", approved.result.state)
        AdminAuthFixture.failure(AdminFailure.CANCELLED) { f.client.revokeInvitation(pending, session, IdentityScope()) }
        AdminAuthFixture.failure(AdminFailure.CANCELLED) { f.client.approveInvitation(approved, "000012", session, IdentityScope()) }
        AdminAuthFixture.failure(AdminFailure.CANCELLED) { f.client.revokeInvitation(approved, session, IdentityScope()) }
        val fresh = read(view(expires, "provisioning", 3))
        f.handler = { f.reply(view(expires, "revoked", 4)) }
        val withdrawn = f.client.revokeInvitation(fresh, session, IdentityScope())
        assertEquals("revoked", withdrawn.result.state)
        val revoke = verify(f, session, "revoke")
        assertEquals(setOf("id", "version"), revoke.keys)
        assertEquals(JsonPrimitive(3), revoke["version"])
        AdminAuthFixture.failure(AdminFailure.CANCELLED) { f.client.revokeInvitation(withdrawn, session, IdentityScope()) }
        assertEquals(4, f.calls.size)
        assertEquals(4, f.calls.map { f.claims(it)["jti"] }.toSet().size)
    }

    @Test fun mismatchedGrantKeyOrReceiptNeverPublishesAnInvitation() {
        val f = AdminControlFixture()
        val session = f.login()
        for (minutes in listOf(0, 11)) AdminAuthFixture.failure(AdminFailure.INVALID_CONFIGURATION) {
            f.client.prepareInvitation(owner, grant, minutes, session)
        }
        AdminAuthFixture.failure(AdminFailure.INVALID_CONFIGURATION) {
            f.client.prepareInvitation(owner, "invalid", 5, session)
        }
        val draft = f.client.prepareInvitation(owner, grant, 5, session)
        val foreign = AdminControlFixture()
        AdminAuthFixture.failure(AdminFailure.CANCELLED) { foreign.client.issueInvitation(draft, session, IdentityScope()) }
        assertTrue(foreign.calls.isEmpty())
        f.handler = { f.reply(issued(draft, foreign.signedInvitation())) }
        AdminAuthFixture.failure(AdminFailure.INVALID_REPLY) { f.client.issueInvitation(draft, session, IdentityScope()) }
        val expires = draft.expires
        for (invalid in listOf(view(expires, "provisioning", 3, recipient = Identity.random()),
            view(expires, "provisioning", 3, thumb = Identity.random()), view(expires, "provisioning", 2),
            view(expires + 1, "provisioning", 3), view(expires, "revoked", 3))) {
            f.handler = { f.reply(view(expires)) }
            val pending = f.client.inspectInvitation(id, session, IdentityScope())
            f.handler = { f.reply(invalid) }
            AdminAuthFixture.failure(AdminFailure.INVALID_REPLY) {
                f.client.approveInvitation(pending, "000001", session, IdentityScope())
            }
            AdminAuthFixture.failure(AdminFailure.CANCELLED) {
                f.client.approveInvitation(pending, "000001", session, IdentityScope())
            }
        }
        assertEquals(11, f.calls.size)
    }

    @Test fun invitationAuthorityExpiresAtWriteAndIsNeverExtendedByAClockRollback() {
        val f = AdminControlFixture()
        val session = f.login()
        val expires = f.oauth.wall / 1000 + 20
        f.handler = { f.reply(view(expires)) }
        val pending = f.client.inspectInvitation(id, session, IdentityScope())
        f.beforeWrite = { f.oauth.elapsed = pending.untilElapsedMs; it.admitRequestWrite() }
        AdminAuthFixture.failure(AdminFailure.CANCELLED) {
            f.client.approveInvitation(pending, "002031", session, IdentityScope())
        }
        assertEquals(1, f.calls.size)
        f.beforeWrite = null
        f.oauth.elapsed += 2_000
        f.handler = { f.reply(view(expires, "expired", 4)) }
        val expired = f.client.inspectInvitation(id, session, IdentityScope())
        assertEquals(0L, expired.untilElapsedMs)
        val draft = f.client.prepareInvitation(owner, grant, 1, session)
        f.beforeWrite = { f.oauth.elapsed = draft.createdElapsedMs + 20_000; it.admitRequestWrite() }
        AdminAuthFixture.failure(AdminFailure.CANCELLED) {
            f.client.issueInvitation(draft, session, IdentityScope())
        }
        assertEquals(2, f.calls.size)
        val moved = f.client.prepareInvitation(owner, grant, 1, session)
        f.oauth.elapsed -= 1
        AdminAuthFixture.failure(AdminFailure.CANCELLED) { f.client.issueInvitation(moved, session, IdentityScope()) }
        assertEquals(2, f.calls.size)
    }

    @Test fun invitationScopeChangeAndMfaDenialCannotReuseAnExistingReview() {
        val f = AdminControlFixture()
        val session = f.login()
        val expires = f.oauth.wall / 1000 + 60
        f.handler = { f.reply(view(expires)) }
        val pending = f.client.inspectInvitation(id, session, IdentityScope())
        f.handler = { f.reply("""{"code":"catalog_reauthentication_required"}""", 403) }
        AdminAuthFixture.failure(AdminFailure.REAUTHENTICATE) { f.client.revokeInvitation(pending, session, IdentityScope()) }
        AdminAuthFixture.failure(AdminFailure.CANCELLED) { f.client.revokeInvitation(pending, session, IdentityScope()) }
        val draft = f.client.prepareInvitation(owner, grant, 3, session)
        f.signHook = { f.enabled = false }
        AdminAuthFixture.failure(AdminFailure.REAUTHENTICATE) { f.client.issueInvitation(draft, session, IdentityScope()) }
        assertEquals(2, f.calls.size)
        f.enabled = true; f.signHook = null
        f.handler = { f.reply(view(expires)).also { session.retire() } }
        AdminAuthFixture.failure(AdminFailure.REAUTHENTICATE) { f.client.inspectInvitation(id, session, IdentityScope()) }
        assertEquals(3, f.calls.size)
    }
}
