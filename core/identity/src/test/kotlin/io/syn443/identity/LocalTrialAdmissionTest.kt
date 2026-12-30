package io.syn443.identity

import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test

class LocalTrialAdmissionTest {
    private val now = AdminAuthFixture.NOW / 1000L
    private val strong = mapOf(
        "acr" to JsonPrimitive(AdminBootstrap.ASSURANCE_ACR),
        "amr" to JsonArray(listOf(JsonPrimitive("pwd"), JsonPrimitive("otp"))),
        "auth_time" to JsonPrimitive(now),
    )

    /** Sign the requested access claims with the fixture issuer. The original
     * login is deliberately fresh even when the new access JWT lacks MFA. */
    private inner class Attempt(claims: Map<String, JsonElement> = strong) {
        val admin = AdminControlFixture()
        val session: AdminSession
        val x: LocalTrialIntentFixture
        var foreground = true

        init {
            val first = admin.login()
            val issuer = admin.client.discover(IdentityScope())
            admin.oauth.handler = { call ->
                if (call.url.endsWith("/token")) admin.oauth.tokens(includeId = false, accessChanges = claims)
                else admin.oauth.normal(call)
            }
            session = admin.client.refresh(first, issuer, IdentityScope())
            x = LocalTrialIntentFixture(admin.client.layerOwnership(session))
            admin.beforeWrite = {
                assertTrue(it.hasDispatchCheck)
                it.admitRequestWrite()
                it.checkDispatch()
            }
            admin.handler = { answer() }
        }

        fun wire(id: String = x.intent.admissionId, until: Long = x.admissionUntilMs) =
            """{"schemaVersion":1,"admissionId":"$id","expiresAtMs":$until}"""

        fun answer(body: String = wire(), headers: Map<String, List<String>> = emptyMap()) =
            admin.reply(body, headers = mapOf("cache-control" to listOf("no-store")) + headers)

        fun send(receipt: LocalTrialReceipt = x.receipt, current: AdminSession = session) =
            admin.client.admitLocalTrial(x.intent, receipt, current, IdentityScope()) { owner, window ->
                if (foreground) x.intent.checkCurrent(x.current, owner, x.baseline, window)
                foreground
            }
    }

    @Test fun admissionBindsCanonicalWitnessAndOneFreshAdminProof() {
        val a = Attempt()
        val x = a.x
        val admin = a.admin
        val signatures = admin.signatures
        val result = a.send()
        assertSame(x.intent, result.intent)
        assertSame(x.receipt, result.receipt)
        assertEquals(x.admissionUntilMs, result.expiresAtMs)
        assertEquals("LocalTrialAdmission([redacted])", result.toString())
        assertTrue(result.time.upperMs >= x.receipt.time.upperMs)
        val call = admin.calls.single()
        assertEquals("POST", call.method)
        assertEquals(x.owner.apiOrigin + "/v1/control/action", call.url)
        assertEquals(setOf("Cache-Control", "Content-Type", "Authorization", "DPoP"), call.headers.keys)
        assertEquals("application/json", call.headers["Content-Type"])
        assertEquals("no-store", call.headers["Cache-Control"])
        assertTrue(call.headers["Authorization"] == "DPoP " + a.session.accessToken)
        assertEquals(1024, call.max)
        val body = checkNotNull(call.body)
        val intent = x.intent
        val payload = """{"previewHash":"${intent.previewHash}","previewId":"${intent.previewId}","schemaVersion":1,"trialId":"${intent.witness.trialId}","witnessId":"${x.receipt.witnessId}"}"""
        val expected = """{"action":"configuration.local-trial.v1","payload":$payload,"requestId":"${intent.admissionRequestId}","version":1}"""
        assertArrayEquals(expected.toByteArray(), body)
        val proof = admin.claims(call)
        assertEquals(JsonPrimitive(call.url), proof["htu"])
        assertEquals(JsonPrimitive("POST"), proof["htm"])
        assertEquals(JsonPrimitive(Identity.hash(body)), proof["req_hash"])
        assertEquals(JsonPrimitive(Identity.hash(a.session.accessToken.toByteArray())), proof["ath"])
        assertTrue(AdminIdentity.digest(proof.getValue("jti").jsonPrimitive.content))
        assertFalse("nonce" in proof)
        AdminAuthFixture.failure(AdminFailure.CANCELLED) { a.send() }
        assertEquals(signatures + 1, admin.signatures)
        assertEquals(1, admin.calls.size)
    }

    @Test fun admissionRequiresSignedFreshMobileMfa() {
        for (claims in listOf(
            strong - "auth_time", strong + ("acr" to JsonPrimitive("other")),
            strong + ("amr" to JsonArray(listOf(JsonPrimitive("pwd")))),
            strong + ("amr" to JsonArray(List(2) { JsonPrimitive("otp") })),
            strong + ("auth_time" to JsonPrimitive(now + 31)),
            strong + ("auth_time" to JsonPrimitive(now - 599)),
        )) {
            val a = Attempt(claims)
            AdminAuthFixture.failure(AdminFailure.REAUTHENTICATE) { a.send() }
            assertTrue(a.admin.calls.isEmpty())
        }
        for (method in listOf("webauthn", "hwk")) {
            val a = Attempt(strong + ("amr" to JsonArray(listOf(JsonPrimitive(method)))))
            assertEquals(a.x.admissionUntilMs, a.send().expiresAtMs)
        }
        val expiring = Attempt(strong + ("auth_time" to JsonPrimitive(now - 598)))
        expiring.admin.beforeWrite = { scope ->
            scope.admitRequestWrite()
            expiring.admin.oauth.elapsed += 1000
            scope.checkDispatch()
        }
        AdminAuthFixture.failure(AdminFailure.REAUTHENTICATE) { expiring.send() }
        assertTrue(expiring.admin.calls.isEmpty())
        val excessive = Attempt(strong + ("auth_time" to JsonPrimitive(now - 540)))
        AdminAuthFixture.failure(AdminFailure.INVALID_REPLY) { excessive.send() }
        assertEquals(1, excessive.admin.calls.size)
    }

    @Test fun admissionFencesOwnerAndForegroundAtEveryWriteAndAfterReply() {
        val initial = Attempt()
        val s = initial.session
        val other = AdminSession(s.accessToken, s.refreshToken, s.subject, s.keyThumbprint, s.authority,
            s.bootCount, s.accessUntilElapsedMs, s.sessionUntilElapsedMs, s.time, s.originalNonce)
        AdminAuthFixture.failure(AdminFailure.INVALID_REPLY) { initial.send(current = other) }
        assertTrue(initial.admin.calls.isEmpty())
        for (stage in listOf("hidden", "signed", "headers", "body", "received")) {
            val a = Attempt()
            when (stage) {
                "hidden" -> a.foreground = false
                "signed" -> a.admin.signHook = { a.foreground = false }
                "headers" -> a.admin.beforeWrite = { a.foreground = false; it.admitRequestWrite() }
                "body" -> a.admin.beforeWrite = { it.admitRequestWrite(); a.foreground = false; it.checkDispatch() }
                "received" -> a.admin.handler = { a.foreground = false; a.answer() }
            }
            AdminAuthFixture.failure(AdminFailure.CANCELLED) { a.send() }
            assertEquals(if (stage == "received") 1 else 0, a.admin.calls.size)
        }
        val loggedOut = Attempt()
        loggedOut.admin.handler = { loggedOut.session.retire(); loggedOut.answer() }
        AdminAuthFixture.failure(AdminFailure.REAUTHENTICATE) { loggedOut.send() }
        assertEquals(1, loggedOut.admin.calls.size)
    }

    @Test fun admissionRejectsForeignWitnessAndDivergentOrExpiredClocks() {
        val a = Attempt()
        val x = a.x
        val r = x.receipt
        fun receipt(
            submitted: SessionReply = r.submitted, witness: LocalTrialWitness = r.witness,
            time: TrustedTime = r.time, until: Long = r.expiresAtMs,
        ) = LocalTrialReceipt(r.witnessId, until, time, submitted, witness, r.nonce)
        val foreign = LocalTrialIntentFixture(x.owner)
        val changed = r.submitted.copy(session = r.submitted.session.copy(generation = r.submitted.session.generation + 1))
        for (invalid in listOf(
            receipt(witness = foreign.intent.witness), receipt(submitted = changed),
            receipt(time = r.time.copy(boot = r.time.boot + 1)),
            receipt(time = r.time.copy(elapsedMs = r.time.elapsedMs + 1)),
            receipt(time = r.time.copy(lowerMs = r.time.lowerMs + 32_000, upperMs = r.time.upperMs + 32_000)),
            receipt(until = x.owner.time.upperMs),
            receipt(until = r.time.upperMs + 180_001L),
        )) AdminAuthFixture.failure(AdminFailure.INVALID_REPLY) { a.send(invalid) }
        assertTrue(a.admin.calls.isEmpty())
        val advanced = r.time.copy(lowerMs = r.time.lowerMs + 5000, upperMs = r.time.upperMs + 5000)
        AdminAuthFixture.failure(AdminFailure.INVALID_REPLY) { a.send(receipt(time = advanced, until = advanced.upperMs)) }
        assertTrue(a.admin.calls.isEmpty())
        // The local review ends one second before this witness. Even a live
        // device check must not let the next HTTP write cross that boundary.
        val boundary = Attempt()
        boundary.admin.oauth.elapsed += 80_000
        var checkingBody = false
        boundary.admin.beforeWrite = {
            it.admitRequestWrite()
            checkingBody = true
            it.checkDispatch()
        }
        AdminAuthFixture.failure(AdminFailure.INVALID_REPLY) {
            boundary.admin.client.admitLocalTrial(boundary.x.intent, boundary.x.receipt, boundary.session, IdentityScope()) { _, _ ->
                if (checkingBody) boundary.admin.oauth.elapsed += 8_000
                true
            }
        }
        assertTrue(boundary.admin.calls.isEmpty())
        val delayed = Attempt()
        delayed.admin.handler = {
            delayed.admin.oauth.elapsed += 3000
            delayed.answer(delayed.wire(until = delayed.x.nowMs + 3000))
        }
        AdminAuthFixture.failure(AdminFailure.INVALID_REPLY) { delayed.send() }
        assertEquals(1, delayed.admin.calls.size)
    }

    @Test fun admissionRejectsMutatedReceiptsAndUnsafeFraming() {
        val mutations = listOf<(Attempt) -> Reply>(
            { it.answer(it.wire(id = LocalTrialIntentFixture.hash("other-admission"))) },
            { it.answer(it.wire(until = it.x.receipt.expiresAtMs + 1)) },
            { it.answer(it.wire(until = it.x.owner.time.upperMs)) },
            { it.answer(it.wire().replace("\"schemaVersion\":1", "\"schemaVersion\":\"1\"")) },
            { it.answer(it.wire().replaceFirst("{", "{\"schemaVersion\":1,")) },
            { it.answer(it.wire().replaceFirst("{", "{\"accepted\":true,")) },
            { it.answer(" ".repeat(1025)) },
            { it.answer(headers = mapOf("cache-control" to listOf("public"))) },
            { it.answer(headers = mapOf("content-type" to listOf("text/plain"))) },
            { it.answer(headers = mapOf("set-cookie" to listOf("invalid"))) },
            { it.answer(headers = mapOf("content-length" to listOf("1"))) },
            { it.answer(headers = mapOf("dpop-nonce" to listOf("invalid"))) },
        )
        for (mutate in mutations) {
            val a = Attempt()
            a.admin.handler = { mutate(a) }
            AdminAuthFixture.failure(AdminFailure.INVALID_REPLY) { a.send() }
            assertEquals(1, a.admin.calls.size)
        }
    }

    @Test fun admissionNeverRetriesAfterLostOrRejectedResponse() {
        for (failure in listOf(AdminFailure.TRANSPORT, AdminFailure.CONFLICT, AdminFailure.REAUTHENTICATE)) {
            val a = Attempt()
            val oauthCalls = a.admin.oauth.calls.size
            val signatures = a.admin.signatures
            a.admin.handler = {
                when (failure) {
                    AdminFailure.CONFLICT -> a.admin.reply("""{"code":"catalog_revision_conflict"}""", 409)
                    AdminFailure.REAUTHENTICATE -> a.admin.reply("""{"code":"catalog_reauthentication_required"}""", 403)
                    else -> throw DeliveryException(DeliveryFailure.TRANSPORT)
                }
            }
            AdminAuthFixture.failure(failure) { a.send() }
            AdminAuthFixture.failure(AdminFailure.CANCELLED) { a.send() }
            assertEquals(1, a.admin.calls.size)
            assertEquals(signatures + 1, a.admin.signatures)
            assertEquals(oauthCalls, a.admin.oauth.calls.size)
        }
    }
}
