package io.syn443.identity

import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import io.syn443.policy.VerifiedLocalTrialPermit
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Locale
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test

class LocalTrialConfirmationTest {
    private companion object {
        const val REVIEW = "/v1/device/local-trial/review"
        const val DELIVERY = "/v1/device/local-trial/delivery"
        fun digest(value: String) = Identity.hash(value.toByteArray())
        fun reject(call: () -> Unit) = assertThrows(AuthException::class.java) { call() }
    }

    private class Fixture {
        val f = LocalTrialIntentFixture()
        var session = f.current
        var owner = f.owner
        var baseline = f.baseline
        var boot = f.boot
        var elapsed = f.elapsed
        val witnessNonce = digest("prior-witness")
        private val receipt = LocalTrialReceipt(f.receipt.witnessId, f.receipt.expiresAtMs, f.receipt.time,
            session, f.intent.witness, witnessNonce)
        private val admission = LocalTrialAdmission(f.intent, receipt, f.admissionUntilMs, receipt.time)
        val paths = mutableListOf<String>()
        val claims = mutableListOf<JsonObject>()
        val buffers = mutableListOf<ByteArray>()
        var consumed = 0
        var beforeWrite: () -> Unit = {}
        var review = f.review
        var compact = f.permit

        init { check(f.intent.claimAdmission()) }

        fun response(path: String, challenge: String? = null, offset: Long = 0): Reply {
            val date = DateTimeFormatter.ofPattern("EEE, dd MMM uuuu HH:mm:ss 'GMT'", Locale.US)
                .withZone(ZoneOffset.UTC).format(Instant.ofEpochMilli(f.nowMs + elapsed - f.elapsed + offset))
            val headers = mutableMapOf("content-type" to listOf("application/json"),
                "cache-control" to listOf("no-store"), "date" to listOf(date))
            val body = when {
                challenge != null -> {
                    headers["dpop-nonce"] = listOf(challenge)
                    """{"code":"use_dpop_nonce"}"""
                }
                path == REVIEW -> with(review) {
                    buildJsonObject {
                        put("schemaVersion", 1)
                        put("admissionId", admissionId)
                        put("adminIntentHash", adminIntentHash)
                        put("previewHash", previewHash)
                        put("proposalHash", proposalHash)
                        put("authorizationBinding", authorizationBinding)
                        put("candidateContentHash", candidateContentHash)
                        put("createdAtMs", createdAtMs)
                        put("trialUntilMs", trialUntilMs)
                        put("restoreUntilMs", restoreUntilMs)
                        put("trialAuthorityUntilMs", trialAuthorityUntilMs)
                        put("baselineAuthorityUntilMs", baselineAuthorityUntilMs)
                    }.toString()
                }
                else -> """{"schemaVersion":1,"permit":"$compact","candidate":"${Identity.encode(f.candidateBytes)}"}"""
            }
            return Reply(if (challenge == null) 200 else 401, headers, body.toByteArray())
        }

        var answer: (String) -> Reply = { response(it) }
        val api = AuthProtocol(f.bootstrap, f.key, IdentityExchange { method, url, headers, raw, child, max ->
            val path = url.removePrefix(f.bootstrap.apiOrigin)
            assertTrue(path == REVIEW || path == DELIVERY)
            assertEquals("POST", method)
            assertEquals(if (path == REVIEW) 1024 else LocalTrialDelivery.MAX_REPLY, max)
            val bytes = requireNotNull(raw)
            buffers += bytes
            beforeWrite()
            child.admitRequestWrite()
            assertTrue(bytes.contentEquals(f.intent.witness.bytes()))
            assertTrue(headers["Authorization"] == "DPoP " + f.current.session.accessToken)
            val payload = headers.getValue("DPoP").split('.')[1]
            val proof = Identity.objectJSON(Policy.utf8(Policy.decode64(payload)))
            assertEquals(JsonPrimitive(url), proof["htu"])
            assertEquals(JsonPrimitive(method), proof["htm"])
            assertEquals(JsonPrimitive(Identity.hash(bytes)), proof["req_hash"])
            claims += proof
            paths += path
            answer(path).also { buffers += it.body }
        }, { boot }, { elapsed }, { elapsed += it })

        fun inspect() = api.inspectLocalTrial(session, IdentityScope(), admission, { owner }, { baseline }) { _, _ -> }

        fun issue(after: (LocalTrialConfirmation) -> Unit = {}): LocalTrialConfirmation {
            val inspection = inspect()
            return api.readReviewedLocalTrial(session, IdentityScope(), inspection, { owner }, { baseline },
                { _, _ -> }) { permit, _, bytes, observed ->
                buffers += bytes
                inspection.confirmation(permit, observed).also(after)
            }
        }

        fun read(ticket: LocalTrialConfirmation, scope: IdentityScope = IdentityScope(),
                 after: () -> Unit = {}) = api.readConfirmedLocalTrial(session, scope, ticket,
            { owner }, { baseline }, { _, _ -> }) { permit, binding, bytes, observed ->
            consumed++
            buffers += bytes
            assertEquals(f.binding, binding)
            assertTrue(bytes.contentEquals(f.candidateBytes))
            assertEquals(ticket.permitHash, permit.permitHash)
            assertTrue(permit.matchesCandidate(bytes))
            after()
            observed
        }

        fun erased() {
            assertTrue(buffers.isNotEmpty())
            for (bytes in buffers) assertTrue(bytes.all { it == 0.toByte() })
        }
    }

    @Test fun confirmationUsesFreshProofsAndOnlyTheOriginalWitness() {
        val x = Fixture()
        val r = digest("fresh-review")
        val d = digest("fresh-delivery")
        val ticket = x.issue()
        assertEquals("LocalTrialConfirmation([redacted])", ticket.toString())
        assertEquals(digest(x.f.expectedTrial), ticket.trialHash)
        assertEquals(digest(x.f.permit), ticket.permitHash)
        assertEquals(x.f.review.candidateContentHash, ticket.candidateContentHash)
        assertEquals(x.f.review.trialUntilMs, ticket.trialUntilMs)
        assertEquals(x.f.review.restoreUntilMs, ticket.restoreUntilMs)
        x.erased()
        x.elapsed += 2_000
        x.answer = { path ->
            val challenge = when (x.paths.size) {
                3 -> r
                5 -> d
                else -> null
            }
            x.response(path, challenge)
        }
        x.read(ticket)
        reject { x.read(ticket) }
        assertEquals(1, x.consumed)
        assertEquals(listOf(REVIEW, DELIVERY, REVIEW, REVIEW, DELIVERY, DELIVERY), x.paths)
        assertEquals(6, x.claims.map { it.getValue("jti") }.toSet().size)
        assertTrue(listOf(x.witnessNonce, x.witnessNonce, x.session.session.nonce, r, r, d) ==
            x.claims.map { it.getValue("nonce").jsonPrimitive.content })
        x.erased()
    }

    @Test fun confirmationRequiresTheExactSuccessfulDeliveryCallback() {
        val x = Fixture()
        val inspection = x.inspect()
        val separate = VerifiedLocalTrialPermit.verify(x.f.permit, x.f.expectedTrial, x.f.bootstrap.roots,
            x.f.binding, x.f.now.lowerMs, x.f.now.upperMs)
        reject { inspection.confirmation(separate, x.f.current.time) }
        val (permit, time) = x.api.readReviewedLocalTrial(x.session, IdentityScope(), inspection,
            { x.owner }, { x.baseline }, { _, _ -> }) { verified, _, _, observed -> verified to observed }
        reject { inspection.confirmation(separate, time) }
        reject { inspection.confirmation(permit, time.copy()) }
        val ticket = inspection.confirmation(permit, time)
        reject { inspection.confirmation(permit, time) }
        x.read(ticket)
        assertEquals(1, x.consumed)
        x.erased()

        for (error in listOf(false, true)) {
            val y = Fixture()
            lateinit var pending: LocalTrialConfirmation
            reject {
                y.issue {
                    pending = it
                    if (error) throw AuthException(AuthFailure.CANCELLED)
                    y.f.family.close() // Final check after returning from the consumer.
                }
            }
            reject { y.read(pending) }
            assertEquals(listOf(REVIEW, DELIVERY), y.paths)
            assertEquals(0, y.consumed)
            y.erased()
        }
        val z = Fixture()
        val premature = z.issue { reject { z.read(it) } }
        reject { z.read(premature) }
        assertEquals(listOf(REVIEW, DELIVERY), z.paths)
    }

    @Test fun confirmationRetiresOnCancellationOrAuthorityChange() {
        for (change in 0..8) {
            val x = Fixture()
            val ticket = x.issue()
            val scope = IdentityScope()
            val s = x.session.session
            when (change) {
                0 -> ticket.invalidate()
                1 -> scope.cancel()
                2 -> x.f.family.close()
                3 -> x.owner = with(x.owner) { AdminLayerOwnership(serviceHash, actor, apiOrigin, time, bootCount,
                    observedElapsedMs, sessionUntilElapsedMs, legacyServiceHash, AdminSessionFamily()) }
                4 -> x.session = x.session.copy(session = s.copy(nonce = digest("other")))
                5 -> x.session = x.session.copy(session = s.copy(accessToken = digest("rotated")))
                6 -> x.session = x.session.copy(session = s.copy(generation = s.generation + 1))
                7 -> x.boot++
                else -> x.baseline = x.baseline.copy(activationGeneration = x.baseline.activationGeneration + 1)
            }
            reject { x.read(ticket, scope) }
            x.session = x.f.current
            x.owner = x.f.owner
            x.boot = x.f.boot
            x.baseline = x.f.baseline
            reject { x.read(ticket) }
            assertEquals(listOf(REVIEW, DELIVERY), x.paths)
            assertEquals(0, x.consumed)
            x.erased()
        }
    }

    @Test fun confirmationRejectsChangedReviewOrResignedPermit() {
        for (change in 0..3) {
            val x = Fixture()
            val ticket = x.issue()
            x.review = with(x.review) {
                when (change) {
                    0 -> copy(candidateContentHash = Policy.hash("changed"))
                    1 -> copy(baselineAuthorityUntilMs = baselineAuthorityUntilMs - 1)
                    2 -> copy(trialAuthorityUntilMs = trialAuthorityUntilMs - 1)
                    else -> copy(restoreUntilMs = restoreUntilMs - 1_000)
                }
            }
            // Each edited review remains independently admissible for this intent.
            x.f.intent.bind(x.review, x.f.receipt, x.session, x.owner, x.baseline, x.f.now, x.f.admissionUntilMs)
            reject { x.read(ticket) }
            assertEquals(listOf(REVIEW, DELIVERY, REVIEW), x.paths)
            assertEquals(0, x.consumed)
            x.erased()
        }

        val y = Fixture()
        val ticket = y.issue()
        y.elapsed += 2_000
        y.compact = y.f.keys.sign(buildJsonObject {
            put("schemaVersion", 1)
            put("audience", "syn443-local-trial")
            put("scope", "configuration.local-trial.v1")
            put("trialHash", ticket.trialHash)
            put("issuedAtMs", y.f.nowMs + 1_000)
            put("trial", Canonical.parse(y.f.expectedTrial))
        }, buildJsonObject {
            put("alg", "ES256")
            put("kid", "test-root")
            put("typ", "syn443-local-trial+jws")
        })
        val changed = VerifiedLocalTrialPermit.verify(y.compact, y.f.expectedTrial, y.f.bootstrap.roots,
            y.f.binding, y.f.nowMs + 2_000, y.f.nowMs + 3_000)
        assertEquals(ticket.trialHash, changed.trialHash)
        assertNotEquals(ticket.permitHash, changed.permitHash)
        reject { y.read(ticket) }
        y.compact = y.f.permit
        reject { y.read(ticket) }
        assertEquals(listOf(REVIEW, DELIVERY, REVIEW, DELIVERY), y.paths)
        assertEquals(0, y.consumed)
        y.erased()
    }

    @Test fun confirmationCarriesTheFinalClockAcrossChallenges() {
        val x = Fixture()
        x.answer = { x.response(it, offset = if (it == DELIVERY) 10_000 else 0) }
        val ticket = x.issue()
        // The next HTTP Date rounds back to the edge of the previous interval.
        x.answer = { x.response(it, offset = 9_000) }
        val observed = x.read(ticket)
        assertEquals(x.f.nowMs + 10_000, observed.lowerMs)
        assertEquals(x.f.nowMs + 11_000, observed.upperMs)

        for (atIssue in listOf(false, true)) {
            val a = Fixture()
            val newer = with(a.owner) {
                AdminLayerOwnership(serviceHash, actor, apiOrigin, TimeWindow(time.lowerMs, time.upperMs + 4_000),
                    bootCount, observedElapsedMs, sessionUntilElapsedMs, legacyServiceHash, a.f.family)
            }
            if (atIssue) a.owner = newer
            val h = a.issue()
            a.owner = if (atIssue) a.f.owner else newer
            assertEquals(newer.time.upperMs, a.read(h).upperMs)
        }

        for (rollback in listOf(false, true)) {
            val y = Fixture()
            y.answer = { y.response(it, offset = if (it == DELIVERY) 10_000 else 0) }
            val stale = y.issue { y.elapsed += 300 }
            if (rollback) y.elapsed-- else y.elapsed += 48_700
            reject { y.read(stale) }
            assertEquals(listOf(REVIEW, DELIVERY), y.paths)
        }
        for (path in listOf(REVIEW, DELIVERY)) {
            val z = Fixture()
            val until = z.issue()
            z.elapsed += 30_000
            z.answer = {
                if (it == path) z.response(it, digest("late-challenge"), 29_000) else z.response(it)
            }
            reject { z.read(until) }
            // The challenge upper bound reaches the exact deadline. No retry.
            assertEquals(if (path == REVIEW) 3 else 4, z.paths.size)
            assertEquals(0, z.consumed)
            z.erased()
        }
    }

    @Test fun confirmationFencesBothWritesAndConcurrentUse() {
        for (position in 2..3) for (detach in listOf(false, true)) {
            val x = Fixture()
            val ticket = x.issue()
            x.beforeWrite = {
                if (x.paths.size == position) {
                    if (detach) ticket.invalidate() else x.baseline = x.baseline.copy()
                }
            }
            reject { x.read(ticket) }
            assertEquals(position, x.paths.size)
            assertEquals(0, x.consumed)
            x.erased()
        }
        val y = Fixture()
        val ticket = y.issue()
        y.beforeWrite = {
            y.beforeWrite = {}
            val second = FutureTask { reject { y.read(ticket) }.reason }
            Thread(second).start()
            assertEquals(AuthFailure.INVALID_REPLY, second.get(5, TimeUnit.SECONDS))
        }
        y.read(ticket)
        assertEquals(listOf(REVIEW, DELIVERY, REVIEW, DELIVERY), y.paths)
        assertEquals(1, y.consumed)
        y.erased()

        val z = Fixture()
        val late = z.issue()
        reject { z.read(late) { late.invalidate() } }
        assertEquals(1, z.consumed)
        z.erased()
    }
}
