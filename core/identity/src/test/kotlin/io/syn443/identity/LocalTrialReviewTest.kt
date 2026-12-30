package io.syn443.identity

import io.syn443.policy.Canonical
import io.syn443.policy.LocalTrialBinding
import io.syn443.policy.Policy
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Locale
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test

class LocalTrialReviewTest {
    private companion object {
        const val REVIEW = "/v1/device/local-trial/review"
        const val DELIVERY = "/v1/device/local-trial/delivery"
        fun digest(text: String) = Identity.hash(text.toByteArray(Charsets.UTF_8))
    }

    private class Fixture {
        val f = LocalTrialIntentFixture()
        var boot = f.boot
        var elapsed = f.elapsed
        var baseline = f.baseline
        var owner = f.owner
        var session = f.current
        var admission = LocalTrialAdmission(f.intent, f.receipt, f.admissionUntilMs, f.receipt.time)
        val scope = IdentityScope()
        var active = true
        var inspections = 0
        val paths = mutableListOf<String>()
        val claims = mutableListOf<JsonObject>()
        val buffers = mutableListOf<ByteArray>()
        val pauses = mutableListOf<Long>()
        var delay: (Long) -> Unit = { elapsed += it }
        var beforeWrite: () -> Unit = {}
        var afterRead: (LocalTrialBinding) -> Unit = {}

        fun summary(offset: Long = 0L) = with(f.review) {
            buildJsonObject {
                put("schemaVersion", 1)
                put("admissionId", admissionId)
                put("adminIntentHash", adminIntentHash)
                put("previewHash", previewHash)
                put("proposalHash", proposalHash)
                put("authorizationBinding", authorizationBinding)
                put("candidateContentHash", candidateContentHash)
                put("createdAtMs", createdAtMs + offset)
                put("trialUntilMs", trialUntilMs + offset)
                put("restoreUntilMs", restoreUntilMs + offset)
                put("trialAuthorityUntilMs", trialAuthorityUntilMs)
                put("baselineAuthorityUntilMs", baselineAuthorityUntilMs)
            }.toString()
        }

        fun signed(created: Long = 0L, issued: Long = created): String {
            val shifted = buildJsonObject {
                Canonical.parse(f.expectedTrial).jsonObject.forEach { (key, value) ->
                    if (key in setOf("createdAtMs", "trialUntilMs", "restoreUntilMs")) {
                        put(key, value.jsonPrimitive.long + created)
                    } else put(key, value)
                }
            }
            return f.keys.sign(buildJsonObject {
                put("schemaVersion", 1)
                put("audience", "syn443-local-trial")
                put("scope", "configuration.local-trial.v1")
                put("trialHash", digest(Canonical.encode(shifted)))
                put("issuedAtMs", f.nowMs + issued)
                put("trial", shifted)
            }, buildJsonObject {
                put("alg", "ES256")
                put("kid", "test-root")
                put("typ", "syn443-local-trial+jws")
            })
        }

        fun envelope(compact: String = f.permit, bytes: ByteArray = f.candidateBytes) =
            """{"schemaVersion":1,"permit":"$compact","candidate":"${Identity.encode(bytes)}"}"""

        fun response(text: String, status: Int = 200, extra: Map<String, List<String>> = emptyMap(),
                     dateOffset: Long = 0L) =
            Reply(status, mapOf("content-type" to listOf("application/json"), "cache-control" to listOf("no-store"),
                "date" to listOf(DateTimeFormatter.ofPattern("EEE, dd MMM uuuu HH:mm:ss 'GMT'", Locale.US)
                    .withZone(ZoneOffset.UTC).format(Instant.ofEpochMilli(f.nowMs + elapsed - f.elapsed + dateOffset)))) + extra,
                text.toByteArray(Charsets.UTF_8))

        fun nonce(value: String) = response("""{"code":"use_dpop_nonce"}""", 401,
            mapOf("dpop-nonce" to listOf(value)))

        var answer: (String) -> Reply = { response(if (it == REVIEW) summary() else envelope()) }
        val client = AuthProtocol(f.bootstrap, f.key, IdentityExchange { method, url, headers, raw, child, max ->
            val path = url.removePrefix(f.bootstrap.apiOrigin)
            assertTrue(path == REVIEW || path == DELIVERY)
            assertEquals("POST", method)
            assertEquals(if (path == REVIEW) 1024 else 353_718, max)
            val bytes = requireNotNull(raw)
            buffers += bytes
            beforeWrite()
            child.admitRequestWrite()
            paths += path
            assertTrue(bytes.contentEquals(f.intent.witness.bytes()))
            assertTrue(headers["Authorization"] == "DPoP " + f.current.session.accessToken)
            val encoded = headers.getValue("DPoP").split('.')[1]
            val proof = Identity.objectJSON(Policy.utf8(Policy.decode64(encoded)))
            assertEquals(JsonPrimitive(url), proof["htu"])
            assertEquals(JsonPrimitive(method), proof["htm"])
            assertEquals(JsonPrimitive(Identity.hash(bytes)), proof["req_hash"])
            claims += proof
            answer(path).also { buffers += it.body }
        }, { boot }, { elapsed }, { pauses += it; delay(it) })

        private fun guard(count: Int, at: Long) {
            assertEquals(boot, count)
            assertEquals(elapsed, at)
            if (!active) throw AuthException(AuthFailure.CANCELLED)
        }

        fun inspect() = client.inspectLocalTrial(session, scope, admission, { owner }, { baseline }, ::guard)
        fun read(inspection: LocalTrialInspection): String = client.readReviewedLocalTrial(session, scope, inspection,
            { owner }, { baseline }, ::guard) { permit, binding, bytes, observed ->
            inspections++
            buffers += bytes
            assertTrue(bytes.contentEquals(f.candidateBytes))
            assertTrue(permit.matchesCandidate(bytes))
            val now = observed.window(boot, elapsed)
            assertSame(inspection.binding, binding)
            assertTrue(permit.current(binding, now.lowerMs, now.upperMs))
            afterRead(binding)
            permit.trialHash
        }

        fun erased() {
            assertTrue(buffers.isNotEmpty())
            for (bytes in buffers) assertTrue(bytes.all { it == 0.toByte() })
        }
    }

    private fun reject(call: () -> Unit) = assertThrows(AuthException::class.java) { call() }

    @Test fun reviewedTrialUsesDifferentProofsBoundToTheSameWitness() {
        val x = Fixture()
        val r = digest("review-challenge")
        val d = digest("delivery-challenge")
        x.answer = {
            when (x.paths.size) {
                1 -> x.nonce(r)
                2 -> x.response(x.summary())
                3 -> x.nonce(d)
                else -> x.response(x.envelope())
            }
        }
        val ticket = x.inspect()
        assertEquals(x.f.review.candidateContentHash, ticket.candidateContentHash)
        assertEquals(x.f.review.createdAtMs, ticket.createdAtMs)
        assertEquals(x.f.review.trialUntilMs, ticket.trialUntilMs)
        assertEquals(x.f.review.restoreUntilMs, ticket.restoreUntilMs)
        assertEquals("LocalTrialInspection([redacted])", ticket.toString())
        assertEquals("LocalTrialReview([redacted])", x.f.review.toString())
        assertTrue(x.pauses.isEmpty())
        assertEquals(0, x.inspections)
        x.erased()
        assertEquals(digest(x.f.expectedTrial), x.read(ticket))
        reject { x.read(ticket) }
        assertEquals(listOf(REVIEW, REVIEW, DELIVERY, DELIVERY), x.paths)
        assertEquals(listOf(x.f.receipt.nonce, r, r, d), x.claims.map { it.getValue("nonce").jsonPrimitive.content })
        assertEquals(4, x.claims.map { it["jti"] }.toSet().size)
        assertEquals(1, x.inspections)
        x.erased()
    }

    @Test fun reviewRequiresExactCompactMetadataOnly() {
        val x = Fixture()
        val raw = x.summary()
        val begin = """"schemaVersion":1,"admissionId":"${x.f.review.admissionId}""""
        val swapped = """"admissionId":"${x.f.review.admissionId}","schemaVersion":1"""
        val created = x.f.nowMs.toString()
        val malformed = listOf(
            raw + "\n", raw.replace(begin, swapped), raw.replaceFirst("{", """{"schemaVersion":1,"""),
            raw.dropLast(1) + ""","permit":"ignored"}""", raw.dropLast(1) + ""","candidate":""}""",
            raw.replaceFirst(""""createdAtMs":""", """"otherTime":"""),
            raw.replaceFirst(created, "\"$created\""), raw.replaceFirst(created, "0"),
            raw.replaceFirst(created, "9007199254740992"), raw.replaceFirst(created, "1.7E12"),
            raw.replaceFirst(""""schemaVersion":1""", """"schemaVersion":2"""),
            raw.replace(x.f.review.admissionId, "short"), raw.replace(x.f.review.previewHash, digest("other")),
            raw.replace(x.f.review.candidateContentHash, "G".repeat(64)), x.envelope(), "{}",
            " ".repeat(1_025),
        )
        for (case in malformed) {
            assertNotEquals(raw, case)
            x.answer = { x.response(case) }
            reject { x.inspect() }
        }
        assertEquals(malformed.size, x.paths.size)
        assertTrue(x.paths.all { it == REVIEW })
        x.erased()
    }

    @Test fun reviewRejectsAmbiguousTransportBeforeDelivery() {
        val x = Fixture()
        val extra = listOf(
            "cache-control" to "public", "Cache-Control" to "no-store", "set-cookie" to "value",
            "content-encoding" to "gzip", "content-length" to "1", "location" to "/elsewhere",
        )
        for ((key, value) in extra) {
            x.answer = { x.response(x.summary(), extra = mapOf(key to listOf(value))) }
            reject { x.inspect() }
        }
        x.answer = { x.response(x.summary(), 403) }
        assertEquals(AuthFailure.ACCESS_DENIED, reject { x.inspect() }.reason)
        assertTrue(x.paths.all { it == REVIEW })
        x.erased()
    }

    @Test fun reviewRechecksBothLiveOwnersBeforeSendingAnyBytes() {
        val x = Fixture()
        x.session = x.f.current.copy(session = x.f.current.session.copy(generation = 1))
        reject { x.inspect() }
        x.session = x.f.current
        x.baseline = x.f.baseline.copy(activationGeneration = x.f.baseline.activationGeneration + 1)
        reject { x.inspect() }
        x.baseline = x.f.baseline
        x.owner = LocalTrialIntentFixture().owner
        reject { x.inspect() }
        x.owner = x.f.owner
        x.boot++
        reject { x.inspect() }
        x.boot--
        x.active = false
        assertEquals(AuthFailure.CANCELLED, reject { x.inspect() }.reason)
        assertTrue(x.paths.isEmpty())
    }

    @Test fun reviewCombinesAdministratorAndDeviceDeadlinesConservatively() {
        val x = Fixture()
        val f = x.f
        fun change(delta: Long, until: Long = f.admissionUntilMs) {
            x.admission = LocalTrialAdmission(f.intent, f.receipt, until,
                TrustedTime(f.boot, f.elapsed, f.nowMs + delta, f.nowMs + delta + 1_000))
        }
        change(31_001)
        reject { x.inspect() }
        change(-31_001)
        reject { x.inspect() }
        change(4_000, f.nowMs + 5_000)
        reject { x.inspect() }
        change(1_000, f.nowMs + 2_000)
        reject { x.inspect() }
        change(0, f.receipt.expiresAtMs + 1)
        reject { x.inspect() }
        assertTrue(x.paths.isEmpty())
        change(0)
        x.elapsed += 69_000
        reject { x.inspect() }
        assertTrue(x.paths.isEmpty())
    }

    @Test fun reviewRequiresIntersectingClocksAtOneElapsedInstant() {
        val x = Fixture()
        val f = x.f
        x.elapsed += 3_000
        val device = f.receipt.time.window(x.boot, x.elapsed)
        fun admin(lower: Long, upper: Long) {
            x.admission = LocalTrialAdmission(f.intent, f.receipt, f.admissionUntilMs,
                TrustedTime(x.boot, x.elapsed, lower, upper))
        }
        // Bare anchor timestamps would disagree. Compare only after projecting
        // both clocks to this boot and elapsed time, including the drift tick.
        admin(device.lowerMs - 1_001, device.lowerMs - 1)
        reject { x.inspect() }
        admin(device.upperMs + 1, device.upperMs + 1_001)
        reject { x.inspect() }
        assertTrue(x.paths.isEmpty())
        admin(device.lowerMs - 1_000, device.lowerMs)
        assertEquals(device.upperMs, x.inspect().next.time.upperMs)
        admin(device.lowerMs, device.upperMs + 500)
        assertEquals(device.upperMs + 500, x.inspect().next.time.upperMs)
        assertEquals(listOf(REVIEW, REVIEW), x.paths)
        x.erased()
    }

    @Test fun reviewAndDeliveryFenceLiveOwnershipAtTheHttpWrite() {
        for (delivery in listOf(false, true)) for (loss in 0..3) {
            val x = Fixture()
            val ticket = if (delivery) x.inspect() else null
            var reached = 0
            x.beforeWrite = {
                reached++
                when (loss) {
                    0 -> x.baseline = x.baseline.copy() // Equal content does not reopen a replaced snapshot.
                    1 -> x.f.family.close()
                    2 -> x.elapsed += if (delivery) 59_000L else 69_000L
                    else -> x.active = false
                }
            }
            reject { if (ticket == null) x.inspect() else x.read(ticket) }
            if (ticket != null) reject { x.read(ticket) }
            assertEquals(1, reached)
            assertEquals(if (delivery) listOf(REVIEW) else emptyList<String>(), x.paths)
            assertEquals(0, x.inspections)
            x.erased()
        }
    }

    @Test fun reviewedDeliveryRevalidatesTheExactBindingAfterTheCallback() {
        for (loss in 0..3) {
            val x = Fixture()
            val ticket = x.inspect()
            if (loss == 3) {
                // A later server Date spends the remaining trial budget before
                // the older review clock would have reached the same deadline.
                x.elapsed += 39_000
                x.answer = { x.response(x.envelope(), dateOffset = 19_000) }
            }
            x.afterRead = { binding ->
                assertEquals(x.f.binding, binding)
                when (loss) {
                    0 -> x.baseline = x.baseline.copy(active = null)
                    1 -> x.f.family.close()
                    2 -> x.elapsed += 59_000L
                    else -> x.elapsed += 1_000L
                }
            }
            reject { x.read(ticket) }
            reject { x.read(ticket) }
            assertEquals(1, x.inspections)
            assertEquals(listOf(REVIEW, DELIVERY), x.paths)
            x.erased()
        }
    }

    @Test fun deliveryBindsReviewAndConsumesItEvenWhenRejected() {
        val x = Fixture()
        val a = x.inspect()
        x.answer = { x.response(x.envelope(bytes = byteArrayOf(123, 125))) }
        reject { x.read(a) }
        reject { x.read(a) }
        x.answer = { x.response(x.summary().replace(x.f.review.candidateContentHash, "a".repeat(64))) }
        val other = x.inspect()
        x.answer = { x.response(x.envelope()) }
        reject { x.read(other) }
        reject { x.read(other) }
        assertEquals(listOf(REVIEW, DELIVERY, REVIEW, DELIVERY), x.paths)
        assertEquals(0, x.inspections)
        x.erased()
    }

    @Test fun inspectionCannotOutliveThePreviewBaselineOrForeground() {
        for (i in 0..4) {
            val x = Fixture()
            val ticket = x.inspect()
            when (i) {
                0 -> x.elapsed += 59_000
                1 -> x.baseline = x.f.baseline.copy(active = null)
                2 -> x.session = x.f.current.copy(session = x.f.current.session.copy(generation = 4))
                3 -> x.owner = LocalTrialIntentFixture().owner
                else -> x.active = false
            }
            reject { x.read(ticket) }
            assertEquals(listOf(REVIEW), x.paths)
            assertEquals(0, x.inspections)
            x.erased()
        }
    }

    @Test fun inspectionAndDeliveryDiscardRepliesAfterDetachment() {
        val x = Fixture()
        x.answer = {
            x.active = false
            x.response(x.summary())
        }
        reject { x.inspect() }
        x.erased()
        val y = Fixture()
        val ticket = y.inspect()
        y.afterRead = { y.active = false }
        assertEquals(AuthFailure.CANCELLED, reject { y.read(ticket) }.reason)
        assertEquals(1, y.inspections)
        y.erased()
    }

    @Test fun sameSecondCreationAndSigningWaitForRealElapsedProgress() {
        val x = Fixture()
        val signed = x.signed(created = 650, issued = 950)
        x.answer = { x.response(if (it == REVIEW) x.summary(650) else x.envelope(signed)) }
        val ticket = x.inspect()
        assertEquals(x.f.nowMs + 650, ticket.createdAtMs)
        assertEquals(651L, x.pauses.sum())
        assertEquals(0, x.inspections)
        x.read(ticket)
        assertTrue(x.pauses.all { it in 1L..100L })
        assertTrue(x.pauses.sum() in 951L..952L)
        assertEquals(1, x.inspections)
        x.erased()
    }

    @Test fun timeBarrierRejectsUnboundedOrFrozenAndInterruptedClocks() {
        val x = Fixture()
        x.answer = { x.response(x.summary(1_001)) }
        reject { x.inspect() }
        assertTrue(x.pauses.isEmpty())
        x.delay = {}
        x.answer = { x.response(x.summary(999)) }
        reject { x.inspect() }
        assertEquals(1_000L, x.pauses.sum())
        x.delay = { throw InterruptedException() }
        try {
            assertEquals(AuthFailure.CANCELLED, reject { x.inspect() }.reason)
            assertTrue(Thread.currentThread().isInterrupted)
        } finally {
            Thread.interrupted()
        }
        x.erased()
    }

    @Test fun waitingForSignedTimeRechecksForegroundAndDoesNotHonorFutureOrInvalidPermits() {
        val x = Fixture()
        val a = x.inspect()
        val early = x.signed(issued = 1_001)
        x.answer = { x.response(x.envelope(early)) }
        reject { x.read(a) }
        assertTrue(x.pauses.isEmpty())
        x.erased()
        val y = Fixture()
        val b = y.inspect()
        val parts = y.signed(issued = 650).split('.')
        val damaged = parts[0] + "." + parts[1] + "." + Identity.encode(ByteArray(64))
        y.answer = { y.response(y.envelope(damaged)) }
        reject { y.read(b) }
        assertTrue(y.pauses.isEmpty())
        y.erased()
        val z = Fixture()
        val c = z.inspect()
        val valid = z.signed(issued = 650)
        z.answer = { z.response(z.envelope(valid)) }
        z.delay = { z.elapsed += it; z.active = false }
        assertEquals(AuthFailure.CANCELLED, reject { z.read(c) }.reason)
        assertEquals(listOf(100L), z.pauses)
        assertEquals(0, z.inspections)
        z.erased()
    }
}
