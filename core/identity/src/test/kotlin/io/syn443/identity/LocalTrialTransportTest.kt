package io.syn443.identity

import io.syn443.policy.Canonical
import io.syn443.policy.LocalTrialBinding
import io.syn443.policy.Policy
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test
import java.security.Signature
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Locale

class LocalTrialTransportTest {
    private companion object {
        const val WITNESS = "/v1/device/local-trial/witness"
        const val DELIVERY = "/v1/device/local-trial/delivery"
        const val NOW = 1_700_000_000_000L
        const val TRIAL_END = NOW + 55_000
        const val EXPIRES = NOW + 90_000
        fun digest(text: String) = Identity.hash(text.toByteArray(Charsets.UTF_8))
    }

    private class Post(val method: String, val url: String, val headers: Map<String, String>,
                       val bytes: ByteArray, val maxReply: Int)

    private class Fixture {
        // This fixture creates separate ephemeral EC pairs for the device and POLICY.
        val keys = SupportStatusTransportFixture()
        val bootstrap = keys.bootstrap.copy(controlPanelOrigin = keys.bootstrap.apiOrigin)
        var elapsed = 1_000L
        var boot = 2
        val current = keys.current.copy(
            session = keys.current.session.copy(deviceId = "synthetic-trial-device-01",
                accessUntilMs = NOW + 600_000, refreshUntilMs = NOW + 900_000, nonce = digest("initial")),
            time = TrustedTime(boot, elapsed, NOW, NOW + 1_000), authority = Identity.bootstrapAuthority(bootstrap),
        )
        val candidate = """{"outbounds":[{"server":"proxy.example.invalid","server_port":443,"tag":"proxy","type":"http"}],"route":{"final":"proxy"}}"""
        val binding = LocalTrialBinding(
            digest("trial"), current.session.deviceId, current.keyThumbprint, current.authority,
            LocalTrialWitness.authorizationBinding(current.keyThumbprint, digest("grant")),
            3, 1, 7, digest("envelope"), Policy.hash("baseline"), Policy.hash(candidate), digest("proposal"),
            NOW - 10_000, EXPIRES, NOW - 10_000, NOW + 240_000, NOW + 240_000,
        )
        val witnessId = digest("witness")
        fun witness(device: String = binding.ownDevice, service: String = bootstrap.serviceId,
                    authority: String = current.authority) = LocalTrialWitness(
            binding.trialId, device, digest("intent"), binding.baselinePolicyRevision,
            binding.baselineEnvelopeHash, 11,
            LocalTrialWitness.InstalledBootstrap(service, 4, digest("descriptor"), digest("anchor"), authority),
        )

        fun trial(reserve: Long = 60_000) = buildJsonObject {
            put("schemaVersion", 1)
            put("action", "configuration.local-trial.v1")
            put("trialId", binding.trialId)
            put("targetDevice", binding.ownDevice)
            put("keyThumbprint", binding.keyThumbprint)
            put("serviceAuthority", binding.serviceAuthority)
            put("authorizationBinding", binding.authorizationBinding)
            put("securityEpoch", binding.securityEpoch)
            put("revocationFloor", binding.revocationFloor)
            put("baselinePolicyRevision", binding.baselinePolicyRevision)
            put("baselineEnvelopeHash", binding.baselineEnvelopeHash)
            put("baselineContentHash", binding.baselineContentHash)
            put("candidateContentHash", binding.candidateContentHash)
            put("proposalHash", binding.proposalHash)
            put("createdAtMs", NOW - 5_000)
            put("trialUntilMs", TRIAL_END)
            put("restoreUntilMs", TRIAL_END + reserve)
            put("completion", "restore_baseline")
        }

        fun sign(document: JsonObject = trial(), signer: SupportStatusTransportFixture = keys) =
            signer.sign(buildJsonObject {
                put("schemaVersion", 1)
                put("audience", "syn443-local-trial")
                put("scope", "configuration.local-trial.v1")
                put("trialHash", digest(Canonical.encode(document)))
                put("issuedAtMs", NOW - 1_000)
                put("trial", document)
            }, buildJsonObject {
                put("alg", "ES256")
                put("kid", "test-root")
                put("typ", "syn443-local-trial+jws")
            })

        val permit = sign()
        fun receiptBody(expiry: Long = EXPIRES) =
            """{"schemaVersion":2,"witnessId":"$witnessId","expiresAtMs":$expiry}"""
        fun deliveryBody(compact: String = permit, encoded: String = Identity.encode(candidate.toByteArray())) =
            """{"schemaVersion":1,"permit":"$compact","candidate":"$encoded"}"""

        fun reply(body: String, code: Int = 200, extra: Map<String, List<String>> = emptyMap()) =
            Reply(code, mapOf("content-type" to listOf("application/json"), "cache-control" to listOf("no-store"),
                "date" to listOf(DateTimeFormatter.ofPattern("EEE, dd MMM uuuu HH:mm:ss 'GMT'", Locale.US)
                    .withZone(ZoneOffset.UTC).format(Instant.ofEpochMilli(NOW + elapsed - 1_000)))) + extra,
                body.toByteArray(Charsets.UTF_8))
        fun challenge(nonce: String) = reply("""{"code":"use_dpop_nonce"}""", 401,
            mapOf("dpop-nonce" to listOf(nonce)))

        val posts = mutableListOf<Post>()
        val buffers = mutableListOf<ByteArray>()
        var live = true
        var reviews = 0
        var onSign: () -> Unit = {}
        var respond: (String, ByteArray) -> Reply = { url, _ ->
            reply(if (url.endsWith(WITNESS)) receiptBody() else deliveryBody())
        }
        private val device = object : ProofKey {
            override val publicKey get() = keys.key.publicKey
            override fun sign(input: ByteArray) = keys.key.sign(input).also { onSign() }
        }

        fun client(service: Bootstrap = bootstrap, key: ProofKey = device) = AuthProtocol(service, key,
            IdentityExchange { method, url, headers, raw, _, max ->
                val body = checkNotNull(raw)
                posts += Post(method, url, headers.toMap(), body.copyOf(), max)
                buffers += body
                respond(url, body).also { buffers += it.body }
            }, { boot }, { elapsed })

        fun fence(checkedBoot: Int, checkedElapsed: Long) {
            assertEquals(boot, checkedBoot)
            assertEquals(elapsed, checkedElapsed)
            if (!live) throw AuthException(AuthFailure.CANCELLED)
        }

        val protocol = client()
        fun issue(session: SessionReply = current, value: LocalTrialWitness = witness()) =
            protocol.witnessLocalTrial(session, IdentityScope(), value, ::fence)
        fun read(receipt: LocalTrialReceipt, session: SessionReply = current, evidence: LocalTrialBinding = binding,
                 expected: String = Canonical.encode(trial()), client: AuthProtocol = protocol) =
            client.readLocalTrial(session, IdentityScope(), receipt, evidence, expected, ::fence) { permit, bytes, time ->
                reviews++
                buffers += bytes
                assertTrue(bytes.contentEquals(candidate.toByteArray()))
                assertTrue(permit.matchesCandidate(bytes))
                assertTrue(permit.current(evidence, time.lowerMs, time.upperMs))
                permit.trialHash
            }

        fun erased() {
            assertTrue(buffers.isNotEmpty())
            for (bytes in buffers) assertTrue(bytes.all { it == 0.toByte() })
        }
    }

    private fun rejected(block: () -> Unit) = assertThrows(AuthException::class.java) { block() }

    @Test fun localTrialProofsBindBothPostsAndNonceRetries() {
        val f = Fixture()
        val first = digest("witness-challenge")
        val second = digest("delivery-challenge")
        f.respond = { _, _ ->
            when (f.posts.size) {
                1 -> f.challenge(first)
                2 -> f.reply(f.receiptBody())
                3 -> f.challenge(second)
                else -> f.reply(f.deliveryBody())
            }
        }
        val receipt = f.issue()
        assertEquals(f.witnessId, receipt.witnessId)
        assertEquals(EXPIRES, receipt.expiresAtMs)
        assertEquals(f.current.time, receipt.time)
        assertFalse(receipt.toString().contains(f.witnessId))
        assertFalse(receipt.toString().contains(first))
        f.erased()
        assertEquals(digest(Canonical.encode(f.trial())), f.read(receipt, f.current.copy()))
        f.erased()
        assertEquals(1, f.reviews)
        assertEquals(4, f.posts.size)
        val ids = mutableSetOf<String>()
        val nonces = listOf(f.current.session.nonce, first, first, second)
        f.posts.forEachIndexed { index, post ->
            assertEquals("POST", post.method)
            assertEquals(f.bootstrap.apiOrigin + (if (index < 2) WITNESS else DELIVERY), post.url)
            assertEquals(if (index < 2) 1024 else 353_718, post.maxReply)
            assertEquals("application/json", post.headers["Content-Type"])
            assertTrue(post.headers["Authorization"] == "DPoP " + f.current.session.accessToken)
            assertTrue(post.bytes.contentEquals(f.witness().bytes()))
            val parts = post.headers.getValue("DPoP").split('.')
            val header = Identity.objectJSON(Policy.utf8(Policy.decode64(parts[0])))
            assertEquals(JsonPrimitive("ES256"), header["alg"])
            assertEquals(JsonPrimitive("dpop+jwt"), header["typ"])
            assertEquals(Identity.jwk(f.keys.key.publicKey), header["jwk"])
            assertTrue(Signature.getInstance("SHA256withECDSAinP1363Format").run {
                initVerify(f.keys.key.publicKey)
                update((parts[0] + "." + parts[1]).toByteArray(Charsets.US_ASCII))
                verify(Policy.decode64(parts[2]))
            })
            val claims = Identity.objectJSON(Policy.utf8(Policy.decode64(parts[1])))
            assertEquals(JsonPrimitive(post.method), claims["htm"])
            assertEquals(JsonPrimitive(post.url), claims["htu"])
            assertEquals(JsonPrimitive(Identity.hash(post.bytes)), claims["req_hash"])
            assertEquals(JsonPrimitive(digest(f.current.session.accessToken)), claims["ath"])
            assertEquals(JsonPrimitive(nonces[index]), claims["nonce"])
            assertTrue(ids.add(claims.getValue("jti").jsonPrimitive.content))
        }
        assertEquals(digest(Canonical.encode(f.trial())), f.read(receipt))
        assertEquals(2, f.reviews)
        f.erased()
    }

    @Test fun localTrialWitnessRejectsForeignDeviceServiceAndKeyBeforeSend() {
        val f = Fixture()
        rejected { f.issue(value = f.witness(device = "other-synthetic-device-01")) }
        rejected { f.issue(value = f.witness(service = "other-service")) }
        rejected { f.issue(value = f.witness(authority = digest("other"))) }
        rejected { f.issue(f.current.copy(keyThumbprint = digest("other-key"))) }
        rejected { f.client(key = SupportStatusTransportFixture().key)
            .witnessLocalTrial(f.current, IdentityScope(), f.witness(), f::fence) }
        for (profile in listOf(f.bootstrap.copy(controlPanelOrigin = "https://panel.example.invalid"),
            f.bootstrap.copy(apiOrigin = "https://127.0.0.1", controlPanelOrigin = "https://127.0.0.1", tlsCaDer = "AA=="))) {
            val session = f.current.copy(authority = Identity.bootstrapAuthority(profile))
            rejected { f.client(service = profile).witnessLocalTrial(session, IdentityScope(),
                f.witness(authority = session.authority), f::fence) }
        }
        assertTrue(f.posts.isEmpty())
    }

    @Test fun localTrialReceiptRequiresClosedFreshNoStoreReply() {
        val f = Fixture()
        val valid = f.receiptBody()
        for (invalid in listOf(
            valid.replace("Version\":2", "Version\":1"), valid.replace(f.witnessId, "short"),
            valid.dropLast(1) + ""","extra":0}""", valid.dropLast(1) + ""","schemaVersion":2}""",
            f.receiptBody(NOW + 1_000), f.receiptBody(NOW + 181_001), valid.padEnd(1_025),
        )) {
            f.respond = { _, _ -> f.reply(invalid) }
            rejected { f.issue() }
        }
        for (name in listOf("date", "content-type", "cache-control")) {
            f.respond = { _, _ -> f.reply(valid).let { it.copy(headers = it.headers - name) } }
            rejected { f.issue() }
        }
        f.respond = { _, _ -> f.reply(f.receiptBody(NOW + 181_000)) }
        assertEquals(NOW + 181_000, f.issue().expiresAtMs)
        f.respond = { _, _ -> f.reply(valid, 202) }
        rejected { f.issue() }
        f.respond = { _, _ -> f.reply(valid) }
        val session = f.current.session
        for (short in listOf(session.copy(accessUntilMs = EXPIRES - 1), session.copy(refreshUntilMs = EXPIRES - 1))) {
            rejected { f.issue(f.current.copy(session = short)) }
        }
        f.erased()
    }

    @Test fun localTrialSessionGenerationAcceptsZeroAndSafeMaximumOnly() {
        val f = Fixture()
        var signs = 0
        f.onSign = { signs++ }
        fun session(generation: Long) = f.current.copy(session = f.current.session.copy(generation = generation))
        val max = 9_007_199_254_740_991L
        for (generation in listOf(0L, max)) {
            val current = session(generation)
            val receipt = f.issue(current)
            assertEquals(digest(Canonical.encode(f.trial())), f.read(receipt, current))
            val completed = f.posts.size
            for (other in listOf(-1L, max + 1)) {
                assertEquals(AuthFailure.INVALID_REPLY, rejected { f.issue(session(other)) }.reason)
                assertEquals(AuthFailure.INVALID_REPLY, rejected { f.read(receipt, session(other)) }.reason)
            }
            assertEquals(completed, signs)
            assertEquals(completed, f.posts.size)
        }
        assertEquals(listOf(WITNESS, DELIVERY, WITNESS, DELIVERY),
            f.posts.map { it.url.removePrefix(f.bootstrap.apiOrigin) })
        assertEquals(2, f.reviews)
        f.erased()
    }

    @Test fun localTrialDeliveryNeedsOriginalSessionAndLiveReceipt() {
        val f = Fixture()
        val receipt = f.issue()
        val s = f.current.session
        for (other in listOf(s.copy(generation = s.generation + 1), s.copy(nonce = digest("other")),
            s.copy(accessToken = digest("new-access")), s.copy(refreshToken = digest("new-refresh")),
            s.copy(accessUntilMs = s.accessUntilMs - 1), s.copy(refreshUntilMs = s.refreshUntilMs - 1),
            s.copy(deviceId = "other-synthetic-device-01"))) {
            rejected { f.read(receipt, f.current.copy(session = other)) }
        }
        rejected { f.read(receipt, f.current.copy(time = f.current.time.copy(upperMs = NOW + 999))) }
        rejected { f.read(receipt, client = f.client(key = SupportStatusTransportFixture().key)) }
        assertEquals(1, f.posts.size)
        f.respond = { _, _ -> f.reply(f.receiptBody(NOW + 9_000)) }
        val expiring = f.issue()
        f.respond = { _, _ ->
            f.elapsed += 8_500
            f.reply(f.deliveryBody())
        }
        rejected { f.read(expiring) }
        assertEquals(3, f.posts.size)
        f.elapsed += EXPIRES - NOW
        rejected { f.read(receipt) }
        assertEquals(3, f.posts.size)
        assertEquals(0, f.reviews)
        f.erased()
    }

    @Test fun localTrialDispatchRechecksOwnershipOnBothLegs() {
        for (delivery in listOf(false, true)) {
            val f = Fixture()
            val receipt = if (delivery) f.issue() else null
            val start = f.posts.size
            fun requireCancelled() {
                val failure = rejected { if (receipt == null) f.issue() else f.read(receipt) }
                assertEquals(AuthFailure.CANCELLED, failure.reason)
                assertEquals(0, f.reviews)
            }
            f.onSign = { f.live = false }
            requireCancelled()
            assertEquals(start, f.posts.size)
            f.onSign = {}
            f.live = true
            f.respond = { _, _ ->
                f.live = false
                f.challenge(digest("fresh"))
            }
            requireCancelled()
            assertEquals(start + 1, f.posts.size)
            f.live = true
            f.respond = { _, _ ->
                f.live = false
                f.reply(if (delivery) f.deliveryBody() else f.receiptBody())
            }
            requireCancelled()
            assertEquals(start + 2, f.posts.size)
            f.live = true
            val scope = IdentityScope()
            f.respond = { _, _ ->
                scope.cancel()
                f.reply(if (delivery) f.deliveryBody() else f.receiptBody())
            }
            val cancelled = rejected {
                if (receipt == null) f.protocol.witnessLocalTrial(f.current, scope, f.witness(), f::fence)
                else f.protocol.readLocalTrial(f.current, scope, receipt, f.binding, Canonical.encode(f.trial()),
                    f::fence) { _, _, _ -> f.reviews++ }
            }
            assertEquals(AuthFailure.CANCELLED, cancelled.reason)
            assertEquals(start + 3, f.posts.size)
            assertEquals(0, f.reviews)
            f.erased()
        }
    }

    @Test fun localTrialNonceCannotReplayModifiedBodyOrChallengeTwice() {
        for (delivery in listOf(false, true)) {
            val f = Fixture()
            val receipt = if (delivery) f.issue() else null
            val start = f.posts.size
            fun reject() {
                rejected { if (receipt == null) f.issue() else f.read(receipt) }
                assertEquals(0, f.reviews)
                f.erased()
            }
            f.respond = { _, bytes ->
                bytes[0] = 0
                f.challenge(digest("new"))
            }
            reject()
            assertEquals(start + 1, f.posts.size)
            f.respond = { _, _ -> f.challenge(f.current.session.nonce) }
            reject()
            assertEquals(start + 2, f.posts.size)
            f.respond = { _, _ -> f.reply("""{"code":"use_dpop_nonce"}""", 401,
                mapOf("dpop-nonce" to listOf(digest("first"), digest("second")))) }
            reject()
            assertEquals(start + 3, f.posts.size)
            f.respond = { _, _ -> f.challenge(digest("challenge-" + f.posts.size)) }
            reject()
            assertEquals(start + 5, f.posts.size)
        }
    }

    @Test fun localTrialDeliveryRejectsWireAndCandidateSubstitution() {
        val f = Fixture()
        val receipt = f.issue()
        val body = f.deliveryBody()
        for (invalid in listOf(
            f.deliveryBody(compact = f.sign(signer = SupportStatusTransportFixture())),
            f.deliveryBody(encoded = Identity.encode((f.candidate + " ").toByteArray())),
            f.deliveryBody(encoded = Identity.encode(f.candidate.toByteArray()) + "="),
            body.replace("Version\":1", "Version\":2"), body + "\n",
            body.dropLast(1) + ""","candidate":"QQ"}""",
        )) {
            f.respond = { _, _ -> f.reply(invalid) }
            rejected { f.read(receipt) }
        }
        for (name in listOf("date", "content-type", "cache-control")) {
            f.respond = { _, _ -> f.reply(body).let { it.copy(headers = it.headers - name) } }
            rejected { f.read(receipt) }
        }
        assertEquals(0, f.reviews)
        f.erased()
    }

    @Test fun localTrialDeliveryRequiresIndependentReviewAndRecoveryReserve() {
        val f = Fixture()
        val receipt = f.issue()
        val b = f.binding
        for (other in listOf(b.copy(trialId = digest("foreign-trial")), b.copy(ownDevice = "other-synthetic-device-01"),
            b.copy(baselineEnvelopeHash = digest("changed")), b.copy(baselinePolicyRevision = 8),
            b.copy(keyThumbprint = digest("changed")), b.copy(serviceAuthority = digest("changed")))) {
            rejected { f.read(receipt, evidence = other) }
        }
        assertEquals(1, f.posts.size)
        rejected { f.read(receipt, evidence = b.copy(authorizationBinding = digest("other-grant"))) }
        rejected { f.read(receipt, expected = Canonical.encode(f.trial(59_000))) }
        val short = f.trial(48_000)
        f.respond = { _, _ -> f.reply(f.deliveryBody(f.sign(short))) }
        rejected { f.read(receipt, expected = Canonical.encode(short)) }
        f.respond = { _, _ -> f.reply(f.receiptBody(TRIAL_END - 1)) }
        val tooLate = f.issue()
        f.respond = { _, _ -> f.reply(f.deliveryBody()) }
        rejected { f.read(tooLate) }
        assertEquals(0, f.reviews)
        val enough = f.trial(49_000)
        f.respond = { _, _ -> f.reply(f.deliveryBody(f.sign(enough))) }
        assertEquals(digest(Canonical.encode(enough)), f.read(receipt, expected = Canonical.encode(enough)))
        assertEquals(1, f.reviews)
        f.erased()
    }

    @Test fun localTrialCancellationDuringVerificationOrReviewCannotPublishResult() {
        val f = Fixture()
        val receipt = f.issue()
        val expected = Canonical.encode(f.trial())
        val scope = IdentityScope()
        val response = f.reply(f.deliveryBody())
        f.respond = { _, _ -> response }
        // The decoder clears its input immediately before entering permit verification.
        // Fence at that boundary rather than counting a particular number of clock samples.
        val beforeReview = rejected {
            f.protocol.readLocalTrial(f.current, scope, receipt, f.binding, expected, { boot, elapsed ->
                f.fence(boot, elapsed)
                if (response.body.all { it == 0.toByte() }) scope.cancel()
            }) { _, _, _ -> f.reviews++ }
        }
        assertEquals(AuthFailure.CANCELLED, beforeReview.reason)
        assertEquals(0, f.reviews)
        f.erased()

        f.respond = { _, _ -> f.reply(f.deliveryBody()) }
        fun duringReview(change: (IdentityScope) -> Unit): AuthFailure {
            val active = IdentityScope()
            val failure = rejected {
                f.protocol.readLocalTrial(f.current, active, receipt, f.binding, expected, f::fence) { _, bytes, _ ->
                    f.reviews++
                    f.buffers += bytes
                    change(active)
                    "discard"
                }
            }
            f.erased()
            return failure.reason
        }
        assertEquals(AuthFailure.CANCELLED, duringReview { it.cancel() })
        assertEquals(AuthFailure.CANCELLED, duringReview { it.cancel(); it.ensureActive() })
        assertEquals(AuthFailure.CANCELLED, duringReview { f.live = false })
        f.live = true
        assertEquals(AuthFailure.INVALID_REPLY, duringReview { f.elapsed += TRIAL_END - NOW })
        assertEquals(4, f.reviews)
    }

    @Test fun localTrialReviewFailureStillErasesBuffers() {
        val f = Fixture()
        val receipt = f.issue()
        val failure = rejected {
            f.protocol.readLocalTrial<Unit>(f.current, IdentityScope(), receipt, f.binding,
                Canonical.encode(f.trial()), f::fence) { _, bytes, _ ->
                f.reviews++
                f.buffers += bytes
                assertTrue(bytes.contentEquals(f.candidate.toByteArray()))
                throw AuthException(AuthFailure.CANCELLED)
            }
        }
        assertEquals(AuthFailure.CANCELLED, failure.reason)
        assertEquals(1, f.reviews)
        f.erased()
    }
}
