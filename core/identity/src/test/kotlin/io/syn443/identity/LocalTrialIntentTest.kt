package io.syn443.identity

import io.syn443.policy.Canonical
import io.syn443.policy.Check
import io.syn443.policy.Gate
import io.syn443.policy.Journal
import io.syn443.policy.LocalTrialBinding
import io.syn443.policy.Payload
import io.syn443.policy.Policy
import io.syn443.policy.VerifiedLocalTrialPermit
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/** Separate ephemeral CONFIG, POLICY and device keys. No network or provider inputs. */
internal class LocalTrialIntentFixture(
    adminOwner: AdminLayerOwnership? = null,
    val keys: SupportStatusTransportFixture = SupportStatusTransportFixture(),
    val candidateBytes: ByteArray = """{"outbounds":[{"server":"proxy.example.invalid","server_port":443,"tag":"proxy","type":"http"}],"route":{"final":"proxy"}}""".toByteArray(),
) {
    companion object {
        const val NOW = 1_700_000_000_000L
        fun hash(value: String) = Identity.hash(value.toByteArray(Charsets.UTF_8))
    }

    val family = AdminSessionFamily()
    val key = keys.key
    val owner = adminOwner ?: AdminLayerOwnership(hash("editor"), hash("administrator"), keys.bootstrap.apiOrigin,
        TimeWindow(NOW, NOW + 1_000), 2, 1_000, 600_000, hash("service"), family)
    val boot = owner.bootCount
    val elapsed = owner.observedElapsedMs
    val now = owner.time
    val nowMs = now.lowerMs
    val bootstrap = keys.bootstrap.copy(apiOrigin = owner.apiOrigin, controlPanelOrigin = owner.apiOrigin)
    val current = keys.current.copy(session = keys.current.session.copy(deviceId = "synthetic-trial-device-01",
        nonce = hash("nonce"), generation = 0, accessUntilMs = nowMs + 600_000, refreshUntilMs = nowMs + 900_000),
        authority = Identity.bootstrapAuthority(bootstrap), time = TrustedTime(boot, elapsed, nowMs, now.upperMs))
    val installed = LocalTrialWitness.InstalledBootstrap(bootstrap.serviceId, 3, hash("descriptor"), hash("anchor"),
        current.authority)
    private val engine = """{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}"""
    val payload = Payload(2, 7, 3, 1, current.session.deviceId, "syn443-device",
        nowMs - 20_000, nowMs - 20_000, nowMs + 120_000, nowMs + 300_000,
        listOf("engine-config.v1", "tun.lease.v1", "policy.keybound.v2"), Policy.BASELINE_ALGORITHM,
        Identity.encode(engine.toByteArray()), Policy.hash(engine),
        Gate(30, false, listOf(Check("one", "https_204", "https://health.example.invalid/one"),
            Check("two", "https_204", "https://health.example.invalid/two"))), keyThumbprint = current.keyThumbprint)
    private fun sign(body: JsonObject, type: String) = keys.sign(body, buildJsonObject {
        put("alg", "ES256")
        put("kid", "test-root")
        put("typ", type)
    })
    val envelope = sign(Policy.json.encodeToJsonElement(payload).jsonObject, "syn443-policy+jws")
    private val verified = Policy.verifyBound(envelope, bootstrap.roots, current.session.deviceId, current.keyThumbprint, nowMs)
    val baseline = Policy.finish(Policy.begin(Policy.stage(Journal(), verified), emptyList()),
        verified, listOf(true, true), true)
    val recipientOwner = hash("ordinary-device-holder")
    val grant = hash("enrolled-grant")
    val previewRequestId = hash("preview-request")
    val admissionRequestId = hash("admission-request")
    val trialId = hash("independent-trial")
    val preview = previewFor()

    fun previewFor(device: String = current.session.deviceId, thumbprint: String = current.keyThumbprint,
                   actor: String = owner.actor, origin: String = owner.apiOrigin, group: Boolean = false): AdminLayerPreview {
        val kind = if (group) "group" else "device"
        val target = if (group) "synthetic-group" else device
        val base = "a".repeat(64)
        val proposal = AdminLayerControl.proposal("""{
            "draftId":"synthetic-draft","draftRevision":1,"targetKind":"$kind","targetId":"$target",
            "mode":"wifi","approvalUntilMs":${nowMs+600_000},"bundles":[{
            "device":"$device","baseRevision":1,"baseHash":"$base","layers":[
            {"id":"synthetic-template","kind":"template","priority":0,"revision":1,
            "changes":[{"path":"/network/dnsStrategy","operation":"set","value":"ipv4_only"}],"permissions":[]},
            {"id":"$device","kind":"device","priority":0,"revision":1,"changes":[],"permissions":[]}]}]}""")
        val request = AdminLayerControl.preview(proposal, actor, origin, previewRequestId)
        val result = buildJsonObject {
            put("schemaVersion", 1)
            put("origin", origin)
            put("actor", actor)
            put("requestId", previewRequestId)
            put("draftId", proposal.draftId)
            put("draftRevision", proposal.draftRevision)
            put("draftHash", Policy.hash("compiled-proposal"))
            put("targetKind", kind)
            put("targetId", target)
            put("mode", proposal.mode)
            put("dependencyHash", Policy.hash("dependencies"))
            put("effectiveHash", Policy.hash("effective"))
            put("recipients", buildJsonArray {
                add(buildJsonObject {
                    put("owner", recipientOwner)
                    put("device", device)
                    put("thumbprint", thumbprint)
                    put("grantHash", grant)
                    put("baseRevision", 1)
                    put("baseHash", base)
                    put("capabilitiesHash", Policy.hash("capabilities"))
                })
            })
            put("issuedAtMs", nowMs - 1_000)
            put("expiresAtMs", nowMs + 120_000)
        }
        val config = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        val header = """{"alg":"ES256","typ":"syn443-configuration-preview+jws","kid":"fixture-config"}"""
        val input = Identity.encode(header.toByteArray()) + "." + Identity.encode(result.toString().toByteArray())
        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(config.private)
            update(input.toByteArray(Charsets.US_ASCII))
            sign()
        }
        val ticket = input + "." + Identity.encode(Identity.derToRaw(signature))
        val id = request.expected.jobId
        val wire = """{"id":"$id","state":"ready","result":{"previewId":"$id","ticket":"$ticket","preview":$result}}"""
        return checkNotNull((AdminLayerControl.parseReply(request, wire, now) as AdminLayerJob).preview)
    }

    fun create(
        source: AdminLayerPreview = preview, user: AdminLayerOwnership = owner,
        request: String = admissionRequestId, login: SessionReply = current, profile: Bootstrap = bootstrap,
        journal: Journal = baseline, trust: LocalTrialWitness.InstalledBootstrap = installed,
    ) = LocalTrialIntent.create(source, user, request, trialId, login, profile, journal, trust, now)

    val intent = create()
    val receipt = LocalTrialReceipt(hash("witness"), nowMs + 90_000, current.time, current, intent.witness, current.session.nonce)
    val admissionUntilMs = nowMs + 70_000
    val review = LocalTrialReview(
        intent.admissionId, intent.witness.adminIntentHash, intent.previewHash, intent.proposalHash,
        intent.authorizationBinding, Policy.hash(Policy.utf8(candidateBytes)), nowMs, nowMs + 60_000,
        nowMs + 120_000, admissionUntilMs, nowMs + 210_000,
    )
    private val bound = intent.bind(review, receipt, current, owner, baseline, now, admissionUntilMs)
    val binding: LocalTrialBinding = bound.first
    val expectedTrial: String = bound.second
    val permit = sign(buildJsonObject {
        put("schemaVersion", 1)
        put("audience", "syn443-local-trial")
        put("scope", "configuration.local-trial.v1")
        put("trialHash", hash(expectedTrial))
        put("issuedAtMs", nowMs)
        put("trial", Canonical.parse(expectedTrial))
    }, "syn443-local-trial+jws")
}

class LocalTrialIntentTest {
    private fun reject(call: () -> Unit) {
        assertThrows(IllegalArgumentException::class.java) { call() }
    }

    private fun LocalTrialIntentFixture.bind(
        value: LocalTrialReview = review, proof: LocalTrialReceipt = receipt, time: TimeWindow = now,
        until: Long = admissionUntilMs,
    ) = intent.bind(value, proof, current, owner, baseline, time, until)

    private fun LocalTrialReview.changed(
        id: String = admissionId, intent: String = adminIntentHash, preview: String = previewHash,
        proposal: String = proposalHash, grant: String = authorizationBinding, candidate: String = candidateContentHash,
        created: Long = createdAtMs, trial: Long = trialUntilMs, restore: Long = restoreUntilMs,
        authority: Long = trialAuthorityUntilMs, baseline: Long = baselineAuthorityUntilMs,
    ) = LocalTrialReview(id, intent, preview, proposal, grant, candidate, created, trial, restore, authority, baseline)

    @Test fun intentBuildsExactReviewAndVerifiesIndependentPolicyPermit() {
        val f = LocalTrialIntentFixture()
        val intent = f.intent
        val witness = intent.witness
        assertNotEquals(f.owner.actor, f.recipientOwner)
        assertSame(witness, f.receipt.witness)
        assertEquals(Identity.hash(f.preview.ticket.toByteArray()), intent.previewHash)
        assertEquals(LocalTrialIntentFixture.hash("compiled-proposal"), intent.proposalHash)
        assertEquals(LocalTrialWitness.authorizationBinding(f.current.keyThumbprint, f.grant), intent.authorizationBinding)
        assertEquals(LocalTrialWitness.admissionId(f.owner.actor, f.admissionRequestId), intent.admissionId)
        assertEquals(LocalTrialWitness.adminIntentHash(f.owner.apiOrigin, f.owner.actor, f.admissionRequestId,
            f.trialId, f.preview.previewId, intent.previewHash), witness.adminIntentHash)
        assertEquals(f.current.session.deviceId, witness.targetDevice)
        assertEquals(f.baseline.activationGeneration, witness.baselineActivationGeneration)
        assertEquals(LocalTrialIntentFixture.hash(f.envelope), witness.baselineEnvelopeHash)
        assertEquals("LocalTrialIntent([redacted])", intent.toString())
        val expected = LocalTrialBinding(f.trialId, f.current.session.deviceId, f.current.keyThumbprint,
            f.current.authority, intent.authorizationBinding, f.payload.securityEpoch, f.payload.revocationFloor,
            f.payload.revision, witness.baselineEnvelopeHash, f.payload.contentHash, f.review.candidateContentHash,
            intent.proposalHash, f.nowMs, f.admissionUntilMs, f.payload.notBeforeMs, f.payload.offlineUntilMs,
            f.review.baselineAuthorityUntilMs)
        assertEquals(expected, f.binding)
        val trial = Canonical.parse(f.expectedTrial).jsonObject
        assertEquals(f.expectedTrial, Canonical.encode(trial))
        val permit = VerifiedLocalTrialPermit.verify(f.permit, f.expectedTrial, f.bootstrap.roots,
            expected, f.now.lowerMs, f.now.upperMs)
        assertTrue(permit.matchesCandidate(f.candidateBytes))
        assertEquals(f.review.trialUntilMs, permit.trialUntilMs)
        assertEquals(f.review.restoreUntilMs, permit.restoreUntilMs)
        assertEquals(f.binding to f.expectedTrial, f.bind())
    }

    @Test fun intentRejectsForeignPreviewAndRecipient() {
        val f = LocalTrialIntentFixture()
        reject { f.create(f.previewFor(device = "foreign-trial-device-002")) }
        reject { f.create(f.previewFor(thumbprint = Identity.random())) }
        reject { f.create(f.previewFor(actor = Identity.random())) }
        reject { f.create(f.previewFor(origin = "https://other.example.invalid")) }
        reject { f.create(f.previewFor(group = true)) }
        reject { f.create(request = f.previewRequestId) }
        val p = f.preview
        fun altered(ticket: String = p.ticket, replay: Boolean = false, wire: String = p.wireJson()) =
            AdminLayerPreview(p.previewId, ticket, p.issuedAtMs, p.expiresAtMs, p.draftHash, p.context, wire, replay)
        reject { f.create(altered(replay = true)) }
        reject { f.create(altered(ticket = f.previewFor().ticket)) }
        reject { f.create(altered(wire = p.wireJson().replace(f.grant, Identity.random()))) }
    }

    @Test fun intentRequiresLiveAdministratorAndSingleAdmission() {
        val f = LocalTrialIntentFixture()
        fun owner(actor: String = f.owner.actor, boot: Int = f.boot, elapsed: Long = f.elapsed,
                  time: TimeWindow = f.now, family: AdminSessionFamily = f.family) =
            AdminLayerOwnership(f.owner.serviceHash, actor, f.owner.apiOrigin, time, boot,
                elapsed, f.owner.sessionUntilElapsedMs, f.owner.legacyServiceHash, family)
        f.intent.checkOwner(owner())
        assertTrue(f.intent.claimAdmission())
        assertFalse(f.intent.claimAdmission())
        assertEquals(f.preview.expiresAtMs, f.intent.previewExpiresAtMs)
        val limit = f.preview.issuedAtMs + 90_000
        reject { f.intent.checkOwner(owner(actor = Identity.random())) }
        reject { f.intent.checkOwner(owner(family = AdminSessionFamily())) }
        reject { f.intent.checkOwner(owner(boot = f.boot + 1)) }
        reject { f.intent.checkOwner(owner(elapsed = f.elapsed - 1)) }
        reject { f.intent.checkOwner(owner(elapsed = f.elapsed + (limit - f.now.upperMs))) }
        reject { f.intent.checkOwner(owner(time = TimeWindow(limit - 1, limit))) }
        f.family.close()
        reject { f.intent.checkOwner(f.owner) }
        reject { f.bind() }
    }

    @Test fun intentRejectsReplacedEnrollmentAndBootstrap() {
        val f = LocalTrialIntentFixture()
        val s = f.current.session
        f.intent.checkCurrent(f.current.copy(), f.owner, f.baseline, f.now)
        for (replacement in listOf(s.copy(generation = 1), s.copy(nonce = Identity.random()),
            s.copy(accessToken = Identity.random()), s.copy(refreshToken = Identity.random()))) {
            val current = f.current.copy(session = replacement)
            reject { f.intent.checkSubmitted(current) }
            reject { f.intent.checkCurrent(current, f.owner, f.baseline, f.now) }
        }
        reject { f.create(login = f.current.copy(session = s.copy(generation = -1))) }
        reject { f.create(login = f.current.copy(session = s.copy(accessUntilMs = f.now.upperMs))) }
        reject { f.create(login = f.current.copy(session = s.copy(refreshUntilMs = f.now.upperMs))) }
        reject { f.create(login = f.current.copy(authority = Identity.random())) }
        reject { f.create(profile = f.bootstrap.copy(controlPanelOrigin = "https://other.example.invalid")) }
        reject { f.create(trust = LocalTrialWitness.InstalledBootstrap("other", 3, f.installed.descriptorHash,
            f.installed.anchorHash, f.current.authority)) }
    }

    @Test fun intentRequiresCommittedSignedBaselineAndStableActivation() {
        val f = LocalTrialIntentFixture()
        val j = f.baseline
        for (invalid in listOf(j.copy(phase = "degraded"), j.copy(desired = null), j.copy(active = null),
            j.copy(lastGood = null), j.copy(candidate = j.active), j.copy(activationGeneration = 0),
            j.copy(maxRevision = j.maxRevision + 1), j.copy(epoch = j.epoch + 1), j.copy(floor = j.floor + 1))) {
            reject { f.create(journal = invalid) }
        }
        reject { f.intent.checkCurrent(f.current, f.owner, j.copy(activationGeneration = j.activationGeneration + 1), f.now) }
        val foreign = SupportStatusTransportFixture().sign(Policy.json.encodeToJsonElement(f.payload).jsonObject,
            buildJsonObject {
                put("alg", "ES256")
                put("kid", "test-root")
                put("typ", "syn443-policy+jws")
            })
        reject { f.create(journal = j.copy(active = foreign, desired = foreign, lastGood = foreign)) }
    }

    @Test fun intentBindsEveryReviewCommitmentAndReceipt() {
        val f = LocalTrialIntentFixture()
        val r = f.review
        val other = Identity.random()
        for (invalid in listOf(r.changed(id = other), r.changed(intent = other), r.changed(preview = other),
            r.changed(proposal = other), r.changed(grant = other), r.changed(candidate = "A".repeat(64)))) {
            reject { f.bind(invalid) }
        }
        val replacement = f.create()
        val receipt = f.receipt
        reject { f.bind(proof = LocalTrialReceipt(receipt.witnessId, receipt.expiresAtMs, receipt.time,
            f.current, replacement.witness, receipt.nonce)) }
        reject { f.bind(proof = LocalTrialReceipt(receipt.witnessId, receipt.expiresAtMs, receipt.time,
            f.current.copy(session = f.current.session.copy(generation = 1)), receipt.witness, receipt.nonce)) }
        // Only POLICY can authenticate the compiled candidate hash supplied by the review.
        val changed = f.bind(r.changed(candidate = Policy.hash("other-candidate")))
        reject { VerifiedLocalTrialPermit.verify(f.permit, changed.second, f.bootstrap.roots,
            changed.first, f.now.lowerMs, f.now.upperMs) }
    }

    @Test fun intentFencesClockAndRestorationBoundaries() {
        val f = LocalTrialIntentFixture()
        val r = f.review
        val first = r.createdAtMs
        val end = r.trialUntilMs
        val short = r.changed(trial = first + 30_000, restore = first + 79_000)
        assertEquals(first + 30_000, Canonical.parse(f.bind(short).second).jsonObject.getValue("trialUntilMs").jsonPrimitive.long)
        assertEquals(f.admissionUntilMs, f.bind(r.changed(restore = end + 120_000)).first.trialAuthorityUntilMs)
        for (invalid in listOf(r.changed(created = first + 1), r.changed(trial = first + 29_000),
            r.changed(trial = end - 1), r.changed(restore = end + 48_000), r.changed(restore = end + 49_001),
            r.changed(restore = end + 121_000), r.changed(authority = end),
            r.changed(authority = f.admissionUntilMs + 1), r.changed(baseline = r.restoreUntilMs),
            r.changed(baseline = f.payload.offlineUntilMs + 1))) {
            reject { f.bind(invalid) }
        }
        reject { f.bind(time = TimeWindow(end - 1, end)) }
        reject { f.bind(until = f.receipt.expiresAtMs + 1) }
        reject { f.bind(until = f.admissionUntilMs - 1) }
    }
}
