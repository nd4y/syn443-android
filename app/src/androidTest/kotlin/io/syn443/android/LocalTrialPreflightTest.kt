package io.syn443.android

import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.LocalTrialSessionTest.Fixture
import io.syn443.android.vpn.LocalTrialJournalException
import io.syn443.android.vpn.LocalTrialJournalFailure
import io.syn443.android.vpn.LocalTrialPreflight
import io.syn443.android.vpn.LocalTrialPreflight.Request
import io.syn443.android.vpn.LocalTrialPreflight.Response
import io.syn443.android.vpn.LocalTrialSession
import io.syn443.identity.AdminBootstrap
import io.syn443.identity.Bootstrap
import io.syn443.identity.BootstrapTrust
import io.syn443.identity.Identity
import io.syn443.identity.Reply
import io.syn443.identity.ServiceDescriptor
import io.syn443.identity.ServiceFloor
import io.syn443.identity.TrustAnchor
import io.syn443.policy.Canonical
import io.syn443.policy.Check
import io.syn443.policy.Gate
import io.syn443.policy.Journal
import io.syn443.policy.Payload
import io.syn443.policy.Policy
import io.syn443.recovery.Checkpoint
import io.syn443.recovery.LocalTrialLifecycle.Phase
import io.syn443.recovery.LocalTrialLifecycle.Record
import kotlinx.serialization.encodeToString
import org.junit.Assert.*
import org.junit.Test
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64

/** Real ES256 signatures with separate in-memory trust and policy keys. */
internal class TrialService(private val created: Long, adminOrigin: String, panelOrigin: String) {
    companion object {
        const val API = "https://api.example.invalid"

        private fun key() = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()

        private fun sign(pair: KeyPair, kid: String, type: String, body: String): String {
            val header = """{"alg":"ES256","kid":"$kid","typ":"$type"}"""
            val text = Canonical.encode(Canonical.parse(body))
            val input = Identity.encode(header.toByteArray()) + "." + Identity.encode(text.toByteArray())
            val der = Signature.getInstance("SHA256withECDSA").run {
                initSign(pair.private)
                update(input.toByteArray(Charsets.US_ASCII))
                sign()
            }
            return input + "." + Identity.encode(Identity.derToRaw(der))
        }
    }

    private val offline = key()
    val signer = key()
    val thumbprint = Identity.random()
    private val roots = mapOf("fixture" to Base64.getEncoder().encodeToString(signer.public.encoded))
    private val anchor = TrustAnchor("installation", Base64.getEncoder().encodeToString(offline.public.encoded), 1)
    private val descriptor = ServiceDescriptor(1, "syn443-client-bootstrap", 1, 1, "fixture-service",
        "https://id.example.invalid/realms/fixture", "syn443-android", API, roots,
        created / 1000, created / 1000, created / 1000 + 3_600, panelOrigin,
        AdminBootstrap("https://id.example.invalid/realms/admin", AdminBootstrap.CLIENT_ID,
            AdminBootstrap.AUDIENCE, adminOrigin, AdminBootstrap.ASSURANCE_ACR))
    private fun signDescriptor(value: ServiceDescriptor) = sign(offline, anchor.id, "syn443-bootstrap+jws",
        Canonical.json.encodeToString(value))
    private val manifest = signDescriptor(descriptor)
    var floor = BootstrapTrust.descriptor(manifest, anchor, ServiceFloor(), created / 1000).second
    val bootstrap = Bootstrap(descriptor.serviceId, descriptor.issuer, descriptor.clientId, descriptor.apiOrigin,
        roots, controlPanelOrigin = descriptor.controlPanelOrigin)
    val engine = """{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}"""
    private val payload = Payload(2, 7, 3, 1, "fixture-device", "syn443-device",
        created - 1_000, created - 1_000, created + 60_000, created + 120_000,
        listOf("engine-config.v1", "tun.lease.v1", "policy.keybound.v2"), Policy.BASELINE_ALGORITHM,
        Identity.encode(engine.toByteArray()), Policy.hash(engine),
        Gate(30, false, listOf(Check("one", "https_204", "https://health.example.invalid/one"),
            Check("two", "https_204", "https://health.example.invalid/two"))), keyThumbprint = thumbprint)
    val envelope = sign(signer, "fixture", "syn443-policy+jws", Policy.json.encodeToString(payload))
    private val verified = Policy.verifyBound(envelope, roots, payload.targetDevice, thumbprint, created)
    var assignment = Policy.finish(Policy.begin(Policy.stage(Journal(), verified), listOf(true, true)),
        verified, listOf(true, true), true)
    var checkpoint = Checkpoint(desiredOn = true, generation = 7, heavyWallMs = listOf(created))
    var leaseDeadline = 120_000L
    var runningHash = payload.contentHash

    fun snapshot() = LocalTrialPreflight.Evidence(bootstrap, anchor, floor, manifest, assignment, checkpoint,
        7, created + 1_500, leaseDeadline, runningHash)

    fun reply() = Reply(200, mapOf("content-type" to listOf("application/jose")),
        signDescriptor(descriptor).toByteArray())

    fun otherRevision() = reply().copy(body = signDescriptor(descriptor.copy(revision = 2)).toByteArray())
}

class LocalTrialPreflightTest {
    @Test fun exactAnonymousGetRequiresTheCurrentSignedService() {
        Fixture().use { f ->
            fun reject(change: (Request, Reply) -> Response) {
                val session = checkNotNull(f.review())
                val request = checkNotNull(session.beginPreflight())
                assertNull(session.verifyPreflight(change(request, f.service.reply())))
                assertNull(session.verifyPreflight(Response.isolatedForTest(request, f.service.reply())))
                assertFalse(session.confirm(true, null))
                assertNull(f.journal().read())
            }
            reject { r, p -> Response.isolatedForTest(r, p, method = "POST") }
            reject { r, p -> Response.isolatedForTest(r, p, hasBody = true) }
            reject { r, p -> Response.isolatedForTest(r, p, url = r.url + "?x=1") }
            reject { r, p -> Response.isolatedForTest(r, p, redirects = 1) }
            reject { r, p -> Response.isolatedForTest(r, p, sentHeaders = r.headers + ("Authorization" to "unused")) }
            reject { r, p -> Response.isolatedForTest(r, p, sentHeaders = r.headers + ("Cookie" to "unused")) }
            reject { r, p -> Response.isolatedForTest(r, p.copy(status = 302)) }
            reject { r, p -> Response.isolatedForTest(r, p.copy(headers = p.headers + ("location" to listOf(r.url)))) }
            reject { r, p -> Response.isolatedForTest(r, p.copy(headers = mapOf("content-type" to listOf("text/html")))) }
            reject { r, p -> Response.isolatedForTest(r, p.copy(body = ByteArray(BootstrapTrust.MAX_MANIFEST + 1))) }
            reject { r, p -> Response.isolatedForTest(r, p.copy(body = p.body.clone().also { it[0] = 65 })) }
            reject { r, _ -> Response.isolatedForTest(r, f.service.otherRevision()) }
            Fixture().use { other -> reject { r, _ -> Response.isolatedForTest(r, other.service.reply()) } }
            val session = checkNotNull(f.review())
            val request = checkNotNull(session.beginPreflight())
            assertEquals("GET", request.method)
            assertEquals(TrialService.API + "/.well-known/syn443/bootstrap/fixture-service", request.url)
            assertEquals(mapOf("Accept" to "application/jose", "Cache-Control" to "no-store"), request.headers)
            assertEquals(f.permit.candidateContentHash, request.candidateHash)
            assertEquals(f.permit.trialHash, request.trialHash)
            assertEquals(f.permit.permitHash, request.permitHash)
            assertNull(session.beginPreflight())
            val response = Response.isolatedForTest(request, f.service.reply())
            val proof = checkNotNull(session.verifyPreflight(response))
            assertNull(session.verifyPreflight(response))
            assertTrue(session.confirm(true, proof))
            assertFalse(session.confirm(true, proof))
            assertTrue(session.stop())
        }
        Fixture(adminOrigin = "https://other.example.invalid").use { f ->
            assertNull(checkNotNull(f.review()).beginPreflight())
        }
        Fixture(panelOrigin = "https://other.example.invalid").use { f ->
            assertNull(checkNotNull(f.review()).beginPreflight())
        }
    }

    @Test fun foreignOwnersEpochsAndAttemptsCannotExchangeProofs() {
        Fixture().use { f ->
            val first = checkNotNull(f.review())
            val second = checkNotNull(f.review())
            val request = checkNotNull(first.beginPreflight())
            val other = checkNotNull(second.beginPreflight())
            val response = Response.isolatedForTest(request, f.service.reply())
            assertNull(second.verifyPreflight(response))
            val proof = checkNotNull(first.verifyPreflight(response))
            assertNotNull(second.verifyPreflight(Response.isolatedForTest(other, f.service.reply())))
            assertFalse(second.confirm(true, proof))
            assertNull(f.journal().read())
            f.epoch++
            assertFalse(first.confirm(true, proof))
            assertNull(f.journal().read())
        }
        Fixture().use { f ->
            fun reject(change: (Request) -> Response) {
                val session = checkNotNull(f.review())
                val request = checkNotNull(session.beginPreflight())
                assertNull(session.verifyPreflight(change(request)))
            }
            reject { Response.isolatedForTest(it, f.service.reply(), owner = f.original.copy()) }
            reject { Response.isolatedForTest(it, f.service.reply(), networkEpoch = it.networkEpoch + 1) }
            reject { Response.isolatedForTest(it, f.service.reply(), candidateHash = "0".repeat(64)) }
            val session = checkNotNull(f.review())
            val proof = f.proof(session)
            f.service.floor = f.service.floor.copy(revision = 2)
            assertFalse(session.confirm(true, proof))
            assertNull(f.journal().read())
        }
        Fixture().use { f ->
            val session = f.arm()
            f.service.floor = f.service.floor.copy(revision = 2)
            assertFalse(session.dispatchCandidate(f.testing, f.candidate))
            assertEquals(Phase.RESTORE_PENDING, session.phase)
        }
    }

    @Test fun requestAndTrialDeadlinesRemainExclusive() {
        Fixture().use { f ->
            val session = checkNotNull(f.review())
            val request = checkNotNull(session.beginPreflight())
            assertEquals(30_000L, request.deadlineMs)
            f.elapsed = request.deadlineMs
            assertNull(session.verifyPreflight(Response.isolatedForTest(request, f.service.reply())))
        }
        Fixture().use { f ->
            val session = checkNotNull(f.review())
            f.elapsed = 20_000
            val request = checkNotNull(session.beginPreflight())
            assertEquals(37_500L, request.deadlineMs)
            f.elapsed = request.deadlineMs - 1
            val proof = checkNotNull(session.verifyPreflight(Response.isolatedForTest(request, f.service.reply())))
            f.elapsed++
            assertFalse(session.confirm(true, proof))
            assertNull(f.journal().read())
        }
        Fixture().use { f ->
            val session = f.arm()
            f.elapsed = 30_000
            assertFalse(session.dispatchCandidate(f.testing, f.candidate))
            assertEquals(Phase.RESTORE_PENDING, session.phase)
        }
        Fixture().use { f ->
            val journal = f.journal()
            val session = checkNotNull(LocalTrialSession.review(journal, f.permit, f.candidate) {
                if (journal.read()?.record == Record.CANDIDATE_CLAIMED) f.elapsed = 30_000
                f.fresh()
            })
            assertFalse(session.confirm(true, f.proof(session)))
            f.assertClosed()
        }
    }

    @Test fun rollbackNeedsCommittedLastGoodLeaseAndBothRestartSlots() {
        Fixture().use { f ->
            val s = f.service
            val original = s.assignment
            for (bad in listOf(original.copy(lastGood = null), original.copy(phase = "applying"),
                original.copy(candidate = original.active), original.copy(active = "wrong"),
                original.copy(epoch = 4), original.copy(floor = 8))) {
                s.assignment = bad
                assertNull(checkNotNull(f.review()).beginPreflight())
            }
            s.assignment = original
            s.leaseDeadline = 97_500
            assertNull(checkNotNull(f.review()).beginPreflight())
            s.leaseDeadline++
            s.runningHash = "a".repeat(64)
            assertNull(checkNotNull(f.review()).beginPreflight())
            s.runningHash = f.evidence.baselineContentHash
            val session = checkNotNull(f.review())
            val proof = f.proof(session)
            s.checkpoint = s.checkpoint.copy(heavyWallMs = listOf(1_700_000_000_000L, 1_700_000_000_001L))
            assertFalse(session.confirm(true, proof))
            assertNull(f.journal().read())
        }
    }

    @Test fun shortRestoreReserveAndExactBudgetBoundaryAreRejected() {
        for (reserve in listOf(20_000L, 48_000L)) Fixture(reserve = reserve).use { f ->
            assertNull(checkNotNull(f.review()).beginPreflight())
            assertNull(f.journal().read())
        }
        Fixture(reserve = 49_000).use { f ->
            val session = checkNotNull(f.review())
            assertTrue(session.confirm(true, f.proof(session)))
            assertTrue(session.stop())
        }
    }

    @Test fun workerBoundaryRejectsMainAndBinder() {
        Fixture().use { f ->
            val session = checkNotNull(f.review())
            fun reject() {
                val failure = assertThrows(LocalTrialJournalException::class.java) { session.beginPreflight() }
                assertEquals(LocalTrialJournalFailure.WRONG_THREAD, failure.reason)
            }
            InstrumentationRegistry.getInstrumentation().runOnMainSync { reject() }
            val thread = Thread.currentThread()
            val original = thread.name
            try {
                thread.name = "Binder:trial-test"
                reject()
            } finally {
                thread.name = original
            }
            assertNull(f.journal().read())
        }
    }
}
