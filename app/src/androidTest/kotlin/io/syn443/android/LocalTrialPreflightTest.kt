package io.syn443.android

import android.os.RemoteException
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.LocalTrialSessionTest.Fixture
import io.syn443.android.vpn.ITrialServiceCheck
import io.syn443.android.vpn.LocalTrialJournalException
import io.syn443.android.vpn.LocalTrialJournalFailure
import io.syn443.android.vpn.LocalTrialPreflight
import io.syn443.android.vpn.LocalTrialPreflight.Request
import io.syn443.android.vpn.LocalTrialPreflight.Response
import io.syn443.android.vpn.LocalTrialSession
import io.syn443.android.vpn.TrialServiceDispatch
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
internal class TrialService(private val created: Long, adminOrigin: String, panelOrigin: String, baselinePort: Int? = null) {
    companion object {
        const val API = "https://api.example.invalid"

        internal fun proxyEngine(port: Int?): String {
            val server = if (port == null) "proxy.example.invalid" else "127.0.0.1"
            val target = port ?: 443
            require(target in 1..65535)
            return """{"dns":{"final":"syn443_dns_system","rules":[],"servers":[{"tag":"syn443_dns_system","type":"local"}],""" +
                """"strategy":"prefer_ipv4"},"outbounds":[{"type":"direct","tag":"direct"},""" +
                """{"server":"$server","server_port":$target,"tag":"proxy","type":"http"}],""" +
                """"route":{"final":"proxy","rules":[{"action":"reject","method":"drop","network":["udp"]}]}}"""
        }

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
    val engine = if (baselinePort == null) """{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}"""
        else proxyEngine(baselinePort)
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
    /** Same-process Binder keeps the exact buffers visible for cleanup assertions. */
    private class ServiceCheck(private val f: Fixture) : ITrialServiceCheck.Stub() {
        val session = checkNotNull(f.review())
        val pauses = mutableListOf<Long>()
        var attached = true
        var live = true
        var confirmed = true
        var now = f.elapsed
        var start: () -> ITrialServiceCheck? = { this }
        var receive: (Int) -> ByteArray? = { f.service.reply().body }
        var onPause: () -> Unit = {}
        var onCancel: () -> Unit = {}
        private val original = f.candidate.copyOf()
        private var starts = 0
        private var takes = 0
        private var cancels = 0
        private var exactCopy = false
        private var sent: ByteArray? = null
        private var returned: ByteArray? = null
        private val dispatch = TrialServiceDispatch(
            current = { live },
            begin = { owner, bytes ->
                starts++
                exactCopy = owner.isBinderAlive && bytes !== f.candidate && bytes.contentEquals(original)
                sent = bytes
                start()
            },
            confirmed = { confirmed },
        )

        override fun take(): ByteArray? {
            takes++
            check(takes <= 240)
            return receive(takes).also { returned = it }
        }

        override fun cancel() {
            cancels++
            onCancel()
        }

        fun exchange(bytes: ByteArray = f.candidate) = session.runPreflightForTest(
            bytes, dispatch, attached = { attached }, elapsed = { now },
            pause = { pauses.add(it); onPause() },
        )

        fun checkCalls(expectedTakes: Int, expectedStarts: Int = 1, expectedCancels: Int = expectedStarts) {
            assertEquals(expectedStarts, starts)
            assertEquals(expectedTakes, takes)
            assertEquals(expectedCancels, cancels)
            assertTrue(pauses.all { it in 1L..100L })
            assertTrue(f.candidate.contentEquals(original))
            if (expectedStarts > 0) {
                assertTrue(exactCopy)
                assertTrue(checkNotNull(sent).all { it == 0.toByte() })
            }
            returned?.let { body -> assertTrue(body.all { it == 0.toByte() }) }
            assertNull(f.journal().read())
        }

        fun reject(expectedTakes: Int = 1, expectedCancels: Int = 1) {
            assertNull(exchange())
            checkCalls(expectedTakes, expectedCancels = expectedCancels)
            assertNull(session.beginPreflight())
        }
    }

    @Test fun workerVerifiesSignedManifestBeforeConsent() {
        Fixture().use { f ->
            val check = ServiceCheck(f)
            check.receive = { if (it == 1) null else f.service.reply().body }
            check.onPause = { check.now++; f.elapsed++ }
            val proof = checkNotNull(check.exchange())
            assertEquals(1, check.pauses.size)
            check.checkCalls(2)
            assertEquals(Phase.REVIEW, check.session.phase)
            assertNull(check.exchange())
            check.checkCalls(2)
            assertTrue(check.session.confirm(true, proof))
            assertEquals(Record.CANDIDATE_CLAIMED, f.journal().read()?.record)
            assertFalse(check.session.confirm(true, proof))
            assertTrue(check.session.stop())
        }
    }

    @Test fun workerRejectsChangedCandidateBeforeDispatch() {
        Fixture().use { f ->
            val check = ServiceCheck(f)
            val changed = f.candidate.copyOf().also { it[0] = 0 }
            val before = changed.copyOf()
            assertNull(check.exchange(changed))
            assertTrue(changed.contentEquals(before))
            check.checkCalls(0, expectedStarts = 0)
            assertNotNull(check.session.beginPreflight())
        }
    }

    @Test fun workerCancelsOnTerminalReplyOrTransportFailure() {
        Fixture().use { f ->
            ServiceCheck(f).apply { start = { null } }.reject(0, 0)
            ServiceCheck(f).apply { start = { throw RemoteException() } }.reject(0, 0)
            ServiceCheck(f).apply { receive = { byteArrayOf() } }.reject()
            ServiceCheck(f).apply { receive = { ByteArray(BootstrapTrust.MAX_MANIFEST + 1) { 1 } } }.reject()
            ServiceCheck(f).apply { receive = { throw RemoteException() } }.reject()
            ServiceCheck(f).apply { onCancel = { throw RemoteException() } }.reject()
        }
    }

    @Test fun workerRejectsAnotherSignedManifest() {
        Fixture().use { f ->
            ServiceCheck(f).apply { receive = { f.service.otherRevision().body } }.reject()
            ServiceCheck(f).apply { receive = { f.service.reply().body.also { it[0] = 0 } } }.reject()
        }
    }

    @Test fun workerDropsReplyAfterOwnerOrDispatchLoss() {
        Fixture().use { f ->
            ServiceCheck(f).apply {
                receive = { f.owner = null; f.service.reply().body }
            }.reject()
            f.owner = f.original
            ServiceCheck(f).apply {
                receive = { f.owner = f.original.copy(); f.service.reply().body }
            }.reject()
            f.owner = f.original
            ServiceCheck(f).apply {
                receive = { live = false; f.service.reply().body }
            }.reject()
            ServiceCheck(f).apply {
                receive = { attached = false; f.service.reply().body }
            }.reject()
            ServiceCheck(f).apply {
                receive = { session.cancel(); f.service.reply().body }
            }.reject()
        }
    }

    @Test fun workerStopsAtDeadlineOrPollLimit() {
        Fixture().use { f ->
            // The fresh session frame still says 10 s. The worker's own clock must fence take().
            ServiceCheck(f).apply {
                receive = { now = 30_000; f.service.reply().body }
            }.reject()
            ServiceCheck(f).apply {
                receive = { now--; f.service.reply().body }
            }.reject()
            val expiring = ServiceCheck(f).apply {
                receive = { now = 29_999; null }
                onPause = { now = 30_000 }
            }
            expiring.reject()
            assertEquals(listOf(1L), expiring.pauses)
            val pending = ServiceCheck(f).apply { receive = { null } }
            pending.reject(240)
            assertEquals(239, pending.pauses.size)
        }
    }

    @Test fun workerCancelsWhenDetachedDuringPause() {
        Fixture().use { f ->
            val check = ServiceCheck(f)
            check.receive = { if (it == 1) null else f.service.reply().body }
            check.onPause = { check.attached = false }
            check.reject()
            assertEquals(1, check.pauses.size)
        }
    }

    @Test fun workerRechecksLeaseDuringExchangeAndAtConsent() {
        Fixture().use { f ->
            // Both deadlines still cover restoration. A new lease cannot authorize this attempt.
            ServiceCheck(f).apply {
                receive = { f.service.leaseDeadline--; f.service.reply().body }
            }.reject()
            val check = ServiceCheck(f)
            val proof = checkNotNull(check.exchange())
            check.checkCalls(1)
            f.service.leaseDeadline--
            assertFalse(check.session.confirm(true, proof))
            assertNull(f.journal().read())
        }
    }

    @Test fun workerRejectsRevokedConfirmation() {
        Fixture().use { f ->
            ServiceCheck(f).apply {
                onCancel = { confirmed = false }
            }.reject()
        }
    }

    @Test fun workerForbidsMainAndBinderBeforeDispatch() {
        Fixture().use { f ->
            val check = ServiceCheck(f)
            fun reject() {
                val failure = assertThrows(LocalTrialJournalException::class.java) { check.exchange() }
                assertEquals(LocalTrialJournalFailure.WRONG_THREAD, failure.reason)
            }
            InstrumentationRegistry.getInstrumentation().runOnMainSync { reject() }
            val thread = Thread.currentThread()
            val original = thread.name
            try {
                thread.name = "Binder:trial-worker-test"
                reject()
            } finally {
                thread.name = original
            }
            check.checkCalls(0, expectedStarts = 0)
        }
    }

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
