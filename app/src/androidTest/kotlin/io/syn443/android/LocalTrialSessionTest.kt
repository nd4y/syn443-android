package io.syn443.android

import android.content.Context
import android.os.Build
import androidx.test.core.app.ApplicationProvider
import io.syn443.android.vpn.LocalTrialDeviceIntent
import io.syn443.android.vpn.LocalTrialJournal
import io.syn443.android.vpn.LocalTrialPreflight
import io.syn443.android.vpn.LocalTrialSession
import io.syn443.android.vpn.LocalTrialSession.Baseline
import io.syn443.android.vpn.LocalTrialSession.Frame
import io.syn443.identity.Identity
import io.syn443.policy.Canonical
import io.syn443.policy.LocalTrialBinding
import io.syn443.policy.VerifiedLocalTrialPermit
import io.syn443.recovery.LocalTrialLifecycle.End
import io.syn443.recovery.LocalTrialLifecycle.Phase
import io.syn443.recovery.LocalTrialLifecycle.Record
import io.syn443.recovery.LocalTrialLifecycle.Report
import io.syn443.recovery.LocalTrialLifecycle.VerifiedWindow
import io.syn443.recovery.LocalTrialRestoreCheck.Result
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.Closeable
import java.io.File
import java.security.KeyPair
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Signature
import java.util.Base64
import java.util.Locale
import java.util.UUID

/** A synthetic signed trial plus the real isolated journal. No network or engine. */
class LocalTrialSessionTest {
    internal data class Owner(val generation: Long = 7)

    companion object {
        private const val CREATED = 1_700_000_000_000L
        private const val LOWER = CREATED + 1_500L
        private const val UPPER = CREATED + 2_500L
        private const val ELAPSED = 10_000L
        private const val TRIAL_END = 37_500L
        private const val RESTORE_END = 97_500L

        private fun sha256(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(Locale.ROOT, it.toInt() and 255) }

        private fun signedPermit(binding: LocalTrialBinding, key: KeyPair, reserve: Long): VerifiedLocalTrialPermit {
            val trial = buildJsonObject {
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
                put("createdAtMs", CREATED)
                put("trialUntilMs", CREATED + 30_000)
                put("restoreUntilMs", CREATED + 30_000 + reserve)
                put("completion", "restore_baseline")
            }
            val expected = Canonical.encode(trial)
            val claims = buildJsonObject {
                put("schemaVersion", 1)
                put("audience", "syn443-local-trial")
                put("scope", "configuration.local-trial.v1")
                put("trialHash", Identity.hash(expected.toByteArray()))
                put("issuedAtMs", CREATED + 1_000)
                put("trial", trial)
            }
            val header = """{"alg":"ES256","kid":"fixture","typ":"syn443-local-trial+jws"}"""
            val input = Identity.encode(header.toByteArray()) + "." + Identity.encode(Canonical.encode(claims).toByteArray())
            val der = Signature.getInstance("SHA256withECDSA").run {
                initSign(key.private)
                update(input.toByteArray(Charsets.US_ASCII))
                sign()
            }
            val compact = input + "." + Identity.encode(Identity.derToRaw(der))
            val roots = mapOf("fixture" to Base64.getEncoder().encodeToString(key.public.encoded))
            return VerifiedLocalTrialPermit.verify(compact, expected, roots, binding, LOWER, UPPER)
        }
    }

    internal class Fixture(
        reserve: Long = 60_000, adminOrigin: String = TrialService.API, panelOrigin: String = TrialService.API,
    ) : Closeable {
        init { assumeTrue(BuildConfig.DEBUG && Build.HARDWARE in setOf("ranchu", "goldfish")) }

        val context = ApplicationProvider.getApplicationContext<Context>()
        val namespace = "local-trial-test-" + UUID.randomUUID().toString().replace("-", "")
        val service = TrialService(CREATED, adminOrigin, panelOrigin)
        val candidate = ("""{"dns":{"final":"syn443_dns_system","rules":[],"servers":[{"tag":"syn443_dns_system","type":"local"}],""" +
            """"strategy":"prefer_ipv4"},"outbounds":[{"type":"direct","tag":"direct"},""" +
            """{"server":"proxy.example.invalid","server_port":443,"tag":"proxy","type":"http"}],""" +
            """"route":{"final":"proxy","rules":[{"action":"reject","method":"drop","network":["udp"]}]}}""").toByteArray()
        val original = Owner()
        val testing = Owner()
        val restored = Owner()
        val evidence = LocalTrialBinding(
            Identity.random(), "fixture-device", service.thumbprint, Identity.bootstrapAuthority(service.bootstrap), Identity.random(),
            3, 1, 7, Identity.hash(service.envelope.toByteArray()), sha256(service.engine.toByteArray()), sha256(candidate),
            Identity.random(), CREATED - 1_000, CREATED + 120_000, CREATED - 1_000, CREATED + 120_000, CREATED + 120_000,
        )
        val permit = signedPermit(evidence, service.signer, reserve)
        val intent = Identity.random()
        var baseline: Baseline? = ordinary()
        var binding: LocalTrialBinding? = evidence
        var owner: Owner? = original
        var boot = 3
        var epoch = 4L
        var elapsed = ELAPSED
        var desired = true
        var clockOffset = 0L

        fun ordinary(intentHash: String = intent) = Baseline(evidence.baselineEnvelopeHash,
            evidence.baselineContentHash, evidence.baselinePolicyRevision, 2, intentHash)

        fun fresh() = Frame(boot, epoch, elapsed, desired, owner, baseline, binding,
            LOWER + (elapsed - ELAPSED) + clockOffset, UPPER + (elapsed - ELAPSED) + clockOffset, service.snapshot())

        fun journal() = LocalTrialJournal.isolatedForTest(context, namespace)
        fun review(bytes: ByteArray = candidate) = LocalTrialSession.review(journal(), permit, bytes, ::fresh)
        fun reviewAgain(original: LocalTrialJournal.Binding, bytes: ByteArray = candidate) =
            LocalTrialSession.reviewAgain(journal(), permit, bytes, original, ::fresh)
        fun resume() = LocalTrialSession.interrupted(journal(), ::fresh)

        fun proof(session: LocalTrialSession<Owner>): LocalTrialPreflight.Proof {
            val request = checkNotNull(session.beginPreflight())
            return checkNotNull(session.verifyPreflight(LocalTrialPreflight.Response.isolatedForTest(request, service.reply())))
        }

        fun arm(): LocalTrialSession<Owner> {
            val session = checkNotNull(review())
            assertTrue(session.confirm(true, proof(session)))
            assertEquals(Phase.RETIRING, session.phase)
            owner = null
            assertTrue(session.released(original, true, true, true))
            assertEquals(Phase.CANDIDATE_ARMED, session.phase)
            owner = testing
            return session
        }

        fun start(): LocalTrialSession<Owner> {
            val session = arm()
            assertTrue(session.dispatchCandidate(testing, candidate.copyOf()))
            assertEquals(Phase.TESTING, session.phase)
            return session
        }

        fun pendingRestore(): LocalTrialSession<Owner> {
            val session = start()
            assertTrue(session.report(testing, Report.MANAGEMENT_LOST))
            owner = null
            binding = null
            assertTrue(session.released(testing, true, true, true))
            assertEquals(Phase.RESTORE_PENDING, session.phase)
            return session
        }

        fun assertClosed() {
            assertEquals(Record.CLOSED, journal().read()?.record)
            assertNull(resume())
        }

        override fun close() {
            check(namespace.matches(Regex("local-trial-test-[0-9a-f]{32}")))
            val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            for (suffix in listOf("a", "b")) store.deleteEntry("syn443-$namespace-$suffix")
            val directory = File(context.noBackupFilesDir, namespace)
            directory.listFiles()?.forEach {
                check(it.name in setOf("claim.bin", "claim.bin.bak", "claim.bin.new"))
                check(it.isFile && it.delete())
            }
            check(!directory.exists() || directory.delete())
            val marker = File(context.noBackupFilesDir, "$namespace.lock")
            check(!marker.exists() || marker.delete())
        }
    }

    @Test fun conservativeUpperBoundFixesBothExclusiveDeadlines() {
        Fixture().use { f ->
            val session = checkNotNull(f.review())
            f.elapsed += 1_000 // Time in review does not buy extra runtime.
            assertTrue(session.confirm(true, f.proof(session)))
            val saved = checkNotNull(f.journal().read()).binding
            assertEquals(f.permit.trialHash, saved.trialHash)
            assertEquals(f.permit.permitHash, saved.permitHash)
            assertEquals(f.intent, saved.intentHash)
            assertEquals(ELAPSED, saved.verifiedWindow.observedElapsedMs)
            assertEquals(TRIAL_END, saved.verifiedWindow.trialDeadlineMs)
            assertEquals(RESTORE_END, saved.verifiedWindow.restoreDeadlineMs)
            f.owner = null
            assertTrue(session.released(f.original, true, true, true))
            f.owner = f.testing
            assertTrue(session.dispatchCandidate(f.testing, f.candidate))
            f.elapsed = TRIAL_END - 1
            assertEquals(Phase.TESTING, session.tick())
            f.elapsed = TRIAL_END
            assertEquals(Phase.RETIRING, session.tick())
            assertFalse(session.report(f.testing, Report.MANAGEMENT_REACHABLE))
            f.owner = null
            f.binding = null
            assertTrue(session.released(f.testing, true, true, true))
            assertTrue(session.claimRestore())
            f.owner = f.restored
            assertTrue(session.dispatchBaseline(f.restored))
            val batch = checkNotNull(session.ready(f.restored))
            f.elapsed = RESTORE_END - 1
            assertEquals(Phase.VERIFYING, session.tick())
            f.elapsed = RESTORE_END
            assertEquals(Result.UNVERIFIED, session.complete(batch, booleanArrayOf(true, true)))
            assertNotEquals(Phase.RESTORED, session.phase)
            f.assertClosed()
            assertFalse(session.claimRestore())
        }
    }

    @Test fun repeatedReviewKeepsBothDeadlinesAndRequiresFreshPreflight() {
        Fixture().use { f ->
            val initial = checkNotNull(f.review())
            val original = initial.journalBinding
            assertSame(original.verifiedWindow, initial.trialWindow)
            val previousProof = f.proof(initial)
            assertTrue(initial.stop())
            f.elapsed += 2_000
            var samples = 0
            val refused = checkNotNull(LocalTrialSession.reviewAgain(f.journal(), f.permit, f.candidate, original) {
                samples++
                f.fresh()
            })
            assertEquals(1, samples)
            assertEquals(Phase.REVIEW, refused.phase)
            assertEquals(f.elapsed, refused.trialWindow.observedElapsedMs)
            assertEquals(TRIAL_END, refused.trialWindow.trialDeadlineMs)
            assertEquals(RESTORE_END, refused.trialWindow.restoreDeadlineMs)
            assertFalse(refused.confirm(true, previousProof))
            assertEquals(End.PREFLIGHT_FAILED, refused.end)
            assertNull(f.journal().read())

            val next = checkNotNull(f.reviewAgain(original, f.candidate.copyOf()))
            val proof = f.proof(next)
            assertNotSame(previousProof, proof)
            assertNull(f.journal().read())
            assertTrue(next.confirm(true, proof))
            val claimed = checkNotNull(f.journal().read())
            assertEquals(Record.CANDIDATE_CLAIMED, claimed.record)
            assertEquals(original.copy(verifiedWindow = next.trialWindow), claimed.binding)
            assertTrue(next.stop())
            f.assertClosed()
        }
    }

    @Test fun repeatedReviewShortensBothDeadlinesBeforeDurableClaim() {
        Fixture().use { f ->
            val initial = checkNotNull(f.review())
            val original = initial.journalBinding
            assertTrue(initial.stop())
            f.elapsed += 4_000
            f.clockOffset = 2_000
            val next = checkNotNull(f.reviewAgain(original))
            val window = next.trialWindow
            assertSame(window, next.journalBinding.verifiedWindow)
            assertEquals(TRIAL_END - 2_000, window.trialDeadlineMs)
            assertEquals(RESTORE_END - 2_000, window.restoreDeadlineMs)
            assertEquals(60_000L, window.restoreDeadlineMs - window.trialDeadlineMs)
            assertEquals(TRIAL_END, original.verifiedWindow.trialDeadlineMs)
            assertEquals(RESTORE_END, original.verifiedWindow.restoreDeadlineMs)
            val proof = f.proof(next)
            f.elapsed += 500
            assertTrue(next.confirm(true, proof))
            val claimed = checkNotNull(f.journal().read())
            assertEquals(next.journalBinding, claimed.binding)
            assertEquals(ELAPSED + 4_000, claimed.binding.verifiedWindow.observedElapsedMs)
            assertEquals(f.elapsed, claimed.lastElapsedMs)

            // Simulate process loss after the write. Only the shortened restore
            // remains possible, with neither a candidate nor a transferable proof.
            f.owner = null
            f.binding = null
            f.elapsed = window.trialDeadlineMs
            val resumed = checkNotNull(f.resume())
            assertEquals(claimed.binding, resumed.journalBinding)
            assertFalse(resumed.confirm(true, proof))
            assertTrue(resumed.released(null, true, true, true))
            assertTrue(resumed.claimRestore())
            f.owner = f.restored
            assertTrue(resumed.dispatchBaseline(f.restored))
            val batch = checkNotNull(resumed.ready(f.restored))
            f.elapsed = window.restoreDeadlineMs
            assertEquals(Result.UNVERIFIED, resumed.complete(batch, booleanArrayOf(true, true)))
            f.assertClosed()
        }
    }

    @Test fun repeatedReviewRejectsChangedBindingsAndContext() {
        Fixture().use { f ->
            val context = Identity.random()
            fun baseline() = f.ordinary(LocalTrialDeviceIntent.hash(context, f.service.assignment.activationGeneration,
                f.boot, f.service.checkpoint, f.evidence.baselineEnvelopeHash))
            f.baseline = baseline()
            val original = checkNotNull(f.review()).journalBinding
            val inconsistent = with(original.verifiedWindow) {
                VerifiedWindow(boot, networkEpoch, observedElapsedMs, trialDeadlineMs, restoreDeadlineMs - 1,
                    baselineRequiredCount)
            }
            for (changed in listOf(
                original.copy(trialHash = Identity.random()), original.copy(permitHash = Identity.random()),
                original.copy(baselineEnvelopeHash = Identity.random()), original.copy(baselineContentHash = "0".repeat(64)),
                original.copy(baselinePolicyRevision = original.baselinePolicyRevision + 1),
                original.copy(createdAtMs = original.createdAtMs - 1_000),
                original.copy(trialUntilMs = original.trialUntilMs + 1_000),
                original.copy(restoreUntilMs = original.restoreUntilMs + 1_000),
                original.copy(verifiedWindow = inconsistent),
            )) assertNull(f.reviewAgain(changed))
            assertNull(f.reviewAgain(original, f.candidate.copyOf().also { it[0] = 32 }))
            f.boot++
            assertNull(f.reviewAgain(original))
            f.boot--
            f.epoch++
            assertNull(f.reviewAgain(original))
            f.epoch--
            f.baseline = with(baseline()) { Baseline(envelopeHash, contentHash, revision, 1, intentHash) }
            assertNull(f.reviewAgain(original))
            f.service.assignment = f.service.assignment.copy(activationGeneration = f.service.assignment.activationGeneration + 1)
            f.baseline = baseline()
            assertNotEquals(original.intentHash, checkNotNull(f.baseline).intentHash)
            assertNull(f.reviewAgain(original))
            assertNull(f.journal().read())
        }
    }

    @Test fun repeatedReviewRejectsRegressedProjectionAndExpiredWindow() {
        Fixture().use { f ->
            val original = checkNotNull(f.review()).journalBinding
            f.elapsed = ELAPSED - 1
            f.clockOffset = 1 // Same authenticated time, but earlier elapsed sample.
            assertNull(f.reviewAgain(original))
            f.elapsed = ELAPSED + 500
            f.clockOffset = -1 // A newer upper bound still trails the original projection by one millisecond.
            assertNotNull(f.review())
            assertNull(f.reviewAgain(original))
            f.clockOffset = 0
            val next = checkNotNull(f.reviewAgain(original))
            f.elapsed = TRIAL_END - 1
            assertNotNull(f.reviewAgain(next.journalBinding))
            f.elapsed++
            f.clockOffset = -1
            assertNotNull(f.review())
            assertNull(f.reviewAgain(next.journalBinding))
            f.clockOffset = 0
            assertNull(f.reviewAgain(original))
            assertNull(f.journal().read())
        }
    }

    @Test fun managementLossRequiresFreshAuthorizedRollbackProof() {
        Fixture().use { f ->
            val session = f.start()
            assertTrue(f.confirmRunning(session))
            assertTrue(session.report(f.testing, Report.MANAGEMENT_LOST))
            assertEquals(End.MANAGEMENT_LOST, session.end)
            f.owner = null
            f.binding = null
            assertFalse(session.claimRestore())
            assertFalse(session.released(f.testing.copy(), true, true, true))
            assertFalse(session.released(f.testing, true, false, true))
            assertTrue(session.released(f.testing, true, true, true))
            assertTrue(session.claimRestore())
            assertEquals(Record.RESTORE_CLAIMED, f.journal().read()?.record)
            f.owner = f.restored
            assertTrue(session.dispatchBaseline(f.restored))
            assertNull(session.ready(f.testing))
            val batch = checkNotNull(session.ready(f.restored))
            assertEquals(Phase.VERIFYING, session.phase)
            assertEquals(Record.RESTORE_CLAIMED, f.journal().read()?.record)
            assertEquals(Result.PASSED, session.complete(batch, booleanArrayOf(true, true)))
            assertEquals(Phase.RESTORED, session.phase)
            assertEquals(End.MANAGEMENT_LOST, session.end)
            assertEquals(Record.CLOSED, f.journal().read()?.record)
            assertEquals(Result.STALE, session.complete(batch, booleanArrayOf(true, true)))
            assertNull(f.resume())
        }
    }

    @Test fun interruptedClaimRestoresOnceWithoutReplayingCandidate() {
        Fixture().use { f ->
            f.start()
            f.elapsed = TRIAL_END + 1
            f.owner = null
            f.binding = null
            val resumed = checkNotNull(f.resume())
            val stale = checkNotNull(f.resume())
            assertEquals(End.INTERRUPTED, resumed.end)
            assertFalse(resumed.confirm(true, null))
            assertFalse(resumed.dispatchCandidate(f.testing, f.candidate))
            assertFalse(resumed.released(f.testing, true, true, true))
            assertTrue(resumed.released(null, true, true, true))
            assertTrue(resumed.claimRestore())
            assertFalse(resumed.claimRestore())
            // A stale candidate claimant cannot close the winner's restore claim.
            stale.stop()
            assertEquals(Record.RESTORE_CLAIMED, f.journal().read()?.record)
            assertNull(f.resume()) // The restore claim may already have reached the engine.
            f.owner = f.restored
            assertTrue(resumed.dispatchBaseline(f.restored))
            val batch = checkNotNull(resumed.ready(f.restored))
            assertEquals(Result.PASSED, resumed.complete(batch, booleanArrayOf(true, true)))
            assertEquals(Record.CLOSED, f.journal().read()?.record)
        }
    }

    @Test fun staleConsentOrCandidateCannotCrossTheDispatchBoundary() {
        Fixture().use { f ->
            assertNull(f.review(f.candidate + byteArrayOf(32)))
            val declined = checkNotNull(f.review())
            assertFalse(declined.confirm(false, f.proof(declined)))
            assertFalse(checkNotNull(f.review()).confirm(true, null))
            val stale = checkNotNull(f.review())
            val proof = f.proof(stale)
            f.binding = f.evidence.copy(authorizationBinding = Identity.random())
            assertFalse(stale.confirm(true, proof))
            assertNull(f.journal().read())
        }
        Fixture().use { f ->
            val stale = checkNotNull(f.review())
            val proof = f.proof(stale)
            f.owner = f.original.copy()
            assertFalse(stale.confirm(true, proof))
            assertNull(f.journal().read())
        }
        Fixture().use { f ->
            val session = f.arm()
            val changed = f.candidate.clone().also { it[0] = 32 }
            assertFalse(session.dispatchCandidate(f.testing, changed))
            assertEquals(Phase.RESTORE_PENDING, session.phase)
            assertFalse(session.dispatchCandidate(f.testing, f.candidate))
            // The original owner was retired. Its authorized rollback is still needed.
            assertEquals(Record.CANDIDATE_CLAIMED, f.journal().read()?.record)
        }
        Fixture().use { f ->
            val session = checkNotNull(f.review())
            assertTrue(session.confirm(true, f.proof(session)))
            f.owner = null
            f.baseline = f.ordinary(Identity.random())
            assertFalse(session.released(f.original, true, true, true))
            f.assertClosed()
        }
        Fixture().use { f ->
            val session = f.arm()
            f.baseline = f.ordinary(Identity.random())
            assertFalse(session.dispatchCandidate(f.testing, f.candidate))
            assertEquals(Phase.ABANDONED, session.phase)
            f.assertClosed()
        }
    }

    @Test fun changedIntentAndRegressedTimePreventRecovery() {
        Fixture().use { f ->
            val session = checkNotNull(f.review())
            f.elapsed += 500
            assertTrue(session.confirm(true, f.proof(session)))
            f.owner = null
            f.binding = null
            f.elapsed-- // Still above review time, but below the durable claim.
            assertNull(f.resume())
            f.elapsed++
            f.baseline = f.ordinary(Identity.random())
            assertNull(f.resume())
            f.baseline = null
            assertNull(f.resume())
            f.baseline = f.ordinary()
            f.boot++
            assertNull(f.resume())
        }
        Fixture().use { f ->
            val session = f.arm()
            f.elapsed++
            f.clockOffset = -2 // Elapsed advanced but both trusted bounds regressed.
            assertFalse(session.dispatchCandidate(f.testing, f.candidate))
            f.assertClosed()
        }
        Fixture().use { f ->
            val session = f.pendingRestore()
            f.baseline = f.ordinary(Identity.random())
            assertFalse(session.claimRestore())
            f.assertClosed()
        }
        Fixture().use { f ->
            val session = f.pendingRestore()
            assertTrue(session.claimRestore())
            f.owner = f.restored
            f.baseline = f.ordinary(Identity.random())
            assertFalse(session.dispatchBaseline(f.restored))
            f.assertClosed()
        }
        Fixture().use { f ->
            val session = f.pendingRestore()
            assertTrue(session.claimRestore())
            f.owner = f.restored
            assertTrue(session.dispatchBaseline(f.restored))
            f.baseline = null
            assertNull(session.ready(f.restored))
            f.assertClosed()
        }
    }

    @Test fun stopConsumesThePermitAndBlocksLaterCallbacks() {
        Fixture().use { f ->
            val session = f.start()
            assertTrue(session.stop())
            assertEquals(Phase.STOPPED, session.phase)
            assertEquals(Record.CLOSED, f.journal().read()?.record)
            assertFalse(session.confirm(true, null))
            assertFalse(session.report(f.testing, Report.MANAGEMENT_REACHABLE))
            f.owner = null
            assertFalse(session.released(f.testing, true, true, true))
            assertFalse(session.claimRestore())
            assertNull(f.resume())
            f.owner = f.original
            assertFalse(f.review()?.let { next -> next.confirm(true, f.proof(next)) } == true)
            assertEquals(Record.CLOSED, f.journal().read()?.record)
        }
        Fixture().use { f ->
            val session = f.start()
            f.desired = false
            assertFalse(session.report(f.testing.copy(), Report.MANAGEMENT_REACHABLE))
            assertEquals(Phase.TESTING, session.phase)
            assertFalse(session.report(f.testing, Report.MANAGEMENT_REACHABLE))
            assertEquals(Phase.STOPPED, session.phase)
            f.assertClosed()
        }
        Fixture().use { f ->
            val session = f.start()
            assertFalse(session.report(f.testing, Report.MANAGEMENT_REACHABLE))
            assertEquals(Phase.TESTING, session.phase)
            f.elapsed = TRIAL_END
            assertFalse(session.report(f.testing, Report.MANAGEMENT_REACHABLE))
            assertEquals(Phase.RETIRING, session.phase)
            assertEquals(End.DEADLINE, session.end)
        }
        Fixture().use { f ->
            val session = f.start()
            f.epoch++
            assertFalse(session.report(f.testing, Report.MANAGEMENT_REACHABLE))
            assertEquals(Phase.RETIRING, session.phase)
            assertEquals(End.NETWORK_CHANGED, session.end)
        }
    }
}
