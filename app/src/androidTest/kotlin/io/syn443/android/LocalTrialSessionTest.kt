package io.syn443.android

import android.content.Context
import android.os.Build
import androidx.test.core.app.ApplicationProvider
import io.syn443.android.vpn.LocalTrialJournal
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
import io.syn443.recovery.LocalTrialRestoreCheck.Result
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.Closeable
import java.io.File
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.Locale
import java.util.UUID

/** A synthetic signed trial plus the real isolated journal. No network or engine. */
class LocalTrialSessionTest {
    private data class Owner(val generation: Long = 7)

    companion object {
        private const val CREATED = 1_700_000_000_000L
        private const val LOWER = CREATED + 1_500L
        private const val UPPER = CREATED + 2_500L
        private const val ELAPSED = 10_000L
        private const val TRIAL_END = 37_500L
        private const val RESTORE_END = 57_500L

        private fun sha256(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(Locale.ROOT, it.toInt() and 255) }

        private fun signedPermit(binding: LocalTrialBinding): VerifiedLocalTrialPermit {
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
                put("restoreUntilMs", CREATED + 50_000)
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
            val key = KeyPairGenerator.getInstance("EC").apply {
                initialize(ECGenParameterSpec("secp256r1"))
            }.generateKeyPair()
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

    private class Fixture : Closeable {
        init { assumeTrue(BuildConfig.DEBUG && Build.HARDWARE in setOf("ranchu", "goldfish")) }

        val context = ApplicationProvider.getApplicationContext<Context>()
        val namespace = "local-trial-test-" + UUID.randomUUID().toString().replace("-", "")
        val candidate = """{"path":"synthetic-trial"}""".toByteArray()
        val original = Owner()
        val testing = Owner()
        val restored = Owner()
        val evidence = LocalTrialBinding(
            Identity.random(), "fixture-device", Identity.random(), Identity.random(), Identity.random(),
            3, 1, 7, Identity.random(), sha256("synthetic baseline".toByteArray()), sha256(candidate),
            Identity.random(), CREATED - 1_000, CREATED + 60_000, CREATED - 1_000, CREATED + 60_000, CREATED + 60_000,
        )
        val permit = signedPermit(evidence)
        val intent = Identity.random()
        var baseline: Baseline? = ordinary()
        var binding: LocalTrialBinding? = evidence
        var owner: Owner? = original
        var boot = 3
        var elapsed = ELAPSED
        var desired = true
        var clockOffset = 0L

        fun ordinary(intentHash: String = intent) = Baseline(evidence.baselineEnvelopeHash,
            evidence.baselineContentHash, evidence.baselinePolicyRevision, 2, intentHash)

        fun fresh() = Frame(boot, 4, elapsed, desired, owner, baseline, binding,
            LOWER + (elapsed - ELAPSED) + clockOffset, UPPER + (elapsed - ELAPSED) + clockOffset)

        fun journal() = LocalTrialJournal.isolatedForTest(context, namespace)
        fun review(bytes: ByteArray = candidate) = LocalTrialSession.review(journal(), permit, bytes, ::fresh)
        fun resume() = LocalTrialSession.interrupted(journal(), ::fresh)

        fun arm(): LocalTrialSession<Owner> {
            val session = checkNotNull(review())
            assertTrue(session.confirm(true, true))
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
            assertTrue(session.confirm(true, true))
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

    @Test fun managementLossRequiresFreshAuthorizedRollbackProof() {
        Fixture().use { f ->
            val session = f.start()
            assertTrue(session.report(f.testing, Report.MANAGEMENT_REACHABLE))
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
            assertFalse(resumed.confirm(true, true))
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
            assertFalse(checkNotNull(f.review()).confirm(false, true))
            assertFalse(checkNotNull(f.review()).confirm(true, false))
            val stale = checkNotNull(f.review())
            f.binding = f.evidence.copy(authorizationBinding = Identity.random())
            assertFalse(stale.confirm(true, true))
            assertNull(f.journal().read())
        }
        Fixture().use { f ->
            val stale = checkNotNull(f.review())
            f.owner = f.original.copy()
            assertFalse(stale.confirm(true, true))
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
            assertTrue(session.confirm(true, true))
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
            assertTrue(session.confirm(true, true))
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
            assertFalse(session.confirm(true, true))
            assertFalse(session.report(f.testing, Report.MANAGEMENT_REACHABLE))
            f.owner = null
            assertFalse(session.released(f.testing, true, true, true))
            assertFalse(session.claimRestore())
            assertNull(f.resume())
            f.owner = f.original
            assertFalse(f.review()?.confirm(true, true) == true)
            assertEquals(Record.CLOSED, f.journal().read()?.record)
        }
        Fixture().use { f ->
            val session = f.start()
            f.desired = false
            assertFalse(session.report(f.testing, Report.MANAGEMENT_REACHABLE))
            assertEquals(Phase.STOPPED, session.phase)
            f.assertClosed()
        }
    }
}
