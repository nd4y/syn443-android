package io.syn443.android

import io.syn443.android.vpn.AssignedPolicyRuntime
import io.syn443.android.vpn.LocalTrialBaselineReader
import io.syn443.android.vpn.LocalTrialDeviceIntent
import io.syn443.android.vpn.LocalTrialJournal
import io.syn443.android.vpn.LocalTrialSession
import io.syn443.identity.AssignmentState
import io.syn443.identity.Identity
import io.syn443.identity.IdentityOperation
import io.syn443.identity.LoginIntent
import io.syn443.identity.LoginRecovery
import io.syn443.identity.TimeWindow
import io.syn443.policy.Policy
import io.syn443.recovery.Checkpoint
import io.syn443.recovery.LocalTrialLifecycle.VerifiedWindow
import io.syn443.recovery.Recovery
import org.junit.Test
import java.lang.reflect.Modifier

/** Signed assignment with a virtual boot clock. No live VPN or trial owner is needed for recovery. */
class LocalTrialBaselineReaderTest {
    private class Fixture(val account: AssignedPolicyContinuityFixture) {
        val original = Checkpoint(desiredOn = true, generation = 7L)
        var checkpoint: Checkpoint? = original
        var login: LoginIntent? = account.login
        var context = Identity.hash("synthetic-original-context".toByteArray())
        var disk: AssignmentState? = account.state.copy()
        val saved: LocalTrialJournal.Binding

        init {
            val state = account.state
            val elapsed = account.elapsed
            val time = checkNotNull(state.time).window(account.boot, elapsed)
            val trialUntil = time.lowerMs + 30_000L
            val restoreUntil = trialUntil + 60_000L
            val envelope = Identity.hash(checkNotNull(state.journal.active).toByteArray())
            val intent = LocalTrialDeviceIntent.hash(
                context, state.journal.activationGeneration, account.boot, original, envelope,
            )
            val window = VerifiedWindow(
                account.boot, 4L, elapsed, elapsed + (trialUntil - time.upperMs),
                elapsed + (restoreUntil - time.upperMs), account.policy.activation.checks.count { it.required },
            )
            saved = LocalTrialJournal.Binding(
                Identity.hash("synthetic-trial".toByteArray()), Identity.hash("synthetic-permit".toByteArray()),
                envelope, account.policy.contentHash, account.policy.revision, intent, window,
                time.lowerMs, trialUntil, restoreUntil,
            )
        }

        fun read(record: LocalTrialJournal.Binding = saved, duringRead: () -> Unit = {}) =
            LocalTrialBaselineReader.read(
                saved = record, assigned = account.runtime, login = { login }, binding = { context },
                durable = { val result = disk; duringRead(); result },
                checkpoint = { checkpoint }, boot = { account.boot }, elapsed = { account.elapsed },
            )

        fun publish(state: AssignmentState) {
            disk = state
            checkNotNull(account.publish(snapshot = state).permit)
        }
    }

    private fun fixture(static: Boolean = true, lifetime: Long = 3_600_000L, block: (Fixture) -> Unit) {
        AssignedPolicyContinuityFixture(ManagedAdaptiveRoutesFairnessTest().config(choices = 3)).use { account ->
            val raw = """{"outbounds":[{"type":"http","tag":"entry","server":"192.0.2.1","server_port":443}],"route":{"final":"entry"}}"""
            account.renew(2_000L) {
                val next = it.copy(securityEpoch = 1, revocationFloor = 1,
                    refreshAfterMs = it.issuedAtMs + minOf(300_000L, lifetime / 2),
                    offlineUntilMs = it.issuedAtMs + lifetime)
                if (!static) next else next.copy(algorithmRevision = Policy.BASELINE_ALGORITHM,
                    requiredCapabilities = IdentityOperation.requiredCapabilities + "route.health.v1",
                    engineConfigB64 = Identity.encode(raw.toByteArray()), contentHash = Policy.hash(raw))
            }
            check(account.state.journal.phase == "committed" && account.state.activationReport != null)
            block(Fixture(account))
        }
    }

    @Test fun committedStaticBaselineSurvivesTrialDeadlineWithoutOwner() = fixture { f ->
        val account = f.account
        val saved = f.saved
        val first = checkNotNull(f.read())
        check(first.baseline.envelopeHash == saved.baselineEnvelopeHash &&
            first.baseline.contentHash == saved.baselineContentHash && first.baseline.revision == saved.baselinePolicyRevision &&
            first.baseline.requiredCount == 1 && first.baseline.intentHash == saved.intentHash)
        check(first.ticket == account.runtime.ticket(account.login) && first.checkpoint == f.original)
        check(first.boot == account.boot && first.elapsedMs == account.elapsed)
        check(first.toString() == "LocalTrialBaseline([redacted])")
        val fields = first.javaClass.declaredFields.filterNot { Modifier.isStatic(it.modifiers) || it.type.isPrimitive }
        check(fields.map { it.type }.toSet() == setOf(LocalTrialSession.Baseline::class.java,
            AssignedPolicyRuntime.Ticket::class.java, Checkpoint::class.java, TimeWindow::class.java))

        account.runtime.clear()
        account.elapsed = saved.verifiedWindow.trialDeadlineMs + 2_000L
        val lease = checkNotNull(account.publish().permit).deadlineElapsed
        val restored = checkNotNull(f.read())
        val window = checkNotNull(account.state.time).window(account.boot, account.elapsed)
        check(restored.time.lowerMs >= window.lowerMs && restored.time.upperMs >= window.upperMs &&
            restored.time.lowerMs >= saved.trialUntilMs && restored.time.upperMs < saved.restoreUntilMs)
        check(restored.elapsedMs == account.elapsed && restored.leaseDeadlineMs <= lease &&
            restored.leaseDeadlineMs > saved.verifiedWindow.restoreDeadlineMs)
        check(restored.ticket == first.ticket && restored.baseline.intentHash == saved.intentHash)
    }

    @Test fun originalIntentRejectsChangedLoginBootActivationAndConnect() = fixture { f ->
        val account = f.account
        val original = account.login
        val other = original.copy(ownerTag = LoginRecovery.ownerTag(account.bootstrap, "another-synthetic-user"))
        val stopped = Recovery.command(f.original, false)
        for (cp in listOf(null, f.original.copy(desiredOn = false), stopped, Recovery.command(stopped, true))) {
            f.checkpoint = cp
            check(f.read() == null)
        }
        f.checkpoint = f.original
        for (login in listOf(null, other, original.copy(generation = original.generation + 1))) {
            f.login = login
            check(f.read() == null)
        }
        f.login = original
        val context = f.context
        f.context = Identity.hash("synthetic-new-context".toByteArray())
        check(f.read() == null)
        f.context = context
        account.boot++
        check(f.read() == null)
        account.boot--
        checkNotNull(f.read())
        val state = account.state
        val activation = state.journal.activationGeneration + 1
        f.publish(state.copy(journal = state.journal.copy(activationGeneration = activation),
            activationReport = checkNotNull(state.activationReport).copy(activationGeneration = activation)))
        check(account.runtime.ticket(original).activation == activation)
        check(f.read() == null)
    }

    @Test fun exactBaselineAndRequiredChecksCannotBeSubstituted() = fixture { f ->
        val saved = f.saved
        val other = Identity.hash("synthetic-other".toByteArray())
        val window = saved.verifiedWindow
        val wrongCount = VerifiedWindow(window.boot, window.networkEpoch, window.observedElapsedMs,
            window.trialDeadlineMs, window.restoreDeadlineMs, 2)
        for (record in listOf(
            saved.copy(baselinePolicyRevision = saved.baselinePolicyRevision + 1),
            saved.copy(baselineEnvelopeHash = other),
            saved.copy(baselineContentHash = Policy.hash("another-content")),
            saved.copy(intentHash = other),
            saved.copy(verifiedWindow = wrongCount),
        )) check(f.read(record) == null)
        checkNotNull(f.read())
    }

    @Test fun durableRecordMustMatchThePublishedAssignmentAndReport() = fixture { f ->
        val committed = f.account.state
        val report = checkNotNull(committed.activationReport)
        f.disk = null
        check(f.read() == null)
        f.disk = committed.copy(time = checkNotNull(committed.time).let { it.copy(upperMs = it.upperMs + 1) })
        check(f.read() == null)
        f.disk = committed.copy(activationReport = null)
        check(f.read() == null)
        // Matching memory and disk alone cannot replace a matching activation report.
        for (invalid in listOf(
            null, report.copy(activationGeneration = report.activationGeneration + 1),
            report.copy(envelopeHash = Identity.hash("another-envelope".toByteArray())),
            report.copy(outcome = "degraded"),
            report.copy(policyRevision = report.policyRevision + 1, activePolicyRevision = report.activePolicyRevision + 1),
        )) {
            f.publish(committed.copy(activationReport = invalid))
            check(f.read() == null)
        }
        f.publish(committed)
        checkNotNull(f.read())
    }

    @Test fun revocationAndIdenticalRepublicationDuringDurableReadInvalidateTheSnapshot() = fixture { f ->
        val account = f.account
        val assigned = account.runtime
        fun reject(change: () -> Unit) {
            checkNotNull(f.read())
            var changed = false
            val result = f.read {
                if (!changed) {
                    change()
                    changed = true
                }
            }
            check(changed && result == null)
        }
        reject { f.checkpoint = Recovery.command(f.original, false) }
        f.checkpoint = f.original
        reject { f.checkpoint = Recovery.command(f.original, true) }
        f.checkpoint = f.original
        reject { f.login = account.login.copy(revision = account.login.revision + 1) }
        f.login = account.login
        val context = f.context
        reject { f.context = Identity.hash("changed-context".toByteArray()) }
        f.context = context
        reject { account.boot++ }
        account.boot--
        reject { assigned.clear() }
        check(f.read() == null)
        val before = account.publish()
        reject { account.publish() }
        val value = assigned.read(account.login)
        check(value !== before && value.state == before.state)
        // Even shared lease and ticket identities cannot stand in for the
        // exact Prepared observed before the blocking read.
        val replacement = AssignedPolicyRuntime.Prepared(
            value.login, value.state, value.candidate, value.candidateDeadline, value.permit,
            value.candidateBinding, value.permitBinding, value.lastWorking, value.failoverMeasurements,
            value.measurementScopes, value.measurementContinuity, value.history, value.subscriptionUntilMs,
        )
        val ticket = assigned.ticket(account.login)
        reject { assigned.publish(replacement) }
        check(assigned.read(account.login) === replacement && assigned.ticket(account.login) == ticket &&
            assigned.hasDiagnosticPermit(checkNotNull(value.permit)))
        checkNotNull(f.read())
    }

    @Test fun adaptiveOrUncommittedPublicationCannotRestore() {
        fixture(static = false) { f ->
            check(f.account.policy.algorithmRevision == Policy.ADAPTIVE_ALGORITHM)
            checkNotNull(f.account.runtime.read(f.account.login).permit)
            check(f.read() == null)
        }
        fixture { f ->
            val account = f.account
            val committed = account.state
            val journal = committed.journal
            f.publish(committed.copy(journal = journal.copy(phase = "degraded"),
                activationReport = checkNotNull(committed.activationReport).copy(outcome = "degraded")))
            check(f.read() == null)
            f.publish(committed.copy(journal = journal.copy(lastGood = null)))
            check(f.read() == null)
            f.publish(committed.copy(applyBoot = account.boot, applyDeadlineElapsed = account.elapsed + 1_000L))
            check(f.read() == null)
            f.publish(committed)
            checkNotNull(f.read())
            account.stage(3_000L) { it.copy(revocationFloor = it.revocationFloor + 1) }
            f.login = account.login
            f.disk = account.state
            check(account.state.journal.phase == "prepared" && account.state.journal.active == journal.active)
            checkNotNull(account.runtime.read(account.login).candidate)
            check(f.read() == null)
            account.beginActivation()
            f.disk = account.state
            check(account.state.journal.phase == "applying")
            check(f.read() == null)
        }
    }

    @Test fun baselineLeaseMustOutlastTheFullRestoreBudget() {
        for (lifetime in listOf(89_999L, 90_000L, 90_018L, 90_019L, 90_020L)) {
            fixture(lifetime = lifetime) { f ->
                val account = f.account
                val permit = checkNotNull(account.runtime.read(account.login).permit)
                val end = f.saved.verifiedWindow.restoreDeadlineMs
                check(end - account.elapsed == 89_000L && permit.deadlineElapsed - end == lifetime - 90_000L)
                // 89 s of remaining restoration can consume another 18 ms of drift.
                // Equality is insufficient. One elapsed tick also consumes 1 ms
                // of observed drift, without reducing that remaining allowance.
                check((f.read() != null) == (lifetime > 90_018L))
                account.elapsed++
                check((f.read() != null) == (lifetime > 90_019L))
            }
        }
    }
}
