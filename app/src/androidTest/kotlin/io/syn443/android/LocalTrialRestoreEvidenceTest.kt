package io.syn443.android

import io.syn443.android.LocalTrialSessionTest.Fixture
import io.syn443.android.vpn.LocalTrialRestoreEvidence
import io.syn443.health.Batch
import io.syn443.health.CheckJob
import io.syn443.health.CheckObservation
import io.syn443.health.Failure
import io.syn443.health.HandshakeFailure
import io.syn443.health.Outcome
import io.syn443.health.Probe
import io.syn443.health.ProbePool
import io.syn443.health.Stage
import io.syn443.policy.Check
import io.syn443.policy.Policy
import io.syn443.recovery.LocalTrialLifecycle.Phase
import io.syn443.recovery.LocalTrialRestoreCheck.Result
import org.junit.Assert.*
import org.junit.Test
import java.io.EOFException

class LocalTrialRestoreEvidenceTest {
    private val first = Check("one", "https_204", "https://health.example.invalid/one")
    private val second = Check("two", "https_204", "https://health.example.invalid/two")
    private val plan = listOf(first, second)
    private fun response(outcome: Outcome = Outcome.PASS) = CheckObservation(outcome, stage = Stage.RESPONSE)
    private fun batch(rows: List<CheckObservation>) = Batch(rows.map { it.outcome }, rows)
    private fun passing(count: Int) = batch(List(count) { response() })
    private fun expect(expected: BooleanArray, actual: BooleanArray?) =
        assertTrue(actual != null && expected.contentEquals(actual))

    @Test fun restoredCheckJobCommitsExactlyOneTerminalSessionResult() {
        for ((expected, phase) in listOf(
            Result.PASSED to Phase.RESTORED, Result.FAILED to Phase.FAILED, Result.UNVERIFIED to Phase.UNVERIFIED,
        )) Fixture().use { f ->
            val session = f.pendingRestore()
            assertTrue(session.claimRestore())
            f.owner = f.restored
            assertTrue(session.dispatchBaseline(f.restored))
            val ticket = checkNotNull(session.ready(f.restored))
            val original = Policy.verifyBound(f.service.envelope, f.service.bootstrap.roots, f.evidence.ownDevice,
                f.evidence.keyThumbprint, f.fresh().lowerMs)
            val targets = Policy.internetChecks(true, original, f.evidence.baselineContentHash)
            assertTrue(targets == plan)
            val evidence = LocalTrialRestoreEvidence(targets, f.elapsed, session.trialWindow.restoreDeadlineMs)
            val started = ++f.elapsed
            // Use the real batch worker and its exception classification, without a network.
            val result = ProbePool().use { pool ->
                CheckJob(pool, Probe { check, scope ->
                    scope.enter(Stage.RESPONSE)
                    if (check == second && expected == Result.UNVERIFIED) throw EOFException()
                    check != second || expected != Result.FAILED
                }, { started }).run(targets)
            }
            val completed = ++f.elapsed
            val values = evidence.complete(targets, result, false, true, started, completed, f.elapsed)
            if (expected == Result.UNVERIFIED) {
                assertEquals(Failure.EOF, result.observations.last().failure)
                assertNull(values)
            } else expect(booleanArrayOf(true, expected == Result.PASSED), values)
            assertEquals(expected, session.complete(ticket, values))
            assertEquals(phase, session.phase)
            assertEquals(Result.STALE, session.complete(ticket, booleanArrayOf(true, true)))
            assertEquals(phase, session.phase)
            f.assertClosed()
        }
    }

    @Test fun restorePinsMandatoryTargetsByIdentityOrderAndType() {
        fun observe(planned: List<Check>, actual: List<Check> = planned) =
            LocalTrialRestoreEvidence(planned, 0, 100).complete(actual, passing(actual.size), false, true, 0, 0, 0)
        val eight = List(8) { first.copy(id = "id_$it", target = first.target + it) }
        expect(BooleanArray(8) { true }, observe(eight, eight.map { it.copy() }))
        expect(booleanArrayOf(true), observe(listOf(first)))
        assertNull(observe(emptyList()))
        assertNull(observe(eight + second))
        assertNull(observe(listOf(first, second.copy(id = first.id))))
        for (invalid in listOf(first.copy(id = ""), first.copy(id = "a".repeat(49)),
            first.copy(required = false), first.copy(type = "tcp"), first.copy(port = 443),
            first.copy(expected = "other"), first.copy(target = "invalid"))) {
            assertNull(observe(listOf(invalid)))
        }
        assertNull(observe(plan, plan.reversed()))
        assertNull(observe(plan, listOf(first)))
        assertNull(observe(plan, listOf(first, first)))
        assertNull(observe(plan, listOf(first, second.copy(id = "foreign"))))
        assertNull(observe(plan, listOf(first, second.copy(target = first.target))))
        val mutable = plan.toMutableList()
        val pinned = LocalTrialRestoreEvidence(mutable, 0, 100)
        mutable[1] = second.copy(id = "replacement")
        assertNull(pinned.complete(mutable, passing(2), false, true, 0, 0, 0))
    }

    @Test fun restoreRequiresEveryFinalResponseAndKeepsNegativeVerdicts() {
        fun observe(result: Batch?) =
            LocalTrialRestoreEvidence(plan, 1, 100).complete(plan, result, false, true, 2, 3, 4)
        val recovered = CheckObservation(Outcome.PASS, stage = Stage.RESPONSE,
            handshakeRetried = true, firstHandshakeFailure = HandshakeFailure.EOF)
        expect(booleanArrayOf(false, true), observe(batch(listOf(response(Outcome.FAIL), recovered))))
        assertNull(observe(null))
        assertNull(observe(passing(0)))
        assertNull(observe(passing(1)))
        assertNull(observe(passing(3)))
        assertNull(observe(Batch(listOf(Outcome.PASS, Outcome.PASS))))
        for (invalid in listOf(CheckObservation(Outcome.UNAVAILABLE), CheckObservation(Outcome.CANCELLED),
            CheckObservation(Outcome.DEADLINE), CheckObservation(Outcome.PASS),
            CheckObservation(Outcome.PASS, stage = Stage.TLS),
            CheckObservation(Outcome.FAIL, Failure.TIMEOUT, Stage.RESPONSE),
            CheckObservation(Outcome.PASS, Failure.TRANSPORT, Stage.RESPONSE))) {
            assertNull(observe(batch(listOf(response(), invalid))))
        }
        val outcomes = mutableListOf(Outcome.PASS, Outcome.PASS)
        val changed = Batch(outcomes, listOf(response(), response()))
        outcomes[1] = Outcome.FAIL
        assertNull(observe(changed))
    }

    @Test fun restoreRequiresFreshStartFinishAndExclusiveDeadline() {
        fun observe(
            ready: Long = 10, started: Long = 10, finished: Long = 11, now: Long = 11, deadline: Long = 60_000,
        ) = LocalTrialRestoreEvidence(plan, ready, deadline)
            .complete(plan, passing(2), false, true, started, finished, now)
        assertNotNull(observe(ready = 0, started = 0, finished = 0, now = 0, deadline = 1))
        assertNotNull(observe(finished = 30_009, now = 32_009))
        assertNotNull(observe(now = 12, deadline = 13))
        assertNull(observe(ready = -1))
        assertNull(observe(started = 9))
        assertNull(observe(finished = 9))
        assertNull(observe(now = 10))
        assertNull(observe(finished = 30_010, now = 30_010))
        assertNull(observe(now = 2_012))
        assertNull(observe(deadline = 11))
        assertNull(observe(now = 12, deadline = 12))
        assertNull(observe(now = Long.MAX_VALUE, deadline = Long.MAX_VALUE))
    }

    @Test fun restoreConsumesFirstBatchEvenIfSyntheticDetachedOrMissing() {
        val result = passing(2)
        fun firstAttempt(synthetic: Boolean = false, samePath: Boolean = true, batch: Batch? = result): BooleanArray? {
            val evidence = LocalTrialRestoreEvidence(plan, 0, 100)
            val first = evidence.complete(plan, batch, synthetic, samePath, 1, 2, 3)
            assertNull(evidence.complete(plan, result, false, true, 4, 5, 6))
            return first
        }
        assertNull(firstAttempt(synthetic = true))
        assertNull(firstAttempt(samePath = false))
        assertNull(firstAttempt(batch = null))
        expect(booleanArrayOf(true, true), firstAttempt())
    }
}
