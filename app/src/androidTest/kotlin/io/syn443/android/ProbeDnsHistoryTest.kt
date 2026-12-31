package io.syn443.android

import io.syn443.android.vpn.PhysicalPathContinuity
import io.syn443.android.vpn.PhysicalPathToken
import io.syn443.android.vpn.PolicyChecks
import io.syn443.android.vpn.ProbeDnsHistory
import io.syn443.health.Batch as ProbeResult
import io.syn443.health.CheckObservation
import io.syn443.health.DnsResult
import io.syn443.health.Failure
import io.syn443.health.Outcome
import io.syn443.health.Stage
import io.syn443.recovery.PhysicalCandidate
import io.syn443.recovery.PhysicalProbeContext
import io.syn443.recovery.PhysicalTransport
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Only process-local history and synthetic network callbacks. No device DNS or radio changes. */
class ProbeDnsHistoryTest {
    private val hash = "a".repeat(64)
    private val pass = CheckObservation(Outcome.PASS, stage = Stage.RESPONSE)
    private val success = ProbeResult(listOf(Outcome.PASS), listOf(pass))

    private fun ProbeDnsHistory.batch(
        path: PhysicalPathToken, generation: Long = 1, activation: Long = 1, configHash: String = hash
    ) = checkNotNull(prepare(path, generation, activation, configHash, supervised = true))

    private fun ProbeDnsHistory.answer(batch: ProbeDnsHistory.Batch) {
        admitted(batch)
        completed(batch, success)
    }

    @Test fun handoverDnsRefreshesOncePerTransportChangeDespiteStableHandle() {
        val history = ProbeDnsHistory()
        val continuity = PhysicalPathContinuity()
        val wifi = PhysicalCandidate(31, PhysicalTransport.WIFI, validated = false, captive = false, metered = false)
        fun check(network: PhysicalCandidate, refresh: Boolean) {
            val path = checkNotNull(continuity.observe(PhysicalProbeContext(network, "same-link")))
            val real = history.batch(path)
            assertEquals(refresh, real.refresh)
            history.answer(real)
            assertFalse(history.batch(path).refresh)
        }

        check(wifi, refresh = false)
        check(wifi.copy(validated = true), refresh = false)
        val metered = wifi.copy(validated = true, metered = true)
        check(metered, refresh = false)
        val cell = metered.copy(transport = PhysicalTransport.CELLULAR)
        check(cell, refresh = true)
        check(cell.copy(validated = false), refresh = false)
        check(wifi, refresh = true)
    }

    @Test fun handoverDnsDecisionDoesNotConsumeConcurrentRefresh() {
        val history = ProbeDnsHistory()
        history.answer(history.batch(PhysicalPathToken()))
        val replacement = PhysicalPathToken()
        val pending = history.batch(replacement)
        history.admitted(pending)
        assertTrue(pending.refresh)
        val activation = PolicyChecks.forPolicyDecision(synthetic = false)
        val restore = PolicyChecks.forPolicyDecision(synthetic = false, retryClosedHandshake = true)
        val simulated = PolicyChecks.forPolicyDecision(synthetic = true)
        try {
            assertTrue(activation.refreshesDns)
            assertTrue(restore.refreshesDns)
            assertFalse(simulated.refreshesDns)
            assertTrue(history.batch(replacement).refresh)
            history.completed(pending, success)
            assertFalse(history.batch(replacement).refresh)
            assertTrue(activation.refreshesDns)
            assertTrue(restore.refreshesDns)
        } finally {
            activation.cancel()
            restore.cancel()
            simulated.cancel()
        }
    }

    @Test fun handoverDnsRejectedBatchesLeaveLastAdmittedPathIntact() {
        val history = ProbeDnsHistory()
        val first = PhysicalPathToken()
        val other = PhysicalPathToken()
        // The admission queue rejects the first batch. No DNS query has run.
        assertFalse(history.batch(other).refresh)
        val initial = history.batch(first)
        assertFalse(initial.refresh)
        history.answer(initial)

        // Admission also rejects the first dispatch after a handover.
        assertTrue(history.batch(other).refresh)
        assertFalse(history.batch(first).refresh)
        val accepted = history.batch(other)
        assertTrue(accepted.refresh)
        history.answer(accepted)
        assertFalse(history.batch(other).refresh)
    }

    @Test fun handoverDnsCancelledRefreshSurvivesLateCompletionOnSamePath() {
        val history = ProbeDnsHistory()
        history.answer(history.batch(PhysicalPathToken()))
        val next = PhysicalPathToken()
        val cancelled = history.batch(next)
        assertTrue(cancelled.refresh)
        history.admitted(cancelled)

        // Cancellation leaves the refresh unconfirmed. Both tickets have the same route identity.
        val retry = history.batch(next)
        assertTrue(retry.refresh)
        history.admitted(retry)
        history.completed(cancelled, success)
        assertTrue(history.batch(next).refresh)
        history.completed(retry, success)
        assertFalse(history.batch(next).refresh)
    }

    @Test fun handoverDnsIgnoresUnsupervisedAndMissingPaths() {
        val history = ProbeDnsHistory()
        fun ignored(path: PhysicalPathToken?, supervised: Boolean) {
            val skipped = history.prepare(path, 8, 9, hash, supervised)
            assertNull(skipped)
            history.admitted(skipped)
            history.completed(skipped, success)
        }
        ignored(PhysicalPathToken(), supervised = false)
        val path = PhysicalPathToken()
        val initial = history.batch(path)
        assertFalse(initial.refresh)
        history.answer(initial)
        ignored(null, supervised = true)
        ignored(PhysicalPathToken(), supervised = false)
        assertFalse(history.batch(path).refresh)

        val next = PhysicalPathToken()
        val pending = history.batch(next)
        assertTrue(pending.refresh)
        history.admitted(pending)
        ignored(null, supervised = true)
        ignored(next, supervised = false)
        assertTrue(history.batch(next).refresh)
        history.completed(pending, success)
        assertFalse(history.batch(next).refresh)
    }

    @Test fun handoverDnsTimeoutKeepsRefreshUntilAllRequiredLookupsHaveFinished() {
        val history = ProbeDnsHistory()
        history.answer(history.batch(PhysicalPathToken()))
        val path = PhysicalPathToken()
        fun finish(result: ProbeResult) {
            val current = history.batch(path)
            assertTrue(current.refresh)
            history.admitted(current)
            history.completed(current, result)
        }
        finish(ProbeResult(listOf(Outcome.FAIL)))
        finish(ProbeResult(emptyList()))
        for (error in listOf(
            CheckObservation(Outcome.FAIL, Failure.TIMEOUT, Stage.RESOLVE),
            CheckObservation(Outcome.FAIL, Failure.DNS, Stage.RESOLVE, DnsResult.RESOLVER_ERROR),
            CheckObservation(Outcome.CANCELLED),
            CheckObservation(Outcome.DEADLINE),
            CheckObservation(Outcome.FAIL, Failure.WORKER_REJECTED, Stage.QUEUED),
        )) {
            finish(ProbeResult(listOf(Outcome.PASS, error.outcome), listOf(pass, error)))
            assertTrue(history.batch(path).refresh)
        }
        finish(success)
        assertFalse(history.batch(path).refresh)

        val next = history.batch(PhysicalPathToken())
        assertTrue(next.refresh)
        history.admitted(next)
        val tls = CheckObservation(Outcome.FAIL, Failure.TLS, Stage.TLS)
        history.completed(next, ProbeResult(listOf(Outcome.FAIL), listOf(tls)))
        assertFalse(history.batch(next.path).refresh)
    }

    @Test fun handoverDnsTracksEachRevisionAndForgetsReplacedTun() {
        val history = ProbeDnsHistory()
        val path = PhysicalPathToken()
        history.admitted(history.batch(path))
        val generation = history.batch(path, 2, 1)
        assertTrue(generation.refresh)
        history.answer(generation)
        assertFalse(history.batch(path, 2, 1).refresh)
        val activation = history.batch(path, 2, 2)
        assertTrue(activation.refresh)
        history.answer(activation)
        assertFalse(history.batch(path, 2, 2).refresh)
        val changedHash = "b".repeat(64)
        val previousTun = history.batch(path, 2, 2, changedHash)
        assertTrue(previousTun.refresh)
        history.admitted(previousTun)

        history.clear()
        val initial = history.batch(path, 2, 2)
        assertFalse(initial.refresh)
        history.answer(initial)
        val currentTun = history.batch(path, 2, 2, changedHash)
        assertTrue(currentTun.refresh)
        history.admitted(currentTun)
        history.completed(previousTun, success)
        assertTrue(history.batch(path, 2, 2, changedHash).refresh)
        history.completed(currentTun, success)
        assertFalse(history.batch(path, 2, 2, changedHash).refresh)
    }
}
