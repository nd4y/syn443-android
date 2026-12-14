package io.syn443.android

import io.syn443.android.vpn.AdaptiveStartAdmission
import io.syn443.android.vpn.CellularModeDetector
import io.syn443.android.vpn.CellularModeEvidence
import io.syn443.android.vpn.CellularModeScope
import io.syn443.android.vpn.CellularProbeRound
import io.syn443.android.vpn.ImmediateAdaptiveStartAdmission
import io.syn443.android.vpn.ManagedNetworkMode
import io.syn443.android.vpn.PhysicalPathToken
import io.syn443.android.vpn.classifyCellularRound
import io.syn443.decision.AdaptiveProbeBudget
import io.syn443.decision.NetworkMode
import io.syn443.health.Batch
import io.syn443.health.CheckObservation
import io.syn443.health.Failure
import io.syn443.health.Outcome
import io.syn443.health.Stage
import io.syn443.policy.CellularDetectionPolicy
import io.syn443.recovery.RouteScope
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.*
import org.junit.Test

class CellularModeEvidenceTest {
    private val grant = """{"control":{"address":"8.8.8.8","hostname":"control.example.invalid","port":443,"path":"/probe"},"comparisons":[{"address":"1.1.1.1","hostname":"one.example.invalid","port":443,"path":"/probe"},{"address":"9.9.9.9","hostname":"two.example.invalid","port":443,"path":"/probe"}]}"""

    private fun modeScope() = CellularModeScope(RouteScope(2, 3, 4, "engine", "source"), PhysicalPathToken(),
        24, 5, "authority", "grant", 7, 300_000L)

    @Test fun requiredChecksDeferDetectionAndFenceQueuedAttempts() {
        val scope = modeScope()
        val policy = CellularDetectionPolicy.parse(grant)
        val checks = ArrayDeque<Runnable>()
        val callbacks = ArrayDeque<() -> Unit>()
        val budget = AdaptiveProbeBudget()
        var now = 1_000L
        var required = true
        var completions = 0
        val detector = CellularModeDetector({ checks.addLast(it) }, ImmediateAdaptiveStartAdmission(budget),
            { now }, { callbacks.addLast(it) }, { required })
        fun schedule() = detector.schedule(scope, policy, { false }, { true }, { completions++ })

        schedule()
        assertTrue(checks.isEmpty())
        required = false
        schedule()
        assertEquals(1, checks.size)
        required = true
        schedule() // A newly reserved health check cancels the queued attempt.
        required = false
        now += CellularModeEvidence.MIN_INTERVAL_MS
        checks.removeFirst().run()
        schedule() // The old callback still owns the single coordinator slot.
        assertTrue(checks.isEmpty())
        callbacks.removeFirst().invoke()
        assertEquals(0, completions)
        assertTrue(budget.checkpoint().entries.isEmpty())
        schedule()
        assertEquals(1, checks.size)
        checks.removeFirst().run()
        callbacks.removeFirst().invoke()
        assertEquals(1, completions)
        assertTrue(budget.checkpoint().entries.single().routine)
    }

    @Test fun preemptedDetectorResumesAfterRequiredWindowWithoutPeriodicCollision() {
        val scope = modeScope()
        val policy = CellularDetectionPolicy.parse(grant)
        val budget = AdaptiveProbeBudget()
        val queue = ArrayDeque<Runnable>()
        val callbacks = ArrayDeque<() -> Unit>()
        var now = 8_000L
        var required = false
        var finished = 0
        val detector = CellularModeDetector({ queue.addLast(it) }, ImmediateAdaptiveStartAdmission(budget),
            { now }, { callbacks.addLast(it) }, { required })
        fun schedule() = detector.schedule(scope, policy, { false }, { true }, { finished++ })

        schedule()
        queue.removeFirst().run()
        now = 10_000L
        required = true
        detector.yieldToRequired()
        now = 12_000L
        schedule() // A second notification must not move the anchor again.
        callbacks.removeFirst().invoke()
        assertEquals(0, finished)
        required = false
        now = 38_000L
        schedule()
        assertTrue(queue.isEmpty())
        now = 40_000L
        required = true
        schedule()
        assertTrue(queue.isEmpty())
        now = 41_000L
        required = false
        schedule()
        queue.removeFirst().run()
        callbacks.removeFirst().invoke()
        assertEquals(1, finished)
        assertEquals(2, budget.checkpoint().entries.size)
    }

    @Test fun deniedOrLateStartCannotCountAsAnInconclusiveCellularRound() {
        val scope = modeScope()
        val policy = CellularDetectionPolicy.parse(grant)
        val original = ImmediateAdaptiveStartAdmission(AdaptiveProbeBudget())
        var now = 1_000L
        var requests = 0
        var finished = 0
        val admission = object : AdaptiveStartAdmission by original {
            override fun request(nowMs: Long, routine: Boolean, callback: (AdaptiveStartAdmission.Result) -> Unit): Boolean {
                when (++requests) {
                    1 -> return false
                    2 -> callback(AdaptiveStartAdmission.Result(false, nowMs, nowMs))
                    3 -> callback(AdaptiveStartAdmission.Result(true, nowMs - 2, nowMs - 1))
                    else -> return original.request(nowMs, routine, callback)
                }
                return true
            }
        }
        val detector = CellularModeDetector({ it.run() }, admission, { now }, { it() }, { false })
        fun schedule() = detector.schedule(scope, policy, { false }, { true }, { finished++ })

        repeat(3) {
            schedule()
            assertEquals(0, finished)
            assertEquals(it + 1, requests)
            now += CellularModeEvidence.MIN_INTERVAL_MS
        }
        schedule()
        assertEquals(1, finished)
        // This time a real round ran and failed its binding. Apply normal backoff.
        now += CellularModeEvidence.MIN_INTERVAL_MS
        schedule()
        assertEquals(4, requests)
        assertEquals(1, finished)
    }

    @Test fun lateCellularAdmissionCannotOutliveRecoveryPreemption() {
        val scope = modeScope()
        val budget = AdaptiveProbeBudget()
        val original = ImmediateAdaptiveStartAdmission(budget)
        val receipts = LinkedBlockingQueue<() -> Unit>()
        val admission = object : AdaptiveStartAdmission by original {
            override fun request(nowMs: Long, routine: Boolean, callback: (AdaptiveStartAdmission.Result) -> Unit) =
                original.request(nowMs, routine) { result -> receipts.add { callback(result) } }
        }
        val checks = Executors.newSingleThreadExecutor()
        val callbacks = LinkedBlockingQueue<() -> Unit>()
        val binds = AtomicInteger()
        var completions = 0
        val detector = CellularModeDetector(checks, admission, { 1_000L }, { callbacks.add(it) }, { false })
        try {
            detector.schedule(scope, CellularDetectionPolicy.parse(grant), { binds.incrementAndGet(); false },
                { true }, { completions++ })
            val late = checkNotNull(receipts.poll(5, TimeUnit.SECONDS))
            detector.yieldToRequired()
            // The coordinator must accept a mandatory task without delivery of
            // the old storage receipt. Delivery cannot start a cellular check.
            checks.submit(Runnable {}).get(5, TimeUnit.SECONDS)
            late()
            checkNotNull(callbacks.poll(5, TimeUnit.SECONDS)).invoke()
            assertEquals(0, binds.get())
            assertEquals(0, completions)
            assertTrue(budget.checkpoint().entries.single().routine)
            assertNull(detector.proof(scope, 1_001L))
        } finally {
            checks.shutdownNow()
        }
    }

    @Test fun requiredCheckCancelsActiveCellularRoundWithoutRefund() {
        val scope = modeScope()
        val policy = CellularDetectionPolicy.parse(grant)
        val budget = AdaptiveProbeBudget()
        val checks = Executors.newSingleThreadExecutor()
        val callbacks = LinkedBlockingQueue<() -> Unit>()
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val interrupted = CountDownLatch(1)
        var now = 1_000L
        var completions = 0
        val detector = CellularModeDetector(checks, ImmediateAdaptiveStartAdmission(budget), { now },
            { callbacks.add(it) }, { false })
        try {
            detector.schedule(scope, policy, { socket ->
                if (!socket.isConnected) entered.countDown()
                try { release.await(10, TimeUnit.SECONDS) }
                catch (_: InterruptedException) { interrupted.countDown() }
                false // No connection to the fixture addresses.
            }, { true }, { completions++ })
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            detector.yieldToRequired()
            assertTrue(interrupted.await(5, TimeUnit.SECONDS))
            checkNotNull(callbacks.poll(5, TimeUnit.SECONDS)).invoke()
            assertEquals(0, completions)
            assertTrue(budget.checkpoint().entries.single().routine)
            assertFalse(budget.canStart(5_999L, false))
            assertTrue(budget.canStart(6_000L, false))

            fun schedule() = detector.schedule(scope, policy, { false }, { true }, { completions++ })
            now = 30_999L
            schedule()
            checks.submit(Runnable {}).get(5, TimeUnit.SECONDS)
            assertTrue(callbacks.isEmpty())
            now++
            schedule()
            checkNotNull(callbacks.poll(5, TimeUnit.SECONDS)).invoke()
            assertEquals(1, completions)
            assertEquals(2, budget.checkpoint().entries.size)
        } finally {
            release.countDown()
            checks.shutdownNow()
        }
    }

    @Test fun restrictedEvidenceNeedsIndependentFailuresAndAControl() {
        val pass = CheckObservation(Outcome.PASS, stage = Stage.RESPONSE)
        val timeout = CheckObservation(Outcome.FAIL, Failure.TIMEOUT, Stage.CONNECT)
        val refused = CheckObservation(Outcome.FAIL, Failure.TRANSPORT, Stage.CONNECT)
        fun evaluate(vararg outcomes: CheckObservation) = classifyCellularRound(Batch(outcomes.map { it.outcome }, outcomes.toList()))
        assertEquals(NetworkMode.CELLULAR_RESTRICTED, evaluate(pass, timeout, refused))
        assertEquals(NetworkMode.CELLULAR, evaluate(pass, pass, pass))
        assertNull(evaluate(timeout, timeout, refused))
        assertNull(evaluate(pass, timeout, pass))
        assertNull(evaluate(pass, timeout, CheckObservation(Outcome.FAIL, Failure.TLS, Stage.TLS)))
        assertNull(evaluate(pass, timeout, CheckObservation(Outcome.FAIL, stage = Stage.RESPONSE)))
        assertNull(evaluate(pass, timeout, CheckObservation(Outcome.UNAVAILABLE, Failure.WORKER_REJECTED)))
    }

    @Test fun evidenceRequiresRepeatedRoundsAndCannotCrossScopeOrLease() {
        val a = CellularModeScope(RouteScope(2, 3, 4, "engine", "source"), PhysicalPathToken(),
            24, 5, "authority", "grant", 7, 100_000L)
        val b = a.copy(route = a.route.copy(network = 4))
        val monitor = CellularModeEvidence()
        monitor.observe(a)
        monitor.complete(a, NetworkMode.CELLULAR_RESTRICTED, 5_000L)
        assertNull(monitor.proof(a, 6_000L))
        monitor.complete(a, NetworkMode.CELLULAR_RESTRICTED, 35_000L)
        assertEquals(100_000L, monitor.proof(a, 50_000L)?.until)
        monitor.complete(a, null, 70_000L)
        assertEquals(NetworkMode.CELLULAR_RESTRICTED, monitor.proof(a, 80_000L)?.mode)
        assertNull(monitor.proof(a, 100_000L))
        monitor.observe(b)
        monitor.complete(a, NetworkMode.CELLULAR_RESTRICTED, 35_001L)
        assertNull(monitor.proof(b, 40_000L))
        assertNull(monitor.proof(a, 40_000L))
    }

    @Test fun missingStartDeadlineAndProtectionFailureCannotSendFurtherChecks() {
        val policy = CellularDetectionPolicy.parse(grant)
        val binds = AtomicInteger()
        val late = CellularProbeRound(policy, { binds.incrementAndGet(); false }, { true }, { 2_001L },
            AdaptiveStartAdmission.Result(true, 1_000L, 2_000L))
        assertNull(late.run())
        assertEquals(0, binds.get())
        val rejected = CellularProbeRound(policy, { socket ->
            assertFalse(socket.isConnected)
            binds.incrementAndGet()
            false
        }, { true }, { 1_010L }, AdaptiveStartAdmission.Result(true, 1_000L, 2_000L))
        assertNull(rejected.run())
        assertEquals(1, binds.get())
    }

    @Test fun passiveModeStatusExpiresAtTheDetectorDeadlineBeforeTheNextTick() {
        val owner = ManagedNetworkMode()
        val scope = ManagedNetworkMode.Scope(1, 2, "engine", "config", "authority", 3)
        val view = requireNotNull(owner.observe(scope, null, NetworkMode.CELLULAR_RESTRICTED, 1_000L, 30_000L))
        val bounded = view.withAutomaticCellularDeadline(2_000L)
        assertTrue(bounded.validAt(1_999L))
        assertFalse(bounded.validAt(2_000L))
        assertFalse(view.withAutomaticCellularDeadline(0L).validAt(1_000L))
        assertFalse(view.withAutomaticCellularDeadline(40_000L).validAt(30_000L))
        assertTrue(view.copy(source = "assigned").withAutomaticCellularDeadline(0L).validAt(2_000L))
    }

    @Test fun settledModeUsesFewerChecksAndANewObservationCanRestoreFastConfirmation() {
        val scope = CellularModeScope(RouteScope(1, 2, 3, "engine", "config"), PhysicalPathToken(),
            24, 7, "authority", "grant", 4, 500_000L)
        val evidence = CellularModeEvidence()
        evidence.observe(scope)
        assertEquals(30_000L, evidence.interval(scope, 0L))
        evidence.complete(scope, NetworkMode.CELLULAR_RESTRICTED, 1_000L)
        assertEquals(30_000L, evidence.interval(scope, 1_000L))
        evidence.complete(scope, NetworkMode.CELLULAR_RESTRICTED, 31_000L)
        assertEquals(120_000L, evidence.interval(scope, 31_000L))
        assertEquals(211_000L, evidence.proof(scope, 31_000L)?.until)
        evidence.complete(scope, NetworkMode.CELLULAR, 151_000L)
        assertEquals(30_000L, evidence.interval(scope, 151_000L))
        evidence.complete(scope, NetworkMode.CELLULAR, 181_000L)
        assertEquals(NetworkMode.CELLULAR, evidence.proof(scope, 181_000L)?.mode)
        assertEquals(120_000L, evidence.interval(scope, 181_000L))
        evidence.complete(scope, null, 301_000L)
        assertEquals(60_000L, evidence.interval(scope, 301_000L))
        evidence.complete(scope, null, 361_000L)
        assertEquals(120_000L, evidence.interval(scope, 361_000L))
        assertNull(evidence.proof(scope, 361_000L))
    }
}
