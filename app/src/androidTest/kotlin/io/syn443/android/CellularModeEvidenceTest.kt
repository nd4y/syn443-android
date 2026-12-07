package io.syn443.android

import io.syn443.android.vpn.AdaptiveStartAdmission
import io.syn443.android.vpn.CellularModeEvidence
import io.syn443.android.vpn.CellularModeScope
import io.syn443.android.vpn.CellularProbeRound
import io.syn443.android.vpn.ManagedNetworkMode
import io.syn443.android.vpn.PhysicalPathToken
import io.syn443.android.vpn.classifyCellularRound
import io.syn443.decision.NetworkMode
import io.syn443.health.Batch
import io.syn443.health.CheckObservation
import io.syn443.health.Failure
import io.syn443.health.Outcome
import io.syn443.health.Stage
import io.syn443.policy.CellularDetectionPolicy
import io.syn443.recovery.RouteScope
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.*
import org.junit.Test

class CellularModeEvidenceTest {
    private val grant = """{"control":{"address":"8.8.8.8","hostname":"control.example.invalid","port":443,"path":"/probe"},"comparisons":[{"address":"1.1.1.1","hostname":"one.example.invalid","port":443,"path":"/probe"},{"address":"9.9.9.9","hostname":"two.example.invalid","port":443,"path":"/probe"}]}"""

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
