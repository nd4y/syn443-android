package io.syn443.android

import io.syn443.android.vpn.CellularModeDetector
import io.syn443.android.vpn.CellularModeEvidence
import io.syn443.android.vpn.CellularModeScope
import io.syn443.android.vpn.ImmediateAdaptiveStartAdmission
import io.syn443.android.vpn.PhysicalPathToken
import io.syn443.android.vpn.WifiReturnEvidence
import io.syn443.decision.AdaptiveProbeBudget
import io.syn443.decision.NetworkMode
import io.syn443.policy.CellularDetectionPolicy
import io.syn443.recovery.PhysicalTransport
import io.syn443.recovery.RouteScope
import org.junit.Assert.*
import org.junit.Test

class WifiReturnEvidenceTest {
    private val wifi = CellularModeScope(
        RouteScope(2, 3, 4, "engine", "source"), PhysicalPathToken(),
        24, 5, "authority", "grant", 7, 300_000L,
        requireHandoffConfirmation = true, transport = PhysicalTransport.WIFI,
    )

    private fun confirmed(scope: CellularModeScope = wifi, mode: NetworkMode = NetworkMode.WIFI) =
        WifiReturnEvidence().apply {
            observe(scope)
            record(scope, mode, 1_000L, 1_250L, true)
        }

    @Test fun oneBatchCreatesOneBoundedGrantWithoutRenewals() {
        val evidence = confirmed()
        val first = requireNotNull(evidence.handoffProof(wifi, 1_250L))
        assertEquals(NetworkMode.WIFI, first.mode)
        assertEquals(31_000L, first.until)
        assertNull(evidence.handoffProof(wifi, 1_249L))
        evidence.observe(wifi.copy())
        evidence.record(wifi, NetworkMode.WIFI, 11_000L, 11_250L, true)
        assertSame(first, evidence.handoffProof(wifi, 30_999L))
        assertNull(evidence.handoffProof(wifi, 31_000L))
        evidence.record(wifi, NetworkMode.WIFI, 60_000L, 61_249L, true)
        assertNull(evidence.handoffProof(wifi, 61_249L))
        evidence.record(wifi, NetworkMode.WIFI, 61_249L, 61_250L, true)
        val next = requireNotNull(evidence.handoffProof(wifi, 61_250L))
        assertNotSame(first, next)
        assertEquals(91_249L, next.until)

        val short = wifi.copy(lease = 15_000L)
        val limited = confirmed(short)
        assertEquals(short.lease, requireNotNull(limited.handoffProof(short, 14_999L)).until)
        assertNull(limited.handoffProof(short, 15_000L))
    }

    @Test fun failedDelayedOrReplayedBatchesCannotAuthorizeReturn() {
        val missing = WifiReturnEvidence()
        missing.record(wifi, NetworkMode.WIFI, 1_000L, 1_250L, true)
        assertNull(missing.handoffProof(wifi, 1_250L))
        missing.observe(wifi)
        missing.record(wifi, NetworkMode.WIFI, 1_000L, 1_250L, false)
        missing.record(wifi, NetworkMode.WIFI, 1_000L, 1_500L, true)
        assertNull(missing.handoffProof(wifi, 1_500L))
        missing.record(wifi, NetworkMode.WIFI, 2_000L, 32_000L, true)
        assertNull(missing.handoffProof(wifi, 32_000L))
        missing.record(wifi, NetworkMode.WIFI, 33_000L, 32_500L, true)
        assertNull(missing.handoffProof(wifi, 33_000L))
        missing.record(wifi, NetworkMode.WIFI, 30_000L, 31_000L, true)
        assertNull(missing.handoffProof(wifi, 32_500L))

        val evidence = confirmed()
        evidence.record(wifi, NetworkMode.WIFI, 2_000L, 2_250L, false)
        assertNull(evidence.handoffProof(wifi, 2_250L))
        evidence.record(wifi, NetworkMode.WIFI, 3_000L, 3_250L, true)
        assertNull(evidence.handoffProof(wifi, 3_250L))
    }

    @Test fun homeDeadlineAndModeMustMatchExactly() {
        val home = wifi.copy(homeUntil = 15_000L)
        val evidence = confirmed(home, NetworkMode.HOME_WIFI)
        val proof = requireNotNull(evidence.handoffProof(home, 14_999L))
        assertEquals(NetworkMode.HOME_WIFI, proof.mode)
        assertEquals(15_000L, proof.until)
        assertNull(evidence.handoffProof(home, 15_000L))
        assertFalse(evidence.freezeForHandoff(home, proof, 15_000L))
        assertNull(confirmed(home).handoffProof(home, 1_250L))
        assertNull(confirmed(wifi, NetworkMode.HOME_WIFI).handoffProof(wifi, 1_250L))
        for (deadline in listOf(-1L, 1_250L, 181_251L, wifi.lease + 1)) {
            val wrong = wifi.copy(homeUntil = deadline)
            assertNull(confirmed(wrong, NetworkMode.HOME_WIFI).handoffProof(wrong, 1_250L))
        }
        val wrongLease = home.copy(lease = home.homeUntil - 1)
        assertNull(confirmed(wrongLease, NetworkMode.HOME_WIFI).handoffProof(wrongLease, 1_250L))

        val pinned = confirmed(home, NetworkMode.HOME_WIFI)
        val original = requireNotNull(pinned.handoffProof(home, 1_250L))
        assertTrue(pinned.freezeForHandoff(home, original, 2_000L))
        val next = home.copy(route = home.route.copy(engine = "replacement"))
        assertFalse(pinned.resumeRouting(home, original, next.copy(homeUntil = 16_000L), 3_000L))
        assertFalse(pinned.resumeRouting(home, original, next, home.homeUntil))
        assertNull(pinned.handoffProof(home, home.homeUntil))
    }

    @Test fun lossAndPathOrPolicyChangesRevokeTheOriginalProof() {
        for (other in listOf(null, wifi.copy(physical = PhysicalPathToken()), wifi.copy(handle = 25),
            wifi.copy(route = wifi.route.copy(network = 4)), wifi.copy(route = wifi.route.copy(intent = 3)),
            wifi.copy(route = wifi.route.copy(activation = 5)), wifi.copy(route = wifi.route.copy(config = "new")),
            wifi.copy(route = wifi.route.copy(engine = "new")), wifi.copy(policyRevision = 6),
            wifi.copy(policyAuthority = "new"), wifi.copy(grantHash = "new"), wifi.copy(boot = 8),
            wifi.copy(homeUntil = 9_000L), wifi.copy(lease = 120_000L))) {
            val evidence = confirmed()
            assertNotNull(evidence.handoffProof(wifi, 1_250L))
            assertNull(evidence.handoffProof(other, 1_250L))
            evidence.observe(other)
            evidence.record(wifi, NetworkMode.WIFI, 2_000L, 2_250L, true)
            assertNull(evidence.handoffProof(wifi, 2_250L))
            evidence.observe(wifi)
            evidence.record(wifi, NetworkMode.WIFI, 3_000L, 3_250L, true)
            assertNull(evidence.handoffProof(wifi, 3_250L))
        }
        for (invalid in listOf(wifi.copy(requireHandoffConfirmation = false), wifi.copy(handle = 0),
            wifi.copy(route = wifi.route.copy(network = 0)), wifi.copy(grantHash = ""),
            wifi.copy(boot = -1), wifi.copy(policyAuthority = ""), wifi.copy(lease = 1_250L))) {
            assertNull(confirmed(invalid).handoffProof(invalid, 1_250L))
        }
    }

    @Test fun freezePinsOnlyTheCurrentBatchAcrossConfirmedExit() {
        val evidence = confirmed()
        val first = requireNotNull(evidence.handoffProof(wifi, 1_250L))
        val next = wifi.copy(route = wifi.route.copy(engine = "replacement"))
        assertFalse(evidence.resumeRouting(wifi, first, next, 1_500L))
        assertFalse(evidence.freezeForHandoff(wifi, first.copy(), 1_500L))
        assertTrue(evidence.freezeForHandoff(wifi, first, 1_500L))
        assertFalse(evidence.freezeForHandoff(wifi, first, 1_500L))
        evidence.observe(wifi)
        evidence.record(wifi, NetworkMode.WIFI, 1_400L, 2_000L, false)
        assertSame(first, evidence.handoffProof(wifi, 2_000L))
        assertFalse(evidence.resumeRouting(wifi, first, next, 1_499L))
        assertFalse(evidence.resumeRouting(wifi, first, wifi, 2_000L))
        assertFalse(evidence.resumeRouting(wifi, first.copy(), next, 2_000L))
        assertFalse(evidence.resumeRouting(wifi, first, next.copy(physical = PhysicalPathToken()), 2_000L))
        assertFalse(evidence.resumeRouting(wifi, first, next.copy(policyRevision = 6), 2_000L))
        assertTrue(evidence.resumeRouting(wifi, first, next, 2_000L))
        assertNull(evidence.handoffProof(wifi, 2_000L))
        assertNull(evidence.handoffProof(next, 2_000L))
        evidence.record(next, NetworkMode.WIFI, 3_000L, 3_250L, true)
        assertNull(evidence.handoffProof(next, 3_250L))
        evidence.record(next, NetworkMode.WIFI, 61_250L, 61_500L, true)
        assertNotSame(first, requireNotNull(evidence.handoffProof(next, 61_500L)))

        for (change in listOf(null, wifi.copy(route = wifi.route.copy(network = 4)))) {
            val lost = confirmed()
            val proof = requireNotNull(lost.handoffProof(wifi, 1_250L))
            assertTrue(lost.freezeForHandoff(wifi, proof, 1_500L))
            lost.observe(change)
            assertNull(lost.handoffProof(wifi, 2_000L))
            assertFalse(lost.resumeRouting(wifi, proof, next, 2_000L))
        }
    }

    @Test fun cellularAndWifiEvidenceCannotCrossTransports() {
        val cellular = wifi.copy(transport = PhysicalTransport.CELLULAR)
        val evidence = CellularModeEvidence()
        fun measure(scope: CellularModeScope) {
            evidence.observe(scope)
            evidence.complete(scope, NetworkMode.CELLULAR, 1_000L)
            evidence.complete(scope, NetworkMode.CELLULAR, 31_000L)
        }
        measure(cellular)
        assertNotNull(evidence.handoffProof(cellular, 31_000L))
        for (other in listOf(wifi, cellular.copy(homeUntil = 60_000L), wifi.copy(transport = PhysicalTransport.OTHER))) {
            measure(other)
            assertNull(evidence.proof(other, 31_000L))
            assertNull(evidence.handoffProof(other, 31_000L))
            assertNull(evidence.handoffProof(cellular, 31_000L))
        }
        assertNull(confirmed(cellular).handoffProof(cellular, 1_250L))
        for (mode in listOf(NetworkMode.UNKNOWN, NetworkMode.CELLULAR, NetworkMode.CELLULAR_RESTRICTED)) {
            assertNull(confirmed(wifi, mode).handoffProof(wifi, 1_250L))
        }
    }

    @Test fun cellularDetectorRejectsWifiBeforeSchedulingOrCharging() {
        val policy = CellularDetectionPolicy.parse("""{
            "control":{"address":"8.8.8.8","hostname":"control.example.invalid","port":443,"path":"/probe"},
            "comparisons":[{"address":"1.1.1.1","hostname":"one.example.invalid","port":443,"path":"/probe"},
              {"address":"9.9.9.9","hostname":"two.example.invalid","port":443,"path":"/probe"}]
        }""")
        val queue = ArrayDeque<Runnable>()
        val budget = AdaptiveProbeBudget()
        val detector = CellularModeDetector({ queue.addLast(it) }, ImmediateAdaptiveStartAdmission(budget),
            { 1_000L }, { it() }, { false })
        fun schedule(scope: CellularModeScope) = detector.schedule(scope, policy,
            { error("unexpected socket") }, { true }, { error("unexpected completion") })
        schedule(wifi)
        schedule(wifi.copy(homeUntil = 15_000L))
        schedule(wifi.copy(transport = PhysicalTransport.CELLULAR, homeUntil = 15_000L))
        assertTrue(queue.isEmpty())
        assertTrue(budget.checkpoint().entries.isEmpty())
        schedule(wifi.copy(transport = PhysicalTransport.CELLULAR))
        assertEquals(1, queue.size)
    }
}
