package io.syn443.android

import io.syn443.android.vpn.*
import io.syn443.decision.NetworkMode
import io.syn443.health.Batch
import io.syn443.health.CheckObservation
import io.syn443.health.Outcome
import io.syn443.policy.Check
import io.syn443.recovery.PhysicalCandidate
import io.syn443.recovery.PhysicalProbeContext
import io.syn443.recovery.PhysicalTransport
import io.syn443.recovery.RouteScope
import org.junit.Assert.*
import org.junit.Test

class WifiReturnBatchTest {
    private val network = PhysicalCandidate(41, PhysicalTransport.WIFI, true, false, false)
    private val families = PhysicalLinkFamilies(true, true, false, false)
    private val route = RouteScope(2, 3, 4, "engine", "config")

    @Test fun onlyTheSelectedValidatedIpv4LinkCanReturn() {
        val link = PhysicalLinkReport(3, network, families)
        fun valid(snapshot: PhysicalCandidate? = network, live: PhysicalCandidate? = network,
                  report: PhysicalLinkReport? = link) =
            WifiReturnBatch.usable(snapshot, live, report, 3, network.handle)
        assertTrue(valid())
        for (candidate in listOf(null, network.copy(validated = false), network.copy(captive = true),
                network.copy(transport = PhysicalTransport.CELLULAR), network.copy(handle = 42))) {
            assertFalse(valid(candidate))
            assertFalse(valid(live = candidate))
            assertFalse(valid(candidate, candidate))
        }
        assertFalse(valid(report = null))
        assertFalse(valid(report = link.copy(epoch = 4)))
        assertFalse(valid(report = link.copy(transport = PhysicalTransport.CELLULAR)))
        assertFalse(valid(report = link.copy(families = families.copy(ipv4Address = false))))
        assertFalse(valid(report = link.copy(families = families.copy(ipv4Default = false))))
    }

    @Test fun newlyValidatedWifiNeedsAnAckOnlyForOptedInDetouredPeer() {
        val live = PhysicalProbeContext(network, "same")
        val pending = live.copy(network = network.copy(validated = false))
        fun needed(next: PhysicalProbeContext? = live, old: PhysicalProbeContext? = pending,
                   detour: Boolean = true, keyless: Boolean = true, grant: Boolean = true) =
            WifiReturnBatch.needsUpdate(old, next, detour, keyless, grant)
        assertTrue(needed())
        assertTrue(needed(old = live.copy(network = network.copy(metered = true))))
        assertFalse(needed(old = live))
        assertFalse(needed(old = null))
        assertFalse(needed(next = null))
        assertFalse(needed(next = live.copy(network = network.copy(handle = 9))))
        assertFalse(needed(next = live.copy(linkSignature = "changed")))
        assertFalse(needed(next = live.copy(network = network.copy(captive = true))))
        assertFalse(needed(old = live, next = pending))
        assertFalse(needed(detour = false))
        assertFalse(needed(keyless = false))
        assertFalse(needed(grant = false))
    }

    @Test fun batchCannotCrossEpochLoginOrManualChoice() {
        val scope = CellularModeScope(route, PhysicalPathToken(), network.handle, 1, "authority", "hash",
            1, 500_000, true, transport = PhysicalTransport.WIFI)
        val choice = ManagedNetworkMode.View(ManagedNetworkMode.Scope(2, 3, "engine", "config", "authority", 1),
            NetworkMode.WIFI, "automatic", emptyList(), 0, 0, 500_000, "mode")
        val ticket = AssignedPolicyRuntime.Ticket(5, "receipt", 4, 0)
        val input = WifiReturnBatch(OverlayHandoff.Fence(scope, choice), ticket)
        val check = Check("check", "https_204", "https://service.example.invalid/check", required = true)
        val ok = Batch(listOf(Outcome.PASS), listOf(CheckObservation(Outcome.PASS)))
        fun accepted(live: WifiReturnBatch? = input, synthetic: Boolean = false, targets: List<Check> = listOf(check),
                     result: Batch = ok) = input.confirms(live, synthetic, targets, result)
        assertTrue(accepted())
        assertFalse(accepted(null))
        assertFalse(accepted(input.copy(ticket = AssignedPolicyRuntime.Ticket(6, "receipt", 4, 0))))
        assertFalse(accepted(input.copy(fence = input.fence.copy(scope = scope.copy(physical = PhysicalPathToken())))))
        assertFalse(accepted(input.copy(fence = input.fence.copy(choice = choice.copy(stamp = "new")))))
        val manual = input.copy(fence = input.fence.copy(choice = choice.copy(source = "manual")))
        assertFalse(manual.confirms(manual, false, listOf(check), ok))
        assertFalse(accepted(synthetic = true))
        for (invalid in listOf(check.copy(required = false), check.copy(type = "tcp")))
            assertFalse(accepted(targets = listOf(invalid)))
        assertFalse(accepted(targets = emptyList()))
        assertFalse(accepted(targets = listOf(check, check)))
        assertFalse(accepted(result = Batch(listOf(Outcome.PASS))))
        for (outcome in listOf(Outcome.CANCELLED, Outcome.FAIL, Outcome.UNAVAILABLE, Outcome.DEADLINE))
            assertFalse(accepted(result = Batch(listOf(outcome), listOf(CheckObservation(outcome)))))
    }

    @Test fun homeReceiptFollowsOnlyTheNewEngineWithoutExtendingItsLifetime() {
        var now = 1_000L
        val monitor = HomeWiFiMonitor { now }
        val old = HomeProofScope(route, network.handle, 1, "authority", 1)
        val next = old.copy(path = route.copy(engine = "next"))
        val lease = 151_000L
        monitor.observe(old)
        assertTrue(monitor.ordinaryForReturn(old))
        val probe = checkNotNull(monitor.begin(old))
        assertFalse(monitor.ordinaryForReturn(old))
        monitor.finish(probe, true, now)
        assertFalse(monitor.ordinaryForReturn(old))
        assertTrue(monitor.pinnedForReturn(old, lease, lease))
        assertFalse(monitor.resumeAfterReturn(old, old, lease, lease))
        assertFalse(monitor.resumeAfterReturn(old, next.copy(networkHandle = 7), lease, lease))
        assertFalse(monitor.resumeAfterReturn(old, next.copy(authority = "new"), lease, lease))
        assertFalse(monitor.resumeAfterReturn(old, next, lease + 1, lease))
        now += 5_000L
        assertTrue(monitor.resumeAfterReturn(old, next, lease, lease))
        assertEquals(0L, monitor.deadline(old))
        assertEquals(lease, monitor.deadline(next))
        assertFalse(monitor.resumeAfterReturn(old, next, lease, lease))
        now = lease
        assertEquals(0L, monitor.deadline(next))
        assertFalse(monitor.resumeAfterReturn(next, old, lease, lease))
    }

    @Test fun homeRefreshOrFailedRevalidationPreventsAnOwnerTransfer() {
        var now = 1_000L
        val monitor = HomeWiFiMonitor { now }
        val old = HomeProofScope(route, network.handle, 1, "authority", 1)
        val next = old.copy(path = route.copy(engine = "next"))
        monitor.observe(old)
        monitor.finish(checkNotNull(monitor.begin(old)), true, now)
        val expires = monitor.deadline(old)
        val lease = expires + 2_000L
        assertTrue(monitor.pinnedForReturn(old, expires, lease))
        now += 125_000L
        val pending = checkNotNull(monitor.begin(old))
        assertFalse(monitor.resumeAfterReturn(old, next, expires, lease))
        monitor.finish(pending, false, now)
        assertFalse(monitor.resumeAfterReturn(old, next, expires, lease))
        assertTrue(monitor.ordinaryForReturn(old))
    }
}
