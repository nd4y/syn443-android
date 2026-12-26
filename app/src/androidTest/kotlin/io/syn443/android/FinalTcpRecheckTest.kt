package io.syn443.android

import io.syn443.android.vpn.AssignedPolicyRuntime
import io.syn443.android.vpn.FinalTcpRecheck
import io.syn443.android.vpn.FirstWifiConfirmation
import io.syn443.android.vpn.PolicyCheckSnapshot
import io.syn443.android.vpn.NetworkApplyTiming
import io.syn443.android.vpn.RuntimePolicies
import io.syn443.android.vpn.WifiReserveConfirmation
import io.syn443.health.Batch
import io.syn443.health.CheckObservation
import io.syn443.health.Failure
import io.syn443.health.HandshakeFailure
import io.syn443.health.Outcome
import io.syn443.health.Stage
import io.syn443.health.TlsFailureDetail
import io.syn443.policy.Journal
import io.syn443.recovery.Checkpoint
import io.syn443.recovery.HandoverRecoveryProbe
import io.syn443.recovery.PhysicalCandidate
import io.syn443.recovery.PhysicalTransport
import io.syn443.recovery.RequiredHealthBackoff
import io.syn443.recovery.RouteScope
import org.junit.Assert.*
import org.junit.Test

/** Deterministic controller admission only. No network, service or device configuration. */
class FinalTcpRecheckTest {
    private val native = NetworkApplyTiming.Owner("engine", 1, 4)
    private val scope = RouteScope(1, 5, 2, native.session, "a".repeat(64))
    private val ticket = AssignedPolicyRuntime.Ticket(1, "receipt", 2, 1)
    private val policy = RuntimePolicies.Snapshot(true, true,
        Journal(phase = "committed", active = "active", activationGeneration = 2), ticket = ticket)
    private val wifi = PhysicalCandidate(1, PhysicalTransport.WIFI, validated = true, captive = false, metered = false)
    private val eof = CheckObservation(Outcome.FAIL, Failure.TLS, Stage.TLS,
        tlsDetail = TlsFailureDetail.EOF, transientTlsTransport = true)
    private val timeout = CheckObservation(Outcome.FAIL, Failure.TIMEOUT, Stage.CONNECT)
    private fun batch(vararg rows: CheckObservation) = Batch(rows.map { it.outcome }, rows.toList())
    private fun gate() = FinalTcpRecheck().apply { pathApplied(native) }
    private fun FinalTcpRecheck.owner(
        path: PhysicalCandidate = wifi, state: RuntimePolicies.Snapshot = policy,
        route: RouteScope = scope, count: Int = 1, debug: Boolean = false, activating: Boolean = false,
    ) = capture(route, state, path, count, debug, activating)

    private val cellular = wifi.copy(transport = PhysicalTransport.CELLULAR, validated = false)
    private val pass204 = batch(CheckObservation(Outcome.PASS, stage = Stage.RESPONSE))
    private val recovered204 = batch(pass204.observations.single().copy(
        handshakeRetried = true, firstHandshakeFailure = HandshakeFailure.EOF))
    private val doubleEof = batch(eof.copy(handshakeRetried = true, repeatedTlsEof = true))
    private val target = io.syn443.policy.Check("internet", "https_204", "https://probe.example.org/path")
    private val digest = FinalTcpRecheck.reserveProof(listOf(target))
    private val changed = FinalTcpRecheck.reserveProof(listOf(target.copy(target = target.target + "/other")))
    private val responseTimeout = batch(timeout.copy(stage = Stage.RESPONSE))

    private val connected = Checkpoint(desiredOn = true, generation = 1)
    private val firstOwner = requireNotNull(gate().owner(route = scope.copy(network = native.epoch)))
    private fun startup(): FirstWifiConfirmation {
        val commands = FirstWifiConfirmation.Commands()
        commands.command(Checkpoint(), connected, 1_000)
        return checkNotNull(commands.bind(connected, native.epoch, true, 1_100))
    }

    @Test fun firstWifiOnlyBindsOneExplicitFreshStart() {
        val commands = FirstWifiConfirmation.Commands()
        fun start(wifiReady: Boolean = true, elapsed: Long = 1_500) =
            commands.bind(connected, native.epoch, wifiReady, elapsed)
        assertNull(start()) // Boot or process recovery.
        for (previous in listOf(Checkpoint(desiredOn = true), Checkpoint(attempt = 1), Checkpoint(nextWallMs = 1))) {
            commands.command(previous, connected, 1_000)
            assertNull(start())
        }
        commands.command(Checkpoint(), connected, 1_000)
        assertNull(start(wifiReady = false))
        assertNull(start())
        commands.command(Checkpoint(), connected, 1_000)
        assertNull(start(elapsed = 999))
        commands.command(Checkpoint(), connected, 1_000)
        assertNull(start(elapsed = 31_000))
        commands.command(Checkpoint(), connected, 1_000)
        assertNull(commands.bind(connected.copy(generation = 2), native.epoch, true, 1_100))
        val pending = requireNotNull(start())
        assertNull(start()) // No new grant on native loss or a failed bind.
        pending.observe(firstOwner, firstOwner, digest, responseTimeout, 2_000, 2_000, 5_000)
        commands.command(connected, Checkpoint(generation = 2), 5_500)
        assertFalse(pending.consume(firstOwner, digest, 2_000, 7_000, 7_000, RequiredHealthBackoff(), HandoverRecoveryProbe()))

        // Stop and start can create a new service. The controller still owns the cooldown.
        fun repeatedStart(generation: Long, now: Long): Boolean {
            val next = connected.copy(generation = generation)
            val owner = firstOwner.copy(applied = native.copy(generation = generation),
                scope = firstOwner.scope.copy(intent = generation))
            commands.command(Checkpoint(generation = generation - 1), next, now)
            val first = requireNotNull(commands.bind(next, native.epoch, true, now))
            first.observe(owner, owner, digest, responseTimeout, now, now, now + 3_000)
            return first.consume(owner, digest, now, now + 5_000, now + 5_000, RequiredHealthBackoff(), HandoverRecoveryProbe())
        }
        assertTrue(repeatedStart(3, 10_000))
        assertFalse(repeatedStart(5, 20_000))
        assertTrue(repeatedStart(7, 40_000))
    }

    @Test fun firstWifiRetryRequiresOneVerifiedHttpsTimeout() {
        fun pending(result: Batch, owner: FinalTcpRecheck.Owner? = firstOwner, proof: String = digest,
                    after: FinalTcpRecheck.Owner? = owner, observed: Long = 5_000): Boolean {
            val start = startup()
            start.observe(owner, after, proof, result, 2_000, 2_000, observed)
            // A later timeout never rescues an ineligible first result.
            start.observe(firstOwner, firstOwner, digest, responseTimeout, 2_000, 2_000, 5_000)
            return start.pending
        }
        for (stage in Stage.entries + null) {
            assertEquals(stage == Stage.CONNECT || stage == Stage.TLS || stage == Stage.RESPONSE,
                pending(batch(timeout.copy(stage = stage))))
        }
        for (result in listOf(pass204, doubleEof, batch(timeout, timeout), batch(CheckObservation(Outcome.CANCELLED)),
            batch(CheckObservation(Outcome.DEADLINE)), Batch(listOf(Outcome.FAIL)),
            batch(CheckObservation(Outcome.FAIL, Failure.TLS, Stage.TLS, tlsDetail = TlsFailureDetail.TRUST)))) {
            assertFalse(pending(result))
        }
        for (owner in listOf(null, gate().owner(), firstOwner.copy(checks = 2), firstOwner.copy(transport = PhysicalTransport.CELLULAR),
                gate().owner(path = wifi.copy(validated = false)), gate().owner(path = wifi.copy(captive = true)),
                gate().owner(debug = true), gate().owner(activating = true))) {
            assertFalse(pending(responseTimeout, owner))
        }
        for (targets in listOf(listOf(target, target), listOf(target.copy(required = false)),
                listOf(target.copy(type = "tls")), listOf(target.copy(target = "http://probe.example.org/")))) {
            assertFalse(pending(responseTimeout, proof = FinalTcpRecheck.reserveProof(targets)))
        }
        assertFalse(pending(responseTimeout, after = firstOwner.copy(assignment = ticket.copy(reauthRevision = 2))))
        assertFalse(pending(responseTimeout, observed = 7_001))
    }

    @Test fun firstWifiRetryRequiresCurrentOwnerAndUnexpiredBudget() {
        fun waiting() = startup().apply {
            observe(firstOwner, firstOwner, digest, responseTimeout, 2_000, 2_000, 5_000)
        }
        val retry = waiting()
        val backoff = RequiredHealthBackoff()
        val budget = HandoverRecoveryProbe()
        assertFalse(retry.due(2_000, 6_999, 6_999, backoff))
        assertFalse(retry.due(2_000, 7_000, 12_000, backoff))
        assertFalse(retry.due(2_000, 12_000, 12_000, backoff))
        assertFalse(retry.due(2_001, 7_100, 7_100, backoff))
        assertTrue(retry.due(2_000, 7_000, 7_000, backoff))
        backoff.failed(6_999, 0.0)
        assertFalse(retry.due(2_000, 7_000, 7_000, backoff))
        assertTrue(retry.consume(firstOwner, digest, 2_000, 7_999, 7_999, backoff, budget))
        assertFalse(retry.consume(firstOwner, digest, 2_000, 8_000, 8_000, backoff, HandoverRecoveryProbe()))
        for (owner in listOf(null, firstOwner.copy(scope = firstOwner.scope.copy(engine = "next")),
                firstOwner.copy(scope = firstOwner.scope.copy(intent = 2)), firstOwner.copy(scope = scope),
                firstOwner.copy(scope = firstOwner.scope.copy(config = "b".repeat(64))),
                firstOwner.copy(assignment = ticket.copy(receipt = "changed")))) {
            val stale = waiting()
            assertFalse(stale.consume(owner, digest, 2_000, 8_000, 8_000, backoff, HandoverRecoveryProbe()))
            assertFalse(stale.pending)
        }
        assertFalse(waiting().consume(firstOwner, changed, 2_000, 8_000, 8_000, backoff, HandoverRecoveryProbe()))
        assertFalse(waiting().consume(firstOwner, digest, 2_000, 8_000, 8_000, backoff, budget))
    }

    @Test fun firstWifiRetryCannotAccelerateNativeReserve() {
        val comparison = gate()
        assertNull(comparison.admit(firstOwner, firstOwner, 2_000, responseTimeout, 5_000, digest))
        assertNull(comparison.admit(firstOwner, firstOwner, 7_000, responseTimeout, 10_000, digest, initialWifiRetry = true))
        assertNull(comparison.admit(firstOwner, firstOwner, 7_000, doubleEof, 8_000, digest, initialWifiRetry = true))
        assertEquals(native, comparison.admit(firstOwner, firstOwner, 17_000, responseTimeout, 20_000, digest))
        val recovered = gate()
        assertNull(recovered.admit(firstOwner, firstOwner, 2_000, responseTimeout, 5_000, digest))
        assertNull(recovered.admit(firstOwner, firstOwner, 7_000, pass204, 8_000, digest, initialWifiRetry = true))
        assertEquals(native, recovered.arm(firstOwner, firstOwner, pass204, digest, 8_000))
        assertNull(recovered.admit(firstOwner, firstOwner, 17_000, responseTimeout, 20_000, digest))
    }

    @Test fun wifiTimeoutThenPairedEofMovesOneOrdinaryTickOnlyAfterMatchingAdmission() {
        val comparison = gate()
        val path = checkNotNull(comparison.owner())
        val budget = HandoverRecoveryProbe()
        val health = RequiredHealthBackoff()
        val handover = HandoverRecoveryProbe.Scope(scope.intent, scope.network, PhysicalTransport.WIFI)
        budget.pathChanged(handover)
        val first = batch(timeout.copy(stage = Stage.TLS))
        assertNull(comparison.admit(path, path, 60_000, first, 63_000, digest))
        health.failed(13_000, 0.5)
        assertTrue(budget.request(handover, 13_000))
        val retry = checkNotNull(WifiReserveConfirmation.afterTimeout(path, path, digest, first, 10_000, 60_000))
        assertTrue(budget.dispatched(handover, 15_000, 65_000))
        assertTrue(retry.retry(path, digest, 10_000, 15_000, 65_000))
        assertFalse(retry.retry(path, digest, 10_000, 15_000, 65_000))
        assertEquals(native, comparison.admit(path, path, 65_000, doubleEof, 66_200, digest))
        health.failed(16_200, 0.5)
        assertFalse(budget.request(handover, 16_200, closedHandshake = true))
        val request = PolicyCheckSnapshot.ReserveRequest(native, 66_200)
        val snapshot = PolicyCheckSnapshot(true) { 66_300L }
        snapshot.record(doubleEof, scope.intent, scope.network, scope.activation, request)
        assertTrue(retry.compare(path, digest, request, 16_200))
        retry.acknowledge(PolicyCheckSnapshot.ReserveRequest(native, 66_200), path, 15_000, 16_300, 66_300, health)
        assertFalse(retry.due(15_000, 21_000, 71_000, health))
        val accepted = checkNotNull(snapshot.reserveAdmission(native, 66_200, true))
        retry.acknowledge(accepted, path, 15_000, 16_300, 66_300, health)
        assertFalse(retry.due(15_000, 20_300, 70_300, health))
        assertFalse(retry.due(15_001, 20_301, 70_301, health))
        assertFalse(retry.due(15_000, 20_301, 75_000, health))
        assertFalse(retry.due(15_000, 25_000, 74_999, health))
        assertTrue(retry.due(15_000, 20_301, 70_301, health))
        assertTrue(retry.consume(path, digest, 15_000, 21_000, 71_000, health))
        retry.acknowledge(accepted, path, 15_000, 16_301, 66_301, health)
        assertFalse(retry.consume(path, digest, 15_000, 21_001, 71_001, health))
        assertFalse(budget.claimInitialWifi(handover, 21_001))
    }

    @Test fun wifiReserveTickCannotCrossOwnerDigestAdmissionOrClockBoundaries() {
        val path = checkNotNull(gate().owner())
        val other = path.copy(assignment = ticket.copy(receipt = "renewed"))
        val first = batch(timeout.copy(stage = Stage.TLS))
        fun waiting() = checkNotNull(WifiReserveConfirmation.afterTimeout(path, path, digest, first, 10_000, 60_000))
        for (row in listOf(responseTimeout, batch(timeout), pass204, doubleEof, batch(timeout, eof)))
            assertNull(WifiReserveConfirmation.afterTimeout(path, path, digest, row, 10_000, 60_000))
        for (owner in listOf(null, gate().owner(cellular), gate().owner(count = 2)))
            assertNull(WifiReserveConfirmation.afterTimeout(owner, owner, digest, first, 10_000, 60_000))
        assertNull(WifiReserveConfirmation.afterTimeout(path, other, digest, first, 10_000, 60_000))
        assertFalse(waiting().retry(path, changed, 10_000, 15_000, 65_000))
        assertFalse(waiting().retry(path, digest, 10_000, 15_000, 70_000))
        assertFalse(waiting().retry(path, digest, 10_000, 14_999, 64_999))
        val health = RequiredHealthBackoff()
        for (fault in listOf("declined", "old", "owner", "epoch", "target", "backoff")) {
            val retry = waiting()
            val request = PolicyCheckSnapshot.ReserveRequest(native, 66_000)
            assertFalse(retry.compare(path, digest, request, 16_000))
            assertTrue(retry.retry(path, digest, 10_000, 15_000, 65_000))
            assertTrue(retry.compare(path, digest, request, 16_000))
            val snapshot = PolicyCheckSnapshot(true) { 66_100L }
            snapshot.record(doubleEof, scope.intent, scope.network, scope.activation, request)
            snapshot.reserveAdmission(native, 66_000, fault != "declined")?.let {
                retry.acknowledge(it, if (fault == "owner") other else path, 15_000, 16_100,
                    if (fault == "old") 68_001 else 66_100, health)
            }
            if (fault == "backoff") health.failed(20_900, 0.5)
            val live = if (fault == "epoch") path.copy(scope = scope.copy(network = 6)) else path
            assertFalse(retry.consume(live, if (fault == "target") changed else digest, 15_000, 21_000, 71_000, health))
            assertFalse(retry.consume(path, digest, 15_000, 23_000, 73_000, health))
        }
    }

    private fun chargedGate() = gate().apply {
        val current = checkNotNull(owner(cellular))
        assertEquals(native, admit(current, current, 1_000, doubleEof, 1_500, digest))
    }

    @Test fun steadyConfirmationRespectsBothTransportsWithoutUsingHandoverAllowance() {
        for (path in listOf(wifi, cellular)) {
            val owner = requireNotNull(gate().owner(path))
            val health = RequiredHealthBackoff()
            val delivery = PolicyCheckSnapshot.ReserveRequest(native, 61_000)
            val onPath = HandoverRecoveryProbe.Scope(scope.intent, scope.network, path.transport)
            val due = requireNotNull(health.scheduleReserve(10_000, 11_050, 11_000, path.transport))
            val steady = FinalTcpRecheck.ReserveWake(delivery, owner, onPath, 10_000, 11_000, due, isHandover = false)
            fun move(handover: Boolean, current: HandoverRecoveryProbe.Scope = onPath) =
                steady.earlier(delivery, owner, current, 10_000, 61_100, 11_100, health, handoverPending = handover)
            assertNull(move(true))
            assertNull(move(false, onPath.copy(epoch = onPath.epoch + 1)))
            assertNull(move(false, onPath.copy(generation = onPath.generation + 1)))
            assertEquals(15_101L, move(false))
            assertNull(move(false))
        }
    }

    @Test fun lateCellularAdmissionAllowsOneOwnedTickAfterARecent204() {
        val gate = gate()
        val owner = requireNotNull(gate.owner(cellular))
        val health = RequiredHealthBackoff()
        val path = HandoverRecoveryProbe.Scope(scope.intent, scope.network, PhysicalTransport.CELLULAR)
        assertEquals(native, gate.arm(owner, owner, pass204, digest, 50_000))
        assertEquals(native, gate.admit(owner, owner, 60_000, doubleEof, 64_500, digest, previouslyHealthy = true))
        val request = PolicyCheckSnapshot.ReserveRequest(native, 64_500)
        val checks = PolicyCheckSnapshot(true) { 64_600L }
        checks.record(doubleEof, scope.intent, scope.network, scope.activation, request)
        health.failed(14_550, 0.5)
        val wake = health.scheduleReserve(10_000, 14_550, 14_500, owner.transport)
        assertNull(wake)
        val waiting = FinalTcpRecheck.ReserveWake(request, owner, path, 10_000, 14_500, wake, isHandover = false)
        assertTrue(waiting.tickOnly)
        assertFalse(gate.cellularPending)
        assertFalse(health.ready(20_499))
        val accepted = requireNotNull(checks.reserveAdmission(native, 64_500, true))
        fun advance(live: FinalTcpRecheck.Owner = owner, elapsed: Long = 64_600,
                    receipt: PolicyCheckSnapshot.ReserveRequest = accepted) =
            waiting.earlier(receipt, live, path, 10_000, elapsed, 14_600, health, handoverPending = false, gate = gate)
        assertNull(advance(owner.copy(assignment = ticket.copy(receipt = "renewed"))))
        assertNull(advance(elapsed = 66_501))
        assertNull(advance(receipt = PolicyCheckSnapshot.ReserveRequest(native, 64_500)))
        assertFalse(gate.cellularPending)
        assertEquals(18_601L, advance())
        assertNull(advance())
        assertFalse(health.cellularConfirmationDue(10_000, 18_600))
        assertTrue(health.cellularConfirmationDue(10_000, 19_000))
        assertFalse(health.ready(19_000))
        assertTrue(health.consumeCellularConfirmation(10_000, 19_000) { gate.consumeCellular(owner, digest, 69_000) })
        assertFalse(gate.consumeCellular(owner, digest, 69_001))
        assertFalse(health.ready(20_499))
        assertNull(gate.admit(owner, owner, 69_000, doubleEof, 69_500, digest))
    }

    @Test fun lateCellularTickRejectsMissingReplacedOrExpiredProof() {
        val afterAck = listOf("dispatch", "expired", "reset-after-ack", "owner-after-ack", "path-after-ack")
        for (case in listOf("missing", "changed", "stale", "reset", "declined") + afterAck) {
            val gate = gate()
            val owner = requireNotNull(gate.owner(cellular))
            val path = HandoverRecoveryProbe.Scope(scope.intent, scope.network, owner.transport)
            val proofAt = when (case) {
                "stale" -> 34_499L
                "expired" -> 35_000L
                else -> 50_000L
            }
            if (case != "missing") gate.arm(owner, owner, pass204, if (case == "changed") changed else digest, proofAt)
            assertEquals(native, gate.admit(owner, owner, 60_000, doubleEof, 64_500, digest, previouslyHealthy = true))
            val request = PolicyCheckSnapshot.ReserveRequest(native, 64_500)
            val checks = PolicyCheckSnapshot(true) { 64_600L }
            checks.record(doubleEof, scope.intent, scope.network, scope.activation, request)
            val health = RequiredHealthBackoff()
            assertNull(health.scheduleReserve(10_000, 14_550, 14_500, owner.transport))
            val waiting = FinalTcpRecheck.ReserveWake(request, owner, path, 10_000, 14_500, null, isHandover = false)
            if (case == "reset") gate.resetSeries()
            val accepted = checks.reserveAdmission(native, 64_500, case != "declined")
            val due = accepted?.let {
                waiting.earlier(it, owner, path, 10_000, 64_600, 14_600, health, handoverPending = false, gate = gate)
            }
            if (case in afterAck) {
                assertEquals(18_601L, due)
                assertTrue(gate.cellularPending)
                if (case == "reset-after-ack") gate.resetSeries()
                if (case == "path-after-ack") gate.pathChanged()
                val live = if (case == "owner-after-ack") owner.copy(assignment = ticket.copy(receipt = "renewed")) else owner
                // A capabilities callback invokes probe() directly. The old
                // tick receipt must never make that independent call ready.
                assertFalse(case, health.ready(18_700))
                assertFalse(case, health.consumeCellularConfirmation(10_000, 18_700) {
                    gate.consumeCellular(live, if (case == "dispatch") changed else digest, 68_700)
                })
                assertFalse(case, health.cellularConfirmationDue(10_000, 18_701))
            } else {
                assertNull(case, due)
            }
            assertFalse(case, health.ready(20_499))
            assertTrue(case, health.ready(20_500))
            assertFalse(case, gate.cellularPending)
        }
    }

    @Test fun firstCellularHandoverCannotSpendAStablePathReceipt() {
        val owner = requireNotNull(gate().owner(cellular))
        val health = RequiredHealthBackoff()
        val delivery = PolicyCheckSnapshot.ReserveRequest(native, 61_000)
        val onPath = HandoverRecoveryProbe.Scope(scope.intent, scope.network, PhysicalTransport.CELLULAR)
        val due = requireNotNull(health.scheduleReserve(10_000, 11_050, 11_000, PhysicalTransport.CELLULAR))
        val handover = FinalTcpRecheck.ReserveWake(delivery, owner, onPath, 10_000, 11_000, due, isHandover = true)
        assertNull(handover.earlier(delivery, owner, onPath, 10_000, 61_100, 11_100, health, handoverPending = true))
    }

    @Test fun onlyTheOriginalAdmissionMayAdvanceThePendingWifiCheck() {
        val owner = requireNotNull(gate().owner())
        val request = PolicyCheckSnapshot.ReserveRequest(native, 50_000L)
        val pending = HandoverRecoveryProbe.Scope(scope.intent, scope.network, PhysicalTransport.WIFI)
        val health = RequiredHealthBackoff()
        val wake = requireNotNull(health.scheduleReserve(10_000L, 11_100L, 11_000L))
        assertEquals(17_000L, wake)
        val ticket = FinalTcpRecheck.ReserveWake(request, owner, pending, 10_000L, 11_000L, wake)
        val checks = PolicyCheckSnapshot(true) { 50_250L }
        checks.record(doubleEof, scope.intent, scope.network, scope.activation, request)
        assertNull(checks.reserveAdmission(native, 49_999L, true))
        val accepted = requireNotNull(checks.reserveAdmission(native, 50_000L, true))
        assertSame(request, accepted)
        assertNull(checks.reserveAdmission(native, 50_000L, true))
        fun advance() = ticket.earlier(accepted, owner, pending, 10_000L, 50_250L, 11_250L, health)
        assertEquals(15_251L, advance())
        assertFalse(health.ready(15_250L))
        assertTrue(health.ready(15_251L))
        assertNull(advance())
        assertEquals("FAIL", checks.read(scope.intent, scope.network, scope.activation, true)
            .getJSONObject("lastBatch").getJSONArray("checks").getJSONObject(0).getString("outcome"))
        checks.record(doubleEof, scope.intent, scope.network, scope.activation, request)
        assertNull(checks.reserveAdmission(native, 50_000L, false))
        assertNull(checks.reserveAdmission(native, 50_000L, true))
    }

    @Test fun reserveAckCannotTransferAcrossOwnersOrCreateANewWake() {
        val owner = requireNotNull(gate().owner())
        val request = PolicyCheckSnapshot.ReserveRequest(native, 50_000L)
        val pending = HandoverRecoveryProbe.Scope(scope.intent, scope.network, PhysicalTransport.WIFI)
        val health = RequiredHealthBackoff()
        val original = FinalTcpRecheck.ReserveWake(request, owner, pending, 10_000L, 11_000L, 17_000L)
        fun earlier(receipt: PolicyCheckSnapshot.ReserveRequest = request, live: FinalTcpRecheck.Owner? = owner,
                    current: HandoverRecoveryProbe.Scope? = pending, started: Long = 10_000L,
                    now: Long = 50_200L) =
            original.earlier(receipt, live, current, started, now, 11_200L, health)
        assertNull(earlier())
        assertEquals(17_000L, health.scheduleReserve(10_000L, 11_100L, 11_000L))
        assertNull(earlier(PolicyCheckSnapshot.ReserveRequest(native, request.issuedAt)))
        assertNull(earlier(live = null))
        assertNull(earlier(live = owner.copy(applied = native.copy(epoch = 3))))
        assertNull(earlier(live = owner.copy(scope = scope.copy(config = "new"))))
        assertNull(earlier(live = owner.copy(assignment = AssignedPolicyRuntime.Ticket(2, "other", 2, 1))))
        assertNull(earlier(live = owner.copy(transport = PhysicalTransport.CELLULAR)))
        assertNull(earlier(current = null))
        assertNull(earlier(current = pending.copy(epoch = 6)))
        assertNull(earlier(started = 10_001L))
        assertNull(earlier(now = 52_001L))
        assertNull(earlier(now = 49_999L))
        assertFalse(health.ready(16_999L))
        assertTrue(health.ready(17_000L))
    }

    @Test fun firstCellularResponseTimeoutUsesOneOrdinaryTickBeforeSuccess() {
        recoveredResponseUsesTheSameHandoverAllowance()
        val gate = gate()
        val owner = checkNotNull(gate.owner(cellular))
        val path = HandoverRecoveryProbe.Scope(scope.intent, scope.network, PhysicalTransport.CELLULAR)
        val allowance = HandoverRecoveryProbe().apply { pathChanged(path) }
        val health = RequiredHealthBackoff()
        assertTrue(allowance.canConfirmFirstCellularResponse(path, 10_000))
        assertNull(gate.admit(owner, owner, 10_000, responseTimeout, 13_000, digest, firstResponseProof = digest))
        assertTrue(gate.cellularPending)
        health.failed(13_000, 0.5)
        fun tick(now: Long): Boolean = health.cellularConfirmationDue(10_000, now) &&
            gate.consumeCellular(owner, digest, now) { allowance.claimFirstCellularResponse(path, now, now) }
        assertFalse(tick(14_999))
        assertTrue(tick(15_000))
        assertFalse(tick(15_001))
        assertFalse(allowance.request(path, 50_000))
        // Only a real subsequent success can arm this target. Even a stale
        // grant from a previous callback cannot authorize a post-success timeout.
        assertNull(gate.admit(owner, owner, 15_000, pass204, 17_000, digest))
        assertEquals(native, gate.arm(owner, owner, pass204, digest, 17_000))
        allowance.succeeded(path, false, 17_000)
        assertNull(gate.admit(owner, owner, 25_000, responseTimeout, 28_000, digest, firstResponseProof = digest))
        assertFalse(gate.cellularPending)
    }

    private fun recoveredResponseUsesTheSameHandoverAllowance() {
        val gate = gate()
        val owner = requireNotNull(gate.owner(cellular))
        val path = HandoverRecoveryProbe.Scope(scope.intent, scope.network, PhysicalTransport.CELLULAR)
        val allowance = HandoverRecoveryProbe().apply { pathChanged(path) }
        val health = RequiredHealthBackoff()
        assertTrue(allowance.canConfirmFirstCellularResponse(path, 10_000))
        assertNull(gate.admit(owner, owner, 60_000, recovered204, 64_578, digest, firstResponseProof = digest))
        assertTrue(allowance.canConfirmFirstCellularResponse(path, 14_578))
        assertEquals(native, gate.arm(owner, owner, recovered204, digest, 64_500, digest, 60_000, 64_578))
        assertTrue(gate.recoveredFirstTls)
        allowance.succeeded(path, false, 64_578, gate.recoveredFirstTls)
        fun tick(uptime: Long) = gate.recoveredFirstTls && gate.cellularDue(50_000 + uptime) &&
            health.consumeCellularConfirmation(10_000, uptime) {
                gate.consumeCellular(owner, digest, 50_000 + uptime) {
                    allowance.claimFirstCellularResponse(path, uptime, 50_000 + uptime, recoveredFirstTls = true)
                }
            }
        assertFalse(tick(14_999))
        health.failed(14_500, 0.5)
        assertFalse(tick(15_000))
        assertTrue(tick(15_500))
        assertFalse(tick(15_501))
        assertFalse(allowance.request(path, 45_500))
        assertNull(gate.arm(owner, owner, recovered204, digest, 66_000, digest, 65_500, 66_001))
        assertFalse(gate.cellularPending)
        // A later success cannot extend the window or transfer the earlier
        // confirmation to another target or to a new native owner.
        val next = native.copy(epoch = 6)
        gate.pathApplied(next)
        val replacement = owner.copy(applied = next, scope = scope.copy(network = 6))
        assertEquals(next, gate.arm(replacement, replacement, recovered204, digest, 69_000, digest, 68_000, 69_000))
        assertFalse(gate.cellularDue(73_000))
    }

    private fun rejectUnownedRecoveredResponse() {
        val current = requireNotNull(gate().owner(cellular))
        val renewed = current.copy(assignment = ticket.copy(receipt = "renewed"))
        fun rejected(before: FinalTcpRecheck.Owner? = current, after: FinalTcpRecheck.Owner? = before,
                     sample: Batch = recovered204, proof: String = digest, prior: String = digest,
                     completed: Long = 13_000, now: Long = 13_100) {
            val gate = gate()
            gate.arm(before, after, sample, proof, completed, prior, 10_000, now)
            assertFalse(gate.cellularPending)
        }
        rejected(before = null)
        rejected(before = gate().owner())
        rejected(before = gate().owner(cellular, count = 2))
        rejected(after = null)
        rejected(after = renewed)
        rejected(after = current.copy(scope = scope.copy(network = 6)))
        rejected(sample = pass204)
        for (failure in listOf(HandshakeFailure.TIMEOUT, HandshakeFailure.TRANSPORT))
            rejected(sample = batch(recovered204.observations.single().copy(firstHandshakeFailure = failure)))
        rejected(prior = "")
        rejected(prior = changed)
        rejected(prior = "", proof = "")
        rejected(completed = 9_999, now = 10_000)
        rejected(now = 12_999)
        rejected(completed = 12_000, now = 14_001)
        rejected(now = 15_001)
        val issued = gate()
        assertEquals(native, issued.admit(current, current, 5_000, doubleEof, 8_000, digest))
        issued.arm(current, current, recovered204, digest, 13_000, digest, 10_000, 13_100)
        assertFalse(issued.cellularPending)
        for (case in listOf("denied", "owner", "target", "suspend", "reset")) {
            val gate = gate()
            gate.arm(current, current, recovered204, digest, 13_000, digest, 10_000, 15_000)
            assertTrue(gate.recoveredFirstTls)
            if (case == "reset") gate.resetSeries()
            val owner = if (case == "owner") renewed else current
            val proof = if (case == "target") changed else digest
            val elapsed = if (case == "suspend") 20_000L else 15_000L
            var claimed = false
            assertFalse(gate.consumeCellular(owner, proof, elapsed) { claimed = true; false })
            assertEquals(case == "denied", claimed)
            assertFalse(gate.cellularPending)
        }
    }

    @Test fun firstCellularResponseTimeoutRejectsUnownedOrChangedChecks() {
        rejectUnownedRecoveredResponse()
        val current = checkNotNull(gate().owner(cellular))
        val changedOwner = current.copy(assignment = ticket.copy(receipt = "renewed"))
        fun rejected(before: FinalTcpRecheck.Owner? = current, after: FinalTcpRecheck.Owner? = before,
                     result: Batch = responseTimeout, startProof: String = digest, endProof: String = digest,
                     now: Long = 13_000, healthy: Boolean = false) {
            val gate = gate()
            assertNull(gate.admit(before, after, 10_000, result, now, endProof, healthy, startProof))
            assertFalse(gate.cellularPending)
        }
        rejected(before = null)
        rejected(before = gate().owner())
        rejected(before = gate().owner(cellular, count = 2), result = batch(timeout, timeout))
        rejected(after = null)
        rejected(after = changedOwner)
        rejected(after = current.copy(scope = scope.copy(network = 6)))
        rejected(healthy = true)
        rejected(now = 15_001)
        rejected(startProof = "")
        rejected(startProof = changed)
        rejected(endProof = "")
        rejected(endProof = changed)
        for (row in listOf(timeout, timeout.copy(stage = Stage.REQUEST), timeout.copy(stage = Stage.TLS),
                CheckObservation(Outcome.FAIL, Failure.EOF, Stage.RESPONSE), CheckObservation(Outcome.CANCELLED))) {
            rejected(result = batch(row))
        }
        for (case in listOf("grant_spent", "owner", "target", "suspend", "reset")) {
            val gate = gate()
            assertNull(gate.admit(current, current, 10_000, responseTimeout, 13_000, digest, firstResponseProof = digest))
            if (case == "reset") gate.resetSeries()
            val now = if (case == "suspend") 20_000L else 15_000L
            val owner = if (case == "owner") changedOwner else current
            val proof = if (case == "target") changed else digest
            var attempted = false
            assertFalse(gate.consumeCellular(owner, proof, now) { attempted = true; false })
            assertEquals(case, case == "grant_spent", attempted)
            assertFalse(gate.cellularPending)
        }
    }

    @Test fun firstCellularResponseTimeoutCannotRaceNativeComparison() {
        val gate = gate()
        val owner = checkNotNull(gate.owner(cellular))
        assertNull(gate.admit(owner, owner, 10_000, responseTimeout, 13_000, digest, firstResponseProof = digest))
        assertTrue(gate.consumeCellular(owner, digest, 15_000) { true })
        // The second failure follows the existing comparison path. An uncertain
        // Binder outcome cannot be converted into another early confirmation.
        assertEquals(native, gate.admit(owner, owner, 15_000, responseTimeout, 18_000, digest, firstResponseProof = digest))
        assertFalse(gate.cellularPending)
        assertNull(gate.admit(owner, owner, 50_000, responseTimeout, 53_000, digest, firstResponseProof = digest))
        assertFalse(gate.cellularPending)
    }

    @Test fun cellularConfirmationNeedsTheSameVerifiedTargetAndNoNativeAdmission() {
        val gate = gate()
        val current = checkNotNull(gate.owner(cellular))
        assertEquals(native, gate.arm(current, current, pass204, digest, 1_000))
        // A Binder exception after admission cannot offer an earlier check or another IPC.
        assertEquals(native, gate.admit(current, current, 10_000, doubleEof, 11_000, digest, true))
        assertFalse(gate.cellularPending)
        assertFalse(gate.consumeCellular(current, digest, 15_000))
        assertNull(gate.admit(current, current, 20_000, doubleEof, 21_000, digest, true))
        assertFalse(gate.cellularPending)
        // A fresh pass refreshes only the proof. The native arm remains spent.
        assertNull(gate.arm(current, current, pass204, digest, 25_000))
        assertNull(gate.admit(current, current, 30_000, doubleEof, 31_000, digest, true))
        assertTrue(gate.cellularDue(35_000))
        assertFalse(gate.consumeCellular(current, changed, 35_000))
        assertFalse(gate.consumeCellular(current, digest, 35_000))
    }

    @Test fun cellularConfirmationRejectsChangedOwnersAndNonEofResults() {
        val current = checkNotNull(gate().owner(cellular))
        for (other in listOf(null, gate().owner(), current.copy(scope = scope.copy(network = 6)),
                current.copy(scope = scope.copy(config = "b".repeat(64))),
                current.copy(assignment = ticket.copy(receipt = "renewed")),
                current.copy(assignment = ticket.copy(reauthRevision = 2)),
                current.copy(applied = native.copy(session = "next")))) {
            val gate = chargedGate()
            gate.arm(current, current, pass204, digest, 5_000)
            assertNull(gate.admit(other, other, 10_000, doubleEof, 11_000, digest, true))
            assertFalse(gate.cellularPending)
            gate.arm(current, current, pass204, digest, 15_000)
            assertNull(gate.admit(current, current, 20_000, doubleEof, 21_000, digest, true))
            assertTrue(gate.cellularPending)
            assertFalse(gate.consumeCellular(other, digest, 25_000))
        }
        for (outcome in listOf(batch(eof), batch(eof.copy(handshakeRetried = true)), batch(timeout),
                batch(CheckObservation(Outcome.FAIL, Failure.TLS, Stage.TLS, tlsDetail = TlsFailureDetail.TRUST)),
                batch(CheckObservation(Outcome.CANCELLED)), batch(eof, eof))) {
            val gate = chargedGate()
            gate.arm(current, current, pass204, digest, 5_000)
            assertNull(gate.admit(current, current, 10_000, outcome, 11_000, digest, true))
            assertFalse(gate.cellularPending)
        }
        for (case in listOf("no_success", "wifi", "stale", "changed", "unhealthy", "revoked")) {
            val gate = chargedGate()
            val owner = if (case == "wifi") gate.owner() else current
            if (case != "no_success") gate.arm(owner, owner, pass204, digest, 5_000)
            if (case == "revoked") gate.resetSeries()
            val start = if (case == "stale") 40_000L else 10_000L
            assertNull(gate.admit(owner, owner, start, doubleEof, start + 1_000,
                if (case == "changed") changed else digest, case != "unhealthy"))
            assertFalse(case, gate.cellularPending)
        }
    }

    @Test fun cellularConfirmationIsSingleUseAndRateLimitedAcrossPaths() {
        val gate = chargedGate()
        val first = checkNotNull(gate.owner(cellular))
        gate.arm(first, first, pass204, digest, 5_000)
        assertNull(gate.admit(first, first, 10_000, doubleEof, 11_000, digest, true))
        assertTrue(gate.consumeCellular(first, digest, 15_000))
        assertFalse(gate.consumeCellular(first, digest, 15_001))
        gate.pathChanged()
        val next = native.copy(epoch = 6)
        gate.pathApplied(next)
        val second = checkNotNull(gate.owner(cellular, route = scope.copy(network = 6)))
        assertEquals(next, gate.admit(second, second, 32_000, doubleEof, 32_500, digest))
        gate.arm(second, second, pass204, digest, 35_000)
        assertNull(gate.admit(second, second, 39_000, doubleEof, 40_000, digest, true))
        assertFalse(gate.cellularDue(44_999))
        assertTrue(gate.consumeCellular(second, digest, 45_000))
        gate.arm(second, second, pass204, digest, 67_000)
        assertNull(gate.admit(second, second, 70_000, doubleEof, 71_000, digest, true))
        assertTrue(gate.cellularDue(79_999))
        assertFalse(gate.cellularDue(80_000))
        assertFalse(gate.consumeCellular(second, digest, 131_000))
        gate.arm(second, second, pass204, digest, 135_000)
        assertNull(gate.admit(second, second, 140_000, doubleEof, 141_000, digest, true))
        gate.pathChanged()
        assertFalse(gate.consumeCellular(second, digest, 145_000))
    }

    @Test fun startupProofCannotOvertakeANewerPathOrAuthorizeStaleWork() {
        val gate = FinalTcpRecheck()
        gate.started("engine", 1, 4, 5, true)
        gate.started("engine", 1, 4, 4, false)
        gate.started("", 1, 4, 4, true)
        gate.started("engine", 1, 0, 0, true)
        assertNull(gate.owner())
        gate.started("engine", 1, 4, 4, true)
        val owner = checkNotNull(gate.owner())
        assertNull(gate.admit(owner, owner, 1, batch(timeout), 2))
        val next = native.copy(epoch = 5)
        gate.pathApplied(next)
        gate.started("engine", 1, 4, 4, true)
        val current = checkNotNull(gate.owner())
        assertEquals(next, current.applied)
        assertNull(gate.admit(current, current, 3, batch(timeout), 4))
        assertEquals(next, gate.admit(current, current, 5, batch(eof), 6))
    }

    @Test fun reserveProofOnlyNamesOneExactRequiredHttpsCheck() {
        val check = io.syn443.policy.Check("test", "https_204", "https://probe.example.org/generate_204")
        val proof = FinalTcpRecheck.reserveProof(listOf(check))
        assertEquals("6e757baa8ea4e95f8daf78b5ee0d0a676fc917034477e1adb33853506e6c4af2", proof)
        assertTrue(FinalTcpRecheck.isDigest(proof))
        assertFalse(FinalTcpRecheck.isDigest(proof.uppercase(java.util.Locale.ROOT)))
        assertFalse(FinalTcpRecheck.isDigest(proof.drop(1)))
        assertFalse(FinalTcpRecheck.isDigest("x".repeat(64)))
        assertEquals("", FinalTcpRecheck.reserveProof(emptyList()))
        assertEquals("", FinalTcpRecheck.reserveProof(listOf(check, check)))
        for (other in listOf(check.copy(type = "tcp"), check.copy(required = false),
                check.copy(port = 443), check.copy(expected = "204"), check.copy(target = "http://probe.example.org/"),
                check.copy(target = "https://user@probe.example.org/"), check.copy(target = "https://probe.example.org:8080/"),
                check.copy(target = "https://probe.example.org/?q=1"), check.copy(target = "https://probe.example.org/#f"),
                check.copy(target = "bad url"))) {
            assertEquals("", FinalTcpRecheck.reserveProof(listOf(other)))
        }
    }

    @Test fun onlyAFreshSuccessfulRequiredResponseCanArmEarlyStreams() {
        assertTrue(FinalTcpRecheck.freshResponse(5_000, 7_000))
        assertFalse(FinalTcpRecheck.freshResponse(5_000, 7_001))
        assertFalse(FinalTcpRecheck.freshResponse(5_000, 4_999))
        assertFalse(FinalTcpRecheck.freshResponse(-1, 0))
        val gate = gate()
        val current = checkNotNull(gate.owner())
        val ok = CheckObservation(Outcome.PASS, stage = Stage.RESPONSE)
        val proof = "b".repeat(64)
        assertNull(gate.arm(null, null, batch(ok), proof))
        assertNull(gate.arm(current, null, batch(ok), proof))
        assertNull(gate.arm(current, current, batch(ok), ""))
        assertNull(gate.arm(current, current, batch(ok), "g".repeat(64)))
        assertNull(gate.arm(current, current.copy(transport = PhysicalTransport.CELLULAR), batch(ok), proof))
        assertNull(gate.arm(current, current, Batch(listOf(Outcome.PASS)), proof))
        for (row in listOf(eof, timeout, ok.copy(stage = Stage.CONNECT), CheckObservation(Outcome.CANCELLED))) {
            assertNull(gate.arm(current, current, batch(row), proof))
        }
        assertNull(gate.arm(current, current, batch(ok, ok), proof))
        val multiple = gate.owner(count = 2)
        assertNull(gate.arm(multiple, multiple, batch(ok), proof))
        assertEquals(native, gate.arm(current, current, batch(ok), proof))
        gate.resetSeries()
        assertNull(gate.arm(current, current, batch(ok), proof))
        assertNull(gate.admit(current, current, 3, batch(eof), 4))
        assertEquals(native, gate.admit(current, current, 5, batch(eof), 6))
    }

    @Test fun earlyStreamAuthorityExpiresWithTheAppliedNetwork() {
        val gate = gate()
        val old = checkNotNull(gate.owner())
        val ok = batch(CheckObservation(Outcome.PASS, stage = Stage.RESPONSE))
        val proof = "c".repeat(64)
        gate.pathChanged()
        assertNull(gate.arm(old, old, ok, proof))
        gate.pathApplied(native)
        assertEquals(native, gate.arm(old, old, ok, proof))
        gate.pathApplied(native)
        assertNull(gate.arm(old, old, ok, proof))
        val next = NetworkApplyTiming.Owner("engine", 1, 5)
        gate.pathApplied(next)
        assertNull(gate.arm(old, old, ok, proof))
        val fresh = checkNotNull(gate.owner())
        assertEquals(next, gate.arm(fresh, fresh, ok, proof))
    }

    @Test fun pairedTlsEofCanOnlyRequestOneFreshVerifiedReserve() {
        val pair = eof.copy(handshakeRetried = true, repeatedTlsEof = true)
        val proof = FinalTcpRecheck.reserveProof(listOf(
            io.syn443.policy.Check("internet", "https_204", "https://probe.example.org/")))
        val gate = gate()
        val owner = checkNotNull(gate.owner())
        for (digest in listOf("", "0", "z".repeat(64))) {
            assertNull(this.gate().admit(owner, owner, 1, batch(pair), 2, digest))
        }
        for (row in listOf(eof, eof.copy(handshakeRetried = true), timeout,
                CheckObservation(Outcome.FAIL, Failure.TLS, Stage.TLS, tlsDetail = TlsFailureDetail.TRUST))) {
            assertNull(this.gate().admit(owner, owner, 1, batch(row), 2, proof))
        }
        val many = checkNotNull(gate.owner(count = 2))
        assertNull(this.gate().admit(many, many, 1, batch(pair, pair), 2, proof))
        assertNull(this.gate().admit(owner, null, 1, batch(pair), 2, proof))
        assertNull(this.gate().admit(owner, owner, 1, batch(pair), 5_002, proof))
        assertNull(this.gate().admit(owner, owner.copy(scope = scope.copy(network = 6)), 1, batch(pair), 2, proof))
        assertEquals(native, gate.admit(owner, owner, 1, batch(pair), 5_001, proof))
        assertNull(gate.admit(owner, owner, 40_000, batch(pair), 40_001, proof))
        val next = native.copy(epoch = 6)
        gate.pathApplied(next)
        val active = checkNotNull(gate.owner(route = scope.copy(network = 6)))
        assertNull(gate.admit(active, active, 6_000, batch(pair), 6_001, proof))
        assertEquals(next, gate.admit(active, active, 35_000, batch(pair), 35_001, proof))
    }

    @Test fun twoDistinctCurrentFailuresRequestOnlyTheAppliedPath() {
        val socket = CheckObservation(Outcome.FAIL, Failure.TRANSPORT, Stage.TLS,
            tlsDetail = TlsFailureDetail.TRANSPORT, transientTlsTransport = true)
        for (row in listOf(eof, socket, timeout, timeout.copy(stage = Stage.TLS), timeout.copy(stage = Stage.RESPONSE))) {
            val gate = gate()
            val owner = checkNotNull(gate.owner())
            assertNull(gate.admit(owner, owner, 5_000, batch(eof), 6_000))
            assertNull(gate.admit(owner, owner, 5_000, batch(eof), 6_001))
            assertNull(gate.admit(owner, owner, 4_000, batch(eof), 6_002))
            assertNull(gate.admit(owner, owner, 5_000, batch(eof), 6_003))
            // The Android epoch advanced on validation, the host still owns the original ACK.
            assertEquals(native, gate.admit(owner, owner, 10_000, batch(row), 13_000))
            assertNull(gate.admit(owner, owner, 50_000, batch(row), 51_000))
            assertNull(gate.admit(owner, owner, 60_000, batch(row), 61_000))
        }
    }

    @Test fun successMixedIncompleteOrUnsafeResultsBreakTheSeries() {
        val pass = CheckObservation(Outcome.PASS)
        val bad = listOf(pass, CheckObservation(Outcome.CANCELLED), CheckObservation(Outcome.DEADLINE),
            CheckObservation(Outcome.UNAVAILABLE), CheckObservation(Outcome.FAIL, Failure.DNS, Stage.RESOLVE),
            CheckObservation(Outcome.FAIL, Failure.TLS, Stage.TLS, tlsDetail = TlsFailureDetail.TRUST),
            CheckObservation(Outcome.FAIL, Failure.TLS, Stage.TLS, tlsDetail = TlsFailureDetail.CERTIFICATE),
            CheckObservation(Outcome.FAIL, Failure.TRANSPORT, Stage.TLS, tlsDetail = TlsFailureDetail.TRANSPORT),
            CheckObservation(Outcome.FAIL, Failure.EOF, Stage.RESPONSE),
            CheckObservation(Outcome.FAIL, stage = Stage.RESPONSE), timeout.copy(stage = Stage.REQUEST),
            timeout.copy(stage = Stage.RESOLVE), timeout.copy(stage = Stage.QUEUED))
        val rejected = bad.flatMap { listOf(batch(it, eof), batch(eof, it)) } +
            listOf(batch(pass, pass), batch(eof), batch(eof, timeout), batch(timeout, eof),
                batch(timeout, timeout.copy(stage = Stage.TLS)), Batch(listOf(Outcome.FAIL, Outcome.FAIL)))
        for (invalid in rejected) {
            val gate = gate()
            val owner = checkNotNull(gate.owner(count = 2))
            assertNull(gate.admit(owner, owner, 1, batch(eof, eof), 2))
            assertNull(gate.admit(owner, owner, 3, invalid, 4))
            assertNull(gate.admit(owner, owner, 5, batch(timeout, timeout), 6))
            assertEquals(native, gate.admit(owner, owner, 7, batch(timeout, timeout), 8))
        }
    }

    @Test fun activationDebugCaptiveAndUnownedChecksAreIneligible() {
        assertNull(FinalTcpRecheck().owner())
        val gate = gate()
        assertNull(gate.owner(debug = true))
        assertNull(gate.owner(activating = true))
        assertNull(gate.owner(path = wifi.copy(validated = false)))
        assertNull(gate.owner(path = wifi.copy(captive = true)))
        assertNull(gate.owner(path = wifi.copy(transport = PhysicalTransport.OTHER)))
        assertNotNull(gate.owner(path = wifi.copy(transport = PhysicalTransport.CELLULAR, validated = false)))
        assertNull(gate.owner(state = policy.copy(ticket = null)))
        assertNull(gate.owner(state = policy.copy(enrolled = false)))
        assertNull(gate.owner(state = policy.copy(journal = policy.journal.copy(active = null))))
        assertNull(gate.owner(state = policy.copy(ticket = ticket.copy(activation = 3))))
        assertNull(gate.owner(state = policy.copy(journal = policy.journal.copy(phase = "applying"))))
        assertNull(gate.owner(state = policy.copy(journal = policy.journal.copy(candidate = "candidate"))))
        assertNull(gate.owner(route = scope.copy(engine = "foreign")))
        assertNull(gate.owner(route = scope.copy(intent = 7)))
        assertNull(gate.owner(route = scope.copy(network = 3)))
        assertNull(gate.owner(count = 0))
    }

    @Test fun ownerChangesAndLateResultsCannotJoinTwoFailures() {
        val original = checkNotNull(gate().owner())
        for (other in listOf(original.copy(scope = scope.copy(activation = 3)),
                original.copy(scope = scope.copy(config = "b".repeat(64))),
                original.copy(scope = scope.copy(network = 6)),
                original.copy(assignment = ticket.copy(reauthRevision = 2)),
                original.copy(assignment = ticket.copy(receipt = "renewed")),
                original.copy(transport = PhysicalTransport.CELLULAR))) {
            val gate = gate()
            assertNull(gate.admit(original, original, 1, batch(eof), 2))
            assertNull(gate.admit(other, other, 3, batch(timeout), 4))
            assertNull(gate.admit(other, original, 5, batch(timeout), 6))
            assertNull(gate.admit(other, other, 7, batch(timeout), 8))
            assertEquals(native, gate.admit(other, other, 9, batch(eof), 10))
        }
    }

    @Test fun capabilityChangesAndRetirementCannotRenewDispatchBudget() {
        val gate = gate()
        val first = checkNotNull(gate.owner())
        assertNull(gate.admit(first, first, 1, batch(eof), 2))
        gate.resetSeries()
        assertNull(gate.admit(first, first, 5_000, batch(eof), 6_000))
        assertEquals(native, gate.admit(first, first, 10_000, batch(timeout), 11_000))
        gate.pathChanged()
        assertNull(gate.owner())
        assertNull(gate.admit(first, first, 15_000, batch(eof), 16_000))
        val next = native.copy(epoch = 6, session = "next", generation = 2)
        gate.pathApplied(next)
        val second = checkNotNull(gate.owner(route = scope.copy(network = 6, engine = "next", intent = 2)))
        assertNull(gate.admit(second, second, 20_000, batch(timeout), 21_000))
        assertNull(gate.admit(second, second, 30_000, batch(timeout), 40_999))
        assertEquals(next, gate.admit(second, second, 41_000, batch(timeout), 41_000))
        gate.resetSeries()
        val advanced = second.copy(scope = second.scope.copy(network = 7))
        assertNull(gate.admit(advanced, advanced, 80_000, batch(timeout), 81_000))
        assertNull(gate.admit(advanced, advanced, 90_000, batch(timeout), 91_000))
    }
}
