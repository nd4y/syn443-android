package io.syn443.android

import io.syn443.android.vpn.LateWifiValidation
import io.syn443.android.vpn.NetworkApplyTiming
import io.syn443.health.Batch
import io.syn443.health.CheckObservation
import io.syn443.health.Failure
import io.syn443.health.Outcome
import io.syn443.health.Stage
import io.syn443.recovery.PhysicalCandidate
import io.syn443.recovery.PhysicalProbeContext
import io.syn443.recovery.PhysicalTransport
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LateWifiValidationTest {
    private val wifi = PhysicalProbeContext(PhysicalCandidate(1, PhysicalTransport.WIFI,
        validated = false, captive = false, metered = false), "first")
    private val ready = wifi.copy(network = wifi.network.copy(validated = true))
    private val owner = NetworkApplyTiming.Owner("engine", 2, 7)
    private val activation = 3L
    private val timeout = CheckObservation(Outcome.FAIL, Failure.TIMEOUT, Stage.CONNECT)
    private fun batch(vararg rows: CheckObservation) = Batch(rows.map { it.outcome }, rows.toList())

    private fun armed() = LateWifiValidation().apply {
        pathChanged(wifi, 0)
        observed(owner, activation, batch(timeout), 1_000)
    }

    private fun LateWifiValidation.validateAt(
        now: Long, next: NetworkApplyTiming.Owner? = owner, active: Long = activation,
    ) = validated(wifi, ready, next, active, now)

    @Test fun validatesOnlyDelayedRecentSingleTimeout() {
        assertFalse(armed().validateAt(14_999))
        assertTrue(armed().validateAt(15_000))
        assertTrue(armed().validateAt(46_000))
        assertFalse(armed().validateAt(46_001))
        val gate = LateWifiValidation()
        gate.pathChanged(wifi, 0)
        assertFalse(gate.validateAt(15_000))
        gate.pathChanged(wifi, 16_000)
        gate.observed(owner, activation, batch(timeout.copy(stage = Stage.RESOLVE)), 17_000)
        assertTrue(gate.validateAt(31_000))

        val pass = CheckObservation(Outcome.PASS, stage = Stage.RESPONSE)
        val invalid = listOf(
            Batch(emptyList()), Batch(listOf(Outcome.FAIL)), batch(pass), batch(timeout, pass),
            batch(timeout, timeout), batch(CheckObservation(Outcome.FAIL)),
            batch(timeout.copy(failure = Failure.DNS, stage = Stage.RESOLVE)),
            batch(timeout.copy(failure = Failure.TRANSPORT)),
        ) + Stage.entries.filterNot { it == Stage.RESOLVE || it == Stage.CONNECT }
            .map { batch(timeout.copy(stage = it)) } +
            listOf(Outcome.CANCELLED, Outcome.UNAVAILABLE, Outcome.DEADLINE).map { batch(CheckObservation(it)) }
        for (other in invalid) {
            // Neither a later timeout nor a timeout preceding the invalid result can authorize a wake.
            val blocked = armed()
            blocked.observed(owner, activation, other, 2_000)
            blocked.observed(owner, activation, batch(timeout), 3_000)
            assertFalse(blocked.validateAt(15_000))
        }
    }

    @Test fun rejectsChangedPathOrAuthority() {
        val otherPaths = listOf(
            null, wifi.copy(linkSignature = "other"), wifi.copy(linkSignature = " "),
            wifi.copy(network = wifi.network.copy(handle = 2)), wifi.copy(network = wifi.network.copy(handle = 0)),
            wifi.copy(network = wifi.network.copy(transport = PhysicalTransport.CELLULAR)),
            wifi.copy(network = wifi.network.copy(transport = PhysicalTransport.OTHER)),
            wifi.copy(network = wifi.network.copy(captive = true)),
        )
        for (path in otherPaths) {
            val changed = armed()
            changed.pathChanged(path, 2_000)
            assertFalse(changed.validateAt(20_000))
            assertFalse(armed().validated(path, ready, owner, activation, 15_000))
            val validatedPath = path?.let { it.copy(network = it.network.copy(validated = true)) }
            assertFalse(armed().validated(wifi, validatedPath, owner, activation, 15_000))
        }
        val initiallyReady = LateWifiValidation()
        initiallyReady.pathChanged(ready, 0)
        initiallyReady.observed(owner, activation, batch(timeout), 1_000)
        assertFalse(initiallyReady.validateAt(20_000))
        for (changed in listOf(owner.copy(session = "new"), owner.copy(generation = 3), owner.copy(epoch = 6))) {
            assertFalse(armed().validateAt(15_000, changed))
            val gate = armed()
            gate.observed(changed, activation, batch(timeout), 2_000)
            assertFalse(gate.validateAt(15_000))
        }
        assertFalse(armed().validateAt(15_000, active = 4))
        val replaced = armed()
        replaced.observed(owner, 4, batch(timeout), 2_000)
        assertFalse(replaced.validateAt(15_000))
    }

    @Test fun consumesFirstValidationDespiteFlapping() {
        val metrics = wifi.copy(network = wifi.network.copy(metered = true))
        val gate = armed()
        assertFalse(gate.validated(wifi, metrics, null, activation, 2_000))
        assertFalse(gate.validated(metrics, wifi, owner.copy(epoch = 8), activation, 4_000))
        gate.observed(owner.copy(epoch = 9), activation, batch(timeout.copy(stage = Stage.RESOLVE)), 49_999)
        assertTrue(gate.validateAt(50_000, owner.copy(epoch = 10)))
        assertFalse(gate.validated(ready, wifi, owner, activation, 51_000))
        gate.observed(owner, activation, batch(timeout), 80_000)
        assertFalse(gate.validateAt(81_000))

        val lost = armed()
        assertFalse(lost.validateAt(15_000, null))
        assertFalse(lost.validateAt(16_000))
        val premature = armed()
        assertFalse(premature.validateAt(14_999))
        assertFalse(premature.validateAt(15_000))
        val regressed = armed()
        assertFalse(regressed.validated(wifi, metrics, owner.copy(epoch = 8), activation, 2_000))
        assertFalse(regressed.validated(metrics, ready, owner, activation, 15_000))
    }

    @Test fun cooldownSurvivesPathChanges() {
        val second = wifi.copy(network = wifi.network.copy(handle = 2))
        val validated = second.copy(network = second.network.copy(validated = true))
        for (at in listOf(44_999L, 45_000L)) {
            val gate = armed()
            assertTrue(gate.validateAt(15_000))
            gate.pathChanged(null, 16_000)
            gate.pathChanged(second, 17_000)
            val next = owner.copy(session = "next", generation = 3, epoch = 10)
            gate.observed(next, 4, batch(timeout), 20_000)
            val result = gate.validated(second, validated, next, 4, at)
            if (at == 45_000L) assertTrue(result) else assertFalse(result)
            assertFalse(gate.validated(second, validated, next, 4, 50_000))
        }
    }

    @Test fun rejectsClockAndOwnerBoundaries() {
        for (now in listOf(-1L, 999L, Long.MAX_VALUE)) {
            val gate = armed()
            gate.observed(owner, activation, batch(timeout), now)
            assertFalse(gate.validateAt(20_000))
            assertFalse(armed().validateAt(now))
        }
        val rollback = armed()
        rollback.pathChanged(wifi, 500)
        rollback.observed(owner, activation, batch(timeout), 1_500)
        assertFalse(rollback.validateAt(20_000))
        for (bad in listOf(owner.copy(session = " "), owner.copy(generation = 0),
            owner.copy(generation = Long.MAX_VALUE), owner.copy(epoch = 0), owner.copy(epoch = Long.MAX_VALUE))) {
            val gate = LateWifiValidation()
            gate.pathChanged(wifi, 0)
            gate.observed(bad, activation, batch(timeout), 1_000)
            assertFalse(gate.validateAt(15_000, bad))
        }
        for (bad in listOf(-1L, Long.MAX_VALUE)) {
            val gate = LateWifiValidation()
            gate.pathChanged(wifi, 0)
            gate.observed(owner, bad, batch(timeout), 1_000)
            assertFalse(gate.validateAt(15_000, active = bad))
        }
    }
}
