package io.syn443.android

import io.syn443.android.vpn.LocalTrialHealth
import io.syn443.android.vpn.LocalTrialRuntime
import io.syn443.android.vpn.LocalTrialRuntimePin
import io.syn443.android.vpn.NetworkApplyTiming
import io.syn443.health.Batch
import io.syn443.health.CheckObservation
import io.syn443.health.Outcome
import io.syn443.health.Stage
import io.syn443.host.HostFence
import io.syn443.host.NativeDispatchOwner
import io.syn443.identity.Identity
import io.syn443.identity.IdentityOperation
import io.syn443.policy.Policy
import io.syn443.recovery.Checkpoint
import org.junit.Assert.*
import org.junit.Test
import java.lang.reflect.Modifier
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

/** Independent controller captures against a signed synthetic static assignment. */
class LocalTrialRuntimePinTest {
    private class Fixture(val account: AssignedPolicyContinuityFixture) {
        private val native = NativeDispatchOwner()
        private val fence = HostFence("a".repeat(32))
        private val host = checkNotNull(fence.reserveStart(1).snapshot.token)
        val owner = checkNotNull(native.reserve(0, 0))
        var reads = 0

        init {
            check(native.bind(owner, host) && native.dispatch(owner, host, 0, 0, 0))
            check(fence.started(host, 2).snapshot.phase == HostFence.Phase.RUNNING && native.ready(owner, host))
        }

        fun running(epoch: Long = 4, attached: () -> Boolean = { true }): LocalTrialRuntime {
            val applied = NetworkApplyTiming.Owner("synthetic-session", owner.generation, epoch)
            val health = LocalTrialHealth()
            val pass = Batch(listOf(Outcome.PASS), listOf(CheckObservation(Outcome.PASS, stage = Stage.RESPONSE)))
            val observation = checkNotNull(health.begin(owner, applied, account.runtime.ticket(account.login), 1))
            health.complete(observation, pass, false, true, 10, 20, 20)
            val lease = checkNotNull(account.runtime.read(account.login).permit).deadlineElapsed
            return checkNotNull(LocalTrialRuntime.capture(
                owner, applied, account.policy.contentHash, lease, health, account.runtime,
                login = { reads++; account.login },
                checkpoint = { reads++; Checkpoint(true, owner.generation) },
                elapsed = { account.elapsed }, wall = { 200L },
                current = { attached() && native.running(owner, host) && fence.snapshot().phase == HostFence.Phase.RUNNING },
                confirmPath = { reads++; true },
            ))
        }

        fun pin(running: LocalTrialRuntime) = checkNotNull(LocalTrialRuntimePin.capture(running, account.elapsed))
    }

    private fun fixture(block: (Fixture) -> Unit) {
        AssignedPolicyContinuityFixture(ManagedAdaptiveRoutesFairnessTest().config(choices = 3)).use { account ->
            val raw = """{"outbounds":[{"type":"http","tag":"entry","server":"192.0.2.1","server_port":443}],"route":{"final":"entry"}}"""
            account.renew(2_000) {
                it.copy(securityEpoch = 1, revocationFloor = 1, algorithmRevision = Policy.BASELINE_ALGORITHM,
                    requiredCapabilities = IdentityOperation.requiredCapabilities + "route.health.v1",
                    engineConfigB64 = Identity.encode(raw.toByteArray()), contentHash = Policy.hash(raw))
            }
            block(Fixture(account))
        }
    }

    @Test fun runtimePinMatchesAppliedEpochWithoutStorageReads() = fixture { f ->
        var attached = true
        val first = f.running { attached }
        val fresh = f.running()
        val before = f.reads
        val pin = f.pin(first)
        assertSame(f.owner, pin.owner)
        assertEquals(0L, pin.generation)
        assertEquals(0L, pin.owner.reservedEpoch)
        assertEquals(4L, pin.networkEpoch)
        assertEquals(first.activation, pin.activation)
        assertEquals(first.boot, pin.boot)
        assertEquals(first.baselineHash, pin.baselineHash)
        assertEquals(first.requiredCount, pin.requiredCount)
        assertEquals(first.leaseDeadlineMs, pin.leaseDeadlineMs)
        assertEquals(f.account.elapsed, pin.sampledMs)
        assertEquals("LocalTrialRuntimePin([redacted])", pin.toString())
        assertEquals(
            listOf(NativeDispatchOwner.DispatchReceipt::class.java.name, AtomicLong::class.java.name, String::class.java.name).sorted(),
            pin.javaClass.declaredFields.filterNot { Modifier.isStatic(it.modifiers) || it.type.isPrimitive }
                .map { it.type.name }.sorted(),
        )
        attached = false
        assertFalse(first.current())
        assertTrue(pin.matches(fresh, pin.sampledMs))
        assertTrue(pin.matches(fresh, pin.sampledMs + 1))
        assertEquals(before, f.reads)
        val initial = f.running(epoch = 0)
        val zero = checkNotNull(LocalTrialRuntimePin.capture(initial, 0))
        assertTrue(zero.matches(initial, 0))
    }

    @Test fun runtimePinRejectsReplacedOwnerEpochOrLeasePermanently() = fixture { f ->
        val original = f.running()
        val replacement = Fixture(f.account).running()
        assertNotSame(original.owner, replacement.owner)
        assertEquals(original.generation, replacement.generation)
        assertEquals(original.networkEpoch, replacement.networkEpoch)
        for (different in listOf(replacement, f.running(epoch = 5))) {
            val pin = f.pin(original)
            assertTrue(different.current())
            assertFalse(pin.matches(different, f.account.elapsed))
            assertTrue(original.current())
            assertFalse(pin.matches(original, f.account.elapsed))
            assertFalse(pin.live(f.account.elapsed))
        }

        val pin = f.pin(original)
        f.account.renew(3_000)
        val renewed = f.running()
        assertSame(pin.owner, renewed.owner)
        assertEquals(pin.networkEpoch, renewed.networkEpoch)
        assertEquals(pin.activation, renewed.activation)
        assertEquals(pin.baselineHash, renewed.baselineHash)
        assertEquals(pin.boot, renewed.boot)
        assertEquals(pin.requiredCount, renewed.requiredCount)
        assertTrue(renewed.leaseDeadlineMs > pin.leaseDeadlineMs)
        assertTrue(renewed.current())
        assertFalse(pin.matches(renewed, f.account.elapsed))
        assertFalse(pin.live(f.account.elapsed))
        val renewedPin = f.pin(renewed)
        assertTrue(renewedPin.matches(renewed, f.account.elapsed))

        // Keep the lease and route identical but require a new activation.
        f.account.renew(f.account.elapsed) { it.copy(activation = it.activation.copy(timeoutSeconds = 31)) }
        val reactivated = f.running()
        assertSame(renewedPin.owner, reactivated.owner)
        assertEquals(renewedPin.leaseDeadlineMs, reactivated.leaseDeadlineMs)
        assertEquals(renewedPin.baselineHash, reactivated.baselineHash)
        assertEquals(renewedPin.requiredCount, reactivated.requiredCount)
        assertNotEquals(renewedPin.activation, reactivated.activation)
        assertFalse(renewedPin.matches(reactivated, f.account.elapsed))
        assertFalse(renewedPin.live(f.account.elapsed))
    }

    @Test fun runtimePinChecksBothSidesOfEveryLiveSnapshot() = fixture { f ->
        val original = f.running()
        val at = f.account.elapsed
        for (failure in 1..2) {
            var calls = 0
            var armed = false
            val unavailable = f.running { !armed || ++calls != failure }
            armed = true
            assertNull(LocalTrialRuntimePin.capture(unavailable, at))
            assertEquals(failure, calls)

            val pin = f.pin(original)
            calls = 0
            armed = false
            val later = f.running { !armed || ++calls != failure }
            armed = true
            assertFalse(pin.matches(later, at))
            assertEquals(failure, calls)
            assertFalse(pin.live(at))
            assertFalse(pin.matches(original, at))
        }
    }

    @Test fun runtimePinRetiresOnRollbackExpiryAndConcurrentClose() = fixture { f ->
        val running = f.running()
        val at = f.account.elapsed
        val deadline = running.leaseDeadlineMs
        assertNull(LocalTrialRuntimePin.capture(running, -1))
        assertNull(LocalTrialRuntimePin.capture(running, deadline))
        val expired = f.pin(running)
        assertTrue(expired.live(deadline - 1))
        assertFalse(expired.matches(running, deadline))
        assertFalse(expired.live(deadline - 1))
        val rolled = f.pin(running)
        assertTrue(rolled.matches(running, at + 2))
        assertFalse(rolled.live(at + 1))
        assertFalse(rolled.matches(running, at + 3))

        val pin = f.pin(running)
        val reading = CountDownLatch(1)
        val resume = CountDownLatch(1)
        var armed = false
        var checks = 0
        val fresh = f.running {
            if (armed && ++checks == 2) {
                reading.countDown()
                resume.await(10, TimeUnit.SECONDS)
            } else true
        }
        armed = true
        val worker = Executors.newSingleThreadExecutor()
        try {
            val result = worker.submit<Boolean> { pin.matches(fresh, at) }
            assertTrue(reading.await(10, TimeUnit.SECONDS))
            pin.close()
            pin.close()
            resume.countDown()
            assertFalse(result.get(10, TimeUnit.SECONDS))
            assertTrue(fresh.current())
            assertFalse(pin.live(at))
            assertFalse(pin.matches(fresh, at))
        } finally {
            resume.countDown()
            worker.shutdownNow()
            assertTrue(worker.awaitTermination(10, TimeUnit.SECONDS))
        }
    }
}
