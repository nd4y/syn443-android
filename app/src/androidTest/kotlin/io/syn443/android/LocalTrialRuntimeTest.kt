package io.syn443.android

import io.syn443.android.vpn.LocalTrialHealth
import io.syn443.android.vpn.LocalTrialRuntime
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
import io.syn443.recovery.Recovery
import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit

/** Real assignment admission and host state machines. No VPN, network, OS grant or persistent credentials. */
class LocalTrialRuntimeTest {
    private class Fixture(val account: AssignedPolicyContinuityFixture) {
        val native = NativeDispatchOwner()
        val fence = HostFence("a".repeat(32))
        val host = checkNotNull(fence.reserveStart(1).snapshot.token)
        val owner = checkNotNull(native.reserve(7, 3))
        val applied = NetworkApplyTiming.Owner("synthetic-session", 7, 4)
        val health = LocalTrialHealth()
        var cp = Checkpoint(true, 7, heavyWallMs = listOf(100))
        var attached = true
        var liveUnderlay = true
        var reads = 0
        var duringRead: () -> Unit = {}
        val ticket get() = account.runtime.ticket(account.login)
        val lease get() = checkNotNull(account.runtime.read(account.login).permit).deadlineElapsed
        val success = Batch(listOf(Outcome.PASS), listOf(CheckObservation(Outcome.PASS, stage = Stage.RESPONSE)))

        init {
            check(native.bind(owner, host) && native.dispatch(owner, host, 7, 3, 3))
            check(fence.started(host, 2).snapshot.phase == HostFence.Phase.RUNNING && native.ready(owner, host))
        }

        fun passed() {
            val check = checkNotNull(health.begin(owner, applied, ticket, 1))
            health.complete(check, success, false, true, 10, 20, 20)
        }

        fun capture(hash: String = account.policy.contentHash, deadline: Long = lease) = LocalTrialRuntime.capture(
            owner, applied, hash, deadline, health, account.runtime,
            login = { reads++; account.login }, checkpoint = { reads++; cp },
            elapsed = { account.elapsed }, wall = { 200L },
            current = { attached && native.running(owner, host) && fence.snapshot().phase == HostFence.Phase.RUNNING },
            confirmPath = { reads++; duringRead(); liveUnderlay },
        )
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

    @Test fun staticRuntimeChecksLiveOwnersWithoutReadingStorageAtWrite() = fixture { f ->
        assertNull(f.capture())
        f.passed()
        assertNull(f.capture(hash = Policy.hash("wrong")))
        assertNull(f.capture(deadline = f.lease - 1))
        val runtime = checkNotNull(f.capture())
        assertSame(f.owner, runtime.owner)
        assertSame(f.account.state.journal, runtime.journal)
        assertEquals(7L, runtime.generation)
        assertEquals(4L, runtime.networkEpoch)
        assertEquals(f.account.state.journal.activationGeneration, runtime.activation)
        assertEquals(1, runtime.boot)
        assertEquals(f.lease, runtime.leaseDeadlineMs)
        assertEquals(f.account.policy.contentHash, runtime.baselineHash)
        assertEquals(1, runtime.requiredCount)
        assertEquals("LocalTrialRuntime([redacted])", runtime.toString())
        val before = f.reads
        f.passed()
        val atWrite = FutureTask<Boolean> { runtime.current() }
        Thread(atWrite, "synthetic-trial-write").start()
        assertTrue(atWrite.get(5, TimeUnit.SECONDS))
        assertEquals(before, f.reads)
        assertTrue(runtime.confirmed())
        assertTrue(f.reads > before)
    }

    @Test fun onlyCompleteRealHttpsOnTheSamePathCanEstablishHealth() = fixture { f ->
        fun reject(batch: Batch = f.success, synthetic: Boolean = false, samePath: Boolean = true,
                   count: Int = 1, now: Long = 20) {
            val observed = checkNotNull(f.health.begin(f.owner, f.applied, f.ticket, count))
            f.health.complete(observed, batch, synthetic, samePath, 10, 20, now)
            assertNull(f.capture())
        }
        reject(synthetic = true)
        reject(samePath = false)
        reject(count = 2)
        reject(now = 19)
        reject(now = Long.MAX_VALUE)
        reject(Batch(listOf(Outcome.PASS)))
        reject(Batch(listOf(Outcome.PASS), listOf(CheckObservation(Outcome.PASS, stage = Stage.TLS))))
        reject(Batch(listOf(Outcome.FAIL), listOf(CheckObservation(Outcome.FAIL, stage = Stage.RESPONSE))))
        reject(Batch(listOf(Outcome.DEADLINE), listOf(CheckObservation(Outcome.DEADLINE))))
        f.passed()
        val runtime = checkNotNull(f.capture())
        reject(synthetic = true)
        f.passed()
        assertFalse(runtime.current())
        assertNotNull(f.capture())
    }

    @Test fun retiredDispatchOrReplacedAppliedOwnerCannotReviveAFrame() = fixture { f ->
        f.passed()
        val first = checkNotNull(f.capture())
        val late = checkNotNull(f.health.read(f.owner, f.applied))
        val other = f.applied.copy()
        val newer = checkNotNull(f.health.begin(f.owner, other, f.ticket, 1))
        f.health.complete(newer, f.success, false, true, 10, 20, 20)
        f.health.complete(late, f.success, false, true, 10, 20, 20)
        assertNull(f.capture())
        f.passed()
        assertFalse(first.current())
        val second = checkNotNull(f.capture())
        val replacement = checkNotNull(NativeDispatchOwner().reserve(7, 3))
        assertNull(f.health.read(replacement, f.applied))
        assertTrue(f.native.revoke(f.owner))
        assertFalse(second.current())
        assertNull(f.capture())
    }

    @Test fun assignmentRepublishOrPendingActivationRetiresTheExactPermit() = fixture { f ->
        f.passed()
        val first = checkNotNull(f.capture())
        val sameTicket = f.ticket
        f.account.publish()
        assertEquals(sameTicket, f.ticket)
        assertFalse(first.current())
        val next = checkNotNull(f.capture())
        f.account.stage(3_000) { it.copy(activation = it.activation.copy(timeoutSeconds = 31)) }
        assertFalse(next.current())
        f.passed()
        assertNull(f.capture())
        f.account.beginActivation()
        f.passed()
        assertNull(f.capture())
    }

    @Test fun stopBootAndExclusiveLeaseLimitsAreRechecked() = fixture { f ->
        f.passed()
        val old = checkNotNull(f.capture())
        f.account.boot++
        assertFalse(old.confirmed())
        f.account.boot--
        assertFalse(old.current())
        val regressed = checkNotNull(f.capture())
        f.account.elapsed--
        assertFalse(regressed.current())
        f.account.elapsed++
        assertFalse(regressed.current())
        val next = checkNotNull(f.capture())
        f.account.elapsed = next.leaseDeadlineMs - 1
        assertTrue(next.current())
        f.account.elapsed++
        assertFalse(next.current())
        assertNull(f.capture())
        f.account.elapsed = 2_000
        val running = checkNotNull(f.capture())
        f.health.clear()
        assertFalse(running.current())
        f.passed()
        val again = checkNotNull(f.capture())
        f.fence.requestStop(3)
        assertFalse(again.current())
        assertNull(f.capture())
    }

    @Test fun confirmationRechecksRecoveryAndOwnerAfterBlockingReads() = fixture { f ->
        f.passed()
        val good = f.cp
        val running = checkNotNull(f.capture())
        f.cp = Recovery.command(good, false)
        assertFalse(running.confirmed())
        assertNull(f.capture())
        f.cp = good.copy(generation = 8)
        assertNull(f.capture())
        f.cp = good.copy(heavyWallMs = listOf(100, 150))
        assertNull(f.capture())
        f.cp = good.copy(nextWallMs = 201)
        assertNull(f.capture())
        f.cp = good
        f.liveUnderlay = false
        assertNull(f.capture())
        f.liveUnderlay = true
        val interrupted = checkNotNull(f.capture())
        f.duringRead = { f.cp = Recovery.command(good, false) }
        assertFalse(interrupted.confirmed())
        f.cp = good
        f.duringRead = {}
        val prior = f.account.login
        val switched = checkNotNull(f.capture())
        f.duringRead = { f.account.login = prior.copy(sessionGeneration = prior.sessionGeneration + 1) }
        assertFalse(switched.confirmed())
        f.account.login = prior
        f.duringRead = {}
        val current = checkNotNull(f.capture())
        f.duringRead = { f.attached = false }
        assertFalse(current.confirmed())
        f.attached = true
        assertFalse(current.current())
        assertNull(f.capture())
    }
}
