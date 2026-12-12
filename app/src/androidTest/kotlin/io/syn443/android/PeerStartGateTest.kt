package io.syn443.android

import io.syn443.android.vpn.AdaptiveStartAdmission
import io.syn443.android.vpn.ImmediateAdaptiveStartAdmission
import io.syn443.android.vpn.PeerStartGate
import io.syn443.android.vpn.OverlaySnapshot
import org.json.JSONObject
import io.syn443.decision.AdaptiveProbeBudget
import org.junit.Assert.*
import org.junit.Test

class PeerStartGateTest {
    private class Fixture {
        val budget = AdaptiveProbeBudget()
        var now = 500L
        var current = true
        var ready = true
        var accepts = true
        var post = true
        val queue = ArrayDeque<Runnable>()
        val receipts = ArrayDeque<() -> Unit>()
        val sends = mutableListOf<Long>()
        private val original = ImmediateAdaptiveStartAdmission(budget)
        val admission = object : AdaptiveStartAdmission by original {
            override fun request(nowMs: Long, routine: Boolean,
                                 callback: (AdaptiveStartAdmission.Result) -> Unit): Boolean {
                assertTrue(routine)
                if (!accepts) return false
                return original.request(nowMs, routine) {
                    receipts.addLast { callback(it.copy(latestStartMs = nowMs + 1_000)) }
                }
            }
        }
        val gate = PeerStartGate(admission, { now }, { if (post) queue.addLast(it); post })
        fun request(start: Long = now) = gate.request(start, { current }, { ready }) { sends.add(it) }
        fun dispatch() = queue.removeFirst().run()
        fun deliver() = receipts.removeFirst().invoke()
    }

    @Test fun acceptsOnlyTheDisplayedOwnerOrCurrentShellSnapshot() {
        assertTrue(PeerStartGate.acceptsOwner("4:0", false, 4, 0))
        assertTrue(PeerStartGate.acceptsOwner(null, true, 4, 0))
        assertFalse(PeerStartGate.acceptsOwner(null, false, 4, 0))
        for (arg in listOf("", "04:0", "4:00", "+4:0", "4:1", "3:0", "4:0:0", "4:0\n")) {
            assertFalse(PeerStartGate.acceptsOwner(arg, false, 4, 0))
            assertFalse(PeerStartGate.acceptsOwner(arg, true, 4, 0))
        }
        assertFalse(PeerStartGate.acceptsOwner(null, true, -1, 0))
        assertFalse(PeerStartGate.acceptsOwner(null, true, 0, -1))
        assertTrue(PeerStartGate.liveLease(0, 10))
        assertTrue(PeerStartGate.liveLease(11, 10))
        assertFalse(PeerStartGate.liveLease(10, 10))
        assertFalse(PeerStartGate.liveLease(-1, 10))
        assertFalse(PeerStartGate.liveLease(10, -1))
    }

    @Test fun handlerBacklogCannotGrowAndFailedDispatchReleasesItsSlot() {
        val f = Fixture()
        assertTrue(f.request())
        repeat(100) {
            f.now += PeerStartGate.WINDOW_MS
            f.gate.invalidate()
            assertFalse(f.request())
        }
        assertEquals(1, f.queue.size)
        f.dispatch()
        assertTrue(f.receipts.isEmpty())
        assertTrue(f.gate.request(f.now, { true }, { true }) { throw IllegalStateException() })
        f.dispatch()
        f.deliver()
        assertFalse(f.gate.claim(f.now + 1_000L))
        assertTrue(f.request())
        f.dispatch()
        assertTrue(f.receipts.isEmpty())
        assertTrue(f.budget.checkpoint().entries.single().routine)
    }

    @Test fun peerSnapshotMustBeActiveForThisNetworkAndHaveNoRunningDiagnostic() {
        val report = JSONObject().put("active", true)
        val peers = JSONObject().put("active", true)
        fun allowed(): Boolean {
            OverlaySnapshot.update(report.toString(), 3, 5)
            return OverlaySnapshot.acceptsPeerStart(3, 5)
        }
        try {
            assertFalse(allowed())
            report.put("peer_state", peers)
            assertTrue(allowed())
            assertFalse(OverlaySnapshot.acceptsPeerStart(2, 5))
            assertFalse(OverlaySnapshot.acceptsPeerStart(3, 4))
            peers.put("connection_unknown", true)
            assertFalse(allowed())
            peers.put("connection_unknown", false)
            val job = JSONObject().put("state", "preparing")
            report.put("diagnostics", job)
            assertFalse(allowed())
            job.put("state", "running")
            assertFalse(allowed())
            job.put("state", "completed")
            assertTrue(allowed())
            report.put("active", false)
            assertFalse(allowed())
        } finally {
            OverlaySnapshot.clear()
        }
        assertFalse(OverlaySnapshot.acceptsPeerStart(3, 5))
    }

    @Test fun rechecksPendingOwnerAtHandlerReceiptAndHostClaim() {
        for (boundary in 0..2) {
            val f = Fixture()
            assertTrue(f.request())
            assertFalse(f.request())
            if (boundary == 0) f.current = false
            f.dispatch()
            if (boundary == 0) {
                assertTrue(f.receipts.isEmpty())
                assertTrue(f.budget.checkpoint().entries.isEmpty())
                continue
            }
            if (boundary == 1) f.current = false
            f.deliver()
            if (boundary == 1) {
                assertTrue(f.sends.isEmpty())
            } else {
                f.current = false
                assertFalse(f.gate.claim(f.sends.single()))
                f.current = true
                assertFalse(f.gate.claim(f.sends.single()))
            }
            assertTrue(f.budget.checkpoint().entries.single().routine)
        }
    }

    @Test fun requiredWorkCancelsQueuedStartWithoutRestoringItsCharge() {
        val f = Fixture()
        assertTrue(f.request())
        f.ready = false
        f.dispatch()
        assertTrue(f.receipts.isEmpty())
        f.ready = true
        assertTrue(f.request())
        f.dispatch()
        f.ready = false
        f.deliver()
        assertTrue(f.sends.isEmpty())
        assertTrue(f.budget.checkpoint().entries.single().routine)
        f.now += 5_000L
        f.ready = true
        assertTrue(f.request())
        f.dispatch()
        f.gate.invalidate()
        f.deliver()
        assertTrue(f.sends.isEmpty())
        assertEquals(2, f.budget.checkpoint().entries.size)
    }

    @Test fun hostCanClaimOnlyOneTimelyGrantAndLateWorkCannotDisplaceItsSuccessor() {
        val f = Fixture()
        f.post = false
        assertFalse(f.request())
        f.post = true
        f.accepts = false
        assertTrue(f.request())
        f.dispatch()
        f.accepts = true
        assertTrue(f.request())
        f.dispatch()
        assertFalse(f.request())
        f.now += 5_000L
        assertTrue(f.request())
        f.dispatch()
        val late = f.receipts.removeFirst()
        f.deliver()
        late()
        assertEquals(1, f.sends.size)
        val deadline = f.sends.single()
        assertFalse(f.gate.claim(deadline - 1))
        f.now = deadline
        assertTrue(f.gate.claim(deadline))
        assertFalse(f.gate.claim(deadline))
        f.now += 5_000L
        assertTrue(f.request())
        f.dispatch()
        f.deliver()
        f.now = f.sends.last() + 1
        assertFalse(f.gate.claim(f.sends.last()))
    }

    @Test fun startHasAnAbsoluteTwoSecondLimitAndCannotSpendRecoveryCapacity() {
        val f = Fixture()
        assertFalse(f.request(-1))
        assertFalse(f.request(f.now + 1))
        f.now = 5_000L
        assertFalse(f.request(3_000L))
        assertTrue(f.request(3_001L))
        f.dispatch()
        f.deliver()
        assertEquals(f.now, f.sends.single())
        f.now++
        assertFalse(f.gate.claim(f.sends.single()))
        val full = Fixture()
        repeat(6) {
            assertTrue(full.budget.start(full.now, true))
            full.now += 5_000L
        }
        assertTrue(full.request())
        full.dispatch()
        assertTrue(full.receipts.isEmpty())
        assertTrue(full.sends.isEmpty())
        assertTrue(full.budget.canStart(full.now, false))
    }
}
