package io.syn443.android

import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.vpn.AdaptiveStartAdmission
import io.syn443.android.vpn.AdaptiveStartAdmission.Result as Grant
import io.syn443.android.vpn.LocalTrialJournalException
import io.syn443.android.vpn.LocalTrialJournalFailure
import io.syn443.android.vpn.LocalTrialProbeAdmission
import io.syn443.decision.AdaptiveProbeBudget
import org.junit.Assert.*
import org.junit.Test

class LocalTrialProbeAdmissionTest {
    /** Use the real spacing rules and the durable owner's latest-start charge.
     * Only the clock, callback delivery and storage are synthetic. */
    private class Budget : AdaptiveStartAdmission {
        val ledger = AdaptiveProbeBudget()
        val requests = mutableListOf<Long>()
        val pauses = mutableListOf<Long>()
        val confirmations = mutableListOf<Long>()
        var now = 1_000L
        var focused = true
        var owner = true
        var blocked = false
        var sealedClock = false
        var accept = true
        var allow = true
        var deliver = true
        var confirm: () -> Boolean = { true }
        var sleep: (Long) -> Unit = { now += it }
        var onReply: () -> Unit = {}

        override fun currentTimeMs() = now
        override fun invalidated() = sealedClock || ledger.invalidated()
        override fun routineCadence(groupCount: Int) = ledger.routineCadence(groupCount)

        override fun canStart(nowMs: Long, routine: Boolean): Boolean {
            assertFalse(routine)
            assertEquals(now, nowMs)
            return !blocked && AdaptiveProbeBudget.restore(ledger.checkpoint(), nowMs, true).canStart(nowMs, routine)
        }

        override fun request(nowMs: Long, routine: Boolean, callback: (Grant) -> Unit): Boolean {
            assertFalse(routine)
            assertEquals(now, nowMs)
            requests.add(nowMs)
            if (!accept) return false
            val latest = nowMs + AdaptiveProbeBudget.MAX_HANDOFF_MS
            val charged = allow && ledger.reserve(nowMs, routine, latest)
            if (deliver) callback(Grant(charged, nowMs, latest))
            return true
        }

        fun reserve(deadline: Long = now + 20_000L) = LocalTrialProbeAdmission.reserve(
            this, now, deadline, current = { focused && owner },
            confirmed = { confirmations.add(now); confirm() },
            await = { reply, limit ->
                assertEquals(deadline, limit)
                onReply()
                reply.getNow(null)
            },
            pause = { delay ->
                assertTrue(delay in 1L..100L)
                assertFalse(Thread.holdsLock(this))
                assertFalse(Thread.holdsLock(ledger))
                pauses.add(delay)
                sleep(delay)
            },
        )
    }

    @Test fun threeTrialChecksWaitForSharedSpacingWithoutReplay() {
        val budget = Budget()
        // Offer, immediate explicit consent, and a fast READY from the candidate.
        assertEquals(2_000L, checkNotNull(budget.reserve()))
        assertFalse(budget.canStart(1_000L, false))
        budget.now = 1_200L
        assertEquals(8_000L, checkNotNull(budget.reserve()))
        assertEquals(14_000L, checkNotNull(budget.reserve()))
        assertEquals(listOf(1_000L, 7_000L, 13_000L), budget.requests)
        assertEquals(budget.requests, budget.confirmations)
        assertEquals(11_800L, budget.pauses.sum())
        assertEquals(3, budget.ledger.checkpoint().entries.size)
        budget.now = 18_999L
        assertFalse(budget.canStart(budget.now, false))
        budget.now = 19_000L
        assertTrue(budget.canStart(budget.now, false))
    }

    @Test fun rejectedReservationIsNeverRepeated() {
        for (budget in listOf(
            Budget().apply { accept = false },
            Budget().apply { allow = false },
            Budget().apply { deliver = false },
            Budget().apply { onReply = { now += 1_001L } },
            Budget().apply { onReply = { focused = false } },
        )) {
            assertNull(budget.reserve())
            assertEquals(listOf(1_000L), budget.requests)
            assertTrue(budget.pauses.isEmpty())
            assertEquals(if (budget.accept && budget.allow) 1 else 0, budget.ledger.checkpoint().entries.size)
        }
    }

    @Test fun focusOrOwnerLossStopsBeforeReservation() {
        for (loss in 0..2) {
            val budget = Budget().apply {
                blocked = true
                sleep = {
                    now += it
                    blocked = false
                    when (loss) {
                        0 -> focused = false
                        1 -> owner = false
                        else -> sealedClock = true
                    }
                }
            }
            assertNull(budget.reserve())
            assertEquals(listOf(100L), budget.pauses)
            assertTrue(budget.confirmations.isEmpty())
            assertTrue(budget.requests.isEmpty())
        }
    }

    @Test fun expiredOrReversedClockCannotReserve() {
        val expired = Budget().apply { blocked = true }
        assertNull(expired.reserve(1_250L))
        assertEquals(listOf(100L, 100L, 50L), expired.pauses)
        assertTrue(expired.requests.isEmpty())
        val reversed = Budget().apply {
            blocked = true
            sleep = { now--; blocked = false }
        }
        assertNull(reversed.reserve())
        assertTrue(reversed.requests.isEmpty())
        val late = Budget().apply { confirm = { now = 1_250L; true } }
        assertNull(late.reserve(1_250L))
        assertTrue(late.requests.isEmpty())
        assertEquals(1_249L, checkNotNull(Budget().reserve(1_250L)))
    }

    @Test fun staleAssignmentAfterWaitCannotSpendQuota() {
        val budget = Budget()
        assertNotNull(budget.reserve())
        budget.confirm = { false }
        assertNull(budget.reserve())
        assertEquals(listOf(1_000L, 7_000L), budget.confirmations)
        assertEquals(listOf(1_000L), budget.requests)
        val changed = Budget().apply { confirm = { blocked = true; true } }
        assertNull(changed.reserve())
        assertTrue(changed.requests.isEmpty())
        val fresh = Budget().apply { confirm = { now += 25L; true } }
        assertEquals(2_025L, checkNotNull(fresh.reserve()))
        assertEquals(listOf(1_025L), fresh.requests)
    }

    @Test fun unavailableBudgetAndInterruptedWaitStayBounded() {
        val budget = Budget().apply { blocked = true }
        InstrumentationRegistry.getInstrumentation().runOnMainSync {
            val failure = assertThrows(LocalTrialJournalException::class.java) { budget.reserve() }
            assertEquals(LocalTrialJournalFailure.WRONG_THREAD, failure.reason)
        }
        assertTrue(budget.pauses.isEmpty())
        assertNull(budget.reserve())
        assertEquals(7_000L, budget.pauses.sum())
        assertTrue(budget.requests.isEmpty())
        val frozen = Budget().apply { blocked = true; sleep = {} }
        assertNull(frozen.reserve())
        assertEquals(70, frozen.pauses.size)
        assertTrue(frozen.requests.isEmpty())
        val interrupted = Budget().apply { blocked = true; sleep = { throw InterruptedException() } }
        try {
            assertNull(interrupted.reserve())
            assertTrue(Thread.currentThread().isInterrupted)
            assertTrue(interrupted.requests.isEmpty())
        } finally {
            Thread.interrupted()
        }
    }
}
