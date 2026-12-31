package io.syn443.android

import android.os.Binder
import android.os.Bundle
import androidx.test.ext.junit.runners.AndroidJUnit4
import io.syn443.android.admin.AdminUiFailure
import io.syn443.android.admin.readTrialProgress
import io.syn443.android.vpn.AdminTrialObservation
import io.syn443.android.vpn.LocalTrialProgress
import io.syn443.android.vpn.LocalTrialProgress.State
import io.syn443.android.vpn.LocalTrialRestoreDispatch
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class LocalTrialProgressTest {
    @Test fun trialStatusCodesAreClosedAndDoNotConferSuccess() {
        fun reply(code: Int) = Bundle().apply {
            putBoolean("ok", true)
            putInt("stage", code)
        }
        assertEquals(7, State.entries.size)
        assertSame(State.CHECKING_BASELINE, readTrialProgress(reply(5)))
        assertEquals("REVIEW_EXPIRED", assertThrows(AdminUiFailure::class.java) {
            readTrialProgress(reply(0))
        }.code)
        assertEquals("UNAVAILABLE", assertThrows(AdminUiFailure::class.java) {
            readTrialProgress(reply(6).apply { putBoolean("more", true) })
        }.code)
        State.entries.forEachIndexed { index, state ->
            assertSame(state, State.decode(index + 1))
            assertEquals(state in setOf(State.RESTORED, State.UNVERIFIED), state.terminal)
        }
        for (code in listOf(Int.MIN_VALUE, -1, 0, 8, 255, Int.MAX_VALUE)) assertNull(State.decode(code))
    }

    @Test fun routeProofAndRestorationHaveDifferentMilestones() {
        val progress = LocalTrialProgress()
        assertSame(State.QUEUED, progress.state)
        assertFalse(progress.advance(State.ROUTE_VERIFIED))
        assertFalse(progress.advance(State.RESTORED))
        assertTrue(progress.advance(State.CHECKING_ROUTE))
        assertTrue(progress.advance(State.ROUTE_VERIFIED))
        assertFalse(progress.advance(State.RESTORED))
        assertFalse(progress.state.terminal)
        assertTrue(progress.advance(State.RESTORING))
        assertFalse(progress.advance(State.ROUTE_VERIFIED))
        assertFalse(progress.advance(State.RESTORED))
        assertTrue(progress.advance(State.CHECKING_BASELINE))
        assertTrue(progress.advance(State.RESTORED))
        State.entries.forEach { assertFalse(progress.advance(it)) }
        assertSame(State.RESTORED, progress.state)
    }

    @Test fun failedCandidateCanReturnWithoutClaimingRouteProof() {
        for (checked in listOf(false, true)) {
            val progress = LocalTrialProgress()
            if (checked) assertTrue(progress.advance(State.CHECKING_ROUTE))
            assertTrue(progress.advance(State.RESTORING))
            assertTrue(progress.advance(State.CHECKING_BASELINE))
            assertFalse(progress.advance(State.CHECKING_ROUTE))
            assertTrue(progress.advance(State.RESTORED))
        }
    }

    @Test fun interruptedBaselineNeverAcceptsLateProofOrSuccess() {
        val path = listOf(State.CHECKING_ROUTE, State.ROUTE_VERIFIED, State.RESTORING, State.CHECKING_BASELINE)
        for (depth in 0..path.size) {
            val progress = LocalTrialProgress()
            path.take(depth).forEach { assertTrue(progress.advance(it)) }
            assertTrue(progress.advance(State.UNVERIFIED))
            State.entries.forEach { assertFalse(progress.advance(it)) }
            assertSame(State.UNVERIFIED, progress.state)
        }
    }

    @Test fun trialReadbackIsPrivateToOneBinderAndGeneration() {
        val visit = AdminTrialObservation()
        val key = Binder()
        val progress = LocalTrialProgress()
        assertTrue(visit.register(key, 3, 10, 200, progress))
        assertNull(visit.read(Binder(), 3, 11))
        assertNull(visit.read(key, 4, 11))
        assertFalse(visit.register(Binder(), 4, 10, 200, LocalTrialProgress()))
        assertSame(State.QUEUED, visit.read(key, 3, 11))
        assertTrue(progress.advance(State.CHECKING_ROUTE))
        assertSame(State.CHECKING_ROUTE, visit.read(key, 3, 12))
        visit.clear()
        assertNull(visit.read(key, 3, 12))
        assertFalse(visit.register(key, 3, 12, 200, progress))
        assertEquals("AdminTrialObservation([redacted])", visit.toString())
    }

    @Test fun staleTimeoutCannotClearASecondTrialVisit() {
        val visit = AdminTrialObservation()
        val first = LocalTrialProgress()
        val second = LocalTrialProgress()
        val key = Binder()
        val next = Binder()
        assertTrue(visit.register(key, 3, 10, 200, first))
        visit.clear(first)
        assertTrue(visit.register(next, 3, 11, 200, second))
        visit.clear(first)
        assertTrue(first.advance(State.UNVERIFIED))
        assertNull(visit.read(key, 3, 12))
        assertSame(State.QUEUED, visit.read(next, 3, 12))
        visit.clear(second)
        assertNull(visit.read(next, 3, 12))
    }

    @Test fun readbackEndsAtExpiryOrReversedClockWithoutExtendingTrial() {
        val visit = AdminTrialObservation()
        val key = Binder()
        val progress = LocalTrialProgress()
        assertFalse(visit.register(key, -1, 10, 20, progress))
        assertFalse(visit.register(key, 3, -1, 20, progress))
        assertFalse(visit.register(key, 3, 20, 20, progress))
        assertFalse(visit.register(key, 3, 0, 240_001, progress))
        assertTrue(visit.register(key, 3, 0, 240_000, progress))
        assertSame(State.QUEUED, visit.read(key, 3, 239_999))
        assertNull(visit.read(key, 3, 240_000))
        assertNull(visit.read(key, 3, 239_999))
        assertTrue(visit.register(key, 4, 10, 20, progress))
        assertSame(State.QUEUED, visit.read(key, 4, 18))
        assertNull(visit.read(key, 4, 17))
        assertNull(visit.read(key, 4, 19))
    }

    @Test fun finalRestoreCheckSamplesTimeAfterOwnerPersistence() {
        var calls = 0
        fun dispatch(delay: Long, until: Long = 2_500, lease: Long = 4_000, owns: Boolean = true) {
            var clock = 100L
            if (LocalTrialRestoreDispatch.allowed(clock, until, lease, {
                    clock += delay
                    owns
                }, { clock })) calls++
        }
        dispatch(1_001)
        dispatch(100, until = 200)
        dispatch(-1)
        dispatch(0, owns = false)
        dispatch(0, lease = 2_500)
        dispatch(0, lease = 2_499)
        assertEquals(0, calls)
        dispatch(1_000)
        dispatch(99, until = 200)
        assertEquals(2, calls)
    }
}
