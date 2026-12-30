package io.syn443.android

import io.syn443.android.vpn.LocalTrialClock
import io.syn443.identity.TimeWindow
import io.syn443.identity.TrustedTime
import org.junit.Assert.*
import org.junit.Test

class LocalTrialClockTest {
    private val session = TrustedTime(7, 100, 10_000, 11_000)
    private fun refused(operation: () -> Unit) {
        try {
            operation()
            fail("inconsistent time accepted")
        } catch (_: IllegalArgumentException) {
            // Expected.
        }
    }

    @Test fun verifiedOwnerMayAdvanceTheClockBeforeTheComparison() {
        val clock = LocalTrialClock(session)
        var elapsed = 100L
        val order = mutableListOf<String>()
        val window = clock.sampleAfterOwnership({
            order.add("owner")
            elapsed = 4_152L
            TrustedTime(7, elapsed, 14_100, 15_150)
        }, null) {
            order.add("clock")
            elapsed + 1L
        }
        assertEquals(listOf("owner", "clock"), order)
        assertEquals(TimeWindow(14_100L, 15_152L), window)
    }

    @Test fun delayedOwnerNeverMovesComparisonToAFutureAnchor() {
        val clock = LocalTrialClock(session)
        clock.sample(300L, session)
        refused { clock.sampleAfterOwnership({ session.copy(elapsedMs = 501) }, null) { 500L } }
        refused { clock.sampleAfterOwnership({ session }, session.copy(elapsedMs = 501)) { 500L } }
        refused { clock.sampleAfterOwnership({ session }, null) { 299L } }
        refused { clock.sampleAfterOwnership({ session.copy(boot = 8) }, null) { 300L } }
    }

    @Test fun projectedReviewRetainsTheLargestUpperBoundIncludingDrift() {
        val admin = TrustedTime(7, 200, 10_200, 11_100)
        val server = TrustedTime(7, 300, 10_300, 10_600)
        val clock = LocalTrialClock(session)
        assertEquals(TimeWindow(10_300, 11_201), clock.sample(300, admin, server))
        assertEquals(TimeWindow(15_299, 16_203), clock.sample(5301, admin, server))
        assertEquals(TimeWindow(15_299, 16_203), clock.sample(5301, admin, server))
    }

    @Test fun everyAnchorMustShareOneInstantBeforeDispatch() {
        val clock = LocalTrialClock(session)
        val early = TrustedTime(7, 100, 9900, 10_500)
        val touches = TrustedTime(7, 100, 10_500, 10_800)
        val disjoint = TrustedTime(7, 100, 10_501, 10_800)
        assertEquals(TimeWindow(10_500, 11_000), clock.sample(100, early, touches))
        refused { clock.sample(100, early, disjoint) }
        refused { clock.sample(100, disjoint, early) }
        refused { clock.sample(100, TrustedTime(7, 100, 11_001, 12_000)) }
    }

    @Test fun reviewClockRefusesAnotherBootFutureAnchorsAndElapsedRollback() {
        val clock = LocalTrialClock(session)
        clock.sample(200, session)
        refused { clock.sample(199, session) }
        refused { clock.sample(200, session.copy(boot = 8)) }
        refused { clock.sample(200, session, session.copy(boot = 6)) }
        refused { clock.sample(200, session.copy(elapsedMs = 201)) }
        refused { clock.sample(200, session, session.copy(elapsedMs = 201)) }
        refused { clock.sample(86_400_101, session) }
    }
}
