package io.syn443.android

import io.syn443.android.vpn.InitialWifiProbeDelay
import io.syn443.recovery.PhysicalCandidate
import io.syn443.recovery.PhysicalTransport
import io.syn443.recovery.RequiredHealthBackoff
import org.junit.Assert.assertEquals
import org.junit.Test

class InitialWifiProbeDelayTest {
    private val wifi = PhysicalCandidate(1, PhysicalTransport.WIFI, validated = false, captive = false, metered = false)
    private val validated = wifi.copy(validated = true)

    private fun waiting() = InitialWifiProbeDelay(1_000, liveOwner = true).apply { observe(wifi) }

    @Test fun waitsOnlyForNewUnvalidatedWifiOfALiveOwner() {
        val cold = InitialWifiProbeDelay(1_000, liveOwner = false)
        cold.observe(wifi)
        assertEquals(0L, cold.remaining(1_000, 0))
        for (other in listOf(null, validated, wifi.copy(captive = true), wifi.copy(handle = 0),
            wifi.copy(transport = PhysicalTransport.CELLULAR), wifi.copy(transport = PhysicalTransport.OTHER))) {
            val delay = InitialWifiProbeDelay(1_000, liveOwner = true)
            delay.observe(other)
            assertEquals(0L, delay.remaining(1_000, 0))
            delay.observe(wifi)
            assertEquals(0L, delay.remaining(1_100, 0))
        }
        val live = waiting()
        assertEquals(1_500L, live.remaining(1_000, 0))
        assertEquals(1L, live.remaining(2_499, -1))
        assertEquals(0L, live.remaining(2_500, 0))
        assertEquals(0L, live.remaining(2_501, 0))
    }

    @Test fun validationEndsTheHoldWithoutShorteningTheProbeGap() {
        val fast = waiting()
        assertEquals(1_200L, fast.remaining(1_300, 0))
        fast.observe(validated)
        assertEquals(0L, fast.remaining(1_301, 0))
        fast.observe(wifi)
        assertEquals(0L, fast.remaining(1_302, 0))

        val gap = RequiredHealthBackoff.MIN_PROBE_GAP_MS
        val recent = waiting()
        assertEquals(gap, recent.remaining(1_000, gap))
        recent.observe(validated)
        assertEquals(gap - 300, recent.remaining(1_300, gap - 300))
        assertEquals(1_400L, waiting().remaining(1_100, 800))

        // Validation after actual dispatch must respect the entire new interval.
        val slow = waiting()
        assertEquals(0L, slow.remaining(2_500, 0))
        slow.observe(validated)
        assertEquals(gap - 1, slow.remaining(2_501, gap - 1))
    }

    @Test fun repeatsAndClockChangesCannotRenewTheHold() {
        val delay = waiting()
        delay.observe(wifi.copy(metered = true))
        assertEquals(900L, delay.remaining(1_600, 100))
        delay.observe(wifi)
        assertEquals(100L, delay.remaining(2_400, 0))
        assertEquals(0L, delay.remaining(2_500, 0))
        delay.observe(wifi)
        assertEquals(0L, delay.remaining(2_501, 0))

        val delayedCallback = InitialWifiProbeDelay(1_000, liveOwner = true)
        delayedCallback.observe(wifi)
        assertEquals(0L, delayedCallback.remaining(15_000, 0))
        val regressed = waiting()
        assertEquals(500L, regressed.remaining(2_000, 0))
        assertEquals(90L, regressed.remaining(1_999, 90))
        assertEquals(0L, regressed.remaining(2_001, 0))
        for (start in listOf(-1L, Long.MAX_VALUE)) {
            val invalid = InitialWifiProbeDelay(start, liveOwner = true)
            invalid.observe(wifi)
            assertEquals(100L, invalid.remaining(start, 100))
        }
    }

    @Test fun retirementOrReplacementCannotReuseTheWindow() {
        val first = waiting()
        first.cancel()
        first.observe(wifi)
        assertEquals(0L, first.remaining(1_200, 0))
        val second = InitialWifiProbeDelay(1_200, liveOwner = true)
        second.observe(wifi.copy(handle = 2))
        assertEquals(1_400L, second.remaining(1_300, 0))
        first.observe(validated)
        assertEquals(1_300L, second.remaining(1_400, 0))
        second.observe(null)
        second.observe(wifi.copy(handle = 2))
        assertEquals(0L, second.remaining(1_500, 0))
    }
}
