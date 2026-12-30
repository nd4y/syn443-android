package io.syn443.android

import io.syn443.android.vpn.LocalTrialBaselineTime
import io.syn443.android.vpn.LocalTrialJournal.Binding
import io.syn443.identity.Identity
import io.syn443.identity.TimeWindow
import io.syn443.identity.TrustedTime
import io.syn443.recovery.LocalTrialLifecycle.VerifiedWindow
import org.junit.Assert.*
import org.junit.Test

class LocalTrialBaselineTimeTest {
    private val boot = 3
    private val start = 100_000_000L
    private val created = 1_800_000_000_000L

    private fun saved(age: Long = 10_000L, at: Long = start): Binding {
        val hash = Identity.hash("synthetic".toByteArray())
        val window = VerifiedWindow(boot, 4, at, at + (90_000L - age), at + (150_000L - age), 2)
        return Binding(hash, hash, hash, "ab".repeat(32), 7, hash, window,
            created, created + 90_000, created + 150_000)
    }

    private fun clock(lower: Long, upper: Long, at: Long = start) =
        TrustedTime(boot, at, created + lower, created + upper)

    private fun project(
        assignment: TrustedTime, observed: TrustedTime? = null, at: Long = start,
        binding: Binding = saved(), currentBoot: Int = boot,
    ) = LocalTrialBaselineTime.project(binding, assignment, observed, currentBoot, at)

    @Test fun baselineTimeProjectsWideSavedBoundsWithConservativeDrift() {
        assertEquals(TimeWindow(created, created), project(clock(0, 0), binding = saved(age = 0)))
        val wide = saved(age = 70_000)
        val policy = clock(69_000, 69_500)
        assertEquals(TimeWindow(created + 69_000, created + 70_000), project(policy, binding = wide))
        assertEquals(TimeWindow(created + 73_999, created + 75_001),
            project(policy, at = start + 5_000, binding = wide))
        assertEquals(TimeWindow(created + 73_999, created + 75_003),
            project(policy, at = start + 5_001, binding = wide))
        // The journal's lower floor advances too, even if the assignment starts earlier.
        assertEquals(TimeWindow(created + 4_999, created + 15_003),
            project(clock(-100, 9_000), at = start + 5_001))
    }

    @Test fun baselineTimeAllowsInterruptedRestoreOnlyBeforeBothCutoffs() {
        val binding = saved()
        val policy = clock(9_000, 10_000)
        val window = binding.verifiedWindow
        assertEquals(TimeWindow(created + 88_984, created + 90_016),
            project(policy, at = window.trialDeadlineMs))
        // At the last valid millisecond the drift charge is already 28 ms.
        assertEquals(binding.restoreUntilMs - 1,
            requireNotNull(project(policy, at = window.restoreDeadlineMs - 29)).upperMs)
        assertNull(project(policy, at = window.restoreDeadlineMs - 28))
        assertNull(project(policy, at = window.restoreDeadlineMs))
        assertNull(project(policy, at = window.restoreDeadlineMs + 1))
    }

    @Test fun baselineTimeRequiresOneCommonInstantAndKeepsTheLatestUpper() {
        // Both clocks overlap the stored interval, but must also overlap each other.
        assertNull(project(clock(1_000, 4_000), clock(4_001, 6_000)))
        assertNull(project(clock(10_001, 12_000), clock(9_000, 11_000)))
        assertNull(project(clock(-100, -1)))
        assertEquals(TimeWindow(created + 4_000, created + 10_000),
            project(clock(1_000, 4_000), clock(4_000, 6_000)))
        assertEquals(TimeWindow(created + 9_000, created + 13_000),
            project(clock(3_000, 13_000), clock(9_000, 11_000)))
        assertEquals(TimeWindow(created + 9_000, created + 13_000),
            project(clock(3_000, 11_000), clock(9_000, 13_000)))
        assertEquals(TimeWindow(created + 10_999, created + 13_001),
            project(clock(9_000, 10_000), clock(10_000, 12_000, start + 1_000), start + 2_000))
    }

    @Test fun baselineTimeRejectsBootChangesFutureAndStaleAnchors() {
        val policy = clock(9_000, 10_000)
        val reboot = policy.copy(boot = boot + 1)
        assertNull(project(reboot, reboot, currentBoot = boot + 1))
        assertNull(project(reboot))
        assertNull(project(policy, reboot))
        assertNull(project(clock(8_999, 9_999, start - 1), at = start - 1))
        val future = policy.copy(elapsedMs = start + 1)
        assertNull(project(future))
        assertNull(project(policy, future))
        val day = 86_400_000L
        val old = clock(9_000 - day, 10_000 - day, start - day)
        assertNotNull(project(old))
        assertNull(project(old.copy(elapsedMs = start - day - 1)))
        assertNull(project(policy, old.copy(elapsedMs = start - day - 1)))
    }

    @Test fun baselineTimeRejectsInconsistentDeadlinesAndOverflow() {
        val policy = clock(9_000, 10_000)
        val binding = saved()
        val w = binding.verifiedWindow
        for ((trial, restore) in listOf(
            (w.trialDeadlineMs - 1) to w.restoreDeadlineMs,
            w.trialDeadlineMs to (w.restoreDeadlineMs - 1),
        )) {
            val mismatch = VerifiedWindow(boot, w.networkEpoch, start, trial, restore, w.baselineRequiredCount)
            assertNull(project(policy, binding = binding.copy(verifiedWindow = mismatch)))
        }
        val overflow = TrustedTime(boot, start, Long.MAX_VALUE - 1, Long.MAX_VALUE)
        assertNull(project(overflow, at = start + 1))
        assertNull(project(policy, overflow, start + 1))
        val unsafe = Long.MAX_VALUE - 150_000
        assertNull(project(policy.copy(elapsedMs = unsafe), at = unsafe, binding = saved(at = unsafe)))
    }

    @Test fun baselineTimeEnforcesFinalWidthAndObservationDeadline() {
        val wide = saved(age = 70_000)
        assertEquals(TimeWindow(created + 19_000, created + 70_000),
            project(clock(19_000, 19_100), binding = wide))
        assertNull(project(clock(18_999, 19_100), binding = wide))
        val at = start + 50_000
        val policy = clock(119_000, 120_000, at)
        val latest = clock(119_000, 149_999, at)
        assertEquals(TimeWindow(created + 119_000, wide.restoreUntilMs - 1),
            project(policy, latest, at, wide))
        assertNull(project(policy, latest.copy(upperMs = wide.restoreUntilMs), at, wide))
        assertNull(project(latest.copy(upperMs = wide.restoreUntilMs), policy, at, wide))
    }
}
