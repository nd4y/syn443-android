package io.syn443.decision

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class FailoverAdmissionTest {
    private val context = Context(1, 2, "config", "policy", 3, "a".repeat(64))
    private val members = setOf("primary", "reserve-a", "reserve-b")
    private fun make() = FailoverAdmission(context, ExitClass.privateRoute, members, "comparison")
    private fun sample(id: String, n: Int, verdict: ProbeVerdict, latency: Long = 10, exit: ExitClass = ExitClass.privateRoute) =
        VerifiedPathSample(id, exit, "probe-$n", "comparison", n * 1_000L, verdict, latency)

    @Test fun independentFailuresAndCurrentVerifiedReservePermitOneSwitch() {
        val d = make()
        fun decide(n: Int) = d.decide(context, n.toLong(), "probe-$n", n * 1_000L, "primary",
            sample("primary", n, ProbeVerdict.CONFIRMED_PATH_FAILURE),
            listOf(sample("reserve-b", n, ProbeVerdict.VERIFIED, 20), sample("reserve-a", n, ProbeVerdict.VERIFIED, 10)))
        assertNull(decide(1))
        assertNull(decide(1))
        assertEquals(FailoverChoice("primary", "reserve-a", "probe-2"), decide(2))
        assertNull(decide(3))
        assertNull(decide(4))
    }

    @Test fun conservativeRevisionRequiresThreeIndependentBatchesAndSixtySecondsBetweenSwitches() {
        val variant = FailoverAlgorithm.CONFIRMED
        val scope = context.copy(algorithmRevision = variant.revision)
        val d = FailoverAdmission(scope, ExitClass.privateRoute, members, "comparison", algorithm = variant)
        fun batch(n: Long, now: Long, selected: String, reserve: String, current: Context = scope): FailoverChoice? {
            val receipt = "probe-$n"
            return d.decide(current, n, receipt, now, selected,
                VerifiedPathSample(selected, ExitClass.privateRoute, receipt, "comparison", now, ProbeVerdict.CONFIRMED_PATH_FAILURE, 20),
                listOf(VerifiedPathSample(reserve, ExitClass.privateRoute, receipt, "comparison", now, ProbeVerdict.VERIFIED, 10)))
        }
        assertEquals(variant, FailoverAlgorithm.fromRevision(scope.algorithmRevision))
        assertNull(batch(1, 1_000, "primary", "reserve-a"))
        assertNull(batch(1, 1_000, "primary", "reserve-a"))
        assertNull(batch(2, 2_000, "primary", "reserve-a", context))
        assertNull(batch(2, 2_000, "primary", "reserve-a"))
        assertEquals(FailoverChoice("primary", "reserve-a", "probe-3"), batch(3, 3_000, "primary", "reserve-a"))
        assertNull(batch(4, 34_000, "reserve-a", "reserve-b"))
        assertNull(batch(5, 40_000, "reserve-a", "reserve-b"))
        assertNull(batch(6, 62_999, "reserve-a", "reserve-b"))
        assertEquals(FailoverChoice("reserve-a", "reserve-b", "probe-7"), batch(7, 63_000, "reserve-a", "reserve-b"))
    }

    @Test fun negotiatedProgramKeepsBothConfirmationAndMinimumIntervalLimits() {
        val algorithm = FailoverAlgorithm.CONFIRMED
        val scope = context.copy(algorithmRevision = algorithm.revision)
        fun admission(count: Int, interval: Long) = FailoverAdmission(scope, ExitClass.privateRoute, members,
            "comparison", algorithm = algorithm, confirmations = count, minSwitchIntervalMs = interval)
        assertTrue(runCatching { admission(2, 120_000) }.isFailure)
        assertTrue(runCatching { admission(7, 120_000) }.isFailure)
        assertTrue(runCatching { admission(4, 59_999) }.isFailure)
        assertTrue(runCatching { admission(4, 300_001) }.isFailure)
        val evaluator = admission(4, 120_000)
        fun batch(n: Int, at: Long, active: String, reserve: String): FailoverChoice? {
            val receipt = "probe-$n"
            fun sample(id: String, verdict: ProbeVerdict) = VerifiedPathSample(id, ExitClass.privateRoute, receipt, "comparison", at, verdict, 20)
            return evaluator.decide(scope, n.toLong(), receipt, at, active, sample(active, ProbeVerdict.CONFIRMED_PATH_FAILURE),
                listOf(sample(reserve, ProbeVerdict.VERIFIED)))
        }
        for (n in 1..3) assertNull(batch(n, n * 1000L, "primary", "reserve-a"))
        assertEquals("reserve-a", batch(4, 4000, "primary", "reserve-a")?.candidate)
        for (n in 5..8) assertNull(batch(n, 123_990L + n, "reserve-a", "reserve-b"))
        assertEquals("reserve-b", batch(9, 124_000, "reserve-a", "reserve-b")?.candidate)
    }

    @Test fun explicitRejectionRequiresFreshSignedQuorumWithoutChargingForAnUnmadeSwitch() {
        val algorithm = FailoverAlgorithm.CONFIRMED
        val scope = context.copy(algorithmRevision = algorithm.revision)
        val admission = FailoverAdmission(scope, ExitClass.privateRoute, members, "comparison",
            algorithm = algorithm, confirmations = 4, minSwitchIntervalMs = 120_000)
        fun batch(n: Int) = admission.decide(scope, n.toLong(), "probe-$n", n * 1_000L, "primary",
            sample("primary", n, ProbeVerdict.CONFIRMED_PATH_FAILURE),
            listOf(sample("reserve-a", n, ProbeVerdict.VERIFIED)))

        for (n in 1..3) assertNull(batch(n))
        val first = checkNotNull(batch(4))
        assertFalse(admission.selectionResult(context, first.receipt, false))
        assertFalse(admission.selectionResult(scope, "wrong", false))
        assertTrue(admission.selectionResult(scope, first.receipt, false))
        assertFalse(admission.selectionResult(scope, first.receipt, false))
        for (n in 4..7) assertNull(batch(n))
        val retry = checkNotNull(batch(8))
        assertEquals(FailoverChoice("primary", "reserve-a", "probe-8"), retry)
        assertFalse(admission.selectionResult(scope, first.receipt, false))
        assertTrue(admission.selectionResult(scope, retry.receipt, true))
        assertFalse(admission.selectionResult(scope, retry.receipt, false))
        for (n in 9..13) assertNull(batch(n))
    }

    @Test fun missingLateOrContradictedRejectionKeepsTheSwitchInterval() {
        for (feedback in listOf("lost", "late", "contradicted")) {
            val admission = make()
            fun batch(n: Int, path: String) = admission.decide(context, n.toLong(), "probe-$n", n * 1_000L, path,
                sample(path, n, ProbeVerdict.CONFIRMED_PATH_FAILURE),
                listOf(sample(if (path == "primary") "reserve-a" else "reserve-b", n, ProbeVerdict.VERIFIED)))
            assertNull(batch(1, "primary"))
            val choice = checkNotNull(batch(2, "primary"))
            val current = if (feedback == "contradicted") "reserve-a" else "primary"
            if (feedback == "contradicted") assertTrue(admission.selectionResult(context, choice.receipt, false))
            assertNull(batch(3, current))
            if (feedback == "late") assertFalse(admission.selectionResult(context, choice.receipt, false))
            assertNull(batch(4, current))
            assertNull(batch(31, current))
            assertEquals(current, checkNotNull(batch(32, current)).previous)
        }
    }

    @Test fun targetFailureAndWrongScopeDoNotCountTowardFailover() {
        val d = make()
        fun decide(n: Int, verdict: ProbeVerdict, current: Context = context, candidate: String = "reserve-a") =
            d.decide(current, n.toLong(), "probe-$n", n * 1_000L, "primary",
                sample("primary", n, verdict), listOf(sample(candidate, n, ProbeVerdict.VERIFIED)))
        assertNull(decide(1, ProbeVerdict.CONFIRMED_PATH_FAILURE))
        assertNull(decide(2, ProbeVerdict.TARGET_FAILURE))
        assertNull(decide(3, ProbeVerdict.CONFIRMED_PATH_FAILURE, context.copy(networkEpoch = 2)))
        assertNull(decide(4, ProbeVerdict.CONFIRMED_PATH_FAILURE, candidate = "direct"))
        assertNull(decide(5, ProbeVerdict.CONFIRMED_PATH_FAILURE))
        assertEquals(FailoverChoice("primary", "reserve-a", "probe-6"), decide(6, ProbeVerdict.CONFIRMED_PATH_FAILURE))
    }

    @Test fun staleOrDifferentCheckGroupCannotAuthorizeReplacement() {
        val d = make()
        assertNull(d.decide(context, 1, "probe-1", 16_000, "primary",
            sample("primary", 1, ProbeVerdict.CONFIRMED_PATH_FAILURE).copy(sampledAtMs = 16_000),
            listOf(sample("reserve-a", 1, ProbeVerdict.VERIFIED))))
        assertNull(d.decide(context, 2, "probe-2", 16_001, "primary",
            sample("primary", 2, ProbeVerdict.CONFIRMED_PATH_FAILURE).copy(sampledAtMs = 16_001),
            listOf(sample("reserve-a", 2, ProbeVerdict.VERIFIED).copy(metricGroup = "another"))))
    }

    @Test fun stabilityThenEnergyTakePriorityOverLatency() {
        val energy = mapOf("reserve-a" to 0, "reserve-b" to 2)
        fun choose(history: Boolean): String? {
            val d = FailoverAdmission(context, ExitClass.privateRoute, members, "comparison", energy)
            fun step(n: Int, active: ProbeVerdict, a: ProbeVerdict) =
                d.decide(context, n.toLong(), "probe-$n", n * 1_000L, "primary", sample("primary", n, active),
                    listOf(sample("reserve-a", n, a, 300), sample("reserve-b", n, ProbeVerdict.VERIFIED, 10)))
            if (history) step(1, ProbeVerdict.VERIFIED, ProbeVerdict.UNKNOWN)
            step(2, ProbeVerdict.CONFIRMED_PATH_FAILURE, ProbeVerdict.VERIFIED)
            return step(3, ProbeVerdict.CONFIRMED_PATH_FAILURE, ProbeVerdict.VERIFIED)?.candidate
        }
        assertEquals("reserve-b", choose(history = true))
        assertEquals("reserve-a", choose(history = false))
    }

    private data class Reserve(val successes: Int, val latencyMs: Long, val energy: Int = 1)

    // Both reserves finish in the same batch. Only the last two batches fail
    // the primary, so no earlier choice can affect the rank under test.
    private fun expectReserve(winner: String, a: Reserve, b: Reserve, gapAfterFiveMs: Long = 1_000) {
        val count = maxOf(a.successes, b.successes)
        for (reverse in listOf(false, true)) {
            val admission = FailoverAdmission(context, ExitClass.privateRoute, members, "comparison",
                mapOf("reserve-a" to a.energy, "reserve-b" to b.energy))
            for (n in 1..count) {
                val now = if (n <= 5) n * 1_000L else 5_000L + gapAfterFiveMs + (n - 6) * 1_000L
                fun reserve(id: String, spec: Reserve) = if (n <= count - spec.successes) null else
                    sample(id, n, ProbeVerdict.VERIFIED, spec.latencyMs).copy(sampledAtMs = now)
                val rows = listOfNotNull(reserve("reserve-a", a), reserve("reserve-b", b))
                val verdict = if (n > count - 2) ProbeVerdict.CONFIRMED_PATH_FAILURE else ProbeVerdict.VERIFIED
                val choice = admission.decide(context, n.toLong(), "probe-$n", now, "primary",
                    sample("primary", n, verdict).copy(sampledAtMs = now), if (reverse) rows.reversed() else rows)
                if (n < count) assertNull(choice)
                else assertEquals(FailoverChoice("primary", winner, "probe-$n"), choice)
            }
        }
    }

    @Test fun reserveRankUsesLatencyBandsAndStableIdInEitherOrder() {
        expectReserve("reserve-a", Reserve(2, 24), Reserve(2, 1))
        expectReserve("reserve-b", Reserve(2, 25), Reserve(2, 24))
        expectReserve("reserve-a", Reserve(2, 49), Reserve(2, 25))
        expectReserve("reserve-b", Reserve(2, 50), Reserve(2, 49))
    }

    @Test fun reserveRankCapsStabilityBeforeEnergyLatencyAndConfidence() {
        // The fifth success still improves stability. Further successes can
        // improve confidence only after energy and latency bands have tied.
        expectReserve("reserve-b", Reserve(4, 1, 0), Reserve(5, 300, 2))
        expectReserve("reserve-a", Reserve(5, 300, 0), Reserve(10, 1, 2))
        expectReserve("reserve-b", Reserve(10, 25), Reserve(5, 24))
        expectReserve("reserve-a", Reserve(5, 24), Reserve(9, 1))
        expectReserve("reserve-b", Reserve(9, 1), Reserve(10, 24))
        expectReserve("reserve-a", Reserve(10, 24), Reserve(11, 1))
    }

    @Test fun confidenceExpiresAtTheContinuityBoundary() {
        // Only B has five successes before the gap. Both then earn five.
        expectReserve("reserve-b", Reserve(5, 10), Reserve(10, 10), gapAfterFiveMs = 119_999)
        expectReserve("reserve-a", Reserve(5, 10), Reserve(10, 10), gapAfterFiveMs = 120_000)

        // A confirmed failure also breaks B's streak, even within the time window.
        val admission = make()
        for (n in 1..11) {
            val primary = if (n < 10) ProbeVerdict.VERIFIED else ProbeVerdict.CONFIRMED_PATH_FAILURE
            val b = if (n == 6) ProbeVerdict.CONFIRMED_PATH_FAILURE else ProbeVerdict.VERIFIED
            val reserves = listOf(sample("reserve-b", n, b), sample("reserve-a", n, ProbeVerdict.VERIFIED))
            val choice = admission.decide(context, n.toLong(), "probe-$n", n * 1_000L, "primary",
                sample("primary", n, primary), if (n <= 6) reserves.take(1) else reserves)
            if (n < 11) assertNull(choice)
            else assertEquals(FailoverChoice("primary", "reserve-a", "probe-11"), choice)
        }
    }

    @Test fun newNetworkEpochStartsWithoutReserveHistory() {
        val previous = make()
        val next = context.copy(networkEpoch = context.networkEpoch + 1)
        fun batch(admission: FailoverAdmission, scope: Context, n: Int): FailoverChoice? {
            val verdict = if (n < 10) ProbeVerdict.VERIFIED else ProbeVerdict.CONFIRMED_PATH_FAILURE
            val reserves = listOf("reserve-b", "reserve-a").map { sample(it, n, ProbeVerdict.VERIFIED) }
            return admission.decide(scope, n.toLong(), "probe-$n", n * 1_000L, "primary",
                sample("primary", n, verdict), if (n <= 5) reserves.take(1) else reserves)
        }
        // Previous epoch has one confirmed failure and more confidence in B.
        for (n in 1..10) assertNull(batch(previous, context, n))
        assertNull(batch(previous, next, 11))
        assertEquals(FailoverChoice("primary", "reserve-b", "probe-11"), batch(previous, context, 11))

        // The new owner has neither the old confirmation nor its switch hold-down.
        val current = FailoverAdmission(next, ExitClass.privateRoute, members, "comparison")
        assertNull(batch(current, context, 10))
        assertNull(batch(current, next, 11))
        assertEquals(FailoverChoice("primary", "reserve-a", "probe-12"), batch(current, next, 12))
    }

    @Test fun evidenceFromAnotherExitCannotAuthorizeAReplacementOrAdvanceFailureCount() {
        for ((required, wrong) in listOf(ExitClass.RU to ExitClass.NON_RU, ExitClass.NON_RU to ExitClass.RU)) {
            val d = FailoverAdmission(context, required, members, "comparison")
            fun step(n: Int, activeExit: ExitClass, reserveExit: ExitClass, latency: Long) =
                d.decide(context, n.toLong(), "probe-$n", n * 1_000L, "primary",
                    sample("primary", n, ProbeVerdict.CONFIRMED_PATH_FAILURE, exit = activeExit),
                    listOf(sample("reserve-a", n, ProbeVerdict.VERIFIED, latency, reserveExit)))
            assertNull(step(1, required, wrong, 1))
            assertNull(step(2, wrong, required, 1))
            assertNull(step(3, required, required, 120))
            assertEquals(FailoverChoice("primary", "reserve-a", "probe-4"), step(4, required, required, 120))
        }
    }

    @Test fun failedMemberCannotReturnUsingEvidenceFromBeforeCooldown() {
        val decision = make()
        fun batch(n: Long, now: Long, active: String, reserve: String, sampled: Long = now): FailoverChoice? {
            val receipt = "probe-$n"
            return decision.decide(context, n, receipt, now, active,
                VerifiedPathSample(active, ExitClass.privateRoute, receipt, "comparison", now, ProbeVerdict.CONFIRMED_PATH_FAILURE, 30),
                listOf(VerifiedPathSample(reserve, ExitClass.privateRoute, receipt, "comparison", sampled, ProbeVerdict.VERIFIED, 5)))
        }
        assertNull(batch(1, 1_000, "primary", "reserve-a"))
        assertEquals(FailoverChoice("primary", "reserve-a", "probe-2"),
            batch(2, 2_000, "primary", "reserve-a"))
        // These are recent enough for the generic 15s freshness window, but
        // were sampled before the earliest possible quarantine expiry (32s).
        assertNull(batch(3, 32_000, "reserve-a", "primary", sampled = 30_000))
        assertNull(batch(4, 39_000, "reserve-a", "primary", sampled = 30_000))
        assertNull(batch(5, 40_000, "reserve-a", "primary"))
        assertEquals(FailoverChoice("reserve-a", "primary", "probe-6"),
            batch(6, 41_000, "reserve-a", "primary"))
    }

    @Test fun earlyTrialRequiresAllReservesFencedAndTwoAttributedTransientFailures() {
        val d=make()
        val fail=ProbeVerdict.CONFIRMED_PATH_FAILURE
        fun observe(n:Int, reserveB:Boolean) {
            val a=sample("reserve-a",n,fail).copy(transientTransportFailure=true)
            val b=sample("reserve-b",n,ProbeVerdict.PATH_AUTH_OR_CONFIGURATION)
            d.decide(context,n.toLong(),"probe-$n",n*1000L,"primary",sample("primary",n,ProbeVerdict.VERIFIED),
                if(reserveB)listOf(a,b) else listOf(a))
        }
        observe(1,false);observe(2,false)
        assertNull(d.earlyReserve(context,"primary",12_000)) // An unknown alternative still needs an ordinary probe.
        observe(13,true)
        assertNull(d.beginEarlyReserve(context.copy(networkEpoch=8),"primary",14,13_000))
        assertNull(d.beginEarlyReserve(context,"primary",13,13_000)) // Old observation or repeated admission.
        assertEquals("reserve-a",d.beginEarlyReserve(context,"primary",14,13_000))
        assertNull(d.beginEarlyReserve(context,"primary",14,13_001))
        assertEquals(PathReadiness.HALF_OPEN,d.cooldown("reserve-a",13_001)?.readiness)
        val stale=sample("reserve-a",14,ProbeVerdict.VERIFIED).copy(sampledAtMs=12_999)
        assertNull(d.decide(context,14,"probe-14",14_000,"primary",sample("primary",14,fail),listOf(stale)))
        assertEquals(PathReadiness.HALF_OPEN,d.cooldown("reserve-a",14_000)?.readiness)
        assertNull(d.beginEarlyReserve(context,"primary",15,29_000))
        assertEquals(PathReadiness.QUARANTINED,d.cooldown("reserve-a",29_000)?.readiness)
        assertTrue(d.deferReserveProbe(context,"reserve-b",29_000))
    }

    @Test fun earlyTrialRejectsMixedCausesAndAnUncorroboratedOutage() {
        for (unavailable in listOf(false,true)) {
            val d=FailoverAdmission(context,ExitClass.privateRoute,setOf("primary","reserve-a"),"comparison")
            for(n in 1..2) {
                val active=if(unavailable)ProbeVerdict.CONFIRMED_PATH_FAILURE else ProbeVerdict.VERIFIED
                d.decide(context,n.toLong(),"probe-$n",n*1000L,"primary",sample("primary",n,active),
                    listOf(sample("reserve-a",n,ProbeVerdict.CONFIRMED_PATH_FAILURE).copy(transientTransportFailure=unavailable || n==2)))
            }
            assertNull(d.earlyReserve(context,"primary",13_000))
            assertNull(d.beginEarlyReserve(context,"primary",3,13_000))
        }
    }

    @Test fun diagnosticCooldownDoesNotMoveTheAdmissionClockOrOpenTheFence() {
        val admission = make()
        for (n in 1..2) {
            admission.decide(context, n.toLong(), "probe-$n", n * 1_000L, "primary",
                sample("primary", n, ProbeVerdict.VERIFIED),
                listOf(sample("reserve-a", n, ProbeVerdict.CONFIRMED_PATH_FAILURE)))
        }
        val retry = checkNotNull(admission.cooldown("reserve-a", 2_000)?.retryAtMs)
        assertEquals(PathReadiness.REVALIDATE, admission.cooldown("reserve-a", retry)?.readiness)
        assertTrue(admission.deferReserveProbe(context, "reserve-a", 3_000))
        assertFalse(admission.deferReserveProbe(context, "reserve-a", retry))
    }

    @Test fun optionalReserveIsDeferredOnlyAfterIndependentFailuresAgainstHealthyComparator() {
        val d = make()
        fun batch(n: Int, active: ProbeVerdict, reserve: ProbeVerdict) =
            d.decide(context, n.toLong(), "probe-$n", n * 1_000L, "primary", sample("primary", n, active),
                listOf(sample("reserve-a", n, reserve)))
        val fail = ProbeVerdict.CONFIRMED_PATH_FAILURE
        assertNull(batch(1, fail, fail))
        assertNull(batch(2, fail, fail))
        assertFalse(d.deferReserveProbe(context, "reserve-a", 2_000))
        assertNull(batch(3, ProbeVerdict.VERIFIED, fail))
        assertNull(batch(3, ProbeVerdict.VERIFIED, fail))
        assertFalse(d.deferReserveProbe(context, "reserve-a", 3_000))
        assertNull(batch(4, ProbeVerdict.VERIFIED, fail))
        val retry = checkNotNull(d.cooldown("reserve-a", 4_000)?.retryAtMs)
        assertTrue(d.deferReserveProbe(context, "reserve-a", retry - 1))
        assertFalse(d.deferReserveProbe(context.copy(networkEpoch = 2), "reserve-a", retry - 1))
        assertFalse(d.deferReserveProbe(context, "primary", retry - 1))
        assertFalse(d.deferReserveProbe(context, "reserve-a", retry))
    }
}
