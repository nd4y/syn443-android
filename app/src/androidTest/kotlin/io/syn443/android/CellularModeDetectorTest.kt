package io.syn443.android

import io.syn443.android.vpn.CellularModeDetector
import io.syn443.android.vpn.CellularModeScope
import io.syn443.android.vpn.ImmediateAdaptiveStartAdmission
import io.syn443.decision.AdaptiveProbeBudget
import io.syn443.decision.NetworkMode
import org.junit.Assert.*
import org.junit.Test

class CellularModeDetectorTest {
    @Test fun directResumeCannotReplayOrExtendFrozenCellularEvidence() {
        val fixture = OverlayHandoffTest.Fixture(restricted = false)
        val previous = fixture.scope.copy(requireHandoffConfirmation = true)
        val next = previous.copy(route = previous.route.copy(engine = "direct-session"))
        for (event in listOf("ready", "expired", "lost")) {
            var now = 1_000L
            var completed = 0
            val callbacks = ArrayDeque<() -> Unit>()
            val detector = CellularModeDetector({ it.run() }, ImmediateAdaptiveStartAdmission(AdaptiveProbeBudget()),
                { now }, { callbacks.addLast(it) },
                { if (now == 151_000L) NetworkMode.CELLULAR_RESTRICTED else NetworkMode.CELLULAR }, { false })
            fun schedule(scope: CellularModeScope) =
                detector.schedule(scope, fixture.grantPlan, { false }, { true }) { completed++ }

            schedule(previous)
            callbacks.removeFirst().invoke()
            now = 31_000L
            schedule(previous)
            callbacks.removeFirst().invoke()
            val proof = checkNotNull(detector.handoffProof(previous, now))
            assertEquals(NetworkMode.CELLULAR, proof.mode)
            assertEquals(211_000L, proof.until)

            // An old worker has finished, but its contradictory result is still queued.
            now = 151_000L
            schedule(previous)
            assertEquals(1, callbacks.size)
            assertFalse(detector.resumeRouting(previous, proof, next))
            assertTrue(detector.freezeForHandoff(previous, proof))
            assertFalse(detector.resumeRouting(previous, proof.copy(), next))
            when (event) {
                "expired" -> now = proof.until
                "lost" -> detector.observe(null)
            }
            assertEquals(event, event == "ready", detector.resumeRouting(previous, proof, next))
            callbacks.removeFirst().invoke()
            assertEquals(2, completed)
            assertFalse(detector.resumeRouting(previous, proof, next))
            assertNull(detector.handoffProof(previous, now))
            assertNull(detector.handoffProof(next, now))
            if (event != "ready") {
                assertNull(detector.proof(next, now))
                continue
            }
            val resumed = checkNotNull(detector.proof(next, now))
            assertEquals(proof, resumed)
            assertNotSame(proof, resumed)
            assertNull(detector.proof(previous, now))
            now += 30_000L
            schedule(next)
            callbacks.removeFirst().invoke()
            assertNull(detector.handoffProof(next, now))
            now += 30_000L
            schedule(next)
            callbacks.removeFirst().invoke()
            assertEquals(NetworkMode.CELLULAR, checkNotNull(detector.handoffProof(next, now)).mode)
            assertEquals(4, completed)
        }
    }
}
