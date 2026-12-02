package io.syn443.identity

import org.junit.Assert.*
import org.junit.Test
import java.util.ArrayDeque
import java.util.concurrent.Executor

/** A dispatch guard is admission, not proof that its executor has drained.
 * This deterministic fake executor intentionally has no native start or READY.
 * It tests the existing supervisor, not a new mutual-exclusion implementation. */
class LocalTrialPendingDispatchTest {
    @Test fun admittedPendingStartSurvivesStopAndExpiryUntilExplicitExecutorAbort() {
        val fixture = LocalTrialFixture()
        val plan = fixture.plan()
        var context = fixture.context()
        val tasks = ArrayDeque<Runnable>()
        val serial = Executor { tasks.add(it) }
        fun drain() { var count = 0; while (tasks.isNotEmpty()) { check(count++ < 100); tasks.removeFirst().run() } }
        var entry: LocalTrialEntry? = null
        var consumes = 0
        val journal = object : LocalTrialJournalPort {
            override fun consume(value: LocalTrialEntry, lowerMs: Long): LocalTrialEntry {
                check(entry == null); consumes++; entry = value; return value
            }
            override fun update(expected: LocalTrialEntry, next: LocalTrialEntry): LocalTrialEntry {
                check(entry == expected); entry = next; return next
            }
        }
        var held = false
        var charged = false
        var pending = false
        var releases = 0
        val budget = object : LocalTrialReservation {
            override fun reserve(plan: LocalTrialPlan, context: LocalTrialContext): LocalTrialReservation.Lease {
                check(!held); held = true
                return object : LocalTrialReservation.Lease {
                    override fun current() = held
                    override fun candidate(beforeDispatch: () -> Boolean, ongoing: () -> Boolean): Boolean {
                        if (!held || !(if (charged) ongoing() else beforeDispatch())) return false
                        charged = true; return ongoing()
                    }
                    override fun restoration(currentAuthority: () -> Boolean): Boolean = error("Stop cannot restore")
                    override fun release() { check(!pending); check(held); held = false; releases++ }
                }
            }
        }
        var guard: (() -> Boolean)? = null
        var lateReady: ((Boolean) -> Unit)? = null
        var abort: (() -> Unit)? = null
        var preparations = 0
        val executor = object : LocalTrialExecutor {
            override fun prepare(plan: LocalTrialPlan, completed: (LocalTrialExecutor.Prepared?) -> Unit) {
                preparations++
                completed(object : LocalTrialExecutor.Prepared {
                    override fun start(deadlineElapsed: Long, current: () -> Boolean, completed: (Boolean) -> Unit) {
                        check(current()); guard = current; lateReady = completed; pending = true
                        // Paused after a successful durable guard, before native dispatch.
                    }
                    override fun retire(completed: () -> Unit) { abort = completed }
                })
            }
            override fun prepareRestoration(authority: LocalTrialBaselineAuthority): LocalTrialExecutor.Restoration =
                error("Stop cannot create restoration")
        }
        val supervisor = LocalTrialSupervisor(serial, journal, executor, budget) { context }
        supervisor.start(plan); drain()
        assertTrue(charged); assertTrue(pending); assertTrue(held)
        assertEquals(LocalTrialPhase.STARTING, supervisor.view.phase)

        supervisor.end(plan.trialId, LocalTrialEnd.STOP)
        // Revocation is immediate even before serial cleanup has run.
        assertFalse(checkNotNull(guard)()); drain()
        assertNotNull(abort); assertTrue(pending); assertTrue(held)
        assertEquals(LocalTrialPhase.DRAINING, supervisor.view.phase)
        checkNotNull(lateReady)(true); drain()
        assertFalse(supervisor.view.restored); assertTrue(supervisor.view.busy)

        // A deadline (or an observer seeing no native PID) is not executor abort.
        context = fixture.context(at = plan.restoreDeadlineElapsed + 1)
        supervisor.tick(); drain()
        assertTrue(pending); assertTrue(held); assertTrue(supervisor.view.busy)
        assertEquals(0, releases)
        supervisor.start(plan); drain()
        assertEquals(1, preparations); assertEquals(1, consumes)

        // Only the executor's explicit quiescence acknowledgment releases it.
        pending = false; checkNotNull(abort)(); drain()
        assertFalse(held); assertFalse(supervisor.view.busy); assertEquals(1, releases)
        assertEquals(LocalTrialPhase.FINISHED, supervisor.view.phase)
        assertEquals(LocalTrialEnd.STOP, supervisor.view.cause); assertFalse(supervisor.view.restored)
        checkNotNull(lateReady)(true); checkNotNull(abort)(); drain()
        assertEquals(1, releases); assertFalse(supervisor.view.restored)
    }
}
