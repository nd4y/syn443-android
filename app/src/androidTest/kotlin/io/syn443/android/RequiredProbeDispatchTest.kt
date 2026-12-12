package io.syn443.android

import io.syn443.android.vpn.ControllerAdmission
import io.syn443.android.vpn.RequiredProbeDispatch
import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.Executor
import java.util.concurrent.RejectedExecutionException

class RequiredProbeDispatchTest {
    @Test fun queuedAndRunningChecksHoldBackBothChannelsUntilTheLastExit() {
        val admission = ControllerAdmission()
        val backlog = mutableListOf<Runnable>()
        val worker = Executor { backlog.add(it) }
        val active = checkNotNull(admission.reportTicket())
        var cancelled = 0
        assertTrue(admission.startReport(active) { cancelled++ })
        var runs = 0
        assertTrue(RequiredProbeDispatch.submit(admission, worker) {
            assertNull(admission.reportTicket())
            // Even a stale list must not free an already running lease.
            RequiredProbeDispatch.releaseUnstarted(backlog)
            assertNull(admission.reportTicket())
            runs++
        })
        assertTrue(RequiredProbeDispatch.submit(admission, worker) { fail("abandoned check") })
        assertEquals(1, cancelled)
        admission.finishReport(active)
        assertNull(admission.reportTicket())
        backlog.first().run()
        backlog.forEach { it.run() }
        assertEquals(1, runs)
        assertNotNull(admission.reportTicket())
    }

    @Test fun rejectionWorkerFailureAndServiceShutdownNeverStrandTheNextReport() {
        val admission = ControllerAdmission()
        val backlog = mutableListOf<Runnable>()
        val queue = Executor { backlog.add(it) }
        val unavailable = Executor { throw RejectedExecutionException() }
        assertFalse(RequiredProbeDispatch.submit(admission, unavailable) { fail("rejected") })
        assertNotNull(admission.reportTicket())
        assertTrue(RequiredProbeDispatch.submit(admission, queue) { error("worker failed") })
        assertTrue(RequiredProbeDispatch.submit(admission, queue) { fail("dropped") })
        assertThrows(IllegalStateException::class.java) { backlog.first().run() }
        assertNull(admission.reportTicket())
        RequiredProbeDispatch.releaseUnstarted(backlog + Runnable { fail("foreign") })
        assertNotNull(admission.reportTicket())
        val newer = admission.beginRecovery()
        RequiredProbeDispatch.releaseUnstarted(backlog)
        backlog.last().run()
        assertNull(admission.reportTicket())
        newer.close()
        assertNotNull(admission.reportTicket())
    }
}
