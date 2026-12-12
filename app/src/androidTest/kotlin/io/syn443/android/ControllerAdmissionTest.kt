package io.syn443.android

import androidx.test.ext.junit.runners.AndroidJUnit4
import io.syn443.android.vpn.ControllerAdmission
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.CountDownLatch
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

@RunWith(AndroidJUnit4::class)
class ControllerAdmissionTest {
    @Test fun periodicProbeDefersOnlyNewReportsForOneTick() {
        val admission = ControllerAdmission()
        val queued = checkNotNull(admission.reportTicket())
        assertTrue(admission.beforePeriodicProbe(10_000) {
            assertNull(admission.reportTicket())
            admission.current(queued)
        })
        // If no check could start, the unchanged timestamp must allow the next tick.
        admission.beforePeriodicProbe(10_000) { assertNotNull(admission.reportTicket()) }
        admission.beforePeriodicProbe(null) { assertNotNull(admission.reportTicket()) }
        org.junit.Assert.assertThrows(IllegalStateException::class.java) {
            admission.beforePeriodicProbe(20_000) {
                assertNull(admission.reportTicket())
                error("synthetic refresh failure")
            }
        }
        assertNotNull(admission.reportTicket())
        val recovery = admission.beginRecovery()
        admission.beforePeriodicProbe(30_000) { assertNull(admission.reportTicket()) }
        assertNull(admission.reportTicket())
        recovery.close()
        assertNotNull(admission.reportTicket())
    }

    @Test fun overlappingRecoveriesInvalidateQueuedTicketsUntilTheLastClose() {
        val admission = ControllerAdmission()
        val queued = checkNotNull(admission.reportTicket())
        val first = admission.beginRecovery()
        val second = admission.beginRecovery()
        assertNull(admission.reportTicket())
        first.close()
        first.close()
        admission.cancelReports()
        assertNull(admission.reportTicket())
        second.close()
        assertFalse(admission.current(queued))
        assertFalse(admission.startReport(queued) { error("stale report") })
        val next = checkNotNull(admission.reportTicket())
        assertTrue(admission.startReport(next) { error("completed report") })
        admission.finishReport(next)
        assertFalse(admission.current(next))
        admission.beginRecovery().close()
        assertNotNull(admission.reportTicket())
    }

    @Test fun recoveryCancelsOnlyTheCurrentTransportAndRejectsItsLateReply() {
        val admission = ControllerAdmission()
        val previous = checkNotNull(admission.reportTicket())
        var cancellations = 0
        assertTrue(admission.startReport(previous) {
            assertFalse(admission.current(previous))
            cancellations++
        })
        assertFalse(admission.startReport(previous) { error("duplicate") })
        val recovery = admission.beginRecovery()
        admission.cancelReports()
        recovery.close()
        assertEquals(1, cancellations)
        assertFalse(admission.current(previous))
        assertNull(admission.reportTicket())
        admission.finishReport(previous)
        val next = checkNotNull(admission.reportTicket())
        assertTrue(admission.startReport(next) { cancellations++ })
        admission.finishReport(previous)
        assertTrue(admission.current(next))
        assertFalse(admission.current(previous))
        assertNull(admission.reportTicket())
        admission.cancelReports()
        assertEquals(2, cancellations)
        admission.finishReport(next)
        assertNotNull(admission.reportTicket())
    }

    @Test fun cancellationDoesNotHoldTheAdmissionLock() {
        val admission = ControllerAdmission()
        val ticket = checkNotNull(admission.reportTicket())
        val cancelling = CountDownLatch(1)
        val release = CountDownLatch(1)
        val attempts = AtomicInteger()
        assertTrue(admission.startReport(ticket) {
            attempts.incrementAndGet()
            cancelling.countDown()
            assertTrue(release.await(10, TimeUnit.SECONDS))
            throw IllegalStateException("synthetic close failure")
        })
        val recovery = FutureTask { admission.beginRecovery() }
        Thread(recovery).start()
        try {
            assertTrue(cancelling.await(5, TimeUnit.SECONDS))
            admission.finishReport(ticket)
            admission.beginRecovery().close()
            assertNull(admission.reportTicket())
        } finally {
            release.countDown()
        }
        recovery.get(5, TimeUnit.SECONDS).close()
        assertEquals(1, attempts.get())
        assertNotNull(admission.reportTicket())
    }
}
