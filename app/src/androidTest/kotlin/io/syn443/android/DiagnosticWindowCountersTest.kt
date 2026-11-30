package io.syn443.android

import io.syn443.android.observability.DiagnosticWindowCounters
import io.syn443.android.observability.DiagnosticWindowCounters.Category
import io.syn443.android.observability.PendingJournalEvent
import io.syn443.observability.EngineSignal
import io.syn443.observability.EventCode
import io.syn443.observability.EventDetail
import io.syn443.observability.EventDetail.DeviceSessionRefresh
import io.syn443.observability.EventGenerations
import io.syn443.observability.EventPhase
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class DiagnosticWindowCountersTest {
    private fun sample(time: Long, detail: EventDetail): PendingJournalEvent =
        PendingJournalEvent(1_800_000_000_000, time, EventGenerations(9, 10), detail)

    @Test fun localDeviceSessionRefreshDoesNotEnterApprovedTelemetryWindow() {
        var now = 100L
        val owner = Any()
        val counters = DiagnosticWindowCounters { now }
        assertTrue(counters.begin(owner, 120) { true })
        now = 105
        counters.observe(sample(now, DeviceSessionRefresh(DeviceSessionRefresh.Phase.REFRESHING,
            DeviceSessionRefresh.Outcome.HTTP_REFUSAL, DeviceSessionRefresh.Reason.REAUTHENTICATE)))
        counters.observe(sample(now, DeviceSessionRefresh(DeviceSessionRefresh.Phase.REFRESHING,
            DeviceSessionRefresh.Outcome.COMMITTED)))
        assertEquals(0, counters.snapshot(owner)?.total)
        counters.observe(sample(now, EventDetail.Engine(EngineSignal.READY)))
        assertEquals(1, counters.snapshot(owner)?.total)
    }

    @Test fun acceptanceCountsOnlyNewTypedLifecycleAndEngineEvents() {
        var now = 100L
        val owner = Any()
        val counters = DiagnosticWindowCounters { now }
        val dns = EventDetail.Lifecycle(EventPhase.DEGRADED, EventCode.DNS_TIMEOUT)
        counters.observe(sample(now, dns))
        assertNull(counters.snapshot(owner))
        assertTrue(counters.begin(owner, 120) { true })
        now = 105
        counters.observe(sample(99, dns))
        counters.observe(sample(100, dns))
        counters.observe(sample(106, dns))
        counters.observe(sample(105, EventDetail.Lifecycle(EventPhase.DEGRADED, EventCode.REDACTED)))
        counters.observe(sample(105, dns))
        counters.observe(sample(105, EventDetail.Lifecycle(EventPhase.RECOVERING, EventCode.RETRY_SCHEDULED)))
        counters.observe(sample(105, EventDetail.Engine(EngineSignal.FAILED)))
        val result = checkNotNull(counters.snapshot(owner))
        assertEquals(3, result.total)
        assertEquals(1, result[Category.DNS])
        assertEquals(1, result[Category.RECOVERY])
        assertEquals(1, result[Category.ENGINE_FAILURE])
        assertEquals(0, result[Category.LIFECYCLE])
        val view = result.view()
        assertEquals(Category.entries.size, view.length())
        assertEquals(3, DiagnosticWindowCounters.Snapshot.decode(view).total)
        assertFalse(view.toString().contains("elapsed"))
        assertFalse(view.toString().contains(EventCode.DNS_TIMEOUT.wire))
    }

    @Test fun exactOwnerRetirementAndLeaseBoundaryDropCountersBeforeDisplay() {
        var now = 200L
        var authorized = true
        val owner = Any()
        val replacement = Any()
        val counters = DiagnosticWindowCounters { now }
        val signal = EventDetail.Engine(EngineSignal.READY)
        assertTrue(counters.begin(owner, 210) { authorized })
        now++
        counters.observe(sample(now, signal))
        assertFalse(counters.begin(replacement, 220) { true })
        assertTrue(counters.begin(owner, 220) { true })
        counters.revoke(replacement)
        assertNull(counters.snapshot(replacement))
        assertEquals(1, counters.snapshot(owner)?.total)
        authorized = false
        counters.observe(sample(now, signal))
        assertNull(counters.snapshot(owner))
        assertTrue(counters.begin(replacement, 210) { true })
        now++
        counters.observe(sample(now, signal))
        assertEquals(1, counters.snapshot(replacement)?.total)
        now = 210
        counters.observe(sample(now, signal))
        assertNull(counters.snapshot(replacement))
        val next = Any()
        assertTrue(counters.begin(next, 220) { true })
        counters.revoke(next)
        assertNull(counters.snapshot(next))
    }

    @Test fun counterLimitSaturatesWithoutMutatingEarlierViewOrAcceptingUnknownFields() {
        var now = 300L
        val owner = Any()
        val counters = DiagnosticWindowCounters { now }
        assertTrue(counters.begin(owner, 320) { true })
        now++
        val event = sample(now, EventDetail.Engine(EngineSignal.LEASE_RESTART))
        counters.observe(event)
        val before = checkNotNull(counters.snapshot(owner))
        repeat(DiagnosticWindowCounters.MAX_EVENTS + 10) { counters.observe(event) }
        val after = checkNotNull(counters.snapshot(owner))
        assertEquals(1, before[Category.ENGINE])
        assertEquals(DiagnosticWindowCounters.MAX_EVENTS, after[Category.ENGINE])
        assertEquals(DiagnosticWindowCounters.MAX_EVENTS, after.total)
        assertTrue(after.atLimit)
        assertThrows(IllegalArgumentException::class.java) {
            DiagnosticWindowCounters.Snapshot.decode(after.view().put("raw", "synthetic"))
        }
        assertThrows(IllegalArgumentException::class.java) {
            DiagnosticWindowCounters.Snapshot.decode(after.view().put(Category.DNS.wire, 1))
        }
        assertThrows(IllegalArgumentException::class.java) {
            DiagnosticWindowCounters.Snapshot.decode(after.view().put(Category.DNS.wire, "1"))
        }
        assertThrows(IllegalArgumentException::class.java) {
            DiagnosticWindowCounters.Snapshot.decode(JSONObject())
        }
    }
}
