package io.syn443.identity

import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.*
import org.junit.Test

class TelemetryTest {
    private val owner=Identity.hash("synthetic scope".toByteArray())
    private val other=Identity.hash("another synthetic scope".toByteArray())
    private val now=1_800_000_000_000
    private val key=TechnicalTelemetry.Key(Identity.hash("synthetic session".toByteArray()),52,1,1)
    private fun queued(n:Int,k:TechnicalTelemetry.Key=key,age:Long=0)=TechnicalTelemetry.Queued(k,
        TechnicalTelemetry.Event(Identity.hash("synthetic event $n".toByteArray()),now-age,n.toLong(),0,"vpn","online","wifi"))

    private fun event(n: Int, kind: String, code: String, age: Long = 0): TechnicalTelemetry.Queued {
        val queued = queued(n, age = age)
        return queued.copy(event = queued.event.copy(kind = kind, code = code))
    }

    @Test fun technicalBatchOmitsOptionalFieldsAndRejectsFreeText() {
        val batch=checkNotNull(TechnicalTelemetry.Snapshot(1,owner,listOf(queued(1))).peek(owner))
        val event=Identity.objectJSON(batch.body().decodeToString()).getValue("events").jsonArray.single().jsonObject
        assertEquals(setOf("id","atMs","elapsedMs","networkEpoch","kind","code","mode"),event.keys)
        assertThrows(IllegalArgumentException::class.java){batch.copy(events=listOf(queued(1).event.copy(code="node.example.invalid"))).body()}
        assertThrows(IllegalArgumentException::class.java){batch.copy(events=listOf(queued(1).event.copy(path="node.example.invalid"))).body()}
    }

    @Test fun acknowledgmentRemovesOnlyTheOriginalPrefixAndNeverAnotherScope() {
        val initial=TechnicalTelemetry.Snapshot(1,owner,listOf(queued(1)))
        val sent=checkNotNull(initial.peek(owner))
        val appended=initial.offer(owner,queued(2))
        assertEquals(listOf(queued(2)),appended.acknowledged(owner,sent).entries)
        assertThrows(IllegalArgumentException::class.java){appended.acknowledged(other,sent)}
        assertThrows(IllegalArgumentException::class.java){appended.acknowledged(owner,sent.copy(policyRevision=2))}
        val changed=appended.offer(owner,queued(3,key.copy(policyRevision=2)))
        assertEquals(listOf(queued(1).event,queued(2).event),changed.peek(owner)?.events)
    }

    @Test fun queueCapsBatchesAndExpiresOldEvidenceWithoutReordering() {
        var state=TechnicalTelemetry.Snapshot(1,owner,emptyList())
        for(n in 1..150)state=state.offer(owner,queued(n))
        assertEquals(128,state.entries.size)
        assertEquals(queued(23),state.entries.first())
        assertEquals(32,state.peek(owner)?.events?.size)
        val old=queued(151,age=8*24*60*60*1000L)
        assertFalse(state.offer(owner,old).expired(owner,now).entries.contains(old))
    }

    @Test fun protectedEventsDisplaceTheOldestLowerPriorityWithoutReordering() {
        val first = listOf(event(1, "engine", "java_crash"), event(2, "policy", "committed"),
            queued(3), event(4, "network", "changed"))
        val previous = first + (5..TechnicalTelemetry.MAX_QUEUE).map { queued(it) }
        val initial = TechnicalTelemetry.Snapshot(1, owner, previous)
        val incoming = event(500, "engine", "native_crash")
        val admitted = initial.offer(owner, incoming)
        assertEquals(previous.filterNot { it == first[2] } + incoming, admitted.entries)
        assertEquals(1L, admitted.losses.overflow)
        assertEquals(admitted, admitted.offer(owner, incoming))
    }

    @Test fun refusedCaptureIsCountedOnceAndAcknowledgmentPreservesItsLocalMetadata() {
        val crash = event(1, "engine", "unexpected_exit")
        val changes = (2..TechnicalTelemetry.MAX_QUEUE).map { event(it, "policy", "rolled_back") }
        val initial = TechnicalTelemetry.Snapshot(1, owner, listOf(crash) + changes)
        val routine = queued(500)
        val rejected = initial.capture(owner, listOf(routine, routine), 8, now)
        assertEquals(initial.entries, rejected.entries)
        assertEquals(1L, rejected.losses.overflow)
        assertEquals(8L, rejected.capturedThrough)
        assertEquals(rejected, rejected.capture(owner, listOf(routine), 8, now))
        assertThrows(IllegalArgumentException::class.java) { rejected.capture(other, listOf(routine), 9, now) }
        val nextCrash = event(501, "engine", "native_crash")
        val admitted = rejected.capture(owner, listOf(nextCrash), 9, now)
        assertEquals(listOf(crash) + changes.drop(1) + nextCrash, admitted.entries)
        assertEquals(2L, admitted.losses.overflow)
        val batch = checkNotNull(admitted.peek(owner))
        val acked = admitted.acknowledged(owner, batch)
        assertEquals(admitted.entries.drop(batch.events.size), acked.entries)
        assertEquals(admitted.losses, acked.losses)
        assertEquals(9L, acked.capturedThrough)
    }

    @Test fun sourceGapIsLocalBoundedAndCommittedWithTheCaptureCursor() {
        val initial = TechnicalTelemetry.Snapshot(1, owner, listOf(queued(1)),
            TechnicalTelemetry.Losses(overflow = 2, expired = 1), capturedThrough = 12)
        val row = queued(2)
        val plain = initial.capture(owner, listOf(row), 79, now)
        val captured = initial.capture(owner, listOf(row), 79, now, sourceGap = 3)
        assertEquals(plain.copy(losses = initial.losses.copy(sourceGap = 3)), captured)
        assertArrayEquals(checkNotNull(plain.peek(owner)).body(), checkNotNull(captured.peek(owner)).body())
        assertEquals(captured, captured.capture(owner, listOf(row), 79, now, sourceGap = 3))

        val acknowledged = captured.acknowledged(owner, checkNotNull(captured.peek(owner)))
        val empty = acknowledged.capture(owner, emptyList(), 144, now, sourceGap = 1)
        assertNull(empty.peek(owner))
        assertEquals(144L, empty.capturedThrough)
        assertEquals(4L, empty.losses.sourceGap)
        assertEquals(empty, empty.recordSourceGap(owner, 144, 1))
        assertThrows(IllegalArgumentException::class.java) { empty.capture(other, emptyList(), 209, now, 1) }
        assertThrows(IllegalArgumentException::class.java) { empty.recordSourceGap(other, 209, 1) }
        assertThrows(IllegalArgumentException::class.java) { empty.recordSourceGap(owner, 143, 1) }
        assertThrows(IllegalArgumentException::class.java) { empty.recordSourceGap(owner, 209, 2) }
        assertThrows(IllegalArgumentException::class.java) { empty.capture(owner, emptyList(), 209, now, -1) }
        assertThrows(IllegalArgumentException::class.java) {
            empty.copy(losses = empty.losses.copy(sourceGap = Long.MAX_VALUE)).validate()
        }
    }

    @Test fun captureExpiresBeforeEvictionAndKeepsTheSevenDayAndClockBoundaries() {
        val week = 7 * 24 * 60 * 60 * 1000L
        val stale = event(1, "engine", "native_crash", age = week + 1)
        val currentChanges = (2 until TechnicalTelemetry.MAX_QUEUE).map { event(it, "network", "lost") }
        val initial = TechnicalTelemetry.Snapshot(1, owner, listOf(stale) + currentChanges)
        val atSevenDays = queued(501, age = week)
        val atFutureTolerance = queued(502, age = -300_000)
        val outsideAge = queued(503, age = week + 1)
        val outsideFuture = queued(504, age = -300_001)
        val next = initial.capture(owner, listOf(stale, outsideAge, outsideFuture, atSevenDays, atFutureTolerance), 13, now)
        assertEquals(currentChanges + atSevenDays + atFutureTolerance, next.entries)
        assertEquals(TechnicalTelemetry.Losses(expired = 2, future = 1), next.losses)
        assertEquals(next, next.expired(owner, now))
        val empty = next.expired(owner, now + week + 300_001)
        assertTrue(empty.entries.isEmpty())
        assertEquals(2L + TechnicalTelemetry.MAX_QUEUE, empty.losses.expired)
        assertEquals(13L, empty.capturedThrough)
    }
}
