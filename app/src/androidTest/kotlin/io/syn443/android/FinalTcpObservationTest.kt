package io.syn443.android

import io.syn443.android.vpn.FinalTcpObservation
import io.syn443.android.vpn.NetworkApplyTiming
import org.junit.Assert.*
import org.junit.Test

class FinalTcpObservationTest {
    private val first = NetworkApplyTiming.Owner("private-session-marker", 3, 5)

    @Test fun epochScopedSerialIsAnonymousAndUnknownDoesNotCountAsAnotherSelection() {
        val samples = FinalTcpObservation()
        fun view(now: Long) = checkNotNull(samples.read(first, 3, 5, now))
        assertNull(samples.read(first, 3, 5, 100))
        samples.observe(first, first, 100, 1, 100)
        val result = view(101)
        assertEquals(setOf("networkEpoch", "sampledElapsedMs", "serial"), result.keys().asSequence().toSet())
        assertEquals(5L, result.getLong("networkEpoch"))
        assertEquals(100L, result.getLong("sampledElapsedMs"))
        assertEquals(1L, result.getLong("serial"))
        assertFalse(result.toString().contains(first.session))
        result.put("serial", 100)
        assertEquals(1L, view(101).getLong("serial"))
        samples.observe(first, first, 102, 2, 102)
        samples.observe(first, first, 101, 3, 103)
        assertEquals(2L, view(103).getLong("serial"))
        samples.observe(first, first, 104, 0, 104)
        samples.observe(first, first, 105, 1, 105)
        assertEquals(0L, view(105).getLong("serial"))
        samples.observe(first, first, 106, 2, 106)
        assertEquals(2L, view(106).getLong("serial"))
        samples.clear()
        assertNull(samples.read(first, 3, 5, 106))
    }

    @Test fun staleOwnerNetworkOrIntentCannotReadOrReplaceTheCurrentSample() {
        val samples = FinalTcpObservation()
        samples.observe(first, first, 100, 4, 101)
        for (other in listOf(first.copy(session = "other"), first.copy(generation = 4), first.copy(epoch = 6))) {
            samples.observe(other, first, 102, 9, 102)
            samples.observe(first, other, 102, 8, 102)
            assertNull(samples.read(other, other.generation, other.epoch, 103))
        }
        samples.observe(first, null, 103, 10, 103)
        assertNull(samples.read(null, 3, 5, 104))
        assertNull(samples.read(first, 4, 5, 104))
        assertNull(samples.read(first, 3, 6, 104))
        assertEquals(4L, samples.read(first, 3, 5, 104)!!.getLong("serial"))
        val next = first.copy(epoch = 6)
        samples.observe(next, next, 105, 1, 105)
        assertEquals(1L, samples.read(next, 3, 6, 105)!!.getLong("serial"))
        assertNull(samples.read(first, 3, 5, 105))
    }

    @Test fun delayedReceiptsAndFutureTimesFailClosedAtTheElapsedClockBoundary() {
        val samples = FinalTcpObservation()
        samples.observe(first, first, 100, 1, 20_101)
        samples.observe(first, first, 101, -1, 101)
        samples.observe(first, first, 102, 2, 101)
        samples.observe(first, first, Long.MIN_VALUE, 2, Long.MAX_VALUE)
        assertNull(samples.read(first, 3, 5, 103))
        samples.observe(first, first, 100, 1, 20_100)
        assertNull(samples.read(first, 3, 5, 99))
        assertNotNull(samples.read(first, 3, 5, 20_100))
        assertNull(samples.read(first, 3, 5, 20_101))
    }
}
