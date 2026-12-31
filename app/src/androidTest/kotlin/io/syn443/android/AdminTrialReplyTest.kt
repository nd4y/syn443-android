package io.syn443.android

import androidx.test.ext.junit.runners.AndroidJUnit4
import io.syn443.android.vpn.AdminTrialReply
import io.syn443.android.vpn.AdminTrialRequest
import io.syn443.policy.TrustedTime
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.nio.ByteBuffer
import java.nio.ByteOrder

@RunWith(AndroidJUnit4::class)
class AdminTrialReplyTest {
    private fun rejected(raw: ByteArray, now: Long) {
        assertThrows(IllegalArgumentException::class.java) { AdminTrialReply.decode(raw, now) }
        assertTrue(raw.all { it == 0.toByte() })
    }

    private fun wire(until: Long, restore: Long, order: ByteOrder = ByteOrder.BIG_ENDIAN): ByteArray =
        ByteBuffer.allocate(17).order(order).put(2.toByte()).putLong(until).putLong(restore).array()

    @Test fun trialReplyPreservesCanonicalCheckOnlyResults() {
        for (passed in listOf(false, true)) {
            val reply = AdminTrialReply.checked(passed)
            val bytes = reply.encode()
            assertArrayEquals(if (passed) byteArrayOf(1) else byteArrayOf(0), bytes)
            assertArrayEquals(AdminTrialRequest.result(passed), bytes)
            val decoded = AdminTrialReply.decode(bytes, 0)
            assertArrayEquals(byteArrayOf(0), bytes)
            for (value in listOf(reply, decoded)) {
                assertEquals(passed, value.verified)
                assertEquals(0L, value.untilElapsedMs)
                assertEquals(0L, value.restoreUntilElapsedMs)
                assertEquals(passed, AdminTrialRequest.decode(value.encode()))
            }
        }
    }

    @Test fun trialReplyUsesBigEndianAbsoluteCutoffsWithoutExtension() {
        val until = 0x0010_0203_0405_0607L
        val restore = until + 60_000
        val expected = byteArrayOf(2, 0, 16, 2, 3, 4, 5, 6, 7, 0, 16, 2, 3, 4, 5, 0xf0.toByte(), 0x67)
        assertEquals(17, AdminTrialReply.MAX_BYTES)
        val reply = AdminTrialReply.offer(until - 40_000, until, restore)
        val bytes = reply.encode()
        assertArrayEquals(expected, bytes)
        val decoded = AdminTrialReply.decode(bytes, until - 1)
        assertArrayEquals(ByteArray(17), bytes)
        for (value in listOf(reply, decoded)) {
            assertTrue(value.verified)
            assertEquals(until, value.untilElapsedMs)
            assertEquals(restore, value.restoreUntilElapsedMs)
            assertArrayEquals(expected, value.encode())
            assertEquals("AdminTrialReply([redacted])", value.toString())
        }
        rejected(decoded.encode(), until)
        rejected(decoded.encode(), until + 1)
        rejected(wire(until, restore, ByteOrder.LITTLE_ENDIAN), until - 1)
        val oldChannel = decoded.encode()
        assertThrows(IllegalArgumentException::class.java) { AdminTrialRequest.decode(oldChannel) }
        assertArrayEquals(ByteArray(17), oldChannel)
    }

    @Test fun trialReplyRejectsEveryUnknownTagAndWrongLength() {
        val valid = wire(1_000, 61_000)
        for (tag in 0..255) {
            if (tag !in 0..1) rejected(byteArrayOf(tag.toByte()), 0)
            if (tag != 2) rejected(valid.copyOf().apply { this[0] = tag.toByte() }, 0)
        }
        for (size in 0..18) {
            if (size != 17) rejected(valid.copyOf(size), 0)
            if (size != 1) {
                rejected(ByteArray(size), 0)
                rejected(ByteArray(size) { 1 }, 0)
            }
        }
        rejected(valid + valid, 0)
        rejected(ByteArray(4096) { 2 }, 0)
    }

    @Test fun trialReplyEnforcesBothIntervalsAndSafeElapsedBounds() {
        fun invalid(now: Long, until: Long, restore: Long) {
            assertThrows(IllegalArgumentException::class.java) { AdminTrialReply.offer(now, until, restore) }
            rejected(wire(until, restore), now)
        }
        fun valid(now: Long, until: Long, restore: Long) {
            val bytes = AdminTrialReply.offer(now, until, restore).encode()
            val reply = AdminTrialReply.decode(bytes, now)
            assertArrayEquals(ByteArray(17), bytes)
            assertTrue(reply.verified)
            assertEquals(until, reply.untilElapsedMs)
            assertEquals(restore, reply.restoreUntilElapsedMs)
        }
        val max = TrustedTime.MAX
        valid(0, 1, 60_001)
        valid(0, 120_000, 240_000)
        valid(max - 240_000, max - 120_000, max)
        invalid(-1, 1, 60_001)
        invalid(0, 0, 60_000)
        invalid(1, 1, 60_001)
        invalid(2, 1, 60_001)
        invalid(0, 2, 1)
        invalid(0, 1, 1)
        invalid(0, 120_001, 180_001)
        invalid(0, 1, 120_002)
        invalid(max - 60_000, max - 59_999, max + 1)
        invalid(Long.MIN_VALUE, Long.MIN_VALUE + 1, 1)
        invalid(0, Long.MIN_VALUE, Long.MAX_VALUE)
        invalid(Long.MAX_VALUE - 60_001, Long.MAX_VALUE - 60_000, Long.MAX_VALUE)
        invalid(Long.MAX_VALUE, Long.MIN_VALUE, Long.MIN_VALUE + 1)
    }
}
