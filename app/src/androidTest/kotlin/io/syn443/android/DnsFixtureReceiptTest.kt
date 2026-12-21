package io.syn443.android

import io.syn443.android.acceptance.TunnelTrafficProvider
import java.net.DatagramPacket
import org.junit.Assert.assertEquals
import org.junit.Test

class DnsFixtureReceiptTest {
    @Test fun arrivalCannotTurnAnUnanswerableQuestionIntoAReply() {
        fun packet(type: Int, label: String = "probe", offset: Int = 0, trim: Int = 0): DatagramPacket {
            val bytes = ByteArray(12) + byteArrayOf(5) + label.toByteArray() +
                byteArrayOf(7) + "example".toByteArray() + byteArrayOf(7) + "invalid".toByteArray() +
                byteArrayOf(0, 0, type.toByte(), 0, 1)
            bytes[5] = 1
            return DatagramPacket(ByteArray(offset) + bytes, offset, bytes.size - trim)
        }
        for (type in listOf(1, 28)) {
            val valid = packet(type)
            assertEquals(type, TunnelTrafficProvider.fixtureQuestion(valid, "probe"))
            assertEquals(type, TunnelTrafficProvider.prepareReply(valid, "probe"))
            val bad = packet(type)
            bad.data[5] = 0
            assertEquals(type, TunnelTrafficProvider.fixtureQuestion(bad, "probe"))
            assertEquals(0, TunnelTrafficProvider.prepareReply(bad, "probe"))
            assertEquals(type, TunnelTrafficProvider.fixtureQuestion(packet(type, "PROBE", offset = 3), "probe"))
            assertEquals(0, TunnelTrafficProvider.fixtureQuestion(packet(type, trim = 3), "probe"))
            assertEquals(0, TunnelTrafficProvider.fixtureQuestion(packet(type, "other"), "probe"))
        }
        assertEquals(0, TunnelTrafficProvider.fixtureQuestion(packet(15), "probe"))
    }

    @Test fun assertionMetadataAcceptsOnlyOneBoundedFixtureCode() {
        val reply = "Result: Bundle[{udpSockets=nnrnn, udpOverlay=td}]"
        assertEquals("nnrnn", udpTrace(reply, 5))
        assertEquals("td", udpTrace(reply, 2, overlay = true))
        assertEquals("nr", udpTrace("udpSockets=nr", 2))
        for (invalid in listOf("udpSockets=nx-extra", "prefixudpSockets=nr", "udpSockets=nnn",
            "udpSockets=nn, udpSockets=nn", "udpSockets=dd", "udpSockets=9", "udpSockets=")) {
            assertEquals("unknown", udpTrace(invalid, 2))
        }
    }
}
