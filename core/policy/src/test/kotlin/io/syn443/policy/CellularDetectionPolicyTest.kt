package io.syn443.policy

import org.junit.Assert.*
import org.junit.Test

class CellularDetectionPolicyTest {
    private val control = """{"address":"8.8.8.8","hostname":"control.example.invalid","port":443,"path":"/probe"}"""
    private val first = """{"address":"1.1.1.1","hostname":"one.example.invalid","port":443,"path":"/probe"}"""
    private val second = """{"address":"9.9.9.9","hostname":"two.example.invalid","port":443,"path":"/probe","spkiSha256":"${"A".repeat(43)}"}"""
    private val valid = """{"control":$control,"comparisons":[$first,$second]}"""
    private fun deny(raw: String) { assertThrows(IllegalArgumentException::class.java) { CellularDetectionPolicy.parse(raw) } }
    // Public allocation boundaries, generated locally rather than real endpoint fixtures.
    private fun v4(vararg octets: Int) = octets.joinToString(".")

    @Test fun goGrantPreservesIndependentTargetsAndDefensiveMetadata() {
        val parsed = CellularDetectionPolicy.parse(valid)
        assertEquals("8.8.8.8", parsed.control.address)
        assertNull(parsed.control.spkiSha256)
        assertEquals(listOf("one.example.invalid", "two.example.invalid"), parsed.comparisons.map { it.hostname })
        assertEquals("A".repeat(43), parsed.comparisons[1].spkiSha256)
        assertEquals(Policy.hash(Canonical.encode(Canonical.parse(valid))), parsed.contentHash)
        val bytes = parsed.control.addressBytes(); bytes[0] = 0
        assertArrayEquals(byteArrayOf(8,8,8,8), parsed.control.addressBytes())
        assertThrows(UnsupportedOperationException::class.java) { (parsed.comparisons as MutableList<*>).clear() }
        assertEquals("CellularDetectionPolicy([redacted])", parsed.toString())
        assertEquals("CellularProbeEndpoint([redacted])", parsed.control.toString())
    }

    @Test fun numericAddressAdmissionMatchesGoPublicExclusionsWithoutNameResolution() {
        for (address in listOf("8.8.4.4", "100.63.255.255", "100.128.0.1", "192.0.1.1", "198.20.0.1",
            "2001:4860::8888", "2001:4860::8.8.8.8", "2606:4700:4700::1111"))
            assertNotNull(CellularDetectionPolicy.parse(valid.replace("8.8.8.8", address)))
        for (address in listOf("", "resolver.example.invalid", "8.8.8", "08.8.8.8", v4(127,0,0,1), v4(0,8,8,8),
            v4(10,0,0,1), v4(100,64,0,1), v4(100,127,255,255), v4(169,254,169,254), v4(172,16,0,1), v4(172,31,255,255),
            v4(192,168,1,1), v4(192,0,0,1), v4(192,0,2,1), v4(198,18,0,1), v4(198,19,255,255), v4(198,51,100,1),
            v4(203,0,113,1), v4(224,0,0,1), v4(240,0,0,1), v4(255,255,255,255), "::", "::1", "fc00::1", "fe80::1",
            "ff02::1", "2001::1", "2001:db8::1", "2002::1", "::ffff:8.8.8.8", "::FFFF:0808:0808",
            "2001:4860::8.008.8.8", "2001:4860:::1", "2001:4860::1%zone", "[2001:4860::1]"))
            deny(valid.replace("8.8.8.8", address))
    }

    @Test fun closedFieldsIntegerPinAndTargetShapeRejectMalformedWire() {
        for (raw in listOf(valid.replace(first + ",", ""), valid.replace("1.1.1.1", "8.8.8.8"),
            valid.replace("one.example.invalid", "control.example.invalid"), valid.replace("control.example.invalid", "8.8.8.8"),
            valid.replace("control.example.invalid", "a.localhost"), valid.replace("control.example.invalid", "UPPER.example.invalid"),
            valid.replace("\"port\":443", "\"port\":\"443\""), valid.replace("\"port\":443", "\"port\":443.0"),
            valid.replace("\"port\":443", "\"port\":true"), valid.replace("\"port\":443", "\"port\":0"),
            valid.replace("\"port\":443", "\"port\":65536"), valid.replace("\"port\":443", "\"port\":443,\"port\":444"),
            valid.replace("\"port\":443", "\"port\":443,\"redirect\":true"),
            valid.replace("\"${"A".repeat(43)}\"", "null"), valid.replace("\"${"A".repeat(43)}\"", "\"\""),
            valid.replace("A".repeat(43), "A".repeat(42) + "B"), valid.replace("A".repeat(43), "A".repeat(42) + "="))) deny(raw)
        for (path in listOf("", "probe", "//other", "/a//b", "/a/../probe", "/./probe", "/probe?x=y",
            "/probe#fragment", "/%2fprobe", "/white space", "/кириллица", "/" + "a".repeat(128)))
            deny(valid.replace("/probe", path))
        for (path in listOf("/", "/a/", "/A-._~/b1", "/" + "a".repeat(127)))
            assertNotNull(CellularDetectionPolicy.parse(valid.replace("/probe", path)))
    }

    @Test fun grantRawSizeAndRootExtractionRemainBounded() {
        val exact = valid.dropLast(1) + " ".repeat(4096 - valid.length) + "}"
        assertEquals(4096, exact.length)
        assertNotNull(CellularDetectionPolicy.parse(exact))
        deny(exact.dropLast(1) + " }")
        assertNotNull(CellularDetectionPolicy.fromEngine("""{"cellular_detection":$exact,"other":0.5}"""))
        assertThrows(IllegalArgumentException::class.java) {
            CellularDetectionPolicy.fromEngine("""{"cellular_detection":${exact.dropLast(1) + " }"}}""")
        }
        assertNull(CellularDetectionPolicy.fromEngine("""{"other":0.5}"""))
        assertNotNull(CellularDetectionPolicy.fromEngine("""{"cellular\u005fdetection":$valid}"""))
        assertThrows(IllegalArgumentException::class.java) {
            CellularDetectionPolicy.fromEngine("""{"cellular_detection":$valid,"cellular\u005fdetection":$valid}""")
        }
        deny("""{"control":$control,"control":$control,"comparisons":[$first,$second]}""")
    }

    @Test fun canonicalIPv6AliasesCannotMasqueradeAsIndependentTargets() {
        val ipv6 = valid.replace("8.8.8.8", "2001:4860::8888")
        deny(ipv6.replace("1.1.1.1", "2001:4860:0000:0000:0000:0000:0000:8888"))
        deny(ipv6.replace("1.1.1.1", "2001:4860::" + v4(0,0,136,136)))
        assertEquals(16, CellularDetectionPolicy.parse(ipv6).control.addressBytes().size)
    }
}
