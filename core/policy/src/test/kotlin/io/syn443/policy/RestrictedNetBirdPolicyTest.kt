package io.syn443.policy

import java.util.Base64
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.*
import org.junit.Test

class RestrictedNetBirdPolicyTest {
    private val reference = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32))
    private val managed = """{"overlayId":"Mesh-A","resourceId":"provider","networkId":"inside","identityEpoch":1,"setupReference":"$reference","setupVersion":1}"""
    private val node = """{"type":"netbird","tag":"Mesh-A","management_url":"https://overlay.example.invalid","managed":$managed,"connection_mode":"direct","restricted_detour":"Exit_2"}"""
    private val entry = """{"type":"vless","tag":"Exit_2"}"""
    private val origin = "https://overlay.example.invalid"
    private val addressField = "\"direct_return_ipv4\":\"8.8.4.4\""
    private val withReturn = node.dropLast(1) + ",$addressField}"
    // Graph and cellular probe semantics are checked by their own validators.
    private fun engine(nodes: String = "$node,$entry") =
        """{"outbounds":[$nodes],"adaptive_routes":{},"cellular_detection":{}}"""

    private fun deny(raw: String) {
        val failure = assertThrows(IllegalArgumentException::class.java) { RestrictedNetBirdPolicy.fromEngine(raw) }
        assertEquals("invalid_netbird_plan", failure.message)
        assertNull(failure.cause)
    }

    @Test fun localHoldMarkersNeverAuthorizeTheirOwnLaunch() {
        for (key in listOf("hold_for_path", "holdForPath", "HOLD-FOR-PATH",
                "hold_identity_evidence", "holdIdentityEvidence", "HOLD-IDENTITY-EVIDENCE")) {
            assertTrue(RestrictedNetBirdPolicy.isHoldField(key))
            val field = "\"$key\":true"
            deny(engine(withReturn.dropLast(1) + ",$field},$entry"))
            deny(engine().dropLast(1) + ",\"a\":{$field},\"a\":{}}")
            deny("{\"nested\": [{$field}]}")
            deny("{\"\\u0068" + key.lowercase().drop(1) + "\":false}")
            assertNull(RestrictedNetBirdPolicy.fromEngine("{\"text\":\"$key\"}"))
        }
    }

    @Test fun optionalDirectReturnBindsCanonicalDnsOriginAndPublicIPv4() {
        val legacy = requireNotNull(RestrictedNetBirdPolicy.fromEngine(engine()))
        assertNull(legacy.directReturnIPv4)
        assertEquals(origin, legacy.managementOrigin)
        for (old in listOf("$origin:8443/", "https://8.8.4.4", "https://host")) {
            val prior = requireNotNull(RestrictedNetBirdPolicy.fromEngine(engine().replace(origin, old)))
            assertNull(prior.directReturnIPv4)
            assertEquals(old, prior.managementOrigin)
        }
        val longestHost = List(3) { "a".repeat(63) }.joinToString(".") + "." + "b".repeat(61)
        assertEquals(253, longestHost.length)
        for (url in listOf(origin, "https://a.b", "https://3a-b.sub.t1", "https://$longestHost")) {
            val raw = withReturn.replace(origin, url)
            for (target in listOf(
                RestrictedNetBirdPolicy.parseOutbound(Canonical.parse(raw).jsonObject),
                requireNotNull(RestrictedNetBirdPolicy.fromEngine(engine("$entry,$raw"))),
            )) {
                assertEquals(url, target.managementOrigin)
                assertEquals("8.8.4.4", target.directReturnIPv4)
                assertEquals("Exit_2", target.restrictedDetour)
                assertEquals("RestrictedNetBirdPolicy([redacted])", target.toString())
            }
        }
    }

    @Test fun directReturnRejectsPrivateMalformedAndNonIPv4Targets() {
        val raw = engine("$withReturn,$entry")
        for (value in listOf("null", "false", "8", "[]", "{}", "\"\""))
            deny(raw.replace("\"8.8.4.4\"", value))
        fun v4(vararg octets: Int) = octets.joinToString(".")
        for (address in listOf(
            "8.8.4.4 ", " 8.8.4.4", "8.8.4.4:443", "8.8.4.4/32", "8.8.4.4.", "8.8.4", "8..4.4",
            "8.008.4.4", "8.8.4.04", "8.8.4.256", "+8.8.4.4", "0x08.8.4.4", "overlay.example.invalid",
            "::1", "2001:4860::1", "::ffff:8.8.4.4", "[2001:4860::1]",
            v4(0,0,0,0), v4(10,0,0,1), v4(100,64,0,0), v4(100,127,255,255), v4(127,0,0,1),
            v4(169,254,169,254), v4(172,16,0,0), v4(172,31,255,255), v4(192,168,0,1), v4(192,0,0,1),
            v4(192,0,2,1), v4(198,18,0,0), v4(198,19,255,255), v4(198,51,100,1), v4(203,0,113,1),
            v4(224,0,0,0), v4(240,0,0,0), v4(255,255,255,255),
        )) deny(raw.replace("8.8.4.4", address))
    }

    @Test fun directReturnRejectsAmbiguousOriginsAndNonDnsNames() {
        val raw = engine("$withReturn,$entry")
        val tooLong = List(3) { "a".repeat(63) }.joinToString(".") + "." + "b".repeat(62)
        for (url in listOf(
            "$origin/", "$origin:443", "$origin:0443", "$origin:8443", "$origin?", "$origin#",
            "$origin/path", "$origin.", "https://user@overlay.example.invalid", "https://a.localhost",
            "https://Overlay.example.invalid", "https://host", "https://a.3b", "https://a.123",
            "https://a.-b", "https://a-.b", "https://a..b", "https://a_b.example", "https://пример.invalid",
            "https://8.8.4.4", "https://[2001:4860::1]", "https://$tooLong", "https://" + "a".repeat(64) + ".b",
        )) deny(raw.replace(origin, url))
    }

    @Test fun directReturnMarkerCannotEscapeItsManagedRestrictedOutbound() {
        val escaped = addressField.replace("direct_return_ipv4", """direct\u005freturn\u005fipv4""")
        val raw = engine("$withReturn,$entry")
        assertEquals("8.8.4.4", RestrictedNetBirdPolicy.fromEngine(raw.replace(addressField, escaped))?.directReturnIPv4)
        val full = "direct_return_ipv4".map { "\\u" + it.code.toString(16).padStart(4, '0') }.joinToString("")
        assertEquals("8.8.4.4", RestrictedNetBirdPolicy.fromEngine(raw.replace("direct_return_ipv4", full))?.directReturnIPv4)
        val ordinary = withReturn.replace(",\"restricted_detour\":\"Exit_2\"", "")
        deny(engine("$ordinary,$entry"))
        deny(engine(ordinary.replace("direct_return_ipv4", full)))
        deny(engine("$ordinary,$entry").replace("\"direct\"", "\"vless\""))
        deny(raw.replace("\"direct\"", "\"vless\""))
        deny(raw.replace(addressField, "$addressField,$escaped"))
        deny(engine().dropLast(1) + ",$addressField}")
        deny(engine(node + "," + entry.dropLast(1) + ",$addressField}"))
        deny(engine().dropLast(1) + ",\"route\":{$escaped},\"route\":{}}")
        deny(raw.dropLast(1) + ",\"route\":{$addressField}}")
        for (alias in listOf("DIRECT_RETURN_IPV4", "directReturnIPv4", "direct-return-ipv4",
            """d\u0130rect_return_ipv4""", """direct_return_\u0131pv4""", "DırectReturnİPv4")) {
            deny(raw.replace("direct_return_ipv4", alias))
            deny("""{"nested":{"$alias":null}}""")
        }
        assertNull(RestrictedNetBirdPolicy.fromEngine("""{"note":"direct_return_ipv4","other":"directReturnIPv4"}"""))
    }

    @Test fun onlyOneManagedDirectNodeCanNameTheRestrictedPath() {
        val parsed = requireNotNull(RestrictedNetBirdPolicy.fromEngine(engine()))
        assertEquals("Mesh-A", parsed.overlayTag)
        assertEquals("Exit_2", parsed.restrictedDetour)
        assertEquals("RestrictedNetBirdPolicy([redacted])", parsed.toString())
        for (timeout in listOf(2, 30)) {
            val extended = node.dropLast(1) + ""","hostname":"synthetic-peer","direct_ice_timeout_seconds":$timeout}"""
            assertEquals(parsed.restrictedDetour, RestrictedNetBirdPolicy.parseOutbound(Canonical.parse(extended).jsonObject).restrictedDetour)
        }
        for (bad in listOf(
            node.replace("\"direct\"", "\"vless\""), node.replace("\"direct\"", "\"Direct\""),
            node.replace("\"connection_mode\":\"direct\",", ""), node.replace("netbird", "NetBird"),
            node.replace("netbird", "vless"), node.replace("netbird", "tailscale"),
            node.replace("https://", "http://"), node.replace("https://", "https://local@"),
            node.replace(".invalid", ".invalid/foreign"), node.replace("management_url", "Management_URL"),
            node.replace("\"managed\":$managed,", ""), node.replace("managed", "Managed"),
            node.replace(managed, "null"), node.replace(managed, "{}"),
        )) deny(engine("$bad,$entry"))
        for (extra in listOf(
            "\"detour\":\"\"", "\"detour\":null", "\"Detour\":\"Exit_2\"", "\"setup_key\":\"\"",
            "\"SETUP_KEY\":null", "\"state_directory\":\"\"", "\"managed_namespace\":\"local\"",
            "\"credential_pending\":false", "\"recover_existing\":true", "\"hostname\":null",
            "\"direct_ice_timeout_seconds\":1", "\"direct_ice_timeout_seconds\":31",
            "\"direct_ice_timeout_seconds\":\"8\"", "\"connection_Mode\":\"direct\"",
        )) deny(engine(node.dropLast(1) + ",$extra},$entry"))
        val second = node.substringBefore(",\"restricted_detour\"").replace("Mesh-A", "Mesh-B") + "}"
        for (other in listOf(second, second.replace("netbird", "NetBird"),
            """{"type":"vless","managed":$managed}""", """{"type":"vless","State_Directory":null}"""))
            deny(engine("$other,$node,$entry"))
    }

    @Test fun bothTagsAndSignedIdentityHaveExactTypesAndBounds() {
        for (tag in listOf("Z", "_", "-", "Exit_2", "X".repeat(64))) {
            assertTrue(RestrictedNetBirdPolicy.isGraphTag(tag))
            assertEquals(tag, RestrictedNetBirdPolicy.fromEngine(engine().replace("Exit_2", tag))?.restrictedDetour)
        }
        for (tag in listOf("", " ", "direct", "syn443_", "syn443_reserved", "a.b", "a/b", "e ", "Х", "x".repeat(65))) {
            assertFalse(RestrictedNetBirdPolicy.isGraphTag(tag))
            deny(engine().replace("Exit_2", tag))
            deny(engine(node.replace("\"tag\":\"Mesh-A\"", "\"tag\":\"$tag\"")))
        }
        deny(engine().replace("Exit_2", "Mesh-A"))
        for (atom in listOf("null", "0", "false", "[]", "{}")) deny(engine().replace("\"Exit_2\"", atom))
        for (name in listOf("setupVersion", "identityEpoch")) {
            for (value in listOf("0", "-1", "null", "\"1\"", "1.0", "9007199254740992"))
                deny(engine().replace("\"$name\":1", "\"$name\":$value"))
            assertNotNull(RestrictedNetBirdPolicy.fromEngine(engine().replace("\"$name\":1", "\"$name\":9007199254740991")))
        }
        for (value in listOf("", reference.dropLast(1), reference.dropLast(1) + "B", reference + "="))
            deny(engine().replace(reference, value))
        deny(engine().replace("setupReference", "SetupReference"))
        deny(engine().replace("networkId", "other"))
        deny(engine().replace(managed, managed.dropLast(1) + ",\"local\":true}"))
    }

    @Test fun rawMarkerCannotHideBehindAliasesDuplicatesOrForeignObjects() {
        assertNotNull(RestrictedNetBirdPolicy.fromEngine(engine().replace("restricted_detour", """restricted\u005fdetour""")))
        for (alias in listOf("Restricted_Detour", "RESTRICTED_DETOUR", """\u0052estricted_detour"""))
            deny(engine().replace("restricted_detour", alias))
        val field = "\"restricted_detour\":\"Exit_2\""
        val plain = node.replace(",$field", "")
        deny(engine("$plain," + entry.dropLast(1) + ",$field}"))
        deny(engine("$plain,$entry").dropLast(1) + ",$field}")
        deny(engine("$plain,$entry").dropLast(1) + ",\"route\":{\"nested\":[$node]}}")
        deny(engine("$plain,$entry").dropLast(1) + ",\"route\":{$field},\"route\":{}}")
        deny(engine().replace(field, "$field," + field.replace("_detour", """\u005fdetour""")))
        deny(engine().replace("outbounds", "Outbounds"))
        for (alias in listOf("Outbounds", "Adaptive_Routes", "Cellular_Detection"))
            deny(engine().dropLast(1) + ",\"$alias\":null}")
        deny(engine().replace("adaptive_routes", "ordinary"))
        deny(engine().replace("cellular_detection", "ordinary"))
        deny(engine().replace("\"type\":\"netbird\"", "\"type\":\"socks\",\"type\":\"netbird\""))
        deny(engine().dropLast(1) + ",\"route\":{$field}}")
    }

    @Test fun legacyEnginesKeepTheirOwnLimitsAndMarkerValuesAreNotFields() {
        val values = List(129) { "0.5" }.joinToString(",")
        assertNull(RestrictedNetBirdPolicy.fromEngine("""{"values":[$values],"tag":"restricted_detour"}"""))
        assertNull(RestrictedNetBirdPolicy.fromEngine("""{"literal":"\"restricted_detour\":null","value":"\u0078"}"""))
        val exact = engine().padEnd(262_144)
        assertNotNull(RestrictedNetBirdPolicy.fromEngine(exact))
        deny(exact + " ")
    }
}
