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
    // Graph and cellular probe semantics are checked by their own validators.
    private fun engine(nodes: String = "$node,$entry") =
        """{"outbounds":[$nodes],"adaptive_routes":{},"cellular_detection":{}}"""

    private fun deny(raw: String) {
        val failure = assertThrows(IllegalArgumentException::class.java) { RestrictedNetBirdPolicy.fromEngine(raw) }
        assertEquals("invalid_netbird_plan", failure.message)
        assertNull(failure.cause)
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
