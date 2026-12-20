package io.syn443.policy

import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test

class HttpsBodyCheckTest {
    @Test fun exactBodyProofIsStrictForLegacyAndNamedChecks() {
        val target = "https://probe.example.invalid:8443/status?test=%2F"
        val digest = Policy.hash("fixture response")
        val valid = buildJsonObject {
            put("method", "https_body"); put("target", target); put("expected_body_sha256", digest)
        }
        fun engine(check: JsonObject) = """{"route_checks":[{"outbound":"direct","checks":[$check]}]}"""
        fun profile(check: JsonObject) = """{"schemaVersion":2,"id":"availability","revision":1,"deadlineMs":4000,
            "leaves":[{"id":"service","check":$check}],"gates":[],"stages":[{"leaf":"service"}]}"""
        val inspection = RouteCheckProfiles.inspectEngine(engine(valid))
        assertTrue(inspection.hasMethod("https_body"))
        assertFalse(inspection.hasMethod("https_status"))
        val parsed = RouteCheckProfile.decode(profile(valid))
        assertEquals(setOf("https_body"), parsed.methods())
        val leaf = Canonical.parse(parsed.wireJson()).jsonObject.getValue("leaves").jsonArray.single()
        assertEquals(valid, leaf.jsonObject.getValue("check"))
        assertFalse(parsed.supportsPositiveReport(emptySet()))
        assertTrue(parsed.supportsPositiveReport(setOf("service")))
        assertNull(parsed.confirmedExitClass(setOf("service")))
        assertThrows(IllegalArgumentException::class.java) { parsed.requireIntent("RU") }
        for (text in listOf(inspection.toString(), parsed.toString(), parsed.conditionSummary())) {
            assertFalse(text.contains(digest)); assertFalse(text.contains("probe.example.invalid"))
        }

        fun changed(key: String, value: JsonElement) = JsonObject(valid + (key to value))
        val invalid = buildList {
            add(JsonObject(valid - "expected_body_sha256"))
            for (value in listOf(JsonNull, JsonPrimitive(42), JsonPrimitive(""), JsonPrimitive(digest.uppercase()),
                    JsonPrimitive(digest.drop(1)), JsonPrimitive(digest + "0"), JsonPrimitive("g" + digest.drop(1)))) {
                add(changed("expected_body_sha256", value))
            }
            for (value in listOf(JsonNull, JsonPrimitive(""), JsonPrimitive("http://probe.example.invalid/"),
                    JsonPrimitive("https://user@probe.example.invalid/"), JsonPrimitive(target + "#fragment"),
                    JsonPrimitive("https://probe.example.invalid:/"), JsonPrimitive("https://probe.example.invalid/%"))) {
                add(changed("target", value))
            }
            for (field in listOf("http_method", "expected_status", "expected_ip", "expected_exit_class", "headers")) {
                add(changed(field, JsonNull)); add(changed(field, JsonPrimitive("")))
            }
            add(changed("http_method", JsonPrimitive("GET")))
            add(changed("expected_status", JsonPrimitive(200)))
            add(changed("method", JsonPrimitive("https_204")))
            add(changed("method", JsonPrimitive("https_status")))
            add(changed("method", JsonNull))
        }
        for (check in invalid) {
            assertThrows(IllegalArgumentException::class.java) { RouteCheckProfile.decode(profile(check)) }
            val refusal = assertThrows(IllegalArgumentException::class.java) { RouteCheckProfiles.inspectEngine(engine(check)) }
            assertFalse(refusal.toString().contains(digest))
            assertFalse(refusal.toString().contains("probe.example.invalid"))
        }
    }
}
