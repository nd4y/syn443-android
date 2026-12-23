package io.syn443.policy

import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class RouteSelectionProofTest {
    private val checks = mapOf(
        "status" to """{"method":"https_status","target":"https://service.example.invalid/","http_method":"GET","expected_status":200}""",
        "redirect" to """{"method":"https_status","target":"https://service.example.invalid/","http_method":"HEAD","expected_status":302}""",
        "code" to """{"method":"https_status","target":"https://service.example.invalid/","http_method":"GET","expected_status":204}""",
        "tcp" to """{"method":"tcp","target":"service.example.invalid:443"}""",
        "tls" to """{"method":"tls","target":"https://service.example.invalid/"}""",
        "body" to """{"method":"https_body","target":"https://service.example.invalid/","expected_body_sha256":"${Policy.hash("synthetic response")}"}""",
        "empty" to """{"method":"https_204","target":"https://service.example.invalid/check"}""",
        "banner" to """{"method":"ssh_banner","target":"service.example.invalid:22"}""",
        "ip" to """{"method":"https_exit_ip","target":"https://exit.example.invalid/ip","expected_ip":"192.0.2.8"}""",
        "country" to """{"method":"https_exit_country","target":"https://exit.example.invalid/","expected_exit_class":"RU"}""",
    )

    private fun profile(ids: List<String>, stages: String, vararg gates: String): RouteCheckProfile {
        val leaves = ids.joinToString(",") { """{"id":"$it","check":${checks.getValue(it)}}""" }
        val required = gates.joinToString(",") { "\"$it\"" }
        return RouteCheckProfile.decode(
            """{"schemaVersion":2,"id":"selection","revision":1,"deadlineMs":4000,
                "leaves":[$leaves],"gates":[$required],"stages":[$stages]}"""
        )
    }

    private fun diagnosticOnly(plan: RouteCheckProfile, vararg passed: String) {
        // Parsing, the diagnostic predicate and automatic admission are distinct decisions.
        assertTrue(plan.supportsPositiveReport(passed.toSet()))
        assertThrows(IllegalArgumentException::class.java) { plan.requireIntent("INTERNAL") }
        assertTrue(plan.supportsPositiveReport(passed.toSet()))
        assertTrue(RouteCheckProfile.decode(plan.wireJson()).supportsPositiveReport(passed.toSet()))
    }

    @Test fun statusCodesRemainDiagnosticAndDoNotSubstituteForAnExactResponse() {
        for (id in listOf("status", "redirect", "code")) {
            diagnosticOnly(profile(listOf(id), """{"leaf":"$id"}"""), id)
            diagnosticOnly(profile(listOf(id), "", id), id)
        }
        val tcp = profile(listOf("tcp"), """{"leaf":"tcp"}""")
        tcp.requireIntent("INTERNAL")
        assertTrue(tcp.supportsPositiveReport(setOf("tcp")))
        assertFalse(tcp.supportsPositiveReport(emptySet()))
    }

    @Test fun requiredRowsCannotBorrowProofFromAnotherOutbound() {
        val other = """{"outbound":"other","required":true,"checks":[${checks.getValue("body")}]}"""
        fun inspect(plan: String, required: Boolean) {
            val row = """{"outbound":"direct","required":$required,$plan}"""
            RouteCheckProfiles.inspectEngine("""{"route_checks":[$other,$row]}""")
        }
        fun ordered(vararg ids: String) = """"checks":[${ids.joinToString(",") { checks.getValue(it) }}]"""
        fun named(ids: List<String>, condition: String) = """"profile":${profile(ids, condition).wireJson()}"""
        for (id in listOf("status", "redirect", "code")) {
            val pair = listOf(id, "body")
            val children = """[{"leaf":"$id"},{"leaf":"body"}]"""
            val weak = listOf(ordered(id), ordered(id, "tcp", "tls"), named(pair, """{"any":$children}"""),
                named(pair + "tcp", """{"quorum":{"k":2,"of":[{"leaf":"$id"},{"leaf":"tcp"},{"leaf":"body"}]}}"""))
            for (plan in weak) {
                inspect(plan, false)
                assertThrows(IllegalArgumentException::class.java) { inspect(plan, true) }
            }
            inspect(ordered(id, "empty"), true)
            inspect(named(pair, """{"all":$children}"""), true)
            inspect(named(pair + "banner",
                """{"quorum":{"k":2,"of":[{"leaf":"$id"},{"leaf":"body"},{"leaf":"banner"}]}}"""), true)
        }
    }

    @Test fun optionalEvidenceCannotQualifyStatusButAnIndependentRequiredStageCan() {
        val choice = """{"any":[{"leaf":"status"},{"leaf":"body"}]}"""
        diagnosticOnly(profile(listOf("status", "body"), choice), "status")
        diagnosticOnly(profile(listOf("status", "tcp", "body"),
            """{"any":[{"leaf":"tcp"},{"all":[{"leaf":"status"},{"leaf":"body"}]}]}"""), "tcp")
        diagnosticOnly(profile(listOf("status", "tcp", "tls"),
            """{"all":[{"leaf":"status"},{"leaf":"tcp"}]}""", "tls"), "tls", "status", "tcp")
        for (id in listOf("body", "empty", "banner")) {
            val all = profile(listOf("status", id), """{"all":[{"leaf":"status"},{"leaf":"$id"}]}""")
            all.requireIntent("INTERNAL")
            assertFalse(all.supportsPositiveReport(setOf("status")))
            assertTrue(all.supportsPositiveReport(setOf("status", id)))
        }
        val staged = profile(listOf("status", "body", "banner"), """$choice,{"leaf":"banner"}""")
        staged.requireIntent("INTERNAL")
        assertFalse(staged.supportsPositiveReport(setOf("status", "body")))
        assertTrue(staged.supportsPositiveReport(setOf("status", "banner")))
    }

    @Test fun quorumMustForceAtLeastOneStrongObservationWithoutRequiringASingleFixedLeaf() {
        val twoWeak = profile(listOf("status", "tcp", "body"),
            """{"quorum":{"k":2,"of":[{"leaf":"status"},{"leaf":"tcp"},{"leaf":"body"}]}}""")
        diagnosticOnly(twoWeak, "status", "tcp")
        val oneWeak = profile(listOf("status", "banner", "body"),
            """{"quorum":{"k":2,"of":[{"leaf":"status"},{"leaf":"banner"},{"leaf":"body"}]}}""")
        oneWeak.requireIntent("INTERNAL")
        assertFalse(oneWeak.supportsPositiveReport(setOf("status")))
        for (id in listOf("banner", "body")) assertTrue(oneWeak.supportsPositiveReport(setOf("status", id)))
    }

    @Test fun mandatoryEvidenceQualifiesAllAlternativesWithoutBypassingCountryIntent() {
        val choice = """{"any":[{"leaf":"status"},{"leaf":"tcp"}]}"""
        diagnosticOnly(profile(listOf("status", "tcp", "tls"), choice, "tls"), "tls", "tcp")
        val gated = profile(listOf("status", "body"), """{"leaf":"body"}""", "status")
        gated.requireIntent("INTERNAL")
        assertFalse(gated.supportsPositiveReport(setOf("status")))
        assertTrue(gated.supportsPositiveReport(setOf("status", "body")))
        val pinned = profile(listOf("status", "tcp", "ip"), choice, "ip")
        pinned.requireIntent("INTERNAL")
        assertFalse(pinned.supportsPositiveReport(setOf("status", "tcp")))
        assertTrue(pinned.supportsPositiveReport(setOf("status", "ip")))
        assertThrows(IllegalArgumentException::class.java) { pinned.requireIntent("RU") }
        val country = profile(listOf("status", "tcp", "country"), choice, "country")
        country.requireIntent("RU")
        assertTrue(country.supportsPositiveReport(setOf("status", "country")))
        assertThrows(IllegalArgumentException::class.java) { country.requireIntent("NON_RU") }
        assertThrows(IllegalArgumentException::class.java) { country.requireIntent("INTERNAL") }
    }

    @Test fun depthFourAlternativeCannotHideAWeakBranch() {
        fun nested(inner: String) = profile(listOf("tcp", "body", "status", "banner"),
            """{"all":[{"leaf":"tcp"},{"any":[{"leaf":"body"},{"$inner":[{"leaf":"status"},{"leaf":"banner"}]}]}]}""")
        diagnosticOnly(nested("any"), "tcp", "status")
        val guarded = nested("all")
        guarded.requireIntent("INTERNAL")
        assertFalse(guarded.supportsPositiveReport(setOf("tcp", "status")))
        assertTrue(guarded.supportsPositiveReport(setOf("tcp", "status", "banner")))
        assertTrue(guarded.supportsPositiveReport(setOf("tcp", "body")))
    }
}
