package io.syn443.policy

import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test

class RouteCheckProfileTest {
    private fun leaf(id:String,method:String="tcp",target:String="$id.example.invalid:443",extra:String="") =
        """{"id":"$id","check":{"method":"$method","target":"$target"$extra}}"""
    private fun profile(leaves:String=leaf("a")+","+leaf("b"),gates:String="[]",stages:String="""[{"any":[{"leaf":"a"},{"leaf":"b"}]}]""") =
        """{"schemaVersion":2,"id":"connectivity","revision":1,"deadlineMs":12000,"leaves":[$leaves],"gates":$gates,"stages":$stages}"""
    private fun rejected(block:()->Unit) {
        try {block();fail("invalid check composition admitted")}
        catch(_:IllegalArgumentException){} catch(_:IllegalStateException){}
    }
    @Test fun sharedClosedProfilesAcceptNineValidAndRejectAllFortyThreeInvalidVectors() {
        val raw=checkNotNull(javaClass.getResourceAsStream("/route-check-profile-v2-vectors.json")).use {it.readBytes().toString(Charsets.UTF_8)}
        // The trusted vector container deliberately carries invalid/unsafe
        // profile numbers. Each case still enters the strict production decoder.
        val vectors=Json.parseToJsonElement(raw).jsonObject
        assertEquals(9,vectors.getValue("validCases").jsonArray.size)
        assertEquals(37,vectors.getValue("invalidCases").jsonArray.size)
        assertEquals(6,vectors.getValue("invalidRawCases").jsonArray.size)
        for(value in vectors.getValue("validCases").jsonArray) {
            val item=RouteCheckProfile.decode(value.jsonObject.getValue("profile").toString())
            assertEquals(item.wireJson(),RouteCheckProfile.decode(item.wireJson()).wireJson())
        }
        for(value in vectors.getValue("invalidCases").jsonArray) rejected {
            RouteCheckProfile.decode(value.jsonObject.getValue("profile").toString())
        }
        for(value in vectors.getValue("invalidRawCases").jsonArray) rejected {
            RouteCheckProfile.decode(value.jsonObject.getValue("raw").jsonPrimitive.content)
        }
    }
    @Test fun successfulLeavesSupportExactlyThePositiveCasesInTheSharedTruthTable() {
        val raw = checkNotNull(javaClass.getResourceAsStream("/route-check-profile-v2-vectors.json"))
            .bufferedReader().use { it.readText() }
        val cases = Json.parseToJsonElement(raw).jsonObject.getValue("truthCases").jsonArray
        assertEquals(51, cases.size)
        for (item in cases) {
            val case = item.jsonObject
            val plan = RouteCheckProfile.decode(case.getValue("profile").toString())
            val passed = case.getValue("leafStates").jsonObject.filterValues { it.jsonPrimitive.content == "TRUE" }.keys
            assertEquals(case.getValue("name").jsonPrimitive.content,
                case.getValue("expected").jsonPrimitive.content == "TRUE", plan.supportsPositiveReport(passed))
        }
    }

    @Test fun ownedSortedLeavesAndCompleteWirePreserveOrderedExpressionsWithoutLeakingTargets() {
        val raw=profile(leaf("b")+","+leaf("a"))
        val value=RouteCheckProfile.decode(raw)
        assertEquals(listOf("a","b"),value.leafIDs())
        assertEquals("connectivity",value.id);assertEquals(1L,value.revision);assertEquals(12000L,value.deadlineMs)
        (value.leafIDs() as MutableList<String>).clear()
        try {(value.methods() as MutableSet<String>).clear()}catch(_:UnsupportedOperationException){}
        assertEquals(listOf("a","b"),value.leafIDs())
        assertEquals(setOf("tcp"),value.methods())
        val wire=Canonical.parse(value.wireJson()).jsonObject
        assertEquals("a",wire.getValue("leaves").jsonArray[0].jsonObject.getValue("id").jsonPrimitive.content)
        assertEquals(Canonical.parse(raw).jsonObject.getValue("stages"),wire.getValue("stages"))
        assertEquals("RouteCheckProfile([redacted])",value.toString())
        assertFalse(value.toString().contains("example.invalid"))
    }
    @Test fun conditionSummaryPreservesMandatoryGatesAndOrderedBoundedPredicates() {
        fun summary(raw: String) = Canonical.parse(RouteCheckProfile.decode(raw).conditionSummary())
        val four = listOf("d", "c", "b", "a").joinToString(",") { leaf(it) }
        assertEquals(Canonical.parse("""{"gates":[3,1],"stages":[{"leaf":4},{"leaf":2}]}"""),
            summary(profile(four, """["c","a"]""", """[{"leaf":"d"},{"leaf":"b"}]""")))
        val three = listOf("c", "b", "a").joinToString(",") { leaf(it) }
        for ((operation, count) in listOf("all" to 3, "any" to 1, "quorum" to 2)) {
            val children = """[{"leaf":"c"},{"leaf":"a"},{"leaf":"b"}]"""
            val stage = if (operation == "quorum") """{"quorum":{"k":2,"of":$children}}""" else """{"$operation":$children}"""
            assertEquals(Canonical.parse("""{"gates":[],"stages":[{"required":$count,"of":[{"leaf":3},{"leaf":1},{"leaf":2}]}]}"""),
                summary(profile(three, stages = "[$stage]")))
        }
        val nested = """[{"all":[{"leaf":"a"},{"any":[{"leaf":"b"},{"all":[{"leaf":"c"},{"leaf":"d"}]}]}]}]"""
        assertEquals(Canonical.parse("""{"gates":[],"stages":[{"required":2,"of":[{"leaf":1},{"required":1,"of":[{"leaf":2},{"required":2,"of":[{"leaf":3},{"leaf":4}]}]}]}]}"""),
            summary(profile(four, stages = nested)))
        assertEquals(Canonical.parse("""{"gates":[1],"stages":[]}"""),
            summary(profile(leaf("a", "tls", "https://secret-target.example.invalid/"), """["a"]""", "[]")))
    }
    @Test fun conditionSummaryContainsOnlyOrdinalsAndCannotMutateOrEvaluateProfile() {
        val vectors = checkNotNull(javaClass.getResourceAsStream("/route-check-profile-v2-vectors.json"))
            .bufferedReader().use { Json.parseToJsonElement(it.readText()).jsonObject }
        for (case in vectors.getValue("validCases").jsonArray) {
            val plan = RouteCheckProfile.decode(case.jsonObject.getValue("profile").toString())
            val wire = plan.wireJson()
            val before = plan.supportsPositiveReport(emptySet())
            val summary = plan.conditionSummary()
            assertTrue(summary.length <= 1024)
            fun closed(value: JsonElement) {
                when (value) {
                    is JsonObject -> { assertTrue(value.keys.all { it in setOf("gates", "stages", "leaf", "required", "of") }); value.values.forEach(::closed) }
                    is JsonArray -> value.forEach(::closed)
                    is JsonPrimitive -> { assertFalse(value.isString); assertTrue(value.int in 1..4) }
                }
            }
            closed(Canonical.parse(summary))
            val detached = Canonical.parse(summary).jsonObject.toMutableMap()
            detached.clear()
            assertEquals(summary, plan.conditionSummary())
            assertEquals(wire, plan.wireJson())
            assertEquals(before, plan.supportsPositiveReport(emptySet()))
            assertFalse(summary.contains("target")); assertFalse(summary.contains("http"))
        }
    }
    @Test fun confirmedCountryRequiresAPassedCountryLeafAndOneUnambiguousClass() {
        fun country(id: String, exit: String) =
            leaf(id, "https_exit_country", "https://$id.example.invalid/", ",\"expected_exit_class\":\"$exit\"")
        val checks = listOf(country("first", "RU"), country("second", "RU"),
            country("remote", "NON_RU"), leaf("ordinary")).joinToString(",")
        val value = RouteCheckProfile.decode(profile(checks,
            """["first","second","remote"]""", """[{"leaf":"ordinary"}]"""))
        assertNull(value.confirmedExitClass(emptySet()))
        assertNull(value.confirmedExitClass(setOf("ordinary", "unrecognized")))
        assertEquals("RU", value.confirmedExitClass(setOf("first", "second", "ordinary")))
        assertEquals("NON_RU", value.confirmedExitClass(setOf("remote")))
        assertNull(value.confirmedExitClass(setOf("first", "remote")))
    }
    @Test fun securityLeavesAreUnconditionalAndPublicIntentRequiresMatchingCountryGate() {
        val country=leaf("country","https_exit_country","https://country.example.invalid/",",\"expected_exit_class\":\"RU\"")
        val value=RouteCheckProfile.decode(profile(country+","+leaf("a"),"[\"country\"]","[{\"leaf\":\"a\"}]"))
        value.requireIntent("RU")
        rejected {value.requireIntent("NON_RU")}; rejected {value.requireIntent("INTERNAL")}
        rejected {RouteCheckProfile.decode(profile()).requireIntent("RU")}
        for(security in listOf(leaf("a","tls","https://tls.example.invalid/"),country.replace("\"id\":\"country\"","\"id\":\"a\""),
            leaf("a","https_exit_ip","https://address.example.invalid/ip",",\"expected_ip\":\"192.0.2.9\""))) {
            rejected {RouteCheckProfile.decode(profile(security+","+leaf("b")))}
        }
        val ipv6=leaf("a","https_exit_ip","https://[2001:db8::1]:443/address",",\"expected_ip\":\"2001:db8::2\"")
        val literal = RouteCheckProfile.decode(profile(ipv6,"[\"a\"]","[]"))
        literal.requireIntent("INTERNAL")
        assertTrue(literal.hasIPv6Target())
        assertTrue(RouteCheckProfile.decode(literal.wireJson()).hasIPv6Target())
        assertTrue(RouteCheckProfile.decode(profile(ipv6.replace("[2001:db8::1]","[::ffff:192.0.2.1]"),"[\"a\"]","[]")).hasIPv6Target())
        val dns = ipv6.replace("[2001:db8::1]:443/address", "a.example.invalid:443/ip:6?q=2001:db8::1")
        assertFalse(RouteCheckProfile.decode(profile(dns,"[\"a\"]","[]")).hasIPv6Target())
        for(ip in listOf("::ffff:192.0.2.1","fe80::1%eth0","999.1.1.1","192.0.2.01")) rejected {
            RouteCheckProfile.decode(profile(ipv6.replace("2001:db8::2",ip),"[\"a\"]","[]"))
        }
    }
    @Test fun sevenNodeDepthFourProgramAndExactIntegerEndpointsStayBounded() {
        val nested="""[{"all":[{"leaf":"a"},{"all":[{"leaf":"b"},{"all":[{"leaf":"c"},{"leaf":"d"}]}]}]}]"""
        val base=profile(listOf("a","b","c","d").joinToString(","){leaf(it)},stages=nested)
        assertEquals(4,RouteCheckProfile.decode(base).leafIDs().size)
        assertEquals(1L,RouteCheckProfile.decode(base.replace("12000","1")).deadlineMs)
        assertEquals(9_007_199_254_740_991L,RouteCheckProfile.decode(base.replace("\"revision\":1","\"revision\":9007199254740991")).revision)
        for(number in listOf("0","12001","12000.0","12e3","\"12000\"","true","null")) rejected {
            RouteCheckProfile.decode(base.replace("\"deadlineMs\":12000","\"deadlineMs\":$number"))
        }
    }
    @Test fun duplicateDefinitionsReferencesAndUnknownOrUnusedLeavesCannotInflateQuorum() {
        rejected {RouteCheckProfile.decode(profile(leaf("a")+","+leaf("b",target="a.example.invalid:443")))}
        rejected {RouteCheckProfile.decode(profile(stages="""[{"quorum":{"k":2,"of":[{"leaf":"a"},{"leaf":"a"}]}}]"""))}
        rejected {RouteCheckProfile.decode(profile(stages="[{\"leaf\":\"a\"}]"))}
        rejected {RouteCheckProfile.decode(profile(stages="[{\"leaf\":\"missing\"}]"))}
    }
    @Test fun originalEngineFieldRetainsDuplicateEscapedAndNumericLexemeGuards() {
        val row="""{"outbound":"entry","required":true,"profile":${profile()}}"""
        val engine="""{"outbounds":[],"route_checks":[$row]}"""
        assertEquals(1,RouteCheckProfiles.inspectEngine("""{"label":"synthetic","revision":1,"enabled":true,"route_checks":[$row]}""").profileCount)
        assertEquals(1,RouteCheckProfiles.inspectEngine(engine.replace("route_checks","route_\\u0063hecks")).profileCount)
        rejected {RouteCheckProfiles.inspectEngine(engine.replace("\"revision\":1","\"revision\":1.0"))}
        rejected {RouteCheckProfiles.inspectEngine(engine.replace("\"revision\":1","\"revision\":1,\"\\u0072evision\":1"))}
        rejected {RouteCheckProfiles.inspectEngine(engine.replace("\"profile\":","\"checks\":[],\"profile\":"))}
        rejected {RouteCheckProfiles.inspectEngine(engine.replace("\"profile\":","\"Profile\":"))}
        rejected {RouteCheckProfiles.inspectEngine(engine.replace("\"route_checks\":", "\"route_checks\":[],\"route_\\u0063hecks\":"))}
        rejected {RouteCheckProfiles.inspectEngine(engine.replace("\"required\":true,",""))}
        for(value in listOf("null","1","\"true\"")) rejected {RouteCheckProfiles.inspectEngine(engine.replace("\"required\":true","\"required\":$value"))}
        for(value in listOf("null","1","\"\"")) rejected {RouteCheckProfiles.inspectEngine(engine.replace("\"outbound\":\"entry\"","\"outbound\":$value"))}
        for(raw in listOf("{", """{"route_checks":[$row""", """{"route_checks":[$row]}trailing""")) rejected {RouteCheckProfiles.inspectEngine(raw)}
    }
    @Test fun profileByteCostAndUnsafePrimitiveTargetsFailBeforeRuntimeConstruction() {
        val cases = checkNotNull(javaClass.getResourceAsStream("/portable-probe-targets.json")).bufferedReader().use {
            Json.parseToJsonElement(it.readText()).jsonObject
        }
        for ((name, count) in mapOf("valid" to 12, "invalid" to 21)) {
            val checks = cases.getValue(name).jsonArray
            assertEquals(count, checks.size)
            checks.forEachIndexed { index, check ->
                val wire = profile("""{"id":"a","check":$check}""", """["a"]""", "[]")
                val result = runCatching { RouteCheckProfile.decode(wire) }
                if (name == "valid") {
                    val saved = Json.parseToJsonElement(result.getOrThrow().wireJson()).jsonObject
                    assertEquals(check, saved.getValue("leaves").jsonArray.single().jsonObject.getValue("check"))
                } else {
                    val error = result.exceptionOrNull()
                    assertTrue("invalid target $index", error is IllegalArgumentException ||
                        error is IllegalStateException || error is java.net.URISyntaxException)
                }
            }
        }
        rejected {RouteCheckProfile.decode(" ".repeat(24001)+profile())}
        rejected {RouteCheckProfile.decode(profile().replace("a.example","a\uD800.example"))}
        rejected {RouteCheckProfiles.inspectEngine("""{"route_checks":[${" ".repeat(24001)}{"outbound":"entry","required":true,"profile":${profile()}}]}""")}
        for(target in listOf("http://a.example.invalid/","https://synthetic@a.example.invalid/","https://a.example.invalid/#","https://a.example.invalid/ bad")) {
            rejected {RouteCheckProfile.decode(profile(leaf("a","tls",target),"[\"a\"]","[]"))}
        }
    }
    @Test fun legacyOrderedArrayHashAndOpaqueMetadataAreNotConvertedIntoVersionTwo() {
        val checks="""[{"method":"tcp","target":"a.example.invalid:443"},{"method":"https_204","target":"https://a.example.invalid/"}]"""
        assertEquals("13e996e1be0a00462e788708fbf2ec92bc5e580c8d66a6980613f8c00bbd7d4e",Policy.hash(checks))
        val old="""{"route_checks":[{"outbound":"entry","checks":$checks}]}"""
        val inspected=RouteCheckProfiles.inspectEngine(old)
        assertEquals(0,inspected.profileCount)
        assertEquals(0,RouteCheckProfiles.inspectEngine(old.replace("\"route_checks\":[","\"route_checks\":["+" ".repeat(24001))).profileCount)
        assertTrue(inspected.hasMethod("tcp"));assertTrue(inspected.hasMethod("https_204"))
        assertFalse(inspected.hasMethod("https_exit_country"))
        assertEquals("RouteCheckInspection([redacted])",inspected.toString())
        assertEquals(checks,Canonical.parse(old).jsonObject.getValue("route_checks").jsonArray[0].jsonObject.getValue("checks").toString())
    }
}
