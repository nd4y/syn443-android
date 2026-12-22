package io.syn443.policy

import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.*
import org.junit.Test

class AdaptivePolicyTest {
    private val now = 1_700_000_000_000L
    private val key = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    private val roots = mapOf("adaptive-test" to Base64.getEncoder().encodeToString(key.public.encoded))
    private val thumb = enc(ByteArray(32) { 7 })
    private val httpCatalogue = """{"hop":{"server":"192.0.2.1","server_port":443,"tag":"hop","type":"http"}}"""
    private val xmuxOutbound = """{"server":"192.0.2.1","server_port":443,"tag":"hop","transport":{"type":"xhttp","xmux":{}},"type":"vless","uuid":"00000000-0000-4000-8000-000000000001"}"""
    private fun enc(raw: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(raw)
    private fun engine(country: Boolean = false, catalogue: String = httpCatalogue, outer: String? = null): String {
        val intent = if (country) "RU" else "INTERNAL"
        val graph = """{"edges":[],"groups":[{"features":["TCP","IPV4"],"id":"inside","intent":"$intent","templates":["one"]}],"hops":[{"entryModes":["WIFI"],"exitClass":"$intent","features":["TCP","IPV4"],"id":"hop"}],"schemaVersion":1,"templates":[{"id":"one","slots":[["hop"]]}]}"""
        val wire = """{"catalogueB64":"${enc(catalogue.toByteArray())}","graphB64":"${enc(graph.toByteArray())}","groups":{"inside":"managed-inside"},"schemaVersion":1}"""
        val check = if (country) """{"method":"https_exit_country","target":"https://country.example.invalid/","expected_exit_class":"RU"}"""
            else """{"method":"tcp","target":"192.0.2.7:22"}"""
        val outbounds = listOfNotNull("""{"type":"syn443-adaptive","tag":"managed-inside","group":"inside"}""", outer)
            .joinToString(",")
        return """{"outbounds":[$outbounds],"route":{"final":"managed-inside"},"route_checks":[{"outbound":"managed-inside","checks":[$check]}],"adaptive_routes":$wire}"""
    }
    private fun payload(config: String = engine()): Payload = Payload(
        schemaVersion = 2, revision = 1, securityEpoch = 0, revocationFloor = 0,
        targetDevice = "adaptive-device", audience = "syn443-device", issuedAtMs = now - 1000,
        notBeforeMs = now - 1000, refreshAfterMs = now + 300000, offlineUntilMs = now + 600000,
        requiredCapabilities = listOf("engine-config.v1", "tun.lease.v1", "policy.keybound.v2", "route.health.v1", Policy.ROUTE_DECISION, Policy.ROUTE_ADAPTIVE_TCP),
        algorithmRevision = Policy.ADAPTIVE_ALGORITHM, engineConfigB64 = enc(config.toByteArray()), contentHash = Policy.hash(config),
        activation = Gate(30, false, listOf(Check("internet", "https_204", "https://health.example.invalid/generate_204"))), keyThumbprint = thumb,
    )
    private fun sign(payload: Payload): String {
        val header = """{"alg":"ES256","kid":"adaptive-test","typ":"syn443-policy+jws"}"""
        val text = Canonical.encode(Canonical.parse(Policy.json.encodeToString(payload)))
        val input = enc(header.toByteArray()) + "." + enc(text.toByteArray())
        val signature = Signature.getInstance("SHA256withECDSAinP1363Format").run { initSign(key.private); update(input.toByteArray()); sign() }
        return input + "." + enc(signature)
    }
    private fun verify(payload: Payload): Verified = Policy.verifyBound(sign(payload), roots, "adaptive-device", thumb, now)
    private fun rejected(action: () -> Unit) {
        try { action(); fail("invalid adaptive policy acquired authority") }
        catch (_: IllegalArgumentException) { }
        catch (_: NoSuchElementException) { }
    }
    private fun withEngine(payload: Payload, engine: String): Payload = payload.copy(engineConfigB64 = enc(engine.toByteArray()), contentHash = Policy.hash(engine))

    private val cellularGrant = """{"control":{"address":"8.8.8.8","hostname":"control.example.invalid","port":443,"path":"/probe"},"comparisons":[{"address":"1.1.1.1","hostname":"one.example.invalid","port":443,"path":"/probe"},{"address":"9.9.9.9","hostname":"two.example.invalid","port":443,"path":"/probe"}]}"""
    private fun cellularEngine(grant: String = cellularGrant) = engine().dropLast(1) + ",\"cellular_detection\":" + grant + "}"

    private fun managedEngine(mode: String, extra: String): String {
        val reference = enc(ByteArray(32) { 3 })
        val managed = """{"overlayId":"mesh","networkId":"inside","resourceId":"fixture","identityEpoch":1,"setupReference":"$reference","setupVersion":1}"""
        val entry = """{"type":"vless","tag":"Exit_1","server":"192.0.2.7","server_port":443,"uuid":"00000000-0000-4000-8000-000000000001"}"""
        val node = """{"type":"netbird","tag":"Mesh","connection_mode":"$mode","management_url":"https://mesh.example.invalid","managed":$managed$extra}"""
        return engine(outer = "$entry,$node").dropLast(1) + ",\"cellular_detection\":" + cellularGrant + "}"
    }

    private val prerequisites = listOf("netbird.direct", "netbird.vless",
        "overlay.credentials.v1", Policy.CELLULAR_DETECTION)

    private fun returnEngine() = managedEngine("direct", ",\"restricted_detour\":\"Exit_1\",\"direct_return_ipv4\":\"8.8.4.4\"")
    private fun returnPolicy(engine: String = returnEngine()) = payload(engine).let {
        it.copy(requiredCapabilities = it.requiredCapabilities + prerequisites + Policy.NETBIRD_RESTRICTED)
    }
    private fun verifyRestricted(candidate: Payload) =
        Policy.verifyRestrictedBound(sign(candidate), roots, "adaptive-device", thumb, now)

    @Test fun signedRestrictedBoundAdmitsOnlyTheExplicitReaderAndKeepsOrdinaryPolicies() {
        val candidate = returnPolicy()
        val envelope = sign(candidate)
        val verified = Policy.verifyRestrictedBound(envelope, roots, "adaptive-device", thumb, now)
        assertEquals(envelope, verified.envelope)
        assertEquals(candidate, verified.payload)
        assertEquals(returnEngine(), verified.engineConfig)
        assertEquals(2, requireNotNull(verified.cellularDetection).comparisons.size)
        val plan = requireNotNull(verified.restrictedNetBird)
        assertEquals("Mesh", plan.overlayTag)
        assertEquals("Exit_1", plan.restrictedDetour)
        assertEquals("https://mesh.example.invalid", plan.managementOrigin)
        assertEquals("8.8.4.4", plan.directReturnIPv4)
        assertFalse(Policy.NETBIRD_RESTRICTED in Policy.capabilities)
        rejected { Policy.verify(envelope, roots, "adaptive-device", now) }
        rejected { Policy.verifyBound(envelope, roots, "adaptive-device", thumb, now) }
        for (ordinary in listOf(payload(), returnPolicy(managedEngine("direct", "")).copy(
            requiredCapabilities = candidate.requiredCapabilities - Policy.NETBIRD_RESTRICTED))) {
            val raw = sign(ordinary)
            val legacy = Policy.verifyBound(raw, roots, "adaptive-device", thumb, now)
            val current = Policy.verifyRestrictedBound(raw, roots, "adaptive-device", thumb, now)
            assertEquals(legacy.payload, current.payload)
            assertEquals(legacy.engineConfig, current.engineConfig)
            assertNull(current.restrictedNetBird)
        }
    }

    @Test fun signedRestrictedBoundRequiresTargetDetectorAndExactCapabilities() {
        val candidate = returnPolicy()
        val raw = returnEngine()
        for (missing in candidate.requiredCapabilities) {
            rejected { verifyRestricted(candidate.copy(requiredCapabilities = candidate.requiredCapabilities - missing)) }
        }
        for (extra in listOf(Policy.NETBIRD_RESTRICTED, "netbird.restricted.v2", Policy.ROUTE_XHTTP_XMUX)) {
            rejected { verifyRestricted(candidate.copy(requiredCapabilities = candidate.requiredCapabilities + extra)) }
        }
        val withoutDetector = raw.replace(",\"cellular_detection\":" + cellularGrant, "")
        for (bad in listOf(
            managedEngine("direct", ""), managedEngine("direct", ",\"restricted_detour\":\"Exit_1\""),
            raw.replace("8.8.4.4", "127.0.0.1"), raw.replace("\"8.8.4.4\"", "null"),
            raw.replace("8.8.8.8", "127.0.0.1"), withoutDetector,
            raw.replace("\"graphB64\":\"", "\"graphB64\":\"!"),
            raw.replace("\"inside\":\"managed-inside\"", "\"unknown\":\"managed-inside\""),
        )) rejected { verifyRestricted(returnPolicy(bad)) }
        rejected { verifyRestricted(returnPolicy(withoutDetector).copy(
            requiredCapabilities = candidate.requiredCapabilities - Policy.CELLULAR_DETECTION)) }
    }

    @Test fun signedRestrictedBoundRetainsSignatureLeaseAndInstallationBinding() {
        val candidate = returnPolicy()
        val raw = sign(candidate)
        val other = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val foreign = mapOf("adaptive-test" to Base64.getEncoder().encodeToString(other.public.encoded))
        rejected { Policy.verifyRestrictedBound(raw, foreign, "adaptive-device", thumb, now) }
        rejected { Policy.verifyRestrictedBound(raw, roots, "another-device", thumb, now) }
        rejected { Policy.verifyRestrictedBound(raw, roots, "adaptive-device", enc(ByteArray(32) { 8 }), now) }
        rejected { Policy.verifyRestrictedBound(raw, roots, "adaptive-device", thumb, candidate.offlineUntilMs) }
        rejected { verifyRestricted(candidate.copy(contentHash = Policy.hash("another engine"))) }
        rejected { verifyRestricted(candidate.copy(operation = "release")) }
        rejected { verifyRestricted(candidate.copy(activation = Gate(30, false, emptyList()))) }
        val ordinary = payload()
        val unbound = ordinary.copy(schemaVersion = 1, keyThumbprint = "",
            requiredCapabilities = ordinary.requiredCapabilities - "policy.keybound.v2" -
                Policy.ROUTE_DECISION - Policy.ROUTE_ADAPTIVE_TCP - "route.health.v1",
            algorithmRevision = Policy.BASELINE_ALGORITHM)
        val legacy = sign(withEngine(unbound, """{"outbounds":[{"type":"direct","tag":"direct"}]}"""))
        assertEquals(1, Policy.verify(legacy, roots, "adaptive-device", now).payload.schemaVersion)
        rejected { Policy.verifyRestrictedBound(legacy, roots, "adaptive-device", "", now) }
    }

    @Test fun signedRestrictedBoundKeepsTheSixteenCapabilityLimit() {
        val pin = enc(ByteArray(32) { it.toByte() })
        val address = listOf(10, 51, 1, 3).joinToString(".")
        val home = """{"hostname":"node.example.invalid","address":"$address","port":443,"spkiSha256":"$pin"}"""
        val mode = """{"preferredMode":"WIFI","userModes":["WIFI"],"maxOverrideMinutes":60}"""
        val digest = Policy.hash("synthetic body")
        val body = """{"method":"https_body","target":"https://probe.example.invalid/","expected_body_sha256":"$digest"}"""
        val status = """{"method":"https_status","target":"https://probe.example.invalid/","http_method":"HEAD","expected_status":200}"""
        val ip = """{"method":"https_exit_ip","target":"https://address.example.invalid/ip","expected_ip":"192.0.2.9"}"""
        val raw = returnEngine().replaceFirst("{", """{"home_proof":$home,"network_mode":$mode,""")
            .replaceFirst("\"checks\":[", "\"checks\":[$body,$status,$ip,")
        val candidate = returnPolicy(raw)
        val caps = candidate.requiredCapabilities + listOf(Policy.HOME_WIFI_PROOF, Policy.NETWORK_MODE_SELECTION,
            Policy.ROUTE_HTTPS_BODY, Policy.ROUTE_HTTPS_STATUS, Policy.ROUTE_EXIT_IP)
        assertEquals(16, verifyRestricted(candidate.copy(requiredCapabilities = caps)).payload.requiredCapabilities.size)
        // A known, unique extra name isolates the count guard from the inventory check.
        assertTrue("policy.es256.v1" in Policy.capabilities)
        rejected { verifyRestricted(candidate.copy(requiredCapabilities = caps + "policy.es256.v1")) }
    }

    @Test fun signedRestrictedNetBirdRequiresExactCapabilitiesWithoutEnablingAdmission() {
        val ordinary = managedEngine("direct", "")
        val fixed = managedEngine("vless", ",\"detour\":\"Exit_1\"")
        val marked = managedEngine("direct", ",\"restricted_detour\":\"Exit_1\"")
        val base = payload(ordinary)
        val existing = base.requiredCapabilities + prerequisites
        val previous = base.copy(requiredCapabilities = existing)
        for (raw in listOf(ordinary, fixed)) {
            val verified = verify(withEngine(previous, raw))
            assertEquals(raw, verified.engineConfig)
            assertNull(verified.restrictedNetBird)
        }
        val capability = Policy.NETBIRD_RESTRICTED
        val candidate = withEngine(previous, marked).copy(requiredCapabilities = existing + capability)
        val plan = requireNotNull(Policy.restrictedNetBirdPlan(candidate, marked))
        assertEquals("Mesh", plan.overlayTag)
        assertEquals("Exit_1", plan.restrictedDetour)
        for (missing in prerequisites + capability) {
            rejected { Policy.restrictedNetBirdPlan(candidate.copy(requiredCapabilities = candidate.requiredCapabilities - missing), marked) }
        }
        for (wrong in listOf(candidate.copy(operation = "release"), candidate.copy(schemaVersion = 1),
            candidate.copy(algorithmRevision = Policy.BASELINE_ALGORITHM))) {
            rejected { Policy.restrictedNetBirdPlan(wrong, marked) }
        }
        rejected { Policy.restrictedNetBirdPlan(withEngine(candidate, ordinary), ordinary) }
        // Parsing valid metadata must not negotiate a feature before native enforcement.
        assertFalse(capability in Policy.capabilities)
        rejected { verify(candidate) }
        rejected { verify(withEngine(previous, marked)) }
        rejected { verify(previous.copy(requiredCapabilities = existing + capability)) }
        rejected { verify(previous.copy(requiredCapabilities = existing + "netbird.restricted.v2")) }
        rejected { verify(withEngine(previous, marked.replace("restricted_detour", "Restricted_Detour"))) }
        rejected { verify(withEngine(previous, marked).copy(contentHash = previous.contentHash)) }
    }

    @Test fun signedDirectReturnRequiresRestrictedPlanAndKeepsAdmissionDisabled() {
        val target = ",\"direct_return_ipv4\":\"8.8.4.4\""
        val marked = managedEngine("direct", ",\"restricted_detour\":\"Exit_1\"$target")
        val base = payload(marked)
        val candidate = base.copy(requiredCapabilities = base.requiredCapabilities + prerequisites + Policy.NETBIRD_RESTRICTED)
        val plan = requireNotNull(Policy.restrictedNetBirdPlan(candidate, marked))
        assertEquals("https://mesh.example.invalid", plan.managementOrigin)
        assertEquals("8.8.4.4", plan.directReturnIPv4)
        assertFalse(Policy.NETBIRD_RESTRICTED in Policy.capabilities)
        rejected { verify(candidate) }
        val previous = base.copy(requiredCapabilities = base.requiredCapabilities + prerequisites)
        rejected { Policy.restrictedNetBirdPlan(previous, marked) }
        rejected { verify(previous) }
        for (outside in listOf(managedEngine("direct", target), managedEngine("vless", ",\"detour\":\"Exit_1\"$target"))) {
            val signed = withEngine(previous, outside)
            rejected { Policy.restrictedNetBirdPlan(signed, outside) }
            rejected { verify(signed) }
        }
    }

    private val drop = """{"network":["udp"],"action":"reject","method":"drop"}"""
    private fun rules(count: Int) = List(count) {
        """{"network":["tcp"],"port":[${4000 + it}],"action":"route","outbound":"Exit_1"}"""
    }.joinToString(",")

    private fun withRules(raw: String, rows: String) =
        raw.replace("\"route\":{", "\"route\":{\"rules\":[$rows],")

    @Test fun signedManagedAdaptiveCellularEnginePreservesFullRuleBudgetAndTerminalDrop() {
        for (count in listOf(127, 128)) {
            val rows = rules(count) + "," + drop
            val ordinary = withRules(managedEngine("direct", ""), rows)
            val base = payload(ordinary)
            val assigned = base.copy(requiredCapabilities = base.requiredCapabilities + prerequisites)
            val verified = verify(assigned)
            assertEquals(ordinary, verified.engineConfig)
            assertEquals(2, requireNotNull(verified.cellularDetection).comparisons.size)
            val marked = withRules(managedEngine("direct", ",\"restricted_detour\":\"Exit_1\""), rows)
            val candidate = withEngine(assigned, marked).copy(requiredCapabilities =
                assigned.requiredCapabilities + Policy.NETBIRD_RESTRICTED)
            val parsed = Canonical.parseEngine(marked).getValue("route").jsonObject.getValue("rules").jsonArray
            assertEquals(count + 1, parsed.size)
            assertEquals(Canonical.parse(drop), parsed.last())
            assertEquals("Exit_1", Policy.restrictedNetBirdPlan(candidate, marked)?.restrictedDetour)
            assertNotNull(CellularDetectionPolicy.fromEngine(marked))
            // Contract parsing alone is not runtime admission for the new capability.
            rejected { verify(candidate) }
            if (count == 128) rejected { Canonical.parse(marked) }
        }
    }

    @Test fun engineRuleBudgetRejectsExtraRoutesAndMalformedOrMisplacedGuards() {
        val marked = managedEngine("direct", ",\"restricted_detour\":\"Exit_1\"")
        val portable = rules(128)
        fun deny(raw: String) {
            rejected { Canonical.parseEngine(raw) }
            rejected { RestrictedNetBirdPolicy.fromEngine(raw) }
        }
        deny(withRules(marked, rules(129)))
        deny(withRules(marked, "$portable,$drop,$drop"))
        deny(withRules(marked, "$drop,$portable"))
        for (bad in listOf(
            drop.replace("reject", "route"), drop.replace("drop", "default"),
            drop.replace("udp", "UDP"), drop.replace("[\"udp\"]", "\"udp\""),
            drop.replace("[\"udp\"]", "[\"tcp\",\"udp\"]"), drop.replace("[\"udp\"]", "[true]"),
            drop.replace("\"network\"", "\"Network\""), drop.replace("\"drop\"", "false"),
            drop.dropLast(1) + ",\"outbound\":\"Exit_1\"}",
            drop.dropLast(1) + ",\"action\":\"reject\"}", "null",
        )) deny(withRules(marked, "$portable,$bad"))
        val valid = withRules(marked, "$portable,$drop")
        assertNotNull(Canonical.parseEngine(withRules(marked, "$portable," + drop.replace("udp", "tcp"))))
        deny(valid.replace("\"route\":{", "\"dns\":{"))
        deny(valid.replace("\"rules\":", "\"Rules\":"))
        deny(valid.replace("\"route\":{", "\"Route\":{"))
        deny(marked.dropLast(1) + ",\"other\":{\"route\":{\"rules\":[$portable,$drop]}}}")
        deny(marked.dropLast(1) + ",\"route\":{\"rules\":[$portable,$drop]}}")
        deny(withRules(marked, """{"rules":[$portable,$drop]}"""))
        deny(withRules(marked, "[$portable,$drop]"))
        rejected { Canonical.parse(valid) }
        rejected { Canonical.parseEngine("[$valid]") }
        rejected { Canonical.parseEngine(valid + " ".repeat(262145 - valid.length)) }
    }

    @Test fun signedCellularGrantRequiresExactCapabilityAndAdaptiveConfigure() {
        val marker = Policy.CELLULAR_DETECTION
        val base = payload()
        rejected { verify(base.copy(requiredCapabilities = base.requiredCapabilities + marker)) }
        rejected { verify(payload(cellularEngine())) }
        val gated = payload(cellularEngine()).let { it.copy(requiredCapabilities = it.requiredCapabilities + marker) }
        val verified = verify(gated)
        assertNotNull(verified.cellularDetection)
        assertEquals("control.example.invalid", verified.cellularDetection!!.control.hostname)
        assertEquals(cellularEngine(), verified.engineConfig)
        rejected { verify(gated.copy(operation = "release")) }
        val ordinary = """{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"},"cellular_detection":$cellularGrant}"""
        rejected { verify(withEngine(base, ordinary).copy(algorithmRevision = Policy.BASELINE_ALGORITHM,
            requiredCapabilities = (base.requiredCapabilities - Policy.ROUTE_ADAPTIVE_TCP - Policy.ROUTE_DECISION) + marker)) }
        assertNull(verify(base).cellularDetection)
    }

    @Test fun signedCellularGrantRejectsRawDuplicatesAndMalformedTargets() {
        for (config in listOf(cellularEngine("null"), cellularEngine(cellularGrant.replace("8.8.8.8", "192.0.2.1")),
            cellularEngine(cellularGrant.replace("\"port\":443", "\"port\":443,\"port\":444")),
            cellularEngine().dropLast(1) + ",\"cellular_detection\":" + cellularGrant + "}")) {
            val base = payload(config)
            rejected { verify(base.copy(requiredCapabilities = base.requiredCapabilities + Policy.CELLULAR_DETECTION)) }
        }
    }

    @Test fun signedAdaptiveXmuxCapabilityMatchesBothTransportLocations() {
        val marker = Policy.ROUTE_XHTTP_XMUX
        val base = payload()
        rejected { verify(base.copy(requiredCapabilities = base.requiredCapabilities + marker)) }
        for (config in listOf(engine(catalogue = """{"hop":$xmuxOutbound}"""), engine(outer = xmuxOutbound))) {
            val missingMarker = payload(config)
            rejected { verify(missingMarker) }
            val gated = missingMarker.copy(requiredCapabilities = missingMarker.requiredCapabilities + marker)
            assertEquals(config, verify(gated).engineConfig)
            rejected { verify(gated.copy(operation = "release")) }
        }
        val classic = """{"outbounds":[$xmuxOutbound],"route":{"final":"hop"}}"""
        val oldPolicy = withEngine(base, classic).copy(algorithmRevision = Policy.BASELINE_ALGORITHM,
            requiredCapabilities = base.requiredCapabilities - Policy.ROUTE_ADAPTIVE_TCP - Policy.ROUTE_DECISION)
        assertEquals(classic, verify(oldPolicy).engineConfig)
        rejected { verify(oldPolicy.copy(requiredCapabilities = oldPolicy.requiredCapabilities + marker)) }
    }

    @Test fun malformedAdaptiveCatalogueCannotHideXmuxBehindAnOuterMarker() {
        val marker = Policy.ROUTE_XHTTP_XMUX
        val duplicate = """{"hop":$xmuxOutbound,"hop":$xmuxOutbound}"""
        val invalidXmux = xmuxOutbound.replace(""""xmux":{}""", """"xmux":null""")
        for (catalogue in listOf("{}", duplicate, "[]", """{"hop":$invalidXmux}""")) {
            val fixture = payload(engine(catalogue = catalogue, outer = xmuxOutbound))
            rejected { verify(fixture.copy(requiredCapabilities = fixture.requiredCapabilities + marker)) }
        }
        val invalidOuter = payload(engine(catalogue = """{"hop":$xmuxOutbound}""", outer = invalidXmux))
        rejected { verify(invalidOuter.copy(requiredCapabilities = invalidOuter.requiredCapabilities + marker)) }
    }

    @Test fun signedAdaptiveConfigurationRequiresExactKeyBoundCapabilityAndAlgorithm() {
        val base = payload()
        val verified = verify(base)
        assertEquals(engine(), verified.engineConfig)
        assertEquals(Policy.ADAPTIVE_ALGORITHM, verified.payload.algorithmRevision)
        assertEquals(thumb, verified.payload.keyThumbprint)
        for (capability in listOf(Policy.ROUTE_ADAPTIVE_TCP, Policy.ROUTE_DECISION, "route.health.v1", "policy.keybound.v2", "engine-config.v1", "tun.lease.v1")) {
            rejected { verify(base.copy(requiredCapabilities = base.requiredCapabilities - capability)) }
        }
        for (algorithm in listOf(Policy.BASELINE_ALGORITHM, Policy.CONFIRMED_ALGORITHM, "remote-executable")) {
            rejected { verify(base.copy(algorithmRevision = algorithm)) }
        }
        rejected { verify(base.copy(operation = "release")) }
        rejected { verify(base.copy(schemaVersion = 1, keyThumbprint = "", requiredCapabilities = base.requiredCapabilities - "policy.keybound.v2")) }
        rejected { verify(base.copy(contentHash = "0".repeat(64))) }
        rejected { Policy.verifyBound(sign(base), roots, "adaptive-device", enc(ByteArray(32) { 8 }), now) }
        rejected { Policy.verifyBound(sign(base), roots, "other-device", thumb, now) }
        rejected { Policy.verifyBound(sign(base), emptyMap(), "adaptive-device", thumb, now) }
        rejected { verify(base.copy(offlineUntilMs = now)) }
    }

    @Test fun adaptiveFieldPresenceNullAndLegacyFailoverCannotDowngradeAuthority() {
        val base = payload()
        for (field in listOf("null", "[]", "true", "1", "\"opaque\"")) {
            val raw = engine().substringBefore("\"adaptive_routes\":") + "\"adaptive_routes\":$field}"
            rejected { verify(withEngine(base, raw)) }
        }
        for (value in listOf("null", "{}")) {
            val raw = engine().dropLast(1) + ",\"route_failover\":$value}"
            rejected { verify(withEngine(base, raw)) }
        }
        for (capability in listOf("route.failover.v1", Policy.RESERVE_PROBE_COOLDOWN)) {
            rejected { verify(base.copy(requiredCapabilities = base.requiredCapabilities + capability)) }
        }
        val ordinary = """{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}"""
        rejected { verify(withEngine(base, ordinary)) }
        rejected { verify(withEngine(base, ordinary).copy(algorithmRevision = Policy.BASELINE_ALGORITHM)) }
        val baseline = withEngine(base, ordinary).copy(algorithmRevision = Policy.BASELINE_ALGORITHM,
            requiredCapabilities = base.requiredCapabilities - Policy.ROUTE_ADAPTIVE_TCP - Policy.ROUTE_DECISION)
        assertEquals(ordinary, verify(baseline).engineConfig)
        rejected { verify(baseline.copy(engineConfigB64 = base.engineConfigB64, contentHash = base.contentHash)) }
        // The signed activation failed snapshot cannot be retried by merely
        // changing revision; the validated algorithm/capability binding remains.
        val failed = Policy.rollback(Policy.stage(Journal(), verify(base)), 1, "activation_failed")
        rejected { Policy.stage(failed, verify(base.copy(revision = 2))) }
    }

    @Test fun countryPredicatesKeepIndependentCapabilitiesOnAdaptivePolicies() {
        val base = payload(engine(country = true))
        rejected { verify(base) }
        val country = base.copy(requiredCapabilities = base.requiredCapabilities + Policy.ROUTE_EXIT_COUNTRY)
        assertEquals(engine(country = true), verify(country).engineConfig)
        rejected { verify(country.copy(requiredCapabilities = country.requiredCapabilities - Policy.ROUTE_EXIT_COUNTRY + Policy.ROUTE_EXIT_IP)) }
        rejected { verify(withEngine(country, engine())) }
        val both = engine(country = true).replace("\"checks\":[{", "\"checks\":[{\"method\":\"https_exit_ip\",\"target\":\"https://address.example.invalid/ip\",\"expected_ip\":\"192.0.2.9\"},{")
        val combined = withEngine(country, both).copy(requiredCapabilities = country.requiredCapabilities + Policy.ROUTE_EXIT_IP)
        assertEquals(both, verify(combined).engineConfig)
        rejected { verify(combined.copy(requiredCapabilities = combined.requiredCapabilities - Policy.ROUTE_EXIT_COUNTRY)) }
        rejected { verify(combined.copy(requiredCapabilities = combined.requiredCapabilities - Policy.ROUTE_EXIT_IP)) }
    }

    @Test fun signedHomeProofRequiresExactCapabilityPrivateAddressAndCanonicalLeafPin() {
        val addr=listOf(10,51,1,3).joinToString(".")
        val pin=enc(ByteArray(32) { it.toByte() })
        val fields="""{"hostname":"node.example.invalid","address":"$addr","port":443,"spkiSha256":"$pin"}"""
        fun engineWith(fields:String)=engine().replaceFirst("{","""{"home_proof":$fields,""")
        val base=payload(engineWith(fields))
        assertThrows(IllegalArgumentException::class.java) { verify(base) }
        val issued=base.copy(requiredCapabilities=base.requiredCapabilities+Policy.HOME_WIFI_PROOF)
        assertEquals(addr,verify(issued).homeProof?.socketAddress()?.hostAddress)
        assertThrows(IllegalArgumentException::class.java){verify(withEngine(issued,engine()))}
        for(invalid in listOf(fields.replace(addr,"::1"),fields.replace(addr,"192.0.2.12"),
            fields.replace(addr,"name.example.invalid"),fields.replace("node.example.invalid","*.example.invalid"),
            fields.replace(pin,pin+"="),fields.replace("443","65536"),fields.replaceFirst("{","""{"command":"no","""))){
            assertThrows(IllegalArgumentException::class.java){verify(withEngine(issued,engineWith(invalid)))}
        }
    }

    @Test fun signedModeSelectionRequiresCapabilityBoundsAndAnAssignedHomeProof() {
        val fields="""{"preferredMode":"WIFI","userModes":["WIFI"],"maxOverrideMinutes":60}"""
        fun engineWith(value:String)=engine().replaceFirst("{","""{"network_mode":$value,""")
        val base=payload(engineWith(fields))
        rejected {verify(base)}
        val issued=base.copy(requiredCapabilities=base.requiredCapabilities+Policy.NETWORK_MODE_SELECTION)
        val rule=checkNotNull(verify(issued).modeSelection)
        assertEquals("WIFI",rule.preferredMode)
        assertEquals(setOf("WIFI"),rule.userModes)
        assertEquals(60,rule.maxOverrideMinutes)
        rejected {verify(withEngine(issued,engine()))}
        for(bad in listOf("null",fields.replace("60","0"),fields.replace("60","1441"),
            fields.replace("60","null"),fields.replace("WIFI","HOME_WIFI"),fields.replace("60","\"60\""),
            fields.replace("[\"WIFI\"]","[\"WIFI\",\"WIFI\"]"),fields.replaceFirst("{","""{"force":true,"""))) {
            rejected {verify(withEngine(issued,engineWith(bad)))}
        }
    }
}
