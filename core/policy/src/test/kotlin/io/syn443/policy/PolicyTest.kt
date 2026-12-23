package io.syn443.policy

import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64

class PolicyTest {
    @Test fun managedRouteChecksKeepTheirSignedBindingAndCapability() {
        val thumb=enc(java.security.MessageDigest.getInstance("SHA-256").digest("synthetic-device-key".toByteArray()))
        val config="""{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"},"route_checks":[{"outbound":"direct","required":true,"checks":[{"method":"tcp","target":"home.example.invalid:22"}]}]}"""
        val base=payload()
        val p=base.copy(schemaVersion=2,keyThumbprint=thumb,
            requiredCapabilities=base.requiredCapabilities+listOf("policy.keybound.v2","route.health.v1"),
            engineConfigB64=enc(config.toByteArray()),contentHash=Policy.hash(config))
        val verified=Policy.verifyBound(sign(p),roots,"device-example",thumb,now)
        assertEquals(config,verified.engineConfig)
        assertTrue("route.health.v1" in verified.payload.requiredCapabilities)
        val changed=config.replace(":22",":443")
        invalid{Policy.verifyBound(sign(p.copy(engineConfigB64=enc(changed.toByteArray()))),roots,"device-example",thumb,now)}
    }
    @Test fun signedManagedOverlayCapabilityRetainsKeySignatureExpiryAndUnknownFeatureFences() {
        fun digest(text:String)=enc(java.security.MessageDigest.getInstance("SHA-256").digest(text.toByteArray()))
        val thumb=digest("synthetic-device-key")
        val config="""{"outbounds":[{"type":"netbird","tag":"home","management_url":"https://overlay.example.invalid","managed":{"overlayId":"home","resourceId":"resource","networkId":"tenant","identityEpoch":1,"setupReference":"${digest("synthetic-reference")}","setupVersion":1}}],"route":{"final":"home"}}"""
        val p=payload().copy(schemaVersion=2,keyThumbprint=thumb,
            requiredCapabilities=payload().requiredCapabilities+listOf("policy.keybound.v2","overlay.credentials.v1"),
            engineConfigB64=enc(config.toByteArray()),contentHash=Policy.hash(config))
        val raw=sign(p)
        val verified=Policy.verifyBound(raw,roots,"device-example",thumb,now)
        assertEquals(config,verified.engineConfig);assertEquals(p.contentHash,verified.payload.contentHash)
        invalid{Policy.verifyBound(raw,roots,"device-example",digest("other-device-key"),now)}
        invalid{Policy.verifyBound(raw,roots,"other-device",thumb,now)}
        invalid{Policy.verifyBound(raw,emptyMap(),"device-example",thumb,now)}
        invalid{Policy.verifyBound(raw,roots,"device-example",thumb,p.offlineUntilMs)}
        invalid{Policy.verifyBound(sign(p.copy(requiredCapabilities=p.requiredCapabilities+"overlay.future")),roots,"device-example",thumb,now)}
        invalid{Policy.verifyBound(sign(p.copy(requiredCapabilities=p.requiredCapabilities+"overlay.credentials.v1")),roots,"device-example",thumb,now)}
    }
    @Test fun runningManagedHealthUsesEveryRequiredSignedHTTPSTargetWithoutDefaultFallback() {
        val checks=listOf(Check("first","https_204","https://health.example.org/generate_204"),
            Check("second","https_204","https://alternate.example.org/204"),
            Check("optional","https_204","https://optional.example.org/204",required=false),
            Check("home","tcp_banner","192.0.2.1",22,"SSH-"))
        val v=verify(sign(payload().copy(activation=Gate(30,false,checks))))
        assertEquals(checks.take(2),Policy.internetChecks(true,v,v.payload.contentHash))
        invalid {Policy.internetChecks(true,v,"foreign-running-engine")}
        invalid {Policy.internetChecks(true,null,v.payload.contentHash)}
        val empty=v.copy(payload=v.payload.copy(activation=Gate(30,false,checks.drop(2))))
        invalid {Policy.internetChecks(true,empty,v.payload.contentHash)}
        val tooMany=v.copy(payload=v.payload.copy(activation=Gate(30,false,List(9){checks.first()})))
        invalid {Policy.internetChecks(true,tooMany,v.payload.contentHash)}
    }
    @Test fun signedActivationRejectsInvalidPortsAndPreservesExactTargets() {
        val path = "/probe%2Fraw?check=a%2Bb&check=two+values"
        fun signed(target: String) = sign(payload().copy(
            activation = Gate(30, false, listOf(Check("internet", "https_204", target)))
        ))
        for (host in listOf("probe.example.invalid", "[2001:db8::7]")) {
            for (suffix in listOf("", ":1", ":443", ":8443", ":65535")) {
                val target = "https://$host$suffix$path"
                val validated = verify(signed(target)).payload.activation.checks.single()
                assertEquals(target, validated.target)
                assertEquals(host + suffix, validated.https204Uri().rawAuthority)
            }
            for (suffix in listOf(":", ":0", ":00000", ":65536", ":9999999999", ":-1", ":80:443")) {
                val raw = signed("https://$host$suffix$path")
                invalid { verify(raw) }
            }
        }
    }
    @Test fun unmanagedHealthHasExplicitProductionAndEmulatorDefaults() {
        assertEquals("https://www.gstatic.com/generate_204",Policy.internetChecks(false,null,"").single().target)
        assertEquals("https://health.example.org/generate_204",Policy.internetChecks(false,null,"",true).single().target)
    }
    @Test fun revokedAccessClosesBeforeBudgetWaitWithoutStartingCandidateDeadline() {
        val v = verify(sign())
        val staged = Policy.stage(Journal(active = "old", lastGood = "old"), v)
        assertEquals(Preparation.REVOKE_OWNER, Policy.preparation(true, true, false, true, true, true, false))
        assertEquals(Preparation.WAIT, Policy.preparation(true, true, false, false, false, true, false))
        assertEquals("prepared", staged.phase)
        assertTrue(staged.failedSnapshots.isEmpty())
        assertEquals(Preparation.BEGIN_WITHOUT_BASELINE, Policy.preparation(true, true, false, false, false, true, true))
        assertEquals("applying", Policy.begin(staged, emptyList()).phase)
        assertEquals(Preparation.WAIT, Policy.preparation(false, true, false, true, true, true, true))
        assertEquals(Preparation.WAIT, Policy.preparation(true, true, true, true, true, true, false))
        assertEquals(Preparation.CHECK_BASELINE, Policy.preparation(true, true, true, true, true, false, false))
    }
    @Test fun firstSignedAssignmentNeedsNoUnsignedBaselineAndStillHonorsStopOwnerAndBudget() {
        for (desired in listOf(false,true)) for (owner in listOf(false,true)) for (budget in listOf(false,true)) {
            val expected=when {
                !desired -> Preparation.WAIT
                owner -> Preparation.REVOKE_OWNER
                budget -> Preparation.BEGIN_WITHOUT_BASELINE
                else -> Preparation.WAIT
            }
            assertEquals(expected,Policy.preparation(desired,false,false,owner,owner,true,budget,unsignedBaselineAllowed=false))
        }
        // An operator's first policy can still measure its existing unmanaged baseline.
        assertEquals(Preparation.CHECK_BASELINE,Policy.preparation(true,false,false,true,true,true,true))
        assertEquals(Preparation.WAIT,Policy.preparation(true,false,false,false,false,true,true))
    }
    private val now = 1_800_000_000_000L
    private val key = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    private val roots = mapOf("test-root" to Base64.getEncoder().encodeToString(key.public.encoded))
    private fun enc(bytes: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    private fun payload(revision: Long = 1): Payload {
        val config = """{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}"""
        return Payload(1, revision, 0, 0, "device-example", "syn443-device", now - 1000, now - 1000, now + 300000, now + 600000,
            listOf("engine-config.v1", "tun.lease.v1"), "m1-local-v1", enc(config.toByteArray()), Policy.hash(config),
            Gate(30, false, listOf(Check("internet", "https_204", "https://health.example.org/generate_204"))))
    }
    private fun sign(p: Payload = payload(), header: String = """{"alg":"ES256","kid":"test-root","typ":"syn443-policy+jws"}"""): String = signText(Canonical.encode(Canonical.parse(Policy.json.encodeToString(p))), header)
    private fun signText(text: String, header: String = """{"alg":"ES256","kid":"test-root","typ":"syn443-policy+jws"}"""): String {
        val input = enc(header.toByteArray()) + "." + enc(text.toByteArray())
        val signature = Signature.getInstance("SHA256withECDSAinP1363Format").run { initSign(key.private); update(input.toByteArray()); sign() }
        return input + "." + enc(signature)
    }
    private fun verify(raw: String) = Policy.verify(raw, roots, "device-example", now)
    private fun invalid(block: () -> Unit) { try { block(); fail("invalid policy accepted") } catch (_: IllegalArgumentException) { } catch (_: NoSuchElementException) { } }

    @Test fun signedDiagnosticWindowRequiresExactPolicySignerSubjectAndWholeClock() {
        val policy=payload().copy(
            schemaVersion=2,targetDevice=enc(ByteArray(32) { 1 }),keyThumbprint=enc(ByteArray(32) { 2 }),
            requiredCapabilities=payload().requiredCapabilities+"policy.keybound.v2",
        )
        val active=Policy.verifyBound(sign(policy),roots,policy.targetDevice,policy.keyThumbprint,now)
        val id=enc(ByteArray(32) { 3 })
        val body=buildJsonObject {
            put("schemaVersion",1);put("audience","syn443-diagnostic-window");put("scope","technical-counters.v1")
            put("windowId",id);put("targetDevice",policy.targetDevice);put("keyThumbprint",policy.keyThumbprint)
            put("securityEpoch",policy.securityEpoch);put("revocationFloor",policy.revocationFloor)
            put("policyContentHash",policy.contentHash);put("requestedAtMs",now-1_000)
            put("issuedAtMs",now);put("expiresAtMs",now+60_000)
        }
        val type="syn443-diagnostic-window+jws"
        fun window(claims:JsonObject=body,kid:String="test-root",typ:String=type)=signText(Canonical.encode(claims),
            """{"alg":"ES256","kid":"$kid","typ":"$typ"}""")
        val validated=VerifiedDiagnosticWindow.verify(window(),active,roots)
        assertEquals(id,validated.id)
        assertTrue(validated.current(now,now+59_999))
        assertFalse(validated.current(now-1,now+59_999))
        assertFalse(validated.current(now,now-1))
        assertFalse(validated.current(now,now+60_000))
        val renewed=Policy.verifyBound(sign(policy.copy(revision=2)),roots,policy.targetDevice,policy.keyThumbprint,now)
        assertTrue(validated.matches(renewed))
        assertFalse(validated.toString().contains(id))
        val wrongClaims=mapOf(
            "targetDevice" to JsonPrimitive(enc(ByteArray(32) { 4 })),
            "keyThumbprint" to JsonPrimitive(enc(ByteArray(32) { 5 })),
            "securityEpoch" to JsonPrimitive(-1),"revocationFloor" to JsonPrimitive(1),
            "policyContentHash" to JsonPrimitive("f".repeat(64)),
            "scope" to JsonPrimitive("raw-network-logs.v1"),"audience" to JsonPrimitive("syn443-device"),
            "requestedAtMs" to JsonPrimitive(now+1),"expiresAtMs" to JsonPrimitive(now+901_000),
            "issuedAtMs" to JsonPrimitive(now.toString()),"windowId" to JsonPrimitive("A".repeat(42)+"B"),
            "target" to JsonPrimitive("https://unapproved.example.invalid"),
        )
        for((name,value) in wrongClaims) invalid {
            VerifiedDiagnosticWindow.verify(window(JsonObject(body+(name to value))),active,roots)
        }
        val otherSigner=roots+("second-root" to roots.getValue("test-root"))
        invalid { VerifiedDiagnosticWindow.verify(window(kid="second-root"),active,otherSigner) }
        invalid { VerifiedDiagnosticWindow.verify(window(typ="syn443-policy+jws"),active,roots) }
        invalid { VerifiedDiagnosticWindow.verify(window()+"x".repeat(2048),active,roots) }
    }

    @Test fun signatureAudienceAndHash() {
        val signed = sign(); assertEquals(1, verify(signed).payload.revision)
        invalid { Policy.verify(signed, roots, "another-device", now) }
        val parts = signed.split('.'); invalid { verify(parts[0] + "." + enc("{}".toByteArray()) + "." + parts[2]) }
        invalid { verify(sign(payload().copy(contentHash = "0".repeat(64)))) }
    }
    @Test fun enrollmentRequiresSignedClientKeyEvenWhenDeliveryProvidesAValidDeviceId() {
        val own=enc(ByteArray(32));val other=enc(ByteArray(32){1})
        val bound=payload().copy(schemaVersion=2,keyThumbprint=own,requiredCapabilities=payload().requiredCapabilities+"policy.keybound.v2")
        assertEquals(own,Policy.verifyBound(sign(bound),roots,"device-example",own,now).payload.keyThumbprint)
        invalid {Policy.verifyBound(sign(bound),roots,"device-example",other,now)}
        invalid {Policy.verifyBound(sign(),roots,"device-example",own,now)}
        invalid {verify(sign(bound.copy(keyThumbprint="")))}
        invalid {verify(sign(bound.copy(schemaVersion=1)))}
        invalid {verify(sign(bound.copy(requiredCapabilities=payload().requiredCapabilities)))}
        invalid {verify(sign(bound.copy(keyThumbprint="x".repeat(43))))}
        assertFalse(Policy.json.encodeToString(payload()).contains("keyThumbprint"))
    }
    @Test fun signedNumericAndBooleanStringsAreNotCoercedAcrossPlatforms() {
        val original=Canonical.encode(Canonical.parse(Policy.json.encodeToString(payload())))
        for((from,to) in listOf("\"revision\":1" to "\"revision\":\"1\"", "\"schemaVersion\":1" to "\"schemaVersion\":\"1\"",
            "\"port\":0" to "\"port\":\"0\"", "\"allowDegraded\":false" to "\"allowDegraded\":\"false\"", "\"required\":true" to "\"required\":\"true\"")) {
            assertTrue(original.contains(from));invalid {verify(signText(original.replace(from,to)))}
        }
    }
    @Test fun unknownRootAlgorithmAndHeadersRejected() {
        invalid { Policy.verify(sign(), emptyMap(), "device-example", now) }
        invalid { verify(sign(header = """{"alg":"none","kid":"test-root","typ":"syn443-policy+jws"}""")) }
        invalid { verify(sign(header = """{"alg":"ES256","jku":"https://keys.example.org","kid":"test-root","typ":"syn443-policy+jws"}""")) }
    }
    @Test fun duplicateUnknownAndNonCanonicalJsonRejected() {
        invalid { Canonical.parse("""{"revision":1,"\u0072evision":2}""") }
        val raw = Canonical.encode(Canonical.parse(Policy.json.encodeToString(payload())))
        invalid { verify(signText(" " + raw)) }
        invalid { verify(signText(raw.dropLast(1) + ",\"unknown\":true}")) }
        invalid { verify(signText(raw.replace("\"port\":0,", ""))) }
        listOf("1e2", "1.0", "9007199254740992", "01", "[1,]", "\"\\ud800\"").forEach { invalid { Canonical.parse(it) } }
    }
    @Test fun leaseCapabilitiesAndGatesAreLocalLimits() {
        invalid { verify(sign(payload().copy(offlineUntilMs = now))) }
        invalid { verify(sign(payload().copy(notBeforeMs = now + 1))) }
        invalid { verify(sign(payload().copy(offlineUntilMs = now + 604800001))) }
        invalid { verify(sign(payload().copy(requiredCapabilities = listOf("remote.code")))) }
        invalid { verify(sign(payload().copy(requiredCapabilities = listOf("engine-config.v1")))) }
        invalid { verify(sign(payload().copy(activation = Gate(121, false, payload().activation.checks)))) }
        invalid { verify(sign(payload().copy(activation = Gate(30, false, listOf(Check("bad", "https_204", "http://health.example.org")))))) }
        invalid { verify(sign(payload().copy(activation = Gate(30, false, listOf(Check("bad", "shell", "anything")))))) }
    }
    @Test fun reserveCooldownRequiresBoundConfigurationAndHasAnIndependentRollbackFingerprint() {
        val base=payload()
        val engine="""{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"},"route_failover":{}}"""
        val legacy=base.copy(schemaVersion=2,keyThumbprint=enc(ByteArray(32){9}),
            requiredCapabilities=base.requiredCapabilities+listOf("policy.keybound.v2","route.health.v1","route.failover.v1"),
            engineConfigB64=enc(engine.toByteArray()),contentHash=Policy.hash(engine))
        val candidate=legacy.copy(revision=2,requiredCapabilities=legacy.requiredCapabilities+Policy.RESERVE_PROBE_COOLDOWN)
        val verified=verify(sign(candidate))
        assertTrue(Policy.RESERVE_PROBE_COOLDOWN in verified.payload.requiredCapabilities)
        val journal=Policy.rollback(Policy.stage(Journal(),verified),2,"activation_failed")
        invalid { Policy.stage(journal,verify(sign(candidate.copy(revision=3)))) }
        assertEquals("prepared",Policy.stage(journal,verify(sign(legacy.copy(revision=3)))).phase)
        invalid { verify(sign(candidate.copy(operation="release"))) }
        invalid { verify(sign(candidate.copy(requiredCapabilities=candidate.requiredCapabilities-"route.health.v1"))) }
        invalid { verify(sign(candidate.copy(engineConfigB64=base.engineConfigB64,contentHash=base.contentHash))) }
        invalid { verify(sign(candidate.copy(schemaVersion=1,keyThumbprint="",
            requiredCapabilities=candidate.requiredCapabilities-"policy.keybound.v2"))) }
    }
    private fun decisionPolicy(): Payload {
        val engine = """{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"},"route_failover":{}}"""
        return payload().let { it.copy(schemaVersion = 2, keyThumbprint = enc(ByteArray(32) { 9 }),
            algorithmRevision = Policy.CONFIRMED_ALGORITHM, engineConfigB64 = enc(engine.toByteArray()),
            contentHash = Policy.hash(engine), requiredCapabilities = it.requiredCapabilities + listOf(
                "policy.keybound.v2", "route.health.v1", "route.failover.v1", Policy.ROUTE_DECISION, Policy.DECISION_BUNDLE)) }
    }

    private fun programBody(count: Int = 4) = buildJsonObject {
        put("revision", 7); put("confirmations", count); put("minSwitchIntervalMs", 120000)
    }

    private fun program(policy: Payload, body: JsonObject = programBody(), mutate: (JsonObject) -> JsonObject = { it }): String {
        val document = buildJsonObject {
            put("schemaVersion", 1); put("algorithmId", Policy.CONFIRMED_ALGORITHM); put("evaluatorMin", 1); put("evaluatorMax", 1)
            put("requiredCapabilities", buildJsonArray { add(Policy.DECISION_BUNDLE); add(Policy.ROUTE_DECISION) })
            put("targetDevice", policy.targetDevice); put("keyThumbprint", policy.keyThumbprint); put("configHash", policy.contentHash)
            put("notBeforeMs", policy.notBeforeMs); put("expiresMs", policy.offlineUntilMs)
            put("policyHash", Policy.hash(Canonical.encode(body))); put("program", body)
        }
        return signText(Canonical.encode(mutate(document)), """{"alg":"ES256","kid":"test-root","typ":"syn443-decision+jws"}""")
    }

    private fun assertDecisionRejectedBeforeStaging(body: JsonObject, forgeSignature: Boolean = false) {
        val base = decisionPolicy()
        fun bound(raw: String) = Policy.verifyBound(raw, roots, base.targetDevice, base.keyThumbprint, now)
        val active = bound(sign(base.copy(decisionBundle = program(base))))
        val applying = Policy.begin(Policy.stage(Journal(), active), listOf(true))
        val committed = Policy.finish(applying, active, listOf(true), engineStarted = true)
        assertEquals("committed", committed.phase)

        val next = base.copy(revision = base.revision + 1)
        val signed = program(next, body)
        val inner = Policy.signedDocument(signed, roots, "syn443-decision+jws", 8192)
        assertEquals(body, inner.getValue("program"))
        assertEquals(JsonPrimitive(Policy.hash(Canonical.encode(body))), inner.getValue("policyHash"))
        val bundle = if (forgeSignature) {
            // Use a correctly encoded signature over another document, keeping this payload intact.
            val other = program(next, programBody(5))
            val forged = signed.substringBeforeLast('.') + "." + other.substringAfterLast('.')
            assertThrows(IllegalArgumentException::class.java) {
                Policy.signedDocument(forged, roots, "syn443-decision+jws", 8192)
            }
            forged
        } else signed
        val envelope = sign(next.copy(decisionBundle = bundle))
        val outer = Policy.signedDocument(envelope, roots, "syn443-policy+jws", 524_288)
        assertEquals(JsonPrimitive(bundle), outer.getValue("decisionBundle"))
        assertThrows(IllegalArgumentException::class.java) { bound(envelope) }

        // The same revision with the supported program is eligible for staging.
        val valid = bound(sign(next.copy(decisionBundle = program(next))))
        val prepared = Policy.stage(committed, valid)
        assertEquals(valid.envelope, prepared.candidate)
        assertEquals(active.envelope, prepared.active)
        assertEquals(active.envelope, prepared.lastGood)
        assertEquals(committed.activationGeneration + 1, prepared.activationGeneration)
    }

    @Test fun signedDecisionLoopIsRejectedBeforeStaging() {
        val loop = buildJsonObject { put("id", "start"); put("next", "start") }
        assertDecisionRejectedBeforeStaging(JsonObject(programBody() + ("loop" to loop)))
    }

    @Test fun signedDecisionForbiddenActionIsRejectedBeforeStaging() {
        assertDecisionRejectedBeforeStaging(JsonObject(programBody() + ("action" to JsonPrimitive("disable_watchdog"))))
    }

    @Test fun signedDecisionExecutableModuleIsRejectedBeforeStaging() {
        val module = buildJsonObject { put("url", "https://engine.example.invalid/external.dex") }
        assertDecisionRejectedBeforeStaging(JsonObject(programBody() + ("module" to module)))
    }

    @Test fun forgedDecisionSignatureInsideValidPolicyIsRejectedBeforeStaging() {
        assertDecisionRejectedBeforeStaging(programBody(), forgeSignature = true)
    }

    @Test fun independentProgramIsBoundToTheLeaseAndItsSemanticHashSurvivesRenewal() {
        val base = decisionPolicy()
        val first = verify(sign(base.copy(decisionBundle = program(base))))
        assertEquals(4, first.decisionProgram!!.confirmations)
        val lease = base.copy(revision = 2, offlineUntilMs = base.offlineUntilMs + 1000)
        val renewed = verify(sign(lease.copy(decisionBundle = program(lease))))
        assertTrue(PolicyLeaseSemantics.sameContent(first, renewed))
        assertFalse(PolicyLeaseSemantics.sameContent(first.copy(decisionProgram = null), renewed))
        val anchor = "a".repeat(64)
        assertEquals(PolicyLeaseSemantics.authority(first, roots, anchor, anchor), PolicyLeaseSemantics.authority(renewed, roots, anchor, anchor))
        val rejected = Policy.rollback(Policy.stage(Journal(), first), 1, "activation_failed")
        invalid { Policy.stage(rejected, renewed) }
        val changed = verify(sign(lease.copy(decisionBundle = program(lease, programBody(5)))))
        assertFalse(PolicyLeaseSemantics.sameContent(first, changed))
        assertEquals("prepared", Policy.stage(rejected, changed).phase)
        invalid { verify(sign(lease.copy(decisionBundle = program(base)))) }
        invalid { verify(sign(base.copy(decisionBundle = program(base, programBody(2))))) }
        invalid { verify(sign(base.copy(decisionBundle = sign()))) }
        invalid { verify(sign(base)) }
        for ((key, value) in mapOf("targetDevice" to JsonPrimitive("other-device"), "keyThumbprint" to JsonPrimitive(enc(ByteArray(32))),
            "configHash" to JsonPrimitive(anchor), "policyHash" to JsonPrimitive(anchor), "evaluatorMax" to JsonPrimitive(2),
            "expiresMs" to JsonPrimitive(base.offlineUntilMs + 1), "unexpected" to JsonPrimitive(true))) {
            val altered = program(base) { JsonObject(it + (key to value)) }
            invalid { verify(sign(base.copy(decisionBundle = altered))) }
        }
    }

    @Test fun decisionRevisionMustMatchKeyBoundFailoverCapability() {
        val base = payload()
        val engine = """{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"},"route_failover":{}}"""
        val baseline = base.copy(schemaVersion = 2, keyThumbprint = enc(ByteArray(32) { 9 }),
            requiredCapabilities = base.requiredCapabilities + listOf("policy.keybound.v2", "route.health.v1", "route.failover.v1"),
            engineConfigB64 = enc(engine.toByteArray()), contentHash = Policy.hash(engine))
        val configured = baseline.copy(algorithmRevision = Policy.CONFIRMED_ALGORITHM,
            requiredCapabilities = baseline.requiredCapabilities + Policy.ROUTE_DECISION)
        assertEquals(Policy.CONFIRMED_ALGORITHM, verify(sign(configured)).payload.algorithmRevision)
        assertEquals(verify(sign(baseline)).engineConfig, verify(sign(configured)).engineConfig)
        val rejected = Policy.rollback(Policy.stage(Journal(), verify(sign(configured))), 1, "activation_failed")
        assertEquals("prepared", Policy.stage(rejected, verify(sign(baseline.copy(revision = 2)))).phase)
        invalid { verify(sign(configured.copy(algorithmRevision = "external-program"))) }
        invalid { verify(sign(configured.copy(algorithmRevision = Policy.BASELINE_ALGORITHM))) }
        invalid { verify(sign(configured.copy(requiredCapabilities = baseline.requiredCapabilities))) }
        invalid { verify(sign(configured.copy(operation = "release"))) }
        invalid { verify(sign(configured.copy(engineConfigB64 = base.engineConfigB64, contentHash = base.contentHash))) }
        invalid { verify(sign(configured.copy(schemaVersion = 1, keyThumbprint = "",
            requiredCapabilities = configured.requiredCapabilities - "policy.keybound.v2"))) }
    }

    @Test fun bodyProofNeedsAnIndependentSignedCapability() {
        val digest = Policy.hash("synthetic body")
        val body = """{"method":"https_body","target":"https://probe.example.invalid/","expected_body_sha256":"$digest"}"""
        val status = """{"method":"https_status","target":"https://probe.example.invalid/","http_method":"HEAD","expected_status":200}"""
        fun candidate(checks: String, vararg caps: String, required: Boolean = true): Payload {
            val engine = """{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"},
                "route_checks":[{"outbound":"direct","required":$required,$checks}]}"""
            val base = payload()
            return base.copy(schemaVersion = 2, keyThumbprint = enc(ByteArray(32) { 7 }),
                requiredCapabilities = base.requiredCapabilities + listOf("policy.keybound.v2", "route.health.v1") + caps,
                engineConfigB64 = enc(engine.toByteArray()), contentHash = Policy.hash(engine))
        }
        val proof = candidate(""""checks":[$body]""", Policy.ROUTE_HTTPS_BODY)
        val named = candidate(""""profile":{"schemaVersion":2,"id":"availability","revision":1,"deadlineMs":4000,
            "leaves":[{"id":"service","check":$body}],"gates":["service"],"stages":[]}""",
            Policy.ROUTE_CHECK_PLAN, Policy.ROUTE_HTTPS_BODY)
        val both = candidate(""""checks":[$body,$status]""", Policy.ROUTE_HTTPS_BODY, Policy.ROUTE_HTTPS_STATUS)
        invalid { verify(sign(candidate(""""checks":[$status]""", Policy.ROUTE_HTTPS_STATUS))) }
        val onlyStatus = candidate(""""checks":[$status]""", Policy.ROUTE_HTTPS_STATUS, required = false)
        for (valid in listOf(proof, named, both, onlyStatus)) {
            assertEquals(valid, verify(sign(valid)).payload)
            val caps = valid.requiredCapabilities
            for (cap in listOf(Policy.ROUTE_HTTPS_BODY, Policy.ROUTE_HTTPS_STATUS)) {
                val changed = if (cap in caps) caps - cap else caps + cap
                invalid { verify(sign(valid.copy(requiredCapabilities = changed))) }
            }
        }
        invalid { verify(sign(proof.copy(operation = "release"))) }
        invalid { verify(sign(proof.copy(requiredCapabilities = proof.requiredCapabilities - "route.health.v1"))) }
        invalid { verify(sign(proof.copy(schemaVersion = 1, keyThumbprint = "",
            requiredCapabilities = proof.requiredCapabilities - "policy.keybound.v2"))) }
        invalid { verify(sign(named.copy(requiredCapabilities = named.requiredCapabilities - Policy.ROUTE_CHECK_PLAN))) }
    }

    @Test fun exitCheckRequiresMatchingCapabilityOnKeyBoundConfiguration() {
        val baseline = payload()
        val engine = """{"outbounds":[{"type":"direct","tag":"direct"}],"route_checks":[{"outbound":"direct","checks":[{"method":"https_exit_ip","target":"https://health.example.invalid/address","expected_ip":"192.0.2.9"}]}]}"""
        val qualified = baseline.copy(schemaVersion = 2, keyThumbprint = enc(ByteArray(32) { 9 }),
            requiredCapabilities = baseline.requiredCapabilities + listOf("policy.keybound.v2", "route.health.v1", Policy.ROUTE_EXIT_IP),
            engineConfigB64 = enc(engine.toByteArray()), contentHash = Policy.hash(engine))
        assertEquals(engine, verify(sign(qualified)).engineConfig)
        invalid { verify(sign(qualified.copy(operation = "release"))) }
        invalid { verify(sign(qualified.copy(requiredCapabilities = qualified.requiredCapabilities - Policy.ROUTE_EXIT_IP))) }
        invalid { verify(sign(qualified.copy(engineConfigB64 = baseline.engineConfigB64, contentHash = baseline.contentHash))) }
    }

    @Test fun countryCheckRequiresItsOwnBoundCapabilityAndCannotReuseIpAuthority() {
        val baseline = payload()
        val engine = """{"outbounds":[{"type":"direct","tag":"direct"}],"route_checks":[{"outbound":"direct","checks":[{"method":"https_exit_country","target":"https://health.example.invalid/","expected_exit_class":"RU"}]}]}"""
        val qualified = baseline.copy(schemaVersion = 2, keyThumbprint = enc(ByteArray(32) { 9 }),
            requiredCapabilities = baseline.requiredCapabilities + listOf("policy.keybound.v2", "route.health.v1", Policy.ROUTE_EXIT_COUNTRY),
            engineConfigB64 = enc(engine.toByteArray()), contentHash = Policy.hash(engine))
        assertEquals(engine, verify(sign(qualified)).engineConfig)
        for (changed in listOf(qualified.copy(operation = "release"),
            qualified.copy(requiredCapabilities = qualified.requiredCapabilities - Policy.ROUTE_EXIT_COUNTRY),
            qualified.copy(requiredCapabilities = qualified.requiredCapabilities - "route.health.v1"),
            qualified.copy(requiredCapabilities = qualified.requiredCapabilities - Policy.ROUTE_EXIT_COUNTRY + Policy.ROUTE_EXIT_IP),
            qualified.copy(engineConfigB64 = baseline.engineConfigB64, contentHash = baseline.contentHash))) {
            invalid { verify(sign(changed)) }
        }
        val both = engine.replace("\"checks\":[{", "\"checks\":[{\"method\":\"https_exit_ip\",\"target\":\"https://health.example.invalid/ip\",\"expected_ip\":\"192.0.2.9\"},{")
        val combined = qualified.copy(requiredCapabilities = qualified.requiredCapabilities + Policy.ROUTE_EXIT_IP,
            engineConfigB64 = enc(both.toByteArray()), contentHash = Policy.hash(both))
        assertEquals(both, verify(sign(combined)).engineConfig)
        invalid { verify(sign(combined.copy(requiredCapabilities = combined.requiredCapabilities - Policy.ROUTE_EXIT_COUNTRY))) }
        invalid { verify(sign(combined.copy(requiredCapabilities = combined.requiredCapabilities - Policy.ROUTE_EXIT_IP))) }
    }

    @Test fun replayAndFloorsSurviveSerialization() {
        val p = verify(sign()); val j = Policy.stage(Journal(), p)
        val disk = Policy.json.decodeFromString<Journal>(Policy.json.encodeToString(j))
        invalid { Policy.stage(disk.copy(phase = "rolled_back", candidate = null), p) }
        invalid { Policy.stage(Journal(epoch = 2), verify(sign(payload(3).copy(securityEpoch = 1)))) }
        invalid { Policy.stage(Journal(floor = 2), verify(sign(payload(3).copy(revocationFloor = 1)))) }
    }
    @Test fun commitAndSingleRollbackNeverPromoteFailure() {
        val v = verify(sign()); val first = Policy.finish(Policy.begin(Policy.stage(Journal(), v), listOf(true)), v, listOf(true), true)
        assertEquals("committed", first.phase); assertEquals(v.envelope, first.lastGood)
        val next = verify(sign(payload(2))); val applying = Policy.begin(Policy.stage(first, next), listOf(true))
        val failed = Policy.finish(applying, next, listOf(false), true)
        assertEquals("rolled_back", failed.phase); assertEquals(first.active, failed.active)
        assertEquals(listOf(2L), failed.failedRevisions); invalid { Policy.stage(failed, next) }
        invalid { Policy.stage(failed, verify(sign(payload(3)))) }
        assertEquals("rolled_back", Policy.finish(applying, next, listOf(true), false).phase)
    }
    @Test fun baselineOutageCanDegradeButNeverHideRegression() {
        val first = verify(sign())
        val old = Policy.finish(Policy.begin(Policy.stage(Journal(), first), emptyList()), first, listOf(true), true)
        val v = verify(sign(payload(2).copy(activation = payload().activation.copy(allowDegraded = true))))
        val staged = Policy.stage(old, v)
        assertEquals("degraded", Policy.finish(Policy.begin(staged, listOf(false)), v, listOf(false), true).phase)
        assertEquals("rolled_back", Policy.finish(Policy.begin(staged, listOf(true)), v, listOf(false), true).phase)
        assertEquals("rolled_back", Policy.finish(Policy.begin(staged, emptyList()), v, listOf(false), true).phase)
        assertEquals("rolled_back", Policy.finish(Policy.begin(staged, listOf(false)), v, listOf(false), false).phase)
    }
    @Test fun firstActivationCannotMistakeMissingEvidenceForAnOutage() {
        val v = verify(sign(payload().copy(activation = payload().activation.copy(allowDegraded = true))))
        for (unmeasured in listOf(emptyList<Boolean>(), listOf(false))) {
            val applying = Policy.begin(Policy.stage(Journal(), v), unmeasured)
            assertTrue(applying.baseline.isEmpty())
            assertFalse(Policy.allowsDegraded(applying, v, listOf(false)))
            val rejected = Policy.finish(applying, v, listOf(false), true)
            assertEquals("rolled_back", rejected.phase)
            assertNull(rejected.active)
            assertEquals(listOf(1L), rejected.failedRevisions)
            assertEquals("committed", Policy.finish(applying, v, listOf(true), true).phase)
        }
    }
    @Test fun measuredBaselineCannotCrossIntentNetworkEngineOrSignedTarget() {
        val first = verify(sign())
        val old = Policy.finish(Policy.begin(Policy.stage(Journal(), first), emptyList()), first, listOf(true), true)
        val check = payload().activation.checks.single()
        fun next(target: String) = verify(sign(payload(2).copy(activation = Gate(30, true, listOf(check.copy(target = target))))))
        val candidate = next(check.target)
        val other = next("https://different.example.invalid/generate_204")
        val staged = Policy.stage(old, candidate)
        fun capture(previous: Verified? = first, hash: String = first.payload.contentHash,
                    proposed: Verified = candidate, results: List<Boolean> = listOf(false)) =
            MeasuredBaseline.capture(staged, previous, hash, proposed, 7, 11, results)
        assertNull(capture(previous = null))
        assertNull(capture(previous = candidate))
        assertNull(capture(hash = ""))
        assertNull(capture(proposed = other))
        assertNull(capture(results = emptyList()))
        assertNull(capture(results = listOf(false, true)))
        val mutable = mutableListOf(false)
        val proof = checkNotNull(capture(results = mutable))
        mutable[0] = true
        val applying = Policy.begin(staged, proof.values)
        assertEquals(listOf(false), applying.baseline)
        assertTrue(proof.matches(applying, 7, 11))
        assertFalse(proof.matches(applying, 8, 11))
        assertFalse(proof.matches(applying, 7, 12))
        assertFalse(proof.matches(applying.copy(active = null), 7, 11))
        assertFalse(proof.matches(applying.copy(candidate = other.envelope), 7, 11))
        assertFalse(proof.matches(applying.copy(activationGeneration = 8), 7, 11))
        assertFalse(proof.matches(applying.copy(baseline = emptyList()), 7, 11))
        assertFalse(proof.matches(staged, 7, 11))
    }
    @Test fun offlineHomeCheckAllowsNonRuRecoveryButNeverANewRequiredFailure() {
        val checks = listOf(
            Check("non_ru", "https_204", "https://outside.example.invalid/generate_204"),
            Check("nas", "tcp_banner", "nas.example.invalid", 22, "SSH-"),
            Check("optional", "https_204", "https://optional.example.invalid/", required = false),
        )
        val first = verify(sign(payload().copy(activation = Gate(30, false, checks))))
        val old = Policy.finish(Policy.begin(Policy.stage(Journal(), first), emptyList()), first,
            listOf(true, true, true), true)
        val candidate = verify(sign(payload(2).copy(activation = Gate(30, true, checks))))
        val staged = Policy.stage(old, candidate)
        val actual = listOf(true, false, false)
        val applying = Policy.begin(staged, listOf(false, false, true))
        assertTrue(Policy.allowsDegraded(applying, candidate, actual))
        val degraded = Policy.finish(applying, candidate, actual, true)
        assertEquals("degraded", degraded.phase)
        assertEquals(candidate.envelope, degraded.active)
        assertEquals(first.envelope, degraded.lastGood)
        assertTrue(degraded.failedRevisions.isEmpty())
        assertEquals("committed", Policy.finish(applying, candidate, listOf(true, true, false), true).phase)
        val regression = Policy.begin(staged, listOf(false, true, false))
        assertFalse(Policy.allowsDegraded(regression, candidate, actual))
        val rolledBack = Policy.finish(regression, candidate, actual, true)
        assertEquals("rolled_back", rolledBack.phase)
        assertEquals(first.envelope, rolledBack.active)
        assertEquals(listOf(2L), rolledBack.failedRevisions)
        invalid { Policy.stage(rolledBack, candidate) }
        invalid { Policy.finish(rolledBack, candidate, actual, true) }
        invalid { Policy.finish(Policy.begin(staged, listOf(false)), candidate, actual, true) }
    }
    @Test fun jcsUsesUtf16OrderingAndDoesNotEscapeHtml() {
        val raw = """{"z":"<>&","a":0,"\ud83d\ude00":1,"\ue000":2}"""
        val canonical = Canonical.encode(Canonical.parse(raw))
        assertTrue(canonical.startsWith("{\"a\":0,\"z\":\"<>&\","))
        assertTrue(canonical.indexOf("😀") < canonical.indexOf("\ue000"))
        assertEquals(canonical, Canonical.encode(Canonical.parse(canonical)))
    }
    @Test fun goPublisherConformance() {
        val fixture = Policy.json.parseToJsonElement(checkNotNull(javaClass.classLoader?.getResourceAsStream("policy-vectors.json")).bufferedReader().use { it.readText() }).jsonObject
        fun bytes(name: String) = fixture.getValue(name).jsonPrimitive.content.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        val wire = listOf("headerHex", "payloadHex", "signatureHex").joinToString(".") { enc(bytes(it)) }
        val root = Base64.getEncoder().encodeToString(bytes("spkiHex"))
        val verified = Policy.verify(wire, mapOf("test-root" to root), fixture.getValue("device").jsonPrimitive.content, fixture.getValue("nowMs").jsonPrimitive.long)
        assertEquals(verified.payload.contentHash, Policy.hash(verified.engineConfig))
    }
    @Test fun releaseStillNeedsAuthorizedRevisionAndHealthyChecks() {
        val first = verify(sign())
        val committed = Policy.finish(Policy.begin(Policy.stage(Journal(), first), listOf(true)), first, listOf(true), true)
        val release = verify(sign(payload(2).copy(operation = "release")))
        val applying = Policy.begin(Policy.stage(committed, release), listOf(true))
        assertEquals("released", Policy.finish(applying, release, listOf(true), true).phase)
        assertEquals("rolled_back", Policy.finish(applying, release, listOf(false), true).phase)
        invalid { verify(sign(payload().copy(operation = "unrecognized"))) }
    }
    @Test fun trustedTimeCannotRewindOrSurviveBootWithoutFreshTime() {
        val anchor = TimeAnchor(now, 5000, 1)
        assertEquals(now + 1000, TrustedTime.estimate(anchor, 6000, 1))
        invalid { TrustedTime.estimate(anchor, 4999, 1) }
        invalid { TrustedTime.estimate(anchor, 6000, 2) }
        val refreshed = TrustedTime.accept(anchor, now, 5500, 1)
        assertEquals(now + 500, refreshed.wall)
        assertEquals(now + 1000, TrustedTime.estimate(refreshed, 6000, 1))
        invalid { TrustedTime.accept(refreshed, now - 1000, 6000, 1) }
        val boot = TrustedTime.accept(refreshed, now + 10000, 20, 2)
        assertEquals(now + 10000, TrustedTime.estimate(boot, 20, 2))
        invalid { TrustedTime.estimate(TimeAnchor(TrustedTime.MAX, 0, 1), 1, 1) }
    }
}
