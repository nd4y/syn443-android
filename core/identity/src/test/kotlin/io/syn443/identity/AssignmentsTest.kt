package io.syn443.identity

import io.syn443.policy.*
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.*
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64

private const val assignmentGraph = """{"edges":[],"groups":[{"features":["TCP","IPV4"],"id":"inside","intent":"INTERNAL","templates":["one"]}],"hops":[{"entryModes":["WIFI"],"exitClass":"INTERNAL","features":["TCP","IPV4"],"id":"hop"}],"schemaVersion":1,"templates":[{"id":"one","slots":[["hop"]]}]}"""

private fun managedAssignmentPeer(restricted: Boolean): String {
    val reference = Identity.hash("synthetic-reference".toByteArray())
    val managed = """{"overlayId":"home","resourceId":"resource","networkId":"inside","identityEpoch":1,"setupReference":"$reference","setupVersion":1}"""
    val alternative = if (restricted) ",\"restricted_detour\":\"exit\",\"direct_return_ipv4\":\"8.8.4.4\"" else ""
    return """{"type":"netbird","tag":"home","connection_mode":"direct","managed":$managed,"management_url":"https://overlay.example.invalid"$alternative}"""
}

internal fun restrictedAssignmentFixture(base: Payload): Payload = cellularAssignmentFixture(base, true)

private fun cellularAssignmentFixture(base: Payload, withOverlay: Boolean): Payload {
    fun endpoint(ip: String, name: String) = """{"address":"$ip","hostname":"$name.example.invalid","port":443,"path":"/probe"}"""
    val control = endpoint("8.8.8.8", "control")
    val comparisons = listOf(endpoint("1.1.1.1", "first"), endpoint("9.9.9.9", "second")).joinToString(",")
    val catalogue = """{"hop":{"server":"192.0.2.1","server_port":443,"tag":"hop","type":"vless","uuid":"00000000-0000-4000-8000-000000000001"}}"""
    val adaptive = """{"catalogueB64":"${Identity.encode(catalogue.toByteArray())}","graphB64":"${Identity.encode(assignmentGraph.toByteArray())}","groups":{"inside":"managed-inside"},"schemaVersion":1}"""
    val exit = """{"type":"vless","tag":"exit","server":"exit.example.invalid","server_port":443,"uuid":"00000000-0000-4000-8000-000000000002"}"""
    val overlay = if (withOverlay) ",$exit,${managedAssignmentPeer(true)}" else ""
    val engine = """{"outbounds":[{"type":"syn443-adaptive","tag":"managed-inside","group":"inside"}$overlay],"route":{"final":"managed-inside"},"route_checks":[{"outbound":"managed-inside","checks":[{"method":"tcp","target":"192.0.2.7:22"}]}],"adaptive_routes":$adaptive,"cellular_detection":{"control":$control,"comparisons":[$comparisons]}}"""
    val required = IdentityOperation.requiredCapabilities + listOf(
        "route.health.v1", Policy.ROUTE_ADAPTIVE_TCP, Policy.ROUTE_DECISION, Policy.CELLULAR_DETECTION
    ) + if (withOverlay) listOf("overlay.credentials.v1", "netbird.direct", "netbird.vless", Policy.NETBIRD_RESTRICTED) else emptyList()
    return base.copy(algorithmRevision = Policy.ADAPTIVE_ALGORITHM, requiredCapabilities = required,
        engineConfigB64 = Identity.encode(engine.toByteArray()), contentHash = Policy.hash(engine))
}

class AssignmentsTest {
    private val root=KeyPairGenerator.getInstance("EC").apply {initialize(ECGenParameterSpec("secp256r1"))}.generateKeyPair()
    private val device=KeyPairGenerator.getInstance("EC").apply {initialize(ECGenParameterSpec("secp256r1"))}.generateKeyPair()
    private val bootstrap=Bootstrap("fixture","https://id.example.invalid/realms/test","syn443-android","https://api.example.invalid",
        mapOf("fixture-root" to Base64.getEncoder().encodeToString(root.public.encoded)))
    private val now=1_800_000_000_000L
    private val time=TrustedTime(1,1000,now,now+1000)
    private val thumb=Identity.thumbprint(device.public as ECPublicKey)
    private val authority=Identity.bootstrapAuthority(bootstrap)
    private val session=SessionReply(DeviceSession(Identity.random(),Identity.random(),Identity.random(),now+590_000,now+86_000_000,0,Identity.random()),time,authority,thumb)
    private val login=LoginIntent(generation=1,revision=5,phase=LoginPhase.PROVISIONING,authority=authority,serviceId=bootstrap.serviceId,
        keyAlias="syn443-dpop-"+Identity.random(),thumbprint=thumb,ownerTag=LoginRecovery.ownerTag(bootstrap,"test"),protectedHash=Identity.random(),
        maybeRegistered=true,deviceId=session.session.deviceId,sessionGeneration=0)
    private val payload=LoginPayload(bootstrap,session=session)
    private val engine="""{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}"""
    private fun policy(revision:Long=1)=Payload(2,revision,0,0,login.deviceId,"syn443-device",now,now,now+30_000,now+3_600_000,
        IdentityOperation.requiredCapabilities,"m1-local-v1",Identity.encode(engine.toByteArray()),Policy.hash(engine),
        Gate(30,false,listOf(Check("internet","https_204","https://health.example.org/generate_204"))),keyThumbprint=thumb)
    private fun xmuxPolicy(): Payload {
        val catalogue = """{"hop":{"server":"192.0.2.1","server_port":443,"tag":"hop","transport":{"type":"xhttp","xmux":{}},"type":"vless","uuid":"00000000-0000-4000-8000-000000000001"}}"""
        val graph = assignmentGraph
        val config = """{"outbounds":[{"type":"syn443-adaptive","tag":"managed-inside","group":"inside"}],"route":{"final":"managed-inside"},"route_checks":[{"outbound":"managed-inside","checks":[{"method":"tcp","target":"192.0.2.7:22"}]}],"adaptive_routes":{"catalogueB64":"${Identity.encode(catalogue.toByteArray())}","graphB64":"${Identity.encode(graph.toByteArray())}","groups":{"inside":"managed-inside"},"schemaVersion":1}}"""
        return policy(3).copy(securityEpoch = 2, revocationFloor = 2, algorithmRevision = Policy.ADAPTIVE_ALGORITHM,
            requiredCapabilities = IdentityOperation.requiredCapabilities + listOf(
                "route.health.v1", Policy.ROUTE_ADAPTIVE_TCP, Policy.ROUTE_DECISION, Policy.ROUTE_XHTTP_XMUX,
            ), engineConfigB64 = Identity.encode(config.toByteArray()), contentHash = Policy.hash(config))
    }
    private fun signed(p:Payload=policy()):String {
        val header="""{"alg":"ES256","kid":"fixture-root","typ":"syn443-policy+jws"}"""
        val input=Identity.encode(header.toByteArray())+"."+Identity.encode(Canonical.encode(Canonical.parse(Policy.json.encodeToString(p))).toByteArray())
        val signature=Signature.getInstance("SHA256withECDSAinP1363Format").run {initSign(root.private);update(input.toByteArray());sign()}
        return input+"."+Identity.encode(signature)
    }
    private fun receive(state:AssignmentState=AssignmentState(),p:Payload=policy(),intent:LoginIntent=login,approved:LoginPayload=payload)=
        Assignments.receive(state,intent,approved,PolicyReply(signed(p),time),1,1000)
    private fun acknowledged(state:AssignmentState,approved:LoginPayload=payload)=
        LoginRecovery.policyCached(login,1,Assignments.receipt(state,login,approved,1,1000),login.protectedHash)
    private fun invalid(block:()->Unit) {assertThrows(IllegalArgumentException::class.java,block)}

    private val full = payload.copy(advertisedCapabilities = CapabilityNegotiation.restrictedInventory)
    private val declared = IdentityOperation.supportedCapabilities.sorted()
    private val withDetector = (declared + Policy.CELLULAR_DETECTION).sorted()

    @Test fun restrictedAssignmentsRequireCompleteAvailabilityAndBoundAuthority() {
        val plan = restrictedAssignmentFixture(policy())
        val first = receive(p = plan, approved = full)
        val current = acknowledged(first, full)
        val verified = Assignments.authorized(first, current, full, 1, 1000, candidate = true)
        assertEquals("8.8.4.4", verified.restrictedNetBird?.directReturnIPv4)
        assertNotNull(verified.cellularDetection)
        assertNotNull(OverlayAssignments.resolve(verified, bootstrap.serviceId, login.ownerTag, login.deviceId, thumb))
        assertThrows(IllegalStateException::class.java) {
            Assignments.receipt(first, login, full, 1, 1000) { desired ->
                assertEquals(verified.envelope, desired.envelope)
                error("peer_registration_required")
            }
        }
        for (names in listOf(null, declared, withDetector, CapabilityNegotiation.restrictedInventory - "netbird.vless")) {
            val older = payload.copy(advertisedCapabilities = names)
            invalid { receive(p = plan, approved = older) }
            invalid { Assignments.receipt(first, login, older, 1, 1000) { fail("unapproved peer") } }
            invalid { Assignments.authorized(first, current, older, 1, 1000, candidate = true) }
        }
        invalid { receive(p = plan.copy(targetDevice = Identity.random()), approved = full) }
        invalid { receive(p = plan.copy(keyThumbprint = Identity.random()), approved = full) }
        invalid { receive(p = plan.copy(notBeforeMs = now + 1), approved = full) }
        invalid { receive(p = plan.copy(requiredCapabilities = plan.requiredCapabilities - Policy.NETBIRD_RESTRICTED), approved = full) }
    }

    @Test fun fullInventoryPreservesOrdinaryManagedAndCellularAssignments() {
        fun verify(p: Payload, names: List<String>): Verified {
            val approved = payload.copy(advertisedCapabilities = names)
            val state = receive(p = p, approved = approved)
            return Assignments.authorized(state, acknowledged(state, approved), approved, 1, 1000, candidate = true)
        }
        val config = """{"outbounds":[${managedAssignmentPeer(false)}],"route":{"final":"home"}}"""
        val direct = policy().copy(engineConfigB64 = Identity.encode(config.toByteArray()), contentHash = Policy.hash(config),
            requiredCapabilities = IdentityOperation.requiredCapabilities + "overlay.credentials.v1")
        val all = CapabilityNegotiation.restrictedInventory
        for (names in listOf(declared, all)) {
            val verified = verify(direct, names)
            assertNull(verified.restrictedNetBird)
            assertNotNull(OverlayAssignments.resolve(verified, bootstrap.serviceId, login.ownerTag, login.deviceId, thumb))
        }
        for (extra in listOf("netbird.direct", "netbird.vless", Policy.NETBIRD_RESTRICTED)) {
            invalid { verify(direct.copy(requiredCapabilities = direct.requiredCapabilities + extra), all) }
        }
        val detection = cellularAssignmentFixture(policy(), false)
        invalid { verify(detection, declared) }
        for (names in listOf(withDetector, all)) {
            val verified = verify(detection, names)
            assertNotNull(verified.cellularDetection)
            assertNull(verified.restrictedNetBird)
        }
        assertEquals(engine, verify(policy(), all).engineConfig)
        assertTrue(Policy.ROUTE_XHTTP_XMUX in verify(xmuxPolicy(), all).payload.requiredCapabilities)
    }

    @Test fun restrictedJournalRenewalAndRollbackRecheckTheLiveApproval() {
        val plan = restrictedAssignmentFixture(policy())
        val first = receive(p = plan, approved = full)
        val cached = acknowledged(first, full)
        val applied = Assignments.finish(Assignments.begin(first, cached, full, listOf(false), 1, 1000),
            cached, full, listOf(true), true, 1, 1000)
        val renewed = receive(applied, plan.copy(revision = 2, offlineUntilMs = now + 7_200_000), cached, full)
        assertEquals("committed", renewed.journal.phase)
        assertEquals(applied.journal.activationGeneration, renewed.journal.activationGeneration)
        val restored = Policy.json.decodeFromString<AssignmentState>(Policy.json.encodeToString(renewed))
        val next = acknowledged(restored, full)
        val permit = Assignments.permit(restored, next, full, 1, 1000)
        assertNotNull(permit.authorized(next, restored, 1, 1000).restrictedNetBird)
        invalid { Assignments.permit(restored, next, payload, 1, 1000) }
        invalid { Assignments.permit(restored, next, full, 2, 1000) }
        invalid { Assignments.lastWorkingPolicy(restored, next, payload, 1, 1000) }
        val changed = receive(restored, policy(3), next, full)
        val current = acknowledged(changed, full)
        val applying = Assignments.begin(changed, current, full, listOf(true), 1, 1000)
        val rolled = Assignments.abort(applying, current, full, "native_activation_failed")
        assertEquals("rolled_back", rolled.journal.phase)
        assertEquals(2L, Assignments.lastWorkingPolicy(rolled, current, full, 1, 1000).configRevision)
        assertNotNull(Assignments.authorized(rolled, current, full, 1, 1000).restrictedNetBird)
        invalid { Assignments.authorized(rolled, current, payload, 1, 1000) }
    }

    private class OfflineBrowserFixture(
        val state: AssignmentState, val refresh: LoginIntent, val permit: AssignmentPermit,
        val browser: LoginIntent, val pending: Pending, val offline: LoginIntent,
    ) {
        val started = pending.startedElapsedMs
        val expired = started + 300_000
        fun arm() = OfflineReauthContinuation.arm(refresh, state, permit, browser, pending, 1, started)
        fun ready() = arm().afterBrowserExpiry(browser, pending, offline, 1, expired)
    }

    private fun offlineBrowser(restricted: Boolean = false): OfflineBrowserFixture {
        val base = policy(3).copy(securityEpoch = 2, revocationFloor = 2)
        val approved = if (restricted) full else payload
        val staged = receive(p = if (restricted) restrictedAssignmentFixture(base) else base, approved = approved)
        val current = acknowledged(staged, approved)
        val applying = Assignments.begin(staged, current, approved, listOf(false), 1, 1000)
        val committed = Assignments.finish(applying, current, approved, listOf(true), true, 1, 1000)
        val permit = Assignments.permit(committed, current, approved, 1, 1000)
        val refresh = LoginRecovery.beginRefresh(current, current.generation, 1, 1000)
        val started = 181_000L
        val pending = Identity.newPending(refresh.generation, refresh.thumbprint, 1, started)
        val browser = LoginRecovery.beginReauthentication(refresh, refresh.generation, 1, started)
            .copy(protectedHash = Identity.random())
        val offline = LoginRecovery.needsReauthentication(browser, browser.generation)
        return OfflineBrowserFixture(committed, refresh, permit, browser, pending, offline)
    }

    @Test fun offlineReauthenticationDoesNotRecoverRestrictedApprovalFromTheJournal() {
        val f = offlineBrowser(restricted = true)
        val ready = OfflineReauthContinuation.decode(f.ready().encode())
        invalid { ready.permit(f.offline, f.state, bootstrap, thumb, 1, f.expired) }
    }

    @Test fun expiredSameKeyBrowserRestoresOnlyTheOriginalCommittedOfflineLease() {
        val f = offlineBrowser()
        val hold = f.arm()
        invalid { hold.authorize(f.browser, f.state, bootstrap, thumb, 1, f.expired) }
        invalid { hold.authorize(f.offline, f.state, bootstrap, thumb, 1, f.expired) }
        val ready = hold.afterBrowserExpiry(f.browser, f.pending, f.offline, 1, f.expired)
        val restored = ready.authorize(f.offline, f.state, bootstrap, thumb, 1, f.expired)
        assertEquals(f.state.journal.active, restored.envelope)
        assertEquals(3L, restored.payload.revision)
        assertEquals(2L, restored.payload.revocationFloor)
        assertEquals(2L, restored.payload.securityEpoch)
        assertEquals(f.refresh.deviceId, f.offline.deviceId)
        assertEquals(f.refresh.thumbprint, f.offline.thumbprint)
        assertTrue(f.offline.reauthRevision > f.refresh.reauthRevision)
        assertNull(f.offline.operation)
        assertEquals(f.permit.deadlineElapsed, ready.deadlineElapsed)
        assertEquals("OfflineReauthContinuation([redacted])", ready.toString())
        ready.authorize(f.offline, f.state, bootstrap, thumb, 1, ready.deadlineElapsed - 1_000)
        invalid { ready.authorize(f.offline, f.state, bootstrap, thumb, 1, ready.deadlineElapsed - 1) }
        invalid { ready.authorize(f.offline, f.state, bootstrap, thumb, 1, ready.deadlineElapsed) }
    }

    @Test fun offlineReauthenticationRejectsEarlyForeignAndConsumedBrowserAttempts() {
        val f = offlineBrowser()
        val hold = f.arm()
        invalid { OfflineReauthContinuation.arm(f.refresh, f.state, f.permit, f.browser, f.pending, 1, f.started - 1) }
        val denied = LoginRecovery.needsReauthentication(f.refresh, f.refresh.generation)
        invalid { OfflineReauthContinuation.arm(denied, f.state, f.permit, f.browser, f.pending, 1, f.started) }
        invalid { hold.afterBrowserExpiry(f.browser, f.pending, f.offline, 1, f.expired - 1) }
        invalid { hold.afterBrowserExpiry(f.browser, f.pending, f.offline, 2, f.expired) }
        invalid { hold.afterBrowserExpiry(f.browser, f.pending.copy(startedElapsedMs = f.started + 1), f.offline, 1, f.expired + 1) }
        invalid { hold.afterBrowserExpiry(f.browser.copy(protectedHash = Identity.random()), f.pending, f.offline, 1, f.expired) }
        val consumed = LoginRecovery.consumeCallback(f.browser, f.browser.generation)
        val attempted = LoginRecovery.needsReauthentication(consumed, consumed.generation)
        invalid { hold.afterBrowserExpiry(consumed, f.pending, attempted, 1, f.expired) }
        val ready = f.ready()
        val loggedOut = LoginRecovery.cancel(f.offline, f.offline.generation)
        invalid { ready.authorize(loggedOut, f.state, bootstrap, thumb, 1, f.expired) }
        invalid { ready.authorize(attempted, f.state, bootstrap, thumb, 1, f.expired) }
        invalid { ready.authorize(f.offline, f.state, bootstrap, thumb, 2, f.expired) }
    }

    @Test fun offlineReauthenticationRejectsNewFloorsForeignKeyAndChangedJournal() {
        val f = offlineBrowser()
        val ready = f.ready()
        invalid { ready.authorize(f.offline, f.state, bootstrap, Identity.random(), 1, f.expired) }
        invalid { ready.authorize(f.offline, f.state, bootstrap.copy(apiOrigin = "https://foreign.example.invalid"), thumb, 1, f.expired) }
        invalid { ready.authorize(f.offline.copy(ownerTag = LoginRecovery.ownerTag(bootstrap,"different")), f.state, bootstrap, thumb, 1, f.expired) }
        val journal = f.state.journal
        val replacement = signed(policy(4).copy(securityEpoch = 2, revocationFloor = 2))
        val changed = listOf(journal.copy(floor = 3), journal.copy(epoch = 3),
            journal.copy(activationGeneration = journal.activationGeneration + 1),
            journal.copy(active = replacement, desired = replacement))
        for (current in changed) {
            invalid { ready.authorize(f.offline, f.state.copy(journal = current), bootstrap, thumb, 1, f.expired) }
        }
        val newAnchor = time.copy(upperMs = time.upperMs + 1)
        invalid { ready.authorize(f.offline, f.state.copy(time = newAnchor), bootstrap, thumb, 1, f.expired) }
    }

    @Test fun adaptiveXmuxNeedsPersistedApprovalAcrossColdStartAndReauthentication() {
        val marker = Policy.ROUTE_XHTTP_XMUX
        val legacy = CapabilityNegotiation.canonical(IdentityOperation.supportedCapabilities - marker)
        val oldPayload = payload.copy(advertisedCapabilities = legacy)
        val reply = PolicyReply(signed(xmuxPolicy()), time)
        invalid { Assignments.receive(AssignmentState(), login, payload, reply, 1, 1000) }
        invalid { Assignments.receive(AssignmentState(), login, oldPayload, reply, 1, 1000) }

        val classic = receive(p = policy(2).copy(securityEpoch = 2, revocationFloor = 2))
        val reentered = login.copy(reauthRevision = 5)
        val reauthenticated = oldPayload.copy(registration = RegisteredLogin.from(reentered))
        invalid { Assignments.receive(classic, reentered, reauthenticated, reply, 1, 1000) }

        val supported = CapabilityNegotiation.canonical(IdentityOperation.supportedCapabilities)
        val approved = reauthenticated.copy(advertisedCapabilities = supported)
        val restored = LoginPayload.decode(approved.encode(), reentered)
        assertEquals(supported, restored.advertisedCapabilities)
        val staged = Assignments.receive(classic, reentered, restored, reply, 1, 1000)
        assertEquals(classic.identity, staged.identity)
        assertEquals(classic.journal.floor, staged.journal.floor)
        assertEquals(classic.journal.epoch, staged.journal.epoch)
        assertEquals(3L, staged.journal.maxRevision)
        invalid { Assignments.receive(staged, reentered, restored, PolicyReply(signed(xmuxPolicy().copy(revision = 2)), time), 1, 1000) }
    }

    @Test fun bodyProofRequiresConfirmedDeviceAvailability() {
        val digest = Policy.hash("synthetic answer")
        val config = """{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"},
            "route_checks":[{"outbound":"direct","required":true,"checks":[{"method":"https_body",
            "target":"https://probe.example.invalid/","expected_body_sha256":"$digest"}]}]}"""
        val proof = policy().copy(requiredCapabilities = IdentityOperation.requiredCapabilities +
            listOf("route.health.v1", Policy.ROUTE_HTTPS_BODY), engineConfigB64 = Identity.encode(config.toByteArray()),
            contentHash = Policy.hash(config))
        val reply = PolicyReply(signed(proof), time)
        invalid { Assignments.receive(AssignmentState(), login, payload, reply, 1, 1000) }
        for (extra in listOf(emptyList(), listOf(Policy.CELLULAR_DETECTION))) {
            val before = payload.copy(advertisedCapabilities = (IdentityOperation.xmuxCapabilities + extra).sorted())
            invalid { Assignments.receive(AssignmentState(), login, before, reply, 1, 1000) }
            val approved = payload.copy(advertisedCapabilities = (IdentityOperation.supportedCapabilities + extra).sorted())
            val staged = Assignments.receive(AssignmentState(), login, approved, reply, 1, 1000)
            assertEquals(reply.envelope, staged.journal.candidate)
        }
    }

    @Test fun legacySignedXmuxAcceptsFullEighteenButPartialDetectorAvailabilityStaysClosed() {
        val detector = CapabilityNegotiation.CELLULAR_DETECTION
        val base = CapabilityNegotiation.canonical(IdentityOperation.xmuxCapabilities)
        assertEquals(17, base.size)
        val full = payload.copy(advertisedCapabilities=CapabilityNegotiation.canonical(base + detector))
        val partial = payload.copy(advertisedCapabilities=CapabilityNegotiation.canonical(base - Policy.ROUTE_XHTTP_XMUX + detector))
        partial.requireBound(login) // Representable partial sidecar state is not a read approval.
        assertNull(CellularPolicyReadApproval.forCurrentSession(login, partial) { true })
        assertNotNull(CellularPolicyReadApproval.forCurrentSession(login, full) { true })
        val reply = PolicyReply(signed(xmuxPolicy()), time)
        val verified = Policy.verifyBound(reply.envelope, bootstrap.roots, login.deviceId, login.thumbprint, time.upperMs)
        assertTrue(Policy.ROUTE_XHTTP_XMUX in verified.payload.requiredCapabilities)
        assertFalse(detector in verified.payload.requiredCapabilities)
        val staged = Assignments.receive(AssignmentState(), login, full, reply, 1, 1000)
        assertEquals(reply.envelope, staged.journal.desired)
        invalid { Assignments.receive(AssignmentState(), login, partial, reply, 1, 1000) }
    }

    @Test fun reauthenticationReanchorsStaleTimeWithoutResettingPolicyFloors() {
        val before=receive(p=policy(3).copy(securityEpoch=2,revocationFloor=2))
        val renewedLogin=login.copy(reauthRevision=5)
        val elapsed=90_001_000L
        val current=now+90_000_000
        val fresh=TrustedTime(1,elapsed,current,current+1000)
        val renewedPayload=payload.copy(session=session.copy(time=fresh),registration=RegisteredLogin.from(renewedLogin))
        val newPolicy=policy(4).copy(securityEpoch=2,revocationFloor=2,issuedAtMs=current,
            notBeforeMs=current,refreshAfterMs=current+30_000,offlineUntilMs=current+3_600_000)
        fun receiveRenewed(p:Payload,time:TrustedTime)=Assignments.receive(before,renewedLogin,renewedPayload,
            PolicyReply(signed(p),time),1,elapsed)
        val result=receiveRenewed(newPolicy,fresh)
        assertEquals(before.identity,result.identity);assertEquals(2L,result.journal.floor)
        assertEquals(2L,result.journal.epoch);assertEquals(4L,result.journal.maxRevision)
        invalid {receiveRenewed(newPolicy.copy(revision=2),fresh)}
        invalid {receiveRenewed(newPolicy.copy(securityEpoch=1),fresh)}
        invalid {receiveRenewed(newPolicy,fresh.copy(lowerMs=current-600_000,upperMs=current-599_000))}
    }
    @Test fun activationReportPersistsOnlyFinalCurrentEnvelopeDecisions() {
        val first=receive();val enrolled=acknowledged(first)
        assertNull(Assignments.report(first,enrolled,payload,1,1000))
        val applying=Assignments.begin(first,enrolled,payload,listOf(false),1,1000)
        assertNull(Assignments.report(applying,enrolled,payload,1,1000))
        val committed=Assignments.finish(applying,enrolled,payload,listOf(true),true,1,1000)
        val restored=Policy.json.decodeFromString<AssignmentState>(Policy.json.encodeToString(committed))
        val report=checkNotNull(Assignments.report(restored,enrolled,payload,1,1000))
        assertEquals(DeviceActivationReport(1,1,enrolled.policyHash,committed.journal.activationGeneration,"committed",1),report)
        assertFalse(report.toString().contains(enrolled.policyHash))
        invalid {Assignments.report(restored,enrolled.copy(policyHash=Identity.random()),payload,1,1000)}
        invalid {Assignments.report(restored,enrolled,payload,2,1000)}
        val renewed=receive(committed,policy(2).copy(offlineUntilMs=now+7_200_000),enrolled)
        assertEquals("committed",renewed.journal.phase)
        assertNull(Assignments.report(renewed,acknowledged(renewed),payload,1,1000))
        val changed=receive(committed,policy(2).copy(activation=policy().activation.copy(timeoutSeconds=31)),enrolled)
        val current=acknowledged(changed)
        val rollback=Assignments.abort(Assignments.begin(changed,current,payload,listOf(true),1,1000),current,payload,"required_route_failed")
        assertEquals(DeviceActivationReport(1,2,current.policyHash,rollback.journal.activationGeneration,"rolled_back",1),
            Assignments.report(rollback,current,payload,1,1000))
        assertEquals(1L,Assignments.authorized(rollback,current,payload,1,1000).payload.revision)
    }
    @Test fun freshOwnedRenewalObservationUsesNewEnvelopeWithoutChangingExecutionState() {
        val good=committed();val original=acknowledged(good)
        val renewed=receive(good,policy(2).copy(offlineUntilMs=now+7_200_000),original)
        val current=acknowledged(renewed)
        assertNull(renewed.activationReport)
        val observed=Assignments.confirmActive(renewed,current,payload,current.policyHash,
            renewed.journal.activationGeneration,Policy.hash(engine),1,1000)
        assertEquals(renewed,observed.copy(activationReport=null))
        assertEquals(good.journal.activationGeneration,observed.journal.activationGeneration)
        assertEquals(DeviceActivationReport(1,2,current.policyHash,good.journal.activationGeneration,"committed",2),
            Assignments.report(observed,current,payload,1,1000))
        assertNotEquals(good.activationReport,observed.activationReport)
    }
    @Test fun renewalObservationRejectsOldReceiptGenerationOwnerAndCurrentAuthorityChanges() {
        val good=committed();val old=acknowledged(good)
        val renewed=receive(good,policy(2).copy(offlineUntilMs=now+7_200_000),old);val current=acknowledged(renewed)
        fun confirm(state:AssignmentState=renewed,intent:LoginIntent=current,receipt:String=current.policyHash,
                    activation:Long=renewed.journal.activationGeneration,hash:String=Policy.hash(engine),boot:Int=1,elapsed:Long=1000) =
            Assignments.confirmActive(state,intent,payload,receipt,activation,hash,boot,elapsed)
        invalid {confirm(receipt=old.policyHash)}
        invalid {confirm(activation=renewed.journal.activationGeneration+1)}
        invalid {confirm(hash=Policy.hash("other"))}
        invalid {confirm(intent=current.copy(generation=current.generation+1))}
        invalid {confirm(intent=current.copy(thumbprint=Identity.random()))}
        invalid {confirm(boot=2)}
        invalid {confirm(elapsed=999)}
        invalid {confirm(elapsed=7_201_000)}
        invalid {confirm(state=renewed.copy(journal=renewed.journal.copy(epoch=1)))}
        invalid {confirm(state=renewed.copy(journal=renewed.journal.copy(floor=3)))}
        invalid {confirm(state=renewed.copy(journal=renewed.journal.copy(maxRevision=3)))}
        assertNull(renewed.activationReport)
    }
    @Test fun renewalObservationRejectsNonCurrentPhasesAndConflictingReport() {
        val good=committed();val renewed=receive(good,policy(2),acknowledged(good));val current=acknowledged(renewed)
        fun confirm(state:AssignmentState,intent:LoginIntent=current)=Assignments.confirmActive(state,intent,payload,
            current.policyHash,renewed.journal.activationGeneration,Policy.hash(engine),1,1000)
        for(phase in listOf("prepared","applying","rolled_back","rejected"))
            invalid {confirm(renewed.copy(journal=renewed.journal.copy(phase=phase)))}
        invalid {confirm(renewed.copy(journal=renewed.journal.copy(candidate=renewed.journal.active)))}
        invalid {confirm(renewed.copy(journal=renewed.journal.copy(desired=good.journal.desired)))}
        invalid {confirm(renewed.copy(applyDeadlineElapsed=2000,applyBoot=1))}
        invalid {confirm(renewed.copy(activationReport=good.activationReport))}
        invalid {confirm(renewed,current.copy(phase=LoginPhase.REFRESHING,refreshReturnPhase=LoginPhase.POLICY_CACHED))}
        assertNull(renewed.activationReport)
    }
    @Test fun renewalObservationKeepsDegradedOutcomeAndIsIdempotent() {
        val good=committed();val renewed=receive(good,policy(2),acknowledged(good))
            .let {it.copy(journal=it.journal.copy(phase="degraded"))}
        val current=acknowledged(renewed)
        fun confirm(state:AssignmentState)=Assignments.confirmActive(state,current,payload,current.policyHash,
            renewed.journal.activationGeneration,Policy.hash(engine),1,1000)
        val observed=confirm(renewed)
        assertEquals("degraded",checkNotNull(observed.activationReport).outcome)
        assertEquals(renewed,observed.copy(activationReport=null))
        assertSame(observed,confirm(observed))
    }
    @Test fun firstAssignmentRequiresDurableReceiptAndSuccessfulChecksWithoutUnsignedFallback() {
        val state=receive();assertEquals("prepared",state.journal.phase)
        assertEquals(state,Policy.json.decodeFromString<AssignmentState>(Policy.json.encodeToString(state)))
        assertEquals("AssignmentIdentity([redacted])",state.identity.toString());assertFalse(state.toString().contains(login.deviceId))
        invalid {Assignments.authorized(state,login,payload,1,1000,true)}
        val current=acknowledged(state)
        assertThrows(IllegalStateException::class.java) {Assignments.authorized(state,current,payload,1,1000)}
        assertEquals(engine,Assignments.authorized(state,current,payload,1,1000,true).engineConfig)
        val active=Assignments.finish(Assignments.begin(state,current,payload,listOf(false),1,1000),current,payload,listOf(true),true,1,1000)
        assertEquals(engine,Assignments.authorized(active,current,payload,1,1000).engineConfig)
    }
    @Test fun journalCannotCrossLoginGenerationAuthorityKeyDeviceOrRetiredIdentity() {
        val state=receive();val current=acknowledged(state)
        invalid {Assignments.receipt(state,login.copy(generation=2),payload,1,1000)}
        invalid {Assignments.receipt(state,login.copy(authority=Identity.random()),payload,1,1000)}
        invalid {Assignments.receipt(state,login.copy(thumbprint=Identity.random()),payload,1,1000)}
        invalid {Assignments.receipt(state,login.copy(deviceId=Identity.random()),payload,1,1000)}
        invalid {Assignments.authorized(state,current.copy(policyHash=Identity.random()),payload,1,1000,true)}
        invalid {Assignments.receipt(state,LoginRecovery.needsReauthentication(current,1),payload,1,1000)}
        invalid {Assignments.receive(state.copy(identity=null),login,payload,PolicyReply(signed(),time),1,1000)}
        invalid {Assignments.receipt(state.copy(time=null),login,payload,1,1000)}
    }
    @Test fun signaturesOwnKeyCapabilitiesReleaseAndConservativeTimeAreRequired() {
        invalid {receive(p=policy().copy(keyThumbprint=Identity.random()))}
        invalid {receive(p=policy().copy(targetDevice=Identity.random()))}
        invalid {receive(p=policy().copy(schemaVersion=1,keyThumbprint="",requiredCapabilities=listOf("engine-config.v1","tun.lease.v1")))}
        invalid {receive(p=policy().copy(operation="release"))}
        invalid {receive(p=policy().copy(requiredCapabilities=IdentityOperation.requiredCapabilities+"netbird.direct"))}
        invalid {receive(p=policy().copy(notBeforeMs=now+1))}
        invalid {Assignments.receive(AssignmentState(),login,payload,PolicyReply(signed().dropLast(1)+"!",time),1,1000)}
        val state=receive();val current=acknowledged(state)
        invalid {Assignments.authorized(state,current,payload,2,1000,true)}
        invalid {Assignments.authorized(state,current,payload,1,999,true)}
        invalid {Assignments.authorized(state,current,payload,1,3_600_000,true)}
    }
    @Test fun interruptedHandoffCanRepeatReceiptButCannotApplyDifferentCandidate() {
        val state=receive();val receipt=Assignments.receipt(state,login,payload,1,1000)
        assertEquals(receipt,Assignments.receipt(state,login,payload,1,1000))
        val current=acknowledged(state)
        val changed=receive(state,policy(2).copy(activation=policy().activation.copy(timeoutSeconds=31)),current)
        invalid {Assignments.authorized(changed,current,payload,1,1000,true)}
        assertEquals(2,Assignments.authorized(changed,acknowledged(changed),payload,1,1000,true).payload.revision)
        val applying=Assignments.begin(state,current,payload,listOf(false),1,1000)
        invalid {receive(applying,policy(2),current)}
        assertTrue(applying.journal.baseline.isEmpty())
        // An absent measurement is allowed, but it cannot bypass acknowledgment.
        invalid { Assignments.begin(changed, current, payload, emptyList(), 1, 1000) }
        val resumed = Assignments.begin(changed, acknowledged(changed), payload, emptyList(), 1, 1000)
        assertEquals("applying", resumed.journal.phase)
        assertEquals(changed.journal.candidate, resumed.journal.candidate)
        assertTrue(resumed.journal.baseline.isEmpty())
    }
    @Test fun failedCandidateCannotReplayAndLastKnownGoodMustRemainAuthorized() {
        val first=receive();val current=acknowledged(first)
        val good=Assignments.finish(Assignments.begin(first,current,payload,listOf(false),1,1000),current,payload,listOf(true),true,1,1000)
        val second=receive(good,policy(2).copy(activation=policy().activation.copy(timeoutSeconds=31)),current);val updated=acknowledged(second)
        val failed=Assignments.finish(Assignments.begin(second,updated,payload,listOf(true),1,1000),updated,payload,listOf(false),true,1,1000)
        assertEquals("rolled_back",failed.journal.phase)
        assertEquals(1,Assignments.authorized(failed,updated,payload,1,1000).payload.revision)
        invalid {receive(failed,policy(3).copy(activation=policy().activation.copy(timeoutSeconds=31)),updated)}
        val repeated=Assignments.receive(failed,updated,payload,PolicyReply(checkNotNull(failed.journal.desired),time),1,1000)
        assertEquals("rolled_back",repeated.journal.phase);assertNull(repeated.journal.candidate)
        invalid {Assignments.authorized(failed.copy(journal=failed.journal.copy(floor=2)),updated,payload,1,1000)}
    }
    @Test fun refreshedSessionsKeepPolicyScopeAndClockUpdatesCannotRollbackOrJump() {
        val state=receive();val current=acknowledged(state)
        val refreshing=LoginRecovery.beginRefresh(current,1,1,1000)
        assertEquals(engine,Assignments.authorized(state,refreshing,payload,1,1000,true).engineConfig)
        val nextTime=TrustedTime(1,2000,now+1000,now+2000)
        val refreshed=Assignments.receive(state,current,payload,PolicyReply(checkNotNull(state.journal.candidate),nextTime),1,2000)
        assertEquals(state.journal,refreshed.journal)
        invalid {Assignments.receive(state,current,payload,PolicyReply(signed(),TrustedTime(1,1000,now-2000,now-1000)),1,1000)}
        invalid {Assignments.receive(state,current,payload,PolicyReply(signed(),TrustedTime(1,1000,now+40_000,now+41_000)),1,1000)}
        invalid {receive(state.copy(journal=state.journal.copy(epoch=1)),policy(2),current)}
    }
    @Test fun runtimePermitStartsOnlyAfterDurableBeginAndUsesConservativeMonotonicDeadline() {
        val prepared=receive();val current=acknowledged(prepared)
        assertThrows(IllegalStateException::class.java) {Assignments.permit(prepared,current,payload,1,1000)}
        val applying=Assignments.begin(prepared,current,payload,listOf(false),1,1000)
        val permit=Assignments.permit(applying,current,payload,1,1000)
        assertEquals(31_000L,permit.deadlineElapsed)
        assertEquals(engine,permit.authorized(current,applying,1,1000).engineConfig)
        assertEquals(engine,permit.authorized(current,applying,1,permit.deadlineElapsed-1).engineConfig)
        invalid {permit.authorized(current,applying,1,permit.deadlineElapsed)}
        invalid {permit.authorized(current,applying,1,999)};invalid {permit.authorized(current,applying,2,1000)}
        assertEquals("AssignmentPermit([redacted])",permit.toString())
        val committed=Assignments.finish(applying,current,payload,listOf(true),true,1,1000)
        invalid {permit.authorized(current,committed,1,1000)}
        assertEquals(engine,Assignments.permit(committed,current,payload,1,1000).authorized(current,committed,1,1000).engineConfig)
    }
    @Test fun missingAndRevokedBaselinesCannotAuthorizeDegradedAssignmentOrRetry() {
        val permissive = policy().activation.copy(allowDegraded = true)
        val first = receive(p = policy().copy(activation = permissive))
        val login1 = acknowledged(first)
        val applying = Assignments.begin(first, login1, payload, emptyList(), 1, 1000)
        assertTrue(applying.journal.baseline.isEmpty())
        val restored = Policy.json.decodeFromString<AssignmentState>(Policy.json.encodeToString(applying))
        val failed = Assignments.finish(restored, login1, payload, listOf(false), true, 1, 1001)
        assertEquals("rolled_back", failed.journal.phase)
        assertNull(failed.journal.active)
        assertEquals(0L, checkNotNull(failed.activationReport).activePolicyRevision)
        val poll = Assignments.receive(failed, login1, payload, PolicyReply(checkNotNull(failed.journal.desired), time), 1, 1001)
        assertEquals(failed.journal, poll.journal)
        assertEquals(listOf(1L), poll.journal.failedRevisions)
        val good = Assignments.finish(restored, login1, payload, listOf(true), true, 1, 1001)
        assertEquals("committed", good.journal.phase)
        val replacement = receive(good, policy(2).copy(revocationFloor = 2, activation = permissive), login1)
        val login2 = acknowledged(replacement)
        invalid { Assignments.authorized(replacement, login2, payload, 1, 1000) }
        invalid { Assignments.begin(replacement, login2, payload, listOf(false, false), 1, 1000) }
        for (values in listOf(emptyList<Boolean>(), listOf(false))) {
            val next = Assignments.begin(replacement, login2, payload, values, 1, 1000)
            assertTrue(next.journal.baseline.isEmpty())
            val rolledBack = Assignments.finish(next, login2, payload, listOf(false), true, 1, 1001)
            assertEquals("rolled_back", rolledBack.journal.phase)
            assertEquals(listOf(2L), rolledBack.journal.failedRevisions)
            invalid { Assignments.authorized(rolledBack, login2, payload, 1, 1001) }
            assertEquals("committed", Assignments.finish(next, login2, payload, listOf(true), true, 1, 1001).journal.phase)
        }
    }
    @Test fun lastWorkingPairRemainsHistoricalAcrossDegradedActivationAndRespectsRevocation() {
        val first = receive()
        val original = acknowledged(first)
        val good = Assignments.finish(Assignments.begin(first,original,payload,listOf(false),1,1000),
            original,payload,listOf(true),true,1,1000)
        val second = receive(good,policy(2).copy(activation=policy().activation.copy(allowDegraded=true,timeoutSeconds=31)),original)
        val current = acknowledged(second)
        val degraded = Assignments.finish(Assignments.begin(second,current,payload,listOf(false),1,1000),
            current,payload,listOf(false),true,1,1000)
        assertEquals("degraded",degraded.journal.phase)
        assertEquals(2L,Assignments.authorized(degraded,current,payload,1,1000).payload.revision)
        val pair = Assignments.lastWorkingPolicy(degraded,current,payload,1,1000)
        assertEquals(1L,pair.configRevision)
        assertEquals(policy().algorithmRevision,pair.algorithmRevision)
        invalid {Assignments.lastWorkingPolicy(degraded,current,payload,2,1000)}
        invalid {Assignments.lastWorkingPolicy(degraded,current.copy(policyHash=Identity.random()),payload,1,1000)}
        invalid {Assignments.lastWorkingPolicy(degraded.copy(journal=degraded.journal.copy(floor=2)),current,payload,1,1000)}
    }
    @Test fun runtimePermitFencesLogoutDifferentReceiptIdentityActivationAndRevocation() {
        val prepared=receive();val current=acknowledged(prepared)
        val applying=Assignments.begin(prepared,current,payload,listOf(false),1,1000)
        val permit=Assignments.permit(applying,current,payload,1,1000)
        for(changed in listOf(LoginRecovery.cancel(current,1),current.copy(policyHash=Identity.random()),current.copy(generation=2),
            current.copy(authority=Identity.random()),current.copy(deviceId=Identity.random()),current.copy(thumbprint=Identity.random())))
            invalid {permit.authorized(changed,applying,1,1000)}
        for(changed in listOf(applying.copy(identity=null),applying.copy(journal=applying.journal.copy(activationGeneration=2)),
            applying.copy(journal=applying.journal.copy(floor=2)),applying.copy(journal=applying.journal.copy(epoch=1)),
            applying.copy(journal=applying.journal.copy(candidate="different envelope"))))invalid {permit.authorized(current,changed,1,1000)}
        val refreshing=LoginRecovery.beginRefresh(current,1,1,1000)
        assertEquals(engine,permit.authorized(refreshing,applying,1,1000).engineConfig)
        invalid {permit.authorized(refreshing.copy(refreshReturnPhase=LoginPhase.PROVISIONING),applying,1,1000)}
    }
    @Test fun leaseRenewalCannotResurrectAnExpiredNativeReaderOrChangeItsIdentityOrConfig() {
        val prepared=receive();val current=acknowledged(prepared)
        val good=Assignments.finish(Assignments.begin(prepared,current,payload,listOf(false),1,1000),current,payload,listOf(true),true,1,1000)
        val old=Assignments.permit(good,current,payload,1,1000)
        val renewed=receive(good,policy(2).copy(offlineUntilMs=now+7_200_000),current);val newer=acknowledged(renewed)
        assertEquals("committed",renewed.journal.phase)
        val next=Assignments.permit(renewed,newer,payload,1,1000)
        assertSame(next,old.renew(next,newer,renewed,1,2000))
        invalid {old.renew(next,newer,renewed,1,old.deadlineElapsed)}
        invalid {old.renew(next,newer,renewed,2,1000)}
        val otherEngine=engine.replace("direct","alternate")
        val changed=receive(good,policy(2).copy(engineConfigB64=Identity.encode(otherEngine.toByteArray()),contentHash=Policy.hash(otherEngine)),current)
        val otherLogin=acknowledged(changed);val otherApplying=Assignments.begin(changed,otherLogin,payload,listOf(true),1,1000)
        invalid {old.renew(Assignments.permit(otherApplying,otherLogin,payload,1,1000),otherLogin,otherApplying,1,2000)}
        // A separately verified owner still cannot replace a live native lease in place.
        val foreignState=renewed.copy(identity=renewed.identity!!.copy(loginGeneration=2))
        val foreignLogin=newer.copy(generation=2)
        invalid {old.renew(Assignments.permit(foreignState,foreignLogin,payload,1,1000),foreignLogin,foreignState,1,2000)}
    }
    private fun committed():AssignmentState {
        val first=receive();val current=acknowledged(first)
        return Assignments.finish(Assignments.begin(first,current,payload,listOf(false),1,1000),current,payload,listOf(true),true,1,1000)
    }
    @Test fun identicalExecutionRenewsDurablyWithoutCandidateActivationOrLossOfFailureHistory() {
        val good=committed().let {it.copy(journal=it.journal.copy(failedRevisions=listOf(9),failedSnapshots=listOf("quarantine")))}
        val current=acknowledged(good);val renewed=receive(good,policy(10).copy(offlineUntilMs=now+7_200_000),current)
        assertEquals(good.journal.activationGeneration,renewed.journal.activationGeneration)
        assertEquals("committed",renewed.journal.phase);assertNull(renewed.journal.candidate)
        assertEquals(renewed.journal.desired,renewed.journal.active);assertEquals(renewed.journal.active,renewed.journal.lastGood)
        assertEquals(good.journal.failedRevisions,renewed.journal.failedRevisions)
        assertEquals(good.journal.failedSnapshots,renewed.journal.failedSnapshots)
        assertEquals(good.journal.reason,renewed.journal.reason);assertEquals(10L,renewed.journal.maxRevision)
        invalid {Assignments.permit(renewed,current,payload,1,1000)} // New durable receipt is mandatory.
        val restored=Policy.json.decodeFromString<AssignmentState>(Policy.json.encodeToString(renewed))
        val next=acknowledged(restored)
        assertEquals(engine,Assignments.permit(restored,next,payload,1,1000).authorized(next,restored,1,1000).engineConfig)
        assertEquals(renewed,Assignments.receive(renewed,next,payload,PolicyReply(checkNotNull(renewed.journal.desired),time),1,1000))
    }
    @Test fun freshSignedLeaseCanAuthorizeKnownExpiredExecutionButNeverReviveItsExpiredReader() {
        val good=committed();val current=acknowledged(good)
        val old=Assignments.permit(good,current,payload,1,1000)
        val elapsed=3_602_000L;val refreshedTime=TrustedTime(1,elapsed,now+3_601_000,now+3_602_000)
        val fresh=policy(2).copy(issuedAtMs=now+3_600_000,notBeforeMs=now+3_600_000,
            refreshAfterMs=now+3_630_000,offlineUntilMs=now+7_200_000)
        invalid {Assignments.authorized(good,current,payload,1,elapsed)}
        val renewed=Assignments.receive(good,current,payload,PolicyReply(signed(fresh),refreshedTime),1,elapsed)
        assertEquals("committed",renewed.journal.phase);assertEquals(good.journal.activationGeneration,renewed.journal.activationGeneration)
        val next=LoginRecovery.policyCached(current,1,Assignments.receipt(renewed,current,payload,1,elapsed),current.protectedHash)
        val permit=Assignments.permit(renewed,next,payload,1,elapsed)
        assertEquals(engine,permit.authorized(next,renewed,1,elapsed).engineConfig)
        invalid {old.renew(permit,next,renewed,1,elapsed)}
        invalid {Assignments.receive(good,current,payload,PolicyReply(signed(policy(3)),refreshedTime),1,elapsed)}
    }
    @Test fun renewalOfAuthorizedRollbackKeepsFailedCandidateQuarantinedAndOtherFallbackLeaseUnextended() {
        val good=committed();val current=acknowledged(good)
        val bad=policy(2).copy(activation=policy().activation.copy(timeoutSeconds=31))
        val prepared=receive(good,bad,current);val next=acknowledged(prepared)
        val rolled=Assignments.abort(Assignments.begin(prepared,next,payload,listOf(true),1,1000),next,payload,"native_activation_failed")
        val renewed=receive(rolled,policy(3),next)
        assertEquals("rolled_back",renewed.journal.phase);assertEquals("native_activation_failed",renewed.journal.reason)
        assertEquals(rolled.journal.activationGeneration,renewed.journal.activationGeneration)
        assertEquals(rolled.journal.failedSnapshots,renewed.journal.failedSnapshots)
        assertEquals(rolled.journal.failedRevisions,renewed.journal.failedRevisions)
        assertEquals(renewed.journal.active,renewed.journal.lastGood)
        invalid {receive(renewed,bad.copy(revision=4),acknowledged(renewed))}
        val degraded=good.copy(journal=good.journal.copy(phase="degraded",lastGood="unrelated-fallback",reason="baseline_also_unavailable"))
        val refreshed=receive(degraded,policy(2),current)
        assertEquals("degraded",refreshed.journal.phase);assertEquals("unrelated-fallback",refreshed.journal.lastGood)
        assertEquals(degraded.journal.reason,refreshed.journal.reason)
    }
    @Test fun renewalDoesNotBypassChangedAuthorityCapabilitiesGateOrPendingActivation() {
        val good=committed();val current=acknowledged(good)
        val changes=listOf(policy(2).copy(securityEpoch=1),policy(2).copy(revocationFloor=1),
            policy(2).copy(requiredCapabilities=policy().requiredCapabilities + "route.health.v1"),
            policy(2).copy(activation=policy().activation.copy(timeoutSeconds=31)),
            policy(2).copy(engineConfigB64=Identity.encode(engine.replace("direct","alternate").toByteArray()),contentHash=Policy.hash(engine.replace("direct","alternate"))))
        changes.forEach {p->val staged=receive(good,p,current);assertEquals("prepared",staged.journal.phase)
            assertEquals(good.journal.activationGeneration+1,staged.journal.activationGeneration);assertEquals(good.journal.active,staged.journal.active)}
        val pending=receive(good,changes.last(),current)
        assertEquals("prepared",receive(pending,policy(3),acknowledged(pending)).journal.phase)
        val applying=Assignments.begin(pending,acknowledged(pending),payload,listOf(true),1,1000)
        invalid {receive(applying,policy(3),acknowledged(pending))}
        val inconsistent=listOf(good.copy(applyBoot=1),good.copy(applyDeadlineElapsed=2000),
            good.copy(journal=good.journal.copy(candidate=good.journal.active)),
            good.copy(journal=good.journal.copy(phase="rolled_back",lastGood=null)),
            good.copy(journal=good.journal.copy(phase="rejected")))
        inconsistent.forEach {assertEquals("prepared",receive(it,policy(2),current).journal.phase)}
        invalid {receive(good,policy(),current)} // A differently signed replay cannot renew.
        val corrupt=good.copy(journal=good.journal.copy(active=good.journal.active!!.dropLast(1)+"!"))
        invalid {receive(corrupt,policy(2),current)}
    }
    @Test fun shorterRenewedLeaseTightensDeadlineAndNeverMakesAnUnrelatedActiveSnapshotGood() {
        val good=committed();val current=acknowledged(good)
        val renewed=receive(good,policy(2).copy(offlineUntilMs=now+60_000),current);val next=acknowledged(renewed)
        assertEquals(60_000L,Assignments.permit(renewed,next,payload,1,1000).deadlineElapsed)
        val staged=receive(good,policy(3).copy(securityEpoch=1),current)
        val lifted=staged.copy(journal=staged.journal.copy(phase="committed",candidate=null))
        assertEquals("prepared",receive(lifted,policy(4).copy(securityEpoch=1),acknowledged(lifted)).journal.phase)
    }
    @Test fun lateChecksAndRebootCannotCommitAnExpiredActivation() {
        val first=receive();val current=acknowledged(first)
        val applying=Assignments.begin(first,current,payload,listOf(false),1,1000)
        assertEquals(31_000L,applying.applyDeadlineElapsed);assertEquals(1,applying.applyBoot)
        for((boot,elapsed) in listOf(1 to 31_000L,2 to 1000L)) {
            val rejected=Assignments.finish(applying,current,payload,listOf(true),true,boot,elapsed)
            assertEquals("rolled_back",rejected.journal.phase);assertNull(rejected.journal.active)
            assertEquals(0L,rejected.applyDeadlineElapsed);assertEquals(-1,rejected.applyBoot)
            invalid {Assignments.permit(applying,current,payload,boot,elapsed)}
        }
        val committed=Assignments.finish(applying,current,payload,listOf(true),true,1,30_999)
        assertEquals("committed",committed.journal.phase);assertEquals(0L,committed.applyDeadlineElapsed)
        assertTrue(Assignments.permit(committed,current,payload,1,30_999).deadlineElapsed>31_000)
    }
    @Test fun interruptedCandidateIsPoisonedWithoutWallClockOrAnUnsignedFallback() {
        val first=receive();val current=acknowledged(first)
        assertSame(first,Assignments.abort(first,current,payload,"interrupted_activation"))
        val applying=Assignments.begin(first,current,payload,listOf(false),1,1000)
        val aborted=Assignments.abort(applying,current,payload,"interrupted_activation")
        assertEquals("required_route_failed",Assignments.abort(applying,current,payload,"required_route_failed").journal.reason)
        assertEquals("rolled_back",aborted.journal.phase);assertNull(aborted.journal.active)
        assertTrue(aborted.journal.failedRevisions.contains(1));assertEquals(0L,aborted.applyDeadlineElapsed)
        invalid {Assignments.abort(applying,current,payload,"arbitrary sensitive reason")}
        invalid {Assignments.abort(applying,LoginRecovery.cancel(current,1),payload,"interrupted_activation")}
        invalid {receive(aborted,policy(2),current)}
    }
    @Test fun existingCanonicalCacheShapeSurvivesTheActivationDeadlineExtension() {
        val state=receive();val raw=Policy.json.encodeToString(state)
        // Existing encrypted records are compared with their exact pre-upgrade encoding on read.
        assertEquals(setOf("identity","journal","time"),Policy.json.parseToJsonElement(raw).jsonObject.keys)
        val restored=Policy.json.decodeFromString<AssignmentState>(raw)
        assertEquals(raw,Policy.json.encodeToString(restored));assertEquals(0L,restored.applyDeadlineElapsed)
        val current=acknowledged(restored);val applying=Assignments.begin(restored,current,payload,listOf(false),1,1000)
        val running=Policy.json.encodeToString(applying)
        assertEquals(setOf("identity","journal","time","applyDeadlineElapsed","applyBoot"),Policy.json.parseToJsonElement(running).jsonObject.keys)
        assertEquals(applying,Policy.json.decodeFromString<AssignmentState>(running))
        val aborted=Assignments.abort(applying,current,payload,"interrupted_activation")
        val encoded=Policy.json.parseToJsonElement(Policy.json.encodeToString(aborted)).jsonObject
        assertEquals(setOf("identity","journal","time","activationReport"),encoded.keys)
        val legacyAbort=Policy.json.encodeToString(JsonObject(encoded - "activationReport"))
        val restoredAbort=Policy.json.decodeFromString<AssignmentState>(legacyAbort)
        assertNull(restoredAbort.activationReport)
        assertEquals(legacyAbort,Policy.json.encodeToString(restoredAbort))
    }
    @Test fun erasureRequiresNewerLogoutAndConfirmedNativeAndNamespaceRetirement() {
        val state=receive();val retired=LoginRecovery.cancel(login,1)
        invalid {Assignments.retire(state,login,true,true)}
        invalid {Assignments.retire(state,retired,false,true)}
        invalid {Assignments.retire(state,retired,true,false)}
        invalid {Assignments.retire(state.copy(identity=state.identity!!.copy(loginGeneration=retired.generation)),retired,true,true)}
        assertEquals(AssignmentState(),Assignments.retire(state,retired,true,true))
        assertEquals(AssignmentState(),Assignments.retire(AssignmentState(),retired,true,true))
    }
}
