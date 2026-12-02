package io.syn443.android

import android.os.Binder
import android.os.IBinder
import android.os.ParcelFileDescriptor
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.vpn.*
import io.syn443.identity.*
import io.syn443.identity.TrustedTime
import io.syn443.policy.*
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

private class BaselineTrialFixture(val candidate:String="""{"outbounds":[{"type":"direct","tag":"candidate"}],"route":{"final":"candidate"}}""") {
    val root=KeyPairGenerator.getInstance("EC").apply {initialize(ECGenParameterSpec("secp256r1"))}.generateKeyPair()
    val now=1_800_000_000_000L
    val time=TrustedTime(1,1000,now,now+1000)
    val bootstrap=Bootstrap("fixture","https://id.example.invalid/realms/test","syn443-android","https://api.example.invalid",
        mapOf("fixture-root" to Base64.getEncoder().encodeToString(root.public.encoded)))
    val thumb=Identity.thumbprint(root.public as ECPublicKey)
    val initial=LoginIntent(generation=1,revision=5,phase=LoginPhase.PROVISIONING,authority=Identity.bootstrapAuthority(bootstrap),
        serviceId=bootstrap.serviceId,keyAlias="syn443-dpop-"+Identity.random(),thumbprint=thumb,
        ownerTag=LoginRecovery.ownerTag(bootstrap,"test"),protectedHash=Identity.random(),maybeRegistered=true,
        deviceId=Identity.random(),sessionGeneration=0)
    val session=SessionReply(DeviceSession(initial.deviceId,Identity.random(),Identity.random(),now+590_000,now+86_000_000,0,Identity.random()),
        time,initial.authority,thumb)
    val payload=LoginPayload(bootstrap,session=session,advertisedCapabilities=CapabilityNegotiation.canonical(IdentityOperation.supportedCapabilities))
    val engine="""{"outbounds":[{"type":"http","tag":"baseline","server":"192.0.2.1","server_port":443}],"route":{"final":"baseline"},"route_checks":[{"outbound":"baseline","required":true,"profile":{"schemaVersion":2,"id":"connectivity","revision":7,"deadlineMs":12000,"leaves":[{"id":"a","check":{"method":"tcp","target":"probe.example.invalid:443"}}],"gates":[],"stages":[{"leaf":"a"}]}}]}"""
    private val ordinary=Payload(2,1,0,0,initial.deviceId,"syn443-device",now,now,now+30_000,now+3_600_000,
        IdentityOperation.requiredCapabilities+listOf("route.health.v1",Policy.ROUTE_CHECK_PLAN),Policy.BASELINE_ALGORITHM,Identity.encode(engine.toByteArray()),Policy.hash(engine),
        Gate(30,false,listOf(Check("internet","https_204","https://health.example.org/generate_204"))),keyThumbprint=thumb)
    private fun sign(type:String,body:String):String {
        val h="""{"alg":"ES256","kid":"fixture-root","typ":"$type"}"""
        val input=Identity.encode(h.toByteArray())+"."+Identity.encode(body.toByteArray())
        return input+"."+Identity.encode(Identity.derToRaw(Signature.getInstance("SHA256withECDSA").run {
            initSign(root.private);update(input.toByteArray());sign()
        }))
    }
    private val received=Assignments.receive(AssignmentState(),initial,payload,
        PolicyReply(sign("syn443-policy+jws",Canonical.encode(Canonical.parse(Policy.json.encodeToString(ordinary)))),time),1,1000)
    val login=LoginRecovery.policyCached(initial,1,Assignments.receipt(received,initial,payload,1,1000),initial.protectedHash)
    val state=Assignments.finish(Assignments.begin(received,login,payload,listOf(false),1,1000),login,payload,listOf(true),true,1,1000)
    val baseline=Assignments.permit(state,login,payload,1,1000)
    val physical=Any();val engineOwner=Any();val screen=Any()
    val binding=LocalTrialBinding(Identity.random(),login.deviceId,thumb,login.authority,Identity.random(),state.journal.epoch,
        state.journal.floor,1,Identity.hash(checkNotNull(state.journal.active).toByteArray()),ordinary.contentHash,
        Policy.hash(candidate),Identity.random(),now,now+500_000,ordinary.notBeforeMs,ordinary.offlineUntilMs,now+3_500_000)
    fun readiness(at:Long=51_000,intent:Long=1,network:Long=1,physical:Any=this.physical,engine:Any=engineOwner,screen:Any=this.screen,
        desiredOn:Boolean=true,ready:Boolean=true,wifi:Boolean=true,foreground:Boolean=true,stableSince:Long=1000,
        checks:Int=3,slots:Int=2)=LocalTrialReadiness(intent,network,physical,engine,screen,desiredOn,ready,wifi,foreground,stableSince,checks,slots)
    fun context(at:Long=51_000,readiness:LocalTrialReadiness=readiness(at),binding:LocalTrialBinding=this.binding,
        login:LoginIntent=this.login,state:AssignmentState=this.state,baseline:AssignmentPermit=this.baseline,
        boot:Int=1,adminUntil:Long=500_000)=LocalTrialContext(login,state,baseline,binding,readiness,adminUntil,boot,at)
    fun trial(runMs:Long=120_000,reserveMs:Long=90_000):VerifiedLocalTrialPermit {
        // Issuance must precede the complete conservative trusted interval.
        val created=now+49_000
        val t=buildJsonObject {
            put("schemaVersion",1);put("action","configuration.local-trial.v1");put("trialId",binding.trialId)
            put("targetDevice",binding.ownDevice);put("keyThumbprint",binding.keyThumbprint);put("serviceAuthority",binding.serviceAuthority)
            put("authorizationBinding",binding.authorizationBinding);put("securityEpoch",binding.securityEpoch);put("revocationFloor",binding.revocationFloor)
            put("baselinePolicyRevision",binding.baselinePolicyRevision);put("baselineEnvelopeHash",binding.baselineEnvelopeHash)
            put("baselineContentHash",binding.baselineContentHash);put("candidateContentHash",binding.candidateContentHash);put("proposalHash",binding.proposalHash)
            put("createdAtMs",created);put("trialUntilMs",created+runMs);put("restoreUntilMs",created+runMs+reserveMs);put("completion","restore_baseline")
        }
        val claims=buildJsonObject {
            put("schemaVersion",1);put("audience","syn443-local-trial");put("scope","configuration.local-trial.v1")
            put("trialHash",Identity.hash(Canonical.encode(t).toByteArray()));put("issuedAtMs",created);put("trial",t)
        }
        val w=time.window(1,51_000)
        return VerifiedLocalTrialPermit.verify(sign("syn443-local-trial+jws",Canonical.encode(claims)),Canonical.encode(t),
            bootstrap.roots,binding,w.lowerMs,w.upperMs)
    }
    fun plan()=LocalTrialAdmission.prepare(trial(),context(),candidate.toByteArray())
}

/** Ephemeral real POLICY/trial signatures, actual foreground pipe and Binder
 * ownership, fake request capability. This is not candidate/TUN acceptance. */
class LocalTrialBaselineProbeTest {
    private class Screen : IBinder by Binder() {
        @Volatile var alive = true
        var death: IBinder.DeathRecipient? = null
        override fun isBinderAlive() = alive
        override fun linkToDeath(recipient: IBinder.DeathRecipient, flags: Int) { check(alive); death = recipient }
        override fun unlinkToDeath(recipient: IBinder.DeathRecipient, flags: Int): Boolean {
            if (death !== recipient) return false
            death = null; return true
        }
        fun die() { alive = false; death?.binderDied() }
    }
    private class Fixture : AutoCloseable {
        val signed = BaselineTrialFixture()
        val plan = signed.plan()
        val baseline = signed.baseline.authorized(signed.login, signed.state, 1, 51_000)
        @Volatile var now = 51_000L
        @Volatile var runtime = true
        var context: () -> LocalTrialContext? = { signed.context(at = now) }
        var onCreate: () -> Unit = {}
        var beforeRead: () -> Unit = {}
        var beforeStart: () -> Unit = {}
        var transform: (JSONObject) -> Unit = {}
        var creates = 0; var starts = 0; var cancels = 0; var reads = 0
        var state = "ready"
        val screen = Screen()
        val pipe = ParcelFileDescriptor.createPipe()
        val handle = object : IAssignedRouteCheck.Stub() {
            override fun start(): String { starts++; beforeStart(); state = "running"; return status() }
            override fun cancel() { cancels++ }
            override fun status(): String {
                reads++
                val result = JSONObject().put("request", "a".repeat(32)).put("state", state)
                if (state in setOf("running", "completed")) result.put("sampledElapsedMs", now)
                    .put("checkPlan", JSONObject("""{"id":"connectivity","revision":7,"outcome":"TRUE","leaves":[{"id":"a","outcome":"TRUE","code":"ok"}]}"""))
                transform(result); beforeRead(); return result.toString()
            }
        }
        val probe = checkNotNull(capture())
        fun capture(profile: String = "connectivity", active: Verified = baseline, input: ParcelFileDescriptor = pipe[0]) =
            LocalTrialBaselineProbe.capture(plan, signed.context(), active, profile, screen, input,
                { context() }, { runtime }, create = { binder, outbound, id, revision, deadline ->
                    assertSame(screen, binder); assertEquals("baseline", outbound)
                    assertEquals("connectivity", id); assertEquals(7L, revision); assertEquals(81_000L, deadline)
                    creates++; onCreate(); handle
                }, clock = { now })
        override fun close() { probe.close(); pipe.forEach { runCatching { it.close() } } }
    }

    @Test fun explicitBaselineAttemptReturnsOnlyWholeCompletedOutcomeWithoutHealthEffects() {
        Fixture().use { f ->
            val before = RouteSnapshot.read(true, true, null).toString()
            assertEquals(0, f.creates); assertEquals(0, f.starts)
            assertTrue(f.probe.prepare()); assertEquals(0, f.starts)
            assertEquals(LocalTrialBaselineProbe.State.UNAVAILABLE, f.probe.start(LocalTrialBaselineProbe.StartToken()).state)
            assertEquals(LocalTrialBaselineProbe.State.RUNNING, f.probe.start(f.probe.startToken).state)
            assertNull(f.probe.status().baselineOutcome) // Running partial row is never readiness.
            f.state = "completed"
            val value = f.probe.status()
            assertEquals(LocalTrialBaselineProbe.BaselineOutcome.PASSED, value.baselineOutcome)
            repeat(3) { f.probe.status(); f.probe.start(f.probe.startToken) }
            assertEquals(1, f.starts); assertEquals(1, f.cancels)
            assertEquals(before, RouteSnapshot.read(true, true, null).toString())
            assertFalse(value.toString().contains("probe.example"))
            f.probe.close(); assertNull(f.probe.status().baselineOutcome)
        }
    }

    @Test fun signedBaselineAndProfileCannotBeReplacedByCandidateOrCallerBytes() {
        Fixture().use { f ->
            for ((profile, active) in listOf("absent" to f.baseline, "connectivity" to
                f.baseline.copy(engineConfig = f.signed.candidate), "connectivity" to
                f.baseline.copy(engineConfig = f.signed.engine.replace("\"required\":true", "\"required\":false")))) {
                val pipe = ParcelFileDescriptor.createPipe()
                assertNull(f.capture(profile, active, pipe[0])); assertFalse(pipe[0].fileDescriptor.valid()); pipe[1].close()
            }
            assertEquals(0, f.creates); assertEquals(0, f.starts)
        }
    }

    @Test fun changedAssignmentIntentNetworkEngineBootOrScreenCannotBorrowTheCapture() {
        for (change in 0..7) Fixture().use { f ->
            assertTrue(f.probe.prepare())
            f.context = { when (change) {
                0 -> f.signed.context(login = f.signed.login.copy(revision = f.signed.login.revision + 1))
                1 -> f.signed.context(state = f.signed.state.copy(journal = f.signed.state.journal.copy(activationGeneration = 99)))
                2 -> f.signed.context(readiness = f.signed.readiness(intent = 2))
                3 -> f.signed.context(readiness = f.signed.readiness(network = 2))
                4 -> f.signed.context(readiness = f.signed.readiness(engine = Any()))
                5 -> f.signed.context(readiness = f.signed.readiness(physical = Any()))
                6 -> f.signed.context(boot = 2)
                else -> f.signed.context(readiness = f.signed.readiness(screen = Any()))
            } }
            assertEquals(LocalTrialBaselineProbe.State.CANCELLED, f.probe.start(f.probe.startToken).state)
            assertEquals(0, f.starts); assertEquals(1, f.cancels)
        }
    }

    @Test fun deadlineEqualityRollbackAndStaleObservationCannotRenewNativeReadiness() {
        for (time in listOf(81_000L, 50_999L, 53_001L)) Fixture().use { f ->
            assertTrue(f.probe.prepare()); f.probe.start(f.probe.startToken)
            f.context = { f.signed.context() }; f.now = time; f.state = "completed"
            assertEquals(LocalTrialBaselineProbe.State.CANCELLED, f.probe.status().state)
            assertNull(f.probe.status().baselineOutcome); assertEquals(1, f.starts)
        }
    }

    @Test fun foregroundPipeAndBinderDeathCancelOnlyTheOwnedRequest() {
        for (kind in 0..2) Fixture().use { f ->
            assertTrue(f.probe.prepare())
            if (kind == 1) f.screen.die()
            else if (kind == 0) f.pipe[1].close()
            else f.context = { f.pipe[1].close(); f.signed.context() }
            assertEquals(LocalTrialBaselineProbe.State.CANCELLED, f.probe.start(f.probe.startToken).state)
            assertEquals(1, f.cancels); assertEquals(0, f.starts)
        }
    }

    @Test fun cancellationDuringCreationClosesLateHandleWithoutStartingOrReopening() {
        Fixture().use { f ->
            f.onCreate = { f.probe.close() }
            assertFalse(f.probe.prepare()); assertEquals(1, f.cancels); assertEquals(0, f.starts)
            assertEquals(LocalTrialBaselineProbe.State.CANCELLED, f.probe.status().state)
            assertFalse(f.probe.prepare())
        }
    }

    @Test fun cancellationDuringBlockedStartDoesNotWaitOrPublishLateNativeSuccess() {
        Fixture().use { f ->
            assertTrue(f.probe.prepare())
            val entered = CountDownLatch(1); val release = CountDownLatch(1); val finished = CountDownLatch(1)
            f.beforeStart = { entered.countDown(); check(release.await(3, TimeUnit.SECONDS)) }
            val thread = Thread { try { f.probe.start(f.probe.startToken) } finally { finished.countDown() } }
            thread.start()
            try {
                assertTrue(entered.await(3, TimeUnit.SECONDS)); f.probe.close()
                assertEquals(1L, finished.count); assertEquals(1, f.cancels)
            } finally { release.countDown(); thread.join(3_000) }
            assertFalse(thread.isAlive); assertEquals(LocalTrialBaselineProbe.State.CANCELLED, f.probe.status().state)
            assertNull(f.probe.status().baselineOutcome); assertEquals(1, f.starts)
        }
    }

    @Test fun lateOrMalformedReportNeverPublishesBaselineSuccess() {
        for (kind in 0..6) Fixture().use { f ->
            assertTrue(f.probe.prepare()); f.probe.start(f.probe.startToken); f.state = "completed"
            when (kind) {
                0 -> f.beforeRead = { f.probe.close() }
                1 -> f.beforeRead = { f.runtime = false }
                2 -> f.transform = { it.put("request", "b".repeat(32)) }
                3 -> f.transform = { it.put("extra", true) }
                4 -> f.transform = { it.getJSONObject("checkPlan").put("revision", 8) }
                5 -> f.transform = { it.getJSONObject("checkPlan").getJSONArray("leaves").getJSONObject(0).put("id", "other") }
                else -> f.transform = { it.getJSONObject("checkPlan").getJSONArray("leaves").getJSONObject(0).put("outcome", "SKIPPED").put("code", "not_checked") }
            }
            assertNull(f.probe.status().baselineOutcome); assertEquals(1, f.cancels)
        }
    }

    @Test fun mainThreadAndAbsentOwnerCannotBindStartOrSpendAnyReplacement() {
        Fixture().use { f ->
            InstrumentationRegistry.getInstrumentation().runOnMainSync {
                assertFalse(f.probe.prepare()); assertEquals(LocalTrialBaselineProbe.State.UNAVAILABLE, f.probe.status().state)
            }
            f.runtime = false
            assertFalse(f.probe.prepare()); assertEquals(0, f.creates); assertEquals(0, f.starts)
            val pipe = ParcelFileDescriptor.createPipe()
            assertNull(TunnelService().localTrialBaselineProbe(f.plan, { null }, "connectivity", f.screen, pipe[0]))
            assertFalse(pipe[0].fileDescriptor.valid()); pipe[1].close()
        }
    }

    @Test fun closedFailuresAndUnknownEvidenceAreNotCollapsedIntoPassed() {
        for ((result, code, expected) in listOf(
            Triple("FALSE", "dial_failed", LocalTrialBaselineProbe.BaselineOutcome.FAILED),
            Triple("UNKNOWN", "probe_unavailable", LocalTrialBaselineProbe.BaselineOutcome.UNKNOWN))) Fixture().use { f ->
            assertTrue(f.probe.prepare()); f.probe.start(f.probe.startToken); f.state = "completed"
            f.transform = { value -> value.getJSONObject("checkPlan").apply {
                put("outcome", result); getJSONArray("leaves").getJSONObject(0).put("outcome", result).put("code", code)
            } }
            assertEquals(expected, f.probe.status().baselineOutcome); assertEquals(1, f.starts)
        }
    }
}
