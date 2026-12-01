package io.syn443.identity

import io.syn443.policy.*
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64

/** Only synthetic keys/configurations, shared with the serial component tests. */
internal class LocalTrialFixture(val candidate:String="""{"outbounds":[{"type":"direct","tag":"candidate"}],"route":{"final":"candidate"}}""") {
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
    val payload=LoginPayload(bootstrap,session=session)
    private val engine="""{"outbounds":[{"type":"direct","tag":"baseline"}],"route":{"final":"baseline"}}"""
    private val ordinary=Payload(2,1,0,0,initial.deviceId,"syn443-device",now,now,now+30_000,now+3_600_000,
        IdentityOperation.requiredCapabilities,"m1-local-v1",Identity.encode(engine.toByteArray()),Policy.hash(engine),
        Gate(30,false,listOf(Check("internet","https_204","https://health.example.org/generate_204"))),keyThumbprint=thumb)
    private fun sign(type:String,body:String):String {
        val h="""{"alg":"ES256","kid":"fixture-root","typ":"$type"}"""
        val input=Identity.encode(h.toByteArray())+"."+Identity.encode(body.toByteArray())
        return input+"."+Identity.encode(Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initSign(root.private);update(input.toByteArray());sign()
        })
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

class LocalTrialAdmissionTest {
    private fun invalid(block:()->Unit){assertThrows(IllegalArgumentException::class.java,block)}
    @Test fun exactStableAdmissionReservesFixedFutureWindowsWithoutChangingOrdinaryJournal() {
        val f=LocalTrialFixture();val before=Policy.json.encodeToString(f.state);val login=f.login
        val plan=f.plan()
        assertTrue(plan.current(f.context()));assertEquals(before,Policy.json.encodeToString(f.state));assertEquals(login,f.login)
        assertTrue(f.time.window(1,plan.trialDeadlineElapsed).upperMs<plan.trial.trialUntilMs)
        assertTrue(f.time.window(1,plan.trialDeadlineElapsed+1).upperMs>=plan.trial.trialUntilMs)
        assertTrue(f.time.window(1,plan.restoreDeadlineElapsed).upperMs<plan.trial.restoreUntilMs)
        assertTrue(plan.restoreDeadlineElapsed-plan.trialDeadlineElapsed>=LocalTrialAdmission.MIN_RESTORE_MS)
        assertFalse(plan.toString().contains(plan.trialId));assertFalse(f.context().toString().contains(f.login.deviceId))
        assertFalse(f.readiness().toString().contains(f.login.deviceId));assertNotNull(LocalTrialEntry.from(plan))
    }
    @Test fun unstableForegroundNetworkAndRestartEvidenceCannotAdmitATrial() {
        val f=LocalTrialFixture();val trial=f.trial()
        for(r in listOf(f.readiness(desiredOn=false),f.readiness(ready=false),f.readiness(wifi=false),f.readiness(foreground=false),
            f.readiness(stableSince=50_000),f.readiness(stableSince=52_000),f.readiness(checks=2),f.readiness(slots=1),
            f.readiness(slots=4),f.readiness(intent=-1),f.readiness(network=0))) {
            invalid {LocalTrialAdmission.prepare(trial,f.context(readiness=r),f.candidate.toByteArray())}
        }
        invalid {LocalTrialAdmission.prepare(trial,f.context(adminUntil=60_000),f.candidate.toByteArray())}
        invalid {LocalTrialAdmission.prepare(trial,f.context(state=f.state.copy(journal=f.state.journal.copy(phase="degraded"))),f.candidate.toByteArray())}
    }
    @Test fun insufficientSignedReserveOrActualBaselineLeaseFailsBeforeAnyExecutorExists() {
        val f=LocalTrialFixture()
        invalid {LocalTrialAdmission.prepare(f.trial(runMs=30_000),f.context(),f.candidate.toByteArray())}
        invalid {LocalTrialAdmission.prepare(f.trial(reserveMs=10_000),f.context(),f.candidate.toByteArray())}
        val short=AssignmentPermit(checkNotNull(f.state.identity),f.login.policyHash,f.state.journal.activationGeneration,
            f.login.reauthRevision,false,1,1000,60_000,f.baseline.authorized(f.login,f.state,1,51_000))
        invalid {LocalTrialAdmission.prepare(f.trial(),f.context(baseline=short),f.candidate.toByteArray())}
        assertFalse(f.plan().canStart(f.context(baseline=short)))
        invalid {LocalTrialAdmission.prepare(f.trial(),f.context(binding=f.binding.copy(revocationFloor=1)),f.candidate.toByteArray())}
    }
    @Test fun everyCapturedOwnerPolicyAndClockChangeInvalidatesOnlyTheOldPlan() {
        val f=LocalTrialFixture();val plan=f.plan()
        val changed=listOf(f.context(at=50_999),f.context(boot=2),f.context(adminUntil=500_001),
            f.context(readiness=f.readiness(intent=2)),f.context(readiness=f.readiness(network=2)),
            f.context(readiness=f.readiness(physical=Any())),f.context(readiness=f.readiness(engine=Any())),
            f.context(readiness=f.readiness(screen=Any())),f.context(login=f.login.copy(reauthRevision=1)),
            f.context(login=f.login.copy(policyHash=Identity.random())),f.context(binding=f.binding.copy(proposalHash=Identity.random())),
            f.context(state=f.state.copy(journal=f.state.journal.copy(epoch=1))))
        changed.forEach {assertFalse(plan.current(it))}
        assertTrue(plan.current(f.context()))
        assertTrue(plan.canStart(f.context()))
        assertFalse(plan.canStart(f.context(readiness=f.readiness(slots=1))))
        assertFalse(plan.canStart(f.context(at=plan.trialDeadlineElapsed-1)))
        assertFalse(plan.current(f.context(at=plan.trialDeadlineElapsed)))
    }
    @Test fun expiredTrialCanRestoreOnlyWithFreshExactOrdinaryAuthorityAndOriginalCutoff() {
        val f=LocalTrialFixture();val plan=f.plan();val at=plan.trialDeadlineElapsed+1
        val fresh=f.context(at=at,readiness=f.readiness(at,foreground=false,engine=Any(),physical=Any(),network=2),adminUntil=0)
        assertFalse(plan.current(fresh));val authority=checkNotNull(plan.authorizeBaseline(fresh))
        assertTrue(authority.current(fresh));assertTrue(authority.deadlineElapsed<=plan.restoreDeadlineElapsed)
        assertFalse(authority.current(f.context(at=at,readiness=f.readiness(at,desiredOn=false))))
        assertNull(plan.authorizeBaseline(f.context(at=plan.restoreDeadlineElapsed)))
        assertNull(plan.authorizeBaseline(f.context(at=plan.restoreDeadlineElapsed-10_000)))
        assertNull(plan.authorizeBaseline(f.context(at=at,login=f.login.copy(phase=LoginPhase.SIGNED_OUT))))
        assertNull(plan.authorizeBaseline(f.context(at=at,binding=f.binding.copy(baselineAuthorityUntilMs=1))))
        assertNull(plan.authorizeBaseline(f.context(at=at,binding=f.binding.copy(baselineAuthorityUntilMs=f.now+200_000))))
        authority.revoke();assertFalse(authority.current(fresh));assertFalse(authority.toString().contains(f.login.deviceId))
    }
    @Test fun exactCompiledBytesAndNoOverlayScopeRemainRequiredAfterSignatureVerification() {
        val f=LocalTrialFixture()
        invalid {LocalTrialAdmission.prepare(f.trial(),f.context(),(f.candidate+" ").toByteArray())}
        for(candidate in listOf("not-json","{}","""{"outbounds":[]}""",
            """{"outbounds":[true]}""","""{"outbounds":[{}]}""","""{"outbounds":[{"type":1}]}""",
            """{"outbounds":[{"type":"netbird"}]}""","""{"outbounds":[{"type":"direct","setup_key":"synthetic"}]}""")) {
            val other=LocalTrialFixture(candidate)
            invalid {LocalTrialAdmission.prepare(other.trial(),other.context(),candidate.toByteArray())}
        }
    }
}
