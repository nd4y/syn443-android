package io.syn443.policy

import kotlinx.serialization.json.*
import org.junit.Test
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path

/** Requires the actual Go-produced specimen from the existing hosted owner. */
class LocalTrialGoInteropTest {
    @Test fun verifiesActualGoTrialSignatureAndRejectsExactCandidateAndTimeSubstitution() {
        try {
            check(System.getenv("GITHUB_ACTIONS")=="true")
            val runner=Path.of(checkNotNull(System.getenv("RUNNER_TEMP"))).toRealPath()
            val owner=Path.of(checkNotNull(System.getenv("SYN443_OPERATION_OWNED")))
            val path=Path.of(checkNotNull(System.getenv("SYN443_LOCAL_TRIAL_INTEROP_OUTPUT")))
            check(!Files.isSymbolicLink(owner) && owner.toRealPath().parent==runner && owner.fileName.toString().startsWith("syn443-operation-wire."))
            check(path.isAbsolute && path.parent==owner && path.fileName.toString()=="local-trial.json" &&
                Files.isRegularFile(path,LinkOption.NOFOLLOW_LINKS) && Files.size(path) in 1L..8192L)
            val wire=Canonical.parse(Files.readString(path)).jsonObject
            check(wire.keys==setOf("schemaVersion","producerCommit","trial","permit","policyPublic","trialHash","permitHash","lowerMs","upperMs"))
            check(wire.getValue("schemaVersion")==JsonPrimitive(1) &&
                wire.getValue("producerCommit")==JsonPrimitive("515931e8da6486bcd6bc55c50066b7456bd55ef0"))
            fun text(o:JsonObject,name:String)=o.getValue(name).jsonPrimitive.let {check(it.isString);it.content}
            fun number(o:JsonObject,name:String)=o.getValue(name).jsonPrimitive.let {check(!it.isString);it.long}
            val trial=wire.getValue("trial").jsonObject
            val created=number(trial,"createdAtMs")
            val current=LocalTrialBinding(text(trial,"trialId"),text(trial,"targetDevice"),text(trial,"keyThumbprint"),text(trial,"serviceAuthority"),
                text(trial,"authorizationBinding"),number(trial,"securityEpoch"),number(trial,"revocationFloor"),number(trial,"baselinePolicyRevision"),
                text(trial,"baselineEnvelopeHash"),text(trial,"baselineContentHash"),text(trial,"candidateContentHash"),text(trial,"proposalHash"),
                created-1000,created+300000,created-1000,created+300000,created+300000)
            val roots=mapOf("synthetic-trial-root" to text(wire,"policyPublic"))
            val permit=text(wire,"permit")
            val lower=number(wire,"lowerMs");val upper=number(wire,"upperMs")
            fun verify(original:JsonObject=trial,low:Long=lower,high:Long=upper,c:LocalTrialBinding=current)=
                VerifiedLocalTrialPermit.verify(permit,Canonical.encode(original),roots,c,low,high)
            val accepted=verify()
            check(accepted.trialHash==text(wire,"trialHash") && accepted.permitHash==text(wire,"permitHash") && accepted.current(current,lower,upper))
            val changed=JsonObject(trial+("candidateContentHash" to JsonPrimitive("f".repeat(64))))
            check(runCatching {verify(changed)}.isFailure)
            check(runCatching {verify(low=accepted.issuedAtMs-1)}.isFailure)
            check(runCatching {verify(high=accepted.trialUntilMs)}.isFailure)
            check(runCatching {verify(c=current.copy(keyThumbprint="A".repeat(42)+"E"))}.isFailure)
            check(!accepted.current(current,accepted.trialUntilMs,accepted.trialUntilMs))
        } catch(_:Exception) {
            throw IllegalStateException("local_trial_go_interop_failed")
        }
    }
}
