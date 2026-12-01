package io.syn443.policy

import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64

/** Byte-locked public Go corpus plus real ephemeral JVM ES256, never an account or VPN. */
class LocalTrialPermitTest {
    private fun resource(name:String)=checkNotNull(javaClass.getResourceAsStream("/$name")).use {it.readBytes()}
    // The corpus stores raw numeric mutations for the production decoder to reject.
    private val vectors=Json.parseToJsonElement(Policy.utf8(resource("local-trial-vectors.json"))).jsonObject
    private val docs=vectors.getValue("documents").jsonObject
    private val trial=docs.getValue("trial").jsonObject
    private val permit=docs.getValue("permit").jsonObject
    private val lower=vectors.getValue("window").jsonObject.getValue("lowerMs").jsonPrimitive.long
    private val upper=vectors.getValue("window").jsonObject.getValue("upperMs").jsonPrimitive.long
    private fun key(curve:String="secp256r1")=KeyPairGenerator.getInstance("EC").apply {initialize(ECGenParameterSpec(curve))}.generateKeyPair()
    private val key=key()
    private val roots=mapOf("synthetic-trial-root" to Base64.getEncoder().encodeToString(key.public.encoded))
    private fun text(t:JsonObject,name:String)=t.getValue(name).jsonPrimitive.content
    private fun number(t:JsonObject,name:String)=t.getValue(name).jsonPrimitive.long
    private fun encode(raw:ByteArray)=Base64.getUrlEncoder().withoutPadding().encodeToString(raw)
    private fun hash(raw:String)=encode(MessageDigest.getInstance("SHA-256").digest(raw.toByteArray(Charsets.UTF_8)))
    private fun contentHash(raw:ByteArray)=MessageDigest.getInstance("SHA-256").digest(raw).joinToString("") {"%02x".format(it)}
    private fun changed(t:JsonObject,name:String,value:JsonElement)=JsonObject(t+(name to value))
    private fun binding(t:JsonObject=trial):LocalTrialBinding {
        val created=number(t,"createdAtMs")
        return LocalTrialBinding(text(t,"trialId"),text(t,"targetDevice"),text(t,"keyThumbprint"),text(t,"serviceAuthority"),
            text(t,"authorizationBinding"),number(t,"securityEpoch"),number(t,"revocationFloor"),number(t,"baselinePolicyRevision"),
            text(t,"baselineEnvelopeHash"),text(t,"baselineContentHash"),text(t,"candidateContentHash"),text(t,"proposalHash"),
            created-1000,created+300000,created-1000,created+300000,created+300000)
    }
    private fun claims(t:JsonObject)=JsonObject(permit+("trial" to t)+("trialHash" to JsonPrimitive(hash(Canonical.encode(t)))))
    private fun sign(p:JsonObject=permit,purpose:String="syn443-local-trial+jws",kid:String="synthetic-trial-root",pair:KeyPair=key)=
        signText(Canonical.encode(p),Canonical.encode(buildJsonObject {put("alg","ES256");put("kid",kid);put("typ",purpose)}),pair)
    private fun signText(body:String,header:String=Canonical.encode(buildJsonObject {
        put("alg","ES256");put("kid","synthetic-trial-root");put("typ","syn443-local-trial+jws")}),pair:KeyPair=key):String {
        val input=encode(header.toByteArray())+"."+encode(body.toByteArray())
        val signature=Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initSign(pair.private);update(input.toByteArray(Charsets.US_ASCII));sign()
        }
        return input+"."+encode(signature)
    }
    private fun verify(raw:String=sign(),t:JsonObject=trial,current:LocalTrialBinding=binding(),trust:Map<String,String> =roots,
                       low:Long=lower,high:Long=upper)=VerifiedLocalTrialPermit.verify(raw,Canonical.encode(t),trust,current,low,high)
    private fun invalid(block:()->Unit) {
        assertEquals("invalid_local_trial",assertThrows(IllegalArgumentException::class.java) {block()}.message)
    }
    private fun patch(doc:JsonObject,path:List<String>,value:JsonElement,delete:Boolean):JsonObject=JsonObject(doc.toMutableMap().apply {
        val name=path.first()
        if(path.size==1) {if(delete)remove(name) else put(name,value)}
        else put(name,patch(getValue(name).jsonObject,path.drop(1),value,delete))
    })

    @Test fun sharedTrialContractBytesAndAll36VectorsMatchControlPlane() {
        fun sha(bytes:ByteArray)=contentHash(bytes)
        assertEquals("87ceefb0155ddd78647e6a4ca4b75a6015632bef5f4c59d0aaa5462c826a1211",sha(resource("local-trial.schema.json")))
        assertEquals("f7067b3382d74bacedb528e8bfb9b1386b93c7460ac5aa3127cbf222f32fef0e",sha(resource("local-trial-vectors.json")))
        val cases=vectors.getValue("cases").jsonArray
        assertEquals(36,cases.size);assertEquals(36,cases.map {text(it.jsonObject,"name")}.toSet().size)
        for(row in cases.map {it.jsonObject}) {
            val type=text(row,"document")
            var value=docs.getValue(type).jsonObject
            for(p in row.getValue("patch").jsonArray.map {it.jsonObject}) {
                value=patch(value,text(p,"path").removePrefix("/").split('/'),p["value"]?:JsonNull,text(p,"op")=="remove")
            }
            val accepted=runCatching {
                if(type=="trial")VerifiedLocalTrialPermit.decodeTrial(value.toString())
                else VerifiedLocalTrialPermit.decodeClaims(value.toString())
            }.isSuccess
            assertEquals("shared local trial vector outcome",row.getValue("modelValid").jsonPrimitive.boolean,accepted)
        }
        val raw=sign();val accepted=verify(raw)
        assertEquals(vectors.getValue("hashes").jsonObject.getValue("trial").jsonPrimitive.content,accepted.trialHash)
        assertEquals(hash(raw),accepted.permitHash)
        val reordered=" "+JsonObject(trial.entries.reversed().associate {it.key to it.value})+"\n"
        assertEquals(accepted.trialHash,VerifiedLocalTrialPermit.verify(raw,reordered,roots,binding(),lower,upper).trialHash)
    }

    @Test fun exactTrialCurrentBindingsAndCompiledSnapshotsCannotBeBorrowed() {
        val raw=sign();val accepted=verify(raw);val c=binding();val other=hash("synthetic-other-binding")
        assertEquals(text(trial,"trialId"),accepted.trialId)
        assertEquals("VerifiedLocalTrialPermit([redacted])",accepted.toString())
        assertEquals("LocalTrialBinding([redacted])",c.toString())
        for(foreign in listOf(c.copy(trialId=other),c.copy(ownDevice="syntheticOther01"),c.copy(keyThumbprint=other),
            c.copy(serviceAuthority=other),c.copy(authorizationBinding=other),c.copy(securityEpoch=c.securityEpoch+1),
            c.copy(revocationFloor=c.revocationFloor+1),c.copy(baselinePolicyRevision=c.baselinePolicyRevision+1),
            c.copy(baselineEnvelopeHash=other),c.copy(baselineContentHash="f".repeat(64)),
            c.copy(candidateContentHash="e".repeat(64)),c.copy(proposalHash=other))) {
            invalid {verify(raw,current=foreign)}
            assertFalse(accepted.current(foreign,lower,upper))
        }
        val proposed=changed(trial,"candidateContentHash",JsonPrimitive("e".repeat(64)))
        invalid {verify(raw,t=proposed)}
        invalid {verify(sign(claims(proposed)),t=proposed)}
    }

    @Test fun fixedTrialCutoffsAndWholeTrustedWindowsNeverRenewRestorationAuthority() {
        val raw=sign();val accepted=verify(raw);val c=binding()
        assertEquals(number(trial,"createdAtMs"),accepted.createdAtMs)
        assertEquals(number(permit,"issuedAtMs"),accepted.issuedAtMs)
        assertEquals(number(trial,"trialUntilMs"),accepted.trialUntilMs)
        assertEquals(number(trial,"restoreUntilMs"),accepted.restoreUntilMs)
        for(at in listOf(accepted.issuedAtMs,accepted.trialUntilMs-1)) {
            assertTrue(accepted.current(c,at,at))
            assertEquals(accepted.trialUntilMs,verify(raw,low=at,high=at).trialUntilMs)
            assertEquals(accepted.restoreUntilMs,verify(raw,low=at,high=at).restoreUntilMs)
        }
        for((low,high) in listOf(0L to upper,-1L to upper,upper to lower,(accepted.issuedAtMs-1) to upper,
            lower to accepted.trialUntilMs,lower to accepted.restoreUntilMs,lower to 9_007_199_254_740_992L)) {
            invalid {verify(raw,low=low,high=high)}
            assertFalse(accepted.current(c,low,high))
        }
        for(bad in listOf(c.copy(trialAuthorityUntilMs=accepted.trialUntilMs),c.copy(baselineOfflineUntilMs=accepted.restoreUntilMs),
            c.copy(baselineAuthorityUntilMs=accepted.restoreUntilMs),c.copy(trialAuthorityNotBeforeMs=accepted.createdAtMs+1),
            c.copy(baselineNotBeforeMs=accepted.createdAtMs+1),c.copy(trialAuthorityUntilMs=9_007_199_254_740_992L),
            c.copy(baselineOfflineUntilMs=0),c.copy(baselineAuthorityUntilMs=-1))) {
            invalid {verify(raw,current=bad)}
            assertFalse(accepted.current(bad,lower,upper))
        }
        assertTrue(accepted.current(c.copy(trialAuthorityUntilMs=accepted.trialUntilMs+1,
            baselineOfflineUntilMs=accepted.restoreUntilMs+1,baselineAuthorityUntilMs=accepted.restoreUntilMs+1),lower,upper))
        assertFalse(accepted.current(c,accepted.trialUntilMs,accepted.trialUntilMs))
    }

    @Test fun trialPurposeSignatureAndCanonicalClaimsCannotBecomeOrdinaryPolicy() {
        for(purpose in listOf("syn443-policy+jws","syn443-configuration-preview+jws","syn443-support-status+jws",
            "syn443-support-reconnect+jws","syn443-local-trial-approval+jws"))invalid {verify(sign(purpose=purpose))}
        for(p in listOf(changed(permit,"audience",JsonPrimitive("syn443-device")),changed(permit,"scope",JsonPrimitive("configure")),
            claims(changed(trial,"action",JsonPrimitive("publish"))),claims(changed(trial,"completion",JsonPrimitive("keep")))))invalid {verify(sign(p))}
        val raw=sign()
        assertThrows(IllegalArgumentException::class.java) {Policy.verify(raw,roots,text(trial,"targetDevice"),upper)}
        val parts=raw.split('.').toMutableList();parts[2]=encode(ByteArray(64))
        invalid {verify(parts.joinToString("."))}
        invalid {verify(signText(Canonical.encode(permit)+" "))}
        invalid {verify(signText(Canonical.encode(permit),"{ \"alg\":\"ES256\",\"kid\":\"synthetic-trial-root\",\"typ\":\"syn443-local-trial+jws\"}"))}
        invalid {verify(signText(Canonical.encode(permit).replaceFirst("\"schemaVersion\":1","\"schemaVersion\":1,\"schemaVersion\":1")))}
        for(bad in listOf("",raw+".extra",raw+"="," "+raw,"x".repeat(4097)))invalid {verify(bad)}
    }

    @Test fun everyTrialRootAndExactCandidateByteHashDomainFailClosed() {
        val raw=sign();val value=roots.getValue("synthetic-trial-root")
        val eight=roots+(1..7).associate {"alias-$it" to value}
        assertTrue(verify(raw,trust=eight).current(binding(),lower,upper))
        val foreign=Base64.getEncoder().encodeToString(key().public.encoded)
        val otherCurve=Base64.getEncoder().encodeToString(key("secp384r1").public.encoded)
        val offCurve=key.public.encoded.copyOf().also {it.fill(0,it.size-64,it.size)}
        for(trust in listOf<Map<String,String>>(emptyMap(),eight+("alias-8" to value),mapOf("synthetic-trial-root" to foreign),
            mapOf("synthetic-orphan-root" to value),roots+("bad/kid" to value),roots+("unused" to ""),
            roots+("unused" to "not-base64"),roots+("unused" to "AA=="),roots+("unused" to value.removeSuffix("=")),
            roots+("unused" to otherCurve),roots+("unused" to Base64.getEncoder().encodeToString(offCurve)),roots+("unused" to "A".repeat(1025)))) {
            invalid {verify(raw,trust=trust)}
        }
        invalid {verify(sign(kid="synthetic-orphan-root"))}
        val candidate=text(vectors,"compiledCandidate").toByteArray()
        assertTrue(verify(raw).matchesCompiledCandidate(candidate))
        assertFalse(verify(raw).matchesCompiledCandidate(candidate+byteArrayOf(32)))
        for(bytes in listOf(ByteArray(0),byteArrayOf(0xc3.toByte(),0x28),ByteArray(262144) {120},ByteArray(262145) {120})) {
            val changed=changed(trial,"candidateContentHash",JsonPrimitive(contentHash(bytes)))
            val verified=verify(sign(claims(changed)),t=changed,current=binding(changed))
            assertEquals(bytes.size==262144,verified.matchesCompiledCandidate(bytes))
        }
        for(hash in listOf(hash(text(vectors,"compiledCandidate")),text(trial,"candidateContentHash").uppercase())) {
            invalid {verify(sign(claims(changed(trial,"candidateContentHash",JsonPrimitive(hash)))))}
        }
    }

    @Test fun malformedTrialDocumentsCannotCreateAuthorityOrRelaxTheirByteBounds() {
        for((type,doc) in docs) {
            val raw=Canonical.encode(doc)
            fun decode(value:String)=if(type=="trial")VerifiedLocalTrialPermit.decodeTrial(value) else VerifiedLocalTrialPermit.decodeClaims(value)
            assertEquals(doc,decode(raw+" ".repeat(2048-raw.toByteArray().size)))
            for(value in listOf("", "null", "[]", "{}", "true", "{",raw+"{}",raw+" ".repeat(2049-raw.toByteArray().size),
                raw.replaceFirst("\"schemaVersion\":1","\"schemaVersion\":1,\"schemaVersion\":1"),
                raw.replaceFirst("\"schemaVersion\":1","\"schemaVersion\":1.0"),
                raw.replaceFirst("\"schemaVersion\":1","\"schemaVersion\":1e0")))assertTrue(runCatching {decode(value)}.isFailure)
            for(name in doc.jsonObject.keys)for(value in listOf(JsonObject(doc.jsonObject-name),changed(doc.jsonObject,name,JsonNull)))
                assertTrue(runCatching {decode(Canonical.encode(value))}.isFailure)
        }
        invalid {VerifiedLocalTrialPermit.verify(sign()," ".repeat(2049),roots,binding(),lower,upper)}
        val standalone=changed(trial,"securityEpoch",JsonPrimitive(0))
        val negativeZero=Canonical.encode(standalone).replace("\"securityEpoch\":0","\"securityEpoch\":-0")
        assertEquals(standalone,VerifiedLocalTrialPermit.decodeTrial(negativeZero))
    }
}
