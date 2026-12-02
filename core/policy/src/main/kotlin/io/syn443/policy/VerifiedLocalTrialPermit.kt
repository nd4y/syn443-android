package io.syn443.policy

import kotlinx.serialization.json.*
import java.math.BigInteger
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.interfaces.ECPublicKey
import java.security.spec.ECFieldFp
import java.security.spec.ECPoint
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

/** Independently obtained current caller inputs. No serializer, role or UI grant.
 * The future owner must prove their provenance and revalidate before an effect. */
data class LocalTrialBinding(
    val trialId:String,
    val ownDevice:String,
    val keyThumbprint:String,
    val serviceAuthority:String,
    val authorizationBinding:String,
    val securityEpoch:Long,
    val revocationFloor:Long,
    val baselinePolicyRevision:Long,
    val baselineEnvelopeHash:String,
    val baselineContentHash:String,
    val candidateContentHash:String,
    val proposalHash:String,
    val trialAuthorityNotBeforeMs:Long,
    val trialAuthorityUntilMs:Long,
    val baselineNotBeforeMs:Long,
    val baselineOfflineUntilMs:Long,
    val baselineAuthorityUntilMs:Long,
) {
    override fun toString()="LocalTrialBinding([redacted])"
}

/** Verified contract metadata only. This is not an AssignmentPermit, consent,
 * native lease, one-shot record, permission to publish, or a restoration result. */
class VerifiedLocalTrialPermit private constructor(
    val trialId:String,
    val trialHash:String,
    val permitHash:String,
    val createdAtMs:Long,
    val issuedAtMs:Long,
    val trialUntilMs:Long,
    val restoreUntilMs:Long,
    private val original:JsonObject,
) {
    /** Rechecks the original fixed cutoffs. No check renews or starts a trial. */
    fun current(binding:LocalTrialBinding,lowerMs:Long,upperMs:Long):Boolean=runCatching {
        validateCurrent(original,issuedAtMs,binding,lowerMs,upperMs)
    }.isSuccess

    /** Byte/hash conformance only, not compilation or execution. Caller retains
     * ownership; raw is neither stored, returned nor modified. */
    fun matchesCompiledCandidate(raw:ByteArray):Boolean=runCatching {
        require(raw.size in 1..MAX_CANDIDATE_BYTES)
        require(Policy.hash(Policy.utf8(raw))==text(original,"candidateContentHash"))
    }.isSuccess

    override fun toString()="VerifiedLocalTrialPermit([redacted])"

    companion object {
        private const val ACTION="configuration.local-trial.v1"
        private const val TYPE="syn443-local-trial+jws"
        private const val AUDIENCE="syn443-local-trial"
        private const val MAX_INTEGER=9_007_199_254_740_991L
        private const val MAX_DOCUMENT_BYTES=2048
        private const val MAX_JWS_BYTES=4096
        private const val MAX_CANDIDATE_BYTES=262144
        private val device=Regex("[A-Za-z0-9_-]{8,64}")
        private val content=Regex("[0-9a-f]{64}")
        private val trialFields=setOf("schemaVersion","action","trialId","targetDevice","keyThumbprint",
            "serviceAuthority","authorizationBinding","securityEpoch","revocationFloor","baselinePolicyRevision",
            "baselineEnvelopeHash","baselineContentHash","candidateContentHash","proposalHash",
            "createdAtMs","trialUntilMs","restoreUntilMs","completion")
        private val permitFields=setOf("schemaVersion","audience","scope","trialHash","issuedAtMs","trial")
        private val prime=BigInteger("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",16)
        private val order=BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",16)
        private val curveB=BigInteger("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",16)
        private val generator=ECPoint(BigInteger("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",16),
            BigInteger("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",16))

        private fun text(value:JsonObject,name:String):String=value.getValue(name).jsonPrimitive.let {
            require(it.isString);it.content
        }
        private fun integer(value:JsonObject,name:String,minimum:Long=0):Long=value.getValue(name).jsonPrimitive.let {
            require(!it.isString);requireNotNull(it.longOrNull).also {n->require(n in minimum..MAX_INTEGER)}
        }
        private fun digest(value:String) {require(value.length==43 && Policy.decode64(value).size==32)}
        private fun bindingHash(raw:String)=Base64.getUrlEncoder().withoutPadding().encodeToString(
            MessageDigest.getInstance("SHA-256").digest(raw.toByteArray(Charsets.UTF_8)))
        private fun document(raw:String):JsonObject {
            require(raw.length in 1..MAX_DOCUMENT_BYTES && raw.toByteArray(Charsets.UTF_8).size in 1..MAX_DOCUMENT_BYTES)
            return Canonical.parse(raw).jsonObject
        }
        private fun validateTrial(t:JsonObject) {
            require(t.keys==trialFields && integer(t,"schemaVersion",1)==1L && text(t,"action")==ACTION &&
                text(t,"completion")=="restore_baseline" && device.matches(text(t,"targetDevice")))
            for(name in listOf("trialId","keyThumbprint","serviceAuthority","authorizationBinding","baselineEnvelopeHash","proposalHash"))
                digest(text(t,name))
            require(content.matches(text(t,"baselineContentHash")) && content.matches(text(t,"candidateContentHash")))
            integer(t,"securityEpoch")
            require(integer(t,"baselinePolicyRevision",1)>=integer(t,"revocationFloor"))
            val start=integer(t,"createdAtMs",1)
            val trial=integer(t,"trialUntilMs",1)-start
            val reserve=integer(t,"restoreUntilMs",1)-integer(t,"trialUntilMs",1)
            require(trial in 30_000L..120_000L && trial%1000L==0L && reserve in 10_000L..120_000L && reserve%1000L==0L)
        }
        /** Validated untrusted data only; these helpers mint no authority. */
        internal fun decodeTrial(raw:String):JsonObject=document(raw).also(::validateTrial)
        internal fun decodeClaims(raw:String):JsonObject=document(raw).also {p->
            require(p.keys==permitFields && integer(p,"schemaVersion",1)==1L &&
                text(p,"audience")==AUDIENCE && text(p,"scope")==ACTION)
            val t=p.getValue("trial").jsonObject
            validateTrial(t)
            digest(text(p,"trialHash"))
            require(text(p,"trialHash")==bindingHash(Canonical.encode(t)))
            val issued=integer(p,"issuedAtMs",1)
            require(issued>=integer(t,"createdAtMs",1) && issued<integer(t,"trialUntilMs",1))
        }
        private fun validateCurrent(t:JsonObject,issued:Long,c:LocalTrialBinding,lower:Long,upper:Long) {
            require(lower in 1..MAX_INTEGER && upper in lower..MAX_INTEGER && lower>=issued && upper<integer(t,"trialUntilMs",1))
            require(c.trialId==text(t,"trialId") && c.ownDevice==text(t,"targetDevice") && c.keyThumbprint==text(t,"keyThumbprint") &&
                c.serviceAuthority==text(t,"serviceAuthority") && c.authorizationBinding==text(t,"authorizationBinding") &&
                c.securityEpoch==integer(t,"securityEpoch") && c.revocationFloor==integer(t,"revocationFloor") &&
                c.baselinePolicyRevision==integer(t,"baselinePolicyRevision",1) && c.baselineEnvelopeHash==text(t,"baselineEnvelopeHash") &&
                c.baselineContentHash==text(t,"baselineContentHash") && c.candidateContentHash==text(t,"candidateContentHash") && c.proposalHash==text(t,"proposalHash"))
            require(listOf(c.trialAuthorityNotBeforeMs,c.trialAuthorityUntilMs,c.baselineNotBeforeMs,c.baselineOfflineUntilMs,c.baselineAuthorityUntilMs)
                .all {it in 1..MAX_INTEGER})
            val created=integer(t,"createdAtMs",1)
            require(c.trialAuthorityNotBeforeMs<=created && c.trialAuthorityNotBeforeMs<=lower && c.baselineNotBeforeMs<=created &&
                c.baselineNotBeforeMs<=lower && c.trialAuthorityUntilMs>integer(t,"trialUntilMs",1) &&
                c.baselineOfflineUntilMs>integer(t,"restoreUntilMs",1) && c.baselineAuthorityUntilMs>integer(t,"restoreUntilMs",1))
        }
        private fun validateRoots(roots:Map<String,String>) {
            require(roots.size in 1..8)
            for((kid,encoded) in roots) {
                require(kid.matches(Regex("[A-Za-z0-9_-]{1,64}")) && encoded.length in 1..1024)
                val bytes=Base64.getDecoder().decode(encoded)
                require(Base64.getEncoder().encodeToString(bytes)==encoded)
                val key=KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(bytes)) as ECPublicKey
                val p=key.params
                require((p.curve.field as? ECFieldFp)?.p==prime && p.order==order && p.cofactor==1 &&
                    p.curve.a==prime-BigInteger.valueOf(3) && p.curve.b==curveB && p.generator==generator)
                val point=key.w
                require(point!=ECPoint.POINT_INFINITY && point.affineX.signum()>=0 && point.affineX<prime &&
                    point.affineY.signum()>=0 && point.affineY<prime)
                require(point.affineY.modPow(BigInteger.valueOf(2),prime)==
                    (point.affineX.modPow(BigInteger.valueOf(3),prime)+p.curve.a*point.affineX+p.curve.b).mod(prime))
            }
        }
        /** Bootstrap trust and current caller bindings are independent inputs.
         * This performs no key issuance/storage, API, I/O or runtime effect. */
        fun verify(raw:String,originalTrial:String,roots:Map<String,String>,current:LocalTrialBinding,
                   lowerMs:Long,upperMs:Long):VerifiedLocalTrialPermit=try {
            val trial=decodeTrial(originalTrial)
            validateRoots(roots)
            val signed=Policy.signedDocument(raw,roots,TYPE,MAX_JWS_BYTES)
            val claims=decodeClaims(Canonical.encode(signed))
            require(claims.getValue("trial")==trial)
            val issued=integer(claims,"issuedAtMs",1)
            validateCurrent(trial,issued,current,lowerMs,upperMs)
            VerifiedLocalTrialPermit(text(trial,"trialId"),text(claims,"trialHash"),bindingHash(raw),integer(trial,"createdAtMs",1),
                issued,integer(trial,"trialUntilMs",1),integer(trial,"restoreUntilMs",1),trial)
        } catch(_:Exception) {throw IllegalArgumentException("invalid_local_trial")}
    }
}
