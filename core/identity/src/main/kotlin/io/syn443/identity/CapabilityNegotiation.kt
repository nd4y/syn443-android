package io.syn443.identity

import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import kotlinx.serialization.json.*

data class CapabilitySnapshot(val version:Long,val hash:String,val capabilities:List<String>,val authorityHash:String) {
    override fun toString()="CapabilitySnapshot([redacted])"
}
data class CapabilityOperation(val requestId:String,val body:String,val proposedHash:String,val expectedVersion:Long) {
    override fun toString()="CapabilityOperation([redacted])"
}
enum class CapabilityRequestState { QUEUED, APPROVED, REJECTED }

/** Availability declarations only. No policy, account permission, native owner
 * or private key changes here. A repeated authenticated snapshot derives the
 * same operation bytes; a committed head makes another mutation unnecessary. */
object CapabilityNegotiation {
    const val CELLULAR_DETECTION = "network.cellular-detection.v1"
    private const val baseCapabilityCount = 3
    private const val maxDeclaredCount = 18
    private const val maxCapabilityCount = 19
    private const val maxVersion = 16L

    private val name=Regex("[A-Za-z0-9._-]{1,64}")
    private fun opaque(raw:String) {require(raw.matches(Regex("[A-Za-z0-9_-]{43}")) && Policy.decode64(raw).size==32)}
    private fun text(value:JsonElement):String=value.jsonPrimitive.let {require(it.isString);it.content}
    private fun integer(value:JsonElement):Long=value.jsonPrimitive.let {require(!it.isString);requireNotNull(it.longOrNull)}
    fun canonical(input:List<String>):List<String> = canonical(input, maxCapabilityCount)
    private fun canonical(input:List<String>, limit:Int):List<String> {
        require(input.size in baseCapabilityCount..limit && input.distinct().size==input.size &&
            input.all {name.matches(it)} && input.containsAll(IdentityOperation.requiredCapabilities))
        return input.sorted()
    }
    fun hash(input:List<String>):String=Identity.hash(Canonical.encode(JsonArray(canonical(input).map(::JsonPrimitive))).toByteArray(Charsets.UTF_8))

    internal fun declaration(input:List<String>):List<String> {
        require(input.size<=maxDeclaredCount && CELLULAR_DETECTION !in input)
        if(input.size==maxDeclaredCount) require(IdentityOperation.supportedCapabilities.containsAll(input))
        return canonical(input)
    }

    internal fun coversDeviceDeclaration(approved:List<String>,implemented:List<String>):Boolean {
        val declared=declaration(implemented)
        if(approved==declared)return true
        // An authenticated device may observe this exact extra approval before
        // this APK can itself advertise or use detector support.
        return hasDetectorAvailability(approved) && approved-CELLULAR_DETECTION == declared
    }

    internal fun completeDeclaration(declared:List<String>?):Boolean =
        declared==IdentityOperation.supportedCapabilities.sorted() || declared==IdentityOperation.xmuxCapabilities.sorted()

    internal fun hasDetectorAvailability(approved:List<String>?):Boolean =
        approved!=null && CELLULAR_DETECTION in approved && approved==approved.sorted() &&
            completeDeclaration(approved-CELLULAR_DETECTION)

    fun snapshot(raw:String):CapabilitySnapshot = decodeSnapshot(raw,maxCapabilityCount,maxVersion)

    // Only a device GET which explicitly requested an extended inventory may
    // decode it. A snapshot by itself cannot grant access to any transport.
    internal fun inventory(raw:String, schema:String):CapabilitySnapshot = when (schema) {
        "18/15" -> decodeSnapshot(raw,18,15L)
        "19/16" -> snapshot(raw)
        "22/19" -> decodeSnapshot(raw,22,19L)
        else -> throw IllegalArgumentException("inventory_schema")
    }

    private fun decodeSnapshot(raw:String, limit:Int, latest:Long):CapabilitySnapshot {
        require(raw.toByteArray(Charsets.UTF_8).size<=8192)
        val o=Identity.objectJSON(raw);require(o.keys==setOf("version","hash","capabilities","authorityHash"))
        val version=integer(o.getValue("version"));require(version in 0L..latest)
        val caps=canonical(o.getValue("capabilities").jsonArray.map(::text),limit);require(caps.size>=baseCapabilityCount+version)
        val digest=text(o.getValue("hash"));val authority=text(o.getValue("authorityHash"));opaque(digest);opaque(authority)
        require(Identity.hash(Canonical.encode(JsonArray(caps.map(::JsonPrimitive))).toByteArray(Charsets.UTF_8))==digest)
        return CapabilitySnapshot(version,digest,caps,authority)
    }
    fun operation(scope:String,before:CapabilitySnapshot,implemented:List<String>):CapabilityOperation? {
        require(scope.matches(Regex("[A-Za-z0-9_./-]{1,512}")))
        opaque(before.hash);opaque(before.authorityHash);require(before.version in 0L..maxVersion && hash(before.capabilities)==before.hash)
        val declared=declaration(implemented);val previous=canonical(before.capabilities)
        // A body-proof upgrade can retain an exact existing detector approval, never propose one.
        val wanted=if(hasDetectorAvailability(previous) && completeDeclaration(declared))
            canonical(declared+CELLULAR_DETECTION) else declared
        require(wanted.containsAll(previous))
        if(wanted==previous)return null
        require(wanted.size>previous.size && before.version<maxVersion)
        val proposed=hash(wanted)
        val id=Identity.hash(Canonical.encode(buildJsonObject {
            put("kind","capability-operation-v1");put("scope",scope);put("authority",before.authorityHash);put("previous",before.hash);put("proposed",proposed)
        }).toByteArray(Charsets.UTF_8))
        val body=Canonical.encode(buildJsonObject {put("requestId",id);put("previousHash",before.hash);put("capabilities",JsonArray(wanted.map(::JsonPrimitive)))})
        require(body.toByteArray(Charsets.UTF_8).size<=8192)
        return CapabilityOperation(id,body,proposed,before.version+1)
    }
    fun response(raw:String,operation:CapabilityOperation):CapabilityRequestState {
        val o=Identity.objectJSON(raw);require(o.keys.containsAll(setOf("requestId","state","version","hash")) && o.keys.all {it in setOf("requestId","state","version","hash","error")})
        require(text(o.getValue("requestId"))==operation.requestId)
        val version=integer(o.getValue("version"));val hash=text(o.getValue("hash"));val error=o["error"]?.let(::text)
        return when(text(o.getValue("state"))) {
            "queued"->{require(version==0L && hash.isEmpty() && error==null);CapabilityRequestState.QUEUED}
            "approved"->{require(version==operation.expectedVersion && hash==operation.proposedHash && error==null);CapabilityRequestState.APPROVED}
            "rejected"->{require(version==0L && hash.isEmpty() && error in setOf("capability_denied","capability_conflict","capability_expired"));CapabilityRequestState.REJECTED}
            else->kotlin.error("capability_reply")
        }
    }
}
