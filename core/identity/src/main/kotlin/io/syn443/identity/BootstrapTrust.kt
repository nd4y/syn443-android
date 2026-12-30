package io.syn443.identity

import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import kotlinx.serialization.Serializable
import kotlinx.serialization.EncodeDefault
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.net.URI
import java.security.KeyFactory
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

@Serializable data class TrustAnchor(val id:String,val spki:String,val epoch:Long,val lastTransition:String="") {
    override fun toString()="TrustAnchor([redacted])"
}
@Serializable data class ServiceFloor(val serviceId:String="",val revision:Long=0,val hash:String="")
/** Shape only. Administrative authority still requires its own user/key/session
 * flow; signed metadata never becomes part of the device Bootstrap identity. */
@Serializable data class AdminBootstrap(val issuer:String,val clientId:String,val audience:String,
    val apiOrigin:String,val assuranceAcr:String) {
    fun validate()=BootstrapTrust.validateAdminBootstrap(this)
    override fun toString()="AdminBootstrap([redacted])"
    companion object {
        const val CLIENT_ID="syn443-control-mobile"
        const val AUDIENCE="syn443-control-api"
        const val ASSURANCE_ACR="urn:syn443:loa:2"
        const val SCOPE="openid syn443.control"
        const val CALLBACK="syn443://admin/oauth/callback"
    }
}
@OptIn(ExperimentalSerializationApi::class)
@Serializable data class ServiceDescriptor(val schemaVersion:Int,val audience:String,val rootEpoch:Long,val revision:Long,
    val serviceId:String,val issuer:String,val clientId:String,val apiOrigin:String,val roots:Map<String,String>,
    val issuedAt:Long,val notBefore:Long,val expires:Long,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val controlPanelOrigin:String="",
    @EncodeDefault(EncodeDefault.Mode.NEVER) val adminBootstrap:AdminBootstrap?=null) {
    override fun toString()="ServiceDescriptor([redacted])"
}
@Serializable data class RootTransition(val schemaVersion:Int,val audience:String,val from:String,val to:String,
    val spki:String,val epoch:Long,val issuedAt:Long,val notBefore:Long,val expires:Long)
@Serializable data class RootRotation(val previous:String,val next:String)
@Serializable data class InstallationUpgrade(val previousAnchor:TrustAnchor,val rotation:RootRotation)
@OptIn(ExperimentalSerializationApi::class)
@Serializable data class InstallationProfile(val schemaVersion:Int,val anchor:TrustAnchor,val service:String,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val upgrade:InstallationUpgrade?=null,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val releaseAuthority:ReleaseAuthority?=null) {
    override fun toString()="InstallationProfile([redacted])"
}
data class InviteLink(val serviceId:String,val origin:String,val code:String,val manifest:String) {
    override fun toString()="InviteLink([redacted])"
}
class AuthenticatedInvite internal constructor(val descriptor:ServiceDescriptor,val floor:ServiceFloor,val code:String) {
    override fun toString()="AuthenticatedInvite([redacted])"
    fun bootstrap()=Bootstrap(descriptor.serviceId,descriptor.issuer,descriptor.clientId,descriptor.apiOrigin,
        descriptor.roots.toMap(),controlPanelOrigin=descriptor.controlPanelOrigin).also {it.validate()}
}

/** Local authentication only. The QR supplies no new root and causes no network
 * request until its service/endpoint metadata passes the installation authority. */
object BootstrapTrust {
    const val MAX_MANIFEST=6144
    const val MAX_LINK=8192
    const val SERVICE_PREFIX="syn443://service/v1#"

    /** Public carrier for a deployment, never an invitation or a source of trust.
     * Parsing is deliberately lexical. Authenticate the JWS before using any field. */
    fun serviceManifest(raw:String):String {
        require(raw.startsWith(SERVICE_PREFIX) && raw.length<=SERVICE_PREFIX.length+MAX_MANIFEST)
        val manifest=raw.substring(SERVICE_PREFIX.length)
        val parts=manifest.split('.',limit=4)
        require(parts.size==3 && parts.all { it.isNotEmpty() && it.all { c ->
            c in 'a'..'z' || c in 'A'..'Z' || c in '0'..'9' || c=='_' || c=='-'
        } })
        return manifest
    }
    const val APP_LINK_PATH="/syn443/enroll"
    private const val SAFE=9_007_199_254_740_991L
    private val identifier=Regex("[A-Za-z0-9_-]{1,64}")
    private val digest=Regex("[A-Za-z0-9_-]{43}")

    fun installationProfile(encoded:String):InstallationProfile {
        require(encoded.length in 1..12_000)
        val document=Canonical.parse(Policy.utf8(Policy.decode64(encoded))).jsonObject
        return Canonical.json.decodeFromString<InstallationProfile>(Canonical.encode(document)).also {
            require(it.anchor.lastTransition.isEmpty() && it.service.length in 1..MAX_MANIFEST)
            validateAnchor(it.anchor)
            when(it.schemaVersion) {
                1 -> require("upgrade" !in document && "releaseAuthority" !in document)
                2 -> require(it.upgrade != null && "releaseAuthority" !in document)
                3 -> {
                    val release = requireNotNull(it.releaseAuthority)
                    release.validate(it.anchor, it.upgrade?.previousAnchor)
                    require("upgrade" !in document || it.upgrade != null)
                }
                else -> error("Unsupported installation profile")
            }
            it.upgrade?.let { upgrade ->
                val previous=upgrade.previousAnchor
                validateAnchor(previous)
                require(previous.lastTransition.isEmpty() && previous.epoch==it.anchor.epoch-1 &&
                    previous.id!=it.anchor.id && previous.spki!=it.anchor.spki)
                require(upgrade.rotation.previous.length in 1..MAX_MANIFEST && upgrade.rotation.next.length in 1..MAX_MANIFEST)
            }
        }
    }
    fun publicKey(raw:String):ECPublicKey {
        require(raw.length<=344)
        val der=Base64.getDecoder().decode(raw)
        require(der.size<=256 && Base64.getEncoder().encodeToString(der)==raw)
        val key=KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(der)) as ECPublicKey
        val expected=Identity.ecParameters
        require(key.params.order==expected.order && key.params.cofactor==expected.cofactor &&
            key.params.curve==expected.curve && key.params.generator==expected.generator)
        return key
    }
    fun validateAnchor(anchor:TrustAnchor) {
        require(identifier.matches(anchor.id) && anchor.epoch in 1..SAFE &&
            (anchor.lastTransition.isEmpty() || digest.matches(anchor.lastTransition)))
        publicKey(anchor.spki)
    }
    private fun secureURL(raw:String,path:Boolean) {
        val u=Identity.https(raw)
        require(raw.startsWith("https://") && u.rawAuthority==u.rawAuthority.lowercase() &&
            !u.host.endsWith('.') && !u.rawAuthority.endsWith(':') && u.port!=443)
        require(if(path) !u.path.endsWith('/') else u.path.isEmpty())
    }
    internal fun validateAdminBootstrap(value:AdminBootstrap) {
        require(value.clientId==AdminBootstrap.CLIENT_ID && value.audience==AdminBootstrap.AUDIENCE &&
            value.assuranceAcr==AdminBootstrap.ASSURANCE_ACR)
        secureURL(value.issuer,true);secureURL(value.apiOrigin,false)
    }
    private fun validate(descriptor:ServiceDescriptor,anchor:TrustAnchor,now:Long) {
        require(descriptor.schemaVersion==1 && descriptor.audience=="syn443-client-bootstrap" &&
            descriptor.rootEpoch==anchor.epoch && descriptor.revision in 1..SAFE &&
            identifier.matches(descriptor.serviceId) && identifier.matches(descriptor.clientId))
        secureURL(descriptor.apiOrigin,false); secureURL(descriptor.issuer,true)
        if(descriptor.controlPanelOrigin.isNotEmpty())Identity.controlOrigin(descriptor.controlPanelOrigin)
        descriptor.adminBootstrap?.validate()
        require(descriptor.issuedAt>0 && descriptor.issuedAt<=now+30 && descriptor.notBefore>=descriptor.issuedAt &&
            descriptor.notBefore<=now && descriptor.expires>now && descriptor.expires-descriptor.issuedAt<=30*86400)
        require(descriptor.roots.size in 1..4)
        descriptor.roots.forEach {(id,spki)->require(identifier.matches(id) && spki!=anchor.spki);publicKey(spki)}
    }
    internal fun signed(raw:String,type:String,anchor:TrustAnchor):String {
        require(raw.length in 1..MAX_MANIFEST && raw.all {it.code<128})
        validateAnchor(anchor)
        val parts=raw.split('.');require(parts.size==3 && parts[0].length<=512)
        val text=Policy.utf8(Policy.decode64(parts[0]));val header=Canonical.parse(text).jsonObject
        require(header.keys==setOf("alg","kid","typ") && text==Canonical.encode(header) &&
            header.values.all {it is JsonPrimitive && it.isString})
        require(header.getValue("alg").jsonPrimitive.content=="ES256" &&
            header.getValue("kid").jsonPrimitive.content==anchor.id && header.getValue("typ").jsonPrimitive.content==type)
        val signature=Policy.decode64(parts[2]);require(signature.size==64)
        val key=publicKey(anchor.spki)
        fun integer(raw:ByteArray):ByteArray {val n=BigInteger(1,raw);require(n.signum()>0 && n<key.params.order)
            val bytes=n.toByteArray();return byteArrayOf(2,bytes.size.toByte())+bytes}
        val integers=integer(signature.copyOfRange(0,32))+integer(signature.copyOfRange(32,64))
        require(Signature.getInstance("SHA256withECDSA").run {initVerify(key);update((parts[0]+"."+parts[1]).toByteArray(Charsets.US_ASCII));
            verify(byteArrayOf(0x30,integers.size.toByte())+integers)})
        val payload=Policy.decode64(parts[1]);require(payload.size<=4096)
        return Policy.utf8(payload).also {require(Canonical.encode(Canonical.parse(it))==it)}
    }
    fun descriptor(raw:String,anchor:TrustAnchor,floor:ServiceFloor,now:Long):Pair<ServiceDescriptor,ServiceFloor> {
        val text=signed(raw,"syn443-bootstrap+jws",anchor)
        val document=Canonical.parse(text).jsonObject
        if("adminBootstrap" in document) {
            val admin=document.getValue("adminBootstrap")
            require(admin is JsonObject && admin.keys==setOf("issuer","clientId","audience","apiOrigin","assuranceAcr") &&
                admin.values.all {it is JsonPrimitive && it.isString})
        }
        val value=Canonical.json.decodeFromString<ServiceDescriptor>(text);validate(value,anchor,now)
        val hash=Identity.hash(text.toByteArray(Charsets.UTF_8))
        require(floor.revision in 0..SAFE && (if(floor.revision==0L) floor.hash.isEmpty()&&floor.serviceId.isEmpty()
            else digest.matches(floor.hash)&&floor.serviceId==value.serviceId))
        require(value.revision>=floor.revision && (value.revision!=floor.revision || hash==floor.hash))
        return value to ServiceFloor(value.serviceId,value.revision,hash)
    }
    /** Read-only admission from one current trust-store snapshot; never advances a service floor. */
    fun adminDiscovery(raw:String,anchor:TrustAnchor,currentFloor:ServiceFloor,
        expectedDeviceBootstrap:Bootstrap,nowSeconds:Long):AdminDiscovery?=try {
        require(currentFloor.revision>0 && nowSeconds in 1..Long.MAX_VALUE/1000)
        val expected=expectedDeviceBootstrap.copy(roots=expectedDeviceBootstrap.roots.toMap())
        expected.validate()
        val (value,verifiedFloor)=descriptor(raw,anchor,currentFloor,nowSeconds)
        require(verifiedFloor==currentFloor)
        val projected=Bootstrap(value.serviceId,value.issuer,value.clientId,value.apiOrigin,
            value.roots.toMap(),controlPanelOrigin=value.controlPanelOrigin)
        require(projected==expected)
        val metadata=value.adminBootstrap
        if(metadata==null)null else {
            val binding=Identity.hash(Canonical.encode(buildJsonObject {
                put("domain","syn443.admin-discovery.v1")
                put("anchor",buildJsonObject {
                    put("id",anchor.id);put("spki",anchor.spki);put("epoch",anchor.epoch);put("lastTransition",anchor.lastTransition)
                })
                put("floor",buildJsonObject {
                    put("serviceId",currentFloor.serviceId);put("revision",currentFloor.revision);put("hash",currentFloor.hash)
                })
                put("deviceAuthority",Identity.bootstrapAuthority(expected))
            }).toByteArray(Charsets.UTF_8))
            // Durable editor ownership excludes descriptor lease/floor churn.
            // Current RPC/session admission still uses the complete binding above.
            val editorBinding=Identity.hash(Canonical.encode(buildJsonObject {
                put("domain","syn443.admin-editor.authority.v2")
                put("serviceId",value.serviceId)
                put("anchor",buildJsonObject {
                    put("id",anchor.id);put("spki",anchor.spki);put("epoch",anchor.epoch);put("lastTransition",anchor.lastTransition)
                })
                put("deviceAuthority",Identity.bootstrapAuthority(expected))
                put("adminBootstrap",Canonical.parse(Canonical.json.encodeToString(metadata)))
            }).toByteArray(Charsets.UTF_8))
            AdminDiscovery(metadata,binding,value.issuedAt,value.notBefore,value.expires,editorBinding,
                invitationAnchor=anchor.copy(),invitationFloor=verifiedFloor.copy())
        }
    } catch(_:Exception) {null}
    private fun validate(transition:RootTransition,current:TrustAnchor,now:Long) {
        require(transition.schemaVersion==1 && transition.audience=="syn443-root-transition" &&
            transition.from==current.id && identifier.matches(transition.to) && transition.to!=current.id &&
            transition.spki!=current.spki && transition.epoch==current.epoch+1 && transition.epoch<=SAFE)
        require(transition.issuedAt>0 && transition.issuedAt<=now+30 && transition.notBefore>=transition.issuedAt &&
            transition.notBefore<=now && transition.expires>now && transition.expires-transition.issuedAt<=7*86400)
        publicKey(transition.spki)
    }
    /** Caller commits the new anchor/floors in one protected journal before use.
     * Retired roots are not retained as fresh enrollment authorities. */
    fun advance(rotation:RootRotation,current:TrustAnchor,now:Long):TrustAnchor {
        validateAnchor(current);require(rotation.previous.length<=MAX_MANIFEST && rotation.next.length<=MAX_MANIFEST)
        val hash=Identity.hash(Canonical.encode(Canonical.parse(Canonical.json.encodeToString(rotation))).toByteArray(Charsets.UTF_8))
        if(hash==current.lastTransition)return current
        val previous=signed(rotation.previous,"syn443-root-transition+jws",current)
        val transition=Canonical.json.decodeFromString<RootTransition>(previous);validate(transition,current,now)
        val candidate=TrustAnchor(transition.to,transition.spki,transition.epoch,hash)
        val next=signed(rotation.next,"syn443-root-transition+jws",candidate)
        require(previous==next)
        Canonical.json.decodeFromString<RootTransition>(next)
        return candidate
    }
    private fun decode(raw:String):String {
        val bytes=ByteArrayOutputStream();var at=0
        while(at<raw.length) {val c=raw[at++];when(c) {
            '%'->{require(at+2<=raw.length);bytes.write(raw.substring(at,at+2).toInt(16));at+=2}
            '+'->bytes.write(32)
            else->{require(c.code in 33..126);bytes.write(c.code)}
        }}
        return Policy.utf8(bytes.toByteArray()).also {require(it.none(Char::isISOControl))}
    }
    fun parse(raw:String):InviteLink {
        require(raw.length in 1..MAX_LINK && raw.startsWith("syn443://") && raw.all {it.code in 33..126})
        val u=URI(raw);require(u.scheme=="syn443" && u.host=="enroll" && u.port==-1 &&
            u.rawPath=="/v1" && u.rawUserInfo==null && u.rawFragment==null)
        val values=linkedMapOf<String,String>()
        requireNotNull(u.rawQuery).split('&').forEach {entry->
            if(entry.isNotEmpty()) {val pair=entry.split('=',limit=2);require(pair.size==2 && values.size<4)
                val name=decode(pair[0]);require(name !in values);values[name]=decode(pair[1])}
        }
        require(values.keys==setOf("service","origin","code","bootstrap"))
        val result=InviteLink(values.getValue("service"),values.getValue("origin"),values.getValue("code"),values.getValue("bootstrap"))
        require(identifier.matches(result.serviceId) && digest.matches(result.code) && Policy.decode64(result.code).size==32 &&
            result.manifest.length in 1..MAX_MANIFEST);secureURL(result.origin,false)
        return result
    }

    /** A verified HTTPS carrier leaves the invitation in the fragment, so the
     * landing server never receives it. Its service descriptor still needs the
     * same installation-root verification as the direct URI. */
    fun unwrapAppLink(raw:String,host:String):String {
        val prefix="https://$host$APP_LINK_PATH#"
        require(raw.length in prefix.length+1..prefix.length+MAX_LINK && raw.startsWith(prefix))
        return raw.substring(prefix.length).also {parse(it)}
    }
    fun authenticate(raw:String,anchor:TrustAnchor,floor:ServiceFloor,now:Long):AuthenticatedInvite {
        val invitation=parse(raw);val (value,next)=descriptor(invitation.manifest,anchor,floor,now)
        require(invitation.serviceId==value.serviceId && invitation.origin==value.apiOrigin)
        return AuthenticatedInvite(value,next,invitation.code)
    }
}
