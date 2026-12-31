package io.syn443.identity

import io.syn443.policy.Canonical
import io.syn443.policy.Verified
import io.syn443.policy.RestrictedNetBirdPolicy
import io.syn443.policy.Policy
import kotlinx.serialization.json.*

/** This resolves metadata, never grants authority. The controller supplies its
 * freshly authorized signed policy and authenticated local owner/device state. */
object OverlayAssignments {
    private val runtimeFields = setOf("setup_key", "state_directory", "managed_namespace", "credential_pending", "recover_existing")
    private val modelFields = setOf("providerType", "identityRef", "engineRef", "providerConfig")
    // Only the device-local projector may materialize these fields. A signed
    // policy or a legacy outbound must not activate a private manual check.
    private val deviceProjection = setOf("local_namespace", "local_identity_evidence", "local_recovery_evidence",
        "local_peer_service", "peer_service", "local_registration")
    private val canonicalFields = runtimeFields + setOf("type", "managed", "management_url")

    /** Legacy imports may still carry the exact operator setup field.
     * Neither legacy nor managed JSON can set internal model properties. */
    fun validateFieldNames(fields: Set<String>) {
        require("type" in fields && fields.none { key ->
            deviceProjection.any { key.equals(it, ignoreCase = true) } ||
                RestrictedNetBirdPolicy.isHoldField(key) || modelFields.any { key.equals(it, ignoreCase = true) } ||
                canonicalFields.any { key != it && key.equals(it, ignoreCase = true) }
        })
    }

    /** Repeated at render time. The native decoder also accepts case variants.
     * Local-only fields can never originate from a signed assignment. */
    fun isManagedNetBird(type: String, fields: Set<String>): Boolean {
        validateFieldNames(fields)
        require(fields.none { it in runtimeFields })
        if (type == OverlayProviderType.NETBIRD.operatorName) {
            require("managed" in fields && "management_url" in fields)
            return true
        }
        val normalized = type.trim()
        require(normalized.isNotEmpty() && !normalized.startsWith("overlay.", ignoreCase = true) &&
            OverlayProviderType.entries.none { normalized.equals(it.operatorName, ignoreCase = true) } && "managed" !in fields)
        return false
    }

    private fun text(o:JsonObject,k:String)=o.getValue(k).jsonPrimitive.let {require(it.isString);it.content}
    private fun number(o:JsonObject,k:String)=o.getValue(k).jsonPrimitive.let {require(!it.isString);it.long}
    fun resolve(verified:Verified,serviceId:String,ownerTag:String,deviceId:String,keyThumbprint:String):OverlayCredentialBinding? = try {
        val p=verified.payload
        require(p.contentHash==Policy.hash(verified.engineConfig) && Policy.utf8(Policy.decode64(p.engineConfigB64))==verified.engineConfig)
        require(p.operation=="configure" && p.schemaVersion==2 && p.targetDevice==deviceId && p.keyThumbprint==keyThumbprint)
        val root=Canonical.parseEngine(verified.engineConfig)
        require(root.keys.none { it != "outbounds" && it.equals("outbounds", ignoreCase = true) })
        val outbounds=root.getValue("outbounds").jsonArray;require(outbounds.size in 1..64)
        var result:OverlayCredentialBinding?=null
        for(value in outbounds) {
            val outbound=value.jsonObject
            val type = text(outbound, "type")
            if (!isManagedNetBird(type, outbound.keys)) continue
            require(result==null && "overlay.credentials.v1" in p.requiredCapabilities)
            val metadata=outbound.getValue("managed").jsonObject
            require(metadata.keys==setOf("overlayId","resourceId","networkId","identityEpoch","setupReference","setupVersion"))
            val address=OverlayAddress(serviceId,ownerTag,deviceId,text(metadata,"overlayId"),type,text(metadata,"resourceId"),text(metadata,"networkId"),number(metadata,"identityEpoch"),text(outbound,"management_url"))
            ManagedOverlay.namespace(address)
            val reference=text(metadata,"setupReference");val version=number(metadata,"setupVersion")
            require(overlayDigest(reference) && version in 1..9_007_199_254_740_991L && overlayDigest(keyThumbprint))
            result=OverlayCredentialBinding(address,keyThumbprint,reference,version,p.securityEpoch,p.offlineUntilMs)
        }
        result
    }catch(_:Exception){throw IllegalArgumentException("overlay_assignment_invalid")}
}
