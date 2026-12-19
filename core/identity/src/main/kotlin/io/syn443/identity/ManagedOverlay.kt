package io.syn443.identity

import io.syn443.policy.Canonical
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import java.util.Base64
import java.util.Locale

/** The first seven fields come from authenticated installation/account/device
 * state plus the signed overlay assignment. They are not import/ADB authority.
 * networkId names the provider tenant/network, never Wi-Fi/LTE or a peer group. */
data class OverlayAddress(val serviceId:String,val ownerTag:String,val deviceId:String,
    val overlayId:String,val provider:String,val resourceId:String,val networkId:String,
    val identityEpoch:Long,val managementURL:String) {
    override fun toString()="OverlayAddress([redacted])"
}

/** Pure namespacing only. It does not grant access, fetch a secret, create/delete
 * SDK files, confirm owner retirement or activate a managed overlay. */
object ManagedOverlay {
    private val identifier=Regex("[A-Za-z0-9_-]{1,64}")
    private fun digest(value:String) {
        require(value.matches(Regex("[A-Za-z0-9_-]{43}")))
        val bytes=Base64.getUrlDecoder().decode(value)
        require(bytes.size==32 && Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)==value)
    }
    fun managementOrigin(raw:String):String {
        val uri = try { Identity.https(raw) } catch (_: java.net.URISyntaxException) {
            throw IllegalArgumentException("invalid_overlay_origin")
        }
        require(uri.path.isEmpty() || uri.path=="/")
        require(!uri.rawAuthority.endsWith(":"))
        var host=uri.host.lowercase(Locale.ROOT)
        require(!host.contains('%'))
        if(host.contains(':') && !host.startsWith('['))host="[$host]"
        val port=if(uri.port==-1 || uri.port==443)"" else ":${uri.port}"
        return "https://$host$port"
    }
    internal fun connection(address: OverlayAddress): OverlayConnection {
        val provider = requireNotNull(OverlayProviderType.fromOperatorName(address.provider)) { "invalid_overlay_provider" }
        require(provider.implemented) { "not_implemented" }
        return OverlayConnection(
            address.overlayId, provider, address.resourceId, address.networkId,
            OverlayIdentityRef(address.serviceId, address.ownerTag, address.deviceId, address.identityEpoch),
            provider.engineRef, OverlayProviderConfig.NetBird(address.managementURL),
        )
    }

    fun namespace(address: OverlayAddress): String = namespace(connection(address))

    internal fun namespace(connection: OverlayConnection): String {
        val config = connection.requireNetBirdV1()
        val identity = connection.identityRef
        require(listOf(identity.serviceId, connection.overlayId, connection.resourceId, connection.networkId)
            .all { identifier.matches(it) })
        require(identity.deviceId.matches(Regex("[A-Za-z0-9_-]{8,64}")))
        digest(identity.ownerTag)
        require(identity.epoch in 1..9_007_199_254_740_991L)
        // Keep the v1 preimage exactly stable. Provider and engine names are
        // different concepts. Only the v1 wire provider enters the digest.
        val body = buildJsonObject {
            put("audience", JsonPrimitive("syn443-overlay-identity-v1"))
            put("serviceId", JsonPrimitive(identity.serviceId))
            put("ownerTag", JsonPrimitive(identity.ownerTag))
            put("deviceId", JsonPrimitive(identity.deviceId))
            put("overlayId", JsonPrimitive(connection.overlayId))
            put("provider", JsonPrimitive(connection.providerType.operatorName))
            put("resourceId", JsonPrimitive(connection.resourceId))
            put("networkId", JsonPrimitive(connection.networkId))
            put("identityEpoch", JsonPrimitive(identity.epoch))
            put("managementOrigin", JsonPrimitive(managementOrigin(config.managementURL)))
        }
        // The separate top-level root can never alias legacy operator netbird/.
        return "managed-netbird/" + Identity.hash(Canonical.encode(body).toByteArray(Charsets.UTF_8))
    }
}
