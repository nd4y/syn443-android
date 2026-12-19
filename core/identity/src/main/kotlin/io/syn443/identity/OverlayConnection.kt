package io.syn443.identity

/** Internal provider identifiers never replace the v1 wire spelling.
 * A status query can name a planned provider without activating it. */
enum class OverlayProviderType(val operatorName: String, val engineRef: String?) {
    NETBIRD("netbird", "engine-netbird"),
    TAILSCALE("tailscale", null),
    ZEROTIER("zerotier", null);

    val id: String get() = "overlay.$operatorName"
    val implemented: Boolean get() = this == NETBIRD && engineRef != null

    companion object {
        fun fromOperatorName(name: String?): OverlayProviderType? = entries.firstOrNull { it.operatorName == name }
    }
}

/** Authority from authenticated local scope plus the signed identity epoch.
 * This reference contains no setup grant, key material or storage path. */
internal data class OverlayIdentityRef(
    val serviceId: String, val ownerTag: String, val deviceId: String, val epoch: Long,
) {
    override fun toString() = "OverlayIdentityRef([redacted])"
}

internal sealed interface OverlayProviderConfig {
    data class NetBird(val managementURL: String) : OverlayProviderConfig {
        override fun toString() = "NetBirdConfig([redacted])"
    }
}

/** Runtime projection only. No serializer, disk migration or additional engine. */
internal data class OverlayConnection(
    val overlayId: String,
    val providerType: OverlayProviderType,
    val resourceId: String,
    val networkId: String,
    val identityRef: OverlayIdentityRef,
    val engineRef: String?,
    val providerConfig: OverlayProviderConfig?,
) {
    fun requireNetBirdV1(): OverlayProviderConfig.NetBird {
        require(providerType.implemented) { "not_implemented" }
        require(engineRef == providerType.engineRef) { "unsupported_overlay_engine" }
        return requireNotNull(providerConfig as? OverlayProviderConfig.NetBird) { "invalid_overlay_config" }
    }

    override fun toString() = "OverlayConnection([redacted])"
}
