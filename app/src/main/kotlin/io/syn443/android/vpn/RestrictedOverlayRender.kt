package io.syn443.android.vpn

import io.syn443.android.support.EffectiveConfig
import io.syn443.policy.Canonical
import io.syn443.policy.RestrictedNetBirdPolicy
import java.io.File
import kotlinx.serialization.json.jsonObject
import org.json.JSONObject

/** The caller cannot choose a branch. Only the current single-use handoff
 * permit can supply a decision to the engine's private launch builder. */
internal object RestrictedOverlayRender {
    fun render(
        raw: String, stateRoot: File, material: OverlayRuntimeMaterial, permit: OverlayHandoff.Permit,
        routes: ((NetBirdWifiRoutes?) -> Unit)? = null, observe: ((EffectiveConfig) -> Unit)? = null,
    ): String = EngineConfig.renderHandoff(raw, stateRoot, material, permit, routes, observe)

    fun requireSamePlan(actual: RestrictedNetBirdPolicy, plan: RestrictedNetBirdPolicy) {
        require(actual.overlayTag == plan.overlayTag && actual.restrictedDetour == plan.restrictedDetour &&
            actual.managementOrigin == plan.managementOrigin && actual.directReturnIPv4 == plan.directReturnIPv4)
    }

    /** A pure projection of one managed outbound. No local namespace, launch
     * material or native configuration is available through this helper. */
    internal class Branch(private val plan: RestrictedNetBirdPolicy, private val viaVless: Boolean) {
        fun project(source: JSONObject): JSONObject = try {
            val raw = source.toString()
            val actual = RestrictedNetBirdPolicy.parseOutbound(Canonical.parse(raw).jsonObject)
            requireSamePlan(actual, plan)
            JSONObject(raw).apply {
                remove("restricted_detour")
                // A permission for a separate controller check is not an SDK
                // option, an alternate endpoint or authority to bypass VLESS.
                remove("direct_return_ipv4")
                if (viaVless) {
                    remove("direct_ice_timeout_seconds")
                    put("connection_mode", "vless")
                    put("detour", plan.restrictedDetour)
                }
            }
        } catch (_: Exception) {
            throw IllegalArgumentException("restricted_overlay_unavailable")
        }

        override fun toString() = "RestrictedOverlayBranch([redacted])"
    }
}
