package io.syn443.android.vpn

import io.syn443.policy.ActivationObservation
import org.json.JSONObject

/** Closed optional operator projection. No identity, envelope, revision or absolute clock. */
internal object PolicyActivationDiagnostic {
    const val OPERATION="policy-activation-status"
    fun project(value:ActivationObservation?):JSONObject {
        val result=JSONObject().put("schemaVersion",1).put("availability",if(value==null)"unavailable" else "current")
        if(value!=null) {
            result.put("phase",value.phase.wire).put("activationState",value.state.wire)
            value.timeoutMs?.let {result.put("timeoutMs",it)}
            value.remainingMs?.let {result.put("remainingMs",it)}
        }
        return result
    }
}
