package io.syn443.android.vpn

import io.syn443.identity.RuntimeObservation
import io.syn443.identity.RuntimeSelectorProjection
import io.syn443.policy.Policy
import org.json.JSONObject

internal object RuntimeObservationCapture {
    fun sample(status:JSONObject,revision:Long,network:String,time:Long,build:Int):RuntimeObservation.Report {
        val known=status.optBoolean("engineStateKnown") && (!status.optBoolean("engineActive") || revision>0)
        val active=known && status.optBoolean("engineActive")
        val phase=when(status.optString("phase")) {
            "Online"->if(known && active && revision>0)"online" else "unknown"
            "Starting","Connecting"->"starting"
            "Recovering","Degraded"->"recovering"
            "NoNetwork"->"no_network"
            "Off"->if(known && !active)"off" else "unknown"
            "Blocked","BlockedByPolicy","NeedsUnlock"->"blocked"
            else->"unknown"
        }
        return RuntimeObservation.Report(1,1,build,phase,revision,known,active,network,time).also {it.validate()}
    }

    fun selectedRoute(
        engine: String, selection: RouteSnapshot.MeasuredSelection, now: Long, sampledAtMs: Long,
    ): RuntimeObservation.SelectedRoute? {
        val age = now - selection.sampledElapsedMs
        if (age !in 0L..RuntimeObservation.SELECTED_ROUTE_MAX_AGE_MS || sampledAtMs <= age ||
            Policy.hash(engine) != selection.scope.config) return null
        return RuntimeSelectorProjection.project(engine, selection.selector, selection.member, sampledAtMs - age)
    }
}
