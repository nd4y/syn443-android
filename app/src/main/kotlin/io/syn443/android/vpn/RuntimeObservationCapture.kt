package io.syn443.android.vpn

import io.syn443.identity.RuntimeObservation
import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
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

    fun selectedRoute(engine: String, selection: RouteSnapshot.MeasuredSelection, now: Long, sampledAtMs: Long):
        RuntimeObservation.SelectedRoute? = runCatching {
        val age = now - selection.sampledElapsedMs
        require(age in 0L..RuntimeObservation.SELECTED_ROUTE_MAX_AGE_MS && sampledAtMs > age)
        require(Policy.hash(engine) == selection.scope.config)
        val engineObject = Canonical.parse(engine).jsonObject
        val outbounds = engineObject.projected("outbounds") as JsonArray
        require(outbounds.size in 1..256)
        engineObject.projected("route")?.jsonObject?.let {
            it.projected("final").strictString()
            require(it.projected("rules")?.let { rules -> rules is JsonArray } != false)
        }
        engineObject.projected("dns")?.jsonObject?.projected("final").strictString()
        val projected = outbounds.mapNotNull { node ->
            val objectValue = node.jsonObject
            val type = objectValue.projected("type").strictString()
            val tag = objectValue.projected("tag").strictString()
            objectValue.projected("detour").strictString()
            objectValue.projected("default").strictString()
            val members = objectValue.projected("outbounds")?.let { it as JsonArray }.orEmpty()
                .map { it.takeUnless { member -> member == JsonNull }.strictString() }.filter(issuedTag::matches)
            if (type in issuedTypes && issuedTag.matches(tag)) Outbound(type, tag, members) else null
        }
        require(projected.map { it.tag }.distinct().size == projected.size)
        val selector = projected.indexOfFirst { it.tag == selection.selector && it.type == "selector" }
        val member = projected.indexOfFirst { it.tag == selection.member }
        require(selector >= 0 && member >= 0 && selection.member in projected[selector].members)
        RuntimeObservation.SelectedRoute(selector, member, sampledAtMs - age).also { it.validate(sampledAtMs) }
    }.getOrNull()

    private data class Outbound(val type: String, val tag: String, val members: List<String>)
    // Same ordered, redacted inventory projection as Control Plane Payload.ConsoleSettings.
    private val issuedTag = Regex("[a-zA-Z0-9_-]{1,64}")
    private val issuedTypes = setOf("direct", "block", "http", "socks", "ssh", "vless", "netbird", "selector", "urltest", "dns", "syn443-adaptive")
    private fun JsonObject.projected(name: String): JsonElement? {
        require(keys.none { it != name && it.equals(name, ignoreCase = true) })
        return get(name)?.takeUnless { it == JsonNull }
    }
    private fun JsonElement?.strictString(): String =
        if (this == null) "" else (this as JsonPrimitive).also { require(it.isString) }.content
}
