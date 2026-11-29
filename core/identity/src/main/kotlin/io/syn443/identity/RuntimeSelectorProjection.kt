package io.syn443.identity

import io.syn443.policy.Canonical
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject

/** Ordered, redacted inventory projection shared with Go Payload.ConsoleSettings. */
object RuntimeSelectorProjection {
    private data class Outbound(val type: String, val tag: String, val members: List<String>)
    private val issuedTag = Regex("[a-zA-Z0-9_-]{1,64}")
    private val issuedTypes = setOf("direct", "block", "http", "socks", "ssh", "vless", "netbird", "selector", "urltest", "dns", "syn443-adaptive")

    fun project(engine: String, selectorTag: String, memberTag: String, observedAtMs: Long): RuntimeObservation.SelectedRoute? =
        runCatching {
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
            val selector = projected.indexOfFirst { it.tag == selectorTag && it.type == "selector" }
            val member = projected.indexOfFirst { it.tag == memberTag }
            require(selector >= 0 && member >= 0 && memberTag in projected[selector].members)
            RuntimeObservation.SelectedRoute(selector, member, observedAtMs).also { it.validate(observedAtMs) }
        }.getOrNull()

    private fun JsonObject.projected(name: String): JsonElement? {
        require(keys.none { it != name && it.equals(name, ignoreCase = true) })
        return get(name)?.takeUnless { it == JsonNull }
    }

    private fun JsonElement?.strictString(): String =
        if (this == null) "" else (this as JsonPrimitive).also { require(it.isString) }.content
}
