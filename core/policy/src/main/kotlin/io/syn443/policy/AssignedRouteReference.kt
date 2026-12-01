package io.syn443.policy

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.longOrNull

/** References one whole named profile. Authorization and foreground ownership
 * remain with the caller's separate assigned-diagnostic command. */
class AssignedRouteReference private constructor(
    val policyRevision: Long,
    val contentHash: String,
    val outboundTag: String,
    val profileId: String,
    val profileRevision: Long,
) {
    /** Supply the independently verified active publication and live session,
     * with the conservative interval from the current trusted clock. */
    fun matchesActivePolicy(
        active: Verified, device: String, thumbprint: String, lowerMs: Long, upperMs: Long,
    ): Boolean {
        val payload = active.payload
        return payload.schemaVersion == 2 && payload.operation == "configure" &&
            deviceId.matches(device) && payload.targetDevice == device &&
            thumbprint.length == 43 && payload.keyThumbprint == thumbprint &&
            payload.revision == policyRevision && payload.contentHash == contentHash &&
            Policy.ROUTE_CHECK_PLAN in payload.requiredCapabilities &&
            "route.health.v1" in payload.requiredCapabilities &&
            lowerMs > 0 && upperMs in lowerMs..TrustedTime.MAX && upperMs - lowerMs <= 50_000 &&
            lowerMs >= payload.notBeforeMs && upperMs < payload.offlineUntilMs
    }

    override fun toString() = "AssignedRouteReference([redacted])"

    companion object {
        private val fields = setOf("policyRevision", "contentHash", "outboundTag", "profileId", "profileRevision")
        private val id = Regex("[a-z][a-z0-9._-]{0,63}")
        private val deviceId = Regex("[A-Za-z0-9_-]{8,64}")
        private val hash = Regex("[0-9a-f]{64}")

        fun decode(raw: String): AssignedRouteReference? = try {
            require(raw.length in 1..1024 && raw.toByteArray(Charsets.UTF_8).size <= 1024)
            val obj = Canonical.parse(raw) as JsonObject
            require(obj.keys == fields)
            fun text(name: String, pattern: Regex): String = (obj.getValue(name) as JsonPrimitive).let {
                require(it.isString && pattern.matches(it.content))
                it.content
            }
            fun revision(name: String): Long = (obj.getValue(name) as JsonPrimitive).let {
                require(!it.isString)
                requireNotNull(it.longOrNull).also { value -> require(value in 1..TrustedTime.MAX) }
            }
            AssignedRouteReference(
                revision("policyRevision"), text("contentHash", hash), text("outboundTag", id),
                text("profileId", id), revision("profileRevision"),
            )
        } catch (_: Exception) {
            null
        }
    }
}
