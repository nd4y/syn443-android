package io.syn443.identity

import io.syn443.policy.Canonical
import kotlinx.serialization.json.*

/** Closed member shapes from the control plane's supportarchive/remote_projection.go.
 * Reject unfamiliar fields at every depth before producing any archive bytes. */
internal object RemoteArchiveProjection {
    private val version = Regex("""[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(?:-[a-z][a-z0-9-]{0,63})?""")
    private val revision = Regex("[0-9a-f]{40}")
    private val phases = setOf(
        "Off", "NeedsLogin", "NeedsPermission", "NeedsUnlock", "NeedsAction", "NoNetwork", "Portal",
        "Detecting", "Connecting", "Online", "Degraded", "Recovering", "BlockedByPolicy", "unknown"
    )
    private val reasons = setOf(
        "awaiting_identity_release", "captive_portal", "configuration_invalid", "configuration_or_capability_invalid",
        "controller_recreated", "dns_resolution_failed", "dns_timeout", "explicit_resume_required",
        "health_policy_not_authorized", "managed_route_recheck", "native_bind_failed", "native_binding_died",
        "native_binding_timeout", "native_died", "native_disconnected", "native_handshake_failed", "native_ipc_failed",
        "native_late_start", "native_lease_update_failed", "native_null_binding", "native_progress_timeout",
        "native_restart_budget", "native_start", "native_start_failed", "network_changed", "network_unavailable",
        "network_update_failed", "overlay_credentials_pending", "overlay_material_changed", "policy_baseline_degraded",
        "policy_checks_unavailable", "policy_gate_pending", "policy_lease_time_or_scope_invalid", "policy_rollback",
        "policy_store_unavailable", "policy_waiting_restart_budget", "required_https_ok", "auth_access_denied",
        "required_route_unverified_or_failed", "retry_scheduled", "start_failed", "tcp_timeout", "tls_failed",
        "tls_timeout", "transport_eof", "user_stop", "vpn_permission_required", "vpn_permission_revoked", "unknown"
    )
    private val routeStates = setOf("off", "unavailable", "unverified", "checking", "working", "failed", "stale", "incomplete")
    private val peerStates = setOf("connected", "connecting", "disconnected", "unknown")
    private val peerResults = setOf("queued", "checking", "reply", "no_reply", "cancelled", "invalid_target", "unknown", "limit")
    private val diagnostics = setOf("idle", "preparing", "running", "completed", "partial", "cancelled", "unavailable", "no_peers")
    private val crashKinds = setOf("java_crash", "native_crash", "signal", "self_exit", "low_memory", "os_request", "anr", "other")

    fun encode(name: String, bytes: ByteArray): ByteArray {
        val text = bytes.decodeToString(throwOnInvalidSequence = true)
        // Canonical.parse normalizes -0 to 0. Remote numbers are unsigned.
        require(!Regex(""":\s*-""").containsMatchIn(text))
        val doc = Canonical.parse(text).jsonObject
        require(doc["schemaVersion"] == JsonPrimitive(1))
        when (name) {
            "versions.json" -> versions(doc)
            "capabilities.json" -> {
                doc.only("schemaVersion", "collection", "maxEvents", "effectiveConfig", "nativeStacks")
                require(doc.string("collection") == "offline_allowlist_projection" && doc["maxEvents"] == JsonPrimitive(64))
                require(doc.string("effectiveConfig") == "ready_engine_projection" && doc.string("nativeStacks") == "unsupported")
            }
            "health.json" -> health(doc)
            "overlay.json" -> overlay(doc)
            "crashes.json" -> crashes(doc)
            else -> throw IllegalArgumentException()
        }
        return Canonical.encode(doc).encodeToByteArray()
    }

    private fun JsonObject.only(vararg allowed: String) = require(keys.all { it in allowed })
    private fun JsonObject.string(key: String): String = getValue(key).jsonPrimitive.let {
        require(it.isString)
        it.content
    }
    private fun JsonElement.number(min: Long = 0, max: Long = 9_007_199_254_740_991L): Long {
        val value = jsonPrimitive
        require(!value.isString)
        return value.long.also { require(it in min..max) }
    }
    private fun JsonObject.flags(vararg names: String) {
        for (name in names) this[name]?.let { require(it == JsonPrimitive(true) || it == JsonPrimitive(false)) }
    }

    private fun versions(doc: JsonObject) {
        doc.only("schemaVersion", "versionName", "versionCode", "sdk", "engineBuilds")
        require(version.matches(doc.string("versionName")))
        doc.getValue("versionCode").number(1, Int.MAX_VALUE.toLong())
        doc.getValue("sdk").number(1, 9999)
        doc["engineBuilds"]?.jsonObject?.let {
            it.only("schemaVersion", "singBoxRevision", "netBirdRevision")
            require(it["schemaVersion"] == JsonPrimitive(1))
            require(revision.matches(it.string("singBoxRevision")) && revision.matches(it.string("netBirdRevision")))
        }
    }

    private fun counts(doc: JsonObject, allowed: Set<String>) {
        doc.only("reported", "inspected", "unknown", "states")
        val reported = doc.getValue("reported").number(max = Int.MAX_VALUE.toLong())
        val inspected = doc.getValue("inspected").number(max = 64)
        require(inspected == minOf(reported, 64L))
        var total = doc.getValue("unknown").number(max = inspected)
        for ((state, count) in doc.getValue("states").jsonObject) {
            require(state in allowed)
            total += count.number(1, inspected)
        }
        require(total == inspected)
    }

    private fun health(doc: JsonObject) {
        doc.only("schemaVersion", "phase", "reason", "generation", "networkEpoch", "activationGeneration",
            "eventSequence", "attempt", "desiredOn", "engineActive", "resumeRequired", "physicalLink", "policy", "routeHealth")
        require(doc.string("phase") in phases && doc.string("reason") in reasons)
        for (key in listOf("generation", "networkEpoch", "activationGeneration", "eventSequence", "attempt")) doc[key]?.number()
        doc.flags("desiredOn", "engineActive", "resumeRequired")
        doc["physicalLink"]?.jsonObject?.let {
            it.only("transport", "ipv4Address", "ipv4Default", "ipv6Address", "ipv6Default", "homeProof")
            val transport = it.string("transport")
            require(doc["desiredOn"] == JsonPrimitive(true) && transport in setOf("WIFI", "CELLULAR", "OTHER"))
            it.flags("ipv4Address", "ipv4Default", "ipv6Address", "ipv6Default")
            if ("homeProof" in it) require(transport == "WIFI" && it.string("homeProof") in setOf("verified", "unconfirmed"))
        }
        doc["policy"]?.jsonObject?.let {
            it.only("activationGeneration")
            it.getValue("activationGeneration").number()
        }
        doc["routeHealth"]?.jsonObject?.let {
            it.only("running", "requiredReady", "counts")
            it.flags("running", "requiredReady")
            it["counts"]?.let { value -> counts(value.jsonObject, routeStates) }
        }
    }

    private fun overlay(doc: JsonObject) {
        doc.only("schemaVersion", "active", "snapshotAgeMs", "sampled_at_ms", "mode", "peer_state", "diagnostics")
        require(doc.size > 1)
        doc.flags("active")
        doc["snapshotAgeMs"]?.number()
        doc["sampled_at_ms"]?.number()
        if ("mode" in doc) require(doc.string("mode") in setOf("direct", "vless"))
        doc["peer_state"]?.jsonObject?.let {
            it.only("management_connected", "signal_connected", "connection_unknown", "metadata_unknown", "counts")
            require(it.isNotEmpty())
            it.flags("management_connected", "signal_connected", "connection_unknown", "metadata_unknown")
            if (it["connection_unknown"] == JsonPrimitive(true)) require("management_connected" !in it && "signal_connected" !in it)
            if ("counts" in it) {
                require(it["metadata_unknown"] != JsonPrimitive(true))
                counts(it.getValue("counts").jsonObject, peerStates)
            }
        }
        doc["diagnostics"]?.jsonObject?.let {
            it.only("stale", "metadata_unknown", "state", "counts")
            require(it.isNotEmpty())
            it.flags("stale", "metadata_unknown")
            if ("state" in it) require(it.string("state") in diagnostics)
            if ("counts" in it) {
                require(it["metadata_unknown"] != JsonPrimitive(true))
                counts(it.getValue("counts").jsonObject, peerResults)
            }
        }
    }

    private fun crashes(doc: JsonObject) {
        doc.only("schemaVersion", "state", "exits")
        val state = doc.string("state")
        require(state in setOf("available", "unsupported", "unavailable", "unknown"))
        val rows = doc["exits"]?.jsonArray ?: return
        require(state == "available" && rows.size <= 4)
        for (entry in rows) {
            val row = entry.jsonObject
            row.only("kind", "at", "status")
            val kind = row.string("kind")
            require(kind in crashKinds)
            row.getValue("at").number(1)
            row["status"]?.let {
                require(kind in setOf("signal", "self_exit", "native_crash"))
                it.number(max = 255)
            }
        }
    }
}
