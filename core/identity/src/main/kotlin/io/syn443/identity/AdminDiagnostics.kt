package io.syn443.identity

import io.syn443.identity.AdminIdentity.Companion.integer
import io.syn443.identity.AdminIdentity.Companion.text
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject

/** The window describes an administrative request. It cannot confirm collection or consent. */
class AdminDiagnosticWindow internal constructor(
    val device: String,
    val windowId: String,
    val state: String,
    val requestedAtMs: Long,
    val expiresAtMs: Long,
    val observedAtMs: Long,
    private val wire: String,
) {
    fun wireJson(): String = wire
    override fun toString() = "AdminDiagnosticWindow([redacted])"
}

class AdminDiagnosticResult internal constructor(
    val device: String,
    val windowId: String,
    val receivedAtMs: Long,
    val observedAtMs: Long,
    private val wire: String,
) {
    fun wireJson(): String = wire
    override fun toString() = "AdminDiagnosticResult([redacted])"
}

internal object AdminDiagnostics {
    private const val RETENTION_MS = 86_400_000L

    fun window(value: JsonObject, target: String, time: TimeWindow, wire: String): AdminDiagnosticWindow {
        val observed = time.upperMs
        require(observed in 1..AdminControl.MAX_INTEGER && value.getValue("device").text() == target)
        val state = value.getValue("state").text()
        if (state == "none") {
            require(value.keys == setOf("device", "state"))
            return AdminDiagnosticWindow(target, "", state, 0, 0, observed, wire)
        }
        require(value.keys == setOf("device", "state", "windowId", "requestedAtMs", "expiresAtMs"))
        require(state in setOf("requested", "expired", "canceled"))
        val id = value.getValue("windowId").text()
        require(AdminIdentity.digest(id))
        val requested = value.getValue("requestedAtMs").integer()
        val expires = value.getValue("expiresAtMs").integer()
        require(requested in 1..observed && expires in 1..AdminControl.MAX_INTEGER)
        val duration = expires - requested
        // Go caps an integral 60..900 second TTL at the grant's whole-second deadline.
        require(duration in 1L..900_000L)
        require(expires % 1000 == 0L || duration >= 60_000 && duration % 1000 == 0L)
        // A request can expire in transit. Presentation uses the earlier deadline.
        require(state != "expired" || expires <= observed)
        return AdminDiagnosticWindow(target, id, state, requested, expires, observed, wire)
    }

    fun result(value: JsonObject, window: AdminDiagnosticWindow, time: TimeWindow, wire: String): AdminDiagnosticResult {
        require(value.keys == setOf("device", "windowId", "receivedAtMs", "counters"))
        require(value.getValue("device").text() == window.device && value.getValue("windowId").text() == window.windowId)
        val observed = time.upperMs
        val received = value.getValue("receivedAtMs").integer()
        require(observed in 1..AdminControl.MAX_INTEGER && received in window.requestedAtMs until window.expiresAtMs)
        require(received <= observed && observed - received < RETENTION_MS)
        val counters = value.getValue("counters").jsonObject
        require(counters.keys == DiagnosticCounterDelivery.categories.toSet())
        val total = counters.values.sumOf { entry ->
            val count = entry.integer()
            require(count >= 0 && count <= DiagnosticCounterDelivery.MAX_EVENTS)
            count
        }
        require(total <= DiagnosticCounterDelivery.MAX_EVENTS)
        return AdminDiagnosticResult(window.device, window.windowId, received, observed, wire)
    }
}
