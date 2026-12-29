package io.syn443.android.admin

import io.syn443.android.observability.DiagnosticWindowCounters
import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

private const val DIAGNOSTIC_RETENTION_MS = 86_400_000L
private const val MAX_DIAGNOSTIC_INTEGER = 9_007_199_254_740_991L
private val counterKeys = DiagnosticWindowCounters.Category.entries.map { it.wire }

/** One screen visit only. The request, delivery and local expiry are separate facts. */
internal data class AdminDiagnosticView(
    val device: String,
    val windowId: String,
    val state: String,
    val requestedAtMs: Long,
    val expiresAtMs: Long,
    val observedAtMs: Long,
    val outcome: String,
    val receivedAtMs: Long,
    val counters: List<Int>,
    val windowDeadline: Long?,
    val resultDeadline: Long?,
) {
    override fun toString() = "AdminDiagnosticView([redacted])"

    fun aged(now: Long): AdminDiagnosticView {
        val ended = if (windowDeadline != null && now !in 0L until windowDeadline)
            copy(state = "expired", windowDeadline = null) else this
        return if (resultDeadline != null && now !in 0L until resultDeadline)
            ended.copy(outcome = "retired", counters = emptyList(), receivedAtMs = 0, resultDeadline = null)
        else ended
    }
}

private fun JsonObject.diagnosticNumber(key: String, min: Long = 1): Long {
    val value = getValue(key).jsonPrimitive
    val number = value.content.toLong()
    require(number in min..MAX_DIAGNOSTIC_INTEGER && value == JsonPrimitive(number))
    return number
}

private fun JsonObject.diagnosticText(key: String): String =
    getValue(key).jsonPrimitive.let { require(it.isString); it.content }

/** Check the controller response again at the private Binder boundary. Deduct
 * the entire IPC duration from both server deadlines, including time asleep. */
internal fun diagnosticView(
    raw: ByteArray, target: String, expectedWindow: String, startedElapsedMs: Long, nowElapsedMs: Long,
): AdminDiagnosticView {
    require(raw.size in 1..4096 && AdminWire.id.matches(target))
    require(startedElapsedMs >= 0L && nowElapsedMs >= startedElapsedMs)
    val root = Canonical.parse(Policy.utf8(raw)).jsonObject
    val observed = root.diagnosticNumber("observedAtMs")
    val outcome = root.diagnosticText("outcome")
    val fields = setOf("observedAtMs", "outcome", "window")
    require(root.keys == if (outcome == "available") fields + "result" else fields)
    if (expectedWindow.isEmpty()) require(outcome == "window")
    else require(editorDigest(expectedWindow) && outcome in setOf("available", "unavailable"))
    val window = root.getValue("window").jsonObject
    require(window["device"] == JsonPrimitive(target))
    val state = window.diagnosticText("state")
    if (state == "none") {
        require(outcome == "window" && window.keys == setOf("device", "state"))
        return AdminDiagnosticView(target, "", state, 0, 0, observed, outcome, 0, emptyList(), null, null)
    }
    require(window.keys == setOf("device", "state", "windowId", "requestedAtMs", "expiresAtMs"))
    val id = window.diagnosticText("windowId")
    require(editorDigest(id) && state in setOf("requested", "expired", "canceled"))
    if (expectedWindow.isNotEmpty()) require(expectedWindow == id && state != "canceled")
    val requested = window.diagnosticNumber("requestedAtMs")
    val expires = window.diagnosticNumber("expiresAtMs")
    val duration = expires - requested
    // A grant can shorten the requested 60..900s to its own Unix-second deadline.
    require(requested <= observed && duration in 1..900_000L &&
        (expires % 1_000L == 0L || duration >= 60_000L && duration % 1_000L == 0L))
    require(state != "expired" || expires <= observed)
    val windowDeadline = if (state == "requested") Math.addExact(startedElapsedMs, (expires - observed).coerceAtLeast(0L)) else null
    var received = 0L
    var resultDeadline: Long? = null
    var counts: List<Int> = emptyList()
    if (outcome == "available") {
        val result = root.getValue("result").jsonObject
        require(result.keys == setOf("device", "windowId", "receivedAtMs", "counters"))
        require(result["device"] == JsonPrimitive(target) && result["windowId"] == JsonPrimitive(id))
        received = result.diagnosticNumber("receivedAtMs")
        require(received in requested until expires && received <= observed)
        val remaining = DIAGNOSTIC_RETENTION_MS - (observed - received)
        require(remaining > 0L)
        resultDeadline = Math.addExact(startedElapsedMs, remaining)
        val counters = result.getValue("counters").jsonObject
        require(counters.keys == counterKeys.toSet())
        counts = counterKeys.map { key -> counters.diagnosticNumber(key, 0).also { require(it <= DiagnosticWindowCounters.MAX_EVENTS) }.toInt() }
        require(counts.sum() <= DiagnosticWindowCounters.MAX_EVENTS)
    }
    return AdminDiagnosticView(target, id, state, requested, expires, observed, outcome, received, counts,
        windowDeadline, resultDeadline).aged(nowElapsedMs)
}
