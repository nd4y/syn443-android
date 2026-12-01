package io.syn443.android.vpn

import android.os.IBinder
import android.os.ParcelFileDescriptor
import org.json.JSONObject

/** Same-UID Provider mailbox. Opaque execution choices never cross IPC. */
internal class AssignedRouteForegroundBridge(
    private val attach: (IBinder, ParcelFileDescriptor) -> AssignedRouteResidentOwner? =
        { owner, input -> LoginController.residentAssignedRoute(owner, input) },
) {
    private class Entry(val id: String, val owner: IBinder, val resident: AssignedRouteResidentOwner) {
        var revision = 0L
        var pending: AssignedRouteDiagnosticRequest.Phase? = null
        var projected = ""
    }
    private var entry: Entry? = null

    @Synchronized fun call(method: String, id: String, owner: IBinder, revision: Long,
                           input: ParcelFileDescriptor? = null): JSONObject {
        require(method in methods && id.matches(Regex("[a-f0-9]{32}")) && revision >= 0)
        if (method == CHECK) {
            require(revision == 0L && input != null)
            val previous = entry
            if (previous != null && (previous.id == id || previous.resident.view().phase != Phase.UNAVAILABLE)) {
                input.close()
                return if (previous.id == id && previous.owner === owner) project(previous) else unavailable()
            }
            previous?.resident?.close()
            val resident = attach(owner, input) ?: return unavailable()
            val current = Entry(id, owner, resident)
            entry = current
            if (!resident.check()) resident.close() else current.pending = Phase.CHECKING
            return project(current)
        }
        require(input == null)
        val current = entry?.takeIf { it.id == id && it.owner === owner } ?: return unavailable()
        if (method == CLOSE) { current.resident.close(); return project(current) }
        val before = project(current)
        if (method == STATE) {
            if (current.resident.view().phase == Phase.RUNNING && !current.resident.working()) current.resident.poll()
            return project(current)
        }
        if (revision != current.revision || current.resident.working()) return unavailable(current.revision)
        val accepted = when (method) {
            RUN -> current.resident.runChoice()?.let { current.resident.run(it) } == true
            SEND -> current.resident.sendChoice()?.let { current.resident.send(it) } == true
            else -> false
        }
        if (!accepted) return before
        current.pending = if (method == RUN) Phase.RUNNING else Phase.SENDING
        // Consume this UI revision even when the worker completed synchronously.
        current.revision = Math.addExact(current.revision, 1L)
        return project(current)
    }

    private fun project(value: Entry): JSONObject {
        val view = value.resident.view()
        val phase = if (view.phase == Phase.UNAVAILABLE) Phase.UNAVAILABLE
            else if (value.resident.working()) value.pending ?: view.phase
            else { value.pending = null; view.phase }
        val review = phase == Phase.PREVIEW || phase == Phase.UNCERTAIN
        val offered = phase == Phase.OFFER || review
        if (offered && view.remainingMs <= 0) { value.resident.close(); return project(value) }
        val fingerprint = "$phase:${if (review) view.outcome else null}:${if (review) view.checks else 0}"
        if (fingerprint != value.projected) {
            value.projected = fingerprint
            value.revision = Math.addExact(value.revision, 1L)
        }
        return JSONObject().put("schemaVersion", 1).put("state", phase.name.lowercase(java.util.Locale.ROOT))
            .put("revision", value.revision).also {
                if (offered) it.put("remainingMs", view.remainingMs)
                if (review) {
                    val rows = view.observations()
                    require(rows.size == view.checks && rows.size in 1..4)
                    it.put("outcome", checkNotNull(view.outcome).name).put("checks", view.checks)
                        .put("observations", org.json.JSONArray(rows.map { row -> JSONObject()
                            .put("outcome", row.outcome.name).put("code", row.code.name.lowercase(java.util.Locale.ROOT)) }))
                }
            }
    }

    companion object {
        const val CHECK = "assigned-route-check"
        const val STATE = "assigned-route-state"
        const val RUN = "assigned-route-run"
        const val SEND = "assigned-route-send"
        const val CLOSE = "assigned-route-close"
        val methods = setOf(CHECK, STATE, RUN, SEND, CLOSE)
        fun unavailable(revision: Long = 0) = JSONObject().put("schemaVersion", 1)
            .put("state", "unavailable").put("revision", revision)
    }
}

private typealias Phase = AssignedRouteDiagnosticRequest.Phase
