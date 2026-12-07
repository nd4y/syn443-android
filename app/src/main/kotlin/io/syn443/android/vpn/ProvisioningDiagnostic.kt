package io.syn443.android.vpn

import io.syn443.identity.Assignments
import io.syn443.identity.LoginIntent
import io.syn443.identity.LoginPhase
import java.util.Locale
import org.json.JSONObject

internal object ProvisioningDiagnostic {
    const val OPERATION = "provisioning-status"

    enum class Stage {
        SESSION, CAPABILITIES, POLICY_READ, ASSIGNMENT_JOURNAL, ASSIGNMENT_ADMISSION,
        ASSIGNMENT_RECEIPT, ASSIGNMENT_COMMIT
    }

    data class Failure(val generation: Long, val revision: Long, val stage: Stage,
                       val check: Assignments.AdmissionCheck?)

    fun unavailable() = JSONObject().put("schemaVersion", 1).put("availability", "unavailable")

    fun project(login: LoginIntent, busy: Boolean, failure: Failure?): JSONObject {
        if (busy || login.phase != LoginPhase.PROVISIONING || failure == null ||
            login.generation != failure.generation || login.revision != failure.revision) return unavailable()
        return JSONObject().put("schemaVersion", 1).put("availability", "current")
            .put("stage", failure.stage.name.lowercase(Locale.ROOT)).also { result ->
                failure.check?.let { result.put("assignmentCheck", it.name.lowercase(Locale.ROOT)) }
            }
    }
}
