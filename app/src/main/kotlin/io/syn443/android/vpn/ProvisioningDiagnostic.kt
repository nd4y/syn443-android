package io.syn443.android.vpn

import io.syn443.identity.Assignments
import io.syn443.identity.LoginIntent
import io.syn443.identity.LoginPhase
import java.util.Locale
import org.json.JSONObject

internal object ProvisioningDiagnostic {
    const val OPERATION = "provisioning-status"
    const val POLICY_QUARANTINED = "POLICY_QUARANTINED"

    enum class Stage {
        SESSION, CAPABILITIES, POLICY_READ, ASSIGNMENT_JOURNAL, ASSIGNMENT_ADMISSION,
        ASSIGNMENT_RECEIPT, ASSIGNMENT_COMMIT
    }

    data class Failure(val generation: Long, val revision: Long, val stage: Stage,
                       val check: Assignments.AdmissionCheck?)

    fun unavailable() = JSONObject().put("schemaVersion", 1).put("availability", "unavailable")

    fun currentFailure(login: LoginIntent, busy: Boolean, failure: Failure?): Failure? =
        failure?.takeIf { !busy && login.phase == LoginPhase.PROVISIONING &&
            login.generation == it.generation && login.revision == it.revision }

    fun project(login: LoginIntent, busy: Boolean, failure: Failure?): JSONObject {
        val current = currentFailure(login, busy, failure) ?: return unavailable()
        return JSONObject().put("schemaVersion", 1).put("availability", "current")
            .put("stage", current.stage.name.lowercase(Locale.ROOT)).also { result ->
                current.check?.let { result.put("assignmentCheck", it.name.lowercase(Locale.ROOT)) }
            }
    }
}
