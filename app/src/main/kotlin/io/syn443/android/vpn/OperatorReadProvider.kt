package io.syn443.android.vpn

import android.content.ContentProvider
import android.content.ContentValues
import android.database.Cursor
import android.net.Uri
import android.os.Binder
import android.os.Bundle
import android.os.SystemClock
import io.syn443.android.support.DiagnosticProjection
import io.syn443.android.support.ReadyConfig
import io.syn443.android.support.SupportBundleSources
import java.io.File
import org.json.JSONArray
import org.json.JSONObject

/** Owned by :controller. Process death, including reboot, revokes this local grant. */
internal object OperatorReadGrant {
    const val durationMs = 15 * 60_000L
    private class Grant(val deadline: Long)
    @Volatile private var grant: Grant? = null

    @Synchronized fun applyOwnerAction(action: String): Long {
        val now = SystemClock.elapsedRealtime()
        when (action) {
            "grant" -> grant = Grant(now + durationMs)
            "revoke" -> grant = null
            "inspect" -> Unit
            else -> throw IllegalArgumentException()
        }
        return remaining(now, grant?.deadline ?: 0L)
    }

    internal fun remaining(now: Long, until: Long): Long =
        if (now >= 0 && until > now && until - now <= durationMs) until - now else 0

    // The controller can check this after Binder without taking the grant lock.
    fun activeTimingScope(): Any? =
        grant?.takeIf { remaining(SystemClock.elapsedRealtime(), it.deadline) > 0 }

    @Synchronized fun read(block: () -> JSONObject): JSONObject? {
        if (remaining(SystemClock.elapsedRealtime(), grant?.deadline ?: 0L) == 0L) return null
        val result = block()
        return result.takeIf { remaining(SystemClock.elapsedRealtime(), grant?.deadline ?: 0L) > 0 }
    }
}

internal fun operatorConfigRender(
    state: () -> JSONObject?,
    ready: () -> ReadyConfig?,
    ownsEngine: (Long) -> Boolean,
): JSONObject {
    val result = JSONObject().put("schemaVersion", 1).put("availability", "unavailable")
    val rendering = ready() ?: return result
    val before = state() ?: return result
    val generation = before.opt("generation")
    if ((generation !is Int && generation !is Long) || (generation as Number).toLong() != rendering.generation ||
        before.opt("desiredOn") != true || before.opt("engineActive") != true || !ownsEngine(rendering.generation)) return result
    val after = state() ?: return result
    if (!SupportBundleSources.sameContext(before, after) || ready() !== rendering || !ownsEngine(rendering.generation)) return result
    return result.put("availability", "active").put("generation", rendering.generation)
        .put("configuration", rendering.summary.snapshot())
}

/** Separate from the private command writer. No URI conveys a grant or selects a file. */
class OperatorReadProvider : ContentProvider() {
    override fun onCreate() = true

    override fun call(method: String, arg: String?, extras: Bundle?): Bundle {
        fun rejected(code: String) = Bundle().apply { putBoolean("ok", false); putString("error", code) }
        if (Binder.getCallingUid() != 2000) return rejected("unauthorized")
        val validMethod = when (method) {
            "capabilities", "status", "logs", "routes-status", "routes-cooldown-status", "auth-status", "config-render",
            "network-apply-status", "routes-stability-status" -> arg == null
            "overlay-status", "overlay-health" -> OverlayProviderHealth.supports(arg)
            else -> false
        }
        if (!validMethod || (extras != null && !extras.isEmpty)) {
            return rejected("command_rejected")
        }
        val app = checkNotNull(context)
        if (!LifecycleAccess.unlocked(app)) return rejected("needs_unlock")
        return try {
            val data = OperatorReadGrant.read {
                when (method) {
                    "capabilities" -> JSONObject().put("schemaVersion", 1).put("operations",
                        JSONArray(listOf("capabilities", "status", "logs")))
                        .put("optionalOperations", JSONArray(listOf("overlay-status", "routes-status", "auth-status",
                            "config-render", "routes-cooldown-status", "routes-stability-status", "overlay-health")))
                    "auth-status" -> LoginController.operatorLoginStatus()
                    "network-apply-status" -> {
                        val timing = OperatorReadGrant.activeTimingScope()?.let(LifecycleAccess::nativeNetworkApplyTiming)
                        JSONObject().put("schemaVersion", 1).put("availability", if (timing == null) "unavailable" else "current")
                            .put("generation", timing?.generation ?: JSONObject.NULL)
                            .put("networkEpoch", timing?.epoch ?: JSONObject.NULL)
                            .put("sentElapsedMs", timing?.sentElapsedMs ?: JSONObject.NULL)
                            .put("appliedElapsedMs", timing?.appliedElapsedMs ?: JSONObject.NULL)
                    }
                    "config-render" -> {
                        operatorConfigRender(
                            { SupportBundleSources.readState(File(app.noBackupFilesDir, "vpn-intent.json")) },
                            { ReadyConfig.current },
                            LifecycleAccess::ownsReadyEngine,
                        )
                    }
                    "overlay-status" -> OverlayProviderHealth.live(app, requireNotNull(arg))
                    "overlay-health" -> OverlayProviderHealth.health(app, requireNotNull(arg))
                    "routes-status", "routes-stability-status" -> {
                        val status = LifecycleAccess.engineStatus(app, StateStore.get(app).read())
                        val showStability = method == "routes-stability-status"
                        val snapshot = RouteSnapshot.view(status, includeIngressDependencies = true, includeStability = showStability)
                        DiagnosticProjection.operatorRoutes(snapshot, includeStability = showStability)
                    }
                    "routes-cooldown-status" -> {
                        val status = StateStore.get(app).read()
                        val rows = if (status.opt("desiredOn") == true)
                            LifecycleAccess.routeCooldownRows(status.optLong("generation", -1), status.optLong("networkEpoch", -1))
                        else null
                        JSONObject().put("schemaVersion", 1).put("availability", if (rows == null) "unavailable" else "current")
                            .put("routes", rows ?: JSONArray())
                    }
                    "logs" -> DiagnosticProjection.logs(StateStore.get(app).read())
                    else -> DiagnosticProjection.operatorStatus(LifecycleAccess.engineStatus(app, StateStore.get(app).read()))
                }
            } ?: return rejected("local_consent_required")
            Bundle().apply { putBoolean("ok", true); putString("json", data.toString()) }
        } catch (_: Exception) { rejected("command_rejected") }
    }

    override fun getType(uri: Uri): String? = null
    override fun query(uri: Uri, projection: Array<out String>?, selection: String?,
        selectionArgs: Array<out String>?, sortOrder: String?): Cursor? = null
    override fun insert(uri: Uri, values: ContentValues?): Uri? = null
    override fun update(uri: Uri, values: ContentValues?, selection: String?, selectionArgs: Array<out String>?) = 0
    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?) = 0
}
