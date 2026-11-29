package io.syn443.android.vpn

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.service.quicksettings.TileService
import androidx.core.net.toUri
import io.syn443.android.MainActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

class VpnTileService : TileService() {
    private val uri = "content://io.syn443.control".toUri()
    private val handler = Handler(Looper.getMainLooper())
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val statusRefresh = VpnTileStatusRefresh(
        uptimeMs = SystemClock::uptimeMillis,
        schedule = { task, delay -> handler.postDelayed(task, delay) },
        unschedule = handler::removeCallbacks,
        readStatus = { complete ->
            serviceScope.launch { complete(withContext(Dispatchers.IO) { status() }) }
        },
        render = { display ->
            val tile = qsTile
            if (tile == null) {
                false
            } else {
                tile.state = display.state
                tile.subtitle = display.subtitle
                tile.updateTile()
                true
            }
        },
    )

    private fun status() = runCatching {
        JSONObject(checkNotNull(contentResolver.call(uri, "status", null, null)?.getString("json")))
    }.getOrNull()

    override fun onStartListening() = statusRefresh.startListening()
    override fun onStopListening() = statusRefresh.stopListening()

    override fun onDestroy() {
        statusRefresh.stopListening()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun command(method: String) = runCatching {
        contentResolver.call(uri, method, null, null)
    }.getOrNull()

    private fun Bundle?.acceptedIntent(): JSONObject? {
        if (this?.getBoolean("ok") != true) return null
        val raw = getString("json") ?: return null
        return runCatching { JSONObject(raw) }.getOrNull()
    }

    @Suppress("DEPRECATION")
    @SuppressLint("StartActivityAndCollapseDeprecated") // PendingIntent overload exists only on API34+; guarded legacy branch is required on API29-33.
    override fun onClick() {
        var accepted: JSONObject? = null
        try {
            // Explicit actions read their own snapshot outside the display refresh queue.
            val current = status() ?: return
            val action = vpnTileCommand(current) ?: return
            val state = command(action).acceptedIntent() ?: return
            accepted = state
            if (action == "disconnect") return
            val intent = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            if (state.pendingPolicyConnectId() == null) {
                if (android.net.VpnService.prepare(this) == null) return
                intent.putExtra("syn443.consentGeneration", state.vpnIntentGeneration() ?: return)
            }
            if (Build.VERSION.SDK_INT >= 34) startActivityAndCollapse(PendingIntent.getActivity(this, 443, intent, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE))
            else startActivityAndCollapse(intent)
        } finally {
            statusRefresh.refresh(accepted)
        }
    }
}
