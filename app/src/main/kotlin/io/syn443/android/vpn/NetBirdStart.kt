package io.syn443.android.vpn

import android.content.Context
import android.os.Bundle
import android.os.SystemClock
import androidx.annotation.MainThread
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.core.net.toUri
import java.time.Instant
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

/** One independent UI-process slot for starting a peer check. An outstanding
 * Binder call retains the slot even across panel replacement and UI timeout. */
internal class NetBirdStart(
    private val scope: CoroutineScope,
    private val clock: () -> Long = SystemClock::elapsedRealtime,
    private val send: (String, String) -> Bundle?,
) {
    private data class Owner(val generation: Long, val epoch: Long) {
        override fun toString() = "NetBirdStart.Owner([redacted])"
    }

    internal enum class Notice(val text: String) {
        NO_OWNER("Обновите статус VPN, чтобы подтвердить текущее подключение и сеть."),
        BUSY("Предыдущий запрос проверки ещё выполняется."),
        SENDING("Запрашиваем проверку пиров…"),
        QUEUED("Запрос принят. Ждём обновления статуса NetBird."),
        REJECTED("Не удалось запросить проверку пиров. Обновите статус VPN."),
        UNCONFIRMED("Запуск проверки пока не подтверждён. Обновите статус NetBird."),
    }

    private class Attempt(val owner: Owner, val terminal: Instant) {
        var notice by mutableStateOf(Notice.SENDING)
        var running by mutableStateOf(true)
        var expiry: Job? = null
        @Volatile var obsolete = false
    }

    internal class Action(val enabled: Boolean, val notice: Notice?, val submit: () -> Unit)
    private var latest by mutableStateOf<Attempt?>(null)
    @Volatile private var displayed: Any? = null

    private fun owner(status: JSONObject): Owner? {
        if (status.opt("desiredOn") != true || status.opt("engineActive") != true ||
            status.opt("engineStateKnown") != true) return null
        val generation = status.vpnIntentGeneration() ?: return null
        val epoch = when (val raw = status.opt("networkEpoch")) {
            is Long -> raw
            is Int -> raw.toLong()
            else -> return null
        }
        val overlay = status.optJSONObject("netbird") ?: return null
        val peers = overlay.optJSONObject("peer_state") ?: return null
        val diagnostic = overlay.optJSONObject("diagnostics")
        if (epoch < 0 || overlay.opt("active") != true || peers.opt("active") != true ||
            peers.has("connection_unknown") && peers.opt("connection_unknown") != false ||
            diagnostic?.optString("state") in setOf("preparing", "running") && diagnostic?.opt("stale") != true) return null
        return Owner(generation, epoch)
    }

    private fun terminalTime(status: JSONObject): Instant? {
        val report = status.optJSONObject("netbird")?.optJSONObject("diagnostics") ?: return null
        if (report.opt("stale") != false || report.optString("state") !in
            setOf("completed", "partial", "no_peers", "cancelled", "unavailable")) return null
        val raw = (report.opt("finished") as? String)?.takeIf { it.length in 20..64 } ?: return null
        return runCatching { Instant.parse(raw) }.getOrNull()
    }

    @Composable
    fun action(status: JSONObject): Action? {
        val owner = owner(status)
        // A job can finish entirely between polls. Native only reports job_id
        // while active. A newer terminal result retires the local receipt, but
        // never certifies who started the job or releases an outstanding call.
        var observed by remember(owner) { mutableStateOf(Instant.EPOCH) }
        val terminal = maxOf(observed, terminalTime(status) ?: Instant.EPOCH)
        if (terminal > observed) SideEffect { observed = terminal }
        val display = remember(owner, terminal) { Any() }
        DisposableEffect(display) {
            displayed = display
            onDispose { if (displayed === display) displayed = null }
        }
        // The callback belongs to this panel. A submitted request belongs to
        // the VPN owner and survives closing and reopening the same panel.
        val attempt = latest
        val current = attempt != null && attempt.owner == owner && terminal <= attempt.terminal && !attempt.obsolete
        if (attempt != null && !current && !attempt.obsolete) SideEffect {
            attempt.obsolete = true
            attempt.expiry?.cancel()
        }
        if (owner == null) return null
        val notice = when {
            attempt == null -> null
            current -> attempt.notice
            attempt.running -> Notice.BUSY
            else -> null
        }
        val enabled = attempt?.running != true && notice != Notice.QUEUED
        return Action(enabled, notice) {
            if (enabled && displayed === display && latest === attempt) begin(owner, terminal, display)
        }
    }

    @MainThread
    private fun begin(owner: Owner, terminal: Instant, display: Any) {
        val attempt = Attempt(owner, terminal)
        latest = attempt
        val started = clock()
        val timer = scope.launch(start = CoroutineStart.UNDISPATCHED) {
            delay(ACK_MS)
            if (attempt.running && !attempt.obsolete) attempt.notice = Notice.UNCONFIRMED
        }
        scope.launch {
            try {
                val queued = withContext(Dispatchers.IO) {
                    if (attempt.obsolete || displayed !== display) return@withContext null
                    if (clock() - started !in 0L until ACK_MS) return@withContext false
                    try {
                        val reply = send("netbird-diagnose", "${owner.generation}:${owner.epoch}")
                        reply != null && reply.getBoolean("ok") && reply.getString("json") == """{"pending":true}"""
                    } catch (_: Exception) {
                        false
                    }
                }
                if (queued == null) {
                    attempt.obsolete = true
                    return@launch
                }
                if (latest === attempt && !attempt.obsolete && attempt.notice == Notice.SENDING) {
                    attempt.notice = when {
                        clock() - started !in 0L until ACK_MS -> Notice.UNCONFIRMED
                        queued -> Notice.QUEUED
                        else -> Notice.REJECTED
                    }
                    // The process slot owns one deadline. Recomposition or
                    // closing Details must neither drop nor renew this wait.
                    if (attempt.notice == Notice.QUEUED) {
                        attempt.expiry = scope.launch(start = CoroutineStart.UNDISPATCHED) {
                            delay(RESULT_WAIT_MS)
                            if (latest === attempt && !attempt.obsolete) attempt.notice = Notice.UNCONFIRMED
                        }
                    }
                }
            } finally {
                timer.cancel()
                attempt.running = false
            }
        }
    }

    companion object {
        private const val ACK_MS = 2_000L
        // Admission (2s), native sampler (5s), host pulse (>8s) and UI poll
        // (1s) may all miss their preceding tick. Keep retry closed meanwhile.
        private const val RESULT_WAIT_MS = 18_000L
        private var instance: NetBirdStart? = null

        @MainThread
        fun shared(context: Context): NetBirdStart {
            instance?.let { return it }
            val resolver = context.applicationContext.contentResolver
            val uri = "content://io.syn443.control".toUri()
            return NetBirdStart(CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)) { method, arg ->
                resolver.call(uri, method, arg, null)
            }.also { instance = it }
        }
    }
}
