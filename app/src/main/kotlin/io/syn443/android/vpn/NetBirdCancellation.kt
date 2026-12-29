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
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

/** One UI-process slot. A slow Binder call retains the slot until it actually
 * returns, even if the panel disappears or its acknowledgement times out. */
internal class NetBirdCancellation(
    private val scope: CoroutineScope,
    private val clock: () -> Long = SystemClock::elapsedRealtime,
    private val send: (String) -> Bundle?,
) {
    private data class Owner(val generation: Long, val epoch: Long, val job: String) {
        override fun toString() = "NetBirdCancellation.Owner([redacted])"
    }

    internal enum class Notice(val text: String) {
        BUSY("Предыдущий запрос отмены ещё выполняется."),
        SENDING("Отправляем запрос отмены…"),
        QUEUED("Запрос отмены принят. Ждём ответ NetBird."),
        REJECTED("Не удалось подтвердить отправку запроса отмены."),
        UNCONFIRMED("Отмена пока не подтверждена. Следите за состоянием проверки."),
    }

    private class Attempt(val owner: Owner) {
        var notice by mutableStateOf(Notice.SENDING)
        var running by mutableStateOf(true)
        @Volatile var obsolete = false
    }

    internal class Action(val job: String, val enabled: Boolean, val notice: Notice?, val submit: () -> Unit)
    private var latest by mutableStateOf<Attempt?>(null)

    private var displayed: Any? = null

    private fun owner(status: JSONObject): Owner? {
        if (status.opt("netbirdDiagnosticCancellation") != true || status.opt("desiredOn") != true ||
            status.opt("engineActive") != true || status.opt("engineStateKnown") != true) return null
        val generation = status.vpnIntentGeneration() ?: return null
        val epoch = when (val raw = status.opt("networkEpoch")) {
            is Long -> raw
            is Int -> raw.toLong()
            else -> return null
        }
        val overlay = status.optJSONObject("netbird") ?: return null
        val diagnostic = overlay.optJSONObject("diagnostics") ?: return null
        val job = diagnostic.opt("job_id") as? String ?: return null
        if (epoch < 0 || !NetBirdPresentation.validDiagnosticId(job) || overlay.opt("active") != true ||
            diagnostic.opt("stale") != false || diagnostic.optString("state") !in setOf("preparing", "running")) return null
        return Owner(generation, epoch, job)
    }

    @Composable
    fun action(status: JSONObject): Action? {
        val owner = owner(status)
        val observed = latest
        // A fresh panel may show the same job. A click captured by the
        // previous panel must not be able to cancel it after reopening.
        val display = remember(owner) { Any() }
        DisposableEffect(display) {
            displayed = display
            onDispose { if (displayed === display) displayed = null }
        }
        SideEffect {
            if (observed != null && observed.owner != owner) observed.obsolete = true
        }
        if (owner == null) return null
        val notice = when {
            observed == null -> null
            observed.owner == owner && !observed.obsolete -> observed.notice
            observed.running -> Notice.BUSY
            else -> null
        }
        val enabled = observed?.running != true && notice != Notice.QUEUED
        return Action(owner.job, enabled, notice) {
            // A second tap can arrive before Compose disables the old button.
            if (enabled && displayed === display && latest === observed) begin(owner)
        }
    }

    @MainThread
    private fun begin(owner: Owner) {
        val attempt = Attempt(owner)
        latest = attempt
        val start = clock()
        val timer = scope.launch(start = CoroutineStart.UNDISPATCHED) {
            delay(ACK_MS)
            if (latest === attempt && attempt.running) attempt.notice = Notice.UNCONFIRMED
        }
        scope.launch {
            try {
                // A timeout around withContext alone would wait for the blocking
                // transaction to unwind. The independent timer owns the UI deadline.
                val queued = withContext(Dispatchers.IO) {
                    try {
                        if (attempt.obsolete || clock() - start !in 0L until ACK_MS) return@withContext false
                        val reply = send(owner.job)
                        reply != null && reply.getBoolean("ok") && reply.getString("json") == """{"pending":true}"""
                    } catch (_: Exception) {
                        false
                    }
                }
                if (latest === attempt && !attempt.obsolete && attempt.notice == Notice.SENDING) {
                    attempt.notice = when {
                        clock() - start !in 0L until ACK_MS -> Notice.UNCONFIRMED
                        queued -> Notice.QUEUED
                        else -> Notice.REJECTED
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
        private var instance: NetBirdCancellation? = null

        @MainThread
        fun shared(context: Context): NetBirdCancellation {
            instance?.let { return it }
            val resolver = context.applicationContext.contentResolver
            val uri = "content://io.syn443.control".toUri()
            return NetBirdCancellation(CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)) { job ->
                resolver.call(uri, "netbird-cancel", job, null)
            }.also { instance = it }
        }
    }
}
