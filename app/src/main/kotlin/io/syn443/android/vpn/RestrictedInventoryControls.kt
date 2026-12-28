package io.syn443.android.vpn

import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ButtonDefaults
import android.os.Bundle
import android.os.SystemClock
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch

private const val REVIEW_MS = 90_000L
private val ticketPattern = Regex("[0-9a-f]{32}")

// Keep the ticket out of saved state, content descriptions and generated toString output.
private class InventoryOffer(val state: String, val ticket: String, val readAt: Long) {
    fun fresh(now: Long) = now - readAt in 0L until REVIEW_MS
}

private fun inventoryOffer(reply: Bundle?, at: Long): InventoryOffer? {
    val state = reply?.getString("state") ?: return null
    if (state == "APPROVED") return InventoryOffer(state, "", at)
    if (state !in setOf("AVAILABLE", "PENDING", "RETRY", "DECLINED")) return null
    val ticket = reply.getString("ticket")?.takeIf { ticketPattern.matches(it) } ?: return null
    return InventoryOffer(state, ticket, at)
}

@Composable
internal fun RestrictedInventoryControls(
    resumed: Boolean, vpnStopped: Boolean, phase: String, busy: Boolean, generation: Long, revision: Long,
    current: () -> Boolean, command: suspend (String, String) -> Bundle?,
    visit: Long = 0L, replyVisit: Long = visit, elapsed: () -> Long = SystemClock::elapsedRealtime,
) {
    // An availability read belongs to the reply for this visit. A delayed
    // foreground poll must not leave the sole initial read permanently spent.
    if (!resumed || replyVisit != visit || !vpnStopped || phase != "POLICY_CACHED" ||
        busy || generation < 0 || revision < 0) return
    // Only a mounted inventory owns a visit key. A pause must discard
    // pending consent, even if resume occurs before the next Compose frame.
    key(generation, revision, visit) {
        InventoryForSession(generation, revision, current, command, elapsed)
    }
}

// The inline key block only identifies the composition. Early exits from
// the screen and its suspended actions belong to this function.
@Composable
private fun InventoryForSession(
    generation: Long, revision: Long, current: () -> Boolean,
    command: suspend (String, String) -> Bundle?, elapsed: () -> Long,
) {
    val scope = rememberCoroutineScope()
    val live by rememberUpdatedState(current)
    val call by rememberUpdatedState(command)
    var offer by remember { mutableStateOf<InventoryOffer?>(null) }
    var review by remember { mutableStateOf<InventoryOffer?>(null) }
    var working by remember { mutableStateOf(false) }
    var admitted by remember { mutableStateOf(false) }
    var notice by remember { mutableStateOf("") }

    suspend fun readLocal(): InventoryOffer? {
        var waitedForWorker = false
        while (true) {
            currentCoroutineContext().ensureActive()
            if (!live()) return null
            val at = elapsed()
            val reply = call("auth-netbird-availability", "$generation:$revision")
            currentCoroutineContext().ensureActive()
            if (!live()) return null
            offer = inventoryOffer(reply, at)
            // A short worker may finish between two status snapshots. Retry
            // the local read once, never carry a tap across that interruption.
            if (waitedForWorker) return null
            if (reply == null || reply.getString("state") != "HIDDEN" || !reply.getBoolean("busy")) return offer
            waitedForWorker = true
            delay(1_100L)
        }
    }
    fun runOnce(block: suspend () -> Unit) {
        if (working || !live()) return
        working = true
        notice = ""
        scope.launch {
            try {
                if (live()) block()
            } finally {
                working = false
            }
        }
    }
    suspend fun submit(item: InventoryOffer, request: Boolean) {
        if (!live() || offer !== item || !item.fresh(elapsed())) return
        val method = if (request) "auth-netbird-request" else "auth-netbird-check"
        val result = call(method, item.ticket)
        currentCoroutineContext().ensureActive()
        if (!live()) return
        admitted = result?.getBoolean("admitted") == true
        if (!admitted) notice = "Состояние изменилось. Проверьте доступность запроса."
        readLocal()
    }

    LaunchedEffect(Unit) { readLocal() }
    val item = offer
    if (item == null) {
        // The worker may still own the just-admitted operation. No network retry here.
        if (admitted) TextButton(shapes = ButtonDefaults.shapes(), enabled = !working, onClick = { runOnce { readLocal() } },
            modifier = Modifier.testTag("netbird-inventory-refresh")) { Text("Обновить статус запроса NetBird") }
        return
    }
    Text("Резерв NetBird через VLESS", Modifier.testTag("netbird-inventory-title"))
    Text(when (item.state) {
        "APPROVED" -> "Сервер подтвердил возможности устройства. Для резерва нужна отдельная политика. Текущий маршрут смотрите в статусе NetBird."
        "PENDING" -> "Сервер пока не подтвердил возможности устройства. Проверьте одобрение через несколько секунд."
        "DECLINED" -> "Сервер отклонил запрос. Действующая конфигурация сохранена."
        "RETRY" -> "Ответ сервера не подтверждён. Запрос можно отправить повторно."
        else -> "Можно сообщить серверу о поддержке резервного подключения в ограниченной сети."
    }, Modifier.testTag("netbird-inventory-state"))
    if (notice.isNotEmpty()) Text(notice)
    if (item.state == "APPROVED") return
    val pending = item.state == "PENDING"
    Button(shapes = ButtonDefaults.shapes(), enabled = !working && review == null, onClick = {
        runOnce {
            val fresh = readLocal()
            if (fresh != null && fresh.state == item.state && fresh.fresh(elapsed())) {
                if (pending) submit(fresh, request = false) else review = fresh
            }
        }
    }, modifier = Modifier.testTag(if (pending) "netbird-inventory-check" else "netbird-inventory-review")) {
        Text(when (item.state) {
            "PENDING" -> "Проверить одобрение"
            "AVAILABLE" -> "Запросить резерв"
            else -> "Повторить запрос"
        })
    }
    val captured = review ?: return
    LaunchedEffect(captured) {
        delay((REVIEW_MS - (elapsed() - captured.readAt)).coerceIn(0L, REVIEW_MS))
        if (review === captured) {
            review = null
            notice = "Время подтверждения истекло. Откройте запрос заново."
        }
    }
    AlertDialog(
        onDismissRequest = { review = null },
        title = { Text("Сообщить серверу о поддержке резерва?") },
        text = { Text("SYN443 предложит серверу резервное подключение NetBird через VLESS для этого устройства. Привязка и ключи сохранятся. Для выбора маршрута потребуется отдельная политика.", Modifier.verticalScroll(rememberScrollState())) },
        confirmButton = {
            TextButton(shapes = ButtonDefaults.shapes(), onClick = {
                if (review === captured) {
                    review = null
                    if (captured.fresh(elapsed())) runOnce { submit(captured, request = true) }
                    else notice = "Время подтверждения истекло. Откройте запрос заново."
                }
            }, modifier = Modifier.testTag("netbird-inventory-confirm")) { Text("Отправить запрос") }
        },
        dismissButton = {
            TextButton(shapes = ButtonDefaults.shapes(), onClick = { review = null }, modifier = Modifier.testTag("netbird-inventory-cancel")) { Text("Отмена") }
        },
    )
}
