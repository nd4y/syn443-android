package io.syn443.android.support

import android.content.Context
import android.os.Bundle
import android.os.SystemClock
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.core.net.toUri
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import io.syn443.identity.SupportStatusSnapshot
import io.syn443.policy.Canonical
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

internal enum class StatusView(val wire: String? = null) {
    IDLE, PENDING("pending"), OFFER("offer"), PREPARING("preparing"), PREVIEW("preview"),
    SENDING("sending"), COMPLETED("completed"), NO_OFFER("no_offer"), UNAVAILABLE("unavailable"),
    DELIVERY_UNKNOWN;

    val working: Boolean get() = this in setOf(PENDING, PREPARING, SENDING)
}

private data class StatusReview(val state: StatusView, val remainingMs: Long = 0,
                                val snapshot: SupportStatusSnapshot? = null) {
    companion object {
        private fun JSONObject.number(key: String): Long {
            val value = get(key)
            require(value is Int || value is Long)
            return (value as Number).toLong()
        }

        private fun JSONObject.fields(vararg names: String) = require(keys().asSequence().toSet() == names.toSet())

        fun decode(value: JSONObject): StatusReview {
            require(value.number("schemaVersion") == 1L)
            val wire = value.get("state") as String
            val state = StatusView.entries.single { it.wire == wire }
            if (state == StatusView.COMPLETED) {
                value.fields("schemaVersion", "state", "acceptedAtMs")
                require(value.number("acceptedAtMs") in 1L..9_007_199_254_740_991L)
                return StatusReview(state)
            }
            if (state != StatusView.OFFER && state != StatusView.PREVIEW) {
                value.fields("schemaVersion", "state")
                return StatusReview(state)
            }
            require(value.get("recipient") == "control_plane")
            val expiresAt = value.number("expiresAtMs")
            require(expiresAt in 1L..9_007_199_254_740_991L)
            val remaining = value.number("remainingMs")
            require(remaining in 1L..120_000L)
            if (state == StatusView.OFFER) {
                value.fields("schemaVersion", "state", "recipient", "expiresAtMs", "remainingMs")
                return StatusReview(state, remaining)
            }
            value.fields("schemaVersion", "state", "recipient", "expiresAtMs", "remainingMs",
                "capturedAfterMs", "capturedBeforeMs", "snapshot")
            val after = value.number("capturedAfterMs")
            val before = value.number("capturedBeforeMs")
            require(after in 1L..before && before < expiresAt && before - after <= 50_000L)
            val snapshot = value.getJSONObject("snapshot")
            snapshot.fields("build", "phase", "policyRevision", "engineKnown", "engineActive", "network")
            val build = snapshot.number("build")
            val policy = snapshot.number("policyRevision")
            val phase = snapshot.get("phase") as String
            val known = snapshot.get("engineKnown") as Boolean
            val active = snapshot.get("engineActive") as Boolean
            val network = snapshot.get("network") as String
            require(build in 1L..2_100_000_000L && policy in 0L..9_007_199_254_740_991L)
            require(phase in setOf("off", "starting", "online", "recovering", "no_network", "blocked", "unknown"))
            require(network in setOf("none", "wifi", "cellular", "unknown"))
            require(!active || known && policy > 0)
            require(phase != "off" || known && !active)
            require(phase != "online" || known && active)
            return StatusReview(state, remaining, SupportStatusSnapshot(build.toInt(), phase, policy, known, active, network))
        }
    }
}

@Composable
internal fun SupportStatusPanel(lifecycle: Lifecycle, reconnect: Boolean = false,
                                invoke: suspend (String, DiagnosticWindowScreenOwner) -> JSONObject) {
    val scope = rememberCoroutineScope()
    val rpc by rememberUpdatedState(invoke)
    val prefix = if (reconnect) "support-reconnect" else "support-status"
    var visible by remember(lifecycle) { mutableStateOf(lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)) }
    var owner by remember { mutableStateOf<DiagnosticWindowScreenOwner?>(null) }
    var work by remember { mutableStateOf<Job?>(null) }
    var review by remember { mutableStateOf(StatusReview(StatusView.IDLE)) }
    var remainingMs by remember { mutableLongStateOf(0L) }

    fun clear(state: StatusView = StatusView.IDLE) {
        val previous = owner
        owner = null
        previous?.leaveForeground()
        work?.cancel()
        work = null
        review = StatusReview(state)
        remainingMs = 0L
        if (previous != null) scope.launch { runCatching { rpc("$prefix-cancel", previous) } }
    }

    fun request(method: String, stage: StatusView, owned: DiagnosticWindowScreenOwner) {
        if (!visible || work != null || owner !== owned) return
        review = StatusReview(stage)
        val task = scope.launch(start = CoroutineStart.LAZY) {
            try {
                var result = StatusReview.decode(rpc(method, owned))
                var attempts = 0
                while (result.state.working && attempts++ < 90 && owner === owned && visible) {
                    delay(500)
                    result = StatusReview.decode(rpc("$prefix-status", owned))
                }
                if (owner !== owned || !visible) return@launch
                val finalState = when (stage) {
                    StatusView.PENDING -> if (result.state in setOf(StatusView.OFFER, StatusView.NO_OFFER))
                        result.state else StatusView.UNAVAILABLE
                    StatusView.PREPARING -> if (result.state in setOf(StatusView.PREVIEW, StatusView.OFFER))
                        result.state else StatusView.UNAVAILABLE
                    StatusView.SENDING -> if (result.state == StatusView.COMPLETED) result.state else StatusView.DELIVERY_UNKNOWN
                    else -> error("invalid operation stage")
                }
                work = null
                if (finalState in setOf(StatusView.OFFER, StatusView.PREVIEW)) {
                    remainingMs = result.remainingMs
                    review = result
                } else clear(finalState)
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                if (owner === owned) {
                    work = null
                    clear(if (stage == StatusView.SENDING) StatusView.DELIVERY_UNKNOWN else StatusView.UNAVAILABLE)
                }
            }
        }
        work = task
        task.start()
    }

    DisposableEffect(lifecycle) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) visible = true
            if (event == Lifecycle.Event.ON_PAUSE || event == Lifecycle.Event.ON_STOP) {
                visible = false
                clear()
            }
        }
        lifecycle.addObserver(observer)
        onDispose {
            owner?.leaveForeground()
            work?.cancel()
            lifecycle.removeObserver(observer)
        }
    }

    LaunchedEffect(owner, review) {
        val current = review
        if (owner != null && current.remainingMs > 0) {
            val deadline = SystemClock.elapsedRealtime() + current.remainingMs
            var left = current.remainingMs
            while (left > 0L && review === current) {
                remainingMs = left
                delay(minOf(1_000L, left))
                left = deadline - SystemClock.elapsedRealtime()
            }
            if (review === current) clear(StatusView.UNAVAILABLE)
        }
    }

    Text(if (reconnect) "Предложения поддержки" else "Статус для поддержки", style = MaterialTheme.typography.titleMedium)
    when (review.state) {
        StatusView.IDLE, StatusView.NO_OFFER, StatusView.UNAVAILABLE, StatusView.COMPLETED, StatusView.DELIVERY_UNKNOWN -> {
            when (review.state) {
                StatusView.NO_OFFER -> Text(if (reconnect) "Предложений нет." else "Запросов статуса нет.")
                StatusView.UNAVAILABLE -> Text(if (reconnect) "Предложения недоступны." else "Запрос статуса недоступен.")
                StatusView.COMPLETED -> Text(if (reconnect) "Ответ доставлен." else "Доставка статуса подтверждена.",
                    Modifier.testTag("$prefix-completed"))
                StatusView.DELIVERY_UNKNOWN -> Text(if (reconnect) "Доставка ответа не подтверждена." else "Доставка статуса не подтверждена.",
                    Modifier.testTag("$prefix-unknown"))
                else -> Unit
            }
            OutlinedButton(
                shapes = ButtonDefaults.shapes(),
                onClick = {
                    if (!visible || owner != null) return@OutlinedButton
                    val fresh = DiagnosticWindowScreenOwner()
                    owner = fresh
                    request("$prefix-start", StatusView.PENDING, fresh)
                },
                enabled = visible,
                modifier = Modifier.testTag("$prefix-start"),
            ) { Text(if (reconnect) "Проверить предложения" else "Проверить запрос статуса") }
        }
        StatusView.PENDING -> Text(if (reconnect) "Проверяются предложения…" else "Проверяются запросы статуса…")
        StatusView.PREPARING -> Text("Подготавливается снимок состояния…")
        StatusView.SENDING -> Text(if (reconnect) "Отправляется ответ…" else "Отправляется статус…")
        StatusView.OFFER, StatusView.PREVIEW -> {
            if (reconnect) {
                if (remainingMs > 0L && review.state == StatusView.OFFER) {
                    SupportReconnectDialogContent(remainingMs, cancel = { clear() }) { choice ->
                        val method = if (choice == SupportReconnectDisposition.ACKNOWLEDGED) "support-reconnect-acknowledge"
                            else "support-reconnect-dismiss"
                        owner?.let { request(method, StatusView.SENDING, it) }
                    }
                }
            } else {
                Text("Получатель: контрольная панель SYN443")
                val seconds = (remainingMs + 999L) / 1_000L
                Text("Время на отправку: $seconds сек.", Modifier.testTag("support-status-deadline"))
                if (review.state == StatusView.OFFER) {
                    Text("Снимок включает версию приложения, состояние VPN, версию политики, состояние движка и тип сети.")
                    Button(
                        shapes = ButtonDefaults.shapes(),
                        onClick = { owner?.let { request("support-status-preview", StatusView.PREPARING, it) } },
                        enabled = visible && work == null,
                        modifier = Modifier.testTag("support-status-preview"),
                    ) { Text("Просмотреть данные") }
                } else {
                    review.snapshot?.let { SupportStatusSummary(it) }
                    Button(
                        shapes = ButtonDefaults.shapes(),
                        onClick = { owner?.let { request("support-status-submit", StatusView.SENDING, it) } },
                        enabled = visible && work == null,
                        modifier = Modifier.testTag("support-status-submit"),
                    ) { Text("Отправить статус") }
                }
            }
        }
    }
    if (owner != null) {
        OutlinedButton(shapes = ButtonDefaults.shapes(), onClick = { clear() }, modifier = Modifier.testTag("$prefix-cancel")) {
            Text(if (reconnect) "Закрыть предложения" else "Закрыть запрос статуса")
        }
    }
}

@Composable
private fun SupportStatusSummary(status: SupportStatusSnapshot) {
    val phase = when (status.phase) {
        "off" -> "выключен"
        "starting" -> "подключается"
        "online" -> "подключён"
        "recovering" -> "восстанавливается"
        "no_network" -> "сеть недоступна"
        "blocked" -> "заблокирован"
        else -> "неизвестно"
    }
    val engine = if (!status.engineKnown) "неизвестно" else if (status.engineActive) "работает" else "остановлен"
    val network = when (status.network) {
        "none" -> "отсутствует"
        "wifi" -> "Wi-Fi"
        "cellular" -> "мобильная сеть"
        else -> "неизвестно"
    }
    val policy = status.policyRevision.takeIf { it > 0 }?.toString() ?: "неизвестно"
    val build = status.build
    Text("Версия сборки: $build")
    Text("VPN: $phase", Modifier.testTag("support-status-phase"))
    Text("Версия политики: $policy")
    Text("Движок: $engine")
    Text("Тип сети: $network")
}

internal suspend fun supportStatusCall(context: Context, method: String, owner: DiagnosticWindowScreenOwner): JSONObject =
    withContext(Dispatchers.IO) {
        val cancel = method == "support-status-cancel" || method == "support-reconnect-cancel" || method == "support-archive-cancel"
        check(cancel || owner.foreground.get())
        val extras = Bundle().apply { putBinder("owner", owner.token) }
        fun call() = checkNotNull(context.contentResolver.call("content://io.syn443.control".toUri(), method, owner.id, extras))
        val opening = method == "support-status-start" || method == "support-reconnect-start" || method == "support-archive-start"
        val reply = if (opening) owner.startSend().use { read ->
            extras.putParcelable("foreground", read)
            call()
        } else call()
        check(reply.getBoolean("ok"))
        val json = checkNotNull(reply.getString("json"))
        require(json.toByteArray(Charsets.UTF_8).size <= 1024)
        // Android JSONObject alone silently accepts duplicate fields and trailing input.
        if (method.startsWith("support-archive-")) Canonical.parse(json)
        JSONObject(json)
    }
