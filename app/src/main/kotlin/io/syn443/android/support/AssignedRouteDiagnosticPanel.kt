package io.syn443.android.support

import android.content.Context
import android.os.Bundle
import android.os.SystemClock
import androidx.activity.compose.BackHandler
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
import io.syn443.android.vpn.AssignedRouteForegroundBridge
import io.syn443.identity.SupportRouteDiagnosticCheck
import io.syn443.identity.SupportRouteDiagnosticCheckOutcome
import io.syn443.identity.SupportRouteDiagnosticCode
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

internal enum class AssignedRouteUiPhase {
    IDLE, PENDING, CHECKING, NO_OFFER, OFFER, RUNNING, PREVIEW, SENDING, UNCERTAIN, STORED, UNAVAILABLE, DELIVERY_UNKNOWN;
    val working get() = this in setOf(PENDING, CHECKING, RUNNING, SENDING)
    val review get() = this == PREVIEW || this == UNCERTAIN
    val offered get() = this == OFFER || review
}

internal class AssignedRouteUiView(val phase: AssignedRouteUiPhase, val revision: Long = 0,
    val remainingMs: Long = 0, val outcome: String = "", val checks: Int = 0,
    val observations: List<SupportRouteDiagnosticCheck> = emptyList()) {
    override fun toString() = "AssignedRouteUiView([redacted])"
    companion object {
        fun decode(value: JSONObject): AssignedRouteUiView {
            fun number(name: String): Long {
                val raw = value.get(name)
                require(raw is Int || raw is Long)
                return (raw as Number).toLong()
            }
            require(number("schemaVersion") == 1L)
            val phase = AssignedRouteUiPhase.entries.single {
                it.name.lowercase(java.util.Locale.ROOT) == value.get("state")
            }
            require(phase !in setOf(AssignedRouteUiPhase.IDLE, AssignedRouteUiPhase.DELIVERY_UNKNOWN))
            val revision = number("revision").also { require(it in 0L..9_007_199_254_740_991L) }
            require(phase == AssignedRouteUiPhase.UNAVAILABLE || revision > 0L)
            val fields = setOf("schemaVersion", "state", "revision") +
                (if (phase.offered) setOf("remainingMs") else emptySet()) +
                (if (phase.review) setOf("outcome", "checks", "observations") else emptySet())
            require(value.keys().asSequence().toSet() == fields)
            val remaining = if (phase.offered) number("remainingMs").also { require(it in 1L..900_000L) } else 0L
            val outcome = if (phase.review) (value.get("outcome") as String).also {
                require(it in setOf("TRUE", "FALSE", "UNKNOWN"))
            } else ""
            val checks = if (phase.review) number("checks").also { require(it in 1L..4L) }.toInt() else 0
            val observations = if (phase.review) value.getJSONArray("observations").let { rows ->
                require(rows.length() == checks)
                (0 until rows.length()).map { index ->
                    val row = rows.getJSONObject(index)
                    require(row.keys().asSequence().toSet() == setOf("outcome", "code"))
                    val code = SupportRouteDiagnosticCode.valueOf((row.get("code") as String).uppercase(java.util.Locale.ROOT))
                    require(code.name.lowercase(java.util.Locale.ROOT) == row.get("code"))
                    SupportRouteDiagnosticCheck(SupportRouteDiagnosticCheckOutcome.valueOf(row.get("outcome") as String), code)
                }
            } else emptyList()
            require(!phase.review || outcome == "UNKNOWN" || observations.any { it.outcome.name == outcome })
            return AssignedRouteUiView(phase, revision, remaining, outcome, checks, observations)
        }
    }
}

/** Opening renders only. An explicit tap creates the foreground pipe/operation. */
@Composable
internal fun AssignedRouteDiagnosticPanel(lifecycle: Lifecycle,
    invoke: suspend (String, DiagnosticWindowScreenOwner, Long) -> JSONObject) {
    val scope = rememberCoroutineScope()
    val rpc by rememberUpdatedState(invoke)
    var visible by remember(lifecycle) { mutableStateOf(lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)) }
    var owner by remember { mutableStateOf<DiagnosticWindowScreenOwner?>(null) }
    var work by remember { mutableStateOf<Job?>(null) }
    var view by remember { mutableStateOf(AssignedRouteUiView(AssignedRouteUiPhase.IDLE)) }
    var deadline by remember { mutableLongStateOf(0L) }
    var left by remember { mutableLongStateOf(0L) }

    fun clear(next: AssignedRouteUiPhase = AssignedRouteUiPhase.IDLE) {
        val previous = owner
        owner = null; previous?.leaveForeground()
        work?.cancel(); work = null; deadline = 0L; left = 0L
        view = AssignedRouteUiView(next)
        if (previous != null) scope.launch { runCatching { rpc(AssignedRouteForegroundBridge.CLOSE, previous, 0) } }
    }
    fun accept(next: AssignedRouteUiView, sentAt: Long) {
        require(next.revision >= view.revision)
        val now = SystemClock.elapsedRealtime()
        if (next.offered()) {
            val cutoff = Math.addExact(sentAt, next.remainingMs)
            deadline = if (deadline == 0L) cutoff else minOf(deadline, cutoff)
            require(now < deadline)
            left = deadline - now
        } else if (deadline > 0) require(now < deadline)
        view = next
    }
    fun request(method: String, stage: AssignedRouteUiPhase, selected: DiagnosticWindowScreenOwner) {
        if (!visible || !selected.foreground.get() || owner !== selected || work != null) return
        val revision = view.revision
        view = AssignedRouteUiView(stage, revision)
        val task = scope.launch(start = CoroutineStart.LAZY) {
            try {
                var sentAt = SystemClock.elapsedRealtime()
                var next = AssignedRouteUiView.decode(rpc(method, selected, revision))
                var attempts = 0
                while (next.phase.working && attempts++ < 90 && visible && owner === selected) {
                    delay(500); sentAt = SystemClock.elapsedRealtime()
                    next = AssignedRouteUiView.decode(rpc(AssignedRouteForegroundBridge.STATE, selected, next.revision))
                }
                if (owner !== selected || !visible || !selected.foreground.get()) return@launch
                val allowed = when (stage) {
                    AssignedRouteUiPhase.CHECKING -> setOf(AssignedRouteUiPhase.OFFER, AssignedRouteUiPhase.NO_OFFER)
                    AssignedRouteUiPhase.RUNNING -> setOf(AssignedRouteUiPhase.PREVIEW)
                    AssignedRouteUiPhase.SENDING -> setOf(AssignedRouteUiPhase.STORED, AssignedRouteUiPhase.UNCERTAIN)
                    else -> emptySet()
                }
                require(next.phase in allowed)
                accept(next, sentAt); work = null
                if (next.phase == AssignedRouteUiPhase.STORED || next.phase == AssignedRouteUiPhase.NO_OFFER) clear(next.phase)
            } catch (cancelled: CancellationException) { throw cancelled }
            catch (_: Exception) {
                if (owner === selected) clear(if (stage == AssignedRouteUiPhase.SENDING)
                    AssignedRouteUiPhase.DELIVERY_UNKNOWN else AssignedRouteUiPhase.UNAVAILABLE)
            }
        }
        work = task; task.start()
    }

    BackHandler(owner != null) { clear() }
    DisposableEffect(lifecycle) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) visible = true
            if (event == Lifecycle.Event.ON_PAUSE || event == Lifecycle.Event.ON_STOP) { visible = false; clear() }
        }
        lifecycle.addObserver(observer)
        onDispose { owner?.leaveForeground(); work?.cancel(); lifecycle.removeObserver(observer) }
    }
    LaunchedEffect(owner, deadline) {
        if (owner != null && deadline > 0) {
            val cutoff = deadline
            while (owner != null && SystemClock.elapsedRealtime() < cutoff) {
                left = cutoff - SystemClock.elapsedRealtime()
                delay(minOf(500L, maxOf(1L, left)))
            }
            if (owner != null && deadline == cutoff) clear(if (view.phase == AssignedRouteUiPhase.SENDING)
                AssignedRouteUiPhase.DELIVERY_UNKNOWN else AssignedRouteUiPhase.UNAVAILABLE)
        }
    }
    LaunchedEffect(owner) {
        val selected = owner ?: return@LaunchedEffect
        while (owner === selected && visible) {
            delay(500)
            if (work == null && view.phase.offered) {
                val revision = view.revision
                try {
                    val sentAt = SystemClock.elapsedRealtime()
                    val next = AssignedRouteUiView.decode(rpc(AssignedRouteForegroundBridge.STATE, selected, revision))
                    if (owner === selected && visible && work == null && view.revision == revision) {
                        require(next.phase == view.phase)
                        accept(next, sentAt)
                    }
                } catch (cancelled: CancellationException) { throw cancelled }
                catch (_: Exception) { if (owner === selected && work == null) clear(AssignedRouteUiPhase.UNAVAILABLE) }
            }
        }
    }

    Text("Назначенная проверка", style = MaterialTheme.typography.titleMedium)
    when (view.phase) {
        AssignedRouteUiPhase.IDLE, AssignedRouteUiPhase.NO_OFFER, AssignedRouteUiPhase.UNAVAILABLE,
        AssignedRouteUiPhase.STORED, AssignedRouteUiPhase.DELIVERY_UNKNOWN -> {
            when (view.phase) {
                AssignedRouteUiPhase.NO_OFFER -> Text("Запросов проверки нет.", Modifier.testTag("assigned-route-none"))
                AssignedRouteUiPhase.UNAVAILABLE -> Text("Проверка недоступна.", Modifier.testTag("assigned-route-unavailable"))
                AssignedRouteUiPhase.STORED -> Text("Доставка результата подтверждена.", Modifier.testTag("assigned-route-stored"))
                AssignedRouteUiPhase.DELIVERY_UNKNOWN -> Text("Доставка результата не подтверждена.", Modifier.testTag("assigned-route-unknown"))
                else -> Unit
            }
            OutlinedButton(onClick = {
                if (visible && owner == null && work == null) {
                    val selected = DiagnosticWindowScreenOwner(); owner = selected
                    request(AssignedRouteForegroundBridge.CHECK, AssignedRouteUiPhase.CHECKING, selected)
                }
            }, enabled = visible && work == null, modifier = Modifier.testTag("assigned-route-check")) { Text("Проверить запросы") }
        }
        AssignedRouteUiPhase.OFFER -> {
            Text("Администратор запросил проверку назначенного маршрута. Будут проверены ресурсы из текущей политики.")
            Text("Результат можно просмотреть перед отдельной отправкой.")
            Button(onClick = { owner?.let { request(AssignedRouteForegroundBridge.RUN, AssignedRouteUiPhase.RUNNING, it) } },
                enabled = visible && work == null && left > 0, modifier = Modifier.testTag("assigned-route-run")) { Text("Выполнить проверку") }
        }
        AssignedRouteUiPhase.PREVIEW, AssignedRouteUiPhase.UNCERTAIN -> {
            Text(when (view.outcome) { "TRUE" -> "Назначенные проверки пройдены."; "FALSE" -> "Есть неуспешные проверки."; else -> "Результат не определён." },
                Modifier.testTag("assigned-route-result"))
            Text("Проверок в результате: ${view.checks}.")
            view.observations.forEachIndexed { index, observation ->
                Text("${index + 1}. ${assignedObservationText(observation)}", Modifier.testTag("assigned-route-observation-${index + 1}"))
            }
            Text("Получатель: контрольная панель SYN443. Отправляется итог проверки и результаты по порядковым номерам.")
            if (view.phase == AssignedRouteUiPhase.UNCERTAIN) Text("Доставка не подтверждена. Можно повторно отправить тот же результат.",
                Modifier.testTag("assigned-route-uncertain"))
            Button(onClick = { owner?.let { request(AssignedRouteForegroundBridge.SEND, AssignedRouteUiPhase.SENDING, it) } },
                enabled = visible && work == null && left > 0, modifier = Modifier.testTag("assigned-route-send")) {
                Text(if (view.phase == AssignedRouteUiPhase.UNCERTAIN) "Повторить отправку" else "Отправить результат")
            }
        }
        else -> Text(when (view.phase) { AssignedRouteUiPhase.RUNNING -> "Выполняется проверка…";
            AssignedRouteUiPhase.SENDING -> "Отправляется результат…"; else -> "Проверяются запросы…" }, Modifier.testTag("assigned-route-working"))
    }
    if (view.phase.offered && left > 0) Text("До окончания запроса: ${(left + 999) / 1000} сек.", Modifier.testTag("assigned-route-deadline"))
    if (owner != null) OutlinedButton(onClick = { clear() }, modifier = Modifier.testTag("assigned-route-close")) { Text("Закрыть проверку") }
}

private fun AssignedRouteUiView.offered() = phase.offered

private fun assignedObservationText(value: SupportRouteDiagnosticCheck): String {
    val outcome = when (value.outcome) {
        SupportRouteDiagnosticCheckOutcome.TRUE -> "Успешно"
        SupportRouteDiagnosticCheckOutcome.FALSE -> "Ошибка"
        SupportRouteDiagnosticCheckOutcome.UNKNOWN -> "Неизвестно"
        SupportRouteDiagnosticCheckOutcome.SKIPPED -> "Пропущена"
    }
    val reason = when (value.code) {
        SupportRouteDiagnosticCode.OK -> "проверка пройдена"
        SupportRouteDiagnosticCode.DIAL_FAILED -> "соединение не установлено"
        SupportRouteDiagnosticCode.CHECK_TIMEOUT -> "время проверки истекло"
        SupportRouteDiagnosticCode.TLS_FAILED -> "ошибка защищённого соединения"
        SupportRouteDiagnosticCode.SSH_BANNER_MISMATCH -> "ответ SSH не совпал"
        SupportRouteDiagnosticCode.REQUEST_FAILED -> "ошибка запроса"
        SupportRouteDiagnosticCode.RESPONSE_FAILED -> "ошибка ответа"
        SupportRouteDiagnosticCode.HTTP_RESPONSE_MISMATCH -> "ответ HTTP не совпал"
        SupportRouteDiagnosticCode.EXIT_EVIDENCE_INVALID -> "выход не подтверждён"
        SupportRouteDiagnosticCode.EXIT_IP_MISMATCH -> "адрес выхода не совпал"
        SupportRouteDiagnosticCode.EXIT_COUNTRY_MISMATCH -> "страна выхода не совпала"
        SupportRouteDiagnosticCode.PROBE_UNAVAILABLE -> "проверка недоступна"
        SupportRouteDiagnosticCode.CANCELLED -> "проверка остановлена"
        SupportRouteDiagnosticCode.UNSUPPORTED -> "проверка не поддерживается"
        SupportRouteDiagnosticCode.OUTBOUND_UNAVAILABLE -> "маршрут недоступен"
        SupportRouteDiagnosticCode.NOT_CHECKED -> "проверка не выполнялась"
    }
    return "$outcome - $reason."
}

internal suspend fun assignedRouteDiagnosticCall(context: Context, method: String, owner: DiagnosticWindowScreenOwner,
    revision: Long): JSONObject = withContext(Dispatchers.IO) {
    check(method == AssignedRouteForegroundBridge.CLOSE || owner.foreground.get())
    val extras = Bundle().apply { putBinder("owner", owner.token); putLong("revision", revision) }
    fun call() = checkNotNull(context.contentResolver.call("content://io.syn443.control".toUri(), method, owner.id, extras))
    val result = if (method == AssignedRouteForegroundBridge.CHECK) owner.startSend().use { read ->
        extras.putParcelable("foreground", read); call()
    } else call()
    check(result.getBoolean("ok"))
    val raw = checkNotNull(result.getString("json"))
    require(raw.toByteArray(Charsets.UTF_8).size <= 1024)
    JSONObject(raw)
}
