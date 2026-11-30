package io.syn443.android.support

import android.content.Context
import android.os.Binder
import android.os.Bundle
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
import io.syn443.android.observability.DiagnosticWindowCounters
import io.syn443.identity.Identity
import io.syn443.policy.VerifiedDiagnosticWindow
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean

private enum class WindowState { IDLE, PENDING, UNAVAILABLE, OFFER, ACCEPTED }

internal class DiagnosticWindowScreenOwner {
    val id = UUID.randomUUID().toString().replace("-", "")
    val token = Binder()
    val foreground = AtomicBoolean(true)
}

private class WindowReview(
    val state: WindowState,
    val remainingMs: Long = 0,
    val recipient: String = "",
    val counters: DiagnosticWindowCounters.Snapshot? = null,
) {
    companion object {
        fun decode(value: JSONObject): WindowReview {
            val state = when (value.opt("state")) {
                "pending" -> WindowState.PENDING
                "unavailable" -> WindowState.UNAVAILABLE
                "offer" -> WindowState.OFFER
                "accepted" -> WindowState.ACCEPTED
                else -> error("invalid_window_view")
            }
            if (state == WindowState.PENDING || state == WindowState.UNAVAILABLE) return WindowReview(state)
            val remaining = value.get("remainingMs")
            require(remaining is Int || remaining is Long)
            val milliseconds = (remaining as Number).toLong()
            require(milliseconds in 1..VerifiedDiagnosticWindow.MAX_MILLIS)
            val recipient = value.get("recipient") as String
            require(recipient.length <= 512 && Identity.https(recipient).path.isEmpty())
            val counters = if (state == WindowState.ACCEPTED) {
                DiagnosticWindowCounters.Snapshot.decode(value.getJSONObject("counters"))
            } else null
            return WindowReview(state, milliseconds, recipient, counters)
        }
    }
}

/** The extra review is independent of routine telemetry and local archive export. */
@Composable
internal fun DiagnosticWindowPanel(lifecycle: Lifecycle, invoke: suspend (String, DiagnosticWindowScreenOwner) -> JSONObject) {
    val scope = rememberCoroutineScope()
    val rpc by rememberUpdatedState(invoke)
    var visible by remember(lifecycle) { mutableStateOf(lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)) }
    var owner by remember { mutableStateOf<DiagnosticWindowScreenOwner?>(null) }
    var review by remember { mutableStateOf(WindowReview(WindowState.IDLE)) }
    var updating by remember { mutableStateOf(false) }
    var requestJob by remember { mutableStateOf<Job?>(null) }

    fun clear(next: WindowState = WindowState.IDLE) {
        owner?.foreground?.set(false)
        requestJob?.cancel()
        requestJob = null
        owner = null
        updating = false
        review = WindowReview(next)
    }

    fun updateAccepted(method: String) {
        if (updating || !visible) return
        val owned = owner ?: return
        updating = true
        scope.launch {
            try {
                val result = WindowReview.decode(rpc(method, owned))
                if (owner === owned && visible) {
                    if (result.state == WindowState.ACCEPTED) review = result
                    else clear(WindowState.UNAVAILABLE)
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                if (owner === owned) clear(WindowState.UNAVAILABLE)
            } finally {
                if (owner === owned) updating = false
            }
        }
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
            owner?.foreground?.set(false)
            lifecycle.removeObserver(observer)
        }
    }

    LaunchedEffect(owner, visible) {
        val owned = owner ?: return@LaunchedEffect
        if (!visible) return@LaunchedEffect
        val ownedJob = currentCoroutineContext()[Job]
        requestJob = ownedJob
        try {
            var value = WindowReview.decode(rpc("diagnostic-window-start", owned))
            var polls = 0
            while (value.state == WindowState.PENDING && polls++ < 90) {
                delay(500)
                value = WindowReview.decode(rpc("diagnostic-window-status", owned))
            }
            if (owner !== owned || !visible) return@LaunchedEffect
            if (value.state != WindowState.OFFER) {
                clear(WindowState.UNAVAILABLE)
                return@LaunchedEffect
            }
            review = value
            delay(value.remainingMs)
            if (owner === owned) clear(WindowState.UNAVAILABLE)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            if (owner === owned) clear(WindowState.UNAVAILABLE)
        } finally {
            owned.foreground.set(false)
            if (requestJob === ownedJob) requestJob = null
            withContext(NonCancellable) { runCatching { rpc("diagnostic-window-revoke", owned) } }
        }
    }

    Text("Запрос диагностики", style = MaterialTheme.typography.titleMedium)
    when (review.state) {
        WindowState.IDLE, WindowState.UNAVAILABLE -> {
            if (review.state == WindowState.UNAVAILABLE) Text("Подписанный запрос недоступен.")
            OutlinedButton(
                onClick = {
                    if (visible && owner == null) {
                        review = WindowReview(WindowState.PENDING)
                        owner = DiagnosticWindowScreenOwner()
                    }
                },
                enabled = visible,
                modifier = Modifier.testTag("diagnostic-window-start"),
            ) { Text("Проверить запрос") }
        }
        WindowState.PENDING -> Text("Проверяется подписанный запрос…")
        WindowState.OFFER, WindowState.ACCEPTED -> {
            Text("Категория: технические счётчики")
            Text("Получатель: ${review.recipient}", Modifier.testTag("diagnostic-window-recipient"))
            Text("Срок: до ${(review.remainingMs + 999) / 1000} сек.")
            Text("Учитывается до ${DiagnosticWindowCounters.MAX_EVENTS} событий. Счётчики остаются на этом устройстве.")
            if (review.state == WindowState.ACCEPTED) {
                Text("Согласие действует, пока этот экран открыт и срок не истёк.", Modifier.testTag("diagnostic-window-accepted"))
                review.counters?.let { DiagnosticWindowCounterSummary(it) }
                OutlinedButton(
                    onClick = { if (review.state == WindowState.ACCEPTED) updateAccepted("diagnostic-window-status") },
                    enabled = !updating && visible,
                    modifier = Modifier.testTag("diagnostic-window-counter-refresh"),
                ) { Text("Обновить счётчики") }
            } else {
                Button(
                    onClick = { if (review.state == WindowState.OFFER) updateAccepted("diagnostic-window-accept") },
                    enabled = !updating && visible,
                    modifier = Modifier.testTag("diagnostic-window-accept"),
                ) { Text("Подтвердить согласие") }
            }
        }
    }
    if (owner != null) {
        OutlinedButton(onClick = { clear() }, modifier = Modifier.testTag("diagnostic-window-revoke")) {
            Text(if (review.state == WindowState.ACCEPTED) "Отозвать согласие" else "Закрыть запрос")
        }
    }
}

internal suspend fun diagnosticWindowCall(context: Context, method: String, owner: DiagnosticWindowScreenOwner): JSONObject =
    withContext(Dispatchers.IO) {
        check(method == "diagnostic-window-revoke" || owner.foreground.get())
        val extras = Bundle().apply { putBinder("owner", owner.token) }
        val reply = checkNotNull(context.contentResolver.call("content://io.syn443.control".toUri(), method, owner.id, extras))
        check(reply.getBoolean("ok"))
        val view = checkNotNull(reply.getString("json"))
        require(view.toByteArray(Charsets.UTF_8).size <= 1024)
        JSONObject(view)
    }
