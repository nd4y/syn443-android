package io.syn443.android.support

import android.content.Context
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

private enum class WindowState { IDLE, PENDING, UNAVAILABLE, OFFER, ACCEPTED }

private class WindowReview(
    val state: WindowState,
    val remainingMs: Long = 0,
    val recipient: String = "",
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
            return WindowReview(state, milliseconds, recipient)
        }
    }
}

/** The extra review is independent of routine telemetry and local archive export. */
@Composable
internal fun DiagnosticWindowPanel(lifecycle: Lifecycle, invoke: suspend (String, String) -> JSONObject) {
    val scope = rememberCoroutineScope()
    val rpc by rememberUpdatedState(invoke)
    var visible by remember(lifecycle) { mutableStateOf(lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)) }
    var id by remember { mutableStateOf("") }
    var review by remember { mutableStateOf(WindowReview(WindowState.IDLE)) }
    var accepting by remember { mutableStateOf(false) }
    var requestJob by remember { mutableStateOf<Job?>(null) }

    fun clear(next: WindowState = WindowState.IDLE) {
        requestJob?.cancel()
        requestJob = null
        id = ""
        accepting = false
        review = WindowReview(next)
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
        onDispose { lifecycle.removeObserver(observer) }
    }

    LaunchedEffect(id, visible) {
        val owned = id
        if (!visible || owned.isEmpty()) return@LaunchedEffect
        val ownedJob = currentCoroutineContext()[Job]
        requestJob = ownedJob
        try {
            var value = WindowReview.decode(rpc("diagnostic-window-start", owned))
            var polls = 0
            while (value.state == WindowState.PENDING && polls++ < 90) {
                delay(500)
                value = WindowReview.decode(rpc("diagnostic-window-status", owned))
            }
            if (id != owned || !visible) return@LaunchedEffect
            if (value.state != WindowState.OFFER) {
                clear(WindowState.UNAVAILABLE)
                return@LaunchedEffect
            }
            review = value
            delay(value.remainingMs)
            if (id == owned) clear(WindowState.UNAVAILABLE)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            if (id == owned) clear(WindowState.UNAVAILABLE)
        } finally {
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
                    if (visible && id.isEmpty()) {
                        review = WindowReview(WindowState.PENDING)
                        id = UUID.randomUUID().toString().replace("-", "")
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
            Text("Данные по этому разрешению пока не собираются и не отправляются.")
            if (review.state == WindowState.ACCEPTED) {
                Text("Согласие действует, пока этот экран открыт и срок не истёк.", Modifier.testTag("diagnostic-window-accepted"))
            } else {
                Button(
                    onClick = {
                        if (accepting || !visible || review.state != WindowState.OFFER) return@Button
                        val owned = id
                        accepting = true
                        scope.launch {
                            try {
                                val result = WindowReview.decode(rpc("diagnostic-window-accept", owned))
                                if (id == owned && visible) {
                                    if (result.state == WindowState.ACCEPTED) review = result
                                    else clear(WindowState.UNAVAILABLE)
                                }
                            } catch (cancelled: CancellationException) {
                                throw cancelled
                            } catch (_: Exception) {
                                if (id == owned) clear(WindowState.UNAVAILABLE)
                            } finally {
                                if (id == owned) accepting = false
                            }
                        }
                    },
                    enabled = !accepting && visible,
                    modifier = Modifier.testTag("diagnostic-window-accept"),
                ) { Text("Подтвердить согласие") }
            }
        }
    }
    if (id.isNotEmpty()) {
        OutlinedButton(onClick = { clear() }, modifier = Modifier.testTag("diagnostic-window-revoke")) {
            Text(if (review.state == WindowState.ACCEPTED) "Отозвать согласие" else "Закрыть запрос")
        }
    }
}

internal suspend fun diagnosticWindowCall(context: Context, method: String, id: String): JSONObject =
    withContext(Dispatchers.IO) {
        val reply = checkNotNull(context.contentResolver.call("content://io.syn443.control".toUri(), method, id, null))
        check(reply.getBoolean("ok"))
        val view = checkNotNull(reply.getString("json"))
        require(view.toByteArray(Charsets.UTF_8).size <= 1024)
        JSONObject(view)
    }
