package io.syn443.android.support

import android.os.SystemClock
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.core.net.toUri
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.LifecycleOwner
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject

private enum class OperatorAction(val wire: String, val label: String) {
    INSPECT("inspect", "Проверить доступ"),
    GRANT("grant", "Разрешить на 15 минут"),
    REVOKE("revoke", "Отозвать доступ"),
}

// Each rendered action belongs to one receipt, even when two labels coincide.
private class OperatorFrame(
    val action: OperatorAction = OperatorAction.INSPECT,
    val busy: Boolean = true,
    val deadline: Long = 0L,
    val failed: Boolean = false,
)

private class OperatorVisit {
    @Volatile var current: Any? = null
    var work: Job? = null
    fun retire() {
        current = null
        work?.cancel()
        work = null
    }
}

// An already dispatched Binder call may outlive its screen. The next screen
// must inspect after that transaction, even if the old coroutine was cancelled.
private val operatorTransactions = Mutex()

@Composable
internal fun OperatorReadButton(label: String, enabled: Boolean, submit: () -> Unit) {
    OutlinedButton(shapes = ButtonDefaults.shapes(), enabled = enabled, onClick = submit) { Text(label) }
}

@Composable
internal fun LocalOperatorReadControls(
    operatorRead: (suspend (String) -> Long)? = null,
    button: @Composable (String, Boolean, () -> Unit) -> Unit = { label, enabled, submit ->
        OperatorReadButton(label, enabled, submit)
    },
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val lifecycle = (context as? LifecycleOwner)?.lifecycle
    val visit = remember(context, lifecycle) { OperatorVisit() }
    val read by rememberUpdatedState(operatorRead)
    var frame by remember(visit) { mutableStateOf(OperatorFrame()) }
    fun resumed() = lifecycle == null || lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)
    fun refresh(action: OperatorAction) {
        val ticket = visit.current ?: return
        if (!scope.isActive || !resumed()) return
        val pending = OperatorFrame(action)
        frame = pending
        val invoke = read
        visit.work = scope.launch {
            val receipt = try {
                withContext(Dispatchers.IO) {
                    operatorTransactions.withLock {
                        currentCoroutineContext().ensureActive()
                        if (visit.current !== ticket) throw CancellationException()
                        val started = SystemClock.elapsedRealtime()
                        val remaining = if (invoke != null) invoke(action.wire) else {
                            val reply = checkNotNull(context.contentResolver.call("content://io.syn443.control".toUri(),
                                "operator-read-access", action.wire, null))
                            check(reply.getBoolean("ok"))
                            JSONObject(checkNotNull(reply.getString("json"))).getLong("remainingMs")
                        }
                        require(remaining in 0..900_000L)
                        if (remaining > 0) OperatorFrame(OperatorAction.REVOKE, busy = false, deadline = started + remaining)
                        else OperatorFrame(OperatorAction.GRANT, busy = false)
                    }
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                OperatorFrame(busy = false, failed = true)
            }
            if (visit.current === ticket && frame === pending && resumed()) frame = receipt
        }
    }
    DisposableEffect(visit) {
        fun enter() {
            visit.retire()
            visit.current = Any()
            refresh(OperatorAction.INSPECT)
        }
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_RESUME -> enter()
                Lifecycle.Event.ON_PAUSE, Lifecycle.Event.ON_STOP, Lifecycle.Event.ON_DESTROY -> {
                    visit.retire()
                    frame = OperatorFrame()
                }
                else -> Unit
            }
        }
        if (lifecycle == null) enter() else lifecycle.addObserver(observer)
        onDispose {
            lifecycle?.removeObserver(observer)
            visit.retire()
        }
    }
    val shown = frame
    LaunchedEffect(shown) {
        if (shown.deadline > 0) {
            delay((shown.deadline - SystemClock.elapsedRealtime()).coerceAtLeast(0))
            if (frame === shown) refresh(OperatorAction.INSPECT)
        }
    }
    Text("Чтение через ADB")
    Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
        Text("Компьютер с разрешённой отладкой сможет прочитать состояние входа, VPN и каждого маршрута, способ подключения NetBird и очищенные технические события.")
        if (shown.deadline > 0) Text("Доступ разрешён на ограниченное время.")
        if (shown.failed) Text("Не удалось проверить доступ.")
    }
    // Keep the action in a fixed position in the composition. Retire the
    // clickable node when its purpose changes, including during a press.
    key(shown.action) {
        button(shown.action.label, !shown.busy) {
            if (!shown.busy && frame === shown) refresh(shown.action)
        }
    }
}
