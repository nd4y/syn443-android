package io.syn443.android.admin

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.input.InputMode
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalInputModeManager
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.LifecycleOwner
import kotlinx.coroutines.delay
import java.text.DateFormat
import java.util.Date

private val blockInsets = PaddingValues(horizontal = 8.dp, vertical = 10.dp)
private fun Modifier.blockAction(tag: String) = fillMaxWidth().heightIn(min = 48.dp).testTag("admin-block-$tag")

@Composable
private fun BlockTarget(device: String) {
    Text("ID устройства - $device", Modifier.fillMaxWidth().testTag("admin-block-device"),
        style = MaterialTheme.typography.bodyMedium.copy(textDirection = TextDirection.Ltr))
}

/** Keyed by the entire dated review, including the controller's single-use handle. */
@Composable
internal fun AdminBlockControls(view: AdminAccessView, enabled: Boolean, elapsedMs: () -> Long, block: (String) -> Unit) {
    val deadline = view.reviewUntilElapsedMs
    val now by rememberUpdatedState(elapsedMs)
    var expired by remember { mutableStateOf(false) }
    var editing by remember { mutableStateOf(false) }
    var submitted by remember { mutableStateOf(false) }
    fun fresh() = !expired && reviewIsFresh(view, now())

    LaunchedEffect(deadline) {
        val started = now()
        if (reviewIsFresh(view, started)) delay(deadline - started)
        expired = true
    }
    // elapsedRealtime includes sleep. A delayed wake-up must not extend a review.
    val lifecycle = (LocalContext.current as? LifecycleOwner)?.lifecycle
    DisposableEffect(lifecycle, deadline) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME && !fresh()) expired = true
        }
        lifecycle?.addObserver(observer)
        onDispose { lifecycle?.removeObserver(observer) }
    }
    when {
        submitted -> Text("Ожидаем ответ сервера.", Modifier.semantics { liveRegion = LiveRegionMode.Polite })
        !fresh() -> Text("Срок проверки истёк. Закройте результат и снова проверьте доступ.",
            Modifier.testTag("admin-block-expired").semantics { liveRegion = LiveRegionMode.Polite })
        !editing -> OutlinedButton(
            shapes = ButtonDefaults.shapes(), enabled = enabled,
            onClick = { if (enabled && !submitted) { if (fresh()) editing = true else expired = true } },
            colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error),
            modifier = Modifier.blockAction("start"), contentPadding = blockInsets,
        ) { Text("Заблокировать потерянное устройство", textAlign = TextAlign.Center) }
        else -> {
            // Never save the input in a Bundle or reuse it for another review.
            var input by remember { mutableStateOf("") }
            var invalid by remember { mutableStateOf(false) }
            val focus = LocalFocusManager.current
            val keyboard = LocalSoftwareKeyboardController.current
            val mode = LocalInputModeManager.current
            val cancelFocus = remember { FocusRequester() }
            val confirm = rememberDraftConfirmation(view) {
                val entered = input
                if (!fresh()) {
                    expired = true
                } else if (enabled && editing && !submitted && entered == view.device) {
                    submitted = true
                    input = ""
                    focus.clearFocus()
                    block(entered)
                }
            }
            Text("Отозвать регистрацию?", Modifier.semantics { heading() },
                style = MaterialTheme.typography.titleMediumEmphasized, color = MaterialTheme.colorScheme.error)
            Text("Это необратимо. Только это устройство потеряет доступ к SYN443. Его сеансы SYN443 завершатся.")
            Text("Проверьте отзыв пира NetBird отдельно. Остановка VPN и очистка кеша не гарантированы. " +
                "Доступ к внешним прокси отзовите у провайдера.", style = MaterialTheme.typography.bodyMedium)
            BlockTarget(view.device)
            Text("Повторите ID целиком с учётом регистра.", style = MaterialTheme.typography.bodyMedium)
            val mismatch = invalid || !view.device.startsWith(input)
            OutlinedTextField(
                value = input,
                onValueChange = { value ->
                    if (!fresh()) {
                        expired = true
                    } else if (enabled && editing && !submitted) {
                        invalid = value.isNotEmpty() && !AdminWire.id.matches(value)
                        input = if (invalid) "" else value
                    }
                },
                label = { Text("ID") }, enabled = enabled, isError = mismatch,
                textStyle = MaterialTheme.typography.bodyMedium.copy(textDirection = TextDirection.Ltr),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Ascii, autoCorrectEnabled = false,
                    imeAction = ImeAction.Done),
                keyboardActions = KeyboardActions(onDone = {
                    keyboard?.hide()
                    // In keyboard mode clearing focus alone can reselect the
                    // first field. Keep Enter away from the destructive action.
                    if (mode.inputMode == InputMode.Keyboard && enabled && editing && !submitted) {
                        cancelFocus.requestFocus()
                    } else focus.clearFocus()
                }),
                modifier = Modifier.fillMaxWidth().testTag("admin-block-confirm"),
            )
            if (mismatch) Text("ID не совпадает. Проверьте каждый символ.",
                Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.error)
            Button(
                shapes = ButtonDefaults.shapes(), enabled = enabled && input == view.device,
                onClick = { if (enabled && input == view.device) confirm() },
                colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error,
                    contentColor = MaterialTheme.colorScheme.onError),
                modifier = Modifier.blockAction("apply"), contentPadding = blockInsets,
            ) { Text("Отозвать регистрацию", textAlign = TextAlign.Center) }
            OutlinedButton(
                shapes = ButtonDefaults.shapes(), enabled = enabled,
                onClick = { if (enabled && !submitted) { input = ""; editing = false; focus.clearFocus() } },
                modifier = Modifier.blockAction("cancel").focusRequester(cancelFocus), contentPadding = blockInsets,
            ) { Text("Отмена", textAlign = TextAlign.Center) }
        }
    }
}

@Composable
internal fun AdminBlockDialog(notice: AdminBlockNotice, enabled: Boolean, verify: () -> Unit, clear: () -> Unit) {
    key(notice) {
        AdminAccessFrame(enabled, clear) { AdminBlockResult(notice, enabled, verify, clear) }
    }
}

/** A status read is the only follow-up, including after an indeterminate response or fresh login. */
@Composable
internal fun AdminBlockResult(notice: AdminBlockNotice, enabled: Boolean, verify: () -> Unit, clear: () -> Unit) {
    val confirmed = notice.recordedAtMs > 0L && notice.error.isEmpty()
    val details = if (confirmed) {
        val time = DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.MEDIUM).format(Date(notice.recordedAtMs))
        "Сервер подтвердил отзыв $time. Сеансы устройства в SYN443 завершены."
    } else when (notice.error) {
        "ACCESS_DENIED" -> "Проверьте доступ заново. Возможно, истёк срок проверки или недостаточно прав."
        "CONFLICT" -> "Состояние устройства изменилось. Проверьте доступ заново."
        "REAUTHENTICATE" -> "Войдите в Keycloak ещё раз с дополнительным подтверждением. Затем проверьте доступ."
        "REVIEW_EXPIRED" -> "Срок проверки истёк. Проверьте доступ заново."
        "INVALID_REPLY" -> "Не удалось проверить ответ сервера. Проверьте доступ заново."
        else -> "Нет подтверждения от сервера. Проверьте доступ заново."
    }
    val read = rememberDraftConfirmation(notice) { if (enabled) verify() }
    Surface(Modifier.fillMaxWidth(), shape = MaterialTheme.shapes.extraLarge,
        color = MaterialTheme.colorScheme.surfaceContainerHigh) {
        Column(Modifier.padding(horizontal = 12.dp, vertical = 16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text(if (confirmed) "Регистрация отозвана" else "Отзыв регистрации не подтверждён",
                Modifier.testTag("admin-block-notice").semantics { heading(); liveRegion = LiveRegionMode.Polite },
                style = MaterialTheme.typography.titleMediumEmphasized)
            BlockTarget(notice.device)
            Text(details, Modifier.testTag("admin-block-detail"))
            Text("Повторной отправки команды не будет. Проверка покажет статус регистрации и пира NetBird.",
                style = MaterialTheme.typography.bodyMedium)
            Text("Этот результат не подтверждает остановку VPN или очистку кеша. " +
                "SYN443 не отзывает доступ к внешним прокси.", style = MaterialTheme.typography.bodyMedium)
            FilledTonalButton(
                shapes = ButtonDefaults.shapes(), enabled = enabled, onClick = { if (enabled) read() },
                modifier = Modifier.blockAction("verify"), contentPadding = blockInsets,
            ) { Text("Проверить доступ", textAlign = TextAlign.Center) }
            OutlinedButton(
                shapes = ButtonDefaults.shapes(), enabled = enabled, onClick = { if (enabled) clear() },
                modifier = Modifier.blockAction("clear"), contentPadding = blockInsets,
            ) { Text("Закрыть", textAlign = TextAlign.Center) }
        }
    }
}
