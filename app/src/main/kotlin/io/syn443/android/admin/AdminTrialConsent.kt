package io.syn443.android.admin

import android.view.View
import android.view.ViewTreeObserver
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.findViewTreeLifecycleOwner
import kotlinx.coroutines.delay

/** Lives outside the lazy list. Neither a scroll nor a second tap can renew a prompt. */
internal class AdminTrialConsent(
    private val offer: AdminTrialOffer,
    val review: AdminEditorModel,
    private val receivedAt: Long,
    private val loseVisit: () -> Unit = {},
) {
    private class Prompt(val openedAt: Long)
    private val consentUntil = minOf(offer.untilElapsedMs, review.reviewDeadlineElapsed)
    private var prompt by mutableStateOf<Prompt?>(null)
    private var retired by mutableStateOf(false)
    val asking get() = prompt != null

    private fun retire() {
        retired = true
        prompt = null
    }

    @Composable
    fun action(
        elapsed: () -> Long,
        publishing: () -> Boolean,
        allowed: (Long) -> Boolean,
        consumeReview: () -> Unit,
    ): (() -> Unit)? {
        val host = LocalView.current
        val lifecycle = host.findViewTreeLifecycleOwner()?.lifecycle ?: return null
        val clock by rememberUpdatedState(elapsed)
        val current by rememberUpdatedState(allowed)
        val publication by rememberUpdatedState(publishing)
        fun fresh(now: Long) = !retired && receivedAt >= 0 && now in receivedAt until consentUntil &&
            offer.restoreUntilElapsedMs > offer.untilElapsedMs && current(now)
        fun foreground() = host.isAttachedToWindow && lifecycle.currentState == Lifecycle.State.RESUMED
        DisposableEffect(host, lifecycle) {
            val observer = LifecycleEventObserver { _, event ->
                if (event == Lifecycle.Event.ON_PAUSE || event == Lifecycle.Event.ON_STOP ||
                    event == Lifecycle.Event.ON_DESTROY) retire()
            }
            lifecycle.addObserver(observer)
            onDispose {
                lifecycle.removeObserver(observer)
                retire()
            }
        }
        // An app dialog takes focus from the activity. Once open, observe that
        // dialog's own Android window instead, including loss between frames.
        WatchTrialFocus(host) {
            if (!retired && !asking && !publication()) {
                retire()
                loseVisit()
            }
        }
        val now = clock()
        if (!fresh(now)) {
            SideEffect { retire() }
            return null
        }
        LaunchedEffect(Unit) {
            val start = clock()
            if (fresh(start)) delay(consentUntil - start)
            retire()
        }
        val captured = prompt
        if (captured != null) {
            fun dismiss() { if (prompt === captured) prompt = null }
            key(captured) {
                AlertDialog(
                    onDismissRequest = ::dismiss, modifier = Modifier.testTag("editor-trial-dialog"),
                    title = { Text("Проба VPN") },
                    text = { Explanation(captured) { clock() } },
                    confirmButton = {
                        val dialog = LocalView.current
                        val focused = LocalWindowInfo.current.isWindowFocused
                        WatchTrialFocus(dialog) {
                            if (prompt === captured) {
                                retire()
                                loseVisit()
                            }
                        }
                        val accept = rememberDraftConfirmation(captured) {
                            if (prompt === captured) {
                                val at = clock()
                                val valid = at >= captured.openedAt && fresh(at) && !publication() && foreground() &&
                                    focused && dialog.isAttachedToWindow && dialog.hasWindowFocus()
                                retire()
                                if (valid) {
                                    consumeReview()
                                    offer.confirm()
                                }
                            }
                        }
                        Button(shapes = ButtonDefaults.shapes(), onClick = accept,
                            enabled = focused && !publication() && now >= captured.openedAt,
                            modifier = Modifier.testTag("editor-trial-confirm")) { Text("Начать пробу") }
                    },
                    dismissButton = {
                        TextButton(shapes = ButtonDefaults.shapes(), onClick = ::dismiss,
                            modifier = Modifier.testTag("editor-trial-cancel")) { Text("Отмена") }
                    },
                )
            }
            return null
        }
        if (publication() || !LocalWindowInfo.current.isWindowFocused || !foreground()) return null
        return rememberDraftConfirmation(this) {
            val at = clock()
            if (!asking && !publication() && foreground() && host.hasWindowFocus() && fresh(at)) {
                prompt = Prompt(at)
            } else retire()
        }
    }

    @Composable
    private fun Explanation(captured: Prompt, clockForDialog: () -> Long) {
        var now by remember(captured) { mutableLongStateOf(captured.openedAt) }
        LaunchedEffect(captured) {
            while (prompt === captured) {
                val at = clockForDialog()
                if (at < now || at >= consentUntil) {
                    retire()
                    break
                }
                now = at
                delay(minOf(1_000L, consentUntil - at))
            }
        }
        fun seconds(until: Long) = (until - now - 1) / 1_000 + 1
        Column(Modifier.heightIn(max = 320.dp).verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Вы разрешаете временно сменить маршрут VPN на этом устройстве. Изменения не публикуются.")
            Text("При переключении связь ненадолго прервётся. Доступ к сети и панели может пропасть.")
            Text("До конца пробы осталось не более ${seconds(offer.untilElapsedMs)} с. " +
                "Проба может не начаться или завершиться раньше.", Modifier.testTag("editor-trial-time"))
            Text("Приложение автоматически попытается вернуть прежний маршрут. " +
                "До предельного срока возврата осталось ${seconds(offer.restoreUntilElapsedMs)} с. " +
                "Если вернуть маршрут не удастся, VPN может остаться выключенным.",
                Modifier.testTag("editor-trial-recovery"))
        }
    }
}

@Composable
internal fun WatchTrialFocus(view: View, lost: () -> Unit) {
    val onLoss by rememberUpdatedState(lost)
    DisposableEffect(view) {
        val observer = view.viewTreeObserver
        val listener = ViewTreeObserver.OnWindowFocusChangeListener { focused -> if (!focused) onLoss() }
        observer.addOnWindowFocusChangeListener(listener)
        onDispose {
            if (observer.isAlive) observer.removeOnWindowFocusChangeListener(listener)
            else view.viewTreeObserver.removeOnWindowFocusChangeListener(listener)
        }
    }
}
