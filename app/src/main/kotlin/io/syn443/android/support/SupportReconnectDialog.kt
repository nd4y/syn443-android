package io.syn443.android.support

import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import kotlinx.coroutines.delay

/** No remote text, VPN callback, RPC, automatic submission or background work. */
@Composable
internal fun SupportReconnectDialog(interaction: SupportReconnectInteraction, lifecycle: Lifecycle,
                                    onDisposition: (SupportReconnectResponse) -> Unit) {
    var remaining by remember(interaction, lifecycle) { mutableLongStateOf(interaction.remainingMs()) }
    var visible by remember(interaction, lifecycle) {
        mutableStateOf(lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED) && remaining > 0)
    }
    val deliver by rememberUpdatedState(onDisposition)

    fun cancel() {
        interaction.cancel()
        remaining = 0
        visible = false
    }

    fun choose(disposition: SupportReconnectDisposition) {
        if (!visible || !lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)) {
            cancel()
            return
        }
        val response = interaction.choose(disposition)
        visible = false
        remaining = 0
        if (response != null) deliver(response)
    }

    DisposableEffect(interaction, lifecycle) {
        if (!lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)) cancel()
        val observer = LifecycleEventObserver { _, event ->
            if (event in setOf(Lifecycle.Event.ON_PAUSE, Lifecycle.Event.ON_STOP, Lifecycle.Event.ON_DESTROY)) cancel()
        }
        lifecycle.addObserver(observer)
        onDispose {
            lifecycle.removeObserver(observer)
            interaction.cancel()
        }
    }
    LaunchedEffect(interaction, lifecycle) {
        while (visible) {
            remaining = interaction.remainingMs()
            if (remaining <= 0) cancel() else delay(250)
        }
    }
    if (visible && remaining > 0) {
        SupportReconnectDialogContent(remaining, ::cancel, ::choose)
    }
}

@Composable
internal fun SupportReconnectDialogContent(remaining: Long, cancel: () -> Unit,
                                           choose: (SupportReconnectDisposition) -> Unit) {
    AlertDialog(
        onDismissRequest = cancel,
        modifier = Modifier.testTag("support-reconnect-dialog"),
        title = { Text("Предложение поддержки") },
        text = {
            Text("Администратор предлагает вручную переподключить VPN. " +
                "Используйте обычную кнопку VPN в приложении.\n\n" +
                "Предложение активно: ${(remaining + 999) / 1000} сек.", Modifier.verticalScroll(rememberScrollState()))
        },
        confirmButton = {
            TextButton(shapes = ButtonDefaults.shapes(), onClick = { choose(SupportReconnectDisposition.ACKNOWLEDGED) },
                modifier = Modifier.testTag("support-reconnect-acknowledge")) { Text("Понятно") }
        },
        dismissButton = {
            TextButton(shapes = ButtonDefaults.shapes(), onClick = { choose(SupportReconnectDisposition.DISMISSED) },
                modifier = Modifier.testTag("support-reconnect-dismiss")) { Text("Отклонить") }
        },
    )
}
