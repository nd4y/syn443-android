package io.syn443.android.admin

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy

@Composable
internal fun AdminAccessButton(model: AdminUiModel, fromCard: Boolean, enabled: Boolean, check: (String, Boolean) -> Unit) {
    val device = if (fromCard) model.selected else model.searchText
    val valid = model.hasAccessTarget(device, fromCard)
    val tag = if (fromCard) "admin-card-access" else "admin-access-exact"
    key(model.status.generation, model.userFilter.owner, device) {
        OutlinedButton(
            shapes = ButtonDefaults.shapes(), enabled = enabled && valid,
            onClick = { if (enabled && valid) check(device, fromCard) },
            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag(tag),
        ) { Text(if (fromCard) "Проверить регистрацию и статус NetBird" else "Проверить доступ по точному ID") }
    }
    if (!fromCard && device.isNotEmpty()) Text(
        if (!valid && model.userFilter.owner.isNotEmpty() && AdminWire.id.matches(device))
            "Выберите устройство из списка пользователя или снимите фильтр."
        else "Введите полный ID для проверки доступа. Поиск по началу ID выполняется кнопкой «Найти».",
        style = MaterialTheme.typography.bodySmall,
    )
}

@Composable
internal fun AdminAccessFrame(enabled: Boolean, clear: () -> Unit, content: @Composable () -> Unit) {
    val properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn, usePlatformDefaultWidth = false)
    Dialog(onDismissRequest = { if (enabled) clear() }, properties = properties) {
        Box(Modifier.safeDrawingPadding().imePadding().padding(16.dp).widthIn(max = 480.dp)) {
            Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState())) {
                content()
            }
        }
    }
}

@Composable
internal fun AdminAccessDialog(
    notice: AdminAccessNotice,
    enabled: Boolean,
    clear: () -> Unit,
    block: (String) -> Unit,
) {
    AdminAccessFrame(enabled, clear) {
        if (notice.view != null) {
            AdminAccessReceipt(notice.view, enabled, clear, block)
        } else {
            Surface(shape = MaterialTheme.shapes.extraLarge, color = MaterialTheme.colorScheme.surfaceContainerHigh) {
                Column(Modifier.fillMaxWidth().padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text("Не удалось проверить доступ", style = MaterialTheme.typography.titleMediumEmphasized)
                    Text(adminErrorText(notice.error), Modifier.testTag("admin-access-error"))
                    Text("Этот ответ не подтверждает отзыв регистрации.")
                    FilledTonalButton(
                        shapes = ButtonDefaults.shapes(), enabled = enabled, onClick = { if (enabled) clear() },
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("admin-access-clear"),
                    ) { Text("Закрыть") }
                }
            }
        }
    }
}
