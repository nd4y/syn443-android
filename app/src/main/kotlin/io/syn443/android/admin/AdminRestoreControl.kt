package io.syn443.android.admin

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import io.syn443.identity.Identity
import kotlinx.coroutines.isActive

/** Ties one local preparation to the account and version visible on the card.
 * The controller separately authorizes each server read. */
internal object AdminRestoreBinding {
    fun of(owner: String, ref: AdminPublicationRef): String {
        require(editorDigest(owner) && ref.revision >= 2)
        return Identity.hash(("syn443.editor.restore.device.v1\u0000" + ref.device + "\u0000" +
            owner + "\u0000" + ref.revision + "\u0000" + ref.hash).toByteArray(Charsets.UTF_8))
    }
}

internal fun AdminUiModel.restoreReference(): AdminPublicationRef? {
    if (working || status.busy || status.phase != AdminUiPhase.AUTHENTICATED ||
        selected.isEmpty() || editor != null || runtime == null) return null
    val current = configuration ?: return null
    if (!editorDigest(current.owner) ||
        (userFilter.owner.isNotEmpty() && userFilter.owner != current.owner)) return null
    return current.publicationRef?.takeIf { it.device == selected && it.revision >= 2 }
}

@Composable
internal fun AdminRestoreControl(model: AdminUiModel, restore: (String) -> Unit) {
    val reference = model.restoreReference() ?: return
    val owner = checkNotNull(model.configuration).owner
    // A replacement of the card, an operation, or retirement of a filtered
    // row disposes the whole confirmation, including any queued submission.
    key(model.status.generation, owner, reference) {
        AdminRestoreConfirmation(owner, reference, restore)
    }
}

@Composable
private fun AdminRestoreConfirmation(owner: String, reference: AdminPublicationRef, restore: (String) -> Unit) {
    val scope = rememberCoroutineScope()
    var pending by remember { mutableStateOf<Any?>(null) }
    OutlinedButton(
        shapes = ButtonDefaults.shapes(),
        onClick = { if (scope.isActive && pending == null) pending = Any() },
        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("admin-restore-device"),
    ) { Text("Вернуть предыдущие настройки") }
    val confirmation = pending ?: return
    fun dismiss() {
        if (pending === confirmation) pending = null
    }
    AlertDialog(
        onDismissRequest = ::dismiss,
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
        title = { Text("Восстановить настройки устройства?") },
        text = {
            Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Устройство: " + reference.device)
                Text("Текущая версия: " + reference.revision)
                Text("Вернуть настройки из версии " + (reference.revision - 1))
                Text("Переносятся только индивидуальные настройки. Общие правила, права и срок действия сохранятся.")
                Text("Будет создан локальный черновик. На устройстве ничего не изменится до отдельной публикации.")
            }
        },
        confirmButton = {
            Button(
                shapes = ButtonDefaults.shapes(),
                onClick = {
                    if (scope.isActive && pending === confirmation) {
                        pending = null
                        restore(AdminRestoreBinding.of(owner, reference))
                    }
                },
                modifier = Modifier.heightIn(min = 48.dp).testTag("admin-restore-confirm"),
            ) { Text("Создать локальный черновик") }
        },
        dismissButton = {
            TextButton(onClick = ::dismiss, shapes = ButtonDefaults.shapes(),
                modifier = Modifier.heightIn(min = 48.dp).testTag("admin-restore-cancel")) { Text("Отмена") }
        },
    )
}
