package io.syn443.android.admin

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import io.syn443.identity.AdminPublicationDelta
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

// This is an observation of two publications. It is not a restore offer,
// an activation receipt, or permission to write a draft.
internal fun AdminUiModel.historyTarget(): AdminPublicationRef? {
    val document = configuration ?: return null
    if (status.phase != AdminUiPhase.AUTHENTICATED || !editorDigest(document.owner) ||
        userFilter.owner.isNotEmpty() && userFilter.owner != document.owner) return null
    return document.publicationRef?.takeIf { it.device == selected && it.revision >= 2L }
}

internal fun AdminPublicationDelta.belongsTo(ref: AdminPublicationRef, expectedOwner: String): Boolean =
    device == ref.device && revision == ref.revision && hash == ref.hash && owner == expectedOwner

private fun networkLabel(mode: String): String = when (mode) {
    "home_wifi" -> "Домашний Wi-Fi"
    "wifi" -> "Любой Wi-Fi"
    "cellular_restricted" -> "LTE с белыми списками"
    "cellular" -> "LTE"
    else -> error("invalid_mode")
}

private fun changeLabel(kind: String): String = when (kind) {
    "added" -> "Добавлено поле"
    "removed" -> "Удалено поле"
    "changed" -> "Изменилось значение"
    "origin" -> "Изменился источник"
    "changed_origin" -> "Изменились значение и источник"
    "restriction" -> "Изменились ограничения"
    else -> error("invalid_change")
}

private fun deadlines(before: Long, after: Long): String {
    val pattern = if (before % 1000L == 0L && after % 1000L == 0L) "dd.MM.uuuu HH:mm:ss xxx"
        else "dd.MM.uuuu HH:mm:ss.SSS xxx"
    val formatter = DateTimeFormatter.ofPattern(pattern, Locale.ROOT).withZone(ZoneId.systemDefault())
    return formatter.format(Instant.ofEpochMilli(before)) + " → " + formatter.format(Instant.ofEpochMilli(after))
}

internal fun LazyListScope.publicationHistory(
    model: AdminUiModel, reference: AdminPublicationRef, busy: Boolean, load: () -> Unit,
) {
    if (reference.revision == 1L) {
        item(key = "history-first") {
            Text("Это первая публикация. Предыдущей версии нет.",
                Modifier.testTag("admin-history-first"), style = MaterialTheme.typography.bodyMedium)
        }
        return
    }
    if (model.historyTarget() != reference) return
    val owner = model.configuration?.owner ?: return
    val delta = model.publicationDelta?.takeIf { it.belongsTo(reference, owner) }
    item(key = "history-load") {
        OutlinedButton(shapes = ButtonDefaults.shapes(), onClick = load, enabled = !busy,
            modifier = Modifier.fillMaxWidth().testTag("admin-history-load")) {
            Text(if (delta == null) "Сравнить с предыдущей версией" else "Обновить сравнение")
        }
    }
    if (model.historyError.isNotEmpty()) {
        item(key = "history-error") {
            Text(model.historyError, Modifier.testTag("admin-history-error")
                .semantics { liveRegion = LiveRegionMode.Polite }, color = MaterialTheme.colorScheme.error)
        }
        return
    }
    if (delta == null) return
    item(key = "history-summary") {
        val headline = "Ревизии ${delta.revision - 1} → ${delta.revision}"
        val changes = when {
            delta.total > 0 -> "Изменений полей и ограничений - ${delta.total}"
            delta.beforeMode != delta.afterMode || delta.beforeUntilMs != delta.afterUntilMs ->
                "Значения, источники и ограничения полей совпадают."
            else -> "Различий в действующих настройках нет."
        }
        Text("$headline\n$changes", Modifier.testTag("admin-history-summary")
            .semantics { liveRegion = LiveRegionMode.Polite }, style = MaterialTheme.typography.titleMedium)
    }
    if (delta.beforeMode != delta.afterMode) item(key = "history-mode") {
        Text("Режим сети\n${networkLabel(delta.beforeMode)} → ${networkLabel(delta.afterMode)}",
            Modifier.testTag("admin-history-mode"))
    }
    if (delta.beforeUntilMs != delta.afterUntilMs) item(key = "history-deadline") {
        Text("Срок действия\n${deadlines(delta.beforeUntilMs, delta.afterUntilMs)}",
            Modifier.testTag("admin-history-deadline"))
    }
    delta.rows.forEachIndexed { index, row ->
        item(key = "history-row-$index") {
            Text("${changeLabel(row.kind)}\n${row.path}", Modifier.fillMaxWidth().testTag("admin-history-row-$index"),
                style = MaterialTheme.typography.bodyMedium)
        }
    }
    if (delta.total > delta.rows.size) item(key = "history-more") {
        Text("Показано ${delta.rows.size} из ${delta.total}. Сравнить версии также можно в веб-панели.",
            Modifier.testTag("admin-history-more"))
    }
    item(key = "history-caption") {
        Text("Сравниваются опубликованные настройки. Статус применения смотрите в отчёте устройства.",
            Modifier.testTag("admin-history-note"), style = MaterialTheme.typography.bodySmall)
    }
}
