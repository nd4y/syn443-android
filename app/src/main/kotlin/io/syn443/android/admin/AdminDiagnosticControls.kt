package io.syn443.android.admin

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.key
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.CollectionInfo
import androidx.compose.ui.semantics.CollectionItemInfo
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.collectionInfo
import androidx.compose.ui.semantics.collectionItemInfo
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import io.syn443.android.observability.DiagnosticWindowCounters
import io.syn443.android.observability.DiagnosticWindowCounters.Category
import java.text.DateFormat
import java.util.Date

private fun diagnosticTime(ms: Long): String =
    DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.MEDIUM).format(Date(ms))

/** Both actions are reads. The card owns the selected device, deadlines and in-flight requests. */
@Composable
internal fun AdminDiagnosticControls(
    view: AdminDiagnosticView?,
    enabled: Boolean,
    loadWindow: () -> Unit,
    loadResult: (String) -> Unit,
) {
    Surface(shape = MaterialTheme.shapes.large, color = MaterialTheme.colorScheme.surfaceContainer) {
        Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Диагностика устройства", Modifier.semantics { heading() },
                style = MaterialTheme.typography.titleMediumEmphasized)
            Text("Просмотр не запускает сбор. На устройстве отдельно подтверждают сбор и отправку.",
                style = MaterialTheme.typography.bodyMedium)
            FilledTonalButton(
                shapes = ButtonDefaults.shapes(), enabled = enabled, onClick = { if (enabled) loadWindow() },
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("admin-diagnostics-window"),
            ) { Text(if (view == null) "Проверить запрос" else "Обновить статус запроса") }
            if (view != null) DiagnosticRequest(view, enabled, loadResult)
        }
    }
}

@Composable
private fun DiagnosticRequest(view: AdminDiagnosticView, enabled: Boolean, loadResult: (String) -> Unit) {
    val status = when (view.state) {
        "none" -> "Запроса на диагностику нет."
        "requested" -> "Запрос действует до ${diagnosticTime(view.expiresAtMs)}."
        "expired" -> "Срок запроса истёк ${diagnosticTime(view.expiresAtMs)}."
        "canceled" -> "Запрос отменён."
        else -> "Статус запроса неизвестен."
    }
    Text(status, Modifier.testTag("admin-diagnostics-state").semantics { liveRegion = LiveRegionMode.Polite })
    if (view.requestedAtMs > 0) Text("Запрошено ${diagnosticTime(view.requestedAtMs)}",
        style = MaterialTheme.typography.bodySmall)
    Text("Проверено ${diagnosticTime(view.observedAtMs)}", style = MaterialTheme.typography.bodySmall)
    if (view.state != "requested" && view.state != "expired" || view.windowId.isEmpty()) return

    // A press on an old window must not continue with a replacement's ID.
    key(view.device, view.windowId) {
        OutlinedButton(
            shapes = ButtonDefaults.shapes(), enabled = enabled,
            onClick = { if (enabled) loadResult(view.windowId) },
            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("admin-diagnostics-result"),
        ) { Text("Проверить результат") }
    }
    val counts = view.counters
    val available = view.outcome == "available" && view.receivedAtMs > 0 &&
        counts.size == Category.entries.size && counts.all { it in 0..DiagnosticWindowCounters.MAX_EVENTS } &&
        counts.sum() <= DiagnosticWindowCounters.MAX_EVENTS
    val result = when {
        available -> "Сервер получил отчёт ${diagnosticTime(view.receivedAtMs)}."
        view.outcome == "window" -> "Результат ещё не проверен."
        view.outcome == "retired" -> "Срок показа результата истёк. Счётчики скрыты."
        else -> "Результат недоступен. Причина неизвестна."
    }
    Text(result, Modifier.testTag("admin-diagnostics-outcome").semantics { liveRegion = LiveRegionMode.Polite })
    if (available) DiagnosticCounts(counts)
}

@Composable
private fun DiagnosticCounts(counts: List<Int>) {
    val total = counts.sum()
    Text("События за время сбора - $total", Modifier.semantics { heading() },
        style = MaterialTheme.typography.titleSmall)
    Text("Счётчики не подтверждают текущее подключение VPN.", style = MaterialTheme.typography.bodyMedium)
    if (total == DiagnosticWindowCounters.MAX_EVENTS) Text("Достигнут лимит событий.")
    // Keep each label and its value together. TalkBack can traverse the rows individually.
    Column(Modifier.fillMaxWidth().testTag("admin-diagnostics-counters")
        .semantics { collectionInfo = CollectionInfo(counts.size, 1) },
        verticalArrangement = Arrangement.spacedBy(4.dp)) {
        for (category in Category.entries) {
            val label = when (category) {
                Category.LIFECYCLE -> "Этапы работы VPN"
                Category.RECOVERY -> "Восстановление"
                Category.NETWORK -> "Смена и доступность сети"
                Category.DNS -> "DNS"
                Category.TRANSPORT -> "Проверки транспорта"
                Category.ENGINE -> "События движка"
                Category.ENGINE_FAILURE -> "Ошибки движка"
            }
            Text("$label - ${counts[category.ordinal]}",
                Modifier.fillMaxWidth().testTag("admin-diagnostics-counter-${category.wire}")
                    .semantics { collectionItemInfo = CollectionItemInfo(category.ordinal, 1, 0, 1) },
                style = MaterialTheme.typography.bodyMedium)
        }
    }
}
