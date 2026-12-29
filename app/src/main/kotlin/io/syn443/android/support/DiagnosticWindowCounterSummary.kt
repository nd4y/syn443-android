package io.syn443.android.support

import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import io.syn443.android.observability.DiagnosticWindowCounters
import io.syn443.android.observability.DiagnosticWindowCounters.Category

@Composable
internal fun DiagnosticWindowCounterSummary(counts: DiagnosticWindowCounters.Snapshot) {
    Text("Учтено событий: ${counts.total}", Modifier.testTag("diagnostic-window-counter-total"))
    for (category in Category.entries) {
        val label = when (category) {
            Category.LIFECYCLE -> "Состояние VPN"
            Category.RECOVERY -> "Восстановление"
            Category.NETWORK -> "Смена и доступность сети"
            Category.DNS -> "DNS"
            Category.TRANSPORT -> "Проверки транспорта"
            Category.ENGINE -> "События движка"
            Category.ENGINE_FAILURE -> "Ошибки движка"
        }
        Text("$label: ${counts[category]}", Modifier.testTag("diagnostic-window-counter-${category.wire}"))
    }
    if (counts.atLimit) Text("Достигнут лимит окна диагностики.")
}
