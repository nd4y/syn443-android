package io.syn443.android.admin

import android.os.SystemClock
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.key
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.dp
import java.text.DateFormat
import java.util.Date

/** A dated receipt alone never grants a destructive action. */
@Composable
internal fun AdminAccessReceipt(view: AdminAccessView, enabled: Boolean, clear: () -> Unit) {
    AdminAccessReceipt(view, enabled, clear, block = null)
}

@Composable
internal fun AdminAccessReceipt(
    view: AdminAccessView,
    enabled: Boolean,
    clear: () -> Unit,
    block: ((String) -> Unit)?,
    elapsedMs: () -> Long = SystemClock::elapsedRealtime,
) {
    val observed = DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.MEDIUM)
        .format(Date(view.observedAtMs))
    val registration = when (view.controlAccess) {
        "active" -> "Регистрация в SYN443 активна."
        "revoked" -> "Регистрация в SYN443 отозвана."
        else -> "Статус регистрации в SYN443 неизвестен."
    }
    // A pending operation may still be the initial issuance, even after revocation.
    val peer = when (view.netbirdPeer) {
        "untracked" -> "Нет сведений об операциях с пиром."
        "never_issued" -> "В учтённых операциях пир не был зарегистрирован."
        "managed" -> "Пир зарегистрирован."
        "pending" -> "Операция с пиром ещё не подтверждена."
        "blocked" -> "Операция с пиром заблокирована. Требуется проверка администратора."
        "confirmed" -> "Отзыв пира подтверждён."
        else -> "Статус пира неизвестен."
    }
    Surface(
        modifier = Modifier.fillMaxWidth().testTag("admin-access-receipt"),
        shape = MaterialTheme.shapes.extraLarge,
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text("Результат проверки доступа", Modifier.semantics { heading() },
                style = MaterialTheme.typography.titleMediumEmphasized)
            Text("ID устройства - ${view.device}", Modifier.fillMaxWidth().testTag("admin-access-device"),
                style = MaterialTheme.typography.bodyMedium.copy(textDirection = TextDirection.Ltr))
            Text("Проверено $observed", Modifier.testTag("admin-access-time"),
                style = MaterialTheme.typography.bodyMedium)
            Text(registration, Modifier.testTag("admin-access-registration")
                .semantics { liveRegion = LiveRegionMode.Polite }, style = MaterialTheme.typography.titleSmall)
            Text("NetBird. $peer", Modifier.testTag("admin-access-peer"),
                style = MaterialTheme.typography.bodyLarge)
            Text("Проверка не показывает, работает ли VPN и очищен ли кеш устройства.",
                style = MaterialTheme.typography.bodyMedium)
            Text("SYN443 не отзывает доступ к внешним прокси. Для отзыва обратитесь к провайдеру.",
                style = MaterialTheme.typography.bodyMedium)
            if (block != null && view.controlAccess == "active" && view.reviewHandle.isNotEmpty() &&
                view.reviewUntilElapsedMs > 0L) {
                key(view) { AdminBlockControls(view, enabled, elapsedMs, block) }
            }
            key(view) {
                OutlinedButton(
                    onClick = { if (enabled) clear() },
                    enabled = enabled,
                    shapes = ButtonDefaults.shapes(),
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("admin-access-clear"),
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 10.dp),
                ) { Text("Скрыть результат", textAlign = TextAlign.Center) }
            }
        }
    }
}
