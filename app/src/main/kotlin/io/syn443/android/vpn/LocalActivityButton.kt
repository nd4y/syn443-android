package io.syn443.android.vpn

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import org.json.JSONArray
import org.json.JSONObject

/** Only a visible, unlocked local controller view can supply these cumulative decisions. */
@Composable
internal fun LocalActivityButton(flows: JSONArray, refresh: () -> Unit) {
    var open by remember { mutableStateOf(false) }
    FilledTonalButton(onClick = { open = true }, shapes = ButtonDefaults.shapes(),
        modifier = Modifier.fillMaxWidth().testTag("local-activity-open")) {
        Text("Какие правила сработали")
    }
    if (!open) return
    val summary = remember(flows) {
        // Individual counters saturate at Int.MAX_VALUE. The total must not wrap.
        var tcp = 0L
        var udp = 0L
        for (i in 0 until flows.length()) {
            val row = flows.getJSONObject(i)
            tcp += row.getInt("tcp")
            udp += row.getInt("udp")
        }
        "Записей - ${flows.length()} · TCP $tcp · UDP $udp"
    }
    AlertDialog(
        onDismissRequest = { open = false },
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
        title = {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("Выбор маршрутов")
                Text(summary, Modifier.testTag("local-activity-totals"),
                    style = MaterialTheme.typography.labelLarge)
            }
        },
        text = {
            LazyColumn(Modifier.fillMaxWidth().heightIn(max = 420.dp).testTag("local-activity-list"),
                verticalArrangement = Arrangement.spacedBy(14.dp)) {
                item {
                    Text("Счётчики показывают выбор выхода для новых TCP-соединений и UDP-сеансов. " +
                        "Они не подтверждают доставку и не учитывают перехват DNS и блокировки.",
                        style = MaterialTheme.typography.bodyMedium)
                }
                if (flows.length() == 0) item {
                    Text("Пока нет решений для трафика VPN.", Modifier.testTag("local-activity-empty"))
                }
                items(flows.length(), key = { flows.getJSONObject(it).getInt("rule") }) { i ->
                    LocalActivityRow(flows.getJSONObject(i))
                }
                item {
                    Text("При смене сети или перезапуске движка счётчики обнуляются. " +
                        "Для групп учитывается сама группа. Её текущего участника можно посмотреть в списке групп.",
                        style = MaterialTheme.typography.bodySmall)
                }
            }
        },
        confirmButton = {
            TextButton(onClick = { open = false }, shapes = ButtonDefaults.shapes(),
                modifier = Modifier.testTag("local-activity-close")) { Text("Закрыть") }
        },
        dismissButton = {
            TextButton(onClick = refresh, shapes = ButtonDefaults.shapes(),
                modifier = Modifier.testTag("local-activity-refresh")) { Text("Обновить") }
        },
    )
}

@Composable
private fun LocalActivityRow(flow: JSONObject) {
    val rule = flow.getInt("rule")
    val kind = when (flow.getString("kind")) {
        "direct" -> "напрямую"
        "vless" -> "VLESS"
        "netbird" -> "NetBird"
        "wireguard" -> "WireGuard"
        "selector" -> "ручной выбор"
        "urltest" -> "автовыбор"
        else -> return
    }
    val match = when (flow.getString("match")) {
        "app" -> "приложение"
        "wifi" -> "сеть Wi-Fi"
        "set" -> "набор правил"
        "domain" -> "домен"
        "ip" -> "подсеть"
        "protocol" -> "протокол"
        else -> null
    }
    val title = if (rule < 0) "По умолчанию" else "Правило №${rule + 1}" + (match?.let { " · $it" } ?: "")
    Column(Modifier.fillMaxWidth().testTag("local-activity-row-$rule"), verticalArrangement = Arrangement.spacedBy(3.dp)) {
        Text(title, Modifier.semantics { heading() }, style = MaterialTheme.typography.titleSmall)
        Text("Выход №${flow.getInt("outbound") + 1} · $kind", style = MaterialTheme.typography.bodyMedium)
        Text("TCP ${flow.getInt("tcp")} · UDP ${flow.getInt("udp")}", style = MaterialTheme.typography.labelLarge)
    }
}
