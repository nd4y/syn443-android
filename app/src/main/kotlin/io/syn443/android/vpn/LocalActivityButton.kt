package io.syn443.android.vpn

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import org.json.JSONArray
import org.json.JSONObject

private fun measured(value: Long?) = value?.let { "+$it" } ?: "предел счётчика"

private fun LocalActivityPeriod.Delta.text() = "TCP ${measured(tcp)} · UDP ${measured(udp)}"

@Composable
private fun ActivityMark(period: LocalActivityPeriod, start: () -> Unit) {
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        when (period.phase) {
            LocalActivityPeriod.Phase.REQUESTED ->
                Text("Обновляю данные для отметки…", Modifier.testTag("local-activity-mark-pending"))
            LocalActivityPeriod.Phase.COUNTING -> {
                period.change?.total?.let { delta ->
                    Text("С отметки · ${delta.text()}", Modifier.testTag("local-activity-delta-totals"),
                        style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary)
                }
                Text("Откройте новое соединение, вернитесь и нажмите «Обновить». " +
                    "Прирост включает трафик других приложений. Отметка действует 5 минут.",
                    style = MaterialTheme.typography.bodySmall)
            }
            LocalActivityPeriod.Phase.RESET ->
                Text("Счётчики изменились. Поставьте новую отметку.", Modifier.testTag("local-activity-mark-reset"))
            LocalActivityPeriod.Phase.EXPIRED ->
                Text("Срок отметки истёк. Поставьте новую отметку.", Modifier.testTag("local-activity-mark-expired"))
            LocalActivityPeriod.Phase.NONE ->
                Text("Сравните, какие правила сработали после отметки. Она действует 5 минут.",
                    style = MaterialTheme.typography.bodySmall)
        }
        if (period.phase == LocalActivityPeriod.Phase.COUNTING ||
            period.phase == LocalActivityPeriod.Phase.REQUESTED) {
            TextButton(onClick = period::clear, shapes = ButtonDefaults.shapes(),
                modifier = Modifier.fillMaxWidth().testTag("local-activity-clear")) {
                Text("Сбросить отметку")
            }
        } else {
            FilledTonalButton(onClick = start, shapes = ButtonDefaults.shapes(),
                modifier = Modifier.fillMaxWidth().testTag("local-activity-mark")) {
                Text("Поставить отметку")
            }
        }
    }
}

/** Only a visible, unlocked local controller view can supply these cumulative decisions. */
@Composable
internal fun LocalActivityButton(
    flows: JSONArray, labels: JSONObject? = null, period: LocalActivityPeriod? = null,
    start: () -> Unit = {}, refresh: () -> Unit,
) {
    var open by remember { mutableStateOf(false) }
    FilledTonalButton(onClick = { open = true }, shapes = ButtonDefaults.shapes(),
        modifier = Modifier.fillMaxWidth().testTag("local-activity-open")) {
        Text("Какие правила сработали")
    }
    if (!open) return
    // Disclosure only lasts for this visible dialog and is never saved across recreation.
    var showNames by remember { mutableStateOf(false) }
    val (summary, hasReplies) = remember(flows) {
        // Individual counters saturate at Int.MAX_VALUE. The total must not wrap.
        var tcp = 0L
        var udp = 0L
        var observed = false
        for (i in 0 until flows.length()) {
            val row = flows.getJSONObject(i)
            tcp += row.getInt("tcp")
            udp += row.getInt("udp")
            observed = observed || row.replyPath("tcpReply") != null || row.replyPath("udpReply") != null
        }
        "Записей - ${flows.length()} · TCP $tcp · UDP $udp" to observed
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
            val list = rememberLazyListState()
            val phase = period?.phase
            // A retained rule key can keep the explanation above the viewport.
            // Reveal it once when the mark is lost, never on a routine refresh.
            if (phase == LocalActivityPeriod.Phase.RESET || phase == LocalActivityPeriod.Phase.EXPIRED) {
                LaunchedEffect(phase) { list.scrollToItem(0) }
            }
            LazyColumn(Modifier.fillMaxWidth().heightIn(max = 420.dp).testTag("local-activity-list"),
                state = list, verticalArrangement = Arrangement.spacedBy(14.dp)) {
                if (period != null) item { ActivityMark(period, start) }
                item {
                    Text("Счётчики TCP и UDP показывают выбор выхода для новых соединений и сеансов. " +
                        "Они не подтверждают доставку и не учитывают перехват DNS и блокировки.",
                        style = MaterialTheme.typography.bodyMedium)
                }
                if (flows.length() == 0) item {
                    Text("Пока нет решений для трафика VPN.", Modifier.testTag("local-activity-empty"))
                }
                if (hasReplies) item {
                    Text("Путь от входа до выхода фиксируется по первому непустому ответу сеанса. " +
                        "Сеансы с ответом учитываются по всем однозначно установленным путям правила. " +
                        "Показано последнее наблюдение. Путь мог измениться. " +
                        "По нему нельзя подтвердить внешний IP или доступность сайта по HTTPS.",
                        Modifier.testTag("local-activity-reply-note"), style = MaterialTheme.typography.bodySmall)
                }
                if (hasReplies && labels != null && labels.length() > 0) item {
                    TextButton(onClick = { showNames = !showNames }, shapes = ButtonDefaults.shapes(),
                        modifier = Modifier.testTag("local-activity-labels")) {
                        Text(if (showNames) "Скрыть названия узлов" else "Показать названия узлов")
                    }
                }
                items(flows.length(), key = { flows.getJSONObject(it).getInt("rule") }) { i ->
                    val row = flows.getJSONObject(i)
                    LocalActivityRow(row, if (showNames) labels else null, period?.change?.byRule?.get(row.getInt("rule")))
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

private fun JSONObject.replyPath(field: String): JSONArray? = when (getString("kind")) {
    "direct", "vless", "selector", "urltest" -> optJSONArray(field)?.takeIf { it.length() in 1..5 }
    else -> null
}

@Composable
private fun LocalReplyPath(flow: JSONObject, protocol: String, rule: Int, labels: JSONObject?) {
    val key = protocol.lowercase()
    val path = flow.replyPath(key + "Reply") ?: return
    val numbers = List(path.length()) { path.getInt(it) + 1 }
    val route = numbers.joinToString(" → ") { "№$it" }
    val spoken = numbers.joinToString(", затем ") { "узел $it" }
    Text("Путь $protocol · $route",
        Modifier.fillMaxWidth().testTag("local-activity-reply-$key-$rule")
            .semantics { contentDescription = "Последний путь $protocol по ответу, $spoken" },
        style = MaterialTheme.typography.bodyMedium)
    val answered = flow.opt(key + "Answered") as? Int
    if (answered != null && answered in 1..minOf(LocalRouteActivity.MAX_ANSWERED, flow.getInt(key))) {
        val saturated = answered == LocalRouteActivity.MAX_ANSWERED
        val amount = if (saturated) "не менее $answered" else answered.toString()
        Text("Сеансы $protocol с ответом · $answered${if (saturated) "+" else ""}",
            Modifier.fillMaxWidth().testTag("local-activity-answered-$key-$rule")
                .semantics { contentDescription = "Сеансы $protocol с подтверждённым путём ответа по этому правилу, $amount" },
            style = MaterialTheme.typography.bodySmall)
    }
    if (labels != null) for (number in numbers) {
        val name = labels.opt((number - 1).toString()) as? String ?: continue
        Text("№$number · $name", Modifier.fillMaxWidth(), style = MaterialTheme.typography.bodySmall)
    }
}

@Composable
private fun LocalActivityRow(flow: JSONObject, labels: JSONObject?, delta: LocalActivityPeriod.Delta?) {
    val rule = flow.getInt("rule")
    val type = flow.getString("kind")
    val kind = when (type) {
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
        val destination = if (type == "selector" || type == "urltest") "Группа" else "Выход"
        Text("$destination №${flow.getInt("outbound") + 1} · $kind", style = MaterialTheme.typography.bodyMedium)
        Text("TCP ${flow.getInt("tcp")} · UDP ${flow.getInt("udp")}", style = MaterialTheme.typography.labelLarge)
        if (delta != null) {
            Text("С отметки · ${delta.text()}", Modifier.testTag("local-activity-delta-$rule"),
                style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.primary)
        }
        LocalReplyPath(flow, "TCP", rule, labels)
        LocalReplyPath(flow, "UDP", rule, labels)
    }
}
