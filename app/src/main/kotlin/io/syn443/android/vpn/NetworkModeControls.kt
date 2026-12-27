package io.syn443.android.vpn

import androidx.compose.material3.ButtonDefaults
import android.os.SystemClock
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardType
import org.json.JSONObject

private val networkModeLabels = mapOf(
    "WIFI" to "Обычный Wi-Fi", "HOME_WIFI" to "Домашний Wi-Fi", "CELLULAR" to "Мобильная сеть",
    "CELLULAR_RESTRICTED" to "Мобильная сеть с белым списком", "UNKNOWN" to "Другая сеть",
)

@Composable
internal fun NetworkModeControls(report: JSONObject?, choose: (String, String, Int) -> Unit) {
    if (report == null) return
    val effective = report.optString("effective")
    val name = networkModeLabels[effective] ?: return
    val stamp = report.optString("stamp")
    val source = report.optString("source")
    val origin = when (source) {
        "manual" -> "Выбрано вручную"
        "assigned" -> "Назначено администратором"
        "automatic" -> "Определено автоматически"
        else -> return
    }
    val remaining = report.optLong("until") - SystemClock.elapsedRealtime()
    if (source == "manual" && remaining <= 0) return
    val suffix = if (source == "manual") " · ещё ${(remaining+59_999)/60_000} мин." else ""
    Text("$name · $origin$suffix", Modifier.testTag("effective-network-mode"))
    val permissions = report.optJSONArray("allowed") ?: return
    val allowed = (0 until permissions.length()).map { permissions.optString(it) }.filter { it in networkModeLabels && it != "UNKNOWN" }
    val maximum = report.optInt("maxMinutes")
    if (allowed.isEmpty() || maximum !in 1..1440 || stamp.length != 36) return
    var open by remember(stamp, effective, source, allowed, maximum) { mutableStateOf(false) }
    TextButton(shapes = ButtonDefaults.shapes(), onClick={open=true}, modifier=Modifier.testTag("choose-network-mode")) { Text("Изменить режим сети") }
    if (!open) return
    // Drafts live only while the dialog is open. A duration edit must never switch paths.
    var selection by remember { mutableStateOf(effective.takeIf { it in allowed }) }
    var minutes by remember {
        val initial = if (source == "manual") ((remaining + 59_999) / 60_000).toInt() else 15
        mutableStateOf(initial.coerceIn(1, maximum).toString())
    }
    val choice = selection?.takeIf { it in allowed }
    val duration = minutes.toIntOrNull()?.takeIf { it in 1..maximum }
    AlertDialog(onDismissRequest={open=false}, title={Text("Временный режим сети")}, text={
        Column(Modifier.verticalScroll(rememberScrollState())) {
            Text("Выбор действует до смены сети или окончания срока.")
            if (choice == null) Text("Сейчас действует режим «$name». Выберите временный режим.")
            for (mode in allowed) {
                TextButton(shapes = ButtonDefaults.shapes(), onClick={selection=mode}, modifier=Modifier.testTag("mode-choice-$mode")
                    .semantics { selected = choice == mode }) {
                    Text(if (choice == mode) "✓ ${networkModeLabels.getValue(mode)}" else networkModeLabels.getValue(mode))
                }
            }
            OutlinedTextField(value=minutes, onValueChange={ if(it.length<=4 && it.all { c->c in '0'..'9' }) minutes=it },
                label={Text("Срок в минутах (1-$maximum)")}, isError=duration==null,
                keyboardOptions=KeyboardOptions(keyboardType=KeyboardType.Number), singleLine=true, modifier=Modifier.testTag("mode-duration"))
            if (source=="manual") TextButton(shapes = ButtonDefaults.shapes(), onClick={open=false;choose(stamp,"AUTO",0)},
                modifier=Modifier.testTag("mode-clear")) { Text("Снять ручной выбор") }
        }
    }, dismissButton={TextButton(shapes = ButtonDefaults.shapes(), onClick={open=false}, modifier=Modifier.testTag("mode-cancel")) {Text("Отмена")}},
    confirmButton={
        TextButton(shapes = ButtonDefaults.shapes(), enabled=duration != null && choice != null, onClick={
            if (duration != null && choice != null) {
                open = false
                choose(stamp, choice, duration)
            }
        }, modifier=Modifier.testTag("mode-confirm")) {Text("Применить")}
    })
}
