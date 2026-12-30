package io.syn443.android.vpn

import androidx.compose.material3.ButtonDefaults
import android.content.ActivityNotFoundException
import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.Button
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import io.syn443.recovery.RouteFailureCause
import org.json.JSONObject

@Composable internal fun RouteHeading(modifier: Modifier = Modifier) {
    Text("Маршруты", modifier.testTag("routes-title").semantics { heading() })
}

@Composable fun RouteControls(
    status: JSONObject,
    routeHeading: @Composable () -> Unit = { RouteHeading() },
    command: (String, String?) -> Unit,
) {
    val context=LocalContext.current
    Column(verticalArrangement=Arrangement.spacedBy(6.dp)) {
        routeHeading()
        val health=status.optJSONObject("routeHealth")
        val routes=health?.optJSONArray("routes")
        val revision = if (status.opt("desiredOn") == true && status.opt("engineActive") == true)
            status.opt("configRevision") as? String else null
        val measurements = RouteMeasurements(health, revision)
        val manual=health?.optJSONObject("adaptiveManual")
        health?.optJSONObject("decisionShadow")?.let { comparison ->
            val result=when(comparison.optString("outcome")) {
                "agree" -> "решения совпадают"
                "reference_only" -> "базовый алгоритм предложил переключение раньше"
                "live_only" -> "активный алгоритм предложил переключение раньше"
                "different_reserve" -> "алгоритмы выбрали разные резервные маршруты"
                else -> null
            }
            if(result!=null) Text("Сравнение с базовым алгоритмом · серий проверок ${comparison.optLong("comparedBatches")} · $result",
                Modifier.testTag("route-decision-shadow"))
        }
        if(routes==null || routes.length()==0)Text("Список маршрутов ещё не получен")
        if(routes!=null)for(i in 0 until routes.length()) {
            val row=routes.getJSONObject(i)
            val state=row.getString("state")
            val measured = measurements.measurement(row)
            val label = RouteMeasurements.alias(row)?.let { " · $it" }.orEmpty()
            Text("Конфигурация · route-${i+1}$label (${row.getString("type")})",Modifier.testTag("route-${i+1}-title"))
            Text(when(state) {
                "working"->"Проверка назначенной цели успешна"
                "failed"->"Проверка назначенной цели не прошла"
                "checking"->"Проверяется"
                "stale"->"Результат устарел"
                "incomplete"->"Проверка не завершена"
                "off"->"VPN выключен"
                "unavailable"->"Движок или сеть недоступны"
                else->"Маршрут ещё не проверен"
            },Modifier.testTag("route-${i+1}-state"))
            row.optJSONObject("search")?.let {search->
                Text(when(search.optString("state")) {
                    "VERIFIED"->if (measured != null) "Выбранный маршрут подтверждён свежей проверкой"
                        else "Выбранный путь не подтверждён"
                    "SEARCHING"->"Поиск маршрута продолжается"
                    "BUDGET_WAIT"->"Поиск временно приостановлен и продолжится автоматически"
                    "WAITING_CONTEXT"->"Поиск ожидает подключения к сети и VPN"
                    else->"Поиск ещё не завершён"
                },Modifier.testTag("route-${i+1}-search"))
            }
            RouteStabilityProjection.label(row)?.let {
                Text(it, Modifier.testTag("route-${i+1}-stability"))
            }
            IngressDependencyProjection.label(row.optJSONObject("ingressDependency"))?.let {
                Text(it, Modifier.testTag("route-${i+1}-ingress-dependency"))
            }
            if(!row.getBoolean("configured"))Text("Профиль проверки не назначен; доступность не подтверждена")
            row.optJSONObject("checkPlan")?.let {plan->
                Text("План проверки ${plan.optString("id")}: "+checkPlanOutcomeLabel(plan.optString("outcome")),Modifier.testTag("route-${i+1}-check-plan"))
                val leaves=plan.optJSONArray("leaves")
                val conditions = routeCheckRuleLabels(row.optJSONObject("checkConditions"), leaves?.length() ?: 0)
                if (conditions.isNotEmpty()) {
                    Text("Условия успеха", Modifier.testTag("route-${i+1}-check-conditions"))
                    conditions.forEachIndexed { index, label ->
                        Text(label, Modifier.testTag("route-${i+1}-check-condition-${index+1}"))
                    }
                }
                val current=state in setOf("working","failed","incomplete")
                if(leaves!=null && leaves.length() in 1..4)for(n in 0 until leaves.length()) {
                    val leaf=leaves.getJSONObject(n)
                    val outcome=leaf.optString("outcome")
                    val detail=if (current && (outcome == "FALSE" || outcome == "UNKNOWN")) routeFailureDescription(leaf.optString("code"),null) else null
                    val result=checkPlanOutcomeLabel(outcome) + (detail?.let { " · $it" } ?: "")
                    Text("${n+1}/${leaves.length()} ${leaf.optString("id")}: $result",
                        Modifier.testTag("route-${i+1}-check-leaf-${n+1}"))
                }
            }
            if(row.getBoolean("required"))Text("Обязательный маршрут")
            when(row.optString("selectionState")) {
                "quarantined"->Text("Временно исключён из выбора. Повторная проверка через ${(row.getLong("retryInMs")+999)/1000} с")
                "revalidate","half_open"->Text("Для возврата в выбор нужна новая успешная проверка")
            }
            if (!row.isNull("ageMs")) {
                val age = row.getLong("ageMs") / 1000
                val duration = if (row.isNull("latencyMs")) "длительность неизвестна" else "длительность ${row.getLong("latencyMs")} мс"
                Text("Возраст проверки ${age} с · $duration", Modifier.testTag("route-${i+1}-timing"))
            }
            if (measured != null) row.optJSONObject("verifiedExit")?.let { evidence ->
                val location = when (evidence.optString("class")) {
                    "RU" -> "Россия"
                    "NON_RU" -> "вне России"
                    else -> null
                }
                val remaining = evidence.optLong("validForMs")
                if (location != null && evidence.optString("source") == "https_exit_country" && remaining > 0) {
                    Text("Выход: $location · подтверждён HTTPS-проверкой · ещё ${(remaining + 999) / 1000} с",
                        Modifier.testTag("route-${i+1}-verified-exit"))
                }
            }
            row.optJSONObject("durationDistribution")?.let { stats ->
                Text(
                    "Длительность проверок · за 15 мин успешно ${stats.getInt("samples")} · " +
                        "p50 ${stats.getLong("p50Ms")} мс · p95 ${stats.getLong("p95Ms")} мс",
                    Modifier.testTag("route-${i+1}-distribution"),
                )
            }
            if (state == "working" || (row.optJSONArray("measuredPath")?.length() ?: 0) > 0) {
                Text(measured ?: when (state) {
                    "stale" -> "Проверка устарела · выход не подтверждён"
                    "failed", "incomplete" -> "Последняя попытка не подтвердила путь и выход"
                    else -> "Путь и узел выхода не подтверждены"
                }, Modifier.testTag("route-${i+1}-path"))
            }
            if (measured != null && row.opt("type") == "syn443-adaptive") {
                val count = when (val value = row.opt("tcpAnswered")) {
                    is Int -> value.toLong()
                    is Long -> value
                    else -> 0L
                }
                if (count in 1L..Int.MAX_VALUE.toLong()) {
                    val amount = if (count == Int.MAX_VALUE.toLong()) "не менее $count" else count.toString()
                    Text("Сеансы TCP с ответом по выбранному пути · $amount",
                        Modifier.testTag("route-${i+1}-tcp-answered"))
                }
            }
            val reason=row.optString("reason")
            if(reason !in setOf("ok","not_checked")){
                val cause=RouteFailureCause.fromWire(reason,row.optString("cause"))
                Text(routeFailureLabel(reason,cause),Modifier.testTag("route-${i+1}-reason"))
            }
            if(manual!=null && manual.optString("route")==row.getString("id")) TextButton(shapes = ButtonDefaults.shapes(),
                onClick={command("routes-cancel-manual",manual.getString("ticket"))},
                enabled=!manual.getBoolean("cancelling"),
                modifier=Modifier.testTag("route-${i+1}-cancel-manual"),
            ) {Text(if(manual.getBoolean("cancelling"))"Отмена проверки…" else "Отменить проверку маршрута")}
            else if(row.optBoolean("individualCheck")) TextButton(shapes = ButtonDefaults.shapes(),
                enabled=health?.optBoolean("running")!=true && status.optBoolean("desiredOn") &&
                    status.optBoolean("engineActive") && (manual==null || row.optString("type")!="syn443-adaptive"),
                onClick={command("routes-check",row.getString("id"))},
                modifier=Modifier.testTag("route-${i+1}-check"),
            ) {Text("Проверить этот маршрут")}
        }
        val enabled=status.optBoolean("desiredOn") && status.optBoolean("engineActive") && routes!=null && (0 until routes.length()).any {routes.getJSONObject(it).optBoolean("configured")}
        Button(shapes = ButtonDefaults.shapes(), onClick={command("routes-check",null)},enabled=enabled && health?.optBoolean("running")!=true,modifier=Modifier.testTag("routes-check")){Text("Проверить маршруты")}
        if(health?.optBoolean("running")==true)Button(shapes = ButtonDefaults.shapes(), onClick={command("routes-cancel",null)},modifier=Modifier.testTag("routes-cancel")){Text("Отменить проверку маршрутов")}
        SystemVpnProtection(status.optJSONObject("osPolicy")) {
            context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
        }
    }
}

@Composable
internal fun SystemVpnProtection(policy: JSONObject?, openSettings: () -> Unit) {
    val known = policy?.opt("known") == true
    val alwaysOn = if (known) policy?.opt("alwaysOn") as? Boolean else null
    val lockdown = if (known) policy?.opt("lockdown") as? Boolean else null
    var settingsUnavailable by remember { mutableStateOf(false) }
    Column(modifier = Modifier.testTag("os-vpn-policy")) {
        Text(when (alwaysOn) {
            true -> "Постоянный VPN включён"
            false -> "Постоянный VPN выключен"
            null -> "Состояние постоянного VPN неизвестно"
        })
        Text(when (lockdown) {
            true -> "Android блокирует соединения без VPN. Блокировка сохраняется при остановке SYN443."
            false -> "Блокировка соединений без VPN выключена в Android."
            null -> "Состояние блокировки соединений без VPN неизвестно. Его можно проверить в настройках Android."
        })
        Button(shapes = ButtonDefaults.shapes(), onClick = {
            settingsUnavailable = try {
                openSettings()
                false
            } catch (_: ActivityNotFoundException) {
                true
            } catch (_: SecurityException) {
                true
            }
        }, modifier = Modifier.testTag("vpn-system-settings")) { Text("Настройки VPN в Android") }
        if (settingsUnavailable) Text("Откройте системные настройки и найдите раздел VPN.")
    }
}

internal fun routeFailureLabel(reason: String, cause: RouteFailureCause?): String =
    routeFailureDescription(reason, cause) ?: "Причина: $reason"

private fun routeFailureDescription(reason: String, cause: RouteFailureCause?): String? = when (cause) {
    RouteFailureCause.DNS_NOT_FOUND -> "DNS не нашёл имя узла"
    RouteFailureCause.DNS_TIMEOUT -> "Истекло время ожидания ответа DNS"
    RouteFailureCause.DNS_FAILED -> "Ошибка разрешения имени в DNS"
    RouteFailureCause.CONNECTION_REFUSED -> "Получен отказ в TCP-соединении"
    RouteFailureCause.CERTIFICATE_NAME_MISMATCH -> "Имя узла отсутствует в сертификате TLS"
    RouteFailureCause.CERTIFICATE_UNTRUSTED -> "Не удалось подтвердить доверие к сертификату TLS"
    RouteFailureCause.CERTIFICATE_NOT_CURRENT -> "Текущая дата вне срока действия сертификата TLS"
    RouteFailureCause.TIMEOUT -> if (reason=="tls_failed") "Истекло время ожидания рукопожатия TLS" else "Истекло время ожидания соединения"
    null -> when (reason) {
        "dial_failed" -> "Не удалось установить соединение"
        "tls_failed" -> "Не удалось установить защищённое соединение TLS"
        "exit_country_mismatch" -> "Страна выхода не соответствует назначенному классу"
        "exit_mismatch" -> "Выход не соответствует назначенной проверке"
        "exit_ip_mismatch" -> "IP-адрес выхода отличается от ожидаемого"
        "exit_evidence_invalid" -> "Сервис проверки вернул некорректные сведения о выходе"
        "check_timeout" -> "Истекло время ожидания проверки"
        "ssh_banner_mismatch" -> "Сервер не вернул ожидаемое приветствие SSH"
        "request_failed" -> "Не удалось отправить запрос проверки"
        "response_failed" -> "Не удалось прочитать ответ проверки"
        "http_response_mismatch" -> "Ответ HTTP отличается от ожидаемого"
        "cancelled" -> "Проверка отменена"
        "unsupported" -> "Маршрут не поддерживает этот способ проверки"
        "probe_unavailable" -> "Проверка сейчас недоступна"
        "outbound_unavailable" -> "Выход маршрута сейчас недоступен"
        else -> null
    }
}
internal fun checkPlanOutcomeLabel(value:String)=when(value) {
    "TRUE"->"условие подтверждено"
    "FALSE"->"условие не выполнено"
    "SKIPPED"->"проверка не выполнялась"
    else->"результат не определён"
}
