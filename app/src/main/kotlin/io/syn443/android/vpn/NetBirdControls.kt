package io.syn443.android.vpn

import androidx.compose.material3.ButtonDefaults
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale
import java.util.UUID
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import org.json.JSONObject

internal data class NetBirdViewRequest(val id: String, val page: Int, val timedOut: Boolean = false) {
    override fun toString() = "NetBirdViewRequest([redacted])"
}

/** These two opaque receipts belong to the VPN session. They never hold a
 * peer, a report or a target name and do not initiate work on their own. */
internal class NetBirdPages {
    val peers = mutableStateOf<NetBirdViewRequest?>(null)
    val diagnostics = mutableStateOf<NetBirdViewRequest?>(null)
}

@Composable
internal fun rememberNetBirdPages(status: JSONObject? = null): NetBirdPages {
    val owner = status?.let { NetBirdCommandOwner.read(it) }
    val pages = remember(status?.opt("configRevision"), owner?.generation, owner?.epoch) { NetBirdPages() }
    // A collapsed diagnostics panel is not a new network. Keep the two
    // original deadlines running, even if neither section is visible.
    NetBirdPageClock(pages.peers)
    NetBirdPageClock(pages.diagnostics)
    return pages
}

@Composable
private fun NetBirdPageClock(slot: MutableState<NetBirdViewRequest?>) {
    val request = slot.value ?: return
    if (!request.timedOut) LaunchedEffect(slot, request.id) {
        delay(8_000)
        if (slot.value === request) slot.value = request.copy(timedOut = true)
    }
}

// Keep the receipt deadline independent of any SDK sample on the same report.
// Recomposition must not extend either deadline or request a new observation.
@Composable
private fun netBirdExpired(overlay: JSONObject, remaining: Long, sampled: Any? = null): Boolean {
    val age = overlay.opt("snapshotAgeMs")
    var expired by remember(overlay, age, sampled) { mutableStateOf(remaining == 0L) }
    if (!expired && remaining > 0) {
        LaunchedEffect(overlay, age, sampled) {
            delay(remaining)
            expired = true
        }
    }
    return expired || remaining == 0L
}

@Composable
internal fun netBirdPeerExpired(overlay: JSONObject, nowWallMs: Long): Boolean =
    netBirdExpired(overlay, NetBirdPresentation.peerLifetimeMs(overlay, nowWallMs),
        overlay.optJSONObject("peer_state")?.opt("sampled_at"))

@Composable
private fun displayedResources(health: JSONObject?, clock: () -> Long): NetBirdPresentation.ResourceView {
    val now = clock()
    val view = NetBirdPresentation.resources(health, now)
    // Older reports have only a relative age. Keep their first receipt time
    // through copies of the same JSON. Current reports use the actual deadline.
    val deadline = view.expiresAtMs ?: view.legacyLifetimeMs?.let { lifetime ->
        remember(health?.opt("measurementRevision"), view.target, lifetime) { now + lifetime }
    } ?: return view
    var expired by remember(deadline) { mutableStateOf(false) }
    if (expired || now >= deadline) return view.expired()
    // A one-shot timer survives unrelated UI refreshes and repeated status
    // polls. Reading the clock again accounts for time spent composing.
    LaunchedEffect(deadline) {
        delay(deadline - clock())
        expired = true
    }
    return view
}

// One deadline for both job outcomes. Repeated pages or a new connection
// sample do not extend the lifetime of a finished check.
@Composable
private fun recentJob(model: NetBirdPresentation.Report, nowWallMs: Long, clock: () -> Long): Boolean {
    if (model.echoTotals == null && (model.peerService == null ||
        model.peerService == NetBirdPresentation.PeerService.READY ||
        model.peerService == NetBirdPresentation.PeerService.PENDING)) return false
    val finished = model.finishedAt ?: return false
    val lifetime = NetBirdPresentation.peerServiceLifetimeMs(finished, nowWallMs)
    val deadline = remember(finished) { clock() + lifetime }
    var expired by remember(finished) { mutableStateOf(false) }
    if (expired || clock() >= deadline) return false
    LaunchedEffect(finished) {
        delay(deadline - clock())
        expired = true
    }
    return true
}

// An engine receipt is independent of the last peer list. For example, an
// enrollment rejection may arrive before the first peer sample ever exists.
private fun NetBirdPresentation.Report.moduleLabel(): String {
    if (!recentSnapshot) return "нет свежих данных"
    return when (phase) {
        "Configured" -> "настроен"
        "Starting" -> "запускается"
        "Started", "Connected" -> "модуль запущен"
        "NeedsAction" -> "требуется действие"
        "Recovering" -> "восстанавливает соединение"
        "Off" -> "остановлен"
        else -> "статус неизвестен"
    }
}

private fun NetBirdPresentation.Report.actionHint(overlay: JSONObject): String? {
    if (!recentSnapshot || phase != "NeedsAction") return null
    return when (reason) {
        "identity_unavailable" -> "Не удалось прочитать или подтвердить ключи этого пира. Обратитесь к администратору."
        "identity_metadata_unavailable" -> "Не удалось подтвердить имя пира. Попросите администратора проверить привязку."
        "enrollment_rejected", "enrollment_unconfirmed" -> {
            // A recent report can still belong to a retired owner or network.
            val scoped = overlay.has("configuredInRunningProfile") || overlay.has("connectionState")
            if (active != true || (scoped && OverlayProviderHealth.netBirdState(overlay) != NetBirdConnectionState.NEEDS_ACTION))
                return null
            if (reason == "enrollment_rejected")
                "Сервер отклонил регистрацию или вход. Попросите администратора проверить доступ пира."
            else "Регистрация NetBird не подтверждена. Одноразовый ключ повторно не отправляется. " +
                "Попросите администратора проверить пир и при необходимости выдать новую привязку."
        }
        "enrollment_required" -> "Для подключения нужна регистрация пира. Обратитесь к администратору."
        "capability_invalid" -> "Этот способ подключения сейчас недоступен. Проверьте конфигурацию с администратором."
        "state_unavailable", "retry_checkpoint_invalid" -> "Не удалось открыть сохранённые данные NetBird. Проверьте свободное место и перезапустите VPN."
        "cleanup_unconfirmed" -> "Предыдущее подключение ещё не завершено. Обновите статус NetBird."
        else -> "Обновите статус NetBird. Если проблема останется, обратитесь к администратору."
    }
}

/** Cached status and explicit bounded view commands only. Paging never starts
 * diagnostics or reads the provider SDK from the UI. */
@Composable
internal fun NetBirdControls(
    overlay: JSONObject,
    cancel: NetBirdCancellation.Action? = null,
    start: NetBirdStart.Action? = null,
    routeHealth: JSONObject? = null,
    resourceClock: () -> Long = android.os.SystemClock::elapsedRealtime,
    wallClock: () -> Long = System::currentTimeMillis,
    pages: NetBirdPages = rememberNetBirdPages(),
    pager: @Composable (NetBirdPager) -> Unit = { NetBirdPageButtons(it) },
    command: (String, String?) -> Unit,
) {
    if (overlay.opt("configuredInRunningProfile") == false && overlay.opt("active") != true) {
        Text("В текущей конфигурации VPN нет NetBird", Modifier.testTag("netbird-profile-absent"))
        return
    }
    val now = wallClock()
    val snapshotExpired = netBirdExpired(overlay, NetBirdPresentation.snapshotLifetimeMs(overlay))
    val expired = snapshotExpired || netBirdPeerExpired(overlay, now)
    val model = NetBirdPresentation.read(overlay, now, peerExpired = expired, snapshotExpired = snapshotExpired)
    val resources = displayedResources(routeHealth, resourceClock)
    val fresh = recentJob(model, now, resourceClock)
    val service = model.peerService?.let {
        if (fresh || it == NetBirdPresentation.PeerService.PENDING) it else NetBirdPresentation.PeerService.READY
    }
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text("NetBird · ${model.moduleLabel()}", Modifier.testTag("netbird-status"))
        if (model.active == null) Text("Состояние модуля: неизвестно")
        else if (!model.active) Text("Модуль NetBird не активен")
        if (model.tcpPathLabel != null) {
            Text("Выбор группы для новых подключений", Modifier.testTag("netbird-transport-scope"))
        }
        Text(model.transport, Modifier.testTag("netbird-transport"))
        model.tcpPathLabel?.let { path ->
            Text(path, Modifier.testTag("netbird-tcp-path"))
            Text("Открытое TCP-соединение не подтверждает вход в NetBird или рукопожатие с пиром. " +
                "Маршрут каждого пира может отличаться.", Modifier.testTag("netbird-tcp-note"),
                style = MaterialTheme.typography.bodySmall)
        }
        Text("Серверы relay · ${model.relayStatus ?: "н/д"}", Modifier.testTag("netbird-relay"))
        if (overlay.opt("configuredInRunningProfile") == true) {
            val health = OverlayProviderHealth.details("netbird", now) {
                if (expired) null else OverlayProviderHealth.Sample(overlay, resources.target)
            }
            OverlayHealthSummary(health, resources, separateService = service != null)
        } else {
            Text(model.connection, Modifier.testTag("netbird-connection"))
            AssignedResources(resources.target, resources)
        }
        val hint = model.actionHint(overlay)
        if (model.stale) {
            Text(if (hint != null) "Данные о пирах сейчас недоступны."
                else "Статус NetBird устарел или ещё не получен", Modifier.testTag("netbird-freshness"))
        }
        if (hint != null) {
            Text(hint, Modifier.testTag("netbird-action-hint"))
            if (model.reason == "enrollment_rejected" || model.reason == "enrollment_unconfirmed") {
                Text("Для нового пира в локальном профиле нужен файл от администратора с новым именем пира " +
                    "и новым одноразовым ключом. Замены одного ключа недостаточно.",
                    Modifier.testTag("netbird-new-local-peer"), style = MaterialTheme.typography.bodyMedium)
            }
        }
        model.failure?.let { Text("Последняя ошибка NetBird · $it") }
        if (model.failureTruncated == true) Text("Сообщение об ошибке ограничено", Modifier.testTag("netbird-failure-truncated"))
        TextButton(shapes = ButtonDefaults.shapes(), onClick = { command("status", null) }, modifier = Modifier.testTag("netbird-refresh")) {
            Text("Обновить статус NetBird")
        }
        if (fresh) model.echoTotals?.let { c ->
            val noun = if (c.total % 10 == 1 && c.total % 100 != 11) "пира" else "пиров"
            Text("Последняя проверка · ${c.replies + c.noReply} из ${c.total} $noun\n" +
                "Ответили ${c.replies} · без ответа ICMP ${c.noReply} · не проверены ${c.unprobed}",
                Modifier.testTag("netbird-echo-summary"), style = MaterialTheme.typography.bodyMedium)
        }
        NetBirdSection("peers", "Пиры", model.peers, pages.peers, pager, command)
        Text("Путь пира показан отдельно от способа подключения NetBird. Для ICE указаны локальный и удалённый типы кандидатов.")
        for ((index, row) in model.peers.rows.withIndex()) {
            val state = when (row.state) {
                "connected" -> "подключён"
                "connecting" -> "подключается"
                "disconnected" -> "нет соединения"
                else -> "состояние неизвестно"
            }
            val name = (row.fqdn ?: "н/д") + if (row.truncated) " (имя сокращено)" else ""
            Text("$name · ${row.ip ?: "н/д"}\n$state · ${row.peerPath}\n" +
                "Рукопожатие · ${row.handshake ?: "н/д"}\n" +
                "Отправлено ${row.sent ?: "н/д"} Б · получено ${row.received ?: "н/д"} Б",
                Modifier.testTag("netbird-peer-$index"))
        }
        if (model.hasMore) {
            Text("Следующий запуск продолжит проверку по обновлённому списку. Охват показан для текущего задания.",
                Modifier.testTag("netbird-continue"))
        }
        if (service != null) {
            Text(NetBirdPresentation.PEER_SERVICE_NOTICE, Modifier.testTag("netbird-peer-service-note"),
                style = MaterialTheme.typography.bodySmall)
            service.label?.let {
                Text("Сервис NetBird · $it", Modifier.testTag("netbird-peer-service")
                    .semantics { liveRegion = LiveRegionMode.Polite })
            }
        }
        val canRequest = model.canDiagnose && model.cancellableJob == null
        Button(shapes = ButtonDefaults.shapes(), onClick = { if (canRequest) start?.submit?.invoke() },
            enabled = canRequest && start?.enabled == true,
            modifier = Modifier.testTag("netbird-diagnose")) { Text(if (model.hasMore) "Продолжить проверку пиров" else "Проверить пиры NetBird") }
        if (canRequest) {
            val notice = if (start == null) NetBirdStart.Notice.NO_OWNER else start.notice
            notice?.let {
                Text(it.text, Modifier.testTag("netbird-start-status").semantics { liveRegion = LiveRegionMode.Polite })
            }
        }
        cancel?.takeIf { it.job == model.cancellableJob }?.let { action ->
            TextButton(shapes = ButtonDefaults.shapes(), onClick = action.submit, enabled = action.enabled, modifier = Modifier.testTag("netbird-cancel")) {
                Text("Отменить проверку пиров")
            }
            action.notice?.let {
                Text(it.text, Modifier.testTag("netbird-cancel-status").semantics { liveRegion = LiveRegionMode.Polite })
            }
        }
        Text("Проверка пиров: ${model.diagnosticLabel}", Modifier.testTag("netbird-diagnostic-state"))
        model.diagnosticWarning?.let { Text(it, Modifier.testTag("netbird-check-history")) }
        if (model.diagnosticState in setOf("completed", "partial", "cancelled", "no_peers", "unavailable")) {
            val finish = model.finishedAt?.let {
                DateTimeFormatter.ofPattern("dd.MM.yyyy HH:mm:ss xxx", Locale.ROOT)
                    .withZone(ZoneId.systemDefault()).format(it)
            }
            Text(if (finish != null) "Проверка окончена $finish" else "Время окончания проверки неизвестно",
                Modifier.testTag("netbird-check-finished"))
        }
        Text("Отсутствие ответа ICMP не означает, что пир выключен. Ответ пира не подтверждает доступность приложения.",
            Modifier.testTag("netbird-icmp-note"))
        val coverage = model.coverage
        Text(if (coverage == null) "Охват проверки неизвестен" else
            "Проверено ${coverage.checked} из ${coverage.total} · запланировано ${coverage.planned}\n" +
                "Не проверено ${coverage.unprobed} · вне кэша ${coverage.omitted}",
            Modifier.testTag("netbird-coverage"))
        model.probePage?.let { page ->
            val scope = when {
                page.entireRoster -> "По всему списку"
                page.first == page.last -> "На этой странице · пир ${page.first} из ${page.total}"
                else -> "На этой странице · пиры ${page.first}-${page.last} из ${page.total}"
            }
            Text("$scope\nОтветили ${page.replies} · без ответа ICMP ${page.noReply} · без результата ${page.withoutResult}",
                Modifier.testTag("netbird-probe-counts"))
        }
        NetBirdSection("diagnostics", "Результаты", model.diagnostics, pages.diagnostics, pager, command)
        for ((index, row) in model.diagnostics.rows.withIndex()) {
            val name = (row.fqdn ?: "н/д") + if (row.truncated) " (имя сокращено)" else ""
            val label = if (model.diagnosticWarning != null && row.state in setOf("checking", "queued"))
                "состояние проверки неизвестно" else row.probeLabel
            Text("$name · ${row.ip ?: "н/д"}\n$label", Modifier.testTag("netbird-result-$index"))
        }
    }
}

@Composable
internal fun OverlayHealthSummary(health: JSONObject, resources: NetBirdPresentation.ResourceView? = null,
                                  separateService: Boolean = false) {
    if (health.opt("provider") != "netbird" || health.opt("implementation") != "available") return
    val network = if (health.opt("network") == "assigned") "адрес назначен" else "нет свежих данных"
    val control = when (health.opt("control")) {
        "connected" -> "Управление и сигнализация доступны"
        "management_unavailable" -> "Управление недоступно, сигнализация доступна"
        "signal_unavailable" -> "Управление доступно, сигнализация недоступна"
        "unavailable" -> "Управление и сигнализация недоступны"
        else -> "Управление и сигнализация · нет свежих данных"
    }
    val scope = if (health.opt("peerScope") == "page") " на этой странице" else ""
    val path = when (health.opt("peerPath")) {
        "p2p" -> "P2P"
        "relay" -> "relay"
        "mixed" -> "P2P и relay"
        else -> "путь неизвестен"
    }
    val peers = when (health.opt("dataPlane")) {
        "connected_peers" -> "есть подключённые пиры · $path"
        "no_connected_peers" -> "нет подключённых пиров"
        "no_peers" -> "список пуст"
        else -> "путь неизвестен"
    }
    val target = OverlayTarget.entries.firstOrNull { it.wire == health.opt("routes") } ?: OverlayTarget.UNKNOWN
    Text("Сеть NetBird · $network", Modifier.testTag("overlay-network"))
    Text(control, Modifier.testTag("netbird-connection"))
    Text("Пиры$scope · $peers", Modifier.testTag("overlay-peer-path"))
    AssignedResources(target, resources, separateService)
}

@Composable
private fun AssignedResources(target: OverlayTarget, resources: NetBirdPresentation.ResourceView?,
                              separateService: Boolean = false) {
    if (separateService && target == OverlayTarget.UNASSIGNED) return
    val title = when {
        separateService -> "Проверка маршрута NetBird"
        resources?.multiple == true -> "Назначенные ресурсы NetBird"
        else -> "Назначенная цель NetBird"
    }
    Text("$title · ${target.label}", Modifier.testTag("netbird-assigned-target"))
    if (resources == null || resources.target != target) return
    resources.lines.forEachIndexed { index, line ->
        Text(line, Modifier.testTag("netbird-resource-check-$index"))
    }
}

internal class NetBirdPager(val section: String, val previous: (() -> Unit)?, val next: (() -> Unit)?)

@Composable
internal fun NetBirdPageButtons(pager: NetBirdPager) {
    FlowRow {
        TextButton(shapes = ButtonDefaults.shapes(), onClick = pager.previous ?: {},
            enabled = pager.previous != null, modifier = Modifier.testTag("netbird-${pager.section}-prev")) { Text("Назад") }
        TextButton(shapes = ButtonDefaults.shapes(), onClick = pager.next ?: {},
            enabled = pager.next != null, modifier = Modifier.testTag("netbird-${pager.section}-next")) { Text("Далее") }
    }
}

@Composable
private fun NetBirdSection(section: String, title: String, value: NetBirdPresentation.Section,
    slot: MutableState<NetBirdViewRequest?>, pager: @Composable (NetBirdPager) -> Unit,
    command: (String, String?) -> Unit) {
    val view = value.view
    val owner = rememberCoroutineScope()
    var latest by slot
    val current = latest
    // The host can publish a matching page after the UI wait expires. Keep
    // only this section's last ID until its echo, a new tap or owner disposal.
    // A shrinking roster can legitimately clamp the returned page number.
    val confirmed = current != null && view?.request == current.id
    val pending = !confirmed && current?.timedOut == false
    val timedOut = !confirmed && current?.timedOut == true
    if (confirmed) SideEffect {
        if (latest === current) latest = null
    }
    // A queued click also belongs to one displayed page within this owner.
    val frame = remember(slot, section, view?.page, view?.pages, view?.request, current) { Any() }
    val shown by rememberUpdatedState(frame)
    fun request(page: Int) {
        if (!owner.isActive || frame !== shown || page !in 0..63 || latest?.timedOut == false) return
        val next = NetBirdViewRequest(UUID.randomUUID().toString(), page)
        latest = next
        command("netbird-view", JSONObject().put("kind", "overlay-view").put("section", section)
            .put("page", next.page).put("request", next.id).toString())
    }
    val counts = if (view == null) "$title: н/д; показано ${value.rows.size}; общий охват неизвестен" else
        "$title: ${view.total}; показано ${view.shown}; в памяти ${view.retained}; вне кэша ${view.omitted}"
    Text(counts, Modifier.testTag("netbird-$section-counts"))
    if (view == null && value.reported != null) Text("Получено строк: ${value.reported}; вывод ограничен 16 строками. Метаданные страниц не подтверждены.")
    if (view != null && view.total > view.retained && view.retained > 0) {
        Text("В этой части списка · ${view.start + 1}-${view.start + view.retained} из ${view.total}",
            Modifier.testTag("netbird-$section-window"))
    }
    if (view != null) Text("Страница ${if (view.pages == 0) 0 else view.page + 1} из ${view.pages}")
    pager(NetBirdPager(section,
        previous = if (!pending && view != null && view.page > 0) ({ request(view.page - 1) }) else null,
        next = if (!pending && view != null && view.page + 1 < view.pages) ({ request(view.page + 1) }) else null,
    ))
    if (pending) Text("Ожидание страницы", Modifier.testTag("netbird-$section-pending"))
    if (timedOut) Text("Страница пока не подтверждена. Запрос можно повторить вручную.",
        Modifier.testTag("netbird-$section-timeout").semantics { liveRegion = LiveRegionMode.Polite })
}
