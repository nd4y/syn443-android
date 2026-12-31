package io.syn443.android.vpn

import androidx.compose.material3.ButtonDefaults
import android.app.Activity
import android.app.KeyguardManager
import android.Manifest
import android.content.ContentProviderClient
import android.content.ContentResolver
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.util.Base64
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.relocation.BringIntoViewRequester
import androidx.compose.foundation.relocation.bringIntoViewRequester
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.activity.compose.BackHandler
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.listSaver
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.unit.dp
import androidx.core.net.toUri
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.LifecycleOwner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.launch
import org.json.JSONObject

private val controlUri = "content://io.syn443.control".toUri()
private fun Bundle.vpnStatusObject(): JSONObject? =
    getString("json")?.takeIf { getBoolean("ok") }?.let { runCatching { JSONObject(it) }.getOrNull() }

// A stable provider reference can take the UI down with :controller. Scope an
// unstable client to one observation. A failed poll never replays a command.
internal class ControllerReader(private val client: ContentProviderClient) {
    fun status(extras: Bundle? = null) = client.call("status", null, extras)?.vpnStatusObject()
    fun accountStatus() = client.call("auth-status", null, null)
}

internal fun <T> ContentResolver.withControllerReader(read: (ControllerReader) -> T): T? =
    acquireUnstableContentProviderClient(controlUri)?.use { read(ControllerReader(it)) }

// StateStore has no phase before the first VPN command. Only generation zero
// with positive evidence of an idle engine qualifies as that initial state.
internal fun JSONObject.vpnStoppedForAccount(available: Boolean?): Boolean =
    available == true && opt("desiredOn") == false &&
        (opt("phase") == "Off" || (!has("phase") && vpnIntentGeneration() == 0L)) &&
        opt("engineStateKnown") == true && opt("engineActive") == false

/** Main-thread handoff. Only a request still owned by the system dialog
 * survives recreation. A delivered result is consumed by the first resume. */
internal class VpnConsentHandoff(restored: Long = -1L, receiverId: Long = 0L) {
    var pending by mutableLongStateOf(restored)
        private set
    var receiver by mutableLongStateOf(receiverId)
        private set
    private var approved: Long? = null
    private var restoring = restored >= 0

    fun begin(generation: Long, foreground: Boolean): Boolean {
        if (!foreground || generation < 0 || pending >= 0 || approved != null) return false
        pending = generation
        return true
    }

    fun abandon() {
        pending = -1L
        approved = null
        receiver++
    }

    fun result(granted: Boolean, state: Lifecycle.State, unlocked: Boolean, source: Long = receiver): Long? {
        if (source != receiver) return null
        val generation = pending.takeIf { it >= 0 } ?: return null
        pending = -1L
        if (!granted || !unlocked) return null
        if (state == Lifecycle.State.RESUMED) return generation
        // A restored launcher can deliver its saved result during registration.
        if (state == Lifecycle.State.STARTED || restoring && state == Lifecycle.State.CREATED) approved = generation
        return null
    }

    fun lifecycle(event: Lifecycle.Event, foreground: Boolean): Long? {
        // Opening the permission dialog can stop our Activity. Keep its request
        // until a result arrives, but never carry an approval across another stop.
        if (event == Lifecycle.Event.ON_CREATE) return null
        restoring = false
        if (event == Lifecycle.Event.ON_START) return null
        val generation = approved
        approved = null
        return generation?.takeIf { event == Lifecycle.Event.ON_RESUME && foreground }
    }

    companion object {
        val saver = listSaver<VpnConsentHandoff, Long>(
            save = { listOf(it.pending, it.receiver) }, restore = { VpnConsentHandoff(it[0], it[1]) },
        )
    }
}

private class VpnPollResult(val value: JSONObject?, val history: Any?)

// STOP and START can both arrive while Compose has no frames. A Boolean key
// can then reuse a finished effect, or accept a reply from the last visit.
@Composable
internal fun <T> rememberVpnForegroundPoll(
    lifecycle: Lifecycle,
    hidden: () -> Unit,
    opened: suspend (current: () -> Boolean) -> Unit,
    read: suspend () -> T,
    accept: (T) -> Unit,
): () -> Boolean {
    var window by remember(lifecycle) {
        mutableStateOf<Any?>(if (lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) Any() else null)
    }
    val onHidden by rememberUpdatedState(hidden)
    val onOpen by rememberUpdatedState(opened)
    val sample by rememberUpdatedState(read)
    val onReply by rememberUpdatedState(accept)
    DisposableEffect(lifecycle) {
        val observer = LifecycleEventObserver { _, _ ->
            val started = lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)
            if (started && window == null) window = Any()
            if (!started && window != null) {
                window = null
                onHidden()
            }
        }
        lifecycle.addObserver(observer)
        onDispose {
            lifecycle.removeObserver(observer)
            window = null
        }
    }
    val owner = window
    val current = remember(lifecycle, owner) { { owner != null && window === owner } }
    LaunchedEffect(owner) {
        if (!current()) return@LaunchedEffect
        onOpen(current)
        while (current()) {
            val reply = sample()
            if (!current()) break
            onReply(reply)
            delay(1_000)
        }
    }
    return current
}

@Composable
fun VpnControls(
    consentGeneration: Long = -1,
    account: @Composable (Boolean, @Composable () -> Unit) -> Unit,
) {
    val context = LocalContext.current
    var homeStatus by remember { mutableStateOf(VpnHomeStatus()) }
    val status = homeStatus.status
    val statusAvailable = homeStatus.available
    var message by remember { mutableStateOf("") }
    var detailsOpen by rememberSaveable { mutableStateOf(false) }
    var historyView by remember { mutableStateOf(Any()) }
    var currentHistoryView by remember { mutableStateOf<Any?>(null) }
    var revealOnOpen by remember { mutableStateOf(false) }
    val resources = remember { mutableStateOf<String?>(null) }
    var exits by remember { mutableStateOf<JSONObject?>(null) }
    var exitsBusy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val lifecycle = (context as LifecycleOwner).lifecycle
    val displayedCheckContext=status.optJSONObject("routeHealth")?.optString("checkContext").orEmpty()
    val netBirdPages = rememberNetBirdPages(status)
    val displayedNetBird = if (detailsOpen && statusAvailable == true) NetBirdCommandOwner.read(status) else null
    fun command(method: String, arg: String? = null): Bundle? {
        val extras = when {
            method == "netbird-view" -> displayedNetBird?.viewExtras() ?: return null
            method == "routes-check" && arg != null -> Bundle().apply { putString("checkContext", displayedCheckContext) }
            else -> null
        }
        val result = runCatching { context.contentResolver.call(controlUri, method, arg, extras) }.getOrNull()
        val accepted = result?.takeIf { it.getBoolean("ok") }
        message = when {
            accepted == null -> "Не удалось выполнить команду"
            method == "policy-refresh" -> {
                val reply=accepted.getString("json")?.let { runCatching { JSONObject(it) }.getOrNull() }
                if(reply?.opt("admitted")==false) "Проверка уже выполняется или выполнялась недавно"
                else "Запрошено обновление политики"
            }
            method == "routes-cancel-manual" -> "Запрошена отмена проверки маршрута"
            method == "routes-check" && arg != null -> "Запрошена проверка маршрута"
            else -> ""
        }
        return accepted
    }
    fun updateIntent(reply: Bundle) {
        val accepted = reply.vpnStatusObject() ?: return
        homeStatus = homeStatus.afterIntent(accepted)
    }
    fun readStatus(includeHistory: Boolean = false, retryHistory: Boolean = false): JSONObject? = runCatching {
        val extras = if (includeHistory) Bundle().apply {
            putBoolean("includeRouteFailureHistory", true)
            putBoolean("includeSlowEngineStop", true)
            putBoolean("includeRouteReplies", true)
            putBoolean("retryRouteFailureHistory", retryHistory)
        } else null
        context.contentResolver.withControllerReader { it.status(extras) }
    }.getOrNull()
    val notifications = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (!granted) message = "Уведомления VPN отключены в Android"
    }
    fun askNotifications() {
        if (Build.VERSION.SDK_INT >= 33 && ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED)
            notifications.launch(Manifest.permission.POST_NOTIFICATIONS)
    }
    val handoff = rememberSaveable(saver = VpnConsentHandoff.saver) { VpnConsentHandoff() }
    var tileConsentHandled by rememberSaveable { mutableStateOf(-1L) }
    fun unlocked() = context.getSystemService(KeyguardManager::class.java)?.isDeviceLocked == false
    fun isForeground() = lifecycle.currentState == Lifecycle.State.RESUMED && unlocked()
    fun resumeConsent(generation: Long) {
        // The controller rechecks the OS grant, intent generation and policy.
        val resumed = command("resume", generation.toString())
        if (resumed != null) {
            updateIntent(resumed)
            if (resumed.vpnStatusObject()?.optString("phase") != "NeedsAction") askNotifications()
        } else message = "Проверьте состояние VPN. Если требуется разрешение, нажмите «Разрешить VPN»."
    }
    DisposableEffect(lifecycle, handoff) {
        val observer = LifecycleEventObserver { _, event ->
            handoff.lifecycle(event, event == Lifecycle.Event.ON_RESUME && isForeground())?.let(::resumeConsent)
        }
        lifecycle.addObserver(observer)
        onDispose { lifecycle.removeObserver(observer) }
    }
    val receiver = handoff.receiver
    val consent by rememberUpdatedState(key(receiver) {
        rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            if (receiver != handoff.receiver || handoff.pending < 0) return@rememberLauncherForActivityResult
            val granted = result.resultCode == Activity.RESULT_OK
            if (!granted) message = "Нужно разрешение Android на VPN"
            handoff.result(granted, lifecycle.currentState, unlocked(), receiver)?.let(::resumeConsent)
        }
    })
    fun requestConsent(generation: Long): Boolean {
        if (!handoff.begin(generation, isForeground())) return false
        try {
            val intent = VpnService.prepare(context)
            if (intent == null) handoff.result(true, lifecycle.currentState, unlocked())?.let(::resumeConsent)
            else consent.launch(intent)
        } catch (_: RuntimeException) {
            handoff.abandon()
            message = "Откройте системное разрешение VPN ещё раз"
        }
        return true
    }
    val importer = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            scope.launch {
                val bytes = withContext(Dispatchers.IO) { runCatching {
                    context.contentResolver.openInputStream(uri)?.use { input ->
                        val buffer = ByteArray(262_145)
                        var size = 0
                        while (size < buffer.size) {
                            val count = input.read(buffer, size, buffer.size - size)
                            if (count < 0) break
                            check(count > 0) { "input made no progress" }
                            size += count
                        }
                        buffer.copyOf(size)
                    }
                }.getOrNull() }
                if (bytes != null && bytes.size <= 262_144) command("import", Base64.encodeToString(bytes, Base64.NO_WRAP))
                else message = "Не удалось прочитать конфигурацию"
            }
        }
    }
    fun finishConnect(accepted: Bundle) {
        val state = accepted.vpnStatusObject() ?: return
        if (state.pendingPolicyConnectId() != null) return
        updateIntent(accepted)
        when (state.optString("phase")) {
            "NeedsPermission" -> state.vpnIntentGeneration()?.let(::requestConsent)
            "NeedsAction" -> Unit
            else -> askNotifications()
        }
    }
    val inView = rememberVpnForegroundPoll(
        lifecycle,
        hidden = { homeStatus = homeStatus.awaitingPoll() },
        opened = { current ->
            // Opening UI is never Connect, including after an Android Force stop.
            val generation = withContext(Dispatchers.IO) { readStatus()?.vpnIntentGeneration() }
            if (generation != null && current()) withContext(Dispatchers.IO) {
                if (current()) runCatching { context.contentResolver.call(controlUri, "foreground-open", generation.toString(), null) }
                Unit
            }
        },
        read = {
            val history = historyView.takeIf { detailsOpen }
            val retryHistory = history != null && currentHistoryView !== history
            val reply = withContext(Dispatchers.IO) { readStatus(history != null, retryHistory) }
            VpnPollResult(reply, history)
        },
        accept = { reply ->
            homeStatus = homeStatus.afterPoll(reply.value)
            currentHistoryView = reply.history?.takeIf { detailsOpen && historyView === it }
            val foreground = isForeground()
            // An ordinary status read has no effect without the unconsumed
            // receipt from a tap and a current permit. The Activity owns start.
            val pending = homeStatus.status.readyPolicyConnectId(homeStatus.available == true && foreground)
            if (pending != null) {
                command("connect-renewed", pending)?.let(::finishConnect)
            }
            if (foreground && homeStatus.available == true && consentGeneration >= 0 &&
                consentGeneration != tileConsentHandled && homeStatus.status.opt("desiredOn") == true &&
                homeStatus.status.vpnIntentGeneration() == consentGeneration &&
                homeStatus.status.optString("phase") == "NeedsPermission" && requestConsent(consentGeneration)) {
                tileConsentHandled = consentGeneration
            }
        },
    )
    val visible = inView()
    fun requestConnect() {
        val accepted = command("connect")
        if (accepted == null) {
            message = "Подключение недоступно. Проверьте вход и конфигурацию VPN."
            return
        }
        finishConnect(accepted)
    }
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        val desiredOn = status.opt("desiredOn") as? Boolean
        val phase = status.optString("phase")
        val reason = status.optString("reason")
        val policy = status.optJSONObject("policy")
        val accountPolicyBlocked = status.hasBlockedAccountPolicy()
        val waitingForPolicy = statusAvailable == true && status.pendingPolicyConnectId() != null
        account(status.vpnStoppedForAccount(statusAvailable)) {
            VpnStatusSummary(status, statusAvailable, accountPolicyBlocked, showIntent = true)
            if (statusAvailable==true && desiredOn==true) NetworkModeControls(status.optJSONObject("physicalLink")?.optJSONObject("modeSelection")) { stamp, mode, minutes ->
                command("network-mode","$stamp|$mode|$minutes")
            }
            VpnPrimaryAction(
                desiredOn = desiredOn,
                connectEnabled = statusAvailable == true && (!accountPolicyBlocked || status.optBoolean("policyConnectAvailable")),
                onConnect = ::requestConnect,
                onStop = { command("disconnect")?.let(::updateIntent) },
                waitingForPolicy = waitingForPolicy,
            )
            TextButton(shapes = ButtonDefaults.shapes(), onClick = {
                context.startActivity(android.content.Intent(context, io.syn443.android.chat.SupportActivity::class.java)
                    .putExtra(io.syn443.android.chat.SupportActivity.REPORT_PROBLEM, true)
                    .addFlags(android.content.Intent.FLAG_ACTIVITY_REORDER_TO_FRONT or android.content.Intent.FLAG_ACTIVITY_SINGLE_TOP))
            }, modifier = Modifier.testTag("report-problem")) { Text("Сообщить о проблеме") }
            if (statusAvailable == true && desiredOn == true) {
                if (phase == "NeedsPermission") {
                    if (handoff.pending >= 0) TextButton(shapes = ButtonDefaults.shapes(), onClick = {
                        // Retire the lost dialog's launcher before accepting a new generation.
                        handoff.abandon()
                        tileConsentHandled = consentGeneration
                        message = "Нажмите «Разрешить VPN», чтобы повторить запрос."
                    }) { Text("Сбросить запрос разрешения VPN") }
                    else TextButton(shapes = ButtonDefaults.shapes(), onClick = {
                        status.vpnIntentGeneration()?.let(::requestConsent)
                    }) { Text("Разрешить VPN") }
                }
                if (phase == "NeedsAction" && (status.optBoolean("resumeRequired") || reason == "os_start_restricted"))
                    TextButton(shapes = ButtonDefaults.shapes(), onClick = ::requestConnect) { Text("Возобновить подключение") }
            }
            VpnPortalGuidance(status, statusAvailable)
            val next = maxOf(status.optLong("nextWallMs"), status.optLong("policyRetryAt"))
            if (statusAvailable == true && desiredOn == true && next > System.currentTimeMillis())
                Text("Повтор не ранее чем через ${(next - System.currentTimeMillis()) / 1_000} с, при доступной сети")
            if (message.isNotEmpty()) Text(message, Modifier.semantics { liveRegion = LiveRegionMode.Polite })
        }
        fun closeDetails() {
            detailsOpen = false
            revealOnOpen = false
            historyView = Any()
            currentHistoryView = null
        }
        BackHandler(enabled = detailsOpen, onBack = ::closeDetails)
        TextButton(shapes = ButtonDefaults.shapes(),
            onClick = {
                revealOnOpen = !detailsOpen
                detailsOpen = !detailsOpen
                historyView = Any()
                currentHistoryView = null
            },
            modifier = Modifier.testTag("vpn-details").semantics {
                stateDescription = if (detailsOpen) "Раскрыто" else "Свёрнуто"
            },
        ) { Text(if (detailsOpen) "Скрыть диагностику" else "Маршруты и диагностика") }
        if (detailsOpen) {
            val heading = remember { BringIntoViewRequester() }
            var headingPlaced by remember { mutableStateOf(false) }
            VpnSnapshotDiagnostics(status, statusAvailable, netBirdPages = netBirdPages,
                showRouteHistory = currentHistoryView === historyView, routeHeading = {
                RouteHeading(Modifier.bringIntoViewRequester(heading).onGloballyPositioned { headingPlaced = true })
            }) { method, arg ->
                command(method, arg)
            }
            // Only the tap requests a reveal. Polls and restored scroll positions keep their place.
            if (revealOnOpen && headingPlaced) LaunchedEffect(Unit) { heading.bringIntoView() }
            // Keep the receiver composed while the local document picker covers this Activity.
            if (policy?.opt("managed") == false && phase != "NeedsUnlock") {
                LocalRouteControls(controlUri, visible && statusAvailable == true, status.vpnIntentGeneration(),
                    desiredOn == true, status.optString("configRevision"), status.optLong("networkEpoch"),
                    status.opt("engineStateKnown") == true && status.opt("engineActive") == true, inView = inView) {
                    runCatching { importer.launch(arrayOf("application/json", "text/plain")) }
                        .onFailure { message = "Не удалось открыть выбор файла конфигурации." }
                }
            }
            if (visible && statusAvailable == true && phase != "NeedsUnlock") {
                key(status.optString("configRevision"), status.optLong("generation"), status.optLong("networkEpoch"),
                    policy?.optString("source"), policy?.optString("phase"), policy?.optString("activeRevision"),
                    policy?.optString("desiredRevision"), policy?.optString("activationGeneration")) {
                    ManualRouteControl(status.optJSONObject("routeHealth")) { query ->
                        withContext(Dispatchers.IO) {
                            context.contentResolver.call(controlUri, "route-explain", query, null)
                                ?.takeIf { it.getBoolean("ok") }?.let { reply ->
                                    reply.getString("description")?.let { ManualRouteAnswer(it, reply.getString("outbound"), reply.getString("revision")) }
                                }
                        }
                    }
                }
            }
            val view = historyView
            key(view) {
                ResourceSnapshotControls(resources, current = { inView() && detailsOpen && view === historyView }) {
                    message = "Не удалось получить показатели ресурсов"
                }
            }
            Button(shapes = ButtonDefaults.shapes(), onClick = {
                if (Build.VERSION.SDK_INT < 30) {
                    exits = EngineExitDiagnostics.snapshot(context)
                } else {
                    exitsBusy = true
                    scope.launch {
                        exits = withContext(Dispatchers.IO) { runCatching {
                            val result = context.contentResolver.call(controlUri, "engine-exits", null, null)
                            check(result?.getBoolean("ok") == true)
                            JSONObject(checkNotNull(result?.getString("json")))
                        }.getOrElse { EngineExitDiagnostics.unavailable() } }
                        exitsBusy = false
                    }
                }
            }, enabled = !exitsBusy, modifier = Modifier.testTag("exit-refresh")) { Text("Причины завершения VPN") }
            exits?.let { report ->
                val entries = report.getJSONArray("exits")
                val heading = when (report.optString("state")) {
                    "unsupported" -> "Эта версия Android не предоставляет историю завершений"
                    "unavailable" -> "История завершений временно недоступна"
                    else -> if (entries.length() == 0) "Завершения движка не зарегистрированы" else "Последние завершения движка"
                }
                Text(heading, Modifier.testTag("exit-status"))
                for (i in 0 until entries.length()) {
                    val item = entries.getJSONObject(i)
                    val reason = when (item.optString("kind")) {
                        "native_crash" -> "Авария VPN-движка"
                        "java_crash" -> "Ошибка процесса VPN"
                        "signal" -> "Завершение сигналом ОС"
                        "self_exit" -> "Процесс завершился самостоятельно"
                        "low_memory" -> "Недостаточно памяти"
                        "anr" -> "Процесс не отвечал"
                        "os_request" -> "Завершён системой или пользователем"
                        else -> "Другая причина"
                    }
                    val date = java.text.DateFormat.getDateTimeInstance().format(java.util.Date(item.getLong("at")))
                    Text("$date: $reason")
                }
            }
        }
    }
}

// A provider call already running on IO can outlive its cancelled UI owner.
// Serialize the reads across replacement panels without blocking the main thread.
private val resourceMeasurement = Mutex()

@Composable
private fun ResourceSnapshotControls(
    snapshot: MutableState<String?>,
    current: () -> Boolean,
    onFailure: () -> Unit,
) {
    val context = LocalContext.current
    val resolver = context.applicationContext.contentResolver
    val lifecycle = (context as LifecycleOwner).lifecycle
    val scope = rememberCoroutineScope()
    var request by remember { mutableStateOf<Any?>(null) }
    DisposableEffect(lifecycle) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP) request = null
        }
        lifecycle.addObserver(observer)
        onDispose { lifecycle.removeObserver(observer) }
    }

    fun measure() {
        if (request != null || !current()) return
        val ticket = Any()
        request = ticket
        scope.launch {
            val result = resourceMeasurement.withLock {
                if (!isActive || request !== ticket || !current()) return@launch
                withContext(Dispatchers.IO) {
                    runCatching {
                        val reply = resolver.call(controlUri, "resources", null, null)
                        check(reply?.getBoolean("ok") == true)
                        resourceSnapshotText(JSONObject(checkNotNull(reply?.getString("json"))))
                    }.getOrNull()
                }
            }
            if (!isActive || request !== ticket || !current()) return@launch
            request = null
            snapshot.value = result
            if (result == null) onFailure()
        }
    }

    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Button(shapes = ButtonDefaults.shapes(), onClick = ::measure, enabled = request == null,
            modifier = Modifier.testTag("resource-refresh")) { Text("Измерить ресурсы") }
        snapshot.value?.let { text ->
            Text("Ресурсы: снимок по запросу, без фонового сбора", Modifier.testTag("resource-status"))
            Text(text, Modifier.testTag("resource-sample"))
        }
    }
}

private fun resourceSnapshotText(snapshot: JSONObject): String = buildString {
    append("Возраст при запросе: ${snapshot.optLong("sampleAgeMs")} мс. CPU: 100% = одно логическое ядро. Это не замер батареи.")
    val processes = snapshot.getJSONArray("processes")
    for (i in 0 until processes.length()) {
        val process = processes.getJSONObject(i)
        val role = if (process.getString("role") == "controller") "Контроллер" else "Движок"
        append('\n')
        if (process.getString("state") != "available") append("$role: показатели недоступны (${process.getString("state")})")
        else {
            val rss = if (process.isNull("rssBytes")) "н/д" else "${process.getLong("rssBytes") / 1_048_576} MiB"
            val window = process.getJSONObject("window")
            val cpu = if (window.isNull("cpuPermille")) "нужно два измерения с интервалом от 30 с" else "${window.getLong("cpuPermille") / 10.0}% за ${window.getLong("elapsedMs") / 1000} с"
            append("$role: RSS $rss; CPU $cpu; потоки ${process.opt("threads")}; дескрипторы ${process.opt("fileDescriptors")}")
        }
    }
}

@Composable
internal fun VpnSnapshotDiagnostics(status: JSONObject, available: Boolean?,
    showRouteHistory: Boolean = false, routeHeading: @Composable () -> Unit = { RouteHeading() },
    netBirdPages: NetBirdPages = rememberNetBirdPages(status),
    command: (String, String?) -> Unit) {
    val locked = available == true && status.opt("phase") == "NeedsUnlock"
    if (available != true || locked) {
        routeHeading()
        val message = when {
            locked -> "Разблокируйте телефон, чтобы увидеть диагностику VPN"
            available == null -> "Проверяем доступность диагностики"
            else -> "Текущая диагностика VPN недоступна"
        }
        Text(message, Modifier.testTag("vpn-diagnostics-unknown").semantics { liveRegion = LiveRegionMode.Polite })
        val context = LocalContext.current
        SystemVpnProtection(null) { context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS)) }
        return
    }
    RouteControls(status, routeHeading, command)
    if (showRouteHistory) SlowEngineStop.label(status.optJSONObject("slowEngineStop"))?.let {
        Text(it, Modifier.testTag("slow-engine-stop"))
    }
    if (status.opt("desiredOn") == true) {
        PhysicalLinkDetails(
            status.optJSONObject("physicalLink"),
            // Older snapshots only reported the warning in physicalLink.
            showOverlapWarning = status.canShowWifiOverlap(available) && !status.has("netBirdWifiOverlap"),
        )
        for (detail in internetCheckFailures(status.optJSONObject("internetChecks"))) Text(detail)
    }
    if (status.optBoolean("testHealth")) Text("ТЕСТОВЫЙ СТЕНД: синтетический HTTP, проверка TLS не выполняется")
    val reason = status.optString("reason")
    if (reason.isNotEmpty()) Text("Диагностика: $reason")
    val policy = status.optJSONObject("policy")
    if (policy?.optBoolean("managed") == true) {
        val policyPhase = policy.optString("phase")
        val accountPolicy = policy.optString("source") == "account"
        val policyReason = policy.optString("reason")
        Text("Политика: $policyPhase", Modifier.testTag("policy-status"))
        val historicalFailures = policy.opt("historicalRouteFailures") as? Int
        if (showRouteHistory && accountPolicy && historicalFailures != null && historicalFailures in 0..RouteFailureHistory.MAX_RECORDS) {
            Text("Сохранено подтверждённых сбоев за последние 7 суток - $historicalFailures",
                Modifier.testTag("route-failure-history"))
        }
        Text("Желаемая: ${policy.optString("desiredRevision", "-")}; активная: ${policy.optString("activeRevision", "-")}; рабочая: ${policy.optString("lastKnownGoodRevision", "-")}")
        if (accountPolicy && policyPhase == "prepared" && policy.has("rollbackLeaseConfirmed")) {
            val rollback = if (policy.opt("rollbackLeaseConfirmed") == true) "Срок разрешения на возврат покрывает проверку при запуске сейчас"
                else "Возможность возврата к рабочей политике не подтверждена"
            Text(rollback, Modifier.testTag("policy-rollback-preflight"))
            Text("Доступ к панели после изменения пока неизвестен", Modifier.testTag("policy-management-preflight"))
        }
        if (accountPolicy && policyPhase == "rolled_back") {
            val failure = when (policyReason) {
                "activation_deadline" -> "Истёк срок проверки политики"
                "interrupted_activation" -> "Применение политики было прервано"
                "candidate_expired_or_revoked" -> "Разрешение на новую политику истекло или было отозвано"
                "required_route_failed" -> "Обязательный маршрут не прошёл проверку"
                "native_activation_failed" -> "Движок не смог применить новую политику"
                else -> "Новая политика не прошла проверку"
            }
            Text(failure, Modifier.testTag("policy-rollback-result"))
        } else if (policyReason.isNotEmpty()) Text("Политика: $policyReason")
        Button(shapes = ButtonDefaults.shapes(), enabled = status.optBoolean("desiredOn") || accountPolicy,
            onClick = { command("policy-refresh", null) }) { Text("Проверить обновление политики") }
    }
    val cancel = NetBirdCancellation.shared(LocalContext.current).action(status)
    val start = NetBirdStart.shared(LocalContext.current).action(status)
    status.optJSONObject("netbird")?.let { overlay ->
        key(status.opt("configRevision"), status.opt("generation"), status.opt("networkEpoch")) {
            NetBirdControls(overlay, cancel, start, status.optJSONObject("routeHealth"),
                pages = netBirdPages, command = command)
        }
    }
}

@Composable
internal fun VpnPortalGuidance(status: JSONObject, available: Boolean?) {
    if (available != true || status.optString("phase") != "NoNetwork" || status.optString("reason") != "captive_portal") return
    val message = if (status.optJSONObject("osPolicy")?.optBoolean("lockdown") == true)
        "Android блокирует подключения без VPN. Если системный вход в Wi-Fi недоступен, выберите другую сеть или обратитесь к администратору."
    else "Откройте системное уведомление о входе в Wi-Fi. SYN443 продолжит подключение после входа."
    Text(message, Modifier.testTag("wifi-portal-help").semantics { liveRegion = LiveRegionMode.Polite })
}

// The last snapshot may remain in memory between polls. Only a current
// observation can describe the selected link, including before engine startup.
private fun JSONObject.canShowWifiOverlap(available: Boolean?) =
    available == true && (vpnIntentGeneration() ?: 0L) > 0L && opt("desiredOn") == true &&
        (vpnNetworkEpoch() ?: 0L) > 0L && (!has("resumeRequired") || opt("resumeRequired") == false) &&
        when (opt("phase")) {
            "Starting", "Connecting", "Recovering", "Online", "Degraded" -> true
            else -> false
        }

@Composable
internal fun VpnStatusSummary(
    status: JSONObject, available: Boolean?, accountPolicyBlocked: Boolean, showIntent: Boolean = false,
) {
    val known = status.optBoolean("engineStateKnown")
    val active = status.optBoolean("engineActive")
    val phase = status.optString("phase")
    val label = if (showIntent) vpnStatusDetail(status, available, accountPolicyBlocked)
        else vpnStatusLabel(status, available, accountPolicyBlocked)
    if (showIntent) {
        val heading = when (status.opt("desiredOn")) {
            true -> "VPN включён"
            false -> "VPN выключен"
            else -> "VPN"
        }
        Text(heading, Modifier.testTag("vpn-intent").semantics {
            if (label == null) liveRegion = LiveRegionMode.Polite
        }, style = MaterialTheme.typography.titleMedium)
    }
    if (label != null) {
        Text(label, Modifier.testTag("vpn-status").semantics { liveRegion = LiveRegionMode.Polite })
    }
    if (status.canShowWifiOverlap(available) && status.opt("netBirdWifiOverlap") == true) {
        NetBirdWifiOverlapWarning(Modifier.testTag("vpn-netbird-overlap").semantics {
            liveRegion = LiveRegionMode.Polite
        })
    }
    if (available == true && status.opt("desiredOn") == true && known && active &&
        phase in setOf("Online", "Degraded", "Recovering")) {
        val overlay = status.optJSONObject("netbird")
        if (overlay?.opt("configuredInRunningProfile") == true) {
            val summary = if (overlay.opt("phase") == "Started" && netBirdPeerExpired(overlay, System.currentTimeMillis()))
                NetBirdConnectionState.UNKNOWN else OverlayProviderHealth.netBirdState(overlay)
            Text(summary.label, Modifier.testTag("vpn-netbird-summary").semantics { liveRegion = LiveRegionMode.Polite })
        }
    }
}

@Composable
internal fun VpnPrimaryAction(desiredOn: Boolean?, connectEnabled: Boolean, onConnect: () -> Unit, onStop: () -> Unit,
    waitingForPolicy: Boolean = false) {
    if (desiredOn == true || waitingForPolicy) {
        FilledTonalButton(shapes = ButtonDefaults.shapes(), onClick = onStop, modifier = Modifier.fillMaxWidth().heightIn(min = ButtonDefaults.MediumContainerHeight).testTag("vpn-disconnect")) {
            Text(if (waitingForPolicy) "Отменить подключение" else "Отключить")
        }
    } else {
        Button(shapes = ButtonDefaults.shapes(), onClick = onConnect, enabled = desiredOn == false && connectEnabled,
            modifier = Modifier.fillMaxWidth().heightIn(min = ButtonDefaults.MediumContainerHeight).testTag("vpn-connect")) { Text("Подключиться") }
    }
}
