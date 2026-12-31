package io.syn443.android.vpn

import android.Manifest
import android.content.BroadcastReceiver
import android.content.ContentResolver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.database.ContentObserver
import android.location.LocationManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.provider.Settings
import androidx.activity.compose.LocalActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.ScrollState
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.*
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.LifecycleOwner
import io.syn443.identity.SubscriptionLimits
import java.io.OutputStream
import java.security.MessageDigest
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Base64
import java.util.Locale
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONArray
import org.json.JSONObject

private val routeDigest = Regex("[0-9a-f]{64}")
private fun digestOf(value: ByteArray): String {
    val digest = MessageDigest.getInstance("SHA-256").digest(value)
    return try { digest.joinToString("") { "%02x".format(Locale.ROOT, it) } }
    finally { digest.fill(0) }
}

internal fun localRouteError(code: String): String = when (code) {
    "invalid_document" -> "В файле есть неподдерживаемые настройки. Проверьте исходные правила."
    "mesh_identity_unavailable" -> "Не удалось проверить сохранённые данные пира NetBird. Маршруты не изменены. Обратитесь к администратору."
    "mesh_identity_conflict" -> "Для сохранения пира NetBird укажите прежнее имя, метку выхода и точный URL сервера. Для нового пира выберите другое имя."
    "package_mismatch" -> "Список приложений на телефоне не совпадает с файлом. Проверьте приложения и повторите импорт."
    "managed" -> "Маршруты назначает администратор. Локальные изменения недоступны."
    "busy" -> "VPN или настройки ещё меняются. Дождитесь завершения операции."
    "stale" -> "Настройки изменились. Нажмите «Обновить статус» и повторите действие."
    "unavailable" -> "Локальные маршруты сейчас недоступны. Нажмите «Обновить статус»."
    "selection_unavailable" -> "Не удалось проверить сохранённый выбор групп. Повторно импортируйте проверенный файл маршрутов."
    "selection_failed" -> "Не удалось переключить маршрут. Проверьте текущий выбор в группе."
    "subscription_revoked" -> "Доступ к подписке отозван. Способ обновления не изменён."
    "operation_failed" -> "Не удалось подтвердить изменение. Нажмите «Обновить статус» и проверьте настройки."
    else -> "Не удалось проверить настройки маршрутов. Попробуйте ещё раз."
}

private const val RESTART_LOCAL_TRANSFER = "Для повторного переноса создайте новый ключ и зашифруйте файл заново."

// Only for a finished transfer. Retrying a state read in the open dialog
// keeps its original recipient, reviewed bytes and deadline.
internal fun closedTransferMessage(code: String): String {
    val reason = when (code) {
        "stale" -> "Настройки изменились. Нажмите «Обновить статус» и проверьте текущую конфигурацию."
        "busy" -> "Дождитесь завершения изменений и убедитесь, что VPN в SYN443 выключен."
        "managed" -> return localRouteError(code)
        else -> localRouteError(code)
    }
    return "$reason $RESTART_LOCAL_TRANSFER"
}

// Empty means no engine configuration is being replaced. The token stays
// private to this in-memory review. A partial or contradictory pair is invalid.
private val replacementToken = Regex("[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
private fun JSONObject.engineReplacement(): String? {
    if (!has("replacesEngineConfig") && !has("replacementReview")) return ""
    if (opt("installed") != false || opt("replacesEngineConfig") != true) return null
    return (opt("replacementReview") as? String)?.takeIf(replacementToken::matches)
}

// Returning to an interrupted peer must be reviewed independently, even
// when a second picker submits exactly the same bytes and route digest.
private fun JSONObject.recoveryOwner(): String? {
    val recovering = optJSONObject("meshPreview")?.opt("registration") == "recovery"
    if (!recovering) return if (has("recoveryReview")) null else ""
    return (opt("recoveryReview") as? String)?.takeIf(replacementToken::matches)
}

internal object LocalRoutePicker : ActivityResultContracts.OpenDocument() {
    override fun createIntent(context: Context, input: Array<String>): Intent =
        super.createIntent(context, input).addCategory(Intent.CATEGORY_OPENABLE).putExtra(Intent.EXTRA_LOCAL_ONLY, true)
}

internal object LocalRecipientDocument : ActivityResultContracts.CreateDocument("text/plain") {
    override fun createIntent(context: Context, input: String): Intent {
        require(routeDigest.matches(input))
        return super.createIntent(context, "syn443-recipient-${input.take(12)}.txt")
            .addCategory(Intent.CATEGORY_OPENABLE).putExtra(Intent.EXTRA_LOCAL_ONLY, true)
    }
}

// No plaintext, recipient or pending confirmation enters saved state. Closing a screen
// also retires work that is still in the picker, key generator or preview provider.
internal class LocalRouteTransfer(private val elapsedMs: () -> Long = SystemClock::elapsedRealtime) : AutoCloseable {
    private val started = elapsedMs()
    private var last = started
    private var recipient: LocalRouteEnvelope? = null
    private class Pending(val bytes: ByteArray, val replacement: String, val recovery: String)
    private var pending: Pending? = null
    private var closed = false
    private var opened = false

    @Synchronized fun remainingMs(): Long {
        if (closed) return 0L
        val now = elapsedMs()
        val age = now - started
        if (started < 0 || now < last || age !in 0L until 600_000L) {
            close()
            return 0L
        }
        last = now
        return 600_000L - age
    }

    fun createRecipient(): String {
        check(remainingMs() > 0)
        val candidate = LocalRouteEnvelope(elapsedMs)
        synchronized(this) {
            if (remainingMs() == 0L || recipient != null || pending != null || opened) {
                candidate.close()
                error("transfer_closed")
            }
            recipient = candidate
            return candidate.publicKey
        }
    }

    @Synchronized private fun publicRecipient(): String {
        check(!closed && !opened && pending == null && remainingMs() > 0)
        return checkNotNull(recipient).publicKey
    }

    fun writePublicKey(target: Uri, open: (Uri) -> OutputStream?) {
        require(target.scheme == ContentResolver.SCHEME_CONTENT && !target.authority.isNullOrBlank())
        val key = publicRecipient()
        // Opening a document can block. Recheck this same session before writing any bytes.
        checkNotNull(open(target)).use { output ->
            check(publicRecipient() == key)
            val bytes = key.toByteArray(Charsets.US_ASCII)
            try { output.write(bytes) } finally { bytes.fill(0) }
        }
        check(publicRecipient() == key)
    }

    fun preview(blob: ByteArray, call: (String, Bundle) -> JSONObject): JSONObject {
        val raw = try {
            val key = synchronized(this) {
                check(!opened && remainingMs() > 0)
                opened = true
                checkNotNull(recipient)
            }
            key.open(blob)
        } finally {
            blob.fill(0)
        }
        return review(raw, call)
    }

    internal fun review(raw: ByteArray, call: (String, Bundle) -> JSONObject): JSONObject {
        var kept = false
        try {
            synchronized(this) { check(remainingMs() > 0 && pending == null) }
            val digest = digestOf(raw)
            // The controller clears its input on return. Do not rely on Binder having copied it.
            val sent = raw.copyOf()
            val reply = try {
                check(remainingMs() > 0)
                call("preview", Bundle().apply { putByteArray("data", sent) })
            } finally { sent.fill(0) }
            synchronized(this) {
                check(remainingMs() > 0 && pending == null)
                if (reply.opt("ok") != true) return reply
                require(reply.opt("digest") == digest)
                requireNotNull(meshPreviewText(reply))
                pending = Pending(raw, requireNotNull(reply.engineReplacement()), requireNotNull(reply.recoveryOwner()))
                kept = true
            }
            return reply
        } finally {
            if (!kept) raw.fill(0)
        }
    }

    fun install(digest: String, call: (String, Bundle) -> JSONObject): JSONObject {
        val reviewed = synchronized(this) {
            check(remainingMs() > 0)
            checkNotNull(pending).also { pending = null }
        }
        val raw = reviewed.bytes
        try {
            require(digest == digestOf(raw))
            val extras = Bundle().apply {
                putByteArray("data", raw)
                putString("digest", digest)
                if (reviewed.recovery.isNotEmpty()) putString("recoveryReview", reviewed.recovery)
                if (reviewed.replacement.isNotEmpty()) {
                    putBoolean("replacesEngineConfig", true)
                    putString("replacementReview", reviewed.replacement)
                }
            }
            check(remainingMs() > 0)
            val result = call("install", extras)
            check(remainingMs() > 0)
            return result
        } finally {
            raw.fill(0)
        }
    }

    @Synchronized override fun close() {
        closed = true
        recipient?.close()
        recipient = null
        pending?.bytes?.fill(0)
        pending = null
    }
}

private fun ContentResolver.localRoutes(uri: Uri, action: String, extras: Bundle?): JSONObject {
    return try {
        JSONObject(checkNotNull(call(uri, "local-routes", action, extras)?.getString("json")))
    } catch (_: Exception) {
        JSONObject().put("ok", false).put("error", if (action == "state") "unavailable" else "operation_failed")
    } finally {
        extras?.remove("data")
    }
}

@Composable
internal fun LocalMeshRegistration(enrolled: Boolean) {
    // The local receipt survives offline operation and cannot prove that the
    // remote service still accepts the peer or that any peer is reachable.
    Text(if (enrolled) "Одноразовый ключ NetBird удалён после регистрации. Текущее соединение проверяйте в диагностике."
        else "Регистрация NetBird пока не подтверждена. Проверьте статус NetBird при включённом VPN.",
        Modifier.testTag("local-mesh-registration"), style = MaterialTheme.typography.bodyMedium)
}

internal fun canRetryLocalRouteState(snapshot: JSONObject?, current: Boolean, desiredOn: Boolean, busy: Boolean): Boolean =
    current && !desiredOn && !busy && snapshot != null && snapshot.opt("ok") == false &&
        when (snapshot.opt("error")) {
            "unavailable", "operation_failed", "stale" -> true
            else -> false
        }

// A mode change can leave a restriction visible until the new source response arrives.
// Only poll the local snapshot. A revoked source never requests another read.
internal fun localSubscriptionRefreshPending(sources: JSONArray): Boolean =
    (0 until sources.length()).any { index ->
        val source = sources.optJSONObject(index) ?: return@any false
        if (source.opt("result") == "denied") return@any false
        if (source.opt("manualRefresh") == "running") return@any true
        when (source.optString("result", "waiting")) {
            "waiting" -> true
            "expired", "exhausted" -> source.opt("pendingRefresh") == true
            else -> false
        }
    }

// This is an alarm for a local read, never authority to replace a result.
// Ignore old deadlines even if a stale or malformed reply repeats one.
private fun JSONArray.nextSubscriptionDeadline(afterMs: Long): Long? =
    (0 until length()).mapNotNull { position ->
        val row = optJSONObject(position) ?: return@mapNotNull null
        if (row.opt("result") == "denied" || row.opt("result") == "expired") return@mapNotNull null
        subscriptionInstant(row.opt("effectiveUntilSeconds"), seconds = true)
            ?.toEpochMilli()?.takeIf { it > afterMs }
    }.minOrNull()

// One listener per snapshot. Coalesce bursts and leave delayed callbacks
// from a manual check behind when its next scheduled read starts.
private class SubscriptionChanges(private val resolver: ContentResolver) : ContentObserver(null) {
    val changed = CompletableDeferred<Unit>()

    override fun onChange(selfChange: Boolean) {
        changed.complete(Unit)
    }

    fun listen(): Boolean = try {
        resolver.registerContentObserver(LOCAL_SUBSCRIPTION_CHANGES, false, this)
        true
    } catch (_: RuntimeException) {
        false // The existing clock and explicit reads still work.
    }

    fun stop() {
        changed.cancel()
        try {
            resolver.unregisterContentObserver(this)
        } catch (_: RuntimeException) {
            // This visit can no longer consume any callbacks.
        }
    }
}

@Composable
internal fun LocalRouteControls(
    uri: Uri, current: Boolean, generation: Long?, desiredOn: Boolean, revision: String,
    networkEpoch: Long = 0L, engineActive: Boolean = false,
    wallMs: () -> Long = System::currentTimeMillis,
    observeClock: @Composable (() -> Unit) -> Unit = { onChange -> SubscriptionClockEvents(onChange) },
    subscriptionCall: (suspend (String, Bundle?) -> JSONObject)? = null,
    inView: () -> Boolean = { true },
    legacyImport: () -> Unit,
) {
    val resolver = LocalContext.current.contentResolver
    val scope = rememberCoroutineScope()
    // Retire only the readback on handover. The SAF picker and transfer must
    // survive temporary loss of visibility while importing with VPN off.
    val routeOwner = remember(uri, current, inView, generation, desiredOn, revision, networkEpoch, engineActive) { Any() }
    val currentOwner by rememberUpdatedState(routeOwner)
    var state by remember(routeOwner) { mutableStateOf<JSONObject?>(null) }
    // Only numeric baselines can span a trip to another app. Names and
    // snapshots leave composition when the screen is no longer visible.
    val period = remember { LocalActivityPeriod() }
    val periodOwner = remember(uri, generation, desiredOn, revision, networkEpoch, engineActive) { Any() }
    // STOP and START can share a frame. Retire a pending baseline even when
    // cancellation wins the race with its reply and current never became false.
    DisposableEffect(inView) {
        onDispose { period.pause() }
    }
    val periodDeadline = period.deadline
    LaunchedEffect(periodDeadline) {
        if (periodDeadline != null) {
            delay((periodDeadline - SystemClock.elapsedRealtime()).coerceAtLeast(0L))
            period.expire(SystemClock.elapsedRealtime())
        }
    }
    var refresh by remember { mutableIntStateOf(0) }
    var busy by remember { mutableStateOf(false) }
    var notice by remember(routeOwner) { mutableStateOf("") }
    // Only the interruption hint survives Activity or process recreation.
    var unfinished by rememberSaveable { mutableStateOf(false) }
    var transfer by remember { mutableStateOf<LocalRouteTransfer?>(null) }

    fun call(action: String, extras: Bundle) = resolver.localRoutes(uri, action, extras)
    suspend fun routeRequest(action: String, extras: Bundle? = null): JSONObject =
        subscriptionCall?.invoke(action, extras) ?: withContext(Dispatchers.IO) { resolver.localRoutes(uri, action, extras) }
    val readVersion = refresh
    LaunchedEffect(current, inView, periodOwner, readVersion, busy) {
        fun stillVisible(): Boolean {
            if (current && inView()) return true
            period.pause()
            return false
        }
        if (!stillVisible()) return@LaunchedEffect
        if (busy || !engineActive || !desiredOn) period.invalidate()
        if (busy) return@LaunchedEffect
        var waitingChecks = 0
        do {
            if (busy || refresh != readVersion) break
            // Subscribe before reading. Active VPNs already poll.
            val changes = if (!desiredOn && uri.authority == LOCAL_SUBSCRIPTION_CHANGES.authority)
                SubscriptionChanges(resolver).takeIf { it.listen() } else null
            try {
                val started = wallMs()
                val ticket = period.ticket
                val reply = routeRequest("state")
                currentCoroutineContext().ensureActive()
                if (!stillVisible() || busy || refresh != readVersion) break
                if (period.phase == LocalActivityPeriod.Phase.REQUESTED && ticket !== period.ticket) break
                if (reply.opt("ok") == true && reply.opt("available") == true &&
                    reply.opt("installed") == true && reply.opt("active") == true) {
                    period.accept(ticket, periodOwner, reply, SystemClock.elapsedRealtime())
                } else period.invalidate()
                state = reply
                if (reply.opt("ok") != true || desiredOn && reply.opt("installed") != true) break
                val sources = reply.optJSONArray("subscriptions")
                val checking = sources != null && (0 until sources.length()).any {
                    sources.optJSONObject(it)?.opt("manualRefresh") == "running"
                }
                val idle = !desiredOn && reply.opt("writable") == true && !checking &&
                    (sources == null || !localSubscriptionRefreshPending(sources) || ++waitingChecks > 10)
                // The first Binder read can straddle a time correction, before
                // this screen even has a deadline for which to observe changes.
                val deadline = sources?.nextSubscriptionDeadline(minOf(started, wallMs()))
                // Share one wake-up across the whole page. A clock rollback must
                // not expire a lease locally or start periodic reads on an idle VPN.
                if (idle) {
                    if (sources == null || sources.length() == 0) break
                    if (deadline == null) {
                        if (changes == null) break
                        changes.changed.await()
                    } else while (true) {
                        val remaining = deadline - wallMs()
                        if (remaining <= 0L) break
                        if (changes == null) delay(remaining)
                        else if (withTimeoutOrNull(remaining) { changes.changed.await() } != null) break
                    }
                } else {
                    // The native owner may appear after the first observation of a new VPN generation.
                    val poll = if (checking) 1_500L else if (reply.opt("active") == true) 10_000L else 3_000L
                    delay(if (deadline == null) poll else (deadline - wallMs()).coerceIn(0L, poll))
                }
            } finally {
                changes?.stop()
            }
        } while (stillVisible())
    }
    val snapshot = state
    if (current && remember(snapshot) { snapshot?.optJSONArray("subscriptions")?.nextSubscriptionDeadline(0L) } != null) {
        // A system time change or resuming from sleep can precede the timer.
        observeClock { refresh++ }
    }
    val available = snapshot != null && snapshot.opt("ok") == true && snapshot.opt("available") == true
    val writable = available && current && !desiredOn && !busy && snapshot?.opt("writable") == true
    val installed = snapshot?.opt("installed") == true
    val digest = snapshot?.optString("digest")?.takeIf(routeDigest::matches)

    fun runOnce(accept: () -> Boolean = { true }, block: suspend () -> Unit) {
        if (busy || transfer != null || !accept()) return
        busy = true
        notice = ""
        scope.launch {
            try { if (accept()) block() }
            catch (cancelled: CancellationException) { throw cancelled }
            catch (_: Exception) { if (accept()) notice = localRouteError("operation_failed") }
            finally { busy = false }
        }
    }
    fun completed(reply: JSONObject, message: String) {
        if (reply.opt("ok") == true) {
            state = reply
            notice = message
        } else notice = localRouteError(reply.optString("error"))
    }

    val owner = transfer
    if (owner != null) key(owner) {
        // The panel's refresh button is behind the dialog. Repeat only its state read,
        // keeping the same owner, deadline and reviewed bytes during the round trip.
        fun retryState() {
            if (transfer !== owner || state !== snapshot) return
            state = null
            refresh++
        }
        LocalRouteReceiver(owner, uri, writable, installed,
            retryState = if (canRetryLocalRouteState(snapshot, current, desiredOn, busy)) ::retryState else null,
            owns = { transfer === owner }) { message ->
            if (transfer === owner) {
                transfer = null
                unfinished = false
                notice = message
                refresh++
            }
        }
    }

    Surface(Modifier.fillMaxWidth(), shape = MaterialTheme.shapes.extraLarge,
        color = MaterialTheme.colorScheme.surfaceContainerHigh) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Локальные маршруты", Modifier.semantics { heading() }, style = MaterialTheme.typography.titleMediumEmphasized)
            if (snapshot == null || busy) LinearProgressIndicator(Modifier.fillMaxWidth())
            if (snapshot != null && !available) Text(localRouteError(snapshot.optString("error", "unavailable")))
            if (available && snapshot?.opt("selectionUnavailable") == true) {
                Text(localRouteError("selection_unavailable"), Modifier.testTag("local-routes-selection-unavailable"),
                    color = MaterialTheme.colorScheme.error)
            }
            if (available && installed && digest != null && snapshot != null) {
                Text(if (snapshot.opt("active") == true) "Маршруты используются" else "Настройки сохранены")
                RouteCounts(snapshot)
                if (snapshot.has("meshEnrolled")) {
                    LocalMeshRegistration(snapshot.opt("meshEnrolled") == true)
                }
                LocalNetworkPermission(current && !busy)
                fun ownsHomeMode() = current && inView() && currentOwner === routeOwner && state === snapshot
                LocalHomeMode(snapshot, writable) { mode ->
                    if (writable) runOnce(::ownsHomeMode) {
                        val reply = routeRequest("home", Bundle().apply {
                            putString("digest", digest)
                            putString("mode", mode)
                        })
                        currentCoroutineContext().ensureActive()
                        if (ownsHomeMode()) completed(reply, "Способ определения домашней сети сохранён.")
                    }
                }
                val live = current && desiredOn && engineActive && snapshot.opt("active") == true
                val canSelect = generation != null && generation >= 0L && (writable || live) && !busy && transfer == null
                snapshot.optJSONArray("groups")?.let { groups ->
                    key(digest, routeOwner) {
                        // Old lambdas retain their own state slot. Check the current
                        // owner too, even if this profile has since been reopened.
                        fun ownsSelection() = current && inView() && currentOwner === routeOwner && state === snapshot
                        LocalRouteGroups(groups, canSelect) { index, member ->
                            if (canSelect && generation != null) runOnce(::ownsSelection) {
                                val reply = routeRequest("select", Bundle().apply {
                                    putString("digest", digest)
                                    putInt("index", index)
                                    putInt("member", member)
                                    putLong("generation", generation)
                                })
                                currentCoroutineContext().ensureActive()
                                if (ownsSelection()) completed(reply, "Выбор маршрута сохранён.")
                            }
                        }
                    }
                }
                if (current && desiredOn && engineActive && !busy && snapshot.opt("active") == true) {
                    snapshot.optJSONArray("activity")?.let { flows ->
                        key(digest, generation, networkEpoch) {
                            LocalActivityButton(
                                flows, snapshot.optJSONObject("activityLabels"),
                                period.takeIf { LocalActivityPeriod.windowOf(snapshot) != null },
                                start = {
                                    if (inView() && state === snapshot && !busy) {
                                        period.start(periodOwner, snapshot, SystemClock.elapsedRealtime())
                                        refresh++
                                    }
                                },
                            ) { refresh++ }
                        }
                    }
                }
                snapshot.optJSONArray("subscriptions")?.let { sources ->
                    val request: ((Bundle) -> Unit)? =
                        if (generation == null || (!writable && !live) || busy || transfer != null) null
                        else { selection ->
                            if (state === snapshot) runOnce {
                                selection.putLong("generation", generation)
                                val reply = routeRequest("refresh-subscription", selection)
                                // A short Binder call can set and clear busy between two
                                // frames. Always restart the local read, never the download.
                                completed(reply, "")
                                refresh++
                            }
                        }
                    LocalSubscriptionControls(sources, digest, writable,
                        showVpnAddresses = current && desiredOn && engineActive, request = request) { change ->
                        if (writable && state === snapshot) runOnce {
                            val reply = withContext(Dispatchers.IO) { call("subscription", change) }
                            if (reply.opt("error") == "subscription_revoked") {
                                state = null
                                refresh++
                            }
                            completed(reply, "Способ обновления подписки сохранён.")
                        }
                    }
                }
            }
            if (available && !writable && current && !busy) Text(
                if (desiredOn) "Остановите VPN для импорта и смены домашнего режима."
                else "Проверяем состояние VPN. Изменения пока недоступны.")
            if (available) {
                Button(onClick = {
                    if (writable && !busy && transfer == null) {
                        notice = ""
                        unfinished = true
                        transfer = LocalRouteTransfer()
                    }
                }, shapes = ButtonDefaults.shapes(), enabled = writable && transfer == null,
                    modifier = Modifier.fillMaxWidth().testTag("local-routes-receive")) {
                    Text("Принять зашифрованный файл")
                }
                if (snapshot?.opt("installed") == false) {
                    TextButton(onClick = legacyImport, shapes = ButtonDefaults.shapes(), enabled = writable) {
                        Text("Импорт конфигурации движка")
                    }
                }
            }
            if (unfinished && transfer == null) Text(
                "Перенос прерван. Проверьте статус маршрутов. Для повторного переноса создайте новый ключ и зашифруйте файл заново.",
                Modifier.testTag("local-routes-interrupted").semantics { liveRegion = LiveRegionMode.Polite })
            if (notice.isNotEmpty()) Text(notice, Modifier.semantics { liveRegion = LiveRegionMode.Polite })
            TextButton(onClick = { refresh++; notice = ""; if (transfer == null) unfinished = false }, enabled = current && !busy,
                shapes = ButtonDefaults.shapes(), modifier = Modifier.testTag("local-routes-refresh")) { Text("Обновить статус") }
        }
    }
}

// Both launchers, their callbacks and the busy state belong to this particular recipient.
@Composable
internal fun LocalRouteReceiver(
    owner: LocalRouteTransfer, uri: Uri, writable: Boolean, installed: Boolean,
    retryState: (() -> Unit)? = null,
    owns: () -> Boolean, finish: (String) -> Unit,
) {
    val context = LocalContext.current
    val resolver = context.contentResolver
    val lifecycle = (context as LifecycleOwner).lifecycle
    val scope = rememberCoroutineScope()
    var recipient by remember { mutableStateOf("") }
    var preview by remember { mutableStateOf<JSONObject?>(null) }
    var choosingFile by remember { mutableStateOf(false) }
    var choosingDestination by remember { mutableStateOf(false) }
    var savingRecipient by remember { mutableStateOf(false) }
    var reading by remember { mutableStateOf(false) }
    var installing by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf("") }
    var resume by remember { mutableIntStateOf(0) }

    fun call(action: String, extras: Bundle) = resolver.localRoutes(uri, action, extras)
    fun end(notice: String) {
        if (!owns()) return
        owner.close()
        scope.cancel()
        finish(notice)
    }
    fun expire() = end(if (installing)
        "Время переноса истекло во время установки. Нажмите «Обновить статус» и проверьте маршруты. $RESTART_LOCAL_TRANSFER"
        else "Время переноса истекло. Создайте новый ключ и зашифруйте файл заново.")
    fun current(): Boolean {
        if (!owns()) return false
        if (owner.remainingMs() > 0) return true
        expire()
        return false
    }
    fun ready() = !choosingFile && !choosingDestination && !savingRecipient &&
        !reading && !installing && recipient.isNotEmpty()
    fun idle() = writable && ready()
    fun retry() {
        if (!writable && ready() && current()) retryState?.invoke()
    }

    DisposableEffect(lifecycle, owner) {
        val observer = LifecycleEventObserver { _, event ->
            // elapsedRealtime includes sleep. A queued delay alone may wake up too late.
            if (event == Lifecycle.Event.ON_RESUME && current()) resume++
        }
        lifecycle.addObserver(observer)
        onDispose {
            lifecycle.removeObserver(observer)
            owner.close()
        }
    }
    LaunchedEffect(resume) {
        delay(owner.remainingMs())
        expire()
    }
    LaunchedEffect(owner) {
        try {
            val key = withContext(Dispatchers.IO) { owner.createRecipient() }
            if (current()) recipient = key
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            if (current()) end("Не удалось создать одноразовый ключ. Начните перенос заново.")
        }
    }

    val picker = rememberLauncherForActivityResult(LocalRoutePicker) { result ->
        if (!choosingFile || !current()) return@rememberLauncherForActivityResult
        choosingFile = false
        if (result == null) {
            message = "Выбор отменён. Пока ключ действует, можно снова выбрать тот же зашифрованный файл."
            return@rememberLauncherForActivityResult
        }
        reading = true
        scope.launch {
            try {
                val reply = readLocalRouteInput({ resolver.openLocalRouteInput(result, it) }) {
                    owner.preview(it, ::call)
                }
                if (!current()) return@launch
                if (reply.opt("ok") == true) preview = reply
                else end(closedTransferMessage(reply.optString("error")))
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                if (current()) end("Не удалось открыть файл. Проверьте файл. $RESTART_LOCAL_TRANSFER")
            } finally { reading = false }
        }
    }
    val destination = rememberLauncherForActivityResult(LocalRecipientDocument) { target ->
        if (!choosingDestination || !current()) return@rememberLauncherForActivityResult
        choosingDestination = false
        if (target == null || preview != null) return@rememberLauncherForActivityResult
        savingRecipient = true
        scope.launch {
            try {
                withContext(Dispatchers.IO) {
                    owner.writePublicKey(target) { resolver.openOutputStream(it, "wt") }
                }
                if (current()) message = "Открытый ключ сохранён. Передайте файл на компьютер."
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                if (current()) message = "Не удалось сохранить ключ. Выберите другое место на телефоне."
            } finally { savingRecipient = false }
        }
    }
    LocalRouteImportDialog(recipient, preview, preview?.optBoolean("installed", installed) ?: installed,
        enabled = idle(), busy = recipient.isEmpty() || reading || savingRecipient || installing,
        retryState = if (!writable && ready() && retryState != null) ::retry else null,
        cancel = { if (!installing && !savingRecipient) end("") },
        savingRecipient = savingRecipient, exportMessage = message,
        saveRecipient = { fingerprint ->
            if (idle() && preview == null && current()) {
                message = ""
                choosingDestination = true
                try { destination.launch(fingerprint) }
                catch (_: Exception) {
                    choosingDestination = false
                    message = "Не удалось открыть окно сохранения файла."
                }
            }
        },
        choose = {
            if (idle() && preview == null && current()) {
                message = ""
                choosingFile = true
                try { picker.launch(arrayOf("*/*")) }
                catch (_: Exception) {
                    choosingFile = false
                    message = "Не удалось открыть выбор файла. Пока ключ действует, можно повторить попытку."
                }
            }
        },
        confirm = { reviewed ->
            if (idle() && preview?.opt("digest") == reviewed && current()) {
                installing = true
                scope.launch {
                    try {
                        val reply = withContext(Dispatchers.IO) { owner.install(reviewed, ::call) }
                        if (current()) end(if (reply.opt("ok") == true)
                            "Маршруты сохранены. Для подключения включите VPN."
                            else closedTransferMessage(reply.optString("error")))
                    } catch (cancelled: CancellationException) {
                        throw cancelled
                    } catch (_: Exception) {
                        if (current()) end(closedTransferMessage("operation_failed"))
                    }
                }
            }
        })
}

@Composable
private fun RouteCounts(state: JSONObject) {
    val labels = listOf("routes" to "Правил маршрутизации", "dnsRules" to "Правил DNS", "applications" to "Приложений")
    val counts = labels.mapNotNull { (key, title) ->
        state.optInt(key, -1).takeIf { it >= 0 }?.let { "$title - $it" }
    }
    if (counts.isNotEmpty()) Text(counts.joinToString(" · "), style = MaterialTheme.typography.bodyMedium)
}

// An omitted object is the legacy response or a plan without NetBird.
// Only the two validated choices and the registration decision may be displayed.
private fun meshPreviewText(preview: JSONObject?): String? {
    if (preview == null) return ""
    if (preview.recoveryOwner() == null) return null
    if (!preview.has("meshPreview")) return ""
    val mesh = preview.optJSONObject("meshPreview") ?: return null
    if (mesh.length() != 3 || mesh.opt("wifi") != "direct") return null
    val mobile = when (mesh.opt("cellular")) {
        "vless" -> "через VLESS"
        "urltest" -> "автоматический выбор в группе"
        else -> return null
    }
    val registration = when (mesh.opt("registration")) {
        "required" -> "Потребуется регистрация нового пира."
        "existing" -> "Будет использована сохранённая регистрация пира."
        "recovery" -> "Регистрация не подтверждена. SYN443 попробует восстановить прежнего пира. Ключ из файла не будет использован."
        else -> return null
    }
    return "NetBird по Wi-Fi - напрямую. Мобильная сеть - $mobile. $registration"
}

@Composable
internal fun LocalMeshPreview(preview: JSONObject?) {
    val details = meshPreviewText(preview)
    if (details == "") return
    val valid = details != null
    val colors = MaterialTheme.colorScheme
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        color = if (valid) colors.secondaryContainer else colors.errorContainer,
        contentColor = if (valid) colors.onSecondaryContainer else colors.onErrorContainer,
    ) {
        Text(
            details ?: "Не удалось проверить параметры NetBird. Отмените перенос и проверьте файл заново.",
            Modifier.fillMaxWidth().padding(12.dp).testTag(if (valid) "local-mesh-preview" else "local-mesh-preview-error"),
            style = MaterialTheme.typography.bodyMedium,
        )
    }
}

@Composable
internal fun LocalRouteImportDialog(
    recipient: String, preview: JSONObject?, installed: Boolean, enabled: Boolean, busy: Boolean,
    cancel: () -> Unit, choose: () -> Unit, confirm: (String) -> Unit,
    saveRecipient: (String) -> Unit = {}, savingRecipient: Boolean = false, exportMessage: String = "",
    retryState: (() -> Unit)? = null,
) {
    val digest = preview?.optString("digest")?.takeIf(routeDigest::matches)
    val meshInfo = meshPreviewText(preview)
    val recovery = preview?.recoveryOwner()
    val replacement = preview?.engineReplacement()?.takeUnless { installed && it.isNotEmpty() }
    val canReview = enabled && !busy && digest != null && meshInfo != null && replacement != null
    val confirmation = remember(digest, enabled, meshInfo, installed, replacement, recovery) { mutableStateOf(false) }
    val currentConfirmation by rememberUpdatedState(confirmation)
    var checked by confirmation
    val retry = retryState?.takeIf { !enabled && !busy }
    val canCancel = !busy || recipient.isNotEmpty() && preview == null && !savingRecipient
    AlertDialog(
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
        onDismissRequest = { if (canCancel) cancel() },
        title = {
            Text(when {
                retry != null -> "Статус маршрутов недоступен"
                preview == null -> "Перенос маршрутов"
                else -> "Проверка файла"
            })
        },
        text = {
            val scroll = remember(digest, meshInfo, installed, replacement, recovery) { ScrollState(0) }
            Column(Modifier.verticalScroll(scroll), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                if (preview == null && recipient.isNotEmpty()) {
                    // This is the public SPKI only. Keep the receiver's private material out of UI state.
                    Text("Открытый ключ получателя", Modifier.testTag("local-routes-public-key")
                        .semantics { contentDescription = recipient }, style = MaterialTheme.typography.titleSmall)
                    Text("Сверьте отпечаток ключа на компьютере перед шифрованием.")
                    val fingerprint = remember(recipient) {
                        val bytes = Base64.getUrlDecoder().decode(recipient)
                        try { digestOf(bytes) } finally { bytes.fill(0) }
                    }
                    Text(fingerprint, Modifier.testTag("local-routes-key-digest"), fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.bodySmall)
                    FilledTonalButton(onClick = { saveRecipient(fingerprint) }, enabled = enabled && !busy,
                        modifier = Modifier.fillMaxWidth().testTag("local-routes-save-key"), shapes = ButtonDefaults.shapes()) {
                        Text("Сохранить открытый ключ")
                    }
                    if (exportMessage.isNotEmpty()) Text(exportMessage,
                        Modifier.semantics { liveRegion = LiveRegionMode.Polite }, style = MaterialTheme.typography.bodyMedium)
                    Text("Ключ действует 10 минут для одного файла. Выберите зашифрованный файл на этом телефоне.")
                }
                if (preview != null && digest != null) {
                    Text("Сверьте SHA-256 исходного файла с отпечатком на компьютере.")
                    Text(digest, Modifier.testTag("local-routes-file-digest"), fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.bodySmall)
                    RouteCounts(preview)
                    LocalMeshPreview(preview)
                    LocalSubscriptionPreview(preview)
                    if (preview.opt("peerService") == true) Text(
                        NetBirdPresentation.PEER_SERVICE_NOTICE, Modifier.testTag("local-peer-service-preview"),
                    )
                    val planned = preview.optJSONArray("subscriptions")?.length() ?: 0
                    if (planned > 0) Text(
                        "Источников подписок - $planned. После установки SYN443 обратится к панели за обновлениями. " +
                            "Прямую загрузку с устройства можно выбрать после импорта для каждого источника отдельно.",
                        Modifier.testTag("local-subscriptions-preview"),
                    )
                    when {
                        replacement == null -> Text(
                            "Не удалось проверить замену конфигурации. Отмените перенос и начните заново с новым ключом.",
                            Modifier.testTag("local-routes-replacement-error"), color = MaterialTheme.colorScheme.error,
                        )
                        replacement.isNotEmpty() -> Text(
                            "Установка заменит сохранённую конфигурацию движка SYN443. " +
                                "После этого импорт обычной конфигурации движка станет недоступен. " +
                                "VPN в SYN443 останется выключенным.",
                            Modifier.testTag("local-routes-replace-engine"), style = MaterialTheme.typography.bodyLarge,
                        )
                        installed -> Text("При установке текущие локальные маршруты будут заменены. VPN останется выключенным.")
                        else -> Text("Настройки сохранятся на телефоне. VPN останется выключенным.")
                    }
                    Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("local-routes-reviewed")
                        .toggleable(value = checked, enabled = canReview, role = Role.Checkbox,
                            onValueChange = { checked = it }), verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(checked, onCheckedChange = null, enabled = canReview)
                        Spacer(Modifier.width(10.dp))
                        Text(if (!replacement.isNullOrEmpty()) "Я сверил отпечаток файла и согласен заменить конфигурацию движка"
                            else "Я сверил отпечаток файла")
                    }
                }
                if (busy) {
                    LinearProgressIndicator(Modifier.fillMaxWidth())
                    Text(when {
                        preview != null -> "Сохраняем настройки…"
                        recipient.isEmpty() -> "Создаём одноразовый ключ…"
                        savingRecipient -> "Сохраняем открытый ключ…"
                        else -> "Проверяем файл…"
                    }, Modifier.semantics { liveRegion = LiveRegionMode.Polite })
                }
            }
        },
        dismissButton = {
            TextButton(onClick = cancel, enabled = canCancel, shapes = ButtonDefaults.shapes(),
                modifier = Modifier.testTag("local-routes-cancel")) { Text("Отмена") }
        },
        confirmButton = {
            if (retry != null) {
                Button(onClick = retry, shapes = ButtonDefaults.shapes(),
                    modifier = Modifier.testTag("local-routes-retry-state")) { Text("Обновить статус") }
            } else if (preview == null) {
                Button(onClick = choose, enabled = enabled && !busy && recipient.isNotEmpty(), shapes = ButtonDefaults.shapes(),
                    modifier = Modifier.testTag("local-routes-pick")) { Text("Выбрать файл") }
            } else {
                val action = io.syn443.android.localRouteAction("local-routes-install", canReview && checked) {
                    if (currentConfirmation === confirmation && canReview && checked && digest != null) confirm(digest)
                }
                Button(onClick = action, enabled = canReview && checked, shapes = ButtonDefaults.shapes(),
                    modifier = Modifier.testTag("local-routes-install")) { Text("Установить") }
            }
        },
    )
}

@Composable
private fun LocalNetworkPermission(enabled: Boolean) {
    if (Build.VERSION.SDK_INT < 37) return
    val context = LocalContext.current
    val lifecycle = (LocalActivity.current as? LifecycleOwner)?.lifecycle ?: return
    val permission = Manifest.permission.ACCESS_LOCAL_NETWORK
    var pending by remember { mutableStateOf(false) }
    var responses by remember { mutableIntStateOf(0) }
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
        pending = false
        responses++
    }
    LocalNetworkPermissionPrompt(Build.VERSION.SDK_INT, lifecycle, enabled && !pending, responses,
        granted = { context.checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED },
        request = {
            if (!pending) {
                pending = true
                try { launcher.launch(permission) }
                catch (failure: Exception) { pending = false; throw failure }
            }
        },
        settings = {
            context.startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                Uri.fromParts("package", context.packageName, null)))
        })
}

@Composable
internal fun LocalNetworkPermissionPrompt(
    sdk: Int, lifecycle: Lifecycle, enabled: Boolean, responses: Int,
    granted: () -> Boolean, request: () -> Unit, settings: () -> Unit,
) {
    if (sdk < 37) return
    var revision by remember(lifecycle) { mutableIntStateOf(0) }
    var unavailable by remember(lifecycle) { mutableStateOf(false) }
    var settingsFailed by remember(lifecycle) { mutableStateOf(false) }
    DisposableEffect(lifecycle) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) revision++
        }
        lifecycle.addObserver(observer)
        onDispose { lifecycle.removeObserver(observer) }
    }
    Text("Локальная сеть", Modifier.semantics { heading() }, style = MaterialTheme.typography.titleMediumEmphasized)
    if (remember(lifecycle, revision, responses) { granted() }) {
        Text("Доступ к локальной сети разрешён.", Modifier.testTag("local-network-granted")
            .semantics { liveRegion = LiveRegionMode.Polite }, style = MaterialTheme.typography.bodyMedium)
        return
    }
    Text("Для подключения к домашним серверам и другим устройствам в локальной сети нужен доступ. " +
        "Без него эти адреса могут быть недоступны. VPN можно включить и без разрешения.",
        style = MaterialTheme.typography.bodyMedium)
    if (!unavailable) FilledTonalButton(onClick = {
        // The permission may have changed between composition and this explicit tap.
        if (granted()) revision++
        else try { request() } catch (_: Exception) { unavailable = true }
    }, enabled = enabled, shapes = ButtonDefaults.shapes(), modifier = Modifier.testTag("local-network-request")) {
        Text("Разрешить доступ к локальной сети")
    }
    if (responses > 0 || unavailable) {
        Text(if (settingsFailed) "Откройте настройки Android, выберите SYN443 и проверьте разрешения приложения."
            else "Доступ не предоставлен. Его можно включить позже в разделе «Разрешения» приложения SYN443.",
            Modifier.testTag("local-network-denied").semantics { liveRegion = LiveRegionMode.Polite },
            style = MaterialTheme.typography.bodyMedium)
        TextButton(onClick = {
            try { settings(); settingsFailed = false } catch (_: Exception) { settingsFailed = true }
        }, enabled = enabled, shapes = ButtonDefaults.shapes(), modifier = Modifier.testTag("local-network-settings")) {
            Text("Открыть настройки SYN443")
        }
    }
}

private val subscriptionTime = DateTimeFormatter.ofPattern("dd.MM.yyyy HH:mm", Locale.ROOT)

private fun subscriptionInstant(value: Any?, seconds: Boolean = false): Instant? {
    val n = when (value) {
        is Long -> value
        is Int -> value.toLong()
        else -> return null
    }
    // A provider can legitimately specify a numeric bound too large to
    // represent as a calendar date. Keep the enforcement value intact.
    if (seconds) return n.takeIf { it in 1L..253_402_300_799L }?.let { Instant.ofEpochSecond(it) }
    return n.takeIf { it in 1L..253_402_300_799_999L }?.let { Instant.ofEpochMilli(it) }
}

private fun Instant.displaySubscriptionTime(zone: ZoneId): String? =
    atZone(zone).takeIf { it.year in 1..9999 }?.format(subscriptionTime)

private class ProviderUsage(
    val amount: SubscriptionLimits.Usage, val observed: Instant, val receivedMs: Long, val untilMs: Long,
    val untilElapsedMs: Long,
)

private fun JSONObject.providerUsage(): ProviderUsage? {
    val usage = optJSONObject("usage") ?: return null
    if (usage.length() != 6) return null
    fun counter(key: String): ULong? {
        val raw = usage.opt(key) as? String ?: return null
        if (raw.length !in 1..20) return null
        return raw.toULongOrNull()?.takeIf { it.toString() == raw }
    }
    val amount = SubscriptionLimits.Usage(counter("used") ?: return null, counter("total") ?: return null)
    val result = if (has("result")) opt("result") as? String ?: return null else "waiting"
    val blocked = if (has("quotaBlocked")) opt("quotaBlocked") as? Boolean ?: return null else false
    if (result !in setOf("ok", "exhausted", "panel_stale", "waiting") ||
        blocked != amount.spent || (result == "exhausted") != blocked) return null

    val minutes = opt("minutes") as? Int ?: return null
    if (minutes !in 60..10080) return null
    val observed = subscriptionInstant(usage.opt("observedAtMs")) ?: return null
    val received = subscriptionInstant(usage.opt("receivedAtMs"))?.toEpochMilli() ?: return null
    val until = subscriptionInstant(usage.opt("validUntilMs"))?.toEpochMilli() ?: return null
    if (observed.toEpochMilli() > received || received >= until ||
        until - observed.toEpochMilli() > minutes * 60_000L) return null
    if (has("effectiveUntilSeconds")) {
        val expiry = when (val value = opt("effectiveUntilSeconds")) {
            is Long -> value
            is Int -> value.toLong()
            else -> return null
        }
        // The provider's seconds may be too large to multiply by 1,000.
        if (expiry !in 1L..9_007_199_254_740_991L || (until + 999L) / 1000L > expiry) return null
    }
    val endElapsed = when (val end = usage.opt("validUntilElapsedMs")) {
        is Long -> end
        is Int -> end.toLong()
        else -> return null
    }
    if (endElapsed < until - received) return null
    return ProviderUsage(amount, observed, received, until, endElapsed)
}

@Composable
private fun SubscriptionClockEvents(onChange: () -> Unit) {
    val context = LocalContext.current
    val lifecycle = (LocalActivity.current as? LifecycleOwner)?.lifecycle
    val clockChanged by rememberUpdatedState(onChange)
    DisposableEffect(context, lifecycle) {
        // Registering an observer on a resumed activity replays ON_RESUME.
        // The initial snapshot is already fresh and needs no duplicate read.
        var resumed = lifecycle?.currentState == Lifecycle.State.RESUMED
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_PAUSE) resumed = false
            if (event == Lifecycle.Event.ON_RESUME && !resumed) {
                resumed = true
                clockChanged()
            }
        }
        val events = IntentFilter().apply {
            addAction(Intent.ACTION_TIME_CHANGED)
            addAction(Intent.ACTION_TIMEZONE_CHANGED)
        }
        val changes = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) { clockChanged() }
        }
        ContextCompat.registerReceiver(context, changes, events, ContextCompat.RECEIVER_NOT_EXPORTED)
        lifecycle?.addObserver(observer)
        onDispose {
            lifecycle?.removeObserver(observer)
            context.unregisterReceiver(changes)
        }
    }
}

// Usage has an independent elapsed limit. Losing the optional numbers alone
// never triggers a controller read.
@Composable
private fun visibleProviderUsage(
    sources: JSONArray, digest: String, clock: () -> Long, elapsed: () -> Long,
): List<ProviderUsage?> {
    val readings = List(sources.length()) { sources.optJSONObject(it)?.providerUsage() }
    var highWater by remember(digest) { mutableLongStateOf(0L) }
    if (readings.all { it == null }) return readings
    var revision by remember { mutableIntStateOf(0) }
    SubscriptionClockEvents { revision++ }
    val (now, tick) = remember(digest, sources, revision) { clock() to elapsed() }
    if (now > highWater) SideEffect { highWater = now }
    // A wall-clock correction can hide a receipt before its elapsed limit.
    // Reconsider the same in-memory sample once the previous wall time is
    // reachable. No refresh is needed and the elapsed deadline cannot move.
    val resumeAt = highWater
    if (now in 1L until resumeAt && tick >= 0L && readings.any { reading ->
            reading != null && resumeAt in reading.receivedMs until reading.untilMs &&
                reading.untilElapsedMs - tick > resumeAt - now &&
                reading.untilElapsedMs - tick <= reading.untilMs - reading.receivedMs
        }) {
        LaunchedEffect(digest, resumeAt, revision) {
            delay(resumeAt - now)
            revision++
        }
    }
    val visible = readings.map { reading ->
        reading?.takeIf { now >= highWater && now in it.receivedMs until it.untilMs &&
            tick in 0L until it.untilElapsedMs && it.untilElapsedMs - tick <= it.untilMs - it.receivedMs }
    }
    val deadline = visible.mapNotNull { it?.untilMs }.minOrNull()
    val end = visible.mapNotNull { it?.untilElapsedMs }.minOrNull()
    if (deadline != null && end != null) LaunchedEffect(deadline, end, revision) {
        // A clock change can shorten the timer but cannot buy another interval.
        delay(minOf(deadline - clock(), end - elapsed()).coerceAtLeast(0L))
        revision++
    }
    return visible
}

private val subscriptionUnits = listOf("Б", "кБ", "МБ", "ГБ", "ТБ", "ПБ", "ЭБ")

// Decimal units. Do not round a remaining allowance up or narrow uint64 to Long.
private fun usageAmount(value: ULong): String {
    val digits = value.toString()
    val scale = (digits.length - 1) / 3
    val split = digits.length - scale * 3
    val fraction = digits.drop(split)
    val decimals = fraction.take(2).trimEnd('0')
    val prefix = if (fraction.drop(2).any { it != '0' }) "≈ " else ""
    val number = digits.take(split) + if (decimals.isEmpty()) "" else ",$decimals"
    return "$prefix$number ${subscriptionUnits[scale]}"
}

@Composable
private fun ProviderUsageSummary(reading: ProviderUsage, zone: ZoneId, tag: String) {
    val time = reading.observed.displaySubscriptionTime(zone) ?: return
    val amount = reading.amount
    val remaining = amount.remaining
    val spent = "Использовано " + usageAmount(amount.used) +
        if (remaining == null) "" else " из " + usageAmount(amount.total)
    val exact = "Использовано ${amount.used} байт" +
        if (remaining == null) "" else " из ${amount.total} байт"
    Text("Данные провайдера по всей подписке", style = MaterialTheme.typography.labelLarge)
    Text(spent, Modifier.testTag("$tag-usage").semantics { contentDescription = exact },
        style = MaterialTheme.typography.bodyMedium)
    if (remaining == null) {
        Text("Лимит не указан", Modifier.testTag("$tag-remaining"), style = MaterialTheme.typography.bodyMedium)
    } else {
        Text("Осталось " + usageAmount(remaining), Modifier.testTag("$tag-remaining")
            .semantics { contentDescription = "Осталось $remaining байт" }, style = MaterialTheme.typography.bodyMedium)
    }
    Text("Показание от $time", Modifier.testTag("$tag-usage-time"), style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant)
}

@Composable
internal fun LocalSubscriptionControls(sources: JSONArray, digest: String, writable: Boolean,
                                      showVpnAddresses: Boolean, request: ((Bundle) -> Unit)? = null,
                                      usageClock: () -> Long = System::currentTimeMillis,
                                      usageElapsed: () -> Long = SystemClock::elapsedRealtime,
                                      save: (Bundle) -> Unit) {
    if (sources.length() == 0) return
    val usage = visibleProviderUsage(sources, digest, usageClock, usageElapsed)
    val zone = ZoneId.systemDefault()
    Text("Подписки", Modifier.semantics { heading() }, style = MaterialTheme.typography.titleMediumEmphasized)
    val revokedCount = (0 until sources.length()).count { sources.optJSONObject(it)?.opt("result") == "denied" }
    if (revokedCount < sources.length()) {
        val schedule = if (revokedCount == 0)
            "Фоновая загрузка выбранным способом продолжается, даже когда VPN SYN443 отключён."
        else "Подписки с действующим доступом обновляются в фоне даже при отключённом VPN SYN443."
        Text("$schedule Обновлённые адреса вступят в силу при следующем подключении VPN.",
            Modifier.testTag("local-subscriptions-schedule"), style = MaterialTheme.typography.bodyMedium)
        if (!writable) Text("Способ обновления можно изменить, когда VPN выключен и настройки доступны.",
            Modifier.testTag("local-subscriptions-locked"), style = MaterialTheme.typography.bodyMedium)
    }
    for (position in 0 until sources.length()) {
        val source = sources.optJSONObject(position)
        val index = source?.opt("index") as? Int
        val mode = if (source?.has("mode") == false) "panel" else source?.opt("mode")
        if (source == null || index == null || index !in 0 until Int.MAX_VALUE || mode != "panel" && mode != "direct") {
            Text("Настройки источника недоступны. Нажмите «Обновить статус».")
            continue
        }
        val size = source.optInt("size", -1)
        val minutes = source.optInt("minutes", -1)
        val stamp = source.opt("updatedAt")
        val updated = subscriptionInstant(stamp)
        val successLabel = updated?.displaySubscriptionTime(zone)
        val attempted = subscriptionInstant(source.opt("attemptedAtMs"))
        val result = source.opt("result")
        val revoked = result == "denied"
        val editable = writable && !revoked
        val tag = "local-subscription-$index"
        Surface(Modifier.fillMaxWidth(), shape = MaterialTheme.shapes.large,
            color = MaterialTheme.colorScheme.surfaceContainerLow) {
            Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("Источник №${index + 1}", Modifier.semantics { heading() },
                    style = MaterialTheme.typography.titleSmall)
                Text(when {
                    revoked && size >= 0 -> "Выходов - $size"
                    size >= 0 && minutes > 0 -> "Выходов - $size · Период - $minutes мин"
                    else -> "Нет данных о выходах или периоде"
                }, Modifier.testTag("$tag-summary"), style = MaterialTheme.typography.bodyMedium)
                Text(when (result) {
                    "waiting" -> "Ожидает обновления"
                    "ok" -> "Подписка обновлена"
                    "panel_stale", "panel_unverified" -> {
                        val reason = if (result == "panel_stale") "На панели пока нет более свежих данных."
                            else "Не удалось проверить актуальность ответа панели."
                        val copy = if (source.optBoolean("hasConfirmedCopy"))
                            " Сохранена последняя подтверждённая копия." else ""
                        "$reason$copy Следующая проверка по расписанию."
                    }
                    "failed" -> "Не удалось обновить подписку"
                    "changed" -> "Параметры выходов изменились. Сохранены прежние адреса."
                    "denied" -> "Доступ к подписке запрещён"
                    "expired" -> "Срок подписки истёк"
                    "exhausted" -> "Лимит трафика исчерпан"
                    else -> "Статус подписки неизвестен"
                }, Modifier.testTag("$tag-result"), style = MaterialTheme.typography.bodyMedium,
                    color = if (result in setOf("failed", "denied", "changed", "expired", "exhausted"))
                        MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface)
                if (revoked) Text("Обновления остановлены. Чтобы возобновить их, импортируйте файл маршрутов с новым источником.",
                    Modifier.testTag("$tag-revoked").semantics { liveRegion = LiveRegionMode.Polite },
                    style = MaterialTheme.typography.bodyMedium)
                Text(when {
                    stamp == 0L || stamp == 0 -> "Обновлений ещё не было"
                    successLabel != null -> "Последнее обновление $successLabel"
                    else -> "Время обновления неизвестно"
                }, Modifier.testTag("$tag-time"), style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                if (attempted != updated) attempted?.displaySubscriptionTime(zone)?.let { time ->
                    Text("Последняя попытка $time", Modifier.testTag("$tag-attempt"),
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                if (!revoked) {
                    subscriptionInstant(source.opt("effectiveUntilSeconds"), seconds = true)
                        ?.displaySubscriptionTime(zone)?.let { time ->
                            Text("Дата окончания - $time", Modifier.testTag("$tag-expiry"),
                                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    if (result != "exhausted" && source.opt("quotaBlocked") == true) {
                        Text("Лимит трафика исчерпан", Modifier.testTag("$tag-quota"),
                            style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.error)
                    }
                    usage[position]?.let { ProviderUsageSummary(it, zone, tag) }
                }
                if (!writable && showVpnAddresses && source.has("vpnAddresses")) {
                    Text(when (source.opt("vpnAddresses")) {
                        "current" -> "Адреса совпадают с настройками работающего VPN."
                        "pending" -> "Сейчас в VPN настроены другие адреса. Изменения вступят в силу при переподключении."
                        else -> "Не удалось сверить адреса с работающим VPN."
                    }, Modifier.testTag("$tag-vpn").semantics { liveRegion = LiveRegionMode.Polite },
                        style = MaterialTheme.typography.bodyMedium)
                }
                Column(Modifier.fillMaxWidth().selectableGroup()) {
                    for (option in listOf("panel", "direct")) {
                        val selected = mode == option
                        Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("$tag-$option")
                            .selectable(selected = selected, enabled = editable, role = Role.RadioButton, onClick = {
                                if (editable && !selected) save(Bundle().apply {
                                    putString("digest", digest)
                                    putInt("index", index)
                                    putString("mode", option)
                                })
                            }).padding(vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                            RadioButton(selected = selected, onClick = null, enabled = editable)
                            Spacer(Modifier.width(10.dp))
                            Column {
                                Text(if (option == "panel") "Через панель" else "Напрямую с устройства",
                                    style = MaterialTheme.typography.labelLarge)
                                if (!revoked) Text(if (option == "panel") "Телефон получает сохранённую копию с панели."
                                    else "Телефон отправляет запрос провайдеру подписки напрямую.",
                                    style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                }
                if (!revoked && mode == "direct") Text("Чтобы прекратить прямые запросы, выберите «Через панель».",
                    Modifier.testTag("$tag-return"), style = MaterialTheme.typography.bodySmall)
                if (!revoked) {
                    val pending = subscriptionInstant(source.opt("unconfirmedAtMs"))
                    val manual = source.opt("manualRefresh")
                    val directAllowed = if (mode == "direct") subscriptionInstant(source.opt("directAllowedAtMs")) else null
                    if (manual != "early") directAllowed?.plusMillis(59_999L)?.displaySubscriptionTime(zone)?.let { time ->
                        Text("Следующий прямой запрос возможен с $time.",
                            Modifier.testTag("$tag-direct-after"), style = MaterialTheme.typography.bodyMedium)
                    }
                    if (manual != "running") pending?.displaySubscriptionTime(zone)?.let { time ->
                        Text("Для запроса от $time пока нет подтверждённого результата.",
                            Modifier.testTag("$tag-unconfirmed"), style = MaterialTheme.typography.bodyMedium)
                    }
                    val feedback = when (manual) {
                        "running" -> "Проверяем адреса…"
                        "early" -> {
                            val latest = listOfNotNull(attempted, pending).maxOrNull()
                            val next = if (minutes in 60..10080) latest?.plusSeconds(minutes * 60L) else null
                            val due = if (source.has("nextAttemptAtMs")) subscriptionInstant(source.opt("nextAttemptAtMs"))
                                else listOfNotNull(next, directAllowed).maxOrNull()
                            val after = due?.plusMillis(999L)
                                ?.atZone(zone)?.takeIf { it.year in 1..9999 }
                                ?.format(DateTimeFormatter.ofPattern("dd.MM.yyyy HH:mm:ss", Locale.ROOT))
                            if (source.optLong("nextAttemptAtMs", -1L) == 0L) "Интервал обновления прошёл. Можно повторить запрос."
                            else if (after == null) "Интервал обновления ещё не прошёл. Новый запрос не отправлен."
                            else "Интервал обновления ещё не прошёл. Следующий запрос возможен с $after."
                        }
                        "deferred" -> "Не удалось начать обновление. Проверьте сеть и повторите позже."
                        "failed" -> "Результат не подтверждён. Нажмите «Обновить статус»."
                        "recorded" -> "Ручная проверка завершена."
                        else -> null
                    }
                    if (feedback != null) Text(feedback, Modifier.testTag("$tag-refresh-status")
                        .semantics { liveRegion = LiveRegionMode.Polite }, style = MaterialTheme.typography.bodyMedium)
                    if (request != null) {
                        OutlinedButton(onClick = {
                            if (manual != "running") request(Bundle().apply {
                                putString("digest", digest)
                                putInt("index", index)
                                putString("mode", if (mode == "panel") "panel" else "direct")
                            })
                        }, enabled = manual != "running", shapes = ButtonDefaults.shapes(),
                            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("$tag-refresh")) {
                            Text("Обновить адреса")
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun LocalHomeMode(state: JSONObject, writable: Boolean, choose: (String) -> Unit) {
    val mode = state.optString("homeMode")
    if (state.opt("hasHome") == false || mode !in setOf("tls", "ssid")) return
    val context = LocalContext.current
    var showWifi by remember(mode) { mutableStateOf(mode == "ssid") }
    var version by remember { mutableIntStateOf(0) }
    var failed by remember { mutableStateOf(false) }
    val lifecycle = (context as LifecycleOwner).lifecycle
    DisposableEffect(lifecycle) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) { version++; failed = false }
        }
        lifecycle.addObserver(observer)
        onDispose { lifecycle.removeObserver(observer) }
    }
    val precise = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { version++ }
    val background = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { version++ }
    Text("Домашняя сеть", style = MaterialTheme.typography.titleMediumEmphasized)
    Text(if (mode == "ssid") "Определение по имени Wi-Fi" else "Проверка домашнего сервера по TLS")
    if (mode == "ssid" && state.opt("tlsDnsConflict") == true) {
        Text("Для проверки по TLS добавьте правило DNS для имён NetBird без условия по Wi-Fi. " +
            "В этом правиле выберите DNS NetBird. " +
            "Иначе до подтверждения сети эти запросы могут уйти внешнему серверу.",
            Modifier.testTag("local-routes-tls-dns-conflict"), color = MaterialTheme.colorScheme.onSurfaceVariant)
    } else if (mode == "ssid" && state.opt("tlsAvailable") == true) {
        TextButton(onClick = { choose("tls") }, enabled = writable, shapes = ButtonDefaults.shapes(),
            modifier = Modifier.testTag("local-routes-tls")) { Text("Перейти на проверку по TLS") }
    }
    if (mode != "ssid") {
        TextButton(onClick = { showWifi = !showWifi }, enabled = writable, shapes = ButtonDefaults.shapes(),
            modifier = Modifier.testTag("local-routes-ssid-setup")) {
            Text(if (showWifi) "Отмена настройки Wi-Fi" else "Настроить по имени Wi-Fi")
        }
    }
    if (!showWifi) return
    val access = remember(context, version) {
        fun granted(permission: String) = context.checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED
        LocalWifiAccess(granted(Manifest.permission.ACCESS_FINE_LOCATION),
            granted(Manifest.permission.ACCESS_BACKGROUND_LOCATION),
            context.getSystemService(LocationManager::class.java)?.isLocationEnabled == true)
    }
    LocalWifiAccessPrompt(access, mode == "ssid", writable) { action ->
        fun appSettings() = context.startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
            Uri.fromParts("package", context.packageName, null)))
        failed = false
        try {
            when (action) {
                WifiAccessAction.PRECISE -> precise.launch(arrayOf(Manifest.permission.ACCESS_COARSE_LOCATION,
                    Manifest.permission.ACCESS_FINE_LOCATION))
                WifiAccessAction.BACKGROUND -> if (Build.VERSION.SDK_INT == 29) {
                    background.launch(Manifest.permission.ACCESS_BACKGROUND_LOCATION)
                } else appSettings()
                WifiAccessAction.SETTINGS -> appSettings()
                WifiAccessAction.LOCATION -> context.startActivity(Intent(Settings.ACTION_LOCATION_SOURCE_SETTINGS))
                WifiAccessAction.ENABLE -> if (writable) choose("ssid")
            }
        } catch (_: Exception) { failed = true }
    }
    if (failed) Text("Откройте настройки Android и проверьте разрешения SYN443.")
}

internal data class LocalWifiAccess(val precise: Boolean, val background: Boolean, val location: Boolean)
internal enum class WifiAccessAction { PRECISE, BACKGROUND, SETTINGS, LOCATION, ENABLE }

@Composable
internal fun LocalWifiAccessPrompt(
    access: LocalWifiAccess, selected: Boolean, writable: Boolean, act: (WifiAccessAction) -> Unit,
) {
    val next = when {
        !access.precise -> WifiAccessAction.PRECISE
        !access.background -> WifiAccessAction.BACKGROUND
        !access.location -> WifiAccessAction.LOCATION
        !selected -> WifiAccessAction.ENABLE
        else -> null
    }
    if (next == null) {
        Text("Доступ к имени Wi-Fi в фоне разрешён.", style = MaterialTheme.typography.bodyMedium)
        return
    }
    Text(when (next) {
        WifiAccessAction.PRECISE -> "Для чтения имени Wi-Fi Android требует доступ к точному местоположению. Выберите «Точное» и разрешите доступ при использовании приложения."
        WifiAccessAction.BACKGROUND -> "Чтобы VPN узнавал домашнюю сеть в фоне, в разрешениях SYN443 откройте «Местоположение» и выберите «Разрешить в любом режиме»."
        WifiAccessAction.LOCATION -> "Включите геолокацию Android, чтобы система передавала VPN имя сети Wi-Fi."
        else -> "Доступ к имени Wi-Fi в фоне разрешён. Теперь можно сменить способ определения домашней сети."
    }, style = MaterialTheme.typography.bodyMedium)
    FilledTonalButton(onClick = { act(next) }, enabled = next != WifiAccessAction.ENABLE || writable,
        shapes = ButtonDefaults.shapes(), modifier = Modifier.testTag("local-routes-wifi-${next.name}")) {
        Text(when (next) {
            WifiAccessAction.PRECISE -> "Разрешить точное местоположение"
            WifiAccessAction.BACKGROUND -> "Настроить доступ в фоне"
            WifiAccessAction.LOCATION -> "Настройки геолокации"
            else -> "Включить определение по Wi-Fi"
        })
    }
    if (next == WifiAccessAction.PRECISE || next == WifiAccessAction.BACKGROUND && Build.VERSION.SDK_INT == 29) {
        TextButton(onClick = { act(WifiAccessAction.SETTINGS) }, shapes = ButtonDefaults.shapes()) {
            Text("Открыть разрешения приложения")
        }
    }
}

@Composable
internal fun LocalRouteGroups(groups: JSONArray, enabled: Boolean, choose: (Int, Int) -> Unit) {
    if (groups.length() !in 1..64) return
    var open by remember { mutableStateOf(false) }
    var editing by remember { mutableStateOf<Int?>(null) }
    fun dismiss() { open = false; editing = null }
    FilledTonalButton(onClick = { open = true }, shapes = ButtonDefaults.shapes(),
        modifier = Modifier.fillMaxWidth().testTag("local-routes-groups")) {
        Text("Группы маршрутов · ${groups.length()}")
    }
    if (!open) return
    AlertDialog(onDismissRequest = ::dismiss, properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
        title = { Text("Группы маршрутов") }, text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                for (i in 0 until groups.length()) {
                    val group = groups.optJSONObject(i) ?: continue
                    val index = group.optInt("index", -1)
                    val members = group.optJSONArray("members") ?: continue
                    if (index < 0 || members.length() !in 1..64) continue
                    val manual = group.opt("manual") == true
                    val current = group.optInt("selected", -1)
                    val udp = group.optInt("udp", -1)
                    fun member(at: Int) = (members.opt(at) as? String) ?: "не определён"
                    if (i > 0) HorizontalDivider()
                    Text("Группа №${index + 1}", Modifier.semantics { heading() },
                        style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Text(group.optString("name"), style = MaterialTheme.typography.titleMediumEmphasized)
                    if (manual) Text("Выбран маршрут · ${member(current)}")
                    else Text("Автоматический выбор\nTCP · ${member(current)}\nUDP · ${member(udp)}")
                    TextButton(onClick = { editing = if (editing == index) null else index },
                        shapes = ButtonDefaults.shapes(), modifier = Modifier.testTag("local-routes-group-$index")) {
                        Text(if (editing == index) "Скрыть список" else if (manual && enabled) "Изменить выбор" else "Показать список")
                    }
                    if (editing != index) continue
                    for (n in 0 until members.length()) {
                        val name = member(n)
                        if (!manual || !enabled) {
                            Text(name, style = MaterialTheme.typography.bodyMedium)
                            continue
                        }
                        val tag = "local-routes-member-$index-$n"
                        val action = io.syn443.android.localRouteAction(tag, n != current) {
                            if (n != current) { dismiss(); choose(index, n) }
                        }
                        Row(Modifier.fillMaxWidth().heightIn(min = 48.dp)
                            .testTag(tag)
                            .selectable(selected = n == current, role = Role.RadioButton, onClick = action),
                            verticalAlignment = Alignment.CenterVertically) {
                            RadioButton(selected = n == current, onClick = null)
                            Spacer(Modifier.width(10.dp))
                            Text(name)
                        }
                    }
                }
            }
        }, confirmButton = {
            TextButton(onClick = ::dismiss, shapes = ButtonDefaults.shapes()) { Text("Закрыть") }
        })
}
