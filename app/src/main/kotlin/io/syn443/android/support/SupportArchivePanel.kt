package io.syn443.android.support

import android.content.Context
import android.os.Bundle
import android.os.SystemClock
import androidx.activity.compose.BackHandler
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.core.net.toUri
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import io.syn443.policy.Policy
import kotlinx.coroutines.*
import org.json.JSONObject

internal data class ArchiveComponentReview(val name: DiagnosticArchive.Name, val state: String,
    val reason: String, val bytes: Long, val digest: String?) {
    override fun toString() = "ArchiveComponentReview([redacted])"
}
internal data class ArchiveReview(val state: String, val remaining: Long = 0, val token: String? = null,
    val bytes: Long = 0, val rows: List<ArchiveComponentReview> = emptyList()) {
    override fun toString() = "ArchiveReview([redacted])"
    fun samePreview(other: ArchiveReview) = token != null && token == other.token && bytes == other.bytes && rows == other.rows
    companion object {
        private fun JSONObject.fields(vararg names: String) = require(keys().asSequence().toSet() == names.toSet())
        private fun JSONObject.number(name: String): Long = get(name).let {
            require(it is Int || it is Long); (it as Number).toLong()
        }
        fun decode(value: JSONObject): ArchiveReview {
            require(value.toString().toByteArray(Charsets.UTF_8).size <= 20_480)
            require(value.number("schemaVersion") == 1L)
            val state = value.get("state") as String
            require(state in setOf("pending", "offer", "preparing", "preview", "confirmed", "sending", "stored",
                "delivery_unknown", "no_offer", "unavailable"))
            if (state == "stored") {
                value.fields("schemaVersion", "state", "acceptedAtMs")
                require(value.number("acceptedAtMs") in 1L..9_007_199_254_740_991L)
                return ArchiveReview(state)
            }
            if (state !in setOf("offer", "preview", "confirmed")) {
                value.fields("schemaVersion", "state"); return ArchiveReview(state)
            }
            require(value.get("recipient") == "control_plane")
            require(value.number("expiresAtMs") in 1L..9_007_199_254_740_991L)
            val remaining = value.number("remainingMs").also { require(it in 1L..120_000L) }
            if (state == "offer") {
                value.fields("schemaVersion", "state", "recipient", "expiresAtMs", "remainingMs")
                return ArchiveReview(state, remaining)
            }
            value.fields("schemaVersion", "state", "recipient", "expiresAtMs", "remainingMs", "previewToken", "archiveBytes", "manifest")
            val token = value.get("previewToken") as String
            require(token.length == 43 && Policy.decode64(token).size == 32)
            val size = value.number("archiveBytes").also { require(it in 22L..524_288L) }
            val manifest = value.getJSONObject("manifest")
            manifest.fields("schemaVersion", "product", "complete", "components")
            require(manifest.number("schemaVersion") == 1L && manifest.get("product") == "SYN443" && manifest.get("complete") == false)
            val raw = manifest.getJSONArray("components")
            require(raw.length() == DiagnosticArchive.Name.entries.size)
            var total = 0L
            val remote = setOf(DiagnosticArchive.Name.VERSIONS, DiagnosticArchive.Name.CAPABILITIES,
                DiagnosticArchive.Name.HEALTH, DiagnosticArchive.Name.OVERLAY, DiagnosticArchive.Name.CRASHES)
            val rows = DiagnosticArchive.Name.entries.mapIndexed { index, name ->
                val row = raw.getJSONObject(index)
                row.fields("name", "state", "reason", "bytes", "sha256")
                require(row.get("name") == name.path)
                val stateValue = row.get("state") as String; val reason = row.get("reason") as String
                val bytes = row.number("bytes").also { require(it in 0L..65_536L) }
                total += bytes; require(total <= 262_144L)
                val hash = if (row.isNull("sha256")) null else row.get("sha256") as String
                if (hash != null) require(hash.matches(Regex("[0-9a-f]{64}")) && name in remote &&
                    stateValue == "available" && reason == "projection_only")
                else {
                    require(bytes == 0L)
                    if (name !in remote) require(stateValue == "missing" && reason in setOf("unavailable", "unsupported"))
                    else require(stateValue == "missing" && reason == "unavailable" ||
                        stateValue == "error" && reason in setOf("invalid_source", "over_limit"))
                }
                ArchiveComponentReview(name, stateValue, reason, bytes, hash)
            }
            return ArchiveReview(state, remaining, token, size, rows)
        }
    }
}

@Composable
internal fun SupportArchivePanel(lifecycle: Lifecycle, now: () -> Long = SystemClock::elapsedRealtime,
    invoke: suspend (String, DiagnosticWindowScreenOwner, String?) -> JSONObject) {
    val scope = rememberCoroutineScope()
    val rpc by rememberUpdatedState(invoke)
    val clock by rememberUpdatedState(now)
    var visible by remember(lifecycle) { mutableStateOf(lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)) }
    var owner by remember { mutableStateOf<DiagnosticWindowScreenOwner?>(null) }
    var work by remember { mutableStateOf<Job?>(null) }
    var review by remember { mutableStateOf(ArchiveReview("idle")) }
    var deadline by remember { mutableLongStateOf(0L) }
    var lastClock by remember { mutableLongStateOf(0L) }
    var remaining by remember { mutableLongStateOf(0L) }

    fun clear(state: String = "idle") {
        val old = owner; owner = null; old?.leaveForeground()
        work?.cancel(); work = null
        review = ArchiveReview(state); deadline = 0; remaining = 0
        if (old != null) scope.launch { runCatching { rpc("support-archive-cancel", old, null) } }
    }
    fun live(owned: DiagnosticWindowScreenOwner): Boolean {
        val at = clock()
        if (!visible || owner !== owned || !owned.foreground.get() || at < lastClock || deadline > 0 && at >= deadline) return false
        lastClock = at; return true
    }
    fun keep(value: ArchiveReview) {
        val at = clock()
        require(at >= lastClock && value.remaining > 0)
        lastClock = at
        val next = Math.addExact(at, value.remaining)
        deadline = if (deadline == 0L) next else minOf(deadline, next)
        require(at < deadline)
        remaining = deadline - at; review = value
    }
    fun action(method: String, stage: String, owned: DiagnosticWindowScreenOwner) {
        if (work != null || !live(owned)) return
        val prior = review
        review = ArchiveReview(stage)
        val task = scope.launch(start = CoroutineStart.LAZY) {
            try {
                val token = if (method in setOf("support-archive-confirm", "support-archive-send")) checkNotNull(prior.token) else null
                var result = ArchiveReview.decode(rpc(method, owned, token))
                var attempts = 0
                while (result.state in setOf("pending", "preparing", "sending") && attempts++ < 90 && live(owned)) {
                    delay(500); result = ArchiveReview.decode(rpc("support-archive-status", owned, null))
                }
                if (owner !== owned) return@launch
                require(live(owned))
                work = null
                when (stage) {
                    "pending" -> if (result.state == "offer") keep(result) else clear(if (result.state == "no_offer") "no_offer" else "unavailable")
                    "preparing" -> { require(result.state == "preview"); keep(result) }
                    "confirming" -> { require(result.state == "confirmed" && prior.samePreview(result)); keep(result) }
                    "sending" -> clear(if (result.state == "stored") "stored" else "delivery_unknown")
                }
            } catch (cancelled: CancellationException) { throw cancelled }
            catch (_: Exception) { if (owner === owned) { work = null; clear(if (stage == "sending") "delivery_unknown" else "unavailable") } }
        }
        work = task; task.start()
    }

    BackHandler(owner != null) { clear() }
    DisposableEffect(lifecycle) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) visible = true
            if (event == Lifecycle.Event.ON_PAUSE || event == Lifecycle.Event.ON_STOP) { visible = false; clear() }
        }
        lifecycle.addObserver(observer)
        onDispose { owner?.leaveForeground(); work?.cancel(); lifecycle.removeObserver(observer) }
    }
    // Local status only: no new offer lookup, source capture or upload. Session
    // invalidation clears the visible preview before another user choice.
    LaunchedEffect(owner) {
        val owned = owner ?: return@LaunchedEffect
        while (owner === owned) {
            delay(500)
            if (owner !== owned) return@LaunchedEffect
            if (!live(owned)) { clear("unavailable"); return@LaunchedEffect }
            remaining = if (deadline > 0) deadline - clock() else 0
            if (work == null && review.state in setOf("offer", "preview", "confirmed")) {
                val previous = review
                try {
                    val result = ArchiveReview.decode(rpc("support-archive-status", owned, null))
                    if (owner !== owned || work != null || review !== previous) continue
                    require(live(owned) && result.state == previous.state &&
                        (previous.state == "offer" || previous.samePreview(result)))
                    keep(result)
                } catch (cancelled: CancellationException) { throw cancelled }
                catch (_: Exception) { if (owner === owned && work == null) clear("unavailable") }
            }
        }
    }

    Text("Архив для поддержки", style = MaterialTheme.typography.titleMedium)
    when (review.state) {
        "offer", "preview", "confirmed" -> {
            Text("Получатель: контрольная панель SYN443", Modifier.testTag("support-archive-recipient"))
            Text("Время на отправку: ${(remaining + 999) / 1000} сек.", Modifier.testTag("support-archive-deadline"))
            if (review.state == "offer") {
                Text("Подготовка прочитает сохранённое состояние приложения. Новые сетевые проверки не запускаются.")
                Button(onClick = { owner?.let { action("support-archive-prepare", "preparing", it) } },
                    enabled = visible && work == null, modifier = Modifier.testTag("support-archive-prepare")) { Text("Подготовить архив") }
            } else {
                Text("Размер: ${review.bytes} байт", Modifier.testTag("support-archive-size"))
                Text("Состав подготовленного архива:")
                review.rows.forEachIndexed { index, row ->
                    val title = when (row.name) {
                        DiagnosticArchive.Name.VERSIONS -> "Версии"
                        DiagnosticArchive.Name.CAPABILITIES -> "Возможности"
                        DiagnosticArchive.Name.EFFECTIVE_CONFIG -> "Конфигурация"
                        DiagnosticArchive.Name.HEALTH -> "Состояние VPN"
                        DiagnosticArchive.Name.EVENTS -> "События"
                        DiagnosticArchive.Name.CHECKS -> "Проверки"
                        DiagnosticArchive.Name.OVERLAY -> "NetBird"
                        DiagnosticArchive.Name.CRASHES -> "Завершения процесса"
                        DiagnosticArchive.Name.NATIVE_STACKS -> "Нативные стеки"
                    }
                    val state = when (row.state) { "available" -> "очищенные данные"; "error" -> "ошибка источника"; else -> "не включено" }
                    Text("$title: $state, ${row.bytes} байт", Modifier.testTag("support-archive-component-$index"))
                }
                Text("Архив может содержать сведения о работе сети. До отправки его можно закрыть.")
                if (review.state == "preview") Button(
                    onClick = { owner?.let { action("support-archive-confirm", "confirming", it) } },
                    enabled = visible && work == null, modifier = Modifier.testTag("support-archive-confirm"),
                ) { Text("Подтвердить состав") }
                else Button(onClick = { owner?.let { action("support-archive-send", "sending", it) } },
                    enabled = visible && work == null, modifier = Modifier.testTag("support-archive-send")) { Text("Отправить архив") }
            }
        }
        "pending" -> Text("Проверяется запрос поддержки…")
        "preparing" -> Text("Подготавливается архив…")
        "confirming" -> Text("Подтверждается состав…")
        "sending" -> Text("Отправляется архив…")
        else -> {
            when (review.state) {
                "stored" -> Text("Доставка архива подтверждена.", Modifier.testTag("support-archive-stored"))
                "delivery_unknown" -> Text("Доставка архива не подтверждена.", Modifier.testTag("support-archive-unknown"))
                "no_offer" -> Text("Запроса архива нет.")
                "unavailable" -> Text("Запрос архива недоступен.", Modifier.testTag("support-archive-unavailable"))
            }
            OutlinedButton(onClick = {
                if (!visible || owner != null) return@OutlinedButton
                val fresh = DiagnosticWindowScreenOwner(); owner = fresh; lastClock = clock()
                action("support-archive-start", "pending", fresh)
            }, enabled = visible, modifier = Modifier.testTag("support-archive-start")) { Text("Проверить запрос архива") }
        }
    }
    if (owner != null) OutlinedButton(onClick = { clear() }, modifier = Modifier.testTag("support-archive-cancel")) { Text("Закрыть запрос архива") }
}

internal suspend fun supportArchiveCall(context: Context, method: String, owner: DiagnosticWindowScreenOwner,
    previewToken: String?): JSONObject = withContext(Dispatchers.IO) {
    check(method == "support-archive-cancel" || owner.foreground.get())
    val extras = Bundle().apply { putBinder("owner", owner.token); previewToken?.let { putString("previewToken", it) } }
    fun call() = checkNotNull(context.contentResolver.call("content://io.syn443.control".toUri(), method, owner.id, extras))
    val result = if (method == "support-archive-start") owner.startSend().use { read ->
        extras.putParcelable("foreground", read); call()
    } else call()
    check(result.getBoolean("ok"))
    val raw = checkNotNull(result.getString("json")); require(raw.toByteArray(Charsets.UTF_8).size <= 20_480)
    JSONObject(raw)
}
