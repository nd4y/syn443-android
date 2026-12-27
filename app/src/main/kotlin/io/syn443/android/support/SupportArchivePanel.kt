package io.syn443.android.support

import android.os.Build
import android.os.SystemClock
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.platform.testTag
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import io.syn443.android.BuildConfig
import io.syn443.identity.RemoteSupportArchive
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.time.Instant

private const val MAX_STAMP = 9_007_199_254_740_991L

private fun JSONObject.exactFields(vararg names: String) = require(keys().asSequence().toSet() == names.toSet())

private fun JSONObject.integer(name: String): Long {
    val raw = get(name)
    require(raw is Int || raw is Long)
    return (raw as Number).toLong()
}

private class ArchiveSummary(
    val bytes: Int, val sha256: String, val phase: String, val reason: String,
    val desiredOn: Boolean, val engineActive: Boolean?, val resumeRequired: Boolean,
) {
    companion object {
        fun checked(value: JSONObject): ArchiveSummary {
            val components = value.getJSONObject("components")
            components.exactFields("versions.json", "health.json")
            val versions = components.getJSONObject("versions.json")
            versions.exactFields("schemaVersion", "versionName", "versionCode", "sdk")
            require(versions.integer("schemaVersion") == 1L && versions.get("versionName") == BuildConfig.VERSION_NAME &&
                versions.integer("versionCode") == BuildConfig.VERSION_CODE.toLong() &&
                versions.integer("sdk") == Build.VERSION.SDK_INT.toLong())
            val health = components.getJSONObject("health.json")
            val fields = arrayOf("schemaVersion", "phase", "reason", "desiredOn", "resumeRequired")
            if (health.has("engineActive")) health.exactFields(*fields, "engineActive")
            else health.exactFields(*fields)
            require(health.integer("schemaVersion") == 1L)
            // The production encoder checks the same closed enum sets as the server.
            // Compare the whole deterministic ZIP, including its generated manifest.
            val expected = RemoteSupportArchive.create(mapOf(
                "versions.json" to versions.toString().encodeToByteArray(),
                "health.json" to health.toString().encodeToByteArray(),
            ))
            require(value.get("archiveBytes") == expected.size && value.get("archiveSha256") == expected.sha256)
            return ArchiveSummary(expected.size, expected.sha256, health.get("phase") as String, health.get("reason") as String,
                health.get("desiredOn") as Boolean, health.opt("engineActive") as Boolean?, health.get("resumeRequired") as Boolean)
        }
    }
}

private class ArchiveReview(
    val state: StatusView = StatusView.IDLE,
    val deadline: Long = 0L,
    val expiresAt: Long = 0L,
    val summary: ArchiveSummary? = null,
    val acceptedAt: Long = 0L,
) {
    companion object {
        fun decode(value: JSONObject, started: Long): ArchiveReview {
            require(value.integer("schemaVersion") == 1L)
            val wire = value.get("state") as String
            val state = StatusView.entries.single { it.wire == wire }
            if (state == StatusView.COMPLETED) {
                value.exactFields("schemaVersion", "state", "acceptedAtMs")
                val acceptedAt = value.integer("acceptedAtMs")
                require(acceptedAt in 1L..MAX_STAMP)
                return ArchiveReview(state, acceptedAt = acceptedAt)
            }
            if (state != StatusView.OFFER && state != StatusView.PREVIEW) {
                value.exactFields("schemaVersion", "state")
                return ArchiveReview(state)
            }
            require(value.get("recipient") == "control_plane")
            val expires = value.integer("expiresAtMs")
            val remaining = value.integer("remainingMs")
            require(remaining in 1L..120_000L && expires in (remaining + 1)..MAX_STAMP)
            val fields = arrayOf("schemaVersion", "state", "recipient", "expiresAtMs", "remainingMs")
            if (state == StatusView.OFFER) {
                value.exactFields(*fields)
                return ArchiveReview(state, started + remaining, expires)
            }
            value.exactFields(*fields, "archiveBytes", "archiveSha256", "components")
            return ArchiveReview(state, started + remaining, expires, ArchiveSummary.checked(value))
        }
    }
}

internal val ArchiveSubmitButton: @Composable (Boolean, () -> Unit) -> Unit = { enabled, submit ->
    Button(shapes = ButtonDefaults.shapes(), onClick = submit, enabled = enabled,
        modifier = Modifier.testTag("support-archive-submit")) { Text("Отправить") }
}

@Composable
internal fun SupportArchivePanel(
    lifecycle: Lifecycle,
    elapsed: () -> Long = SystemClock::elapsedRealtime,
    submitButton: @Composable (Boolean, () -> Unit) -> Unit = ArchiveSubmitButton,
    invoke: suspend (String, DiagnosticWindowScreenOwner) -> JSONObject,
) {
    val scope = rememberCoroutineScope()
    val window = LocalWindowInfo.current
    val rpc by rememberUpdatedState(invoke)
    var visible by remember(lifecycle) { mutableStateOf(lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)) }
    var owner by remember { mutableStateOf<DiagnosticWindowScreenOwner?>(null) }
    var work by remember { mutableStateOf<Job?>(null) }
    // No saved state, disk export, implicit lookup, preparation or resubmission.
    var review by remember { mutableStateOf(ArchiveReview()) }
    var remaining by remember { mutableLongStateOf(0L) }

    fun clear(next: ArchiveReview = ArchiveReview()) {
        val previous = owner
        owner = null
        previous?.leaveForeground()
        work?.cancel()
        work = null
        review = next
        remaining = 0L
        if (previous != null) scope.launch { runCatching { rpc("support-archive-cancel", previous) } }
    }

    fun foreground() = visible && window.isWindowFocused && lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)

    fun request(shown: ArchiveReview, stage: StatusView) {
        if (work != null || review !== shown || !foreground()) return
        val method = when (stage) {
            StatusView.PENDING -> if (owner == null) "support-archive-start" else return
            StatusView.PREPARING -> if (shown.state == StatusView.OFFER) "support-archive-preview" else return
            StatusView.SENDING -> if (shown.state == StatusView.PREVIEW && shown.summary != null) "support-archive-submit" else return
            else -> return
        }
        val owned = if (stage == StatusView.PENDING) DiagnosticWindowScreenOwner().also { owner = it } else owner ?: return
        val expiresAt = shown.expiresAt
        val deadline = shown.deadline
        if (deadline != 0L && elapsed() >= deadline) return clear(ArchiveReview(StatusView.UNAVAILABLE))
        review = ArchiveReview(stage, deadline, expiresAt)
        val task = scope.launch(start = CoroutineStart.LAZY) {
            val failure = if (stage == StatusView.SENDING) StatusView.DELIVERY_UNKNOWN else StatusView.UNAVAILABLE
            try {
                var action = method
                var attempts = 0
                while (owner === owned && visible && owned.foreground.get()) {
                    if (!foreground()) return@launch clear()
                    val started = elapsed()
                    check(deadline == 0L || started < deadline)
                    val reply = rpc(action, owned)
                    if (owner !== owned || !visible) return@launch
                    if (!foreground()) return@launch clear()
                    val result = ArchiveReview.decode(reply, started)
                    if (result.state == stage && attempts++ < 90) {
                        action = "support-archive-status"
                        delay(500L)
                        continue
                    }
                    work = null
                    when {
                        stage == StatusView.PENDING && result.state == StatusView.OFFER -> {
                            check(elapsed() < result.deadline)
                            review = result
                        }
                        stage == StatusView.PENDING && result.state == StatusView.NO_OFFER -> clear(result)
                        stage == StatusView.PREPARING && result.state == StatusView.PREVIEW -> {
                            val end = minOf(result.deadline, deadline)
                            check(result.expiresAt == expiresAt && elapsed() < end)
                            review = ArchiveReview(StatusView.PREVIEW, end, expiresAt, result.summary)
                        }
                        stage == StatusView.SENDING && result.state == StatusView.COMPLETED &&
                            result.acceptedAt < expiresAt && elapsed() < deadline -> clear(result)
                        else -> clear(ArchiveReview(failure))
                    }
                    return@launch
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                if (owner === owned) clear(ArchiveReview(failure))
            }
        }
        work = task
        task.start()
    }

    DisposableEffect(lifecycle) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) visible = true
            if (event == Lifecycle.Event.ON_PAUSE || event == Lifecycle.Event.ON_STOP) {
                visible = false
                clear()
            }
        }
        lifecycle.addObserver(observer)
        onDispose {
            lifecycle.removeObserver(observer)
            clear()
        }
    }

    // A resumed activity may lose input focus in multi-window mode.
    val focused = window.isWindowFocused
    LaunchedEffect(focused) {
        if (!focused && owner != null) clear()
    }
    val shown = review
    LaunchedEffect(shown) {
        if (shown.deadline > 0L) {
            while (review === shown) {
                val left = shown.deadline - elapsed()
                if (left <= 0L) {
                    clear(ArchiveReview(if (shown.state == StatusView.SENDING) StatusView.DELIVERY_UNKNOWN else StatusView.UNAVAILABLE))
                    break
                }
                remaining = left
                delay(minOf(1_000L, left))
            }
        }
    }

    Text("Отчёт для поддержки", style = MaterialTheme.typography.titleMedium)
    when (shown.state) {
        StatusView.PENDING -> Text("Проверяем, запрошен ли отчёт…")
        StatusView.PREPARING -> Text("Готовим отчёт для проверки…")
        StatusView.SENDING -> Text("Отправляем отчёт…")
        StatusView.OFFER, StatusView.PREVIEW -> {
            Text("Получатель - панель управления SYN443", Modifier.testTag("support-archive-recipient"))
            Text("Запрос действует до ${Instant.ofEpochMilli(shown.expiresAt)}. Осталось ${(remaining + 999L) / 1000L} с.",
                Modifier.testTag("support-archive-deadline"))
            if (shown.state == StatusView.OFFER) {
                Text("Отчёт включает версию приложения и Android, состояние VPN и движка. Сначала вы сможете проверить эти данные. Для отправки потребуется отдельное подтверждение.")
                Button(shapes = ButtonDefaults.shapes(), onClick = { request(shown, StatusView.PREPARING) }, enabled = visible && focused && work == null,
                    modifier = Modifier.testTag("support-archive-preview")) { Text("Подготовить отчёт") }
            } else shown.summary?.let { summary ->
                ArchiveContents(summary)
                submitButton(visible && focused && work == null) { request(shown, StatusView.SENDING) }
            }
        }
        else -> {
            when (shown.state) {
                StatusView.NO_OFFER -> Text("Запросов на отчёт нет.")
                StatusView.UNAVAILABLE -> Text("Запрос отчёта недоступен.", Modifier.testTag("support-archive-unavailable"))
                StatusView.COMPLETED -> Text("Получение отчёта подтверждено ${Instant.ofEpochMilli(shown.acceptedAt)}.",
                    Modifier.testTag("support-archive-completed"))
                StatusView.DELIVERY_UNKNOWN -> Text("Доставка отчёта не подтверждена.", Modifier.testTag("support-archive-unknown"))
                else -> Unit
            }
            OutlinedButton(shapes = ButtonDefaults.shapes(), onClick = { request(shown, StatusView.PENDING) }, enabled = visible && focused,
                modifier = Modifier.testTag("support-archive-start")) { Text("Проверить запрос отчёта") }
        }
    }
    if (owner != null) {
        OutlinedButton(shapes = ButtonDefaults.shapes(), onClick = {
            if (review === shown) clear(if (shown.state == StatusView.SENDING) ArchiveReview(StatusView.DELIVERY_UNKNOWN) else ArchiveReview())
        }, modifier = Modifier.testTag("support-archive-cancel")) { Text("Отменить") }
    }
}

@Composable
private fun ArchiveContents(summary: ArchiveSummary) {
    fun answer(value: Boolean) = if (value) "да" else "нет"
    Text("Проверьте содержимое ZIP перед отправкой", style = MaterialTheme.typography.titleSmall)
    Text("versions.json (схема 1)\nSYN443 ${BuildConfig.VERSION_NAME}, сборка ${BuildConfig.VERSION_CODE}\nAndroid SDK ${Build.VERSION.SDK_INT}",
        Modifier.testTag("support-archive-versions"))
    Text("health.json (схема 1)\nСостояние VPN - ${summary.phase}\nКод причины - ${summary.reason}\n" +
        "Включение VPN запрошено - ${answer(summary.desiredOn)}\nДвижок работает - ${summary.engineActive?.let(::answer) ?: "неизвестно, поле не отправляется"}\n" +
        "Нужно возобновить вручную - ${answer(summary.resumeRequired)}", Modifier.testTag("support-archive-health"))
    Text("manifest.json - технический указатель со статусами компонентов, размерами и контрольными суммами. Других файлов в ZIP нет.",
        Modifier.testTag("support-archive-manifest"))
    Text("Размер ZIP - ${summary.bytes} байт\nSHA-256\n${summary.sha256}", Modifier.testTag("support-archive-digest"),
        style = MaterialTheme.typography.bodySmall)
}
