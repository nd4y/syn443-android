package io.syn443.android.admin

import android.content.ContentResolver
import android.os.Binder
import android.os.Bundle
import android.os.ParcelFileDescriptor
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.core.net.toUri
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.LifecycleOwner
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.util.UUID

internal class AdvisoryScreen : AutoCloseable {
    val id = UUID.randomUUID().toString().replace("-", "")
    val token = Binder()
    private var writer: ParcelFileDescriptor? = null
    private var confirmationWriter: ParcelFileDescriptor? = null
    private var confirmationClaimed = false
    @Volatile var active = true
        private set

    @Synchronized
    fun pipe(): ParcelFileDescriptor {
        check(active && writer == null)
        val (read, write) = ParcelFileDescriptor.createPipe()
        writer = write
        return read
    }

    /** The caller checks the review. This screen owns only the two foreground signals. */
    @Synchronized
    fun confirmationPipe(): ParcelFileDescriptor {
        check(active && writer != null && !confirmationClaimed)
        confirmationClaimed = true
        val (read, write) = ParcelFileDescriptor.createPipe()
        confirmationWriter = write
        return read
    }

    @Synchronized
    override fun close() {
        active = false
        runCatching { writer?.close() }
        runCatching { confirmationWriter?.close() }
        writer = null
        confirmationWriter = null
    }
}

internal class AdvisoryRow(val index: Int, val label: String, val hops: String)
internal class AdvisoryView(val state: String, val rows: List<AdvisoryRow> = emptyList(), val reason: String = "")

internal interface AdvisoryResetBridge {
    suspend fun begin(generation: Long, owner: AdvisoryScreen): Boolean
    suspend fun view(generation: Long, owner: AdvisoryScreen): AdvisoryView
    suspend fun confirm(generation: Long, owner: AdvisoryScreen, route: Int): Boolean
}

internal class ResolverAdvisoryReset(private val resolver: ContentResolver) : AdvisoryResetBridge {
    private val uri = "content://io.syn443.control".toUri()
    private fun input(generation: Long, owner: AdvisoryScreen) = Bundle().apply {
        putLong("generation", generation)
        putBinder("owner", owner.token)
    }
    private fun call(method: String, owner: AdvisoryScreen, input: Bundle): Bundle {
        check(owner.active)
        return checkNotNull(resolver.call(uri, method, owner.id, input)).also { check(it.getBoolean("ok")) }
    }
    override suspend fun begin(generation: Long, owner: AdvisoryScreen): Boolean = withContext(Dispatchers.IO) {
        owner.pipe().use { read ->
            val extras = input(generation, owner).apply { putParcelable("foreground", read) }
            call("admin-advisory-start", owner, extras).getBoolean("admitted")
        }
    }
    override suspend fun view(generation: Long, owner: AdvisoryScreen): AdvisoryView = withContext(Dispatchers.IO) {
        val raw = checkNotNull(call("admin-advisory-view", owner, input(generation, owner)).getString("json"))
        require(raw.toByteArray(Charsets.UTF_8).size in 1..32_768)
        val json = JSONObject(raw)
        val state = json.get("state") as String
        require(state in setOf("pending", "preview", "authorizing", "done", "failed", "unavailable"))
        val rows = if (state == "preview") {
            val values = json.getJSONArray("routes")
            require(values.length() in 1..16)
            List(values.length()) { i ->
                val value = values.getJSONObject(i)
                require(value.get("index") == i)
                val label = value.get("label") as String
                val hops = value.get("hops") as String
                require(label.length in 1..80 && hops.length in 1..160)
                AdvisoryRow(i, label, hops)
            }
        } else emptyList()
        AdvisoryView(state, rows, json.optString("reason").take(64))
    }
    override suspend fun confirm(generation: Long, owner: AdvisoryScreen, route: Int): Boolean = withContext(Dispatchers.IO) {
        val extras = input(generation, owner).apply { putInt("route", route) }
        call("admin-advisory-confirm", owner, extras).getBoolean("admitted")
    }
}

@Composable
internal fun AdminAdvisoryReset(generation: Long, bridge: AdvisoryResetBridge, enabled: Boolean) {
    val lifecycle = (LocalContext.current as LifecycleOwner).lifecycle
    val scope = rememberCoroutineScope()
    var visible by remember(lifecycle) { mutableStateOf(lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)) }
    var review by remember(generation) { mutableStateOf<AdvisoryScreen?>(null) }
    var view by remember(generation) { mutableStateOf(AdvisoryView("idle")) }
    var choice by remember(generation) { mutableStateOf<AdvisoryRow?>(null) }
    var task by remember(generation) { mutableStateOf<Job?>(null) }

    fun close() {
        review?.close()
        review = null
        task?.cancel()
        task = null
        choice = null
    }
    DisposableEffect(lifecycle, generation, bridge) {
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_RESUME -> visible = true
                Lifecycle.Event.ON_PAUSE, Lifecycle.Event.ON_DESTROY -> {
                    visible = false
                    close()
                    view = AdvisoryView("idle")
                }
                else -> Unit
            }
        }
        lifecycle.addObserver(observer)
        onDispose {
            lifecycle.removeObserver(observer)
            close()
        }
    }
    fun run(owner: AdvisoryScreen, waiting: String, request: suspend () -> Boolean) {
        view = AdvisoryView(waiting)
        task = scope.launch {
            val noResult = AdvisoryView(if (waiting == "authorizing") "unconfirmed" else "unavailable")
            val result = try {
                var observed = if (request()) bridge.view(generation, owner) else noResult
                repeat(40) {
                    if (observed.state == waiting) {
                        delay(750)
                        observed = bridge.view(generation, owner)
                    }
                }
                if (observed.state == waiting || observed.state == "unavailable") noResult else observed
            } catch (error: CancellationException) {
                throw error
            } catch (_: Exception) {
                noResult
            }
            if (!visible || review !== owner) return@launch
            view = result
            task = null
            if (result.state != "preview") {
                owner.close()
                review = null
            }
        }
    }

    Column {
        OutlinedButton(
            shapes = ButtonDefaults.shapes(),
            onClick = {
                if (visible && review == null) {
                    val owner = AdvisoryScreen()
                    review = owner
                    run(owner, "pending") { bridge.begin(generation, owner) }
                }
            },
            enabled = enabled && visible && review == null,
            modifier = Modifier.testTag("admin-advisory-start"),
        ) { Text("Сбросить оценку локального пути") }
        when (view.state) {
            "pending" -> Text("Загружаем текущие пути на этом устройстве…")
            "preview" -> {
                Text("Выберите текущий путь на этом устройстве.")
                view.rows.forEach { row ->
                    TextButton(shapes = ButtonDefaults.shapes(), onClick = { if (visible) choice = row },
                        modifier = Modifier.testTag("admin-advisory-route-${row.index}")) {
                        Column {
                            Text(row.label)
                            Text(row.hops)
                        }
                    }
                }
            }
            "authorizing" -> Text("Проверяем разрешение на сервере…")
            "done" -> Text("Оценка стабильности пути сброшена.", Modifier.testTag("admin-advisory-done"))
            "failed" -> Text(adminErrorText(view.reason), Modifier.testTag("admin-advisory-failed"))
            "unconfirmed" -> Text("Сброс оценки пути не подтверждён.", Modifier.testTag("admin-advisory-unconfirmed"))
            "unavailable" -> Text("Действующий локальный путь или разрешение недоступны.",
                Modifier.testTag("admin-advisory-unavailable"))
        }
        if (review != null) {
            TextButton(shapes = ButtonDefaults.shapes(), onClick = { close(); view = AdvisoryView("idle") },
                modifier = Modifier.testTag("admin-advisory-cancel")) { Text("Отменить сброс") }
        }
    }
    val row = choice
    if (row != null) AlertDialog(
        onDismissRequest = { choice = null },
        title = { Text("Сбросить оценку пути?") },
        text = { Text("${row.label}\n${row.hops}\nОчищается оценка стабильности этого пути. VPN продолжит работать.", Modifier.verticalScroll(rememberScrollState())) },
        confirmButton = {
            Button(shapes = ButtonDefaults.shapes(), onClick = {
                val owner = review
                if (visible && owner != null && view.state == "preview" && choice === row) {
                    choice = null
                    run(owner, "authorizing") { bridge.confirm(generation, owner, row.index) }
                }
            }, modifier = Modifier.testTag("admin-advisory-confirm")) { Text("Подтвердить сброс") }
        },
        dismissButton = { TextButton(shapes = ButtonDefaults.shapes(), onClick = { choice = null }) { Text("Назад") } },
    )
}
