package io.syn443.android

import android.content.Context
import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.unit.dp
import io.syn443.android.chat.SupportActivity
import io.syn443.android.support.DiagnosticsActivity
import io.syn443.android.update.UpdateActivity
import io.syn443.android.vpn.AdminPanelShortcut
import io.syn443.android.vpn.LoginControls
import io.syn443.android.vpn.VpnControls
import io.syn443.decision.Coordinator
import io.syn443.decision.Decision
import io.syn443.decision.Request
import kotlinx.serialization.json.*

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            Syn443Theme {
                Surface(Modifier.fillMaxSize()) {
                    Box(Modifier.fillMaxSize().safeDrawingPadding(), contentAlignment = Alignment.TopCenter) {
                        Home(intent.getLongExtra("syn443.consentGeneration", -1))
                    }
                }
            }
        }
    }
}

internal enum class HomeDestination(
    val title: String, val tag: String, val activity: Class<out ComponentActivity>,
) {
    Enrollment("Привязать по приглашению или QR", "manual-enrollment", EnrollmentActivity::class.java),
    Chat("Чат с администратором", "support-chat", SupportActivity::class.java),
    Update("Обновление приложения", "application-update", UpdateActivity::class.java);

    fun intent(context: Context): Intent = Intent(context, activity).apply {
        addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP)
        if (this@HomeDestination == Chat) addFlags(Intent.FLAG_ACTIVITY_REORDER_TO_FRONT)
    }
}

@Composable
internal fun HomeNavigation(admin: AdminPanelShortcut? = null, onOpen: (HomeDestination) -> Unit) {
    Text("Приложение", Modifier.semantics { heading() }, style = MaterialTheme.typography.titleMediumEmphasized)
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(ListItemDefaults.SegmentedGap)) {
        val destinations = HomeDestination.entries
        val count = destinations.size + if (admin == null) 0 else 1
        destinations.forEachIndexed { index, destination ->
            SegmentedListItem(
                onClick = { onOpen(destination) },
                shapes = ListItemDefaults.segmentedShapes(index, count),
                modifier = Modifier.fillMaxWidth().testTag(destination.tag),
                trailingContent = { Icon(painterResource(R.drawable.ic_next), contentDescription = null) },
            ) {
                Text(destination.title)
            }
        }
        if (admin != null) {
            SegmentedListItem(
                onClick = admin.open,
                enabled = admin.enabled,
                shapes = ListItemDefaults.segmentedShapes(destinations.size, count),
                modifier = Modifier.fillMaxWidth().testTag("menu-admin-panel"),
                trailingContent = { Icon(painterResource(R.drawable.ic_next), contentDescription = null) },
            ) {
                Text("Администрирование")
            }
        }
    }
}

@Composable
private fun Home(consentGeneration: Long) {
    val context = LocalContext.current
    Column(
        Modifier.widthIn(max = 640.dp).fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Column {
            Text("SYN443", Modifier.semantics { heading() }, style = MaterialTheme.typography.headlineLargeEmphasized)
            Text("Secure Your Network", style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        VpnControls(consentGeneration) { vpnStopped, connection ->
            LoginControls(vpnStopped, connection = {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = MaterialTheme.shapes.extraLarge,
                    color = MaterialTheme.colorScheme.surfaceContainerHigh,
                ) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        connection()
                    }
                }
                // Diagnostics stay above changing session and administrator details.
                OutlinedButton(
                    onClick = { context.startActivity(Intent(context, DiagnosticsActivity::class.java)
                        .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP)) },
                    shapes = ButtonDefaults.shapes(),
                    modifier = Modifier.fillMaxWidth().testTag("support-diagnostics"),
                ) { Text("Диагностический архив") }
            }, navigation = { panel ->
                HomeNavigation(panel) { context.startActivity(it.intent(context)) }
            })
        }
        if (BuildConfig.DEBUG) {
            var demoOpen by rememberSaveable { mutableStateOf(false) }
            BackHandler(enabled = demoOpen) { demoOpen = false }
            TextButton(
                onClick = { demoOpen = !demoOpen },
                shapes = ButtonDefaults.shapes(),
                modifier = Modifier.testTag("developer-tools").semantics {
                    stateDescription = if (demoOpen) "Раскрыто" else "Свёрнуто"
                },
            ) { Text(if (demoOpen) "Скрыть модель маршрутизации" else "Модель маршрутизации для разработчиков") }
            if (demoOpen) {
                val request = remember {
                    val fixture = context.assets.open("decision-vectors.json").bufferedReader().use { it.readText() }
                    val input = Decision.json.parseToJsonElement(fixture).jsonObject["cases"]!!.jsonArray.first().jsonObject["input"]!!
                    Decision.decode(input.toString())
                }
                RoutePrototype(request)
            }
        }
    }
}

@Composable
private fun RoutePrototype(request: Request) {
    val coordinator = remember { Coordinator(request.context) }
    var state by remember { mutableStateOf(coordinator.snapshot()) }
    var pending by remember { mutableStateOf<Request?>(null) }
    var outcome by remember { mutableStateOf("Проверка ещё не запускалась") }
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("Модель выбора маршрута (тестовые данные).", Modifier.testTag("prototype"))
        Text("Эпоха сети: " + state.context.networkEpoch, Modifier.testTag("epoch"))
        Text(if (state.desiredOn) "Модель запущена" else "Остановлено", Modifier.testTag("state"))
        Text(outcome, Modifier.testTag("outcome"))
        Button(onClick = {
            val dispatchContext = coordinator.start()
            // Only synthetic fixture templates are restamped here. Real probe evidence
            // must keep its original dispatch context through completion.
            pending = request.copy(
                context = dispatchContext,
                candidates = request.candidates.map { it.copy(context = dispatchContext) },
            )
            state = coordinator.snapshot()
            outcome = "Результат ожидает применения"
        }, shapes = ButtonDefaults.shapes(), modifier = Modifier.testTag("start")) { Text("Запустить проверку") }
        Button(onClick = {
            coordinator.networkChanged()
            state = coordinator.snapshot()
            outcome = "Сеть изменена"
        }, shapes = ButtonDefaults.shapes(), modifier = Modifier.testTag("network")) { Text("Сменить сеть в модели") }
        Button(onClick = {
            val job = pending
            val selected = job?.let { Decision.select(it).selectedPathId }
            val accepted = if (job != null && selected != null) coordinator.tryApply(job.context, selected) else false
            state = coordinator.snapshot()
            outcome = if (accepted) "Выбран тестовый маршрут: " + selected else "Устаревший результат отклонён"
        }, shapes = ButtonDefaults.shapes(), modifier = Modifier.testTag("apply")) { Text("Применить результат") }
        Button(onClick = {
            coordinator.stop()
            state = coordinator.snapshot()
            outcome = "Остановлено пользователем"
        }, shapes = ButtonDefaults.shapes(), modifier = Modifier.testTag("stop")) { Text("Стоп") }
    }
}

