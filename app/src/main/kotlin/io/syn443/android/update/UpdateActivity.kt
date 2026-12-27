package io.syn443.android.update

import io.syn443.android.Syn443BackButton
import io.syn443.android.Syn443Theme
import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.lifecycleScope
import io.syn443.android.BuildConfig
import io.syn443.identity.BootstrapTrust
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.runInterruptible
import java.util.concurrent.atomic.AtomicReference

internal class UpdateModel : ViewModel() {
    var channel by mutableStateOf<String?>(null)
    var loadingChannel by mutableStateOf(BuildConfig.INSTALLATION_PROFILE.isNotEmpty())
    var picking by mutableStateOf(false)
    var offer by mutableStateOf<UpdateOffer?>(null)
    var staged by mutableStateOf<StagedUpdate?>(null)
    var busy by mutableStateOf(false)
    var handed by mutableStateOf(false)
    var message by mutableStateOf("")
    fun clear() {
        if (!handed) staged?.close()
        staged = null
        offer = null
    }
    override fun onCleared() { clear() }
}

class UpdateActivity : ComponentActivity() {
    private val model by lazy { ViewModelProvider(this)[UpdateModel::class.java] }
    private val verifier by lazy { VerifiedUpdate(applicationContext) }
    private val selectEnvelope = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        model.picking = false
        if (uri != null) request {
            model.clear()
            model.offer = runInterruptible(Dispatchers.IO) { verifier.preview(verifier.readEnvelope(uri)) }
            model.message = ""
        }
    }
    private val selectApk = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        model.picking = false
        val offer = model.offer
        if (uri != null && offer != null) request {
            model.staged?.close()
            model.staged = null
            val pending = AtomicReference<StagedUpdate?>()
            try {
                val candidate = runInterruptible(Dispatchers.IO) { verifier.stage(offer, uri).also(pending::set) }
                model.staged = candidate
                pending.set(null)
                model.message = "Подпись, версия и содержимое APK проверены."
            } finally {
                pending.getAndSet(null)?.close()
            }
        }
    }
    private val openInstaller = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        model.handed = false
        model.clear()
        model.message = "Окно установки закрыто."
    }
    private val allowSource = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        model.message = if (packageManager.canRequestPackageInstalls()) "Можно перейти к установке."
                        else "Установка из SYN443 требует разрешения Android."
    }

    private fun pick(apk: Boolean) {
        if (model.busy || model.handed || model.picking || model.channel == null || apk && model.offer == null) return
        model.picking = true
        try {
            (if (apk) selectApk else selectEnvelope).launch(arrayOf("*/*"))
            return
        } catch (_: ActivityNotFoundException) {
            model.message = "На устройстве нет приложения для выбора файлов."
        } catch (_: SecurityException) {
            model.message = "Android запретил выбор файла."
        }
        model.picking = false
    }

    private fun request(operation: suspend () -> Unit) {
        if (model.busy || model.handed || model.picking) return
        model.busy = true
        model.message = ""
        lifecycleScope.launch {
            try {
                operation()
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                model.message = "Обновление не принято. Проверьте файл, вход в SYN443 и действующую политику."
            } finally {
                model.busy = false
            }
        }
    }

    private fun install(update: StagedUpdate) = request {
        if (!packageManager.canRequestPackageInstalls()) {
            allowSource.launch(Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.fromParts("package", packageName, null)))
            return@request
        }
        val intent = runInterruptible(Dispatchers.IO) { verifier.installer(update) }
        if (!lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED) || model.staged !== update) return@request
        openInstaller.launch(intent)
        model.handed = true
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        lifecycleScope.launch {
            model.channel = runInterruptible(Dispatchers.IO) {
                verifier.pruneAbandoned()
                runCatching { BootstrapTrust.installationProfile(BuildConfig.INSTALLATION_PROFILE).releaseAuthority?.channel }.getOrNull()
            }
            model.loadingChannel = false
        }
        setContent {
            Syn443Theme {
                Surface(Modifier.fillMaxSize()) {
                    val staged = model.staged
                    UpdateScreen(
                        channel = model.channel, loadingChannel = model.loadingChannel,
                        version = model.offer?.release?.apk?.versionCode,
                        staged = staged != null && staged.offer === model.offer,
                        busy = model.busy, blocked = model.handed || model.picking,
                        message = model.message, onBack = { finish() },
                        onManifest = { pick(false) }, onApk = { pick(true) },
                        onInstall = { if (staged != null && model.staged === staged) install(staged) },
                    )
                }
            }
        }
    }
}

@Composable
internal fun UpdateScreen(
    channel: String?, loadingChannel: Boolean, version: Long?, staged: Boolean, busy: Boolean,
    blocked: Boolean, message: String, onBack: () -> Unit, onManifest: () -> Unit,
    onApk: () -> Unit, onInstall: () -> Unit,
) {
    Box(Modifier.fillMaxSize().safeDrawingPadding(), contentAlignment = Alignment.TopCenter) {
        Column(
            Modifier.widthIn(max = 640.dp).fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Syn443BackButton(onBack, Modifier.testTag("update-back"))
                Text("Обновление приложения", Modifier.weight(1f).semantics { heading() },
                    style = MaterialTheme.typography.titleLargeEmphasized)
            }
            Text("Установлена версия " + BuildConfig.VERSION_NAME)
            when {
                loadingChannel -> LinearProgressIndicator(Modifier.fillMaxWidth())
                channel == null -> Text("В этой сборке канал обновлений не настроен.")
                else -> {
                    Text("Канал " + channel, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    val enabled = !busy && !blocked
                    OutlinedButton(enabled = enabled, onClick = onManifest, shapes = ButtonDefaults.shapes(),
                        modifier = Modifier.fillMaxWidth().testTag("update-manifest")) {
                        Text("Выбрать манифест обновления")
                    }
                    if (version != null) {
                        Text("К установке доступна сборка $version")
                        OutlinedButton(enabled = enabled, onClick = onApk, shapes = ButtonDefaults.shapes(),
                            modifier = Modifier.fillMaxWidth().testTag("update-apk")) {
                            Text("Выбрать APK")
                        }
                        if (staged) {
                            Button(enabled = enabled, onClick = onInstall, shapes = ButtonDefaults.shapes(),
                                modifier = Modifier.fillMaxWidth().testTag("update-install")) {
                                Text("Перейти к установке")
                            }
                        }
                    }
                    if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
                }
            }
            if (message.isNotEmpty()) Text(message, Modifier.semantics { liveRegion = LiveRegionMode.Polite })
        }
    }
}
