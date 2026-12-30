package io.syn443.android.vpn

import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ButtonDefaults
import android.content.ContentResolver
import androidx.activity.compose.LocalActivity
import android.content.Intent
import android.os.Bundle
import android.os.SystemClock
import io.syn443.android.invitationAction
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.selection.DisableSelection
import io.syn443.android.EnrollmentActivity
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.FilledTonalButton
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.LocalSaveableStateRegistry
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.core.net.toUri
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

/** One reader per started UI. An unreadable reply must replace any prior permissions. */
internal class AccountStatusUpdates {
    private var previous: String? = null

    fun changed(payload: String?, consumePair: (JSONObject) -> Unit = {}): JSONObject? {
        val raw = payload ?: "{}"
        // JSONObject uses reference equality. Replacing it on every poll
        // would invalidate the entire account and VPN controls every second.
        if (previous == raw) return null
        val status = runCatching { JSONObject(raw) }.getOrElse { JSONObject() }
        if (status.has("pairCode") || status.has("inviteThumbprint") || status.has("inviteUntilElapsedMs")) {
            // Never keep a code or fingerprint in the account's deduplication
            // cache. Even an identical reply must be read again after resume.
            consumePair(status)
            status.remove("pairCode")
            status.remove("inviteThumbprint")
            status.remove("inviteUntilElapsedMs")
            val withoutPair = status.toString()
            if (previous == withoutPair) return null
            previous = withoutPair
        } else previous = raw
        return status
    }

    override fun toString() = "AccountStatusUpdates([redacted])"
}

// The controls must render one reply with the foreground visit that admitted
// it. Child compositions never re-read the mutable holder for display. Only
// event admissions and results crossing a suspension consult the live reply.
private class AccountFrame(val status: JSONObject, val visit: Long, val pairing: Pairing? = null)

private class Pairing(
    val generation: Long, val code: String, val fingerprint: String, val untilMs: Long, val owner: Any = Any(),
) {
    override fun toString() = "Pairing([redacted])"
}

private fun pairingReview(status: JSONObject, previous: Pairing?, nowMs: Long): Pairing? {
    if (status.opt("phase") != "INVITING" || status.opt("inviteState") != "pending_approval") return null
    val code = status.opt("pairCode") as? String ?: return null
    val key = status.opt("inviteThumbprint") as? String ?: return null
    fun number(name: String): Long? = when (val value = status.opt(name)) {
        is Int -> value.toLong()
        is Long -> value
        else -> null
    }
    val until = number("inviteUntilElapsedMs") ?: return null
    val generation = number("generation") ?: return null
    if (generation < 0 || nowMs < 0 || until <= nowMs || until - nowMs > 600_000L ||
        !code.matches(Regex("[0-9]{6}")) ||
        !key.matches(Regex("[A-Za-z0-9_-]{43}"))) return null
    if (previous != null && previous.untilMs > nowMs && previous.generation == generation &&
        previous.code == code && previous.fingerprint == key) {
        // Polls may shorten the bound, but never extend an existing disclosure.
        return if (previous.untilMs <= until) previous else Pairing(generation, code, key, until, previous.owner)
    }
    return Pairing(generation, code, key, until)
}

@Composable
internal fun LoginControls(
    vpnStopped: Boolean,
    connection: @Composable () -> Unit = {},
    navigation: @Composable (AdminPanelShortcut?) -> Unit = {},
    startLogin: (suspend (Long) -> Boolean)? = null,
    restartLogin: (suspend (Long,Long) -> Boolean)? = null,
    chooseRouteSelection: (suspend (Long, Boolean) -> Boolean)? = null,
    pairingClock: () -> Long = SystemClock::elapsedRealtime,
    readAccount: suspend (ContentResolver) -> Bundle? = { resolver ->
        resolver.withControllerReader { it.accountStatus() }
    },
) {
    val context=LocalContext.current;val scope=rememberCoroutineScope()
    val uri=remember {"content://io.syn443.control".toUri()}
    var published by remember { mutableStateOf(AccountFrame(JSONObject(), -1L)) }
    var message by remember {mutableStateOf("")}
    var launchGeneration by remember {mutableStateOf<Long?>(null)}
    var launchAfterRevision by remember {mutableStateOf<Long?>(null)}
    val activity = LocalActivity.current
    val lifecycle=(context as LifecycleOwner).lifecycle
    var visible by remember {mutableStateOf(lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED))}
    var panelForeground by remember {mutableStateOf(lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED))}
    var foregroundVisit by remember {mutableLongStateOf(0L)}
    DisposableEffect(lifecycle) {
        val observer=LifecycleEventObserver {_,event->
            if (event == Lifecycle.Event.ON_PAUSE) foregroundVisit++
            if ((event == Lifecycle.Event.ON_PAUSE || event == Lifecycle.Event.ON_STOP) && published.pairing != null) {
                published = AccountFrame(published.status, -1L)
            }
            visible=lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)
            panelForeground=lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)
        }
        lifecycle.addObserver(observer);onDispose {lifecycle.removeObserver(observer)}
    }
    suspend fun command(method:String,arg:String?=null)=withContext(Dispatchers.IO) {
        runCatching {context.contentResolver.call(uri,method,arg,null)}.getOrNull()
    }
    val accountReader by rememberUpdatedState(readAccount)
    LaunchedEffect(lifecycle) {
        // Stop with the Activity even when Compose cannot deliver another frame.
        lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            val updates = AccountStatusUpdates()
            while (true) {
                val visit = foregroundVisit
                val readResumed = panelForeground
                val reader = accountReader
                val payload = withContext(Dispatchers.IO) {
                    try {
                        reader(context.contentResolver)?.getString("json")
                    } catch (cancelled: kotlinx.coroutines.CancellationException) {
                        throw cancelled
                    } catch (_: Exception) {
                        null
                    }
                }
                // A binder read may finish after a pause. Never publish or poll
                // with a result belonging to the previous foreground visit.
                if (!lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) return@repeatOnLifecycle
                if (visit != foregroundVisit || readResumed != panelForeground) continue
                var pairing: Pairing? = null
                val fresh = updates.changed(payload) {
                    if (readResumed) pairing = pairingReview(it, published.pairing, pairingClock())
                }
                val admittedVisit = if (readResumed) visit else -1L
                val status = fresh ?: published.status
                if (fresh != null || published.visit != admittedVisit || published.pairing !== pairing) {
                    published = AccountFrame(status, admittedVisit, pairing)
                }
                // Authorization work must keep advancing on identical snapshots.
                val awaitingPermit = needsForegroundRenewal(
                    status.optString("phase"), status.optString("reason"), status.optJSONObject("assignedPolicy"),
                )
                if ((awaitingPermit || status.optString("phase") in setOf("PROVISIONING", "INVITING", "ENROLLING")) &&
                    !status.optBoolean("busy")) {
                    command("auth-poll", status.optLong("generation", -1).toString())
                }
                delay(1000)
            }
        }
    }
    val frame = published
    val pairing = frame.pairing
    LaunchedEffect(pairing) {
        if (pairing != null) {
            // The account reader can be suspended in Binder beyond the deadline.
            delay((pairing.untilMs - pairingClock()).coerceAtLeast(0L))
            val live = published
            if (live.pairing === pairing) published = AccountFrame(live.status, live.visit)
        }
    }
    val status = frame.status
    val statusVisit = frame.visit
    val phase=status.optString("phase");val generation=status.optLong("generation",-1)
    val revision=status.optLong("intentRevision",-1)
    val cachedPermit=pollUsablePolicy(phase,status.optString("reason"),status.optJSONObject("assignedPolicy"))
    LaunchedEffect(visible,vpnStopped,generation,cachedPermit) {
        if(visible && vpnStopped && cachedPermit)while(lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) {
            command("auth-policy-poll",generation.toString())
            delay(15_000)
        }
    }
    val canReauthenticate=status.optBoolean("canReauthenticate")
    val browserExpired=phase=="BROWSER" && status.optBoolean("browserExpired")
    val canRestartLogin=canReauthenticate || browserExpired && !status.optBoolean("registrationMayExist",true)
    val loginBusy=status.optBoolean("busy")
    var expiryAdmitted by remember(generation,revision) { mutableStateOf(false) }
    LaunchedEffect(visible,vpnStopped,browserExpired,canReauthenticate,generation,revision,loginBusy) {
        if(visible && vpnStopped && browserExpired && canReauthenticate && !loginBusy && !expiryAdmitted) {
            expiryAdmitted=true
            scope.launch {
                expiryAdmitted=command("auth-local-browser-expiry","$generation:$revision")?.getBoolean("admitted")==true
            }
        }
    }
    val reason=status.optString("reason")
    val panelConfigured=status.optBoolean("controlPanelConfigured")
    LaunchedEffect(visible,generation,panelConfigured) {
        if(visible && panelConfigured)while(lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) {
            val admitted=command("auth-admin-poll",generation.toString())?.getBoolean("admitted")==true
            delay(if(admitted)60_000 else 5_000)
        }
    }
    // An accepted command can still fail before it reserves a browser session.
    // Bound the local wait. Do not retry the command or change the device binding.
    val superseded = launchGeneration?.let { generation > it } == true
    LaunchedEffect(launchGeneration, superseded) {
        val expected = launchGeneration ?: return@LaunchedEffect
        if (!superseded) delay(15_000)
        if (launchGeneration == expected) {
            launchGeneration=null
            launchAfterRevision=null
            if (!superseded) message="Вход не открылся. Проверьте подключение и повторите попытку."
        }
    }
    LaunchedEffect(visible,generation,revision,status.optBoolean("browserReady"),launchGeneration,launchAfterRevision) {
        val live = published.status
        if(visible && launchGeneration==generation && live.optLong("generation", -1)==generation &&
            live.optLong("intentRevision", -1)==revision && live.optBoolean("browserReady") &&
            (launchAfterRevision?.let {revision>it} ?: true)) {
            val url=command("auth-browser",generation.toString())?.getString("url")
            if(url==null && launchGeneration==generation)
                message="Не удалось получить ссылку. Нажмите «Продолжить вход»."
            if(url!=null && launchGeneration==generation)runCatching {context.startActivity(Intent(Intent.ACTION_VIEW,url.toUri()).addCategory(Intent.CATEGORY_BROWSABLE))}
                .onFailure {message="Не удалось открыть браузер. Нажмите «Продолжить вход»."}
            launchGeneration=null;launchAfterRevision=null
        }
    }
    // A deployment profile is reusable by the whole organization. It carries
    // no invitation or session. The portal has a separate browser identity.
    var openingPortal by remember(generation,foregroundVisit) {mutableStateOf(false)}
    var startingLogin by remember(generation,foregroundVisit) { mutableStateOf(false) }
    var serviceOffer by remember(generation, foregroundVisit) { mutableStateOf<Any?>(Any()) }
    val offer = serviceOffer
    val signedOut = phase == "SIGNED_OUT"
    val configured = status.opt("configured") as? Boolean
    val current = visible && panelForeground && statusVisit == foregroundVisit
    val selection = status.serviceAdminSelection(generation)
    val entryReady = current && offer != null && !openingPortal && !startingLogin && launchGeneration == null
    SignedOutSection(
        visible = signedOut && configured != null && generation >= 0,
        configured = configured == true,
        vpnStopped = vpnStopped,
        portal = status.optBoolean("profilePanel"),
        portalEnabled = entryReady && !loginBusy,
        loginReady = entryReady && !status.optBoolean("busy", true),
        message = message,
        serviceAdmin = {
            if (selection != null && current) key(frame, offer, entryReady) {
                ServiceAdminLoginButton(entryReady && status.opt("busy") == false) {
                    val live = published
                    if (entryReady && scope.isActive && offer != null && serviceOffer === offer && live === frame &&
                        visible && panelForeground && foregroundVisit == statusVisit && live.visit == statusVisit &&
                        lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED) &&
                        !openingPortal && !startingLogin && launchGeneration == null && live.status.opt("busy") == false &&
                        live.status.serviceAdminSelection(generation) == selection) {
                        // Consume before startActivity, even if a second tap arrives in this frame.
                        serviceOffer = null
                        message = ""
                        try {
                            context.startActivity(AdminServiceEntry(generation, selection).intent(context))
                        } catch (_: Exception) {
                            serviceOffer = Any()
                            message = "Не удалось открыть вход администратора. Повторите попытку."
                        }
                    }
                }
            }
        },
        onPortal = openPortal@{
            if (openingPortal || startingLogin || serviceOffer == null) return@openPortal
            val visit=foregroundVisit
            openingPortal=true
            message=""
            scope.launch {
                val ticket=java.util.UUID.randomUUID().toString().replace("-","")
                fun active(): Boolean {
                    val live = published
                    return panelForeground && visit == foregroundVisit && visit == live.visit &&
                        live.status.optString("phase") == "SIGNED_OUT" &&
                        live.status.optLong("generation", -1) == generation && live.status.optBoolean("profilePanel")
                }
                try {
                    val admitted=withContext(Dispatchers.IO) {
                        context.contentResolver.call(uri,"auth-portal-start",ticket,
                            Bundle().apply {putLong("generation",generation)})?.getBoolean("admitted")==true
                    }
                    check(admitted)
                    repeat(50) {
                        if(!active())return@launch
                        val origin=command("auth-portal-result",ticket)?.getString("origin")
                        if(origin!=null) {
                            if(active())AdminPanelBrowser.openService(checkNotNull(activity),origin)
                            return@launch
                        }
                        delay(100)
                    }
                    if(active())message="Не удалось проверить адрес панели. Проверьте срок действия настроек сервиса."
                } catch(e:kotlinx.coroutines.CancellationException) {throw e}
                catch(_:Exception) {
                    if(active())message="Не удалось открыть панель. Проверьте доступность браузера и повторите попытку."
                } finally {openingPortal=false}
            }
        },
        onLogin = {
            if (!startingLogin && !openingPortal && serviceOffer != null && launchGeneration == null) {
                startingLogin = true
                scope.launch {
                    try {
                        message = ""
                        launchAfterRevision = null
                        val admitted = startLogin?.invoke(generation)
                            ?: (command("auth-start", generation.toString())?.getBoolean("ok") == true)
                        if (admitted)
                            launchGeneration = generation + 1
                        else message = "Не удалось начать вход. Проверьте состояние VPN и повторите попытку."
                    } finally { startingLogin=false }
                }
            }
        },
        onInvitation = {
            context.startActivity(Intent(context, EnrollmentActivity::class.java)
                .setAction(EnrollmentActivity.KEYCLOAK_SETUP))
        },
    )
    // Keep this slot stable when the account changes, including while a VPN
    // consent request is in flight.
    connection()
    val panelVisit = foregroundVisit
    var nativeOpening by remember(generation, panelVisit) { mutableStateOf(false) }
    val panelToolbar=MaterialTheme.colorScheme.surface.toArgb()
    val panelNavigation=MaterialTheme.colorScheme.background.toArgb()
    val provisioned = phase == "POLICY_CACHED" || phase == "REFRESHING"
    val admin = rememberAdminPanelEntry(provisioned,
        (provisioned || phase == "PROVISIONING") && status.optBoolean("controlPanelAvailable"),
        status.optBoolean("busy", true) || !current || nativeOpening, generation, current,
        requestPanel={captured->command("auth-admin-panel",captured.toString())?.let {
            if(it.getBoolean("ok"))it.getString("url") else null
        }},
        openPanel={target->
            check(lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED))
            AdminPanelBrowser.open(context,target,panelToolbar,panelNavigation)
        },
        onSeparateLogin=separate@{
            // This signs into a separate account. It needs a current provisioned
            // screen, but never a web discovery grant from the VPN account.
            val live = published
            if (nativeOpening || !panelForeground || generation < 0 ||
                !lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED) ||
                panelVisit != foregroundVisit || live.visit != panelVisit ||
                live.status.optLong("generation", -1) != generation ||
                live.status.optString("phase") !in setOf("POLICY_CACHED", "REFRESHING")) return@separate
            nativeOpening = true
            runCatching {
                context.startActivity(Intent(context,io.syn443.android.admin.AdminActivity::class.java)
                    .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP))
            }.onFailure {
                nativeOpening = false
                message="Не удалось открыть администрирование."
            }
        }, onFailure = { message = "Не удалось открыть панель. Проверьте доступ и повторите попытку." },
        visit = panelVisit,
        liveVisit = {
            val live = published
            val livePhase = live.status.optString("phase")
            val sameEntry = if (provisioned) livePhase == "POLICY_CACHED" || livePhase == "REFRESHING"
                else livePhase == "PROVISIONING"
            panelForeground && !nativeOpening && panelVisit == foregroundVisit && live.visit == panelVisit &&
                lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED) &&
                sameEntry &&
                live.status.optLong("generation", -1) == generation && live.status.optBoolean("controlPanelAvailable") &&
                !live.status.optBoolean("busy", true)
        })
    AccountDetails(phase.isNotEmpty()) {
        val updateOffline = phase == "POLICY_CACHED" && cachedPermit &&
            (reason == "TRANSPORT" || reason == "UNAVAILABLE")
        AccountHeading(status, phase, cachedPermit, updateOffline)
        // Only the private reply for this visit can explain a missing permit.
        // Keep no separate remembered value across a pause, failed read or renewal.
        if (current && generation >= 0 && (phase == "POLICY_CACHED" || phase == "REFRESHING") &&
            status.opt("reason") is String && policyRenewalRetryable(reason) &&
            status.opt("subscriptionExpired") == true &&
            status.optJSONObject("assignedPolicy")?.opt("runtimeAuthorized") == false) {
            ManagedSubscriptionExpiry()
        }
        if (current && pairing != null) {
            val owner = pairing.owner
            // An action captured by accessibility must not be rebound to a different recipient.
            key(owner) {
                PairingControls(pairing) {
                    val live = published
                    val details = live.pairing
                    panelForeground && foregroundVisit == statusVisit && live.visit == statusVisit &&
                        lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED) &&
                        details != null && details.owner === owner && pairingClock() < details.untilMs
                }
            }
        }
        AccountMessage(status, phase, reason, cachedPermit, updateOffline)
        if(canRestartLogin && !vpnStopped)
            Text("Отключите VPN, чтобы открыть Keycloak. После входа подключите VPN снова.",Modifier.testTag("auth-reauth-stop-required"))
        val loginReady=current && generation>=0 && !loginBusy && !startingLogin && launchGeneration==null
        if(canRestartLogin)Button(shapes = ButtonDefaults.shapes(), enabled=vpnStopped && loginReady && revision>=0,onClick={
            if(startingLogin || launchGeneration!=null)return@Button
            val visit=foregroundVisit
            startingLogin=true
            scope.launch {
                try {
                    val accepted=restartLogin?.invoke(generation,revision)
                        ?: (command("auth-reauth","$generation:$revision")?.getBoolean("ok")==true)
                    if(visit!=foregroundVisit || !panelForeground || published.status.optLong("generation",-1)!=generation)return@launch
                    if(accepted) {
                        launchAfterRevision=revision;launchGeneration=generation;message=""
                    } else message="Не удалось начать повторный вход. Повторите попытку."
                } finally { startingLogin=false }
            }
        },modifier=Modifier.testTag("auth-reauth")) {Text(if(phase=="BROWSER")"Начать вход заново" else "Войти снова через Keycloak")}
        if(phase=="BROWSER" && !browserExpired)Button(shapes = ButtonDefaults.shapes(), enabled=loginReady && status.optBoolean("browserReady") && (!canReauthenticate || vpnStopped),onClick={
            if(startingLogin || launchGeneration!=null)return@Button
            launchAfterRevision=null;launchGeneration=generation
        },modifier=Modifier.testTag("auth-open")) {Text("Продолжить вход")}
        val awaitingPermit=needsForegroundRenewal(phase,reason,status.optJSONObject("assignedPolicy"))
        AccountRetryButton(
            visible = phase !in setOf("SIGNED_OUT", "BLOCKED", "BROWSER", "NEEDS_REAUTH") &&
                (phase != "POLICY_CACHED" || reason.isNotEmpty() || awaitingPermit),
            enabled = !loginBusy,
            awaitingPermit = awaitingPermit,
            updateOffline = updateOffline,
        ) {
            scope.launch {
                message = if (command("auth-retry", generation.toString())?.getBoolean("ok") == true) ""
                    else "Не удалось повторить операцию."
            }
        }
        val inventoryVisit = foregroundVisit
        RestrictedInventoryControls(current, vpnStopped, phase, loginBusy, generation, revision,
            current = {
                val live = published
                vpnStopped && foregroundVisit == inventoryVisit && live.visit == inventoryVisit &&
                    lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED) &&
                    live.status.optString("phase") == "POLICY_CACHED" && !live.status.optBoolean("busy", true) &&
                    live.status.optLong("generation", -1) == generation && live.status.optLong("intentRevision", -1) == revision
            },
            command = { method, argument -> command(method, argument) },
            visit = inventoryVisit, replyVisit = statusVisit)
        AccountExitControls(current, phase, generation, revision, status.optBoolean("registrationMayExist", true), statusVisit) {
            val active = published
            if (!panelForeground || statusVisit != foregroundVisit || statusVisit != active.visit ||
                active.status.optLong("generation", -1) != generation ||
                active.status.optLong("intentRevision", -1) != revision) return@AccountExitControls
            launchGeneration=null
            launchAfterRevision=null
            scope.launch {
                val accepted=command("auth-reviewed-cancel","$generation:$revision")?.getBoolean("ok")==true
                message=if(accepted) "" else "Не удалось подтвердить выход. Проверьте текущее состояние и повторите попытку."
            }
        }
        if(visible && statusVisit==foregroundVisit && launchGeneration==null) {
            AccountUnlinkStatus(phase,status.optString("unlinkResult"),status.optInt("cleanupPending")>0)
        }
        admin.AccountLinks()
        val telemetryEnabled = status.opt("telemetryEnabled") == true
        if(status.optBoolean("telemetryAvailable") || telemetryEnabled) {
            var changing by remember(generation, statusVisit) { mutableStateOf(false) }
            val ready = current && !signedOut && generation >= 0 && !status.optBoolean("busy", true) && !changing
            val ticket = (status.opt("telemetryRouteTicket") as? String).orEmpty()
            fun change(route: Boolean, enabled: Boolean) {
                fun active() = published === frame && statusVisit == foregroundVisit && panelForeground &&
                    lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)
                if (!ready || changing || !active()) return
                changing = true
                scope.launch {
                    try {
                        if (!active()) return@launch
                        val accepted = if (route && chooseRouteSelection != null) chooseRouteSelection(generation, enabled)
                        else command(if (route) "auth-telemetry-route" else "auth-telemetry",
                            if (route) "$generation:$enabled:$ticket" else "$generation:$enabled")?.getBoolean("ok") == true
                        if (active()) message = if (accepted) "" else "Не удалось изменить настройку телеметрии."
                    } finally {
                        changing = false
                    }
                }
            }
            Text(
                if (telemetryEnabled) "Телеметрия включена" else "Телеметрия выключена",
                Modifier.semantics { heading() },
                style = MaterialTheme.typography.titleMediumEmphasized,
            )
            Text(
                "Для диагностики сбоев можно передавать коды событий, состояние VPN, версию приложения и тип сети. " +
                    "Администратор видит сводку. История сайтов, адреса и учётные данные не отправляются.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            FilledTonalButton(shapes = ButtonDefaults.shapes(), enabled = ready,
                onClick = { change(route = false, enabled = !telemetryEnabled) },
                modifier = Modifier.testTag("auth-technical-telemetry")) {
                Text(if(telemetryEnabled)"Отключить телеметрию" else "Разрешить телеметрию")
            }
            val routeEnabled = status.opt("telemetryRouteEnabled") == true
            // A saved grant must remain revocable while server support is unavailable.
            if (telemetryEnabled && (routeEnabled || status.opt("telemetryRouteAvailable") == true)) {
                key(generation, revision, statusVisit, ticket) {
                    RuntimeSelectionConsent(routeEnabled, ready && ticket.length == 43) { change(route = true, enabled = it) }
                }
            }
        }
        if(!signedOut && message.isNotEmpty())Text(message)
    }
    navigation(admin.shortcut)
}

@Composable
private fun RuntimeSelectionConsent(enabled: Boolean, ready: Boolean, onChange: (Boolean) -> Unit) {
    var reviewing by remember(enabled, ready) { mutableStateOf(false) }
    Text("Выбор маршрута", style = MaterialTheme.typography.titleMediumEmphasized,
        modifier = Modifier.semantics { heading() })
    Text(
        if (enabled) "Вы разрешили включать проверенный выбор группы в технический отчёт."
        else "Чтобы добавить в отчёт проверенный выбор группы, нужно отдельное разрешение.",
        style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
    FilledTonalButton(
        shapes = ButtonDefaults.shapes(), enabled = ready,
        onClick = { if (enabled) onChange(false) else reviewing = true },
        modifier = Modifier.testTag("auth-telemetry-route"),
    ) {
        Text(if (enabled) "Отключить сведения о маршруте" else "Настроить сведения о маршруте")
    }
    if (reviewing && ready && !enabled) AlertDialog(
        onDismissRequest = { reviewing = false },
        title = { Text("Добавить выбор маршрута в отчёт?") },
        text = {
            Text("К обычному техническому отчёту добавятся только номер группы, номер выбранного выхода и время замера. " +
                "Адреса и названия не передаются. Эти сведения можно отключить отдельно.",
                Modifier.verticalScroll(rememberScrollState()).testTag("auth-telemetry-route-details"))
        },
        confirmButton = {
            Button(shapes = ButtonDefaults.shapes(), modifier = Modifier.testTag("auth-telemetry-route-confirm"),
                onClick = { reviewing = false; onChange(true) }) { Text("Разрешить") }
        },
        dismissButton = {
            TextButton(shapes = ButtonDefaults.shapes(), modifier = Modifier.testTag("auth-telemetry-route-cancel"),
                onClick = { reviewing = false }) { Text("Не сейчас") }
        },
    )
}

private fun phaseMessage(status: JSONObject, phase: String, cachedPermit: Boolean, updateOffline: Boolean): String =
    when(phase) {
        "RESERVED"->"Подготовка защищённого входа"
        "INVITING"->when(status.optString("inviteState")){"pending_approval"->"Ожидается подтверждение администратора";"provisioning"->"Подтверждено. Подготавливается конфигурация";else->"Ручная привязка устройства"}
        "BROWSER"->if(status.optBoolean("browserExpired")) "Срок ссылки для входа истёк. Начните вход заново." else "Вход продолжается в браузере"
        "EXCHANGING","AUTHENTICATED","CLEANUP","ENROLLING"->"Проверка доступа и регистрация устройства"
        "PROVISIONING"->"Устройство зарегистрировано. Ожидается конфигурация от сервера."
        "POLICY_CACHED" -> when {
            updateOffline -> "Действует сохранённая конфигурация."
            cachedPermit || status.optJSONObject("assignedPolicy")?.opt("candidateValidated") == true ->
                "Конфигурация получена и проверена."
            else -> "Ожидаем действующую конфигурацию."
        }
        "REFRESHING"->if(cachedPermit) "Сохранённая политика VPN ещё действует." else "Обновление защищённой сессии"
        "NEEDS_REAUTH"->when {
            status.optJSONObject("assignedPolicy")?.optBoolean("runtimeAuthorized")==true ->
                "Можно включить VPN по действующей офлайн-политике. Для обновления войдите снова через Keycloak."
            status.optBoolean("canReauthenticate")->"Войдите в тот же аккаунт Keycloak. Привязка устройства сохранится."
            status.optBoolean("registrationMayExist")->"Обратитесь к администратору, чтобы восстановить доступ к этому устройству."
            else->"Отмените незавершённый вход и начните его снова."
        }
        "RETIRING"->"Завершение сессии и удаление локальных ключей"
        else->"Данные входа недоступны. VPN заблокирован до восстановления."
    }

private fun failureMessage(status: JSONObject, reason: String, phase: String, cachedPermit: Boolean): String =
    when(reason) {
        "PENDING"->"Сервер ещё готовит конфигурацию."
        "TRANSPORT"->if(phase=="INVITING")
            "Сервер привязки недоступен. Подключитесь к сети с доступом к SYN443 и нажмите «Повторить». Приглашение сохранено."
            else if(phase=="REFRESHING" && cachedPermit)
                "Связь с сервером управления прервалась. Повторим запрос автоматически."
            else "Сервер управления недоступен. Проверьте сеть и повторите попытку."
        "UNAVAILABLE"->if(phase=="INVITING")
            "Сервер привязки временно недоступен. Приглашение сохранено. Нажмите «Повторить» чуть позже."
            else if(phase=="REFRESHING" && cachedPermit)
                "Сервер временно недоступен. Сохранённая политика действует до своего срока."
            else "Сервер временно недоступен. Повторите попытку позже."
        "ACCESS_DENIED"->"Доступ ограничен. Обратитесь к администратору."
        "SESSION_EXPIRED"->"Сессия истекла. Действующая офлайн-политика сохраняется до своего срока. Для обновления нужен вход."
        "REFRESH_REPLAY_EXPIRED"->if(status.optJSONObject("assignedPolicy")?.optBoolean("runtimeAuthorized")==true)
            "Срок повтора обновления сессии истёк. Политика действует до своего срока. Для обновления войдите снова."
            else "Срок повтора обновления сессии истёк. Войдите снова, чтобы получить действующую политику."
        else->"Операция не завершена."
    }

@Composable
private fun AccountHeading(status: JSONObject, phase: String, cachedPermit: Boolean, updateOffline: Boolean) {
    if (phase == "SIGNED_OUT") return
    val isConfiguration = phase == "POLICY_CACHED" || phase == "REFRESHING" && cachedPermit
    Text(
        if (isConfiguration) "Конфигурация VPN" else "Вход в SYN443",
        Modifier.testTag("auth-title").semantics { heading() },
        style = MaterialTheme.typography.titleLargeEmphasized,
    )
    Text(phaseMessage(status, phase, cachedPermit, updateOffline), Modifier.testTag("auth-phase"))
}

@Composable
private fun ManagedSubscriptionExpiry() {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.errorContainer,
    ) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text("Срок управляемой подписки истёк",
                Modifier.testTag("auth-subscription-expired").semantics {
                    heading()
                    liveRegion = LiveRegionMode.Polite
                },
                style = MaterialTheme.typography.titleMediumEmphasized)
            Text("Чтобы продлить подписку, обратитесь к администратору.",
                Modifier.testTag("auth-subscription-renewal"), style = MaterialTheme.typography.bodyMedium)
        }
    }
}

@Composable
private fun PairingControls(pairing: Pairing, current: () -> Boolean) {
    var offer by remember { mutableStateOf<Any?>(Any()) }
    val ticket = offer
    key(ticket) {
        FilledTonalButton(
            shapes = ButtonDefaults.shapes(), enabled = ticket != null,
            onClick = invitationAction("invite-show-pair", ticket != null) {
                if (ticket != null && offer === ticket && current()) offer = null
            },
            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("invite-show-pair"),
        ) { Text("Показать код и отпечаток ключа") }
    }
    if (ticket == null) {
        AlertDialog(
            onDismissRequest = { offer = Any() },
            properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
            title = { Text("Сверка с администратором") },
            text = {
                CompositionLocalProvider(LocalSaveableStateRegistry provides null) {
                    DisableSelection {
                        Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                            Text("Сверьте отпечаток ключа и сообщите код только администратору, который вас пригласил.")
                            Text("Код сверки с администратором - " + pairing.code, Modifier.testTag("invite-pair-code"),
                                style = MaterialTheme.typography.titleMediumEmphasized)
                            Text("Отпечаток ключа этого устройства", style = MaterialTheme.typography.labelLarge)
                            Text(pairing.fingerprint, Modifier.fillMaxWidth().testTag("invite-key-fingerprint"),
                                style = MaterialTheme.typography.bodyMedium.copy(textDirection = androidx.compose.ui.text.style.TextDirection.Ltr))
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(shapes = ButtonDefaults.shapes(), onClick = { offer = Any() },
                    modifier = Modifier.testTag("invite-hide-pair")) { Text("Скрыть") }
            },
        )
    }
}

@Composable
private fun AccountMessage(
    status: JSONObject, phase: String, reason: String, cachedPermit: Boolean, updateOffline: Boolean,
) {
    if (updateOffline) {
        Text(
            "Не удалось проверить обновления. Проверьте сеть и повторите попытку.",
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            style = MaterialTheme.typography.bodyMedium,
        )
    } else if (reason.isNotEmpty() && (phase != "NEEDS_REAUTH" ||
            status.optBoolean("canReauthenticate") && reason != "SESSION_EXPIRED")) {
        Text(failureMessage(status, reason, phase, cachedPermit))
    }
}

@Composable
private fun AccountRetryButton(
    visible: Boolean, enabled: Boolean, awaitingPermit: Boolean, updateOffline: Boolean, onRetry: () -> Unit,
) {
    if (!visible) return
    val label = when {
        awaitingPermit -> "Обновить конфигурацию"
        updateOffline -> "Проверить обновления"
        else -> "Повторить"
    }
    TextButton(
        shapes = ButtonDefaults.shapes(), enabled = enabled, onClick = onRetry, modifier = Modifier.testTag("auth-retry"),
    ) { Text(label) }
}

// The initial account result may insert both the sign-in and details sections.
// Keep their composition groups separate and leave VPN consent mounted between
// them. Changing the portal grant alone must not replace the device sign-in.
@Composable
private fun SignedOutSection(
    visible: Boolean,
    configured: Boolean,
    vpnStopped: Boolean,
    portal: Boolean,
    portalEnabled: Boolean,
    loginReady: Boolean,
    message: String,
    serviceAdmin: @Composable () -> Unit,
    onPortal: () -> Unit,
    onLogin: () -> Unit,
    onInvitation: () -> Unit,
) {
    if (!visible) return
    ServicePortalSection(configured && portal, portalEnabled, onPortal, serviceAdmin)
    SignInEntry(configured, vpnStopped, loginReady, onLogin, onInvitation)
    if (message.isNotEmpty()) Text(message)
}

@Composable
private fun ServicePortalSection(visible: Boolean, enabled: Boolean, onOpen: () -> Unit, serviceAdmin: @Composable () -> Unit) {
    if (!visible) return
    Text("Управление", style = MaterialTheme.typography.titleLargeEmphasized)
    ServicePortalEntry(enabled, onOpen)
    serviceAdmin()
    Text("VPN на этом телефоне", style = MaterialTheme.typography.titleMediumEmphasized)
}

@Composable
private fun ServiceAdminLoginButton(enabled: Boolean, onOpen: () -> Unit) {
    FilledTonalButton(
        shapes = ButtonDefaults.shapes(), onClick = onOpen, enabled = enabled,
        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("auth-service-admin"),
    ) { Text("Войти как администратор в приложении") }
    Text("Вход администратора не привязывает этот телефон. Отключать VPN не нужно.", style = MaterialTheme.typography.bodySmall)
}

@Composable
private fun AccountDetails(visible: Boolean, body: @Composable () -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        if (visible) body()
    }
}

@Composable
internal fun ServicePortalEntry(enabled:Boolean,onOpen:()->Unit) {
    androidx.compose.material3.FilledTonalButton(shapes = ButtonDefaults.shapes(),
        onClick=onOpen,enabled=enabled,modifier=Modifier.fillMaxWidth().testTag("auth-service-panel")
    ) { Text("Панель администратора") }
    Text("Отдельный вход через Keycloak. Подключать этот телефон к VPN не нужно.",
        style=MaterialTheme.typography.bodySmall)
}

@Composable
internal fun SignInEntry(
    configured: Boolean,
    vpnStopped: Boolean,
    ready: Boolean,
    onLogin: () -> Unit,
    onInvitation: () -> Unit,
) {
    Column(verticalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.fillMaxWidth()) {
        Text(when {
            !vpnStopped -> "Чтобы получить настройки VPN для этого телефона, сначала отключите VPN в SYN443."
            configured -> "Войдите в браузере, чтобы получить настройки VPN."
            else -> "Выберите сервис один раз по ссылке, файлу или QR-коду. Персональное приглашение не требуется."
        }, modifier = Modifier.testTag("auth-sign-in-help"), style = MaterialTheme.typography.bodyMedium)
        Button(shapes = ButtonDefaults.shapes(),
            enabled = ready && vpnStopped,
            onClick = if (configured) onLogin else onInvitation,
            modifier = Modifier.fillMaxWidth().testTag(if (configured) "auth-start" else "auth-setup"),
        ) { Text("Войти через Keycloak") }
    }
}

@Composable
internal fun AccountUnlinkStatus(phase:String, result:String, cleanupPending:Boolean) {
    val signedOut=phase=="SIGNED_OUT"
    val registration=when {
        signedOut && result=="UNKNOWN" -> {
            Text("После перезапуска статус отзыва регистрации на сервере неизвестен.")
            return
        }
        signedOut && result=="REVOKED" -> "Сервер SYN443 подтвердил отзыв регистрации устройства."
        signedOut && result=="LOCAL_ONLY" -> "Подтверждение отзыва регистрации от сервера SYN443 не получено."
        phase in setOf("PROVISIONING","POLICY_CACHED","REFRESHING") && result=="CLEANUP_ACKNOWLEDGED" ->
            "Сервер SYN443 подтвердил обработку запроса на удаление прежней регистрации."
        else -> {
            if(phase=="CLEANUP" && cleanupPending)Text("Проверяем прежнюю регистрацию на сервере SYN443.")
            return
        }
    }
    if(signedOut)Text("Вы вышли. Сессия и ключи этой привязки удалены с телефона.")
    Text(registration)
    if(signedOut && result=="LOCAL_ONLY" && cleanupPending)
        Text("При следующем входе через Keycloak в тот же аккаунт SYN443 запросит очистку прежней регистрации.")
    Text("Отзыв профилей прокси у провайдера не подтверждён.\nУдаление узла NetBird не подтверждено.")
}

@Composable
internal fun AccountExitControls(
    visible:Boolean, phase:String, generation:Long, revision:Long, registrationMayExist:Boolean,
    visit: Long = 0L, onExit:()->Unit
) {
    if (!visible || generation < 0 || revision < 0 || phase in setOf("", "SIGNED_OUT", "RETIRING", "BLOCKED")) return
    var reviewing by remember(generation, revision, registrationMayExist, visit) { mutableStateOf(false) }
    TextButton(shapes = ButtonDefaults.shapes(),
        onClick={ if (registrationMayExist) reviewing=true else onExit() },
        modifier=Modifier.testTag("auth-cancel")
    ) { Text(if (registrationMayExist) "Выйти и отвязать устройство" else "Отменить вход") }
    if (reviewing) AlertDialog(
        onDismissRequest={reviewing=false},
        title={Text("Отвязать это устройство?")},
        text={Text("VPN отключится. SYN443 удалит с телефона сессию и ключи этой привязки. Для нового подключения потребуется регистрация. Отзыв регистрации не гарантирует отключения профилей прокси или узла NetBird у провайдеров.", Modifier.verticalScroll(rememberScrollState()))},
        confirmButton={ TextButton(shapes = ButtonDefaults.shapes(), onClick={reviewing=false; onExit()}, modifier=Modifier.testTag("auth-confirm-unlink")) {
            Text("Отвязать устройство")
        } },
        dismissButton={ TextButton(shapes = ButtonDefaults.shapes(), onClick={reviewing=false}, modifier=Modifier.testTag("auth-keep-binding")) {
            Text("Оставить привязку")
        } }
    )
}
