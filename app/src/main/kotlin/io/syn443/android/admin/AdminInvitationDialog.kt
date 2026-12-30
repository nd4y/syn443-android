package io.syn443.android.admin

import android.os.SystemClock
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.LocalSaveableStateRegistry
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusManager
import io.syn443.android.invitationAction
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.*
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.findViewTreeLifecycleOwner
import kotlinx.coroutines.*
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Locale
import java.util.UUID

private enum class InviteStep { FORM, REVIEW, DELIVERY, LOOKUP, STATUS, WITHDRAW, WAIT }

private val openInvitations = setOf("issued", "pending_approval", "provisioning", "ready")
private val lostInvitationSession = setOf("REAUTHENTICATE", "SESSION_EXPIRED", "ACCOUNT_CHANGED")
private val inviteDate = DateTimeFormatter.ofPattern("dd.MM.yyyy HH:mm:ss 'UTC'", Locale.ROOT).withZone(ZoneOffset.UTC)

// Retrying may produce the same message before Compose has rendered WAIT.
// Give each response its own callbacks. Events from an earlier attempt stay invalid.
private class InviteAttempt

private data class InvitePage(
    val step: InviteStep = InviteStep.FORM,
    val owner: String = "",
    val grant: String = "",
    val minutes: String = "10",
    val manual: Boolean = false,
    val id: String = "",
    val code: String = "",
    val result: AdminInviteView? = null,
    val observed: Long = 0L,
    val retry: Boolean = false,
    val notice: String = "",
    private val attempt: InviteAttempt = InviteAttempt(),
) {
    override fun toString() = "InvitePage([redacted])"

    fun fresh(now: Long): Boolean {
        val view = result ?: return true
        if (view.state != "review" && view.state !in openInvitations) return true
        return now in observed until view.untilElapsedMs
    }

    fun expired(): InvitePage = if (step == InviteStep.REVIEW)
        InvitePage(notice = "Срок проверки истёк. Подготовьте приглашение заново.")
    else lookup(id, "Срок проверки истёк. Обновите состояние приглашения.")
}

private fun lookup(id: String = "", notice: String = "") = InvitePage(InviteStep.LOOKUP, id = id, notice = notice)

private fun invitationStatus(view: AdminInviteView): String = when (view.state) {
    "issued" -> "Ожидает открытия на телефоне"
    "pending_approval" -> "Ожидает подтверждения привязки"
    "provisioning" -> when (view.problem) {
        "" -> "Конфигурация готовится"
        "authorization_changed" -> "Назначение изменилось. Проверьте права получателя."
        "unsupported_capabilities" -> "Клиент не поддерживает настройки. Проверьте назначение и версию приложения."
        "temporarily_unavailable" -> "Сервис временно недоступен. Проверьте состояние позже."
        else -> "Не удалось подготовить конфигурацию. Проверьте назначение."
    }
    "ready" -> "Конфигурация готова к получению"
    "completed" -> "Привязка завершена"
    "expired" -> "Срок приглашения истёк"
    "revoked" -> "Приглашение отозвано. Это не удаляет зарегистрированное устройство."
    else -> "Состояние не подтверждено"
}

// Retain one reference in the authenticated activity during a switch to
// another app. Never keep the QR, URL, pairing code, fingerprint or handle.
internal class RecentInvitation {
    class Reference(val id: String, val owner: String, private val issuedAt: Long, val untilElapsedMs: Long) {
        fun valid(now: Long) = now in issuedAt until untilElapsedMs
        override fun toString() = "InvitationReference([redacted])"
    }

    var reference by mutableStateOf<Reference?>(null)
        private set

    fun record(view: AdminInviteView, now: Long) {
        if (view.state == "issued" && view.link.isNotEmpty()) {
            reference = if (editorDigest(view.id) && editorDigest(view.owner) && now >= 0L &&
                view.untilElapsedMs > now && view.untilElapsedMs - now <= 600_000L)
                Reference(view.id, view.owner, now, view.untilElapsedMs) else null
        } else if (view.id == reference?.id && view.state in setOf("completed", "expired", "revoked")) {
            clear()
        }
    }

    fun clear() { reference = null }
}

/** This visit owns the volatile form, the only active operation and all of its callbacks. */
private class InviteVisit(val generation: Long, val bridge: AdminUiBridge, initialOwner: String) {
    val screen = UUID.randomUUID().toString().replace("-", "")
    var page by mutableStateOf(InvitePage(owner = initialOwner.takeIf(::editorDigest).orEmpty()))
        private set
    var closed by mutableStateOf(false)
        private set
    private var task: Job? = null
    private var foreground = false

    fun end() {
        closed = true
        page = InvitePage()
        task?.cancel()
    }

    fun openDevice(from: InvitePage, open: (String, String) -> Unit) {
        if (closed || !foreground || page !== from || from.step != InviteStep.STATUS) return
        val result = from.result ?: return
        if (result.state != "completed" || result.id != from.id) return
        // Consume this exact page before a second tap or a delayed action.
        end()
        open(result.owner, result.device)
    }

    fun change(from: InvitePage, to: InvitePage) {
        if (!closed && page === from && from.step != InviteStep.WAIT) page = to
    }

    fun expire(view: AdminInviteView) {
        if (!closed && page.result === view) page = page.expired()
    }

    fun resume(now: Long) {
        foreground = true
        if (!page.fresh(now)) page = page.expired()
    }

    fun pause() {
        foreground = false
        if (page.step in setOf(InviteStep.STATUS, InviteStep.WITHDRAW, InviteStep.DELIVERY))
            page = lookup(page.id, "Проверьте состояние приглашения снова.")
    }

    private suspend fun checkSession(start: Boolean) {
        for (attempt in 0..3) {
            currentCoroutineContext().ensureActive()
            val status = bridge.status()
            currentCoroutineContext().ensureActive()
            if (status.generation != generation || status.phase != AdminUiPhase.AUTHENTICATED)
                throw AdminUiFailure("SESSION_EXPIRED")
            if (!start || !status.busy) return
            if (attempt < 3) delay(50)
        }
        throw AdminUiFailure("BUSY")
    }

    private fun receive(from: InvitePage, command: AdminInviteCommand, reply: AdminInviteView, now: Long): InvitePage {
        val next = when (command.action) {
            "resolve", "prepare" -> {
                require(from.manual == (command.action == "prepare") && command.owner == from.owner)
                require(reply.state == "review" && reply.owner == from.owner && reply.handle.isNotEmpty())
                // A manual fingerprint is never a substitute for one missing from a server review.
                if (from.manual) {
                    require(reply.grantHash.isEmpty() && command.grant == from.grant && editorDigest(from.grant))
                } else {
                    require(command.grant.isEmpty() && from.grant.isEmpty() && editorDigest(reply.grantHash))
                }
                from.copy(step = InviteStep.REVIEW, result = reply, observed = now, notice = "")
            }
            "issue" -> {
                require(reply.state == "issued" && reply.owner == from.owner && reply.expires == from.result?.expires &&
                    editorDigest(reply.id) && reply.link.isNotEmpty())
                if (foreground && from.fresh(now))
                    InvitePage(InviteStep.DELIVERY, id = reply.id, result = reply, observed = now)
                else lookup(reply.id, "Приглашение выпущено. Ссылка скрыта.")
            }
            "get" -> {
                require(reply.id == command.id && reply.link.isEmpty() && reply.state != "review")
                if (foreground) InvitePage(InviteStep.STATUS, id = reply.id, result = reply, observed = now)
                else lookup(reply.id)
            }
            else -> {
                val prior = checkNotNull(from.result)
                require(reply.id == prior.id && reply.owner == prior.owner && reply.version > prior.version &&
                    reply.expires == prior.expires && reply.link.isEmpty())
                if (command.action == "approve") {
                    require(reply.state == "provisioning" && reply.thumbprint == prior.thumbprint)
                    lookup(prior.id, "Код принят. Проверьте результат привязки.")
                } else {
                    require(command.action == "revoke" && reply.state == "revoked")
                    lookup(prior.id, "Отзыв приглашения принят. Зарегистрированное устройство не удаляется. Проверьте состояние.")
                }
            }
        }
        return if (next.fresh(now)) next else next.expired()
    }

    private fun failure(from: InvitePage, action: String, reason: String, retryableDispatch: Boolean): InvitePage {
        val message = when (reason) {
            "CONFLICT" -> if (action == "resolve" || action == "issue" || action == "prepare")
                "Назначение изменилось. Проверьте его заново."
            else "Данные изменились. Обновите состояние и сверьте код на телефоне."
            "ACCESS_DENIED" -> if (action == "issue")
                "Выпуск отклонён. Проверьте права, хеш доступа и актуальность настроек сервиса."
            else "Недостаточно прав для этого действия."
            "BUSY" -> "Другая операция ещё выполняется."
            "REVIEW_EXPIRED" -> "Срок проверки истёк."
            else -> if (action == "resolve") "Не удалось проверить назначение. Приглашение не выпускалось."
            else "Результат не подтверждён."
        }
        return when {
            action == "issue" && retryableDispatch && reason in setOf("TRANSPORT", "INVALID_REPLY") ->
                from.copy(attempt = InviteAttempt(), retry = true, notice = "Ответ не подтверждён. Можно повторить только этот же запрос.")
            action == "resolve" || action == "prepare" -> from.copy(attempt = InviteAttempt(), notice = message)
            action == "issue" -> InvitePage(notice = message)
            else -> lookup(from.id, "$message Проверьте состояние приглашения.")
        }
    }

    fun submit(from: InvitePage, command: AdminInviteCommand, scope: CoroutineScope, now: () -> Long,
               lost: () -> Unit, recent: RecentInvitation?, focus: FocusManager,
               resume: RecentInvitation.Reference? = null) {
        if (closed || !foreground || page !== from || from.step == InviteStep.WAIT) return
        fun canResume() = resume == null || (resume === recent?.reference && resume.valid(now()) &&
            from.step == InviteStep.FORM && command.action == "get" && command.id == resume.id)
        if (!canResume()) return
        if (!from.fresh(now())) { page = from.expired(); return }
        // An event from a retired dialog must not access its detached window.
        focus.clearFocus()
        // Remove the previous controls and the pairing code synchronously, before any suspension.
        val waiting = InvitePage(InviteStep.WAIT)
        page = waiting
        task = scope.launch {
            var retryableDispatch = false
            try {
                checkSession(start = true)
                if (closed || page !== waiting) return@launch
                if (!foreground || !from.fresh(now())) { page = from.expired(); return@launch }
                if (!canResume()) { page = InvitePage(notice = "Срок приглашения истёк."); return@launch }
                val result = try {
                    bridge.invitation(generation, screen, command)
                } catch (cancel: CancellationException) {
                    throw cancel
                } catch (error: Exception) {
                    if ((error as? AdminUiFailure)?.code.orEmpty() !in lostInvitationSession) {
                        checkSession(start = false)
                        retryableDispatch = true
                    }
                    throw error
                }
                checkSession(start = false)
                if (!closed && page === waiting) {
                    if (resume != null) {
                        if (!canResume()) { page = InvitePage(notice = "Срок приглашения истёк."); return@launch }
                        require(result.owner == resume.owner)
                    }
                    val observed = now()
                    page = receive(from, command, result, observed)
                    if (command.action == "issue" || command.action == "get" || command.action == "revoke")
                        recent?.record(result, observed)
                }
            } catch (cancel: CancellationException) {
                if (!closed && page === waiting && isActive) page = failure(from, command.action, "CANCELLED", false)
                throw cancel
            } catch (error: Exception) {
                if (closed || page !== waiting) return@launch
                val reason = (error as? AdminUiFailure)?.code ?: "UNAVAILABLE"
                if (reason in lostInvitationSession) {
                    end()
                    lost()
                } else if (!from.fresh(now())) page = from.expired()
                else page = failure(from, command.action, reason, retryableDispatch)
            }
        }
    }
}

@Composable
internal fun AdminInvitationDialog(
    generation: Long,
    initialOwner: String,
    bridge: AdminUiBridge,
    close: () -> Unit,
    sessionLost: () -> Unit,
    elapsedMs: () -> Long = SystemClock::elapsedRealtime,
    recent: RecentInvitation? = null,
    openDevice: ((owner: String, device: String) -> Unit)? = null,
) {
    AdminInvitationRoute(generation, initialOwner, bridge, close, sessionLost, elapsedMs, recent, openDevice) { dismiss, content ->
        AdminAccessFrame(true, dismiss, content)
    }
}

@Composable
internal fun AdminInvitationRoute(
    generation: Long,
    initialOwner: String,
    bridge: AdminUiBridge,
    close: () -> Unit,
    sessionLost: () -> Unit,
    elapsedMs: () -> Long,
    recent: RecentInvitation? = null,
    openDevice: ((owner: String, device: String) -> Unit)? = null,
    frame: @Composable (dismiss: () -> Unit, content: @Composable () -> Unit) -> Unit,
) {
    val visit = remember(generation, initialOwner, bridge) { InviteVisit(generation, bridge, initialOwner) }
    val clock by rememberUpdatedState(elapsedMs)
    val lost by rememberUpdatedState(sessionLost)
    val dismiss by rememberUpdatedState(close)
    val lifecycle = LocalView.current.findViewTreeLifecycleOwner()?.lifecycle
    val scope = rememberCoroutineScope()
    fun finish() {
        if (!visit.closed) {
            visit.end()
            dismiss()
        }
    }

    if (!visit.closed) key(visit) {
        DisposableEffect(visit) {
            val observer = LifecycleEventObserver { _, event ->
                when (event) {
                    Lifecycle.Event.ON_RESUME -> visit.resume(clock())
                    Lifecycle.Event.ON_PAUSE -> visit.pause()
                    Lifecycle.Event.ON_STOP, Lifecycle.Event.ON_DESTROY -> finish()
                    else -> Unit
                }
            }
            lifecycle?.addObserver(observer)
            onDispose {
                lifecycle?.removeObserver(observer)
                visit.end()
                // The cleanup must start even when the composition's scope has just been cancelled.
                scope.launch(start = CoroutineStart.UNDISPATCHED) {
                    withContext(NonCancellable + Dispatchers.IO) {
                        try { bridge.discardInvitation(generation, visit.screen) }
                        catch (_: Exception) { /* The controller also expires its own handles. */ }
                    }
                }
            }
        }
        val page = visit.page
        val review = page.result
        if (review != null && (review.state == "review" || review.state in openInvitations)) {
            LaunchedEffect(review) {
                val started = clock()
                if (page.fresh(started)) delay(review.untilElapsedMs - started)
                visit.expire(review)
            }
        }
        frame(::finish) {
            CompositionLocalProvider(LocalSaveableStateRegistry provides null) {
                val focus = LocalFocusManager.current
                if (review != null && !page.fresh(clock())) {
                    SideEffect { visit.expire(review) }
                } else {
                    val previous = recent?.reference?.takeIf {
                        (initialOwner.isEmpty() || initialOwner == it.owner) && it.valid(clock())
                    }
                    val open: (() -> Unit)? = if (openDevice != null && page.step == InviteStep.STATUS &&
                        review?.state == "completed" && review.id == page.id && editorDigest(review.owner) &&
                        editorDigest(review.device) && (initialOwner.isEmpty() || initialOwner == review.owner)) {
                        { visit.openDevice(page, openDevice) }
                    } else null
                    InviteContent(page, clock, openDevice = open, resume = previous?.let { ref ->
                        {
                            visit.submit(page, AdminInviteCommand("get", id = ref.id), scope,
                                { clock() }, { lost() }, recent, focus, ref)
                        }
                    }, change = {
                        visit.change(page, if (page.fresh(clock())) it else page.expired())
                    }, send = {
                        visit.submit(page, it, scope, { clock() }, { lost() }, recent, focus)
                    }, close = ::finish)
                }
            }
        }
    }
}

private fun Modifier.inviteTag(name: String) = fillMaxWidth().testTag("admin-invite-$name")

@Composable
private fun InviteButton(tag: String, label: String, enabled: Boolean = true, primary: Boolean = false, click: () -> Unit) {
    val modifier = Modifier.inviteTag(tag).heightIn(min = 48.dp)
    val padding = PaddingValues(horizontal = 8.dp, vertical = 10.dp)
    val action = invitationAction("admin-invite-$tag", enabled) { if (enabled) click() }
    if (primary) Button(shapes = ButtonDefaults.shapes(), onClick = action, enabled = enabled,
        modifier = modifier, contentPadding = padding) { Text(label, textAlign = TextAlign.Center) }
    else OutlinedButton(shapes = ButtonDefaults.shapes(), onClick = action, enabled = enabled,
        modifier = modifier, contentPadding = padding) { Text(label, textAlign = TextAlign.Center) }
}

@Composable
private fun InviteInput(tag: String, label: String, value: String, update: (String) -> Unit) {
    val focus = LocalFocusManager.current
    val secret = tag == "pair"
    val digits = secret || tag == "minutes"
    Text(label, style = MaterialTheme.typography.labelLarge)
    OutlinedTextField(
        value = value, onValueChange = { input ->
            // Never turn a longer pasted identifier or code into a valid truncated one.
            val limit = if (secret) 6 else if (digits) 2 else 43
            update(input.takeIf { it.length <= limit && (!digits || it.all { c -> c in '0'..'9' }) }.orEmpty())
        },
        singleLine = digits,
        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, imeAction = ImeAction.Done, keyboardType = when {
            secret -> KeyboardType.NumberPassword
            digits -> KeyboardType.Number
            else -> KeyboardType.Ascii
        }),
        // Identifiers may wrap on a narrow phone. Done still ends editing
        // without inserting a newline or issuing an administrative command.
        keyboardActions = KeyboardActions(onDone = { focus.clearFocus() }),
        visualTransformation = if (secret) PasswordVisualTransformation() else VisualTransformation.None,
        modifier = Modifier.inviteTag(tag).semantics { contentDescription = label },
    )
}

@Composable
private fun InviteContent(
    page: InvitePage,
    clock: () -> Long,
    resume: (() -> Unit)?,
    openDevice: (() -> Unit)?,
    change: (InvitePage) -> Unit,
    send: (AdminInviteCommand) -> Unit,
    close: () -> Unit,
) {
    val view = page.result
    Surface(shape = MaterialTheme.shapes.extraLarge, color = MaterialTheme.colorScheme.surfaceContainerHigh) {
        Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("Приглашения", Modifier.inviteTag("title").semantics { heading() },
                style = MaterialTheme.typography.titleLargeEmphasized)
            if (page.notice.isNotEmpty()) Text(page.notice, Modifier.inviteTag("notice").semantics {
                liveRegion = LiveRegionMode.Polite
            })
            if (view != null) {
                val status = when (page.step) {
                    InviteStep.REVIEW -> "Проверьте данные перед выпуском"
                    InviteStep.DELIVERY -> "Приглашение выпущено"
                    InviteStep.WITHDRAW -> "Отозвать приглашение?"
                    else -> invitationStatus(view)
                }
                Text(status, Modifier.inviteTag("status").semantics { liveRegion = LiveRegionMode.Polite },
                    style = MaterialTheme.typography.titleMediumEmphasized)
                if (page.id.isNotEmpty()) Text("ID приглашения - " + page.id, Modifier.inviteTag("reference"))
                Text("Получатель - " + view.owner, Modifier.inviteTag("recipient"))
                Text("Срок до " + inviteDate.format(Instant.ofEpochSecond(view.expires)), Modifier.inviteTag("expiry"))
            }
            when (page.step) {
                InviteStep.FORM -> {
                    if (resume != null) InviteButton("recent", "Проверить последнее приглашение") { resume() }
                    Text("Новое устройство", style = MaterialTheme.typography.titleMediumEmphasized)
                    Text(if (page.manual) "Для прежних версий сервиса введите отпечаток прав получателя вручную."
                        else "Проверьте права получателя на сервере. Срок ссылки может быть короче выбранного.",
                        style = MaterialTheme.typography.bodyMedium)
                    InviteInput("owner", "ID получателя, 43 символа", page.owner) {
                        change(page.copy(owner = it, grant = "", notice = ""))
                    }
                    if (page.manual) {
                        InviteInput("grant", "Отпечаток прав, 43 символа", page.grant) {
                            change(page.copy(grant = it, notice = ""))
                        }
                    }
                    InviteInput("minutes", "Срок ссылки в минутах от 1 до 10", page.minutes) {
                        change(page.copy(minutes = it, notice = ""))
                    }
                    val minutes = page.minutes.toIntOrNull() ?: 0
                    val valid = editorDigest(page.owner) && minutes in 1..10
                    if (page.manual) {
                        InviteButton("prepare", "Проверить перед выпуском", valid && editorDigest(page.grant), primary = true) {
                            send(AdminInviteCommand("prepare", owner = page.owner, grant = page.grant, minutes = minutes))
                        }
                        InviteButton("automatic", "Вернуться к проверке на сервере") {
                            change(InvitePage(owner = page.owner, minutes = page.minutes))
                        }
                    } else {
                        InviteButton("resolve", "Проверить назначение", valid, primary = true) {
                            send(AdminInviteCommand("resolve", owner = page.owner, minutes = minutes))
                        }
                        InviteButton("manual", "Ввести отпечаток вручную") {
                            change(InvitePage(owner = page.owner, minutes = page.minutes, manual = true))
                        }
                    }
                    InviteButton("existing", "Проверить приглашение по ID") { change(lookup()) }
                }
                InviteStep.REVIEW -> {
                    val review = checkNotNull(view)
                    Text(if (page.manual) "Отпечаток введён вручную" else "Назначение получено с сервера",
                        Modifier.inviteTag("source"), style = MaterialTheme.typography.bodyMedium)
                    val hash = if (page.manual) page.grant else review.grantHash
                    Text("Отпечаток прав - " + hash, Modifier.inviteTag("hash"))
                    Text("Сервис " + review.serviceId + " · версия " + review.revision, Modifier.inviteTag("service"))
                    InviteButton("issue", if (page.retry) "Повторить тот же запрос" else "Выпустить приглашение",
                        primary = true) { send(AdminInviteCommand("issue", handle = review.handle)) }
                    if (!page.retry) InviteButton("edit", "Изменить данные") {
                        change(InvitePage(owner = page.owner, grant = page.grant, minutes = page.minutes, manual = page.manual))
                    }
                }
                InviteStep.DELIVERY -> {
                    val issued = checkNotNull(view)
                    if (resume != null) Text("После отправки вернитесь в «Приглашения» и нажмите " +
                        "«Проверить последнее приглашение». Ссылка повторно не показывается.",
                        style = MaterialTheme.typography.bodyMedium)
                    AdminInvitationLink(issued.link, issued.untilElapsedMs, true,
                        { change(lookup(page.id, "Ссылка скрыта. Проверьте состояние приглашения.")) }, clock)
                    InviteButton("inspect", "Проверить состояние") { send(AdminInviteCommand("get", id = page.id)) }
                }
                InviteStep.LOOKUP -> {
                    InviteInput("id", "ID приглашения", page.id) { change(lookup(it)) }
                    InviteButton("inspect", "Проверить состояние", editorDigest(page.id), primary = true) {
                        send(AdminInviteCommand("get", id = page.id))
                    }
                    InviteButton("new", "Новое приглашение") { change(InvitePage()) }
                }
                InviteStep.STATUS -> {
                    val result = checkNotNull(view)
                    Text("Версия " + result.version, Modifier.inviteTag("version"))
                    if (result.device.isNotEmpty()) Text("ID устройства - " + result.device, Modifier.inviteTag("device"))
                    if (openDevice != null) {
                        InviteButton("open-device", "Открыть карточку устройства", primary = true, click = openDevice)
                    }
                    if (result.handle.isNotEmpty() && result.state in openInvitations) {
                        if (result.state == "pending_approval") {
                            Text("Отпечаток ключа устройства - " + result.thumbprint, Modifier.inviteTag("fingerprint"))
                            Text("Сверьте отпечаток. После пяти неверных попыток понадобится новое приглашение.",
                                style = MaterialTheme.typography.bodyMedium)
                            InviteInput("pair", "Код с телефона, 6 цифр", page.code) { change(page.copy(code = it)) }
                            InviteButton("approve", "Подтвердить привязку", page.code.length == 6, primary = true) {
                                send(AdminInviteCommand("approve", handle = result.handle, pairCode = page.code))
                            }
                        }
                        InviteButton("revoke", "Отозвать приглашение") {
                            change(if (page.fresh(clock())) page.copy(step = InviteStep.WITHDRAW, code = "") else page.expired())
                        }
                    }
                    InviteButton("inspect", "Обновить состояние") { send(AdminInviteCommand("get", id = page.id)) }
                    InviteButton("other", "Другое приглашение") { change(lookup()) }
                }
                InviteStep.WITHDRAW -> {
                    Text("Ссылка перестанет действовать. Уже зарегистрированное устройство не удаляется. " +
                        "Чтобы ограничить его доступ, заблокируйте устройство отдельно.", Modifier.inviteTag("warning"))
                    InviteButton("confirm-revoke", "Подтвердить отзыв", primary = true) {
                        send(AdminInviteCommand("revoke", handle = checkNotNull(view).handle))
                    }
                    InviteButton("cancel-revoke", "Отмена") { change(page.copy(step = InviteStep.STATUS)) }
                }
                InviteStep.WAIT -> Text("Выполняем запрос…", Modifier.inviteTag("busy").semantics { liveRegion = LiveRegionMode.Polite })
            }
            InviteButton("close", "Закрыть") { close() }
        }
    }
}
