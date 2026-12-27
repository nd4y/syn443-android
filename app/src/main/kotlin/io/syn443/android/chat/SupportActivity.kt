package io.syn443.android.chat

import io.syn443.android.Syn443Theme
import io.syn443.android.Syn443BackButton
import android.content.Intent
import io.syn443.identity.ChatRefreshGate
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.LocalActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.unit.dp
import androidx.core.net.toUri
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONArray
import org.json.JSONObject

// Rotation may briefly leave two compositions alive. Keep claims, cancellation
// cleanup and the next poll serialized across those UI owners.
private val chatQueue = Mutex()

class SupportActivity:ComponentActivity() {
    companion object { internal const val REPORT_PROBLEM = "io.syn443.reportProblem" }
    private var incidentRequested by mutableStateOf(false)
    internal val chatRetries by lazy { ViewModelProvider(this)[ChatRetryModel::class.java] }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        if (intent.getBooleanExtra(REPORT_PROBLEM, false)) incidentRequested = true
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putBoolean(REPORT_PROBLEM, incidentRequested)
    }

    override fun onCreate(savedInstanceState:Bundle?) {super.onCreate(savedInstanceState)
        incidentRequested = savedInstanceState?.getBoolean(REPORT_PROBLEM) ?: intent.getBooleanExtra(REPORT_PROBLEM, false)
        var prepared by mutableStateOf(false)
        // Install the root during onCreate. Cache preparation must not attach a
        // new Compose root later, after the resumed window has begun drawing.
        setContent {Syn443Theme {Surface(Modifier.fillMaxSize()) {
            if(prepared)SupportChat(incidentRequested, chatRetries, { ChatOutbox(this@SupportActivity, it) }) {
                incidentRequested = false
            }
            else Column(Modifier.fillMaxSize().safeDrawingPadding().padding(16.dp)) {
                Text("Подготовка чата",Modifier.testTag("chat-preparing"))
            }
        }}}
        // Reclaim files abandoned by earlier processes before showing the chat.
        // Durable drafts/parts live in the encrypted no-backup SQL store.
        lifecycleScope.launch {
            withContext(Dispatchers.IO) { ChatScratch.removeAbandoned(cacheDir) }
            prepared=true
        }
    }
}
private fun JSONArray.objects()=(0 until length()).map {getJSONObject(it)}
private fun chatCode(e:Exception):String = (e as? ChatFailure)?.code?.takeIf {it in setOf(
    "ACCOUNT_CHANGED","REAUTHENTICATE","SESSION_EXPIRED","ACCESS_DENIED","THROTTLED","BUSY",
    "MEDIA_UNSUPPORTED","MEDIA_TIMEOUT","TRANSPORT","INVALID_REPLY","UNAVAILABLE","CANCELLED","CONFLICT","PENDING","CHAT_UPLOAD_INCOMPLETE",
)} ?: "UNAVAILABLE"
private fun chatError(e:Exception,queued:Boolean)=when(chatCode(e)) {
    "ACCOUNT_CHANGED","REAUTHENTICATE","SESSION_EXPIRED"->"Сессия завершена. Войдите снова."
    "ACCESS_DENIED"->"Нет доступа к этому диалогу."
    "CHAT_UPLOAD_INCOMPLETE"->"Сервер не получил все вложения. Нажмите «Повторить», чтобы загрузить их снова."
    "THROTTLED"->"Сервер занят. Повторим подключение позже."
    "BUSY"->"Клиент выполняет другую операцию. Повторим позже."
    "MEDIA_UNSUPPORTED"->AttachmentProblem.UNSUPPORTED_MEDIA.message
    "MEDIA_TIMEOUT"->AttachmentProblem.VIDEO_TIMEOUT.message
    else->if(queued)"Сообщение сохранено на устройстве. Отправку можно повторить."
        else "Чат временно недоступен. Повторим подключение."
}
private fun refreshResult(e:Exception)=when(chatCode(e)) {
    "ACCOUNT_CHANGED","REAUTHENTICATE","SESSION_EXPIRED","ACCESS_DENIED"->ChatRefreshGate.Result.AUTHORITY_REQUIRED
    "THROTTLED"->ChatRefreshGate.Result.THROTTLED
    "BUSY"->ChatRefreshGate.Result.BUSY
    else->ChatRefreshGate.Result.TRANSIENT_FAILURE
}

/** A successful queue write consumes the composer even if lifecycle cancellation
 * arrived during SQLite I/O. The network request still belongs to the caller. */
internal suspend fun persistChatDraft(save: () -> Unit, consume: suspend () -> Unit) {
    currentCoroutineContext().ensureActive()
    withContext(NonCancellable) {
        withContext(Dispatchers.IO) { save() }
        consume()
    }
    currentCoroutineContext().ensureActive()
}

@Composable internal fun SupportChat(
    incidentRequested: Boolean, retries: ChatRetryModel, openOutbox: (Long) -> ChatOutbox, closeIncident: () -> Unit,
) {
    val context=LocalContext.current;val scope=rememberCoroutineScope();val mutex=chatQueue
    val lifecycle=(context as LifecycleOwner).lifecycle
    var visible by remember {mutableStateOf(lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED))}
    val window = LocalWindowInfo.current
    val operations=remember(scope,lifecycle) {ChatOperationOwner(scope)}
    var generation by remember {mutableStateOf(-1L)}
    var client by remember {mutableStateOf<ChatClient?>(null)}
    var store by remember {mutableStateOf<ChatOutbox?>(null)}
    var admin by remember {mutableStateOf(false)}
    var selfOwner by remember { mutableStateOf("") }
    var dialog by remember { mutableStateOf<ChatDialogOwner?>(null) }
    val conversation by remember { derivedStateOf { dialog?.conversation.orEmpty() } }
    var attachmentProblem by remember(dialog) { mutableStateOf<AttachmentProblem?>(null) }
    var inbox by remember {mutableStateOf(ChatInboxWindow())}
    var messages by remember {mutableStateOf(ChatMessageWindow())}
    var readRefresh by remember { mutableLongStateOf(0L) }
    var peerRead by remember {mutableStateOf(0L)}
    var outgoing by remember { mutableStateOf<ChatSend?>(null) }
    var savingDraft by remember { mutableStateOf(false) }
    var pending by remember {mutableStateOf(emptyList<Pair<String,JSONObject>>())}
    // Before self, the account may be an operator with drafts in several
    // conversations. Retain only the count until a dialog is authorized.
    var unconfirmed by remember { mutableStateOf<Int?>(null) }
    var text by remember { mutableStateOf(TextFieldValue()) }
    var files by remember {mutableStateOf(emptyList<JSONObject>())}
    var status by remember {mutableStateOf("Подключение к поддержке")}
    var schedule by remember { mutableStateOf<ChatRetryModel.Schedule?>(null) }
    var refreshRunning by remember {mutableStateOf(false)}
    var connectionProblem by remember {mutableStateOf(false)}
    var manualRefresh by remember {mutableStateOf(false)}
    var refreshNonce by remember {mutableStateOf(0L)}
    var retryReady by remember {mutableStateOf(false)}
    var incidentPreview by remember { mutableStateOf<SupportIncident?>(null) }
    var incidentOwner by remember { mutableStateOf(-1L) }
    var incidentError by remember { mutableStateOf<String?>(null) }
    var incidentNotice by remember(generation) { mutableStateOf("") }
    var unaddressed by remember(generation) { mutableStateOf(emptyList<String>()) }
    var incidentSaving by remember { mutableStateOf(false) }
    fun currentIncidentOwner(): Long {
        val auth = context.contentResolver.call("content://io.syn443.control".toUri(), "auth-status", null, null)
            ?.getString("json")?.let(::JSONObject) ?: return -1
        return if (auth.optString("phase") in setOf("PROVISIONING", "POLICY_CACHED", "REFRESHING"))
            auth.optLong("generation", -1) else -1
    }
    LaunchedEffect(incidentRequested) {
        incidentPreview = null
        incidentError = null
        incidentOwner = -1
        if (incidentRequested) {
            val (owner, report) = withContext(Dispatchers.IO) {
                val owner = runCatching(::currentIncidentOwner).getOrDefault(-1L)
                val status = runCatching { context.contentResolver.call("content://io.syn443.control".toUri(),
                    "status", null, null)?.getString("json")?.let(::JSONObject) }.getOrNull()
                owner to if (owner >= 0) SupportIncident.capture(status) else null
            }
            incidentOwner = owner
            incidentPreview = report
            if (owner < 0) incidentError = "Для обращения войдите в SYN443."
        }
    }
    val displayed = dialog
    val historyList = key(displayed) { rememberLazyListState() }
    val picker = displayed?.picker
    val busy = operations.busy || picker != null
    DisposableEffect(lifecycle,operations) {
        val observer=LifecycleEventObserver {_,_->
            visible=lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)
            if(!visible) {
                unconfirmed = null
                operations.cancel()
            }
        }
        lifecycle.addObserver(observer);onDispose {lifecycle.removeObserver(observer);operations.close()}
    }
    LaunchedEffect(store) {
        val current=store
        try {awaitCancellation()}
        finally {withContext(NonCancellable+Dispatchers.IO) {mutex.withLock { current?.close() }}}
    }
    fun run(block:suspend ()->Unit) {
        val owner = schedule ?: return
        operations.launch {
            try {mutex.withLock {
                if (owner !== schedule) return@withLock
                block()
            }}
            catch(e:CancellationException) {throw e}
            catch(e:Exception) {
                if(io.syn443.android.BuildConfig.DEBUG)android.util.Log.w("SYN443Chat","operation_failed/"+chatCode(e))
                if (owner === schedule) {
                    status=chatError(e,pending.isNotEmpty())
                    owner.deferAutomatic(android.os.SystemClock.elapsedRealtime())
                }
            }
        }
    }
    fun selectConversation(id: String, readSeq: Long = 0L) {
        dialog = if (id.isEmpty()) null else ChatDialogOwner(generation, id, readSeq)
        files = emptyList()
        text = TextFieldValue()
        messages = ChatMessageWindow()
        peerRead = 0L
        pending = emptyList()
    }
    suspend fun currentSession(): Long {
        if (client?.generation != generation) return -1L
        return withContext(Dispatchers.IO) { runCatching(::currentIncidentOwner).getOrDefault(-1L) }
    }
    suspend fun current(owner: ChatDialogOwner): Boolean = owner.current({ dialog }, ::currentSession)
    fun currentDrafts(drafts: List<Pair<String, JSONObject>>) = pendingInConversation(drafts,conversation)
    suspend fun refreshInbox(older: Boolean) {
        val api = client ?: return
        if (!admin || conversation.isNotEmpty()) return
        val previous = inbox
        val (before, beforeId) = previous.request(older) ?: return
        val query = JSONObject().put("before", before).put("beforeId", beforeId)
        val page = (api.call("inbox", query) as JSONArray).objects()
        if (api === client && admin && conversation.isEmpty() && previous === inbox)
            inbox = previous.accept(page, older)
    }
    suspend fun refresh(move: HistoryMove = HistoryMove.POLL) {
        val api=client?:return
        val selected = dialog ?: return
        val previous = messages
        loadChatMessagePage(selected.conversation, previous, move,
            fetch = { api.objectCall("messages", it) },
            current = { client === api && dialog === selected && messages === previous },
            publish = { page, read -> messages = page; peerRead = read; readRefresh++ })
    }
    val readClient = client
    if (displayed != null && readClient != null && window.isWindowFocused && !incidentRequested && picker == null) {
        val page = messages
        val version = readRefresh
        ChatReadObserver(displayed, page, historyList, version, mutex,
            current = {
                lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED) && window.isWindowFocused &&
                    dialog === displayed && displayed.picker == null && client === readClient && generation == displayed.generation &&
                    messages === page && readRefresh == version
            },
            session = ::currentSession,
            read = { if (readClient.objectCall("read", it).opt("ok") != true) throw ChatFailure("INVALID_REPLY") })
    }
    suspend fun ownerStillCurrent(key: DraftSelection): Boolean {
        if (client?.generation != key.generation || conversation != key.conversation || generation != key.generation) return false
        return withContext(Dispatchers.IO) { currentIncidentOwner() == key.generation }
    }
    suspend fun sendPending(key: DraftSelection, manual: Boolean = false) {
        val api = requireNotNull(client)
        val db = requireNotNull(store)
        if (key.generation != generation || api.generation != key.generation) return
        if (manual && !ownerStillCurrent(key)) return
        val sender = ChatSend(key, db) { action, body -> api.call(action, body) }
        outgoing = sender
        try {
            val delivered = sender.send(manual) { status = it }
            if (delivered == null) {
                status = "Передача приостановлена. Для отправки нажмите «Продолжить»."
                return
            }
            if (incidentNotice.contains("SYN-" + key.id.take(12)) && delivered.opt("clientId") == key.id)
                incidentNotice = "Обращение SYN-" + key.id.take(12) + " доставлено."
            status = "Отправлено"
        } finally {
            if (outgoing === sender) outgoing = null
            val rows = withContext(NonCancellable + Dispatchers.IO) { db.drafts() }
            if (client === api && store === db && generation == key.generation) pending = currentDrafts(rows)
        }
        refresh()
    }
    fun handleFile(owner: ChatDialogOwner, request: ChatDialogOwner.Picker, uri: android.net.Uri) { run {
        // A refresh ahead of us in chatQueue may have changed the account or revoked admin.
        if (!current(owner)) return@run
        val api = client?.takeIf { it.generation == owner.generation } ?: return@run
        val db = store ?: return@run
        val attachment = request.download
        if (attachment != null) {
            val temporary=ChatScratch.download(context.cacheDir)
            try {
                ChatTransfer.download(api,attachment,temporary) { if (dialog === owner) status=it }
                if (!current(owner)) return@run
                withContext(Dispatchers.IO) {context.contentResolver.openOutputStream(uri,"wt").use {out->requireNotNull(out);temporary.inputStream().use {it.copyTo(out)}}}
                if (dialog === owner) status="Файл сохранён"
            } finally {temporary.delete()}
            return@run
        }
        require(files.size<4)
        attachmentProblem = null
        val previousStatus = status
        try {
            ChatMedia.prepare(context,uri,request.compress) { if (dialog === owner) status=it }.use { prepared ->
                stagePickedChatFile(
                    current = { db === store && current(owner) },
                    stage = { checkActive -> db.importFile(prepared.file, prepared.name, prepared.mime, prepared.kind, checkActive) },
                    discard = db::removeFile,
                    publish = { file ->
                        files = files + file
                        status = "Файл подготовлен"
                    },
                )
            }
        } catch (cancelled: CancellationException) {
            if (dialog === owner) status = previousStatus
            throw cancelled
        } catch (error: Exception) {
            if (!current(owner)) return@run
            attachmentProblem = AttachmentProblem.from(error) ?: throw error
            status = previousStatus
        }
    }}
    if (displayed != null && picker != null) {
        val request = picker
        // The registry key and callback belong to this launch, even on rapid re-selection.
        key(request) {
            val result: (android.net.Uri?) -> Unit = { uri ->
                if (dialog === displayed && displayed.take(request) && uri != null)
                    handleFile(displayed, request, uri)
            }
            suspend fun launchPicker(launch: () -> Unit) {
                if (!current(displayed) || displayed.picker !== request) {
                    displayed.take(request)
                    return
                }
                try {
                    launch()
                } catch (_: android.content.ActivityNotFoundException) {
                    result(null)
                    status = "На устройстве нет приложения для выбора файлов."
                } catch (_: SecurityException) {
                    result(null)
                    status = "Система запретила доступ к выбору файлов."
                }
            }
            val download = request.download
            if (download == null) {
                val launcher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument(), result)
                LaunchedEffect(request) {
                    launchPicker { launcher.launch(if (request.compress) arrayOf("image/*", "video/*") else arrayOf("*/*")) }
                }
            } else {
                val launcher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream"), result)
                LaunchedEffect(request) { launchPicker { launcher.launch(attachmentDisplayName(download)) } }
            }
        }
    }
    LaunchedEffect(visible,refreshNonce) {
        if(visible)while(true) {
            try {mutex.withLock {
                val login=withContext(Dispatchers.IO) {JSONObject(context.contentResolver.call("content://io.syn443.control".toUri(),"auth-status",null,null)?.getString("json")?:"{}")}
                val next=login.optLong("generation",-1)
                val gate = retries.forGeneration(next,
                    available = login.optString("phase") in setOf("PROVISIONING","POLICY_CACHED","REFRESHING"))
                if(gate == null) {
                    unconfirmed = null
                    generation= -1;client=null;store=null;selfOwner="";selectConversation("");inbox=ChatInboxWindow();admin=false
                    schedule=null;connectionProblem=false;manualRefresh=false
                    status="Для чата войдите в SYN443 на главном экране."
                } else {
                    val opening = schedule !== gate
                    if(opening) {
                        unconfirmed = null
                        selectConversation("");inbox=ChatInboxWindow();admin=false;selfOwner=""
                        client=null;store=null;generation=next;schedule=gate;manualRefresh=false
                        connectionProblem = gate.problem != null
                        status = when (gate.problem) {
                            null -> "Подключение к поддержке"
                            ChatRefreshGate.Result.AUTHORITY_REQUIRED -> "Проверьте доступ к чату и повторите подключение."
                            ChatRefreshGate.Result.THROTTLED -> "Сервер занят. Повторим подключение позже."
                            else -> "Чат временно недоступен. Повторим подключение."
                        }
                    }
                    val ticket=gate.begin(android.os.SystemClock.elapsedRealtime(),manualRefresh)
                    manualRefresh=false
                    val restoreCount = store != null && selfOwner.isEmpty() && unconfirmed == null &&
                        gate.problem != ChatRefreshGate.Result.AUTHORITY_REQUIRED
                    if(ticket!=null || opening || restoreCount) {
                        refreshRunning=true
                        try {
                            if(client==null || store==null) {
                                val opened=withContext(NonCancellable+Dispatchers.IO) {openOutbox(next)}
                                try {currentCoroutineContext().ensureActive()}
                                catch(e:CancellationException) {withContext(NonCancellable+Dispatchers.IO) {opened.close()};throw e}
                                store=opened;client=ChatClient(context,next)
                            }
                            // Recheck the login after the encrypted store has opened. A previous
                            // session's count or content must not follow an account switch.
                            val local = withContext(Dispatchers.IO) { requireNotNull(store).drafts() }
                            if (selfOwner.isEmpty()) {
                                if (currentSession() != next) throw ChatFailure("ACCOUNT_CHANGED")
                                if (gate.problem != ChatRefreshGate.Result.AUTHORITY_REQUIRED) {
                                    // Unaddressed incidents already have their own local notice.
                                    unconfirmed = local.count { it.second.optString("conversation").isNotEmpty() }
                                }
                            }
                            unaddressed = local.filter { it.second.opt("incident") == true && it.second.opt("conversation") == "" }.map { it.first }
                            pending=currentDrafts(local)
                            // Restore the local queue during backoff without polling or dispatching.
                            if (ticket == null) return@withLock
                            val own=requireNotNull(client).objectCall("self")
                            if (selfOwner.isEmpty() && currentSession() != next) throw ChatFailure("ACCOUNT_CHANGED")
                            val permittedAdmin=own.getBoolean("admin")
                            if(admin && !permittedAdmin) {admin=false;selectConversation("");inbox=ChatInboxWindow()}
                            val ownConversation = own.getJSONObject("conversation")
                            val ownId = ownConversation.getString("id")
                            val readSeq = if (!permittedAdmin || conversation == ownId) ownConversation.getLong("readSeq") else 0L
                            val verifiedOwner = (ownConversation.opt("owner") as? String)?.takeIf { it.isNotBlank() }
                                ?: throw ChatFailure("INVALID_REPLY")
                            withContext(Dispatchers.IO) { requireNotNull(store).bindOwnIncidents(own) }
                            if (selfOwner.isEmpty() && currentSession() != next) throw ChatFailure("ACCOUNT_CHANGED")
                            admin=permittedAdmin
                            selfOwner = verifiedOwner
                            unconfirmed = null
                            unaddressed = emptyList()
                            if(!admin && conversation != ownId)selectConversation(ownId)
                            pending = currentDrafts(local)
                            if (conversation == ownId) dialog?.reads?.observe(readSeq)
                            if(admin && conversation.isEmpty() && !inbox.historical) refreshInbox(false)
                            refresh()
                            val eligible=withContext(Dispatchers.IO) {requireNotNull(store).drafts()}.filter { (_, draft) ->
                                val target = draft.getString("conversation")
                                target.isNotEmpty() && if (draft.opt("incident") == true) target == ownId else admin || target == conversation
                            }
                            pending=currentDrafts(eligible)
                            val automatic = nextAutomatic(eligible, conversation, ownId)
                            if(automatic != null && gate.tryAutomatic(android.os.SystemClock.elapsedRealtime())) {
                                sendPending(DraftSelection(next, automatic.second.getString("conversation"), automatic.first, automatic.second))
                            } else status=if(admin && conversation.isEmpty())"Выберите диалог" else "На связи"
                            connectionProblem=false
                            gate.complete(ticket,ChatRefreshGate.Result.SUCCESS,android.os.SystemClock.elapsedRealtime())
                        } catch(e:CancellationException) {
                            if (ticket != null) gate.complete(ticket,ChatRefreshGate.Result.CANCELLED,android.os.SystemClock.elapsedRealtime())
                            throw e
                        } catch(e:Exception) {
                            if (ticket != null) gate.complete(ticket,refreshResult(e),android.os.SystemClock.elapsedRealtime())
                            throw e
                        } finally {refreshRunning=false}
                    }
                }
            }} catch(e:CancellationException) {throw e}
            catch(e:Exception) {
                if(io.syn443.android.BuildConfig.DEBUG)android.util.Log.w("SYN443Chat","refresh_failed/"+chatCode(e))
                if (unconfirmed != null && (refreshResult(e) == ChatRefreshGate.Result.AUTHORITY_REQUIRED ||
                        currentSession() != generation)) unconfirmed = null
                connectionProblem=true;status=chatError(e,pending.isNotEmpty())
                schedule?.deferAutomatic(android.os.SystemClock.elapsedRealtime())
            }
            retryReady=schedule?.manualReady(android.os.SystemClock.elapsedRealtime()) ?: true
            delay(10_000)
        }
    }
    if (incidentRequested) {
        val sameOwner = incidentOwner >= 0 && generation == incidentOwner
        val db = store
        val report = incidentPreview
        IncidentPreview(report, incidentSaving,
            incidentError ?: if (incidentOwner >= 0 && generation >= 0 && !sameOwner) "Учётная запись изменилась." else null,
            canSubmit = sameOwner && db != null, submit = {
                if (!incidentSaving && sameOwner && db != null && report != null) {
                    val submittedOwner = incidentOwner
                    incidentSaving = true
                    scope.launch {
                        try {
                            withContext(Dispatchers.IO) {
                                check(currentIncidentOwner() == submittedOwner)
                                db.queueIncident(report)
                            }
                            if (generation == submittedOwner && db === store) {
                                unaddressed = (unaddressed + report.clientId).distinct()
                                incidentNotice = "Обращение SYN-" + report.clientId.take(12) +
                                    " сохранено. Чат отправит его при подключении."
                                closeIncident()
                                manualRefresh = true
                                refreshNonce++
                            }
                        } catch (cancelled: CancellationException) { throw cancelled }
                        catch (_: Exception) { incidentError = "Сохранить обращение не удалось. Попробуйте ещё раз." }
                        finally { incidentSaving = false }
                    }
                }
            }, dismiss = closeIncident)
    }
    val activity = LocalActivity.current
    val toInbox = admin && displayed != null
    val unsent = text.text.isNotEmpty() || text.composition != null || files.isNotEmpty()
    ChatWorkspace(owner = displayed, header = {
        key(displayed) {
            ChatNavigation(
                title = if (admin) if (toInbox) "Диалог" else "Диалоги" else "Чат с администратором",
                toInbox = toInbox, unsent = unsent,
                enabled = visible && !incidentRequested && !savingDraft && picker == null &&
                    (!(toInbox || unsent) || (!busy && !refreshRunning)),
            ) {
                if (!visible || dialog !== displayed || savingDraft || displayed?.picker != null) return@ChatNavigation
                if (toInbox) {
                    if (!admin || operations.busy || refreshRunning) return@ChatNavigation
                    selectConversation("")
                    run { if (!inbox.historical) refreshInbox(false) }
                } else activity?.finish()
            }
        }
        ChatSendStatus(status, savingDraft)
        if (visible && selfOwner.isEmpty() && (unconfirmed ?: 0) > 0) {
            Text("Сообщений без подтверждения отправки: $unconfirmed", Modifier.testTag("chat-unconfirmed-count"))
        }
        if (incidentNotice.isNotEmpty()) Text(incidentNotice, Modifier.testTag("incident-queued"))
        for (id in unaddressed) {
            if (!incidentNotice.contains("SYN-" + id.take(12)))
                Text("Ожидает подключения - обращение SYN-" + id.take(12), Modifier.testTag("incident-offline"))
        }

        if(connectionProblem)TextButton(
            shapes = ButtonDefaults.shapes(),
            onClick={manualRefresh=true;refreshNonce++},
            enabled=retryReady && !busy && !refreshRunning,
            modifier=Modifier.testTag("chat-retry"),
        ) {Text("Повторить подключение")}
        Text("Сообщения доступны администраторам сервиса. Файлы до 25 МБ.",style=MaterialTheme.typography.bodySmall)
        if (visible && admin && conversation.isEmpty()) client?.let { api -> key(api) {
            AdminIncidentLookup { ref -> api.objectCall("incident/lookup", JSONObject().put("reference", ref)) }
        } }
    }, history = {
        LazyColumn(Modifier.fillMaxSize().testTag("chat-history"), state = historyList, verticalArrangement=Arrangement.spacedBy(8.dp)) {
            if(admin && conversation.isEmpty()) {
                if(inbox.historical)item {TextButton(shapes = ButtonDefaults.shapes(), onClick={run {refreshInbox(false)}},enabled=!busy && !refreshRunning) {Text("К началу списка диалогов")}}
                val page = inbox
                items(page.rows,key={it.getString("id")}) {row->
                    Button(shapes = ButtonDefaults.shapes(), onClick={
                        if (!admin || dialog != null || inbox !== page || operations.busy || refreshRunning) return@Button
                        selectConversation(row.getString("id"), row.getLong("readSeq"))
                        run {
                            pending=currentDrafts(withContext(Dispatchers.IO) {requireNotNull(store).drafts()})
                            refresh(HistoryMove.LATEST)
                        }
                    },enabled=!busy && !refreshRunning) {
                        Text("Пользователь ${row.getString("owner").take(10)}"+if(row.getLong("lastSeq")>row.getLong("readSeq"))" - новые сообщения" else "")
                    }
                }
                if(inbox.olderAvailable)item {Button(shapes = ButtonDefaults.shapes(), onClick={run {refreshInbox(true)}},enabled=!busy && !refreshRunning) {Text("Следующие диалоги")}}
            } else {
                if(messages.olderAvailable)item {TextButton(shapes = ButtonDefaults.shapes(), onClick={run {refresh(HistoryMove.OLDER)}},enabled=!busy && !refreshRunning) {Text("Предыдущие сообщения")}}
                chatDeliveryRows(messages, selfOwner, peerRead, pending, downloadEnabled = !busy,
                    download = { file ->
                        if (dialog === displayed && !operations.busy) displayed?.open(download = file)
                    },
                    navigation = { ChatHistoryNavigation(enabled=!busy && !refreshRunning, onMove={move->run {refresh(move)}}) }
                ) { id, draft, inHistory ->
                    if (displayed == null || outgoing?.key?.id == id) return@chatDeliveryRows
                    val key = DraftSelection(displayed.generation, displayed.conversation, id, draft)
                    ChatQueuedMessage(draft, !busy && !refreshRunning,
                        retry = { run { sendPending(key, manual = true) } },
                        discard = { run {
                            if (!ownerStillCurrent(key)) return@run
                            val db = requireNotNull(store)
                            pending = currentDrafts(withContext(Dispatchers.IO) { db.discard(key); db.drafts() })
                            status = "Локальная попытка удалена"
                        } }, inHistory = inHistory)
                }
            }
        }
    }, composer = {
        if(client!=null && displayed != null) {
            val attachments = files
            for(file in attachments)TextButton(shapes = ButtonDefaults.shapes(), onClick={run {
                if (!current(displayed) || file !in files) return@run
                val db = requireNotNull(store)
                displayed.removePickedFile(file, { dialog }, db::removeFile) {
                    if (db === store) files = files - file
                }
            }},enabled=!busy) {Text("${file.getString("name")} - убрать")}
            attachmentProblem?.let { ChatAttachmentNotice(it) }
            ChatComposer(text, { if (dialog === displayed) text = it }, busy, attachments.size, owner = displayed,
                pickMedia = { if (dialog === displayed && !operations.busy) displayed.open(compress = true) },
                pickDocument = { if (dialog === displayed && !operations.busy) displayed.open() },
                send = { message ->
                    run {
                        if (dialog !== displayed) return@run
                        val db = store ?: return@run
                        val id = ChatLimits.id()
                        val draft = JSONObject().put("conversation",displayed.conversation).put("text",message).put("files",JSONArray(attachments))
                        val key = DraftSelection(displayed.generation, displayed.conversation, id, draft)
                        savingDraft = true
                        val dispatch = try {
                            displayed.queue({ dialog }, ::currentSession, unchanged = {
                                db === store && displayed.picker == null && text.composition == null &&
                                    text.text == message && files == attachments
                            }, save = { db.saveDraft(id, draft) }) {
                                text = TextFieldValue()
                                files = emptyList()
                                status = "Ожидает отправки"
                                val rows = withContext(Dispatchers.IO) { db.drafts() }
                                if (dialog === displayed && db === store) pending = currentDrafts(rows)
                            }
                        } finally { savingDraft = false }
                        if (dispatch) sendPending(key)
                    }
                })
        }
        val sender = outgoing
        if (sender != null) {
            ChatPauseAction(sender.stage) {
                if (visible && outgoing === sender && generation == sender.key.generation &&
                    conversation == sender.key.conversation) sender.pause()
            }
        } else if (!savingDraft && (busy || refreshRunning)) ChatCancelOperation {
            if (outgoing == null && !savingDraft) {
                if (displayed != null && picker != null) displayed.take(picker)
                else if (operations.busy) operations.cancel() else refreshNonce++
            }
        }
    })
}

// Constrain the two variable-height regions separately. An open keyboard, long
// filenames or large type must not consume the entire message viewport.
@Composable internal fun ChatWorkspace(
    owner: ChatDialogOwner? = null,
    header: @Composable ColumnScope.() -> Unit,
    history: @Composable () -> Unit,
    composer: @Composable ColumnScope.() -> Unit,
) {
    BoxWithConstraints(Modifier.fillMaxSize().safeDrawingPadding().imePadding().padding(horizontal = 16.dp)) {
        val headerLimit = maxHeight * 0.36f
        val composerLimit = maxHeight * 0.42f
        val headerScroll = key(owner) { rememberScrollState() }
        val composerScroll = key(owner) { rememberScrollState() }
        Column(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Column(Modifier.fillMaxWidth().heightIn(max = headerLimit).verticalScroll(headerScroll),
                verticalArrangement = Arrangement.spacedBy(6.dp), content = header)
            Box(Modifier.weight(1f).fillMaxWidth()) { history() }
            Column(Modifier.fillMaxWidth().heightIn(max = composerLimit).verticalScroll(composerScroll),
                verticalArrangement = Arrangement.spacedBy(4.dp), content = composer)
        }
    }
}

@Composable internal fun ChatNavigation(
    title: String, toInbox: Boolean, unsent: Boolean, enabled: Boolean, leave: () -> Unit,
) {
    var review by remember(toInbox, unsent) { mutableStateOf(false) }
    fun requestBack() {
        if (enabled && !review) {
            if (unsent) review = true else leave()
        }
    }
    BackHandler(enabled = toInbox || unsent, onBack = ::requestBack)
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Syn443BackButton(onClick = ::requestBack, enabled = enabled, modifier = Modifier.testTag("chat-back"))
        Text(title, style = MaterialTheme.typography.titleLargeEmphasized, modifier = Modifier.weight(1f).testTag("chat-title"))
    }
    if (review) AlertDialog(
        onDismissRequest = { review = false },
        title = { Text("Выйти из диалога?") },
        text = { Text("Введённый текст и выбранные файлы не сохранятся. Сообщения в очереди останутся.", Modifier.verticalScroll(rememberScrollState())) },
        confirmButton = {
            TextButton(shapes = ButtonDefaults.shapes(), onClick = { if (review && enabled) { review = false; leave() } }, enabled = enabled,
                modifier = Modifier.testTag("chat-leave-confirm")) { Text("Выйти без сохранения") }
        },
        dismissButton = {
            TextButton(shapes = ButtonDefaults.shapes(), onClick = { review = false }, modifier = Modifier.testTag("chat-leave-cancel")) { Text("Остаться") }
        },
    )
}

@Composable internal fun ChatCancelOperation(onClick: () -> Unit) {
    TextButton(shapes = ButtonDefaults.shapes(), onClick = onClick) { Text("Отменить операцию") }
}

@Composable internal fun ChatPauseAction(stage: ChatSend.Stage, pause: () -> Unit) {
    when (stage) {
        ChatSend.Stage.UPLOADING -> TextButton(shapes = ButtonDefaults.shapes(), onClick = pause, modifier = Modifier.testTag("chat-pause")) {
            Text("Приостановить")
        }
        ChatSend.Stage.PAUSING -> Text("Сохраняем паузу…")
        else -> Unit
    }
}

@Composable internal fun ChatSendStatus(status: String, savingDraft: Boolean) {
    Text(if (savingDraft) "Подготовка сообщения" else status, Modifier.testTag("chat-status"))
}

/** History can arrive before the response to send. Attach the local controls to
 * the exact published row while it is on this page. Keep the outbox untouched. */
internal fun LazyListScope.chatDeliveryRows(
    messages: ChatMessageWindow, selfOwner: String, peerRead: Long, pending: List<Pair<String, JSONObject>>,
    downloadEnabled: Boolean, download: (JSONObject) -> Unit, navigation: @Composable () -> Unit,
    attempt: @Composable (String, JSONObject, Boolean) -> Unit,
) {
    val paired = mutableMapOf<JSONObject, Pair<String, JSONObject>>()
    for (entry in pending) {
        val message = messages.rows.singleOrNull { ChatOutbox.matchesHistory(entry.first, entry.second, it, selfOwner) }
        if (message != null) paired[message] = entry
    }
    items(messages.rows, key = ::chatMessageKey) { msg ->
        Card(Modifier.fillMaxWidth()) { Column(Modifier.padding(12.dp)) {
            Text(if (msg.getString("senderRole") == "admin") "Администратор" else "Пользователь",
                style = MaterialTheme.typography.labelMedium)
            SelectionContainer { Text(msg.getString("text")) }
            for (file in msg.getJSONArray("attachments").objects()) TextButton(
                shapes = ButtonDefaults.shapes(),
                onClick = { download(file) }, enabled = downloadEnabled,
            ) { Text("Сохранить: ${attachmentDisplayName(file)} (${file.getLong("size") / 1024} КБ)") }
            ChatMessageStamp(msg, selfOwner, peerRead)
            paired[msg]?.let { (id, draft) -> attempt(id, draft, true) }
        } }
    }
    if (messages.newerAvailable) item { navigation() }
    items(pending.filterNot { it in paired.values }, key = { it.first }) { (id, draft) ->
        attempt(id, draft, false)
    }
}

@Composable internal fun ChatQueuedMessage(
    draft: JSONObject, enabled: Boolean, retry: () -> Unit, discard: () -> Unit, inHistory: Boolean = false,
) {
    var review by remember(draft, inHistory) { mutableStateOf(false) }
    if (review) AlertDialog(
        onDismissRequest = { review = false },
        title = { Text("Удалить локальную попытку?") },
        text = { Text("Повторить отправку из очереди будет нельзя. Уже отправленное сообщение останется в чате.", Modifier.verticalScroll(rememberScrollState())) },
        confirmButton = {
            TextButton(shapes = ButtonDefaults.shapes(), onClick = { if (review && enabled) { review = false; discard() } }, enabled = enabled,
                modifier = Modifier.testTag("chat-discard-confirm")) { Text("Удалить") }
        },
        dismissButton = {
            TextButton(shapes = ButtonDefaults.shapes(), onClick = { review = false }, modifier = Modifier.testTag("chat-discard-cancel")) { Text("Отмена") }
        },
    )
    if (inHistory) {
        FlowRow {
            TextButton(shapes = ButtonDefaults.shapes(), onClick = retry, enabled = enabled, modifier = Modifier.testTag("chat-retry-draft")) {
                Text("Проверить отправку")
            }
            TextButton(shapes = ButtonDefaults.shapes(), onClick = { review = true }, enabled = enabled) { Text("Удалить локальную попытку") }
        }
        return
    }
    val state = delivery(draft)
    Card { Column(Modifier.padding(8.dp)) {
        Text(when (state) {
            Delivery.PAUSED -> "Передача приостановлена"
            Delivery.RETRY -> "Загрузку нужно повторить вручную"
            Delivery.DISPATCHED, Delivery.CHECK_RECEIPT -> "Отправка не подтверждена. Удаление попытки не отзывает сообщение."
            Delivery.QUEUED -> "Ожидает отправки"
        })
        val text = draft.getString("text")
        if (text.isNotBlank()) Text(text.take(80))
        for (file in draft.getJSONArray("files").objects()) Text(file.getString("name").take(160))
        FlowRow {
            TextButton(shapes = ButtonDefaults.shapes(), onClick = retry, enabled = enabled, modifier = Modifier.testTag("chat-retry-draft")) {
                Text(if (state == Delivery.PAUSED) "Продолжить" else "Повторить")
            }
            TextButton(shapes = ButtonDefaults.shapes(), onClick = { review = true }, enabled = enabled) { Text("Удалить попытку") }
        }
    } }
}

@Composable
internal fun ChatComposer(
    value: TextFieldValue, change: (TextFieldValue) -> Unit, busy: Boolean, fileCount: Int,
    pickMedia: () -> Unit, pickDocument: () -> Unit, send: (String) -> Unit,
    owner: ChatDialogOwner? = null,
) = key(owner) {
    val valid = ChatLimits.text(value.text)
    val composing = value.composition != null
    OutlinedTextField(
        value, { if (it.text.length <= ChatLimits.maxTextUnits) change(it) },
        label = { Text("Сообщение") }, maxLines = 4, enabled = !busy,
        isError = !composing && !valid,
        supportingText = if (!composing && !valid) {
            { Text("Проверьте символы и сократите сообщение до 4096 символов.") }
        } else null,
        modifier = Modifier.fillMaxWidth().testTag("chat-text"),
    )
    FlowRow(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(6.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        TextButton(shapes = ButtonDefaults.shapes(), onClick = pickMedia, enabled = !busy && fileCount < 4) { Text("Фото / видео") }
        TextButton(shapes = ButtonDefaults.shapes(), onClick = pickDocument, enabled = !busy && fileCount < 4) { Text("Файл") }
        Button(
            shapes = ButtonDefaults.shapes(),
            onClick = { send(value.text) },
            enabled = !busy && !composing && valid && (value.text.isNotBlank() || fileCount > 0),
            modifier = Modifier.testTag("chat-send"),
        ) { Text("Отправить") }
    }
}

@Composable internal fun ChatAttachmentNotice(problem: AttachmentProblem) {
    Text(problem.message, color = MaterialTheme.colorScheme.error,
        modifier = Modifier.testTag("chat-attachment-problem").semantics { liveRegion = LiveRegionMode.Polite })
}

@Composable internal fun ChatHistoryNavigation(enabled: Boolean, onMove: (HistoryMove) -> Unit) {
    Column {
        TextButton(shapes = ButtonDefaults.shapes(), onClick = { onMove(HistoryMove.NEWER) }, enabled = enabled) { Text("Следующие сообщения") }
        TextButton(shapes = ButtonDefaults.shapes(), onClick = { onMove(HistoryMove.LATEST) }, enabled = enabled) { Text("К последним сообщениям") }
    }
}
