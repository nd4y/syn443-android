package io.syn443.android.admin

import io.syn443.android.Syn443Theme
import io.syn443.android.Syn443BackButton
import android.content.Intent
import android.os.Bundle
import android.os.SystemClock
import android.widget.FrameLayout
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.LocalOnBackPressedDispatcherOwner
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.LifecycleOwner
import io.syn443.android.vpn.AdminPanelBrowser
import io.syn443.android.vpn.AdminReturnRoute
import io.syn443.android.vpn.AdminServiceEntry
import io.syn443.identity.AdminPublicationDelta
import io.syn443.identity.AdminPromotionTargetKind
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

class AdminActivity:ComponentActivity() {
    private var entry: AdminReturnRoute? = null

    // Both paths are internal explicit launches. A malformed service request
    // must not be interpreted as a request for the ordinary device route.
    private fun route(source: Intent): AdminReturnRoute? = try {
        when {
            source.component != componentName || source.data != null || source.type != null ||
                source.clipData != null || source.selector != null -> null
            source.action == null && source.extras?.isEmpty != false -> AdminReturnRoute(null)
            else -> AdminServiceEntry.fromIntent(source)?.let(::AdminReturnRoute)
        }
    } catch (_: Exception) { null }

    override fun onCreate(savedInstanceState:Bundle?) {
        super.onCreate(savedInstanceState)
        val current = route(intent) ?: run { finish(); return }
        entry = current
        setContent {Syn443Theme {Surface(Modifier.fillMaxSize()) {
            val bridge=remember {ResolverAdminUiBridge(applicationContext.contentResolver,current.service)}
            val advisory=remember {ResolverAdvisoryReset(applicationContext.contentResolver)}
            AdminRoute(bridge, advisory)
        }}}
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        val previous = entry ?: return
        if (isFinishing || isDestroyed) return
        val next = route(intent)
        if (next != null && previous.service?.generation == next.service?.generation &&
            previous.service?.selection == next.service?.selection) return

        // Detach the old composition and cancel its reads before the next owner
        // can render. A fresh launch also gives Android the right original intent
        // for recreation, without saving a selection or privileged UI state.
        entry = null
        setContentView(FrameLayout(this))
        try {
            if (next != null) {
                val fresh = next.service?.intent(this) ?: Intent(this, AdminActivity::class.java)
                startActivity(fresh)
            }
        } catch (_: Exception) {
            // A failed handoff must leave neither the old route nor a fallback open.
        } finally {
            finish()
        }
    }
}

/** Immutable RAM presentation only. No saved state contains privileged bodies. */
internal data class AdminUiModel(val status:AdminUiStatus=AdminUiStatus(),val working:Boolean=false,
    val page:AdminDevicesPage?=null,val after:String="",val selected:String="",
    val configuration:AdminDocument?=null,val runtime:AdminDocument?=null,
    val showConfiguration:Boolean=false,val showRuntime:Boolean=false,val message:String="",val editor:AdminEditorModel?=null,
    val comparison:AdminComparisonModel?=null,val searchText:String="",val activePrefix:String="",
    val publication:AdminPublicationInfo?=null,val promotion:AdminPromotionView?=null,val promotionError:String="",
    val promotionDraftStatus:AdminPromotionDraftStatus?=null,val promotionSealBinding:String="",val issuesOnly:Boolean=false,
    val favorites:List<String> = emptyList(), val favoritesOpen:Boolean=false, val cardFilteredOut:Boolean=false,
    val userFilter:AdminUserFilter=AdminUserFilter(), val diagnostics:AdminDiagnosticView?=null,
    val diagnosticError:String="",val access:AdminAccessNotice?=null,val blockNotice:AdminBlockNotice?=null,
    val publicationDelta: AdminPublicationDelta? = null, val historyError: String = "") {
    override fun toString()="AdminUiModel([redacted])"
}

private fun AdminUiModel.withEditorReply(device: String, reply: AdminEditorModel, close: Boolean = false): AdminUiModel {
    if (reply.device.isNotEmpty() && reply.device != device) throw AdminUiFailure("INVALID_REPLY")
    val next = copy(editor = if (close && reply.localRevision == 0L) null else reply, comparison = null,
        promotion = null, promotionError = "", promotionDraftStatus = null, promotionSealBinding = "")
    if (reply.phase != AdminEditorPhase.PUBLISHED) return next
    if (device.isEmpty() || reply.device != device) throw AdminUiFailure("INVALID_REPLY")
    // A receipt changes the desired configuration. Only an explicit card read can
    // establish its new contents and the device report, including after a poll.
    val updated = page?.let { current ->
        val row = current.devices.singleOrNull { it.id == device }
        if (row == null) current else current.withRow(row.withoutReport())
    }
    if (selected != device) return next.copy(page = updated)
    return next.copy(page = updated, configuration = null, runtime = null, publication = null, publicationDelta = null, historyError = "",
        showConfiguration = false, showRuntime = false)
}

internal data class AdminUiActions(val login:()->Unit={},val browser:()->Unit={},val logout:()->Unit={},
    val refresh:()->Unit={},val page:(String)->Unit={},val select:(String)->Unit={},val web:()->Unit={},
    val toggleConfiguration:()->Unit={},val toggleRuntime:()->Unit={},val edit:()->Unit={},
    val typePrefix:(String)->Unit={},val search:(String)->Unit={},val publication:()->Unit={},
    val filterIssues:(Boolean)->Unit={},
    val markFavorite:(String,Boolean)->Unit={_,_->},val expandFavorites:()->Unit={},val openFavorite:(String)->Unit={},
    val closeSelection:()->Unit={},val refreshCard:()->Unit={},val users:AdminUserActions=AdminUserActions(),
    val restoreDevice:(String)->Unit={}, val loadDiagnostics:(String)->Unit={},
    val checkAccess:(String,Boolean)->Unit={_,_->}, val clearAccess:()->Unit={},
    val blockAccess:(String)->Unit={}, val verifyBlock:()->Unit={}, val clearBlock:()->Unit={},
    val invitations:()->Unit={}, val comparePublications:()->Unit={})

// Partial read and promotion errors may keep their screen open. A different
// service or session ends the whole visit and is handled by execute.
private fun endsAdminVisit(code: String): Boolean = when (code) {
    "REAUTHENTICATE", "SESSION_EXPIRED", "ACCOUNT_CHANGED", "SERVICE_CHANGED" -> true
    else -> false
}

@Composable internal fun AdminRoute(bridge:AdminUiBridge, advisory:AdvisoryResetBridge?=null,
    elapsedMs: () -> Long = SystemClock::elapsedRealtime) {
    val context=LocalContext.current
    val host=androidx.activity.compose.LocalActivity.current
    val focusManager = LocalFocusManager.current
    val lifecycle=(context as LifecycleOwner).lifecycle
    val scope=rememberCoroutineScope()
    val toolbar=MaterialTheme.colorScheme.surface.toArgb()
    val navigation=MaterialTheme.colorScheme.background.toArgb()
    var model by remember {mutableStateOf(AdminUiModel())}
    var visible by remember(lifecycle, bridge) { mutableStateOf(false) }
    var foregroundSession by remember(lifecycle, bridge) { mutableLongStateOf(0L) }
    var invitationVisit by remember(lifecycle, bridge) { mutableStateOf<Any?>(null) }
    val recentInvitation = remember(lifecycle, bridge, model.status.generation, model.status.phase) {
        RecentInvitation()
    }
    DisposableEffect(recentInvitation) {
        onDispose { recentInvitation.clear() }
    }
    recentInvitation.reference?.let { reference ->
        LaunchedEffect(reference) {
            val now = elapsedMs()
            if (reference.valid(now)) delay(reference.untilElapsedMs - now)
            if (recentInvitation.reference === reference) recentInvitation.clear()
        }
    }
    var operation by remember {mutableStateOf<Job?>(null)}
    var sequence by remember {mutableStateOf(0L)}
    var resumedVisit by remember(lifecycle, bridge) { mutableLongStateOf(0L) }
    val readClock by rememberUpdatedState(elapsedMs)
    val trialWindow = androidx.compose.ui.platform.LocalView.current
    var trialVisit by remember(lifecycle, bridge) { mutableStateOf<AdminTrialVisit?>(null) }
    fun clearTrial() {
        val active = trialVisit ?: return
        trialVisit = null
        active.owner.close()
        if (active.inFlight) {
            sequence++
            operation?.cancel()
            operation = null
            model = model.copy(working = false, editor = model.editor?.withBusy(false))
        }
    }
    fun expireTrial(expired: Boolean = true) {
        clearTrial()
        val editor = model.editor ?: return
        if (editor.canCheckLocalTrial) model = model.copy(editor = editor.withoutTrialReview(expired))
    }
    trialVisit?.let { active ->
        SideEffect {
            if (trialVisit === active) {
                if (!active.sameReview(model.editor) || model.comparison != null ||
                    model.status.phase != AdminUiPhase.AUTHENTICATED) clearTrial()
                else if (!active.current(model, foregroundSession, resumedVisit, readClock())) expireTrial()
            }
        }
        val cutoff = active.cutoff
        LaunchedEffect(active, cutoff) {
            val remaining = cutoff - readClock()
            if (remaining > 0) delay(remaining)
            // A confirmation may have been accepted before this timer's cancellation.
            if (trialVisit === active && active.cutoff == cutoff) {
                if (active.sameReview(model.editor)) expireTrial() else clearTrial()
            }
        }
        val document = model.editor
        if (active.status == AdminTrialStatus.SUBMITTED && active.progress?.terminal != true &&
            document != null && !document.busy && !model.working &&
            androidx.compose.ui.platform.LocalWindowInfo.current.isWindowFocused) {
            LaunchedEffect(active, document, trialWindow) {
                fun bound() = isActive && trialVisit === active && visible && !bridge.servicePortal &&
                    model.editor === document && model.comparison == null && invitationVisit == null &&
                    !model.working && !model.status.busy && trialWindow.isAttachedToWindow &&
                    trialWindow.hasWindowFocus() && lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED) &&
                    active.current(model, foregroundSession, resumedVisit, readClock())
                try {
                    active.observeProgress(bridge, { readClock() }, ::bound)
                } catch (cancel: CancellationException) {
                    throw cancel
                } catch (error: Exception) {
                    val code = (error as? AdminUiFailure)?.code
                    if (code != null && endsAdminVisit(code) && bound()) {
                        clearTrial()
                        recentInvitation.clear()
                        model = if (code == "SERVICE_CHANGED")
                            AdminUiModel(status = AdminUiStatus(phase = AdminUiPhase.UNAVAILABLE, reason = code))
                        else AdminUiModel(
                            status = model.status.copy(phase = AdminUiPhase.REAUTHENTICATE, busy = false, reason = code),
                            message = adminErrorText(code))
                    }
                }
                if (isActive && trialVisit === active && model.editor === document && active.progress?.terminal != true)
                    expireTrial()
            }
        }
    }
    fun discardReview(view: AdminAccessView?, generation: Long) {
        val handle = view?.reviewHandle?.takeIf { it.isNotEmpty() } ?: return
        scope.launch {
            try { bridge.discardRevocation(generation, handle) }
            catch (cancel: CancellationException) { throw cancel }
            catch (_: Exception) { /* The controller also expires and replaces this single-use handle. */ }
        }
    }
    fun expireReceipts() {
        val next = model.expireReports(readClock())
        if (next !== model) {
            if (next.access !== model.access) discardReview(model.access?.view, model.status.generation)
            model = next
        }
    }
    // One foreground alarm for at most 32 rows and both selected documents.
    // Re-arm at resume because Android delay and elapsedRealtime count sleep differently.
    val deadline = model.nextReportDeadline()
    LaunchedEffect(visible, foregroundSession, resumedVisit, deadline) {
        if (!visible || deadline == null) return@LaunchedEffect
        while (visible && model.nextReportDeadline() == deadline) {
            val remaining = deadline - readClock()
            if (remaining <= 0L) {
                expireReceipts()
                break
            }
            delay(remaining)
        }
    }
    fun current(ticket:Long,generation:Long?=null)=visible && sequence==ticket &&
        (generation==null || model.status.generation==generation)
    fun execute(cancelExisting:Boolean=false,block:suspend (Long)->Unit) {
        if (!visible || invitationVisit != null || (operation?.isActive == true && !cancelExisting)) return
        if(cancelExisting)operation?.cancel()
        sequence++
        val ticket=sequence
        operation=scope.launch {
            model=model.copy(working=true,message="",cardFilteredOut=false,publicationDelta=null,historyError="",access=null,blockNotice=null,diagnostics=null,diagnosticError="",promotionSealBinding="",editor=model.editor?.withBusy(true),comparison=model.comparison?.withBusy(true))
            try {block(ticket)}
            catch(e:CancellationException){throw e}
            catch(e:Exception) {if(current(ticket)) {
                val code=(e as? AdminUiFailure)?.code?:"UNAVAILABLE"
                model=if (code == "SERVICE_CHANGED") {
                    recentInvitation.clear()
                    AdminUiModel(status = AdminUiStatus(phase = AdminUiPhase.UNAVAILABLE, reason = code))
                } else if(code in setOf("REAUTHENTICATE","SESSION_EXPIRED","ACCOUNT_CHANGED"))
                    AdminUiModel(status=model.status.copy(phase=AdminUiPhase.REAUTHENTICATE,busy=false,reason=code),
                        working=true,message=adminErrorText(code))
                else if(model.status.phase==AdminUiPhase.INITIALIZING)
                    AdminUiModel(status=model.status.copy(phase=AdminUiPhase.UNAVAILABLE,busy=false),
                        working=true,message=adminErrorText(code))
                else if (code == "ACCESS_DENIED" && (model.userFilter.owner.isNotEmpty() || model.userFilter.expanded))
                    AdminUiModel(status = model.status, working = true, message = adminErrorText(code))
                else if (model.editor == null && model.userFilter.owner.isNotEmpty())
                    // The constrained read failed. Never replace it with a directory-wide read.
                    AdminUiModel(status = model.status, working = true, message = adminErrorText(code),
                        favorites = model.favorites, searchText = model.searchText, activePrefix = model.activePrefix,
                        userFilter = AdminUserFilter(owner = model.userFilter.owner))
                else model.copy(message=adminErrorText(code),editor=model.editor?.withFailure(code),comparison=model.comparison?.withFailure(code))
            }}
            finally {if(sequence==ticket){model=model.copy(working=false,editor=model.editor?.withBusy(false),comparison=model.comparison?.withBusy(false));operation=null}}
        }
    }
    suspend fun status(ticket:Long):AdminUiStatus {
        val next=bridge.status()
        if(!current(ticket))throw CancellationException()
        model=if(next.generation!=model.status.generation || next.phase!=AdminUiPhase.AUTHENTICATED) {
            clearTrial()
            AdminUiModel(status=next,working=true)
        } else model.copy(status=next)
        return next
    }
    suspend fun devicesFor(generation: Long, owner: String, after: String, prefix: String): AdminDevicesPage =
        if (owner.isEmpty()) bridge.devices(generation, after, prefix)
        else bridge.devicesForOwner(generation, owner, after, prefix)

    suspend fun loadPage(ticket:Long,generation:Long,after:String,prefix:String) {
        val owner = model.userFilter.owner
        model = if (owner.isEmpty()) model.copy(publication = null, publicationDelta = null, historyError = "") else model.copy(
            publication = null, publicationDelta = null, historyError = "", page = null, selected = "", configuration = null, runtime = null,
            showConfiguration = false, showRuntime = false, favoritesOpen = false,
        )
        fun ownsPage() = current(ticket, generation) && model.status.phase == AdminUiPhase.AUTHENTICATED &&
            owner == model.userFilter.owner
        val page = try {
            devicesFor(generation, owner, after, prefix)
        } catch (failure: AdminUiFailure) {
            // Access to the list was withdrawn. A transport failure or a
            // rejected individual report is not evidence about the directory.
            if (failure.code == "ACCESS_DENIED" && ownsPage()) {
                recentInvitation.clear()
                model = AdminUiModel(status = model.status, working = true)
            }
            throw failure
        }
        if (!ownsPage()) return
        val complete = owner.isEmpty() && prefix.isEmpty() && after.isEmpty() && page.next.isEmpty()
        if (complete && page.devices.isEmpty()) {
            // Other scopes may still exist. Retire only inventory state, and
            // keep the current session available for its permitted actions.
            model = AdminUiModel(status = model.status, working = true, page = page)
            return
        }
        val remaining = if (complete) model.favorites.filter { id -> page.devices.any { it.id == id } }
            else model.favorites
        model = model.copy(page = page.expireReports(readClock()), after = after, activePrefix = prefix,
            selected = "", configuration = null, runtime = null, showConfiguration = false, showRuntime = false,
            publication = null, publicationDelta = null, historyError = "", favorites = remaining,
            favoritesOpen = model.favoritesOpen && remaining.isNotEmpty())
    }
    suspend fun refresh(ticket:Long,load:Boolean=true) {
        val originalScope = model.userFilter.owner
        val originalGeneration = model.status.generation
        val started=SystemClock.elapsedRealtime()
        var next=status(ticket)
        while(next.busy || next.phase in setOf(AdminUiPhase.INITIALIZING,AdminUiPhase.STARTING)) {
            if(SystemClock.elapsedRealtime()-started !in 0..59_999)throw AdminUiFailure("UNAVAILABLE")
            delay(1000)
            next=status(ticket)
        }
        // A refresh of a filtered list can encounter a newly authenticated session.
        // Leave that session empty until it explicitly opens its own inventory.
        if (originalScope.isNotEmpty() &&
            (next.generation != originalGeneration || originalScope != model.userFilter.owner)) return
        if(load && next.phase==AdminUiPhase.AUTHENTICATED)loadPage(ticket,next.generation,"",model.activePrefix)
    }
    DisposableEffect(lifecycle, bridge) {
        // A browser can leave this activity STARTED. Only resume the idle login
        // we paused with. A full stop already schedules a fresh foreground read.
        var pausedBrowser: AdminUiStatus? = null
        var pausedSequence = 0L
        fun retireVisibleSession() {
            clearTrial()
            pausedBrowser = null
            discardReview(model.access?.view, model.status.generation)
            visible = false
            invitationVisit = null
            sequence++
            operation?.cancel()
            operation = null
            model = AdminUiModel(status = model.status)
        }

        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_START -> if (!visible) {
                    foregroundSession++
                    visible = true
                    // Reopen the inventory even when STOP and START occur between frames.
                    execute { ticket -> refresh(ticket) }
                }
                Lifecycle.Event.ON_PAUSE -> {
                    expireTrial()
                    pausedBrowser = model.status.takeIf {
                        visible && it.phase == AdminUiPhase.BROWSER && !it.busy &&
                            !model.working && operation?.isActive != true
                    }
                    pausedSequence = sequence
                }
                Lifecycle.Event.ON_RESUME -> if (visible) {
                    resumedVisit++
                    expireReceipts()
                    val pending = pausedBrowser
                    pausedBrowser = null
                    if (pending != null && pending === model.status && pausedSequence == sequence) {
                        execute { ticket ->
                            refresh(ticket, load = false)
                            if (current(ticket, pending.generation) && model.status.phase == AdminUiPhase.AUTHENTICATED)
                                loadPage(ticket, pending.generation, "", "")
                        }
                    }
                }
                Lifecycle.Event.ON_STOP, Lifecycle.Event.ON_DESTROY -> if (visible) retireVisibleSession()
                else -> Unit
            }
        }
        lifecycle.addObserver(observer)
        onDispose {
            lifecycle.removeObserver(observer)
            retireVisibleSession()
        }
    }
    fun editCommand(kind:io.syn443.android.vpn.AdminEditorCoordinator.Kind,pages:List<String> = emptyList(),
        review:String="",deadline:Long=0,comparisonBinding:String="",operationBinding:String="",initialDraft:AdminInitialDraft?=null) {
        val captured=model.editor?:return
        val visit = resumedVisit
        if (trialVisit?.inFlight == true || trialVisit?.status == AdminTrialStatus.SUBMITTED) return
        if (kind == io.syn443.android.vpn.AdminEditorCoordinator.Kind.PUBLISH &&
            trialVisit?.status == AdminTrialStatus.REJECTED) return
        if (kind == io.syn443.android.vpn.AdminEditorCoordinator.Kind.PUBLISH && captured.canCheckLocalTrial &&
            (captured.reviewBinding != review || captured.reviewDeadlineElapsed != deadline ||
                readClock() !in 0L until deadline || !lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED) ||
                trialVisit?.current(model, foregroundSession, resumedVisit, readClock()) == false)) return
        if (initialDraft != null && (captured.busy || !captured.unassigned || captured.localRevision != 0L ||
                captured.initialDrafts.none { it === initialDraft })) return
        val generation=model.status.generation
        execute {ticket->
            val command=io.syn443.android.vpn.AdminEditorCoordinator.Command(kind,captured.device,captured.documentBinding,
                captured.localRevision,pages,review,deadline,comparisonBinding,operationBinding,initialDraft)
            val next=bridge.editor(generation,command)
            if(current(ticket,generation) && model.editor?.device==captured.device &&
                model.editor?.documentBinding==captured.documentBinding) {
                clearTrial()
                val reply = if (visit == resumedVisit && lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED))
                    next else next.withoutTrialReview()
                model=model.withEditorReply(captured.device,reply,close=kind==io.syn443.android.vpn.AdminEditorCoordinator.Kind.CLOSE)
            }
        }
    }
    fun samePromotionSource(ticket: Long, generation: Long, source: AdminEditorModel) =
        current(ticket, generation) && model.editor?.let {
            it.device == source.device && it.documentBinding == source.documentBinding && it.localRevision == source.localRevision
        } == true
    fun preparePromotion(kind: AdminPromotionTargetKind, target: String) {
        val source = model.editor?.takeIf { it.canPreparePromotion } ?: return
        val generation = model.status.generation
        execute { ticket ->
            val command = io.syn443.android.vpn.AdminEditorCoordinator.PromotionCommand(
                source.device, source.documentBinding, source.localRevision, kind, target)
            model = model.copy(promotion = null,promotionError="",promotionDraftStatus=null,promotionSealBinding="")
            try {
                val preview = bridge.promotion(generation, command)
                if (samePromotionSource(ticket, generation, source)) {
                    if (preview is AdminPromotionView.Prepared && (preview.kind != kind || preview.target != target))
                        throw AdminUiFailure("INVALID_REPLY")
                    model = model.copy(promotion = preview)
                }
            } catch (error: CancellationException) {
                throw error
            } catch (error: Exception) {
                val code = (error as? AdminUiFailure)?.code ?: "INVALID_REPLY"
                if (endsAdminVisit(code)) throw error
                if (samePromotionSource(ticket, generation, source))
                    model = model.copy(promotionError = adminEditorErrorText(code))
            }
        }
    }
    fun promotionDraft(binding:String="",deadline:Long=0,seal:String="") {
        val source=model.editor ?: return
        val save=binding.isNotEmpty()
        if(seal.isNotEmpty() && (save || model.promotionSealBinding!=seal ||
                model.promotionDraftStatus!=AdminPromotionDraftStatus.UNKNOWN || !editorDigest(seal)))return
        val review=model.promotion as? AdminPromotionView.Prepared
        if(save && (!source.canPreparePromotion || review==null || review.saveBinding!=binding || review.expiresElapsedMs!=deadline ||
                SystemClock.elapsedRealtime() !in 0 until deadline))return
        val generation=model.status.generation
        execute {ticket->
            model=model.copy(promotionError="")
            try {
                val command=io.syn443.android.vpn.AdminEditorCoordinator.PromotionDraftCommand(
                    source.device,source.documentBinding,source.localRevision,binding,deadline,seal)
                val result=bridge.promotionDraft(generation,command)
                if(samePromotionSource(ticket,generation,source))model=model.copy(promotionDraftStatus=result.status,
                    promotionSealBinding=if(!save && seal.isEmpty())result.sealBinding else "",
                    promotion=if(result.status==AdminPromotionDraftStatus.NO_EFFECT) null else model.promotion)
            } catch(error:CancellationException) {
                throw error
            } catch(error:Exception) {
                val code=(error as? AdminUiFailure)?.code ?: "INVALID_REPLY"
                if (endsAdminVisit(code)) throw error
                if(samePromotionSource(ticket,generation,source))model=model.copy(promotionError=adminEditorErrorText(code),promotionSealBinding="",
                    promotionDraftStatus=if(save)AdminPromotionDraftStatus.UNKNOWN else model.promotionDraftStatus)
            }
        }
    }
    fun comparisonCommand(kind:io.syn443.android.vpn.AdminEditorCoordinator.ComparisonKind,
        section:AdminComparisonSection=AdminComparisonSection.CONFLICTS,offset:Int=0,row:String="",
        side:AdminComparisonSide=AdminComparisonSide.BASE,page:Int=0,choice:String="",binding:String?=null) {
        val captured=model.editor?:return
        val generation=model.status.generation
        if (trialVisit?.inFlight == true || trialVisit?.status == AdminTrialStatus.SUBMITTED) return
        if (trialVisit != null) expireTrial()
        val expected=binding ?:model.comparison?.binding ?:captured.comparisonBinding
        execute {ticket->
            val command=io.syn443.android.vpn.AdminEditorCoordinator.ComparisonCommand(kind,captured.device,captured.documentBinding,
                captured.localRevision,if(kind==io.syn443.android.vpn.AdminEditorCoordinator.ComparisonKind.LOAD)"" else expected,
                section,offset,row,side,page,choice)
            val next=bridge.comparison(generation,command)
            if(current(ticket,generation) && model.editor?.documentBinding==captured.documentBinding)model=model.copy(comparison=next)
        }
    }
    // A shortcut must survive neither a different administrative login nor a
    // foreground restart, even if an old composable callback is still queued.
    val favoriteOwner = model.status.generation
    val favoriteVisit = foregroundSession
    fun inventoryActionAllowed() = visible && invitationVisit == null && favoriteVisit == foregroundSession &&
        favoriteOwner == model.status.generation && model.status.phase == AdminUiPhase.AUTHENTICATED &&
        !model.status.busy && !model.working && model.editor == null && model.access == null && model.blockNotice == null

    suspend fun loadFavorite(ticket: Long, device: String) {
        suspend fun currentOwner(): Boolean {
            val observed = status(ticket)
            return current(ticket, favoriteOwner) && observed.phase == AdminUiPhase.AUTHENTICATED &&
                favoriteVisit == foregroundSession && device in model.favorites
        }

        // Retire the previous card before any I/O. Never present a cached
        // configuration, runtime or editor action while verifying a shortcut.
        model = AdminUiModel(status = model.status, working = true, favorites = model.favorites)
        try {
            val page = bridge.devices(favoriteOwner, after = "", prefix = device)
            if (!currentOwner()) return
            // Prefix search is case-insensitive. Never select a neighbouring
            // ID or assume a missing ID is revoked on a truncated page.
            if (page.devices.singleOrNull { it.id == device } == null) {
                model = if (page.next.isEmpty()) model.withoutFavorite(device).copy(
                    message = "Устройство больше не доступно. Ссылка удалена из избранного.",
                ) else model.copy(page = page.expireReports(readClock()), activePrefix = device, searchText = device,
                    message = "Точного совпадения на этой странице нет. Проверьте следующие устройства.")
                return
            }
            val configuration = bridge.document(favoriteOwner, AdminReadAction.CONFIGURATION, device)
            if (!currentOwner()) return
            val runtime = bridge.document(favoriteOwner, AdminReadAction.RUNTIME, device)
            if (!currentOwner()) return
            model = model.copy(page = page, activePrefix = device, searchText = device,
                selected = device, configuration = configuration, runtime = runtime).expireReports(readClock())
        } catch (error: AdminUiFailure) {
            if (error.code == "ACCESS_DENIED" && current(ticket, favoriteOwner)) model = model.withoutFavorite(device)
            throw error
        }
    }

    // A callback belongs to one displayed card, including a return to the same
    // ID. A second tap before recomposition must not enqueue another read.
    val selectedDevice = model.selected
    val displayedFilter = model.userFilter
    val cardTicket = sequence
    val cardWasIdle = inventoryActionAllowed()
    fun cardActionAllowed(): Boolean {
        expireReceipts()
        return cardWasIdle && cardTicket == sequence && inventoryActionAllowed() && selectedDevice == model.selected &&
            displayedFilter.owner == model.userFilter.owner
    }

    suspend fun checkCardOwner(ticket: Long, device: String, owner: String, afterRead: Boolean = true,
                               blockSent: Boolean = false, onScreen: () -> Boolean = { true }): Boolean {
        fun ownsCard() = onScreen() && current(ticket, favoriteOwner) && favoriteVisit == foregroundSession &&
            model.status.phase == AdminUiPhase.AUTHENTICATED && model.userFilter.owner == owner &&
            (model.selected == device || (blockSent && device.isNotEmpty() && model.selected.isEmpty() &&
                model.cardFilteredOut && model.issuesOnly && model.page?.devices?.any { it.id == device } == true))
        // readResult can publish a body just before finishWorker clears busy.
        // Only poll local status after a finished read. Never retry the read.
        repeat(if (afterRead) 4 else 1) { attempt ->
            if (attempt > 0) {
                if (!ownsCard()) return false
                delay(50)
            }
            if (!ownsCard()) return false
            val observed = status(ticket)
            if (!ownsCard()) return false
            if (!observed.busy) return true
        }
        throw AdminUiFailure("BUSY")
    }

    // A failed read can arrive after a generation change just like a
    // successful one. Only the local session check may be repeated.
    suspend fun verifiedFailure(ticket: Long, cause: Exception, blockSent: Boolean = false,
                                onScreen: () -> Boolean = { true }): AdminUiFailure? {
        if (cause is CancellationException) throw cause
        if (!onScreen() || !current(ticket, favoriteOwner) || favoriteVisit != foregroundSession) return null
        val error = cause as? AdminUiFailure ?: AdminUiFailure("UNAVAILABLE")
        if (endsAdminVisit(error.code)) throw error
        return try {
            if (checkCardOwner(ticket, selectedDevice, displayedFilter.owner, blockSent = blockSent,
                    onScreen = onScreen)) error else null
        } catch (cancel: CancellationException) {
            throw cancel
        } catch (statusFailure: Exception) {
            val code = (statusFailure as? AdminUiFailure)?.code ?: "UNAVAILABLE"
            if (endsAdminVisit(code)) throw statusFailure
            if (onScreen() && current(ticket, favoriteOwner)) {
                model = AdminUiModel(status = AdminUiStatus(phase = AdminUiPhase.UNAVAILABLE),
                    working = true, message = adminErrorText(code))
            }
            null
        }
    }

    fun openCard(device: String, refreshRow: Boolean) {
        if (!cardActionAllowed() || !AdminWire.id.matches(device)) return
        val page = model.page ?: return
        val row = page.devices.singleOrNull { it.id == device } ?: return
        val owner = displayedFilter.owner
        if (refreshRow && selectedDevice != device) return
        if (!refreshRow && model.issuesOnly && !row.hasPolicyIssue) return
        focusManager.clearFocus()
        execute { ticket ->
            // Discard both documents and any publication before the first
            // suspension. The rest of the page, its cursor and its search stay put.
            model = model.copy(page = page.withRow(row.withoutReport()).expireReports(readClock()), selected = device,
                configuration = null, runtime = null, showConfiguration = false, showRuntime = false, publication = null, publicationDelta = null, historyError = "")
            suspend fun stillOwned(afterRead: Boolean = true) = checkCardOwner(ticket, device, owner, afterRead)
            try {
                val verified = if (owner.isNotEmpty() || refreshRow || row.needsRefresh || selectedDevice == device) {
                    if (!stillOwned(afterRead = false)) return@execute
                    val result = devicesFor(favoriteOwner, owner, after = "", prefix = device)
                    if (!stillOwned()) return@execute
                    result.requireExact(device)
                } else row
                val updatedPage = page.withRow(verified)
                fun filteredOut(): Boolean {
                    if (!model.issuesOnly || verified.expire(readClock()).hasPolicyIssue) return false
                    model = model.copy(page = updatedPage.expireReports(readClock()), selected = "", cardFilteredOut = true)
                    return true
                }
                // A slow read can outlive both this row and unrelated rows on the
                // captured page. Re-age the full snapshot before publishing it.
                if (filteredOut()) return@execute
                val configuration = bridge.document(favoriteOwner, AdminReadAction.CONFIGURATION, device)
                if (!stillOwned()) return@execute
                if (owner.isNotEmpty() && configuration.owner != owner) throw AdminUiFailure("INVALID_REPLY")
                if (filteredOut()) return@execute
                val runtime = bridge.document(favoriteOwner, AdminReadAction.RUNTIME, device)
                if (!stillOwned()) return@execute
                model = model.copy(page = updatedPage, configuration = configuration, runtime = runtime)
                    .expireReports(readClock())
            } catch (error: AdminUiFailure) {
                if (error.code == "ACCESS_DENIED" && current(ticket, favoriteOwner)) model = model.withoutFavorite(device)
                throw error
            }
        }
    }

    // Each tap reads only the displayed device. A result cannot inherit a
    // different request that replaced the window between the two actions.
    val displayedDiagnostic = model.diagnostics
    fun loadDiagnostics(windowId: String) {
        if (!cardActionAllowed() || !AdminWire.id.matches(selectedDevice) || model.runtime == null) return
        val owner = model.configuration?.owner ?: return
        val filter = displayedFilter.owner
        if (filter.isNotEmpty() && owner != filter) return
        val expected = if (windowId.isEmpty()) null else {
            displayedDiagnostic?.takeIf {
                it === model.diagnostics && it.device == selectedDevice && editorDigest(windowId) &&
                    it.windowId == windowId && it.state in setOf("requested", "expired")
            } ?: return
        }
        focusManager.clearFocus()
        execute { ticket ->
            fun stillOpen(): Boolean {
                expireReceipts()
                return current(ticket, favoriteOwner) && favoriteVisit == foregroundSession &&
                    model.status.phase == AdminUiPhase.AUTHENTICATED && model.selected == selectedDevice &&
                    model.configuration?.owner == owner && model.runtime != null &&
                    model.userFilter.owner == filter && model.editor == null
            }
            try {
                if (!stillOpen() || !checkCardOwner(ticket, selectedDevice, filter, afterRead = false) || !stillOpen())
                    return@execute
                val view = bridge.diagnostics(favoriteOwner, selectedDevice, windowId)
                if (!stillOpen() || !checkCardOwner(ticket, selectedDevice, filter) || !stillOpen()) return@execute
                if (view.device != selectedDevice) throw AdminUiFailure("INVALID_REPLY")
                if (expected == null) {
                    if (view.outcome != "window") throw AdminUiFailure("INVALID_REPLY")
                } else if (view.windowId != expected.windowId || view.requestedAtMs != expected.requestedAtMs ||
                    view.expiresAtMs != expected.expiresAtMs || view.state !in setOf("requested", "expired") ||
                    view.outcome !in setOf("available", "unavailable", "retired")) {
                    throw AdminUiFailure("CONFLICT")
                }
                model = model.copy(diagnostics = view.aged(readClock()))
            } catch (cause: Exception) {
                val error = verifiedFailure(ticket, cause) ?: return@execute
                if (!stillOpen()) return@execute
                // Diagnostics have a separate permission. A failure is never a
                // request to rediscover the device outside the selected scope.
                if (error.code == "ACCESS_DENIED") {
                    model = AdminUiModel(status = model.status, working = true, message = adminErrorText(error.code))
                } else {
                    val message = if (error.code == "CONFLICT")
                        "Запрос диагностики изменился или больше недоступен. Проверьте его заново."
                    else adminErrorText(error.code)
                    model = model.copy(diagnosticError = message)
                }
            }
        }
    }

    val displayedReference = model.historyTarget()
    val displayedPublication = model.configuration?.publicationRef
    val displayedOwner = model.configuration?.owner
    fun readPublication(compare: Boolean) {
        val reference = (if (compare) displayedReference else displayedPublication) ?: return
        val owner = displayedOwner ?: return
        val filter = displayedFilter.owner
        fun sameReference() = reference.device == selectedDevice && model.configuration?.owner == owner &&
            (filter.isEmpty() || filter == owner) &&
            (if (compare) model.historyTarget() else model.configuration?.publicationRef) == reference
        if (!cardActionAllowed() || !sameReference()) return
        focusManager.clearFocus()
        execute { ticket ->
            if (!compare) model = model.copy(publication = null)
            suspend fun verified(afterRead: Boolean = true): Boolean {
                expireReceipts()
                return sameReference() && checkCardOwner(ticket, reference.device, filter, afterRead) && sameReference()
            }
            suspend fun inScope(): Boolean {
                if (filter.isEmpty()) return true
                // A history receipt does not establish membership in a filtered directory.
                val page = devicesFor(favoriteOwner, filter, after = "", prefix = reference.device)
                if (!verified()) return false
                page.requireExact(reference.device)
                return true
            }
            try {
                if (!verified(afterRead = false) || !inScope()) return@execute
                if (!compare) {
                    val facts = bridge.publication(favoriteOwner, reference)
                    if (!verified()) return@execute
                    if (facts.reference != reference) throw AdminUiFailure("INVALID_REPLY")
                    if (!inScope()) return@execute
                    model = model.copy(publication = facts)
                    return@execute
                }
                val delta = bridge.publicationDelta(favoriteOwner, reference)
                if (!verified()) return@execute
                if (!delta.belongsTo(reference, owner)) throw AdminUiFailure("INVALID_REPLY")
                if (!inScope()) return@execute
                model = model.copy(publicationDelta = delta)
            } catch (cause: Exception) {
                val error = verifiedFailure(ticket, cause) ?: return@execute
                if (!sameReference()) return@execute
                if (!compare) throw error
                if (error.code == "ACCESS_DENIED") {
                    model = AdminUiModel(status = model.status, working = true, userFilter = AdminUserFilter(owner = filter),
                        message = "История недоступна. Проверьте права на обе публикации и их источники.")
                } else {
                    val message = when (error.code) {
                        "CONFLICT", "CONFIGURATION_CONFLICT", "STALE" ->
                            "Публикация изменилась. Обновите карточку устройства."
                        "INVALID_REPLY" -> "Не удалось сверить версии. Обновите карточку устройства."
                        else -> adminErrorText(error.code)
                    }
                    model = model.copy(historyError = message)
                }
            }
        }
    }

    val displayedAccess = model.access
    val displayedQuery = model.searchText
    fun loadAccess(id: String, fromCard: Boolean) {
        if (!cardActionAllowed() || !model.hasAccessTarget(id, fromCard) || model.access != null) return
        if (!fromCard && displayedQuery != id) return
        val owner = displayedFilter.owner
        focusManager.clearFocus()
        execute { ticket ->
            fun stillOpen(): Boolean {
                expireReceipts()
                return current(ticket, favoriteOwner) && favoriteVisit == foregroundSession &&
                    model.userFilter.owner == owner && selectedDevice == model.selected && model.hasAccessTarget(id, fromCard)
            }
            suspend fun verified(afterRead: Boolean = true): Boolean =
                stillOpen() && checkCardOwner(ticket, selectedDevice, owner, afterRead) && stillOpen()
            suspend fun verifyScope(): Boolean {
                if (owner.isEmpty()) return true
                // The exact-ID receipt cannot itself establish the selected user.
                val page = devicesFor(favoriteOwner, owner, after = "", prefix = id)
                if (!verified()) return false
                page.requireExact(id)
                return true
            }
            try {
                if (!verified(afterRead = false) || !verifyScope()) return@execute
                val result = bridge.revocationStatus(favoriteOwner, id)
                try {
                    if (!verified()) return@execute
                    if (result.device != id) throw AdminUiFailure("INVALID_REPLY")
                    if (!verifyScope()) return@execute
                    val view = if (fromCard && reviewIsFresh(result, readClock())) result else result.readOnly()
                    model = model.withAccessReceipt(view)
                } finally {
                    if (model.access?.view !== result) discardReview(result, favoriteOwner)
                }
            } catch (cause: Exception) {
                val error = verifiedFailure(ticket, cause) ?: return@execute
                if (!stillOpen()) return@execute
                val failure = AdminAccessNotice(error = error.code)
                model = if (error.code == "ACCESS_DENIED" || owner.isNotEmpty())
                    AdminUiModel(status = model.status, working = true, userFilter = AdminUserFilter(owner = owner), access = failure)
                else model.copy(access = failure)
            }
        }
    }

    val displayedBlock = model.blockNotice
    fun blockDialogCurrent() = current(cardTicket, favoriteOwner) && favoriteVisit == foregroundSession &&
        model.status.phase == AdminUiPhase.AUTHENTICATED && !model.status.busy && !model.working &&
        model.selected == selectedDevice && model.userFilter.owner == displayedFilter.owner &&
        model.editor == null && operation?.isActive != true

    fun blockDevice(confirmation: String) {
        expireReceipts()
        val review = displayedAccess?.view ?: return
        val id = review.device
        if (!blockDialogCurrent() || displayedAccess !== model.access || model.blockNotice != null ||
            !model.hasAccessTarget(id, fromCard = true) || review.controlAccess != "active" ||
            review.reviewHandle.isEmpty() || confirmation != id) return
        val owner = displayedFilter.owner
        val cardOwner = model.configuration?.owner.orEmpty()
        focusManager.clearFocus()
        execute { ticket ->
            suspend fun ready(afterRead: Boolean): Boolean {
                if (!checkCardOwner(ticket, id, owner, afterRead)) return false
                expireReceipts()
                if (!model.hasAccessTarget(id, fromCard = true) || model.configuration?.owner != cardOwner) return false
                if (!reviewIsFresh(review, readClock())) throw AdminUiFailure("REVIEW_EXPIRED")
                return true
            }
            var sent = false
            try {
                if (!ready(afterRead = false)) return@execute
                // A prefix can match many IDs. Revalidate the exact entry under
                // the same owner without using a wider fallback on denial.
                val page = devicesFor(favoriteOwner, owner.ifEmpty { cardOwner }, after = "", prefix = id)
                if (!ready(afterRead = true)) return@execute
                page.requireExact(id)
                // An expiring report can remove this card from the issue filter
                // while the command is in flight. Its row still owns the outcome.
                sent = true
                val recordedAtMs = bridge.applyRevocation(favoriteOwner, id, review.reviewHandle, confirmation)
                // Successful revocation removes the row. Only the local session
                // can be checked here without discarding the write receipt.
                if (!checkCardOwner(ticket, id, owner, blockSent = true)) return@execute
                if (recordedAtMs !in 1..9_007_199_254_740_991L) throw AdminUiFailure("INVALID_REPLY")
                model = model.retireRegistration(id).copy(blockNotice = AdminBlockNotice(id, recordedAtMs))
            } catch (cause: Exception) {
                val error = verifiedFailure(ticket, cause, blockSent = sent) ?: return@execute
                // An absent receipt does not establish that the write failed.
                // Keep no editable documents or automatic retry in this state.
                val reason = when (error.code) {
                    "ACCESS_DENIED", "CONFLICT", "REVIEW_EXPIRED", "INVALID_REPLY" -> error.code
                    else -> "UNAVAILABLE"
                }
                model = AdminUiModel(status = model.status, working = true,
                    userFilter = AdminUserFilter(owner = owner),
                    favorites = if (reason == "ACCESS_DENIED") emptyList() else model.favorites,
                    blockNotice = AdminBlockNotice(id, error = reason))
            } finally {
                discardReview(review, favoriteOwner)
            }
        }
    }

    fun verifyBlock() {
        val fixed = displayedBlock ?: return
        if (!blockDialogCurrent() || fixed !== model.blockNotice || model.access != null ||
            selectedDevice.isNotEmpty()) return
        val owner = displayedFilter.owner
        execute { ticket ->
            val id = fixed.device
            try {
                if (!checkCardOwner(ticket, "", owner, afterRead = false)) return@execute
                // This explicit action checks one registration, even after it
                // left the inventory. It cannot reopen the card or write again.
                val view = bridge.revocationStatus(favoriteOwner, id)
                try {
                    if (!checkCardOwner(ticket, "", owner)) return@execute
                    if (view.device != id) throw AdminUiFailure("INVALID_REPLY")
                    if (owner.isNotEmpty() && view.controlAccess == "active") {
                        val page = devicesFor(favoriteOwner, owner, after = "", prefix = id)
                        if (!checkCardOwner(ticket, "", owner)) return@execute
                        page.requireExact(id)
                    }
                    model = model.withAccessReceipt(view.readOnly())
                } finally {
                    discardReview(view, favoriteOwner)
                }
            } catch (cause: Exception) {
                val error = verifiedFailure(ticket, cause) ?: return@execute
                model = AdminUiModel(status = model.status, working = true, userFilter = AdminUserFilter(owner = owner),
                    access = AdminAccessNotice(error = error.code))
            }
        }
    }

    // A translucent screen can pause us without stopping this session.
    val browserVisit = resumedVisit
    fun browserForeground() = browserVisit > 0L && browserVisit == resumedVisit &&
        lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)

    fun startTrial(editor: AdminEditorModel) {
        val now = readClock()
        if (!trialWindow.hasWindowFocus() || !trialWindow.isAttachedToWindow || bridge.servicePortal ||
            !browserForeground() || !visible || foregroundSession != favoriteVisit || invitationVisit != null ||
            model.status.generation != favoriteOwner || model.status.phase != AdminUiPhase.AUTHENTICATED ||
            model.status.busy || model.working || operation?.isActive == true || trialVisit != null ||
            model.editor !== editor || model.comparison != null || model.selected != editor.device ||
            !editor.canCheckLocalTrial || editor.busy || editor.readOnly || now !in 0L until editor.reviewDeadlineElapsed) return
        execute { ticket ->
            val visit = AdminTrialVisit(favoriteOwner, favoriteVisit, browserVisit, now, editor)
            fun live() = current(ticket, favoriteOwner) && browserForeground() && model.comparison == null &&
                trialWindow.isAttachedToWindow && trialWindow.hasWindowFocus() &&
                visit.current(model, foregroundSession, resumedVisit, readClock()) && visit.owner.active
            suspend fun sameSession(): Boolean {
                if (!live()) return false
                val observed = bridge.status()
                if (!live()) return false
                if (observed.generation != favoriteOwner || observed.phase != AdminUiPhase.AUTHENTICATED)
                    throw AdminUiFailure("ACCOUNT_CHANGED")
                return true
            }
            try {
                if (!live() || trialVisit != null) return@execute
                trialVisit = visit
                if (!sameSession()) return@execute
                val reply = bridge.reviewLocalTrial(favoriteOwner, editor, visit.owner)
                if (trialVisit === visit && sameSession()) visit.complete(reply, readClock())
            } finally {
                if (trialVisit !== visit || visit.offer == null) visit.owner.close()
                if (trialVisit === visit && visit.status == AdminTrialStatus.CHECKING) {
                    trialVisit = null
                    if (current(ticket, favoriteOwner) && visit.sameReview(model.editor))
                        model = model.copy(editor = model.editor?.withoutTrialReview())
                }
            }
        }
    }

    fun confirmTrial(
        editor: AdminEditorModel, visit: AdminTrialVisit, reply: io.syn443.android.vpn.AdminTrialReply,
    ) {
        fun live() = !bridge.servicePortal && visible && browserForeground() && trialVisit === visit &&
            invitationVisit == null && model.comparison == null && visit.owner.active &&
            visit.current(model, foregroundSession, resumedVisit, readClock())
        if (!live() || model.editor !== editor || editor.busy || editor.readOnly ||
            model.status.busy || model.working || operation?.isActive == true || !visit.claim(reply, readClock())) return
        val generation = model.status.generation
        execute { ticket ->
            var queued = false
            try {
                if (!live() || !current(ticket, generation)) return@execute
                val observed = bridge.status()
                if (!live() || !current(ticket, generation)) return@execute
                if (observed.generation != generation || observed.phase != AdminUiPhase.AUTHENTICATED)
                    throw AdminUiFailure("ACCOUNT_CHANGED")
                if (observed.busy || readClock() >= reply.untilElapsedMs) return@execute
                val accepted = bridge.confirmLocalTrial(generation, editor, visit.owner)
                queued = accepted && current(ticket, generation) && live() && readClock() < reply.untilElapsedMs
            } finally {
                if (trialVisit === visit) visit.submitted(queued)
                else visit.owner.close()
            }
        }
    }

    fun openInvitedDevice(owner: String, device: String) {
        val filter = displayedFilter.owner
        if (!browserForeground() || !inventoryActionAllowed() || model.selected.isNotEmpty() ||
            displayedFilter !== model.userFilter || (filter.isNotEmpty() && owner != filter)) return
        execute { ticket ->
            // The old scope remains in force until the whole new card is verified.
            // No pending account, page or device is exposed to inventory actions.
            model = AdminUiModel(status = model.status, working = true, favorites = model.favorites,
                userFilter = AdminUserFilter(owner = filter))
            fun onScreen() = browserForeground() && invitationVisit == null && model.editor == null
            try {
                bridge.readInvitedDevice(favoriteOwner, owner, device, verified = {
                    // The preceding invite.get may still be releasing the controller.
                    checkCardOwner(ticket, "", filter, onScreen = ::onScreen)
                }) { page, configuration, runtime ->
                    model = model.copy(userFilter = AdminUserFilter(owner = owner), page = page,
                        activePrefix = device, searchText = device, selected = device,
                        configuration = configuration, runtime = runtime).expireReports(readClock())
                }
            } catch (cause: Exception) {
                val failure = verifiedFailure(ticket, cause, onScreen = ::onScreen) ?: return@execute
                if (failure.code == "ACCESS_DENIED") {
                    recentInvitation.clear()
                    model = model.copy(favorites = emptyList())
                }
                throw failure
            }
        }
    }

    val actions=AdminUiActions(
        invitations = {
            if (cardActionAllowed() && selectedDevice.isEmpty() && displayedFilter === model.userFilter &&
                operation?.isActive != true) {
                focusManager.clearFocus()
                sequence++
                invitationVisit = Any()
            }
        },
        blockAccess = ::blockDevice,
        verifyBlock = ::verifyBlock,
        clearBlock = {
            if (displayedBlock != null && displayedBlock === model.blockNotice && blockDialogCurrent())
                model = model.copy(blockNotice = null)
        },
        checkAccess = ::loadAccess,
        clearAccess = {
            if (displayedAccess != null && displayedAccess === model.access && current(cardTicket, favoriteOwner) &&
                favoriteVisit == foregroundSession && !model.working) {
                discardReview(displayedAccess.view, favoriteOwner)
                model = model.copy(access = null)
            }
        },
        loadDiagnostics = ::loadDiagnostics,
        users = AdminUserActions(
            expand = { expanded ->
                if (cardActionAllowed() && displayedFilter === model.userFilter && expanded != displayedFilter.expanded) {
                    focusManager.clearFocus()
                    model = model.copy(userFilter = AdminUserFilter(expanded = expanded, owner = displayedFilter.owner),
                        favoritesOpen = false, message = "")
                }
            },
            input = { text ->
                val live = model.userFilter
                if (cardActionAllowed() && live.expanded && displayedFilter.expanded && text != live.input) {
                    // Preserve one extra character so an overlong paste cannot query a truncated ID.
                    model = model.copy(userFilter = live.copy(input = text.take(44), page = null, after = ""), message = "")
                }
            },
            lookup = { after ->
                if (cardActionAllowed() && displayedFilter === model.userFilter && displayedFilter.expanded &&
                    (after.isEmpty() || after == displayedFilter.page?.next) &&
                    AdminReadAction.USERS.accepts(after, displayedFilter.input)) {
                    focusManager.clearFocus()
                    val query = displayedFilter.copy(page = null, after = after)
                    execute { ticket ->
                        model = model.copy(userFilter = query, favoritesOpen = false)
                        val users = bridge.users(favoriteOwner, after, query.input)
                        if (current(ticket, favoriteOwner) && favoriteVisit == foregroundSession &&
                            model.status.phase == AdminUiPhase.AUTHENTICATED && model.userFilter == query) {
                            model = model.copy(userFilter = query.copy(page = users))
                        }
                    }
                }
            },
            select = { owner ->
                val admitted = if (owner.isEmpty()) displayedFilter.owner.isNotEmpty()
                    else displayedFilter.expanded && displayedFilter.page?.owners?.singleOrNull { it == owner } != null &&
                        AdminReadAction.OWNER_DEVICES.accepts("", owner = owner)
                if (admitted && cardActionAllowed() && displayedFilter === model.userFilter) {
                    focusManager.clearFocus()
                    execute { ticket ->
                        model = AdminUiModel(status = model.status, working = true, favorites = model.favorites,
                            userFilter = AdminUserFilter(owner = owner))
                        loadPage(ticket, favoriteOwner, "", "")
                    }
                }
            },
        ),
        refreshCard = { openCard(selectedDevice, refreshRow = true) },
        closeSelection = {
            if (cardActionAllowed()) model = model.copy(
                selected = "", configuration = null, runtime = null, publication = null, publicationDelta = null, historyError = "", message = "",
                diagnostics = null, diagnosticError = "", showConfiguration = false, showRuntime = false,
            )
        },
        markFavorite = { device, checked ->
            if (cardActionAllowed() && (!checked || model.page?.devices?.any { it.id == device && !it.needsRefresh } == true)) {
                model = model.markFavorite(device, checked)
            }
        },
        expandFavorites = {
            if (cardActionAllowed() && model.userFilter.owner.isEmpty() && model.favorites.isNotEmpty()) {
                focusManager.clearFocus()
                model = model.copy(favoritesOpen = !model.favoritesOpen)
            }
        },
        openFavorite = { device ->
            if (cardActionAllowed() && model.userFilter.owner.isEmpty() && model.favoritesOpen && device in model.favorites) {
                focusManager.clearFocus()
                execute { ticket -> loadFavorite(ticket, device) }
            }
        },
        login={execute {ticket->
            val observed=status(ticket)
            if(!bridge.login(observed.generation))throw AdminUiFailure("BUSY")
            refresh(ticket)
        }},
        browser={val generation=model.status.generation;if(browserForeground())execute {ticket->
            val launch=bridge.browser(generation) // one fresh, one-use handoff per explicit tap.
            if(!browserForeground())return@execute
            val observed=status(ticket)
            if(!browserForeground())return@execute
            if(current(ticket,generation) && observed.phase==AdminUiPhase.BROWSER && !observed.busy) {
                if(!launch.fresh(SystemClock.elapsedRealtime()))throw AdminUiFailure("UNAVAILABLE")
                try {AdminLoginBrowser.open(context,launch,toolbar,navigation)}
                catch(_:Exception){throw AdminUiFailure("BROWSER_UNAVAILABLE")}
            } else throw AdminUiFailure("REAUTHENTICATE")
        }},
        logout={val generation=model.status.generation;execute(cancelExisting=true) {ticket->
            recentInvitation.clear()
            model = AdminUiModel(status = model.status, working = true)
            if(!bridge.logout(generation))throw AdminUiFailure("BUSY")
            refresh(ticket,load=false)
        }},
        refresh = {
            if (visible && favoriteVisit == foregroundSession && cardTicket == sequence &&
                favoriteOwner == model.status.generation && model.editor == null) execute { refresh(it) }
        },
        page = { after ->
            if (cardActionAllowed() && (after.isEmpty() || after == model.page?.next)) {
                val prefix = model.activePrefix
                execute { ticket -> loadPage(ticket, favoriteOwner, after, prefix) }
            }
        },
        filterIssues={enabled->
            expireReceipts()
            if (cardActionAllowed()) {
                val selectedIssue=model.page?.devices?.any {it.id==model.selected && it.hasPolicyIssue}==true
                model=if(enabled && model.selected.isNotEmpty() && !selectedIssue) model.copy(issuesOnly=true,selected="",configuration=null,runtime=null,
                    diagnostics=null,diagnosticError="",
                    showConfiguration=false,showRuntime=false,publication = null, publicationDelta = null, historyError = "")
                else model.copy(issuesOnly=enabled, cardFilteredOut=false)
            }
        },
        typePrefix={text->if(cardActionAllowed())model=model.copy(searchText=text.take(65))},
        search={prefix->
            if(cardActionAllowed() && (prefix.isEmpty() || (prefix == model.searchText && AdminWire.id.matches(prefix)))) {
                focusManager.clearFocus()
                val generation=model.status.generation
                execute {ticket->
                    model=model.copy(searchText=prefix,activePrefix=prefix,after="",page=null,selected="",issuesOnly=false,
                        configuration=null,runtime=null,showConfiguration=false,showRuntime=false,publication = null, publicationDelta = null, historyError = "")
                    loadPage(ticket,generation,"",prefix)
                }
            }
        },
        select={device->openCard(device, refreshRow = false)},
        web={if(browserForeground())execute {ticket->
            model=model.copy(publication = null, publicationDelta = null, historyError = "")
            val url=bridge.webPanel()
            if(current(ticket) && browserForeground()) {
                try {
                    if(bridge.servicePortal) AdminPanelBrowser.openService(checkNotNull(host),url)
                    else AdminPanelBrowser.open(context,url,toolbar,navigation)
                }
                catch(_:Exception){throw AdminUiFailure("BROWSER_UNAVAILABLE")}
            }
        }},
        toggleConfiguration={if(cardActionAllowed() && model.configuration!=null)model=model.copy(showConfiguration=!model.showConfiguration)},
        toggleRuntime={if(cardActionAllowed() && model.runtime!=null)model=model.copy(showRuntime=!model.showRuntime)},
        restoreDevice = { binding ->
            if (cardActionAllowed()) {
                val reference = model.restoreReference()
                val owner = model.configuration?.owner
                if (reference != null && owner != null && reference.device == selectedDevice &&
                    AdminRestoreBinding.of(owner, reference) == binding) execute { ticket ->
                    model = model.copy(publication = null, publicationDelta = null, historyError = "")
                    val request = io.syn443.android.vpn.AdminEditorCoordinator.Command(
                        io.syn443.android.vpn.AdminEditorCoordinator.Kind.OPEN_RESTORE,
                        device = reference.device, binding = binding)
                    val result = bridge.editor(favoriteOwner, request)
                    if (current(ticket, favoriteOwner) && foregroundSession == favoriteVisit &&
                        model.status.phase == AdminUiPhase.AUTHENTICATED && model.selected == selectedDevice &&
                        model.configuration?.owner == owner && model.configuration?.publicationRef == reference) {
                        model = model.withEditorReply(selectedDevice, result)
                    }
                }
            }
        },
        edit={if(cardActionAllowed() && model.configuration!=null && model.runtime!=null)execute {ticket->
            model=model.copy(publication = null, publicationDelta = null, historyError = "")
            val next=bridge.editor(favoriteOwner,io.syn443.android.vpn.AdminEditorCoordinator.Command(
                io.syn443.android.vpn.AdminEditorCoordinator.Kind.OPEN,device=selectedDevice))
            if(current(ticket,favoriteOwner) && model.selected==selectedDevice)model=model.withEditorReply(selectedDevice,next)
        }},
        comparePublications = { readPublication(compare = true) },
        publication = { readPublication(compare = false) },
    )
    val editor=model.editor
    val comparison=model.comparison
    if (!visible) return
    if (editor == null) key(foregroundSession) {
        // A retained search field or lazy-list position belongs to the previous visit.
        AdminScreen(model, actions, advisory)
        val visit = invitationVisit
        if (visit != null) key(visit, favoriteOwner) {
            fun isCurrent() = invitationVisit === visit && visible && foregroundSession == favoriteVisit &&
                sequence == cardTicket && model.status.generation == favoriteOwner
            fun endVisit(expired: Boolean, changed: Boolean = false) {
                if (!isCurrent()) return
                invitationVisit = null
                sequence++
                if (changed) {
                    recentInvitation.clear()
                    model = AdminUiModel(status = AdminUiStatus(phase = AdminUiPhase.UNAVAILABLE, reason = "SERVICE_CHANGED"))
                } else if (expired) model = AdminUiModel(
                    status = model.status.copy(phase = AdminUiPhase.REAUTHENTICATE, busy = false, reason = "REAUTHENTICATE"),
                    message = adminErrorText("REAUTHENTICATE"),
                )
            }
            // Local controller status only. A retired or replaced login must
            // also hide a visible QR while the operator is not interacting.
            LaunchedEffect(visit) {
                while (isCurrent()) {
                    val observed = try { bridge.status() }
                        catch (cancel: CancellationException) { throw cancel }
                        catch (error: AdminUiFailure) {
                            endVisit(true, changed = error.code == "SERVICE_CHANGED")
                            break
                        }
                        catch (_: Exception) { null }
                    if (observed == null || observed.generation != favoriteOwner || observed.phase != AdminUiPhase.AUTHENTICATED) {
                        endVisit(true)
                        break
                    }
                    delay(1_000)
                }
            }
            AdminInvitationDialog(favoriteOwner, model.userFilter.owner, bridge,
                close = { endVisit(false) }, sessionLost = { endVisit(true) },
                elapsedMs = elapsedMs, recent = recentInvitation,
                openDevice = { owner, device ->
                    if (isCurrent()) {
                        endVisit(false)
                        openInvitedDevice(owner, device)
                    }
                })
        }
    }
    else if(comparison!=null)AdminComparisonScreen(comparison,AdminComparisonActions(
        page={section,offset->comparisonCommand(io.syn443.android.vpn.AdminEditorCoordinator.ComparisonKind.PAGE,section,offset)},
        detail={row,side,page->comparisonCommand(io.syn443.android.vpn.AdminEditorCoordinator.ComparisonKind.DETAIL,comparison.section,
            comparison.offset,row,side,page)},
        choose={row,choice->comparisonCommand(io.syn443.android.vpn.AdminEditorCoordinator.ComparisonKind.RESOLVE,comparison.section,
            comparison.offset,row,choice=choice)},
        apply={binding,revision->if(revision==model.editor?.localRevision)editCommand(io.syn443.android.vpn.AdminEditorCoordinator.Kind.REBASE,comparisonBinding=binding)},
        back={model=model.copy(comparison=null)},
        reload={comparisonCommand(io.syn443.android.vpn.AdminEditorCoordinator.ComparisonKind.LOAD)},web=actions.web))
    else {
        val activeTrial = trialVisit
        val reviewed = activeTrial?.offer
        val offer = if (activeTrial != null && reviewed != null &&
            activeTrial.status == AdminTrialStatus.VERIFIED && activeTrial.owner.active && !editor.busy &&
            !model.working && browserForeground() && activeTrial.current(model, foregroundSession, resumedVisit, readClock()))
            remember(editor, activeTrial, reviewed, resumedVisit) {
                AdminTrialOffer(reviewed.untilElapsedMs, reviewed.restoreUntilElapsedMs) {
                    confirmTrial(editor, activeTrial, reviewed)
                }
            } else null
        AdminEditorScreen(editor,AdminEditorActions(
        revalidate={editCommand(io.syn443.android.vpn.AdminEditorCoordinator.Kind.OPEN)},
        saveLocal={editCommand(io.syn443.android.vpn.AdminEditorCoordinator.Kind.SAVE_LOCAL,it)},
        saveDraft={editCommand(io.syn443.android.vpn.AdminEditorCoordinator.Kind.SAVE_DRAFT)},
        preview={editCommand(io.syn443.android.vpn.AdminEditorCoordinator.Kind.PREVIEW)},
        publish={binding,deadline->
            if (!editor.canCheckLocalTrial || (browserForeground() && model.editor === editor))
                editCommand(io.syn443.android.vpn.AdminEditorCoordinator.Kind.PUBLISH,review=binding,deadline=deadline)
        },
        checkLocalTrial = { startTrial(editor) },
        poll={editCommand(io.syn443.android.vpn.AdminEditorCoordinator.Kind.POLL)},
        retryExact={editCommand(io.syn443.android.vpn.AdminEditorCoordinator.Kind.RETRY_EXACT)},
        checkOutcome={editCommand(io.syn443.android.vpn.AdminEditorCoordinator.Kind.CHECK_OUTCOME,operationBinding=model.editor?.operationBinding?:"")},
        sealPending={binding->editCommand(io.syn443.android.vpn.AdminEditorCoordinator.Kind.SEAL_PENDING,operationBinding=binding)},
        comparison={comparisonCommand(io.syn443.android.vpn.AdminEditorCoordinator.ComparisonKind.LOAD)},
        rebase={comparisonCommand(io.syn443.android.vpn.AdminEditorCoordinator.ComparisonKind.LOAD)},
        viewComparison={comparisonCommand(io.syn443.android.vpn.AdminEditorCoordinator.ComparisonKind.PAGE,
            section=AdminComparisonSection.DIFF,binding=editor.comparisonBinding)},
        login={clearTrial();val generation=model.status.generation;model=model.copy(editor=null);execute {ticket->
            recentInvitation.clear()
            if(!bridge.logout(generation))throw AdminUiFailure("BUSY")
            refresh(ticket,load=false)
            val observed=status(ticket)
            if(!bridge.login(observed.generation))throw AdminUiFailure("BUSY")
            refresh(ticket)
        }},
        web=actions.web,back={clearTrial();model=model.copy(editor=null,comparison=null,promotion=null,promotionError="",promotionDraftStatus=null,promotionSealBinding="")},
        close={editCommand(io.syn443.android.vpn.AdminEditorCoordinator.Kind.CLOSE)},
        openInitial={row->editCommand(io.syn443.android.vpn.AdminEditorCoordinator.Kind.OPEN_INITIAL,initialDraft=row)},
        preparePromotion=::preparePromotion,clearPromotion={model=model.copy(promotion=null,promotionError="")},
        savePromotionDraft={binding,deadline->promotionDraft(binding,deadline)},checkPromotionDraft={promotionDraft()},
        sealPromotionDraft={seal->promotionDraft(seal=seal)}),
        elapsed = elapsedMs,
        trialStatus = when {
            bridge.servicePortal || !editor.canCheckLocalTrial -> AdminTrialStatus.HIDDEN
            trialVisit == null -> AdminTrialStatus.AVAILABLE
            browserForeground() && trialVisit?.current(model, foregroundSession, resumedVisit, readClock()) == true ->
                checkNotNull(trialVisit).status
            else -> AdminTrialStatus.HIDDEN
        },
        trialOffer = offer, trialProgress = activeTrial?.progress, endTrialVisit = {
            if (activeTrial != null && activeTrial === trialVisit)
                expireTrial(expired = activeTrial.progress?.terminal != true)
        },
        promotion=model.promotion,promotionError=model.promotionError,promotionDraftStatus=model.promotionDraftStatus,promotionSealBinding=model.promotionSealBinding)
    }
}

@Composable internal fun AdminScreen(model:AdminUiModel,actions:AdminUiActions,advisory:AdvisoryResetBridge?=null) {
    val status=model.status
    val busy=model.working || status.busy
    val authenticated=status.phase==AdminUiPhase.AUTHENTICATED
    val dispatcher = LocalOnBackPressedDispatcherOwner.current?.onBackPressedDispatcher
    val selected = authenticated && model.selected.isNotEmpty()
    val inventory = rememberLazyListState()
    // A card opened from the bottom of a long page must immediately be visible.
    // Scrolling only on navigation keeps document expansion and polling in place.
    LaunchedEffect(model.selected, model.after, model.activePrefix, model.userFilter.owner, model.userFilter.after) {
        inventory.scrollToItem(0)
    }
    if (authenticated && model.access != null) {
        key(status.generation, model.access) {
            AdminAccessDialog(model.access, !busy, actions.clearAccess, actions.blockAccess)
        }
    } else if (authenticated && model.blockNotice != null) {
        key(status.generation, model.blockNotice) {
            AdminBlockDialog(model.blockNotice, !busy, actions.verifyBlock, actions.clearBlock)
        }
    }
    BackHandler(enabled = selected && model.access == null && model.blockNotice == null) { if (!busy) actions.closeSelection() }
    LazyColumn(Modifier.fillMaxSize().safeDrawingPadding().imePadding().padding(horizontal=20.dp).testTag("admin-content"),
        state = inventory,
        verticalArrangement=Arrangement.spacedBy(12.dp),contentPadding=PaddingValues(vertical=20.dp)) {
        item {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Syn443BackButton(onClick = { dispatcher?.onBackPressed() }, enabled = !selected || !busy,
                    modifier = Modifier.testTag("admin-back"))
                Text("Администрирование",Modifier.weight(1f).testTag("admin-title"),style=MaterialTheme.typography.headlineSmallEmphasized)
            }
        }
        if (status.phase == AdminUiPhase.UNAVAILABLE && status.reason == "SERVICE_CHANGED") {
            item {
                Text("Выбор сервиса устарел", Modifier.testTag("admin-status"),
                    style = MaterialTheme.typography.titleMediumEmphasized)
            }
            item { Text(adminErrorText(status.reason), Modifier.testTag("admin-reason")) }
            // Only the existing Back action can leave this retired entry. A
            // different service must be explicitly opened on the home screen.
            return@LazyColumn
        }
        if (selected) item {
            Text("Устройство: "+model.selected,Modifier.testTag("admin-selected"),style=MaterialTheme.typography.titleMediumEmphasized)
            if (model.userFilter.owner.isNotEmpty()) {
                Text("Пользователь", style = MaterialTheme.typography.labelLarge)
                Text(model.userFilter.owner, Modifier.fillMaxWidth().testTag("admin-user-card-owner"), fontFamily = FontFamily.Monospace)
            }
        }
        item {Text(when(status.phase) {
            AdminUiPhase.INITIALIZING->"Проверка административной сессии"
            AdminUiPhase.SIGNED_OUT->"Нужен отдельный вход администратора"
            AdminUiPhase.STARTING->"Подготовка защищённого входа"
            AdminUiPhase.BROWSER->"Завершите вход и подтверждение доступа в браузере"
            AdminUiPhase.AUTHENTICATED->"Административный вход подтверждён"
            AdminUiPhase.REAUTHENTICATE->"Административная сессия истекла. Войдите снова."
            AdminUiPhase.UNAVAILABLE->"Административная сессия недоступна"
        },Modifier.testTag("admin-status"))}
        if(status.phase in setOf(AdminUiPhase.SIGNED_OUT,AdminUiPhase.REAUTHENTICATE))
            item {Button(shapes = ButtonDefaults.shapes(), onClick=actions.login,enabled=!busy,modifier=Modifier.testTag("admin-login")) {Text("Войти как администратор")}}
        if(status.phase==AdminUiPhase.BROWSER)
            item {Button(shapes = ButtonDefaults.shapes(), onClick=actions.browser,enabled=!busy,modifier=Modifier.testTag("admin-browser")) {Text("Продолжить вход в браузере")}}
        if(status.phase !in setOf(AdminUiPhase.INITIALIZING,AdminUiPhase.SIGNED_OUT))
            item {TextButton(shapes = ButtonDefaults.shapes(), onClick=actions.logout,modifier=Modifier.testTag("admin-logout")) {Text("Выйти из административной сессии")}}
        item {FlowRow(Modifier.fillMaxWidth(),horizontalArrangement=Arrangement.spacedBy(8.dp),verticalArrangement=Arrangement.spacedBy(4.dp)) {
            TextButton(shapes = ButtonDefaults.shapes(), onClick=actions.refresh,enabled=!model.working,modifier=Modifier.testTag("admin-refresh")) {
                Text(if (authenticated) "Обновить список" else "Обновить")
            }
            TextButton(shapes = ButtonDefaults.shapes(), onClick=actions.web,enabled=!busy,modifier=Modifier.testTag("admin-full-web")) {Text("Полная веб-панель")}
        }}
        if(busy)item {LinearProgressIndicator(Modifier.fillMaxWidth().testTag("admin-progress"))}
        if(model.message.isNotEmpty())item {Text(model.message,Modifier.testTag("admin-error"),color=MaterialTheme.colorScheme.error)}
        else if(status.reason.isNotEmpty())item {Text(adminErrorText(status.reason),Modifier.testTag("admin-reason"))}
        if(authenticated) {
            if (!selected) item(key = "invitations") {
                OutlinedButton(shapes = ButtonDefaults.shapes(), onClick = actions.invitations, enabled = !busy,
                    modifier = Modifier.fillMaxWidth().testTag("admin-invitations")) { Text("Приглашения устройств") }
            }
            if (model.cardFilteredOut && model.issuesOnly && model.selected.isEmpty()) item {
                Text("Карточка закрыта. У устройства больше нет текущего отчёта об откате или ограничениях. Снимите фильтр, чтобы увидеть его в списке.",
                    Modifier.testTag("admin-card-filtered"))
            }
            if(model.selected.isNotEmpty()) {
                val needsRefresh = !busy && model.page?.devices?.any { it.id == model.selected && it.needsRefresh } == true
                item {HorizontalDivider()}
                item(key = "card-refresh") {
                    OutlinedButton(shapes = ButtonDefaults.shapes(), onClick = actions.refreshCard, enabled = !busy,
                        modifier = Modifier.fillMaxWidth().testTag("admin-card-refresh")) { Text("Обновить карточку") }
                }
                if(model.configuration!=null && model.runtime!=null)item {OutlinedButton(shapes = ButtonDefaults.shapes(), onClick=actions.edit,enabled=!busy,modifier=Modifier.testTag("admin-edit-configuration")) {Text("Редактировать конфигурацию")}}
                if (model.configuration != null && model.runtime != null) item(key = "card-access") {
                    AdminAccessButton(model, fromCard = true, enabled = !busy, check = actions.checkAccess)
                }
                if (model.restoreReference() != null) item(key = "card-restore") {
                    AdminRestoreControl(model, actions.restoreDevice)
                }
                item {Text("Конфигурация",style=MaterialTheme.typography.titleMedium)}
                if(model.configuration==null)item {
                    Text(if (needsRefresh) "Обновите карточку, чтобы получить текущую конфигурацию." else "Конфигурация ещё не получена.",
                        Modifier.testTag("admin-config-unknown"))
                }
                else {
                    model.selectedAssignment()?.let { assignment ->
                        item { Text(assignment.desired, Modifier.testTag("admin-assignment-state")) }
                        item { Text(assignment.issuance, Modifier.testTag("admin-assignment-policy")) }
                        assignment.application?.let { result ->
                            item { Text(result, Modifier.testTag("admin-assignment-result"), style = MaterialTheme.typography.titleSmall) }
                        }
                    }
                    item {Text(model.configuration.summary,Modifier.testTag("admin-config-summary"))}
                    model.configuration.publicationRef?.takeIf {it.device==model.selected}?.let {reference->
                        item {OutlinedButton(shapes = ButtonDefaults.shapes(), onClick=actions.publication,enabled=!busy,modifier=Modifier.fillMaxWidth().testTag("admin-publication-load")) {
                            Text("Сведения о публикации")
                        }}
                        model.publication?.takeIf {it.reference==reference}?.let {facts->
                            item {Column(Modifier.fillMaxWidth().testTag("admin-publication-facts"),verticalArrangement=Arrangement.spacedBy(4.dp)) {
                                Text("Ревизия ${reference.revision}")
                                Text("Автор публикации",style=MaterialTheme.typography.labelLarge)
                                Text(facts.authorRef,Modifier.fillMaxWidth().testTag("admin-publication-author"),fontFamily=FontFamily.Monospace)
                                Text("Время публикации",style=MaterialTheme.typography.labelLarge)
                                Text(java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.SHORT,java.text.DateFormat.MEDIUM)
                                    .format(java.util.Date(facts.publishedAtMs)),Modifier.testTag("admin-publication-time"))
                            }}
                        }
                        publicationHistory(model, reference, busy, actions.comparePublications)
                    }
                    item {TextButton(shapes = ButtonDefaults.shapes(), onClick=actions.toggleConfiguration,modifier=Modifier.testTag("admin-config-toggle")) {Text(if(model.showConfiguration)"Скрыть конфигурацию" else "Показать конфигурацию целиком")}}
                    if(model.showConfiguration)itemsIndexed(model.configuration.chunks) {index,chunk->
                        SelectionContainer {Text(chunk,Modifier.testTag("admin-config-chunk-$index"),fontFamily=FontFamily.Monospace,style=MaterialTheme.typography.bodySmall)}
                    }
                }
                item {Text("Последний отчёт устройства",style=MaterialTheme.typography.titleMedium)}
                if(model.runtime==null)item {
                    Text(if (needsRefresh) "Обновите карточку, чтобы проверить последний отчёт устройства."
                        else "Текущее состояние неизвестно: отчёт ещё не получен.", Modifier.testTag("admin-runtime-unknown"))
                }
                else {
                    item {Text(model.runtime.summary,Modifier.testTag("admin-runtime-summary"))}
                    model.selectedRouteText()?.let { selection ->
                        item { Text(selection, Modifier.testTag("admin-runtime-selection"),
                            style = MaterialTheme.typography.bodyMedium) }
                    }
                    item {TextButton(shapes = ButtonDefaults.shapes(), onClick=actions.toggleRuntime,modifier=Modifier.testTag("admin-runtime-toggle")) {Text(if(model.showRuntime)"Скрыть отчёт" else "Показать последний отчёт")}}
                    if(model.showRuntime)itemsIndexed(model.runtime.chunks) {index,chunk->
                        SelectionContainer {Text(chunk,Modifier.testTag("admin-runtime-chunk-$index"),fontFamily=FontFamily.Monospace,style=MaterialTheme.typography.bodySmall)}
                    }
                }
                if (model.configuration != null && model.runtime != null) item(key = "card-diagnostics") {
                    key(status.generation, model.selected) {
                        AdminDiagnosticControls(
                            model.diagnostics?.takeIf { it.device == model.selected }, !busy,
                            { actions.loadDiagnostics("") }, actions.loadDiagnostics,
                        )
                        if (model.diagnosticError.isNotEmpty()) Text(
                            model.diagnosticError, Modifier.testTag("admin-diagnostics-error")
                                .semantics { liveRegion = LiveRegionMode.Polite },
                            color = MaterialTheme.colorScheme.error,
                        )
                    }
                }
            }
            if (advisory != null) item(key = "advisory-reset") {
                key(status.generation) { AdminAdvisoryReset(status.generation, advisory, enabled = !busy) }
            }
            item {HorizontalDivider();Text("Доступные устройства",Modifier.testTag("admin-devices-title"),style=MaterialTheme.typography.titleLarge)}
            adminUserPicker(model.userFilter, actions.users, busy)
            if (model.userFilter.owner.isEmpty()) adminFavoriteShortcuts(model, actions)
            item {Text("Показаны последние полученные данные. Кнопка «Обновить список» вернёт к первой странице. Права проверяются сервером. Отчёт о применении политики не является проверкой соединения.")}
            item {
                val invalid = model.searchText.isNotEmpty() && !AdminWire.id.matches(model.searchText)
                OutlinedTextField(model.searchText,actions.typePrefix,singleLine=true,enabled=!busy,
                    isError=invalid,
                    supportingText=if(invalid) {{ Text("Допустимы от 1 до 64 латинских букв, цифр, дефисов и подчёркиваний.",Modifier.testTag("admin-prefix-error")) }} else null,
                    keyboardOptions=KeyboardOptions(keyboardType=KeyboardType.Ascii,imeAction=ImeAction.Search),
                    keyboardActions=KeyboardActions(onSearch={
                        if(!busy && AdminWire.id.matches(model.searchText))actions.search(model.searchText)
                    }),label={Text("ID устройства или его начало")},modifier=Modifier.fillMaxWidth().testTag("admin-prefix"))
                FlowRow(Modifier.fillMaxWidth(),horizontalArrangement=Arrangement.spacedBy(8.dp),verticalArrangement=Arrangement.spacedBy(4.dp)) {
                    Button(shapes = ButtonDefaults.shapes(), onClick={actions.search(model.searchText)},enabled=!busy && AdminWire.id.matches(model.searchText),
                        modifier=Modifier.testTag("admin-search")) {Text("Найти")}
                    if(model.activePrefix.isNotEmpty() || model.searchText.isNotEmpty())
                        TextButton(shapes = ButtonDefaults.shapes(), onClick={actions.search("")},enabled=!busy,modifier=Modifier.testTag("admin-search-reset")) {
                            Text(if (model.userFilter.owner.isEmpty()) "Все устройства" else "Все устройства пользователя")
                        }
                }
                if (model.selected.isEmpty() && model.searchText.isNotEmpty())
                    AdminAccessButton(model, fromCard = false, enabled = !busy, check = actions.checkAccess)
                if(model.activePrefix.isNotEmpty())Text("Поиск по началу ID «${model.activePrefix}»")
            }
            if(model.page==null)item {Text("Список устройств ещё не загружен.",Modifier.testTag("admin-devices-unknown"))}
            else if(model.page.devices.isEmpty())item {Text(if(model.activePrefix.isNotEmpty()) "Совпадений среди доступных устройств нет."
                    else if(model.userFilter.owner.isNotEmpty()) "Нет доступных устройств у выбранного пользователя."
                    else "У вас нет доступных устройств.",Modifier.testTag("admin-devices-empty"))}
            val rows=model.page?.devices.orEmpty()
            val issues=rows.filter {it.hasPolicyIssue}
            if(model.page!=null && (rows.isNotEmpty() || model.issuesOnly))item {
                Row(Modifier.fillMaxWidth().heightIn(min=48.dp).testTag("admin-issues-only")
                    .toggleable(value=model.issuesOnly,enabled=!busy,role=Role.Checkbox,onValueChange=actions.filterIssues),
                    verticalAlignment=Alignment.CenterVertically) {
                    Checkbox(checked=model.issuesOnly,enabled=!busy,onCheckedChange=null)
                    Text("Только откаты и ограничения на этой странице (${issues.size})",Modifier.padding(start=12.dp))
                }
            }
            if(model.issuesOnly && rows.isNotEmpty() && issues.isEmpty())item {
                Text(if (rows.any { it.needsRefresh }) "Статус части устройств неизвестен. Обновите список."
                    else "На этой странице нет текущих отчётов об откате или ограничениях.",Modifier.testTag("admin-no-issues"))
            }
            itemsIndexed(if(model.issuesOnly)issues else rows,key={_,row->"device-"+row.id}) {index,device->
                Row(Modifier.fillMaxWidth(),verticalAlignment=Alignment.CenterVertically) {
                    OutlinedButton(shapes = ButtonDefaults.shapes(), onClick={actions.select(device.id)},enabled=!busy,modifier=Modifier.weight(1f).testTag("admin-device-"+device.id)) {
                        Column(Modifier.fillMaxWidth(),verticalArrangement=Arrangement.spacedBy(4.dp)) {
                            Text(device.id,fontFamily=FontFamily.Monospace)
                            if (device.needsRefresh) {
                                Text("Статус неизвестен. Обновите карточку.")
                            } else {
                                Text("Выданная политика: ${device.policyRevision}; желаемая ревизия: ${device.desiredRevision}")
                                Text(device.report,color=if(device.hasPolicyIssue)MaterialTheme.colorScheme.error else LocalContentColor.current)
                                device.activePolicyRevision?.let {active->
                                    Text(if(active==0L)"По отчёту нет активной политики" else "По отчёту активна политика $active")
                                }
                                device.receivedAtMs?.let {at->
                                    val time=java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.SHORT,java.text.DateFormat.MEDIUM)
                                        .format(java.util.Date(at))
                                    Text("Отчёт получен $time",style=MaterialTheme.typography.bodySmall)
                                }
                            }
                        }
                    }
                    if (!device.needsRefresh) AdminFavoriteToggle(device.id, model, actions, "admin-favorite-mark-$index")
                }
            }
            if(model.page!=null)item {FlowRow(Modifier.fillMaxWidth(),horizontalArrangement=Arrangement.spacedBy(8.dp),verticalArrangement=Arrangement.spacedBy(4.dp)) {
                if(model.after.isNotEmpty())TextButton(shapes = ButtonDefaults.shapes(), onClick={actions.page("")},enabled=!busy,modifier=Modifier.testTag("admin-devices-first")) {Text("В начало списка")}
                if(model.page.next.isNotEmpty())Button(shapes = ButtonDefaults.shapes(), onClick={actions.page(model.page.next)},enabled=!busy,modifier=Modifier.testTag("admin-devices-next")) {Text("Следующие устройства")}
            }}
        }
    }
}
