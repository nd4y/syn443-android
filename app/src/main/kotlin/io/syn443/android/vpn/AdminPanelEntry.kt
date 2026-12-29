package io.syn443.android.vpn

import androidx.compose.runtime.*
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive

private class AdminPanelRequest(val generation: Long, val visit: Long, val choosing: Boolean = false)

internal class AdminPanelShortcut(val enabled: Boolean, val open: () -> Unit)

internal class AdminPanelChoice(val native: () -> Unit, val web: () -> Unit, val cancel: () -> Unit)

internal class AdminPanelActions(
    val shortcut: AdminPanelShortcut?,
    val choice: AdminPanelChoice?,
    private val generation: Long,
    private val provisioned: Boolean,
    val separateLogin: AdminPanelShortcut,
) {
    @Composable fun AccountLinks() {
        key(generation) {
            AdminEntryControls(provisioned, shortcut != null, shortcut?.enabled != true,
                onOpenPanel = { shortcut?.open?.invoke() }, separateLogin = separateLogin)
        }
        if (choice != null) key(choice) { AdminPanelChoiceDialog(choice) }
    }
}

/** One explicit foreground navigation. The existing same-UID controller must
 * return a currently authorized target; this UI owns no browser credential. */
@Composable internal fun rememberAdminPanelEntry(provisioned:Boolean,mainAccess:Boolean,busy:Boolean,
    generation:Long,foreground:Boolean,requestPanel:suspend (Long)->String?,openPanel:(String)->Unit,
    onSeparateLogin:()->Unit,onFailure:()->Unit,visit:Long=0L,liveVisit:()->Boolean={true}): AdminPanelActions {
    val visible = foreground && mainAccess && generation >= 0
    val allowed = visible && !busy
    val owner = rememberCoroutineScope()
    // A rapid pause/resume may leave foreground true on the next frame.
    // Retire only the pending navigation, not the account options below it.
    var requested by remember(generation, visit, allowed, provisioned) { mutableStateOf<AdminPanelRequest?>(null) }
    val currentGeneration by rememberUpdatedState(generation)
    val currentVisit by rememberUpdatedState(visit)
    val isLive by rememberUpdatedState(liveVisit)
    val currentAllowed by rememberUpdatedState(allowed)
    val lookup by rememberUpdatedState(requestPanel)
    val launch by rememberUpdatedState(openPanel)
    val separate by rememberUpdatedState(onSeparateLogin)
    val failed by rememberUpdatedState(onFailure)
    val captured = requested
    // Both shortcuts and the dialog share one admission. A callback from a
    // previous window cannot act on a later grant, even in the same visit.
    val frame = remember(generation, visit, foreground, provisioned, visible, allowed, captured) { Any() }
    val displayed by rememberUpdatedState(frame)
    fun ownsFrame() = owner.isActive && displayed === frame && requested === captured &&
        currentGeneration == generation && currentVisit == visit
    LaunchedEffect(captured) {
        if (captured == null || captured.choosing) return@LaunchedEffect
        fun current() = ownsFrame() && currentGeneration == captured.generation &&
            currentVisit == captured.visit && currentAllowed && isLive()
        try {
            if(!current())return@LaunchedEffect
            val target=lookup(captured.generation)
            currentCoroutineContext().ensureActive()
            if(current()) {
                if(target==null)failed() else launch(target)
            }
        } catch(cancelled:CancellationException) {throw cancelled}
        catch(_:Exception) {
            currentCoroutineContext().ensureActive()
            if(current())failed()
        }
        finally {if(requested===captured)requested=null}
    }
    val shortcut = if (!visible) null else AdminPanelShortcut(allowed && captured == null) {
        if (captured == null && ownsFrame() && currentAllowed && isLive()) {
            requested = AdminPanelRequest(generation, visit, choosing = provisioned)
        }
    }
    val choice = if (captured?.choosing == true) remember(frame) {
        fun consume(): Boolean {
            if (!ownsFrame()) return false
            // Withdraw before handing off, even when a live check has just failed.
            requested = null
            return currentAllowed && isLive()
        }
        AdminPanelChoice(
            native = { if (consume()) separate() },
            web = { if (consume()) requested = AdminPanelRequest(generation, visit) },
            cancel = { if (ownsFrame()) requested = null },
        )
    } else null
    // The separate sign-in needs a current foreground snapshot, even without
    // a web grant. It may also replace a pending browser lookup.
    val separateEnabled = foreground && provisioned && generation >= 0 && captured?.choosing != true
    val separateLogin = AdminPanelShortcut(separateEnabled) {
        if (separateEnabled && ownsFrame()) {
            requested = null
            separate()
        }
    }
    return AdminPanelActions(shortcut, choice, generation, provisioned, separateLogin)
}
