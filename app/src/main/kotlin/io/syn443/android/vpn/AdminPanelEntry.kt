package io.syn443.android.vpn

import androidx.compose.runtime.*
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive

private class AdminPanelRequest(val generation:Long, val visit:Long)

internal class AdminPanelShortcut(val enabled: Boolean, val open: () -> Unit)

internal class AdminPanelActions(
    val shortcut: AdminPanelShortcut?,
    private val provisioned: Boolean,
    private val separateLogin: () -> Unit,
) {
    @Composable fun AccountLinks() {
        AdminEntryControls(provisioned, shortcut != null, shortcut?.enabled != true,
            onOpenPanel = { shortcut?.open?.invoke() }, onSeparateLogin = separateLogin)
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
    var requested by remember(generation, visit, allowed) {mutableStateOf<AdminPanelRequest?>(null)}
    val currentGeneration by rememberUpdatedState(generation)
    val currentVisit by rememberUpdatedState(visit)
    val isLive by rememberUpdatedState(liveVisit)
    val currentAllowed by rememberUpdatedState(allowed)
    val lookup by rememberUpdatedState(requestPanel)
    val launch by rememberUpdatedState(openPanel)
    val failed by rememberUpdatedState(onFailure)
    val captured = requested
    LaunchedEffect(captured) {
        if (captured == null) return@LaunchedEffect
        fun current() = requested === captured && currentAllowed && currentGeneration == captured.generation &&
            currentVisit == captured.visit && isLive()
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
    // A cached click from a different visit or an earlier permission window
    // cannot submit a second lookup, even if the same account becomes eligible again.
    val frame = remember(generation, visit, visible, allowed, captured) { Any() }
    val displayed by rememberUpdatedState(frame)
    val shortcut = if (!visible) null else AdminPanelShortcut(allowed && captured == null) {
        if (owner.isActive && displayed === frame && captured == null && currentAllowed &&
            currentGeneration == generation && currentVisit == visit && requested == null && isLive()) {
            requested = AdminPanelRequest(generation, visit)
        }
    }
    return AdminPanelActions(shortcut, provisioned) {
        if (owner.isActive && displayed === frame && foreground && provisioned) {
            requested = null
            onSeparateLogin()
        }
    }
}
