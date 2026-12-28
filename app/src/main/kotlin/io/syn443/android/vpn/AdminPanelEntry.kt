package io.syn443.android.vpn

import androidx.compose.runtime.*
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive

private class AdminPanelRequest(val generation:Long, val visit:Long)

/** One explicit foreground navigation. The existing same-UID controller must
 * return a currently authorized target; this UI owns no browser credential. */
@Composable internal fun AdminPanelEntry(provisioned:Boolean,mainAccess:Boolean,busy:Boolean,
    generation:Long,foreground:Boolean,requestPanel:suspend (Long)->String?,openPanel:(String)->Unit,
    onSeparateLogin:()->Unit,onFailure:()->Unit,visit:Long=0L,liveVisit:()->Boolean={true}) {
    val allowed = foreground && mainAccess && !busy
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
    AdminEntryControls(provisioned,mainAccess,busy || requested!=null,
        onOpenPanel={
            if(currentAllowed && generation>=0 && currentGeneration==generation && currentVisit==visit &&
                requested==null && isLive()) requested=AdminPanelRequest(generation,visit)
        },
        onSeparateLogin={requested=null;onSeparateLogin()})
}
