package io.syn443.android.vpn

import androidx.compose.runtime.*
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive

private class AdminPanelRequest(val generation:Long)

/** One explicit foreground navigation. The existing same-UID controller must
 * return a currently authorized target; this UI owns no browser credential. */
@Composable internal fun AdminPanelEntry(provisioned:Boolean,mainAccess:Boolean,busy:Boolean,
    generation:Long,foreground:Boolean,requestPanel:suspend (Long)->String?,openPanel:(String)->Unit,
    onSeparateLogin:()->Unit,onFailure:()->Unit) {
    var requested by remember {mutableStateOf<AdminPanelRequest?>(null)}
    val currentGeneration by rememberUpdatedState(generation)
    val currentAllowed by rememberUpdatedState(foreground && mainAccess && !busy)
    val lookup by rememberUpdatedState(requestPanel)
    val launch by rememberUpdatedState(openPanel)
    val failed by rememberUpdatedState(onFailure)
    LaunchedEffect(requested,generation,foreground,mainAccess,busy) {
        val captured=requested ?: return@LaunchedEffect
        fun current()=currentAllowed && currentGeneration==captured.generation && requested===captured
        try {
            if(!current())return@LaunchedEffect
            val target=lookup(captured.generation)
            currentCoroutineContext().ensureActive()
            if(current()) {
                if(target==null)failed() else launch(target)
            }
        } catch(cancelled:CancellationException) {throw cancelled}
        catch(_:Exception) {if(current())failed()}
        finally {if(requested===captured)requested=null}
    }
    AdminEntryControls(provisioned,mainAccess,busy || requested!=null,
        onOpenPanel={if(currentAllowed && generation>=0 && requested==null)requested=AdminPanelRequest(generation)},
        onSeparateLogin={requested=null;onSeparateLogin()})
}
