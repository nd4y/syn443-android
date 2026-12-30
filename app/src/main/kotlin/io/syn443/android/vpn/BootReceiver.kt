package io.syn443.android.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        // Locked boot is observed without touching credential-encrypted state.
        // The Direct-Boot-aware status provider reports NeedsUnlock/unknown intent.
        if(!LifecycleAccess.unlocked(context))return
        if (intent.action != Intent.ACTION_BOOT_COMPLETED && intent.action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        LocalSubscriptionWork.afterBoot(context, goAsync())
        val store = StateStore.get(context)
        val state = store.read()
        val cp = store.checkpoint(state)
        if (!cp.desiredOn || state.optBoolean("resumeRequired")) return
        if (!OsIntentGate.bootTrigger(context, store, checkNotNull(intent.action))) return
        if (android.net.VpnService.prepare(context) != null) {
            store.event("NeedsPermission", "vpn_permission_required", state.optLong("networkEpoch"), cp.generation); return
        }
        runCatching { context.startForegroundService(Intent(context, TunnelService::class.java).setAction(TunnelService.RECONCILE)) }
            .onFailure { store.event("NeedsAction", "os_start_restricted", state.optLong("networkEpoch"), cp.generation) }
    }
}
