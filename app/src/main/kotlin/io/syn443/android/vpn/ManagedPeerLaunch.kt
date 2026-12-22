package io.syn443.android.vpn

import io.syn443.decision.NetworkMode

/** Volatile launch intent. A held engine owns the identity but has never
 * started a peer. It must earn its first path, just like a replacement. */
internal enum class ManagedPeerLaunch {
    ORDINARY, HELD, DETOURED;

    val canCheckDirect: Boolean get() = this != ORDINARY

    enum class Target { DIRECT, VLESS }

    // This is only a filter. An automatic view and a signed grant alone never
    // authorize a probe. The scheduler also needs transport-specific evidence.
    fun candidate(choice: ManagedNetworkMode.View, directGranted: Boolean): Target? {
        if (choice.source != "automatic" || choice.until != 0L || choice.stamp.isBlank()) return null
        return when (choice.effective) {
            NetworkMode.CELLULAR_RESTRICTED -> if (this != DETOURED &&
                (this != HELD || directGranted)) Target.VLESS else null
            NetworkMode.CELLULAR, NetworkMode.WIFI, NetworkMode.HOME_WIFI ->
                if (canCheckDirect && directGranted) Target.DIRECT else null
            else -> null
        }
    }

    companion object {
        fun rendered(held: Boolean, targetVless: Boolean?): ManagedPeerLaunch {
            check(!held || targetVless == null)
            return when {
                held -> HELD
                targetVless == true -> DETOURED
                else -> ORDINARY
            }
        }
    }
}
