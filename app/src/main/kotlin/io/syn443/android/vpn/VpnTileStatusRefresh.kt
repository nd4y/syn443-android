package io.syn443.android.vpn

import android.service.quicksettings.Tile
import org.json.JSONObject

internal data class VpnTilePresentation(val state: Int, val subtitle: String)

/** Main-thread listener state. The status reader completes on the same thread. */
internal class VpnTileStatusRefresh(
    private val uptimeMs: () -> Long,
    private val schedule: (Runnable, Long) -> Unit,
    private val unschedule: (Runnable) -> Unit,
    private val readStatus: ((JSONObject?) -> Unit) -> Unit,
    private val render: (VpnTilePresentation) -> Boolean,
) {
    private var listening = false
    private var requestEpoch = 0L
    private var readInFlight = false
    private var model = VpnHomeStatus()
    private var presented: VpnTilePresentation? = null
    private var transitioning = false
    private var fastUntil = 0L
    private val nextRead = Runnable { poll() }

    fun startListening() {
        if (listening) return
        listening = true
        presented = null
        refresh()
    }

    fun stopListening() {
        if (!listening) return
        listening = false
        requestEpoch++
        unschedule(nextRead)
    }

    fun refresh(accepted: JSONObject? = null) {
        val intent = accepted?.let(model::afterIntent) ?: model
        val currentAck = accepted.takeIf { intent !== model }
        model = intent.awaitingPoll()
        if (!listening) return
        requestEpoch++
        unschedule(nextRead)
        fastUntil = uptimeMs() + FAST_WINDOW_MS
        show(currentAck)
        poll()
    }

    private fun poll() {
        if (!listening || readInFlight) return
        readInFlight = true
        val readEpoch = requestEpoch
        readStatus complete@ { status ->
            readInFlight = false
            if (!listening) return@complete
            if (readEpoch != requestEpoch) {
                poll()
                return@complete
            }
            model = model.afterPoll(status)
            val current = model.status.takeIf { model.available == true }
            if (current != null) {
                val inTransition = current.isVpnTileTransition()
                if (inTransition && !transitioning) fastUntil = uptimeMs() + FAST_WINDOW_MS
                transitioning = inTransition
            }
            show()
            val useFastInterval = (current == null || transitioning) && uptimeMs() < fastUntil
            schedule(nextRead, if (useFastInterval) FAST_INTERVAL_MS else SETTLED_INTERVAL_MS)
        }
    }

    private fun show(accepted: JSONObject? = null) {
        val current = model.status.takeIf { model.available == true }
        val action = current ?: accepted
        val state = when (vpnTileIntent(action)) {
            true -> Tile.STATE_ACTIVE
            false -> if (action?.pendingPolicyConnectId() != null) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
            null -> Tile.STATE_UNAVAILABLE
        }
        val subtitle = vpnStatusLabel(current ?: JSONObject(), model.available, current?.hasBlockedAccountPolicy() == true)
        val display = VpnTilePresentation(state, subtitle)
        if (display != presented && render(display)) presented = display
    }

    private fun JSONObject.isVpnTileTransition(): Boolean =
        pendingPolicyConnectId() != null ||
            optString("phase") in TRANSITION_PHASES ||
            opt("desiredOn") == false && optBoolean("engineStateKnown") && optBoolean("engineActive")

    private companion object {
        const val FAST_WINDOW_MS = 12_000L
        const val FAST_INTERVAL_MS = 1_500L
        const val SETTLED_INTERVAL_MS = 6_000L
        val TRANSITION_PHASES = setOf("Starting", "Connecting", "Recovering")
    }
}
