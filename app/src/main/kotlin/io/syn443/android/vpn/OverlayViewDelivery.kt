package io.syn443.android.vpn

import android.os.SystemClock
import org.json.JSONObject

/**
 * One read-only request per section, on the host's existing serial worker.
 * NetBird samples both sections independently every five seconds. A heartbeat
 * alone can arrive later than the page wait. Read the bounded cache after a tap
 * without waking the SDK, changing the heartbeat, or starting a diagnostic.
 */
internal class OverlayViewDelivery(
    private val now: () -> Long = SystemClock::elapsedRealtime,
) {
    private abstract class Delivery(val hasOwner: () -> Boolean) : Runnable
    private class Slot {
        var active: Delivery? = null // guarded by this slot
    }
    private val peers = Slot()
    private val diagnostics = Slot()

    fun enqueue(
        view: OverlayViewRequest,
        owns: () -> Boolean,
        ready: () -> Boolean,
        select: () -> Boolean,
        read: () -> String,
        publish: (String) -> Unit,
        remove: (Runnable) -> Unit,
        post: (Runnable, Long) -> Boolean,
    ): Boolean {
        val slot = when (view.section) {
            "peers" -> peers
            "diagnostics" -> diagnostics
            else -> return false
        }
        val started = now()
        val task = object : Delivery(owns) {
            var step = 0

            fun admitted() = synchronized(slot) {
                slot.active === this && hasOwner() && ready() && now() - started in 0L..7_000L
            }

            override fun run() {
                var queued = false
                try {
                    if (!admitted()) return
                    if (step == 0) {
                        if (!select() || !admitted()) return
                    } else {
                        val raw = read()
                        if (!admitted()) return
                        if (matches(view, raw)) {
                            if (admitted()) publish(raw)
                            return
                        }
                    }
                    // Gaps from the previous callback. The last read occurs at
                    // 5.5 seconds on an idle worker and ordinary pulses continue.
                    val delayMs = when (step++) {
                        0 -> 500L
                        1 -> 1_500L
                        2 -> 1_750L
                        3 -> 1_750L
                        else -> return
                    }
                    // Replacement and posting must not race a callback that
                    // the worker had already dequeued. Keep native IO outside.
                    queued = synchronized(slot) {
                        slot.active === this && hasOwner() && post(this, delayMs)
                    }
                } catch (_: Exception) {
                    // A retiring runtime cannot publish a receipt. A page
                    // failure must not stop the native engine or its heartbeat.
                } finally {
                    if (!queued) synchronized(slot) {
                        if (slot.active === this) slot.active = null
                    }
                }
            }
        }
        return synchronized(slot) {
            // A network update can own the next page while its apply task
            // is still ahead of us on the worker. Only run() requires ready.
            if (!owns()) return false
            val previous = slot.active
            if (previous != null) {
                if (previous.hasOwner()) return false
                remove(previous)
            }
            slot.active = task
            val queued = runCatching { post(task, 0L) }.getOrDefault(false)
            if (!queued && slot.active === task) slot.active = null
            queued
        }
    }

    private fun matches(view: OverlayViewRequest, raw: String): Boolean {
        if (raw.length !in 2..65_536) return false
        val key = if (view.section == "peers") "peer_state" else "diagnostics"
        val section = runCatching { JSONObject(raw).optJSONObject(key) }.getOrNull() ?: return false
        // The native page number may be clamped if the roster shrinks.
        // Full validation and age checks still belong to the controller and UI.
        return section.opt("metadata_unknown") == false &&
            section.optJSONObject("view")?.opt("request") == view.request
    }
}
