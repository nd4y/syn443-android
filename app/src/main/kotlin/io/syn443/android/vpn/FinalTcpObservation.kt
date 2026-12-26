package io.syn443.android.vpn

import org.json.JSONObject

/** Process-local debug evidence for the current engine and applied network.
 * Zero means no TCP choice was visible. A higher positive serial in the same
 * epoch means a different choice was observed, not a successful connection. */
internal class FinalTcpObservation {
    private class Reading(val owner: NetworkApplyTiming.Owner, val sampledAt: Long, val serial: Long, val highest: Long)
    private var latest: Reading? = null

    // The existing controller pulse is due after eight seconds. Permit one
    // missed pulse without presenting stale data after a long sleep or stall.
    private fun fresh(sampledAt: Long, now: Long) =
        sampledAt > 0L && now >= sampledAt && now - sampledAt <= 20_000L

    @Synchronized fun observe(
        reported: NetworkApplyTiming.Owner, current: NetworkApplyTiming.Owner?,
        sampledAt: Long, serial: Long, now: Long,
    ) {
        if (current != reported || reported.session.isEmpty() || reported.generation <= 0 ||
            reported.epoch <= 0 || !fresh(sampledAt, now) || serial < 0L) return
        val previous = latest?.takeIf { it.owner == current }
        val highest = previous?.highest ?: 0L
        if ((previous != null && sampledAt < previous.sampledAt) || (serial > 0 && serial < highest)) return
        latest = Reading(reported, sampledAt, serial, maxOf(serial, highest))
    }

    @Synchronized fun read(
        current: NetworkApplyTiming.Owner?, generation: Long, epoch: Long, now: Long,
    ): JSONObject? {
        val entry = latest ?: return null
        if (current == null || current != entry.owner || generation != current.generation ||
            epoch != current.epoch || !fresh(entry.sampledAt, now)) return null
        return JSONObject().put("networkEpoch", epoch).put("sampledElapsedMs", entry.sampledAt)
            .put("serial", entry.serial)
    }

    @Synchronized fun clear() { latest = null }
}
