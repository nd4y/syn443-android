package io.syn443.android.vpn

import android.os.SystemClock
import io.syn443.android.support.ReadyConfig
import org.json.JSONObject

/** Controller RAM only. Peer identifiers must never enter durable event logs. */
object OverlaySnapshot {
    private var payload: String? = null
    private var owner: ReadyConfig? = null
    private var received = 0L
    private var generation = -1L
    private var epoch = -1L
    private var boundaryWall = System.currentTimeMillis()
    private var boundaryElapsed = SystemClock.elapsedRealtime()

    @Synchronized fun update(raw: String, generation: Long, epoch: Long) {
        require(raw.length <= 65_536)
        require(raw.toByteArray(Charsets.UTF_8).size <= 65_536)
        require(NetBirdPresentation.validUnicode(raw))
        JSONObject(raw)
        payload = raw
        owner = ReadyConfig.current
        received = SystemClock.elapsedRealtime()
        this.generation = generation
        this.epoch = epoch
    }

    @Synchronized internal fun acceptsPeerStart(expectedGeneration: Long, expectedEpoch: Long): Boolean {
        if (generation != expectedGeneration || epoch != expectedEpoch || payload == null) return false
        val report = read()
        val peers = report.optJSONObject("peer_state") ?: return false
        val diagnostic = report.optJSONObject("diagnostics")
        return report.opt("active") == true && peers.opt("active") == true &&
            (!peers.has("connection_unknown") || peers.opt("connection_unknown") == false) &&
            (diagnostic?.optString("state") !in setOf("preparing", "running") || diagnostic?.opt("stale") == true)
    }

    @Synchronized fun clear() {
        payload = null
        owner = null
        received = 0
        generation = -1
        epoch = -1
        boundaryWall = System.currentTimeMillis()
        boundaryElapsed = SystemClock.elapsedRealtime()
    }
    private fun unknown() = JSONObject().put("phase", "Unknown")

    @Synchronized fun read(): JSONObject = payload?.let {
        JSONObject(it).put("snapshotAgeMs", SystemClock.elapsedRealtime() - received)
    } ?: unknown()

    @Synchronized internal fun forStatus(generation: Long, epoch: Long, desiredOn: Boolean, engineReady: Boolean): JSONObject {
        val before = ReadyConfig.current
        // Stop can commit before retirement clears the cache. A replacement
        // engine can also reuse both numbers. Fence all sections, including
        // completed diagnostics, without clearing a newer owner's snapshot.
        val current = desiredOn && engineReady && generation >= 0 && epoch >= 0 &&
            this.generation == generation && this.epoch == epoch && owner === before &&
            (before == null || before.generation == generation)
        val report = if (current) read() else unknown()
        val result = withProfile(report, before?.netBirdFor(generation, desiredOn, engineReady))
        if (result.opt("configuredInRunningProfile") == true) {
            val elapsed = SystemClock.elapsedRealtime()
            val state = if (current) NetBirdConnectionState.from(result,
                elapsed - received, System.currentTimeMillis(), boundaryWall, elapsed - boundaryElapsed)
                else NetBirdConnectionState.UNKNOWN
            result.put("connectionState", state.name)
        }
        return if (before === ReadyConfig.current) result else withProfile(unknown(), null)
    }

    internal fun withProfile(report: JSONObject, declaration: Boolean?): JSONObject {
        if (declaration == false && report.opt("active") != true) {
            return JSONObject().put("phase", "Off").put("active", false).put("configuredInRunningProfile", false)
        }
        val consistent = declaration != false
        return report.put("configuredInRunningProfile", if (consistent && declaration != null) declaration else JSONObject.NULL)
    }
}
