package io.syn443.android.vpn

import android.content.Context
import android.net.InetAddresses
import io.syn443.android.support.ReadyConfig
import io.syn443.android.support.SupportBundleSources
import io.syn443.identity.OverlayProviderType
import io.syn443.recovery.RouteState
import java.net.Inet4Address
import org.json.JSONObject

internal enum class OverlayTarget(val wire: String, val label: String) {
    UNKNOWN("unknown", "нет свежей проверки"),
    UNASSIGNED("not_configured", "проверка не назначена"),
    PENDING("checking", "идёт проверка"),
    WORKING("working", "проверка пройдена"),
    FAILED("failed", "проверка не пройдена"),
    INCOMPLETE("incomplete", "проверка не завершена");

    companion object {
        fun from(state: RouteState): OverlayTarget = when (state) {
            RouteState.WORKING -> WORKING
            RouteState.FAILED -> FAILED
            RouteState.INCOMPLETE -> INCOMPLETE
            RouteState.CHECKING -> PENDING
            else -> UNKNOWN
        }
    }
}

/** A provider-wide control connection does not establish a data path to any particular peer. */
internal object OverlayProviderHealth {
    fun supports(provider: String?) = OverlayProviderType.fromOperatorName(provider) != null

    fun live(context: Context, provider: String): JSONObject = read(provider) {
        val state = LifecycleAccess.engineStatus(context, StateStore.get(context).read())
        OverlaySnapshot.forStatus(state.optLong("generation", -1), state.optLong("networkEpoch", -1),
            state.opt("desiredOn") == true, state.opt("engineActive") == true)
    }

    /** Separate opt-in projection. Existing overlay-status clients require its exact six fields. */
    fun health(context: Context, provider: String): JSONObject = details(provider) {
        capture(
            { LifecycleAccess.engineStatus(context, StateStore.get(context).read()) },
            { ReadyConfig.current }, OverlaySnapshot::forStatus, RouteSnapshot::overlayTarget,
        )
    }

    internal class Sample(val overlay: JSONObject, val target: OverlayTarget)

    internal fun capture(
        status: () -> JSONObject, owner: () -> ReadyConfig?,
        snapshot: (Long, Long, Boolean, Boolean) -> JSONObject,
        target: (Long, Long, String) -> OverlayTarget,
    ): Sample? {
        val ready = owner() ?: return null
        val before = status()
        val generation = counter(before.opt("generation")) ?: return null
        val epoch = counter(before.opt("networkEpoch")) ?: return null
        val revision = before.opt("configRevision") as? String ?: return null
        if (generation != ready.generation || revision.isBlank() ||
            before.opt("desiredOn") != true || before.opt("engineActive") != true) return null
        val overlay = snapshot(generation, epoch, true, true)
        if (overlay.opt("configuredInRunningProfile") != ready.summary.hasNetBird) return null
        val route = if (ready.summary.hasNetBird) target(generation, epoch, revision) else OverlayTarget.UNKNOWN
        if (!SupportBundleSources.sameContext(before, status()) || ready !== owner()) return null
        return Sample(overlay, route)
    }

    private fun counter(value: Any?): Long? = when (value) {
        is Int -> value.toLong()
        is Long -> value
        else -> null
    }?.takeIf { it >= 0 }

    // Only a fresh sample belonging to the running profile may describe the current network.
    // Do not turn a control connection or an old diagnostic echo into a peer or route result.
    fun details(provider: String, now: Long? = null, sample: () -> Sample?): JSONObject {
        if (!requireNotNull(OverlayProviderType.fromOperatorName(provider)).implemented)
            return read(provider) { error("unimplemented provider") }
        val current = sample()
        val overlay = current?.overlay ?: JSONObject()
        val declared = netBirdState(overlay)
        val observed = NetBirdConnectionState.from(overlay, counter(overlay.opt("snapshotAgeMs")) ?: -1,
            now ?: System.currentTimeMillis(), 0, Long.MAX_VALUE)
        val peers = overlay.optJSONObject("peer_state")
        val conflictingTransport = peers != null && (peers.opt("mode") != overlay.opt("mode") ||
            peers.opt("mode") == "direct" && listOf("selected_proxy", "proxy_group").any {
                peers.has(it) && peers.opt(it) != ""
            })
        val state = if (observed == declared && declared != NetBirdConnectionState.CONTROL &&
            !conflictingTransport) declared else NetBirdConnectionState.UNKNOWN
        val result = read(provider) {
            JSONObject().put("configuredInRunningProfile", overlay.opt("configuredInRunningProfile") as? Boolean)
                .put("connectionState", state.name)
        }.put("network", "unknown").put("dataPlane", "unknown").put("peerScope", "unknown")
            .put("peerPath", "unknown").put("routes", "unknown")
        if (state !in setOf(NetBirdConnectionState.DIRECT, NetBirdConnectionState.VLESS,
                NetBirdConnectionState.NO_MANAGEMENT, NetBirdConnectionState.NO_SIGNAL, NetBirdConnectionState.NO_CONTROL))
            return result
        if (peers == null || peers.opt("mode") !in setOf("direct", "vless")) return result
        result.put("routes", current?.target?.wire ?: "unknown")
        if (!assigned(peers)) return result
        result.put("network", "assigned")
        val view = NetBirdPresentation.peerView(peers) ?: return result
        val rows = peers.optJSONArray("peers") ?: return result
        if (peers.opt("metadata_unknown") != false || view.total > 0 && view.shown == 0) return result
        var direct = false
        var relay = false
        val addresses = mutableSetOf<String>()
        for (index in 0 until view.shown) {
            val row = rows.optJSONObject(index) ?: return result
            val ip = row.opt("ip") as? String ?: return result
            if (!assigned(row) || ip == peers.opt("ip") || !addresses.add(ip)) return result
            val path = row.opt("relayed") as? Boolean ?: return result
            when (row.opt("state")) {
                "connected" -> {
                    if (path) {
                        if (row.opt("local_ice") != "" || row.opt("remote_ice") != "") return result
                        relay = true
                    } else {
                        // The current VLESS underlay enforces relay-only traffic.
                        if (peers.opt("mode") != "direct" || !listOf("local_ice", "remote_ice").all {
                                row.opt(it) in setOf("host", "srflx", "prflx")
                            }) return result
                        direct = true
                    }
                }
                "connecting", "disconnected" -> if (path || row.opt("local_ice") != "" || row.opt("remote_ice") != "") return result
                else -> return result
            }
        }
        return result.put("peerScope", if (view.total == view.shown) "all" else "page")
            .put("dataPlane", when {
                direct || relay -> "connected_peers"
                view.total == 0 -> "no_peers"
                else -> "no_connected_peers"
            }).put("peerPath", when {
                direct && relay -> "mixed"
                direct -> "p2p"
                relay -> "relay"
                else -> "unknown"
            })
    }

    private fun assigned(source: JSONObject): Boolean {
        val ip = source.opt("ip") as? String ?: return false
        if (source.opt("ip_valid") != true || ip.length !in 7..15) return false
        val address = runCatching { InetAddresses.parseNumericAddress(ip) }.getOrNull() as? Inet4Address ?: return false
        return address.hostAddress == ip && !address.isAnyLocalAddress && !address.isLoopbackAddress && !address.isMulticastAddress
    }

    fun netBirdState(snapshot: JSONObject): NetBirdConnectionState {
        if (snapshot.opt("configuredInRunningProfile") != true) return NetBirdConnectionState.UNKNOWN
        return NetBirdConnectionState.entries.firstOrNull { it.name == snapshot.opt("connectionState") }
            ?: NetBirdConnectionState.UNKNOWN
    }

    fun read(provider: String, snapshot: () -> JSONObject): JSONObject {
        val type = requireNotNull(OverlayProviderType.fromOperatorName(provider))
        val result = JSONObject().put("schemaVersion", 1).put("provider", provider)
        if (!type.implemented) return result.put("implementation", "not_implemented")

        val overlay = snapshot()
        val configured = overlay.opt("configuredInRunningProfile") as? Boolean
        val connection = netBirdState(overlay)
        val control = when (connection) {
            NetBirdConnectionState.DIRECT, NetBirdConnectionState.VLESS, NetBirdConnectionState.CONTROL -> "connected"
            NetBirdConnectionState.NO_MANAGEMENT -> "management_unavailable"
            NetBirdConnectionState.NO_SIGNAL -> "signal_unavailable"
            NetBirdConnectionState.NO_CONTROL -> "unavailable"
            NetBirdConnectionState.STARTING -> "starting"
            NetBirdConnectionState.RECOVERING -> "recovering"
            NetBirdConnectionState.NEEDS_ACTION -> "needs_action"
            NetBirdConnectionState.OFF -> "off"
            NetBirdConnectionState.UNKNOWN -> "unknown"
        }
        val transport = when (connection) {
            NetBirdConnectionState.DIRECT -> "direct"
            NetBirdConnectionState.VLESS -> "vless"
            else -> "unknown"
        }
        return result.put("implementation", "available").put("configured", configured ?: JSONObject.NULL)
            .put("control", control).put("controlTransport", transport)
    }
}
