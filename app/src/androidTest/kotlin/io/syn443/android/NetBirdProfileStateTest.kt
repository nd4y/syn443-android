package io.syn443.android

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import io.syn443.android.support.EffectiveConfig
import io.syn443.android.support.ReadyConfig
import io.syn443.android.vpn.NetBirdConnectionState
import io.syn443.android.vpn.VpnStatusSummary
import java.time.Instant
import io.syn443.android.vpn.LocalMeshRegistration
import io.syn443.android.vpn.NetBirdControls
import io.syn443.android.vpn.OverlayProviderHealth
import io.syn443.android.vpn.OverlayHealthSummary
import io.syn443.android.vpn.OverlayTarget
import io.syn443.android.vpn.NetBirdPresentation
import io.syn443.android.vpn.OverlaySnapshot
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test

class NetBirdProfileStateTest {
    @get:Rule val compose = createComposeRule()

    @Test fun plannedProvidersNeverInspectNetBirdAndReturnOnlyTheirAvailability() {
        val resolver = androidx.test.platform.app.InstrumentationRegistry.getInstrumentation().targetContext.contentResolver
        val uri = android.net.Uri.parse("content://io.syn443.control")
        for (provider in listOf("tailscale", "zerotier")) {
            val reply = OverlayProviderHealth.read(provider) { error("unexpected snapshot read") }
            assertEquals(setOf("schemaVersion", "provider", "implementation"), reply.keys().asSequence().toSet())
            assertEquals(1, reply.getInt("schemaVersion"))
            assertEquals(provider, reply.getString("provider"))
            assertEquals("not_implemented", reply.getString("implementation"))
            val bundle = requireNotNull(resolver.call(uri, "overlay-status", provider, null))
            assertTrue(bundle.getBoolean("ok"))
            val observed = JSONObject(requireNotNull(bundle.getString("json")))
            assertEquals(reply.keys().asSequence().toSet(), observed.keys().asSequence().toSet())
            assertEquals(provider, observed.getString("provider"))
            assertEquals("not_implemented", observed.getString("implementation"))
            val health = OverlayProviderHealth.details(provider) { error("unexpected snapshot read") }
            assertEquals(reply.toString(), health.toString())
            val details = requireNotNull(resolver.call(uri, "overlay-health", provider, null))
            assertTrue(details.getBoolean("ok"))
            assertEquals(reply.toString(), details.getString("json"))
        }
        for (name in listOf("other", "", "NETBIRD", "overlay.netbird", "overlay.tailscale", "overlay.zerotier")) {
            assertFalse(OverlayProviderHealth.supports(name))
            assertThrows(IllegalArgumentException::class.java) {
                OverlayProviderHealth.read(name) { error("unexpected snapshot read") }
            }
            assertThrows(IllegalArgumentException::class.java) {
                OverlayProviderHealth.details(name) { error("unexpected snapshot read") }
            }
        }
    }

    @Test fun overlayControlTransportRequiresMatchingNetBirdEvidenceAndNeverClaimsAPeerPath() {
        val overlay = JSONObject().put("configuredInRunningProfile", true)
            .put("proxy", "private-fixture").put("peer_state", JSONObject().put("names", "private-fixture"))
        fun observed(value: String): JSONObject {
            overlay.put("connectionState", value)
            return OverlayProviderHealth.read("netbird") { overlay }
        }
        for ((input, control, path) in listOf(
            Triple("DIRECT", "connected", "direct"), Triple("VLESS", "connected", "vless"),
            Triple("CONTROL", "connected", "unknown"), Triple("NO_SIGNAL", "signal_unavailable", "unknown"),
            Triple("UNKNOWN", "unknown", "unknown"), Triple("unexpected", "unknown", "unknown")
        )) {
            val report = observed(input)
            assertEquals(setOf("schemaVersion", "provider", "implementation", "configured", "control", "controlTransport"),
                report.keys().asSequence().toSet())
            assertEquals(true, report.getBoolean("configured"))
            assertEquals(control, report.getString("control"))
            assertEquals(path, report.getString("controlTransport"))
            assertFalse(report.toString().contains("private-fixture"))
        }
        val peer = overlay.getJSONObject("peer_state")
        for (field in listOf("selected_proxy", "proxy_group")) {
            peer.put(field, "private-fixture")
            val hidden = observed("DIRECT")
            assertEquals("unknown", hidden.getString("control"))
            assertEquals("unknown", hidden.getString("controlTransport"))
            assertFalse(hidden.toString().contains("private-fixture"))
            peer.put(field, "")
            assertEquals("direct", observed("DIRECT").getString("controlTransport"))
        }
        peer.put("mode", "vless")
        assertEquals("unknown", observed("DIRECT").getString("controlTransport"))
        peer.put("mode", "direct")
        overlay.put("mode", "vless")
        assertEquals("unknown", observed("DIRECT").getString("controlTransport"))
        overlay.put("mode", "direct").put("peer_state", JSONObject.NULL)
        assertEquals("unknown", observed("DIRECT").getString("controlTransport"))
        overlay.remove("peer_state")
        assertEquals("direct", observed("DIRECT").getString("controlTransport"))
        overlay.put("configuredInRunningProfile", false)
        assertEquals("unknown", observed("VLESS").getString("control"))
        overlay.remove("configuredInRunningProfile")
        assertTrue(observed("DIRECT").isNull("configured"))
        assertEquals("unknown", observed("DIRECT").getString("controlTransport"))
    }

    private fun fresh(total: Int = 1, page: Int = 0): JSONObject {
        val overlay = NetBirdReportFixture.overlay(total = total, peerPage = page).put("phase", "Started")
            .put("configuredInRunningProfile", true).put("connectionState", "DIRECT")
        val peers = overlay.getJSONObject("peer_state").put("ip", "192.0.2.1").put("ip_valid", true)
            .put("connection_unknown", false).put("tag", "synthetic-private").getJSONArray("peers")
        for (i in 0 until peers.length()) {
            peers.getJSONObject(i).put("ip", "192.0.2.${i + 2}").put("local_ice", "host").put("remote_ice", "srflx")
        }
        return overlay
    }

    private fun detailed(overlay: JSONObject, route: OverlayTarget = OverlayTarget.UNKNOWN, age: Long = 0) =
        OverlayProviderHealth.details("netbird", NetBirdReportFixture.NOW + age) {
            OverlayProviderHealth.Sample(overlay, route)
        }

    private fun row(overlay: JSONObject, i: Int = 0) =
        overlay.getJSONObject("peer_state").getJSONArray("peers").getJSONObject(i)

    @Test fun overlayHealthSeparatesControlPeerPathAndAssignedTargetWithoutIdentifiers() {
        val overlay = fresh(2)
        val report = detailed(overlay, OverlayTarget.FAILED)
        assertEquals(setOf("schemaVersion", "provider", "implementation", "configured", "control", "controlTransport",
            "network", "dataPlane", "peerScope", "peerPath", "routes"), report.keys().asSequence().toSet())
        assertEquals("direct", report.getString("controlTransport"))
        assertEquals("assigned", report.getString("network"))
        assertEquals("connected_peers", report.getString("dataPlane"))
        assertEquals("p2p", report.getString("peerPath"))
        assertEquals("failed", report.getString("routes"))
        assertEquals("all", report.getString("peerScope"))
        assertFalse(report.toString().contains("synthetic"))
        assertFalse(report.toString().contains("192.0.2."))
        row(overlay).put("relayed", true).put("local_ice", "").put("remote_ice", "")
        assertEquals("mixed", detailed(overlay).getString("peerPath"))
        row(overlay, 1).put("relayed", true).put("local_ice", "").put("remote_ice", "")
        assertEquals("relay", detailed(overlay).getString("peerPath"))
        overlay.put("mode", "vless").put("connectionState", "VLESS")
        overlay.getJSONObject("peer_state").put("mode", "vless").put("selected_proxy", "synthetic-private")
        val detour = detailed(overlay, OverlayTarget.WORKING)
        assertEquals("vless", detour.getString("controlTransport"))
        assertEquals("relay", detour.getString("peerPath"))
        assertEquals("working", detour.getString("routes"))
        assertFalse(detour.toString().contains("synthetic"))
        val empty = detailed(fresh(0))
        assertEquals("no_peers", empty.getString("dataPlane"))
        assertEquals("unknown", empty.getString("peerPath"))
        val disconnected = fresh()
        row(disconnected).put("state", "disconnected").put("local_ice", "").put("remote_ice", "")
        assertEquals("no_connected_peers", detailed(disconnected).getString("dataPlane"))
        assertEquals("unknown", detailed(disconnected).getString("routes"))
    }

    @Test fun overlayHealthRejectsStaleConflictingAndIncompleteEvidenceAtPageAndTimeLimits() {
        val boundary = fresh(16).put("snapshotAgeMs", 25_000)
        assertEquals("p2p", detailed(boundary, age = 25_000).getString("peerPath"))
        for (report in listOf(
            detailed(boundary, age = 25_001), detailed(boundary, age = -1),
            detailed(fresh().put("snapshotAgeMs", 25_001)), detailed(fresh().put("snapshotAgeMs", "1")),
            detailed(fresh().put("mode", "vless")), detailed(fresh().put("connectionState", "VLESS")),
            detailed(fresh().put("configuredInRunningProfile", false)),
            detailed(fresh().also { it.getJSONObject("peer_state").put("signal_connected", false) }),
            detailed(fresh().also { it.getJSONObject("peer_state").put("selected_proxy", "synthetic") }),
        )) {
            for (field in listOf("control", "controlTransport", "network", "dataPlane", "peerScope", "peerPath", "routes"))
                assertEquals(field, "unknown", report.getString(field))
        }
        for (bad in listOf(
            fresh().also { row(it).put("relayed", "false") }, fresh().also { row(it).put("relayed", true) },
            fresh().also { row(it).put("remote_ice", "relay") }, fresh().also { row(it).put("state", "future") },
            fresh().put("mode", "vless").put("connectionState", "VLESS").also {
                it.getJSONObject("peer_state").put("mode", "vless")
            },
            fresh(2).also { row(it, 1).put("ip", row(it).getString("ip")) },
            fresh().also { it.getJSONObject("peer_state").put("metadata_unknown", true) },
            fresh().also { it.getJSONObject("peer_state").put("ip", "synthetic.example.invalid") },
            fresh().also { it.getJSONObject("peer_state").getJSONObject("view").put("shown", 0) },
            fresh(16).also { it.getJSONObject("peer_state").getJSONArray("peers").put(JSONObject()) },
        )) {
            val result = detailed(bad)
            assertEquals("unknown", result.getString("dataPlane"))
            assertEquals("unknown", result.getString("peerPath"))
            assertEquals("unknown", result.getString("peerScope"))
        }
        val row = JSONObject().put("type", "netbird").put("state", "working").put("configured", true)
            .put("ageMs", io.syn443.recovery.RouteEvidence.DEFAULT_TTL_MS).put("checkPending", false)
        val health = JSONObject().put("routes", org.json.JSONArray().put(row))
        assertEquals(OverlayTarget.WORKING, NetBirdPresentation.target(health))
        row.put("checkPending", true)
        assertEquals(OverlayTarget.PENDING, NetBirdPresentation.target(health))
        row.put("checkPending", "false")
        assertEquals(OverlayTarget.UNKNOWN, NetBirdPresentation.target(health))
    }

    @Test fun overlayHealthRechecksReadyOwnerGenerationEpochAndRevision() {
        fun ready() = ReadyConfig(8, EffectiveConfig.fromRendered(
            JSONObject("""{"outbounds":[{"type":"netbird"}]}""")))
        val before = JSONObject().put("generation", 8).put("networkEpoch", 12).put("configRevision", "synthetic")
            .put("desiredOn", true).put("engineActive", true)
        fun capture(after: JSONObject, restart: Boolean = false): JSONObject {
            var owner = ready()
            var first = true
            return OverlayProviderHealth.details("netbird", NetBirdReportFixture.NOW) {
                OverlayProviderHealth.capture({ if (first) before else after }, { owner },
                    { generation, epoch, desired, active ->
                        assertEquals(8L, generation)
                        assertEquals(12L, epoch)
                        assertTrue(desired && active)
                        fresh()
                    }, { _, _, _ ->
                        first = false
                        if (restart) owner = ready()
                        OverlayTarget.WORKING
                    })
            }
        }
        assertEquals("working", capture(before).getString("routes"))
        val changes = listOf("generation" to 9, "networkEpoch" to 13, "configRevision" to "new",
            "desiredOn" to false, "engineActive" to false)
        for (result in changes.map { (key, value) -> capture(JSONObject(before.toString()).put(key, value)) } +
            capture(before, restart = true)) {
            assertTrue(result.isNull("configured"))
            assertEquals("unknown", result.getString("network"))
            assertEquals("unknown", result.getString("control"))
            assertEquals("unknown", result.getString("peerPath"))
            assertEquals("unknown", result.getString("routes"))
        }
    }

    @Test fun peerRowsAndSummaryRejectConflictingOrRetiredPathEvidence() {
        fun first(overlay: JSONObject, age: Long = 0) =
            NetBirdPresentation.read(overlay, NetBirdReportFixture.NOW + age).peers.rows.first()
        fun unknown(overlay: JSONObject, age: Long = 0) {
            assertEquals("unknown", detailed(overlay, age = age).getString("peerPath"))
            val peer = first(overlay, age)
            assertEquals("путь н/д", peer.peerPath)
            assertNull(peer.localIce)
            assertNull(peer.remoteIce)
        }
        val direct = fresh().put("snapshotAgeMs", 25_000)
        assertEquals("P2P · ICE host → srflx", first(direct, 25_000).peerPath)
        unknown(direct, 25_001)
        unknown(fresh().put("snapshotAgeMs", 25_001))
        unknown(fresh().put("configuredInRunningProfile", false))
        unknown(fresh().put("connectionState", "VLESS"))
        unknown(fresh().also { it.getJSONObject("peer_state").put("connection_unknown", true) })
        unknown(fresh().also { it.getJSONObject("peer_state").put("selected_proxy", "unexpected") })
        unknown(fresh().also { it.getJSONObject("peer_state").put("metadata_unknown", true) })
        unknown(fresh(2).also { row(it, 1).put("ip", row(it).getString("ip")) })
        unknown(fresh().also { row(it).remove("relayed") })
        for (flag in listOf("false", JSONObject.NULL, 0, true)) {
            unknown(fresh().also { row(it).put("relayed", flag) })
        }
        for (field in listOf("local_ice", "remote_ice")) {
            unknown(fresh().also { row(it).remove(field) })
            for (value in listOf("relay", "HOST", JSONObject.NULL, true, "")) {
                unknown(fresh().also { row(it).put(field, value) })
            }
        }
        val relay = fresh()
        row(relay).put("relayed", true).put("local_ice", "").put("remote_ice", "")
        assertEquals("relay", first(relay).peerPath)
        assertEquals("relay", detailed(relay).getString("peerPath"))
        row(relay).remove("remote_ice")
        row(relay).remove("local_ice")
        unknown(relay) // A current report cannot borrow the legacy omission rule.

        val mixed = fresh(2)
        row(mixed, 1).put("remote_ice", "relay").put("bytes_tx", 123L).put("stats_valid", true)
        val rows = NetBirdPresentation.read(mixed, NetBirdReportFixture.NOW).peers.rows
        assertEquals("P2P · ICE host → srflx", rows[0].peerPath)
        assertEquals("путь н/д", rows[1].peerPath)
        assertEquals(123L, rows[1].sent)
        assertEquals("unknown", detailed(mixed).getString("peerPath"))
    }

    private fun selectedUpstream(proxy: String = "edge-a", connected: Int = 1) = fresh().also { overlay ->
        overlay.put("mode", "vless").put("connectionState", "VLESS")
        overlay.getJSONObject("peer_state").put("mode", "vless").put("selected_proxy", proxy)
            .put("proxy_group", "auto").put("relay_servers", 2).put("relay_connected", connected)
        row(overlay).put("relayed", true).put("local_ice", "").put("remote_ice", "")
    }

    @Test fun currentUpstreamAndRelayRequireMatchingProfileEvidence() {
        fun read(overlay: JSONObject, age: Long = 0) =
            NetBirdPresentation.read(overlay, NetBirdReportFixture.NOW + age)
        fun withdrawn(overlay: JSONObject, age: Long = 0) {
            row(overlay).put("stats_valid", true).put("bytes_tx", 12).put("bytes_rx", 34)
                .put("last_handshake", Instant.ofEpochMilli(NetBirdReportFixture.NOW - 1_000).toString())
            val report = read(overlay, age)
            assertNull(report.proxy)
            assertNull(report.relayStatus)
            assertFalse(report.transport.contains("edge-a"))
            assertNull(report.management)
            assertNull(report.signal)
            val peer = report.peers.rows.single()
            assertEquals("неизвестно", peer.state)
            assertEquals("путь н/д", peer.peerPath)
            assertNotNull(peer.fqdn)
            assertNotNull(peer.ip)
            assertNull(peer.sent)
            assertNull(peer.received)
            assertNull(peer.handshake)
            assertEquals("reply", report.diagnostics.rows.single().state)
            assertEquals(7L, report.diagnostics.rows.single().rttMs)
        }
        val boundary = selectedUpstream().put("snapshotAgeMs", 25_000)
        assertEquals("edge-a", read(boundary, 25_000).proxy)
        assertEquals("подключено 1 из 2", read(boundary, 25_000).relayStatus)
        assertEquals("connected", read(boundary, 25_000).peers.rows.single().state)
        val now = NetBirdReportFixture.NOW
        assertEquals(1L, NetBirdPresentation.peerLifetimeMs(boundary, now))
        assertEquals(1L, NetBirdPresentation.peerLifetimeMs(fresh(), now + 25_000))
        assertEquals(0L, NetBirdPresentation.peerLifetimeMs(boundary, now + 25_001))
        assertEquals(0L, NetBirdPresentation.peerLifetimeMs(fresh(), now - 1))
        withdrawn(boundary, 25_001)
        val oldJob = selectedUpstream().put("connectionState", "UNKNOWN")
        val finished = Instant.ofEpochMilli(now - 60_000)
        oldJob.getJSONObject("diagnostics").put("stale", true)
            .put("started", finished.minusSeconds(1).toString()).put("finished", finished.toString())
        withdrawn(oldJob)
        assertEquals(finished, read(oldJob).finishedAt)
        assertNull(read(oldJob).probePage)
        assertNotNull(read(oldJob).diagnosticWarning)
        withdrawn(selectedUpstream(), -1)
        withdrawn(selectedUpstream().put("snapshotAgeMs", 25_001))
        withdrawn(selectedUpstream().put("active", false))
        withdrawn(selectedUpstream().put("phase", "Recovering").put("connectionState", "RECOVERING"))
        withdrawn(selectedUpstream().put("connectionState", "UNKNOWN"))
        withdrawn(selectedUpstream().put("connectionState", "DIRECT"))
        withdrawn(selectedUpstream().put("configuredInRunningProfile", JSONObject.NULL))
        withdrawn(selectedUpstream().put("configuredInRunningProfile", false))
        withdrawn(selectedUpstream().also { it.remove("connectionState") })
        withdrawn(selectedUpstream().also { it.remove("configuredInRunningProfile") })
        withdrawn(selectedUpstream().also { it.getJSONObject("peer_state").put("signal_connected", false) })
        for (state in listOf("connecting", "disconnected")) {
            val sample = fresh().also { row(it).put("state", state) }
            assertEquals(state, read(sample).peers.rows.single().state)
            withdrawn(sample.put("connectionState", "UNKNOWN"))
        }
        val noControl = fresh().put("connectionState", "NO_CONTROL")
        noControl.getJSONObject("peer_state").put("management_connected", false).put("signal_connected", false)
        assertEquals("connected", read(noControl).peers.rows.single().state)
        assertEquals(false, read(noControl).management)
        val incomplete = selectedUpstream().also { row(it).remove("local_ice") }
        assertEquals("путь н/д", read(incomplete).peers.rows.single().peerPath)
        assertEquals("connected", read(incomplete).peers.rows.single().state)
        assertEquals("edge-a", read(incomplete).proxy)
        assertEquals("подключено 1 из 2", read(incomplete).relayStatus)
        val direct = fresh()
        val state = direct.getJSONObject("peer_state").put("relay_servers", 2).put("relay_connected", 0)
        assertEquals("подключено 0 из 2", read(direct).relayStatus)
        withdrawn(direct, 25_001)
        state.put("selected_proxy", "edge-a")
        withdrawn(direct)
        assertNull(read(direct).mode)
        val freshDirect = fresh()
        val peer = freshDirect.getJSONObject("peer_state")
        fun observed() = NetBirdConnectionState.from(freshDirect, 0, now, now - 30_000, 30_000)
        for (field in listOf("selected_proxy", "proxy_group")) {
            for (bad in listOf("edge-a", " ", JSONObject.NULL, false, 0, JSONObject(), org.json.JSONArray())) {
                peer.put(field, bad)
                assertEquals(NetBirdConnectionState.UNKNOWN, observed())
                assertEquals(NetBirdConnectionState.UNKNOWN, OverlayProviderHealth.netBirdState(freshDirect))
                assertNull(read(freshDirect).mode)
            }
            peer.put(field, "")
            assertEquals(NetBirdConnectionState.DIRECT, observed())
            peer.remove(field)
            assertEquals(NetBirdConnectionState.DIRECT, observed())
        }
        val oldDirect = NetBirdReportFixture.overlay()
        oldDirect.getJSONObject("peer_state").put("proxy_group", "auto")
        assertNull(read(oldDirect).mode)
        oldDirect.getJSONObject("peer_state").put("proxy_group", "")
        assertEquals("direct", read(oldDirect).mode)
        val legacy = selectedUpstream().put("phase", "Connected").apply {
            remove("configuredInRunningProfile")
            remove("connectionState")
        }
        assertEquals("edge-a", read(legacy).proxy)
        assertEquals("подключено 1 из 2", read(legacy).relayStatus)
        withdrawn(legacy, 25_001)
    }

    @Test fun tcpPathNeedsFreshMatchingVlessAndRejectsDirect() {
        val now = NetBirdReportFixture.NOW
        fun sample() = selectedUpstream().also {
            it.getJSONObject("peer_state").put("tcp_path", NetBirdReportFixture.tcpPath())
        }
        fun path(value: JSONObject, age: Long = 0) = NetBirdPresentation.read(value, now + age).tcpPathLabel
        val boundary = sample().put("snapshotAgeMs", 25_000)
        val label = checkNotNull(path(boundary, 25_000))
        assertTrue(label.contains("edge-open"))
        assertFalse(detailed(boundary).toString().contains("edge-"))
        assertNull(path(boundary, 25_001))
        assertNull(path(sample(), -1))
        assertNull(path(sample().put("snapshotAgeMs", 25_001)))
        assertNull(NetBirdPresentation.read(sample(), now, peerExpired = true).tcpPathLabel)
        assertNull(NetBirdPresentation.read(sample(), now, snapshotExpired = true).tcpPathLabel)
        assertNull(path(sample().put("phase", "Paused")))
        assertNull(path(sample().put("active", false)))
        assertNull(path(sample().put("mode", "direct")))
        assertNull(path(sample().put("connectionState", "UNKNOWN")))
        assertNull(path(sample().put("configuredInRunningProfile", false)))
        for (field in listOf("mode", "configuredInRunningProfile", "connectionState")) {
            assertNull(path(sample().also { it.remove(field) }))
        }
        for (field in listOf("active", "mode", "connection_unknown", "metadata_unknown",
            "management_connected", "signal_connected")) {
            val value = sample()
            val peer = value.getJSONObject("peer_state")
            peer.remove(field)
            assertNull(path(value))
            for (bad in listOf("false", 0, JSONObject.NULL)) {
                peer.put(field, bad)
                assertNull(path(value))
            }
        }
        for (field in listOf("metadata_unknown", "connection_unknown")) {
            assertNull(path(sample().also { it.getJSONObject("peer_state").put(field, true) }))
        }
        // A broken control channel can coexist with sockets retained by another channel.
        for ((control, management, signal) in listOf(
            Triple("NO_MANAGEMENT", false, true), Triple("NO_SIGNAL", true, false), Triple("NO_CONTROL", false, false),
        )) {
            val value = sample()
            value.getJSONObject("peer_state").put("management_connected", management).put("signal_connected", signal)
            assertNull(path(value)) // still claims both channels are online
            val report = NetBirdPresentation.read(value.put("connectionState", control), now)
            assertEquals(label, report.tcpPathLabel)
            assertEquals(management, report.management)
            assertEquals(signal, report.signal)
        }
        for (impossible in listOf(NetBirdReportFixture.tcpPath(), NetBirdReportFixture.tcpPath("idle", 0, ""),
            JSONObject.NULL, false, "")) {
            val direct = fresh()
            direct.getJSONObject("peer_state").put("tcp_path", impossible)
            assertEquals(NetBirdConnectionState.UNKNOWN, NetBirdConnectionState.from(direct, 0, now, now - 1, 1))
            assertEquals(NetBirdConnectionState.UNKNOWN, OverlayProviderHealth.netBirdState(direct))
            assertNull(NetBirdPresentation.read(direct, now).mode)
            assertNull(path(direct))
            val legacy = NetBirdReportFixture.overlay(total = 1)
            legacy.getJSONObject("peer_state").put("tcp_path", impossible)
            assertNull(NetBirdPresentation.read(legacy, now).mode)
        }
    }

    @Test fun tcpPathAndSelectedProxyChangeIndependentlyOnScreen() {
        fun live(selected: String, path: JSONObject?) = selectedUpstream(selected).also {
            val peer = it.getJSONObject("peer_state").put("sampled_at", Instant.now().toString())
            if (path != null) peer.put("tcp_path", path)
        }
        val open = NetBirdReportFixture.tcpPath()
        val sample = mutableStateOf(live("edge-open", open))
        compose.setContent {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                NetBirdControls(sample.value) { _, _ -> error("unexpected command") }
            }
        }
        val transport = compose.onNodeWithTag("netbird-transport")
        val scope = compose.onNodeWithTag("netbird-transport-scope")
        val tcp = compose.onNodeWithTag("netbird-tcp-path")
        val note = compose.onNodeWithTag("netbird-tcp-note")
        transport.assertTextContains("Через VLESS: edge-open")
        scope.assertTextContains("Выбор группы для новых подключений")
        tcp.assertTextContains("Прокси - edge-open", substring = true)
        note.assertTextContains("не подтверждает вход в NetBird", substring = true)
        compose.runOnIdle { sample.value = live("edge-next", open) }
        transport.assertTextContains("Через VLESS: edge-next")
        tcp.assertTextContains("Открытые TCP-соединения NetBird на момент снимка - 1. Прокси - edge-open")
        compose.runOnIdle { sample.value = live("edge-next", NetBirdReportFixture.tcpPath("multiple", 2, "")) }
        transport.assertTextContains("Через VLESS: edge-next")
        tcp.assertTextContains("Открытые TCP-соединения NetBird на момент снимка - 2. Используются разные прокси")
        compose.runOnIdle { sample.value = live("edge-next", null) }
        transport.assertTextContains("Через VLESS: edge-next")
        tcp.assertDoesNotExist()
        scope.assertDoesNotExist()
        note.assertDoesNotExist()
        compose.runOnIdle { sample.value = live("edge-next", open) }
        tcp.assertTextContains("Прокси - edge-open", substring = true)
        compose.runOnIdle { sample.value = live("edge-next", open).put("snapshotAgeMs", 25_001) }
        transport.assertTextContains("Через VLESS: ожидание")
        tcp.assertDoesNotExist()
        scope.assertDoesNotExist()
        note.assertDoesNotExist()
    }

    @Test fun upstreamAndRelayWithdrawAndRecoverOnScreen() {
        fun live(proxy: String, connected: Int) = selectedUpstream(proxy, connected).also {
            it.getJSONObject("peer_state").put("sampled_at", Instant.now().toString())
            row(it).put("stats_valid", true).put("bytes_tx", 12).put("bytes_rx", 34)
        }
        val sample = mutableStateOf(live("edge-a", 1))
        compose.setContent {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                NetBirdControls(sample.value) { _, _ -> error("unexpected command") }
            }
        }
        val transport = compose.onNodeWithTag("netbird-transport")
        val relay = compose.onNodeWithTag("netbird-relay")
        val peer = compose.onNodeWithTag("netbird-peer-0")
        val history = compose.onNodeWithTag("netbird-result-0")
        val summary = compose.onNodeWithTag("overlay-peer-path")
        val counts = compose.onNodeWithTag("netbird-probe-counts")
        transport.assertTextContains("Через VLESS: edge-a")
        relay.assertTextContains("Серверы relay · подключено 1 из 2")
        peer.assertTextContains("подключён · relay", substring = true)
        fun direct(group: Any) = fresh().also {
            it.getJSONObject("peer_state").put("sampled_at", Instant.now().toString()).put("proxy_group", group)
        }
        compose.runOnIdle { sample.value = direct("auto") }
        transport.assertTextContains("Способ подключения: неизвестно")
        peer.assertTextContains("состояние неизвестно · путь н/д", substring = true)
        compose.runOnIdle { sample.value = direct("") }
        transport.assertTextContains("Подключение напрямую; relay используется как резерв")
        compose.runOnIdle { sample.value = live("edge-a", 1) }
        transport.assertTextContains("Через VLESS: edge-a")
        compose.runOnIdle { sample.value = JSONObject(sample.value.toString()).put("connectionState", "UNKNOWN") }
        transport.assertTextContains("Через VLESS: ожидание")
        relay.assertTextContains("Серверы relay · н/д")
        peer.assertTextContains("состояние неизвестно · путь н/д", substring = true)
            .assertTextContains("Отправлено н/д Б · получено н/д Б", substring = true)
        history.assertTextContains("есть ответ · 7 мс", substring = true)
        compose.runOnIdle { sample.value = live("edge-b", 2) }
        transport.assertTextContains("Через VLESS: edge-b")
        relay.assertTextContains("Серверы relay · подключено 2 из 2")
        peer.assertTextContains("подключён · relay", substring = true)
            .assertTextContains("Отправлено 12 Б · получено 34 Б", substring = true)

        // Leave the same status on screen across its receipt deadline. Neither
        // a provider read nor another composition from the parent is needed.
        val previous = compose.mainClock.autoAdvance
        try {
            compose.mainClock.autoAdvance = false
            compose.runOnIdle { sample.value = live("edge-c", 1).put("snapshotAgeMs", 24_000) }
            repeat(3) { compose.mainClock.advanceTimeByFrame() }
            transport.assertTextContains("Через VLESS: edge-c")
            summary.assertTextContains("есть подключённые пиры · relay", substring = true)
            counts.assertTextContains("Ответили 1", substring = true)
            compose.mainClock.advanceTimeBy(1_100)
            repeat(3) { compose.mainClock.advanceTimeByFrame() }
            transport.assertTextContains("Через VLESS: ожидание")
            relay.assertTextContains("Серверы relay · н/д")
            summary.assertTextContains("Пиры · путь неизвестен")
            peer.assertTextContains("состояние неизвестно · путь н/д", substring = true)
            history.assertTextContains("есть ответ · 7 мс", substring = true)
            counts.assertDoesNotExist()
            compose.onNodeWithTag("netbird-check-history").assertTextContains("Нет свежего отчёта о проверке")
            assertEquals("connected", row(sample.value).getString("state"))
            compose.runOnIdle { sample.value = live("edge-d", 1) }
            repeat(3) { compose.mainClock.advanceTimeByFrame() }
            peer.assertTextContains("подключён · relay", substring = true)
            counts.assertTextContains("Ответили 1", substring = true)
            compose.onNodeWithTag("netbird-check-history").assertDoesNotExist()
        } finally {
            compose.mainClock.autoAdvance = previous
        }
    }

    @Test fun peerScreenWithdrawsContradictoryPathAndRestoresConfirmedRelay() {
        fun live(mode: String, relay: Boolean = false) = fresh().also { value ->
            value.put("mode", mode).put("connectionState", if (mode == "vless") "VLESS" else "DIRECT")
            value.getJSONObject("peer_state").put("mode", mode).put("sampled_at", Instant.now().toString())
            if (relay) row(value).put("relayed", true).put("local_ice", "").put("remote_ice", "")
        }
        val sample = mutableStateOf(live("direct"))
        compose.setContent {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                NetBirdControls(sample.value) { _, _ -> error("unexpected command") }
            }
        }
        val summary = compose.onNodeWithTag("overlay-peer-path")
        val peer = compose.onNodeWithTag("netbird-peer-0")
        summary.assertTextContains("есть подключённые пиры · P2P", substring = true)
        peer.assertTextContains("подключён · P2P · ICE host → srflx", substring = true)
        compose.runOnIdle { sample.value = live("vless") }
        summary.assertTextContains("Пиры · путь неизвестен")
        peer.assertTextContains("подключён · путь н/д", substring = true)
        compose.runOnIdle { sample.value = live("vless", relay = true) }
        summary.assertTextContains("есть подключённые пиры · relay", substring = true)
        peer.assertTextContains("подключён · relay", substring = true)
        compose.runOnIdle { sample.value = live("direct").also { row(it).put("remote_ice", "relay") } }
        summary.assertTextContains("Пиры · путь неизвестен")
        peer.assertTextContains("подключён · путь н/д", substring = true)
    }

    @Test fun overlayHealthSummaryLimitsClaimsToCurrentPageAndClearsRetiredPeers() {
        val value = mutableStateOf(detailed(fresh(17, page = 1), OverlayTarget.FAILED))
        compose.setContent { androidx.compose.foundation.layout.Column { OverlayHealthSummary(value.value) } }
        compose.onNodeWithTag("overlay-network").assertTextContains("адрес назначен", substring = true)
        compose.onNodeWithTag("netbird-connection").assertTextContains("Управление и сигнализация доступны")
        compose.onNodeWithTag("overlay-peer-path").assertTextContains("Пиры на этой странице · есть подключённые пиры · P2P")
        compose.onNodeWithTag("netbird-assigned-target").assertTextContains("Назначенная цель NetBird · проверка не пройдена")
        compose.runOnIdle { value.value = detailed(fresh(), OverlayTarget.WORKING, age = 25_001) }
        compose.onNodeWithTag("netbird-connection").assertTextContains("Управление и сигнализация · нет свежих данных")
        compose.onNodeWithTag("overlay-peer-path").assertTextContains("Пиры · путь неизвестен")
        compose.onNodeWithTag("netbird-assigned-target").assertTextContains("Назначенная цель NetBird · нет свежей проверки")
        compose.runOnIdle { value.value = OverlayProviderHealth.details("tailscale") { error("unexpected read") } }
        compose.onNodeWithTag("overlay-network").assertDoesNotExist()
        compose.onNodeWithTag("overlay-peer-path").assertDoesNotExist()
    }

    @Test fun runningProfileEvidenceRequiresAReadyCurrentOwnerAndSuppressesRetiredRows() {
        fun ready(type: String) = ReadyConfig(8, EffectiveConfig.fromRendered(
            JSONObject("""{"outbounds":[{"type":"$type"}]}""")))
        val direct = ready("direct")
        assertEquals(false, direct.netBirdFor(8, true, true))
        assertEquals(true, ready("netbird").netBirdFor(8, true, true))
        assertNull(direct.netBirdFor(7, true, true))
        assertNull(direct.netBirdFor(8, false, true))
        assertNull(direct.netBirdFor(8, true, false))
        val previous = NetBirdReportFixture.overlay()
        previous.put("active", false)
        val absent = OverlaySnapshot.withProfile(previous, false)
        assertEquals(setOf("phase","active","configuredInRunningProfile"), absent.keys().asSequence().toSet())
        assertEquals(false, absent.getBoolean("configuredInRunningProfile"))
        assertFalse(absent.has("peer_state"))
        val live = NetBirdReportFixture.overlay()
        assertTrue(OverlaySnapshot.withProfile(live, false).isNull("configuredInRunningProfile"))
        assertTrue(live.has("peer_state"))
        assertTrue(OverlaySnapshot.withProfile(JSONObject(), null).isNull("configuredInRunningProfile"))
    }

    @Test fun registrationReceiptDoesNotOverrideAFailedOrStaleConnection() {
        fun failed(reason: String, age: Long = 0L) = JSONObject().put("active", true)
            .put("phase", "NeedsAction").put("reason", reason).put("snapshotAgeMs", age)
        val report = mutableStateOf(failed("identity_unavailable"))
        val confirmed = mutableStateOf(true)
        compose.setContent {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                LocalMeshRegistration(confirmed.value)
                NetBirdControls(report.value) { _, _ -> error("unexpected command") }
            }
        }
        val freshness = compose.onNodeWithTag("netbird-freshness")
        val localPeer = compose.onNodeWithTag("netbird-new-local-peer")
        val localAdvice = "Для нового пира в локальном профиле нужен файл от администратора с новым именем пира " +
            "и новым одноразовым ключом. Замены одного ключа недостаточно."
        compose.onNodeWithTag("local-mesh-registration").assertTextContains("ключ NetBird удалён после регистрации", substring = true)
        compose.onNodeWithTag("netbird-status").assertTextContains("требуется действие", substring = true)
        compose.onNodeWithTag("netbird-action-hint").assertTextContains("ключи этого пира", substring = true)
        localPeer.assertDoesNotExist()
        compose.runOnIdle { report.value = failed("enrollment_rejected") }
        compose.onNodeWithTag("netbird-action-hint").assertTextContains("Сервер отклонил", substring = true)
        freshness.assertTextContains("Данные о пирах сейчас недоступны.")
        localPeer.assertTextContains(localAdvice)
        compose.runOnIdle { report.value = failed("identity_unavailable", 25_001) }
        compose.onNodeWithTag("netbird-status").assertTextContains("нет свежих данных", substring = true)
        freshness.assertTextContains("Статус NetBird устарел или ещё не получен")
        localPeer.assertDoesNotExist()
        compose.onNodeWithTag("netbird-action-hint").assertDoesNotExist()
        compose.runOnIdle {
            confirmed.value = false
            report.value = failed("enrollment_required")
        }
        compose.onNodeWithTag("local-mesh-registration").assertTextContains(
            "Регистрация NetBird пока не подтверждена. Проверьте статус NetBird при включённом VPN.")
        compose.onNodeWithTag("netbird-action-hint").assertTextContains("нужна регистрация", substring = true)

        fun unconfirmed(mode: String, age: Long = 0L) = failed("enrollment_unconfirmed", age)
            .put("mode", mode).put("configuredInRunningProfile", true).put("connectionState", "NEEDS_ACTION")
        val hint = compose.onNodeWithTag("netbird-action-hint")
        for (mode in listOf("direct", "vless")) {
            compose.runOnIdle { report.value = unconfirmed(mode) }
            compose.onNodeWithTag("netbird-transport").assertTextContains(
                if (mode == "direct") "напрямую" else "Через VLESS", substring = true)
            hint.assertTextContains("Регистрация NetBird не подтверждена. Одноразовый ключ повторно не отправляется. " +
                "Попросите администратора проверить пир и при необходимости выдать новую привязку.")
            freshness.assertTextContains("Данные о пирах сейчас недоступны.")
            localPeer.assertTextContains(localAdvice)
            compose.runOnIdle { report.value = unconfirmed(mode, 25_001) }
            hint.assertDoesNotExist()
            localPeer.assertDoesNotExist()
            freshness.assertTextContains("Статус NetBird устарел или ещё не получен")
        }
        // A fresh receipt may outlive its network, owner or registration attempt.
        for (snapshot in listOf(
            unconfirmed("direct").put("connectionState", "UNKNOWN"),
            unconfirmed("direct").put("reason", "enrollment_rejected").put("connectionState", "UNKNOWN"),
            unconfirmed("vless").put("configuredInRunningProfile", JSONObject.NULL),
            unconfirmed("direct").put("active", false),
            unconfirmed("vless").put("phase", "Recovering").put("connectionState", "RECOVERING"),
            unconfirmed("direct").put("phase", "Started").put("connectionState", "DIRECT"),
        )) {
            compose.runOnIdle { report.value = snapshot }
            hint.assertDoesNotExist()
            localPeer.assertDoesNotExist()
        }
        compose.runOnIdle { report.value = failed("enrollment_rejected") }
        hint.assertTextContains("Сервер отклонил регистрацию или вход. Попросите администратора проверить доступ пира.")
    }

    @Test fun profileWithoutNetBirdHasOneExplanationAndConfiguredModuleKeepsItsControls() {
        val report = mutableStateOf(OverlaySnapshot.withProfile(JSONObject(), false))
        compose.setContent { NetBirdControls(report.value) { _, _ -> error("unexpected command") } }
        compose.onNodeWithTag("netbird-profile-absent").assertTextContains("В текущей конфигурации VPN нет NetBird")
        for (tag in listOf("netbird-diagnose","netbird-peers-counts","netbird-connection"))
            compose.onNodeWithTag(tag).assertDoesNotExist()

        compose.runOnIdle { report.value = OverlaySnapshot.withProfile(NetBirdReportFixture.overlay(), true) }
        compose.onNodeWithTag("netbird-profile-absent").assertDoesNotExist()
        compose.onNodeWithTag("netbird-diagnose").assertExists()
        compose.onNodeWithTag("netbird-peers-counts").assertExists()
        compose.runOnIdle { report.value = JSONObject().put("phase", "Unknown") }
        compose.onNodeWithTag("netbird-profile-absent").assertDoesNotExist()
        compose.onNodeWithTag("netbird-status").assertExists()
    }

    @Test fun mainConnectionUsesFreshScopedControlChannelsWithoutPromotingPeerResults() {
        val now = NetBirdReportFixture.NOW
        val overlay = NetBirdReportFixture.overlay().put("phase", "Started")
        val peer = overlay.getJSONObject("peer_state").put("connection_unknown", false)
        fun state(age: Long = 0, since: Long = now - 30_000, elapsed: Long = 30_000) =
            NetBirdConnectionState.from(overlay, age, now, since, elapsed)
        assertEquals(NetBirdConnectionState.DIRECT, state())
        peer.put("proxy_group", "auto").put("selected_proxy", "edge-a")
        overlay.put("mode", "vless")
        peer.put("mode", "vless")
        assertEquals(NetBirdConnectionState.VLESS, state())
        peer.put("mode", "direct").put("proxy_group", "").put("selected_proxy", "")
        overlay.put("mode", "direct")
        peer.put("peers", org.json.JSONArray().put(JSONObject().put("state", "disconnected")))
        overlay.getJSONObject("diagnostics").put("state", "unavailable")
        assertEquals(NetBirdConnectionState.DIRECT, state())
        peer.put("mode", "vless")
        assertEquals(NetBirdConnectionState.CONTROL, state())
        overlay.put("mode", "vless")
        assertEquals(NetBirdConnectionState.VLESS, state())
        peer.put("signal_connected", false)
        assertEquals(NetBirdConnectionState.NO_SIGNAL, state())
        peer.put("management_connected", false)
        assertEquals(NetBirdConnectionState.NO_CONTROL, state())
        peer.put("signal_connected", true)
        assertEquals(NetBirdConnectionState.NO_MANAGEMENT, state())
        peer.put("connection_unknown", true)
        assertEquals(NetBirdConnectionState.UNKNOWN, state())
        peer.put("connection_unknown", false)
        for (sample in listOf(now + 1, now - 25_001, now - 30_000)) {
            peer.put("sampled_at", Instant.ofEpochMilli(sample).toString())
            assertEquals(NetBirdConnectionState.UNKNOWN, state())
        }
        peer.put("sampled_at", Instant.ofEpochMilli(now - 5).toString())
        assertEquals(NetBirdConnectionState.UNKNOWN, state(since = now - 5))
        assertEquals(NetBirdConnectionState.UNKNOWN, state(elapsed = 4))
        assertEquals(NetBirdConnectionState.UNKNOWN, state(age = 25_001))
        assertEquals(NetBirdConnectionState.UNKNOWN, state(age = -1))
        assertEquals(NetBirdConnectionState.NO_MANAGEMENT, state(age = 5, since = now - 6, elapsed = 5))
        overlay.put("phase", "NeedsAction")
        assertEquals(NetBirdConnectionState.NEEDS_ACTION, state())
        overlay.put("phase", "Recovering")
        assertEquals(NetBirdConnectionState.RECOVERING, state())
        overlay.put("phase", "Starting")
        assertEquals(NetBirdConnectionState.STARTING, state())
        overlay.put("phase", "Off").put("active", false)
        assertEquals(NetBirdConnectionState.OFF, state())
    }

    @Test fun statusDoesNotReuseOverlayObservationFromAnotherGenerationOrPhysicalNetwork() {
        val previous = ReadyConfig.current
        try {
            val active = ReadyConfig(8, EffectiveConfig.fromRendered(JSONObject("""{"outbounds":[{"type":"netbird"}]}""")))
            ReadyConfig.publish(active)
            OverlaySnapshot.clear()
            val data = JSONObject().put("active", true).put("phase", "NeedsAction")
            OverlaySnapshot.update(data.toString(), 8, 12)
            fun read(generation: Long, epoch: Long) = OverlaySnapshot.forStatus(generation, epoch, true, true)
            fun assertUnknown(report: JSONObject, declared: Boolean) {
                val fields = mutableSetOf("phase", "configuredInRunningProfile")
                if (declared) {
                    fields.add("connectionState")
                    assertTrue(report.getBoolean("configuredInRunningProfile"))
                    assertEquals("UNKNOWN", report.getString("connectionState"))
                } else assertTrue(report.isNull("configuredInRunningProfile"))
                assertEquals(fields, report.keys().asSequence().toSet())
                assertEquals("Unknown", report.getString("phase"))
                assertNull(NetBirdPresentation.read(report).probePage)
            }
            assertEquals("NEEDS_ACTION", read(8, 12).getString("connectionState"))

            val full = NetBirdReportFixture.overlay(total = 1).put("phase", "Started").put("mode", "vless")
            full.getJSONObject("peer_state").put("mode", "vless").put("connection_unknown", false)
                .put("selected_proxy", "edge-open").put("tcp_path", NetBirdReportFixture.tcpPath())
            OverlaySnapshot.update(full.toString(), 8, 12)
            fun assertCurrent() {
                val report = read(8, 12)
                assertTrue(report.getBoolean("configuredInRunningProfile"))
                assertEquals("vless", report.getString("mode"))
                val peers = report.getJSONObject("peer_state")
                assertEquals(1, peers.getJSONArray("peers").length())
                assertEquals("edge-open", peers.getJSONObject("tcp_path").getString("proxy"))
                assertEquals("completed", report.getJSONObject("diagnostics").getString("state"))
                assertEquals(1, NetBirdPresentation.read(report, NetBirdReportFixture.NOW).probePage?.replies)
            }
            assertCurrent()
            assertUnknown(read(8, 13), true)
            assertUnknown(read(9, 12), false)
            assertUnknown(OverlaySnapshot.forStatus(8, 12, false, true), false)
            assertUnknown(OverlaySnapshot.forStatus(8, 12, true, false), false)
            assertCurrent()

            ReadyConfig.publish(ReadyConfig(8, active.summary))
            assertUnknown(read(8, 12), true)
            OverlaySnapshot.update(full.toString(), 8, 12)
            assertCurrent()
            OverlaySnapshot.clear()
            assertUnknown(read(8, 12), true)
            OverlaySnapshot.update(data.toString(), 7, 12)
            assertUnknown(read(8, 12), true)
            ReadyConfig.publish(ReadyConfig(8, EffectiveConfig.fromRendered(
                JSONObject("""{"outbounds":[{"type":"direct"}]}"""))))
            val absent = read(8, 12)
            assertEquals("Off", absent.getString("phase"))
            assertFalse(absent.getBoolean("configuredInRunningProfile"))
            assertFalse(absent.has("peer_state"))
            assertFalse(absent.has("diagnostics"))
        } finally {
            OverlaySnapshot.clear()
            ReadyConfig.publish(previous)
        }
    }

    @Test fun primaryScreenShowsOverlayLimitationAlongsideRunningVPN() {
        fun status(configured: Boolean?, connection: String) = JSONObject()
            .put("desiredOn", true).put("engineActive", true).put("engineStateKnown", true).put("phase", "Online")
            .put("netbird", JSONObject().put("configuredInRunningProfile", configured ?: JSONObject.NULL)
                .put("connectionState", connection))
        val snapshot = mutableStateOf(status(true, "NO_MANAGEMENT"))
        compose.setContent { VpnStatusSummary(snapshot.value, true, false) }
        val overlay = compose.onNodeWithTag("vpn-netbird-summary")
        compose.onNodeWithTag("vpn-status").assertTextContains("Работает")
        overlay.assertTextContains("NetBird · сервер управления недоступен")
        compose.runOnIdle { snapshot.value = status(true, "VLESS") }
        overlay.assertTextContains("NetBird через VLESS · управление и сигнализация доступны")
        fun live(age: Long) = status(true, "DIRECT").put("netbird", fresh().put("snapshotAgeMs", age).also {
            it.getJSONObject("peer_state").put("sampled_at", Instant.now().toString())
        })
        compose.runOnIdle { snapshot.value = live(25_001) }
        overlay.assertTextContains("NetBird · ждём свежие данные")
        compose.runOnIdle { snapshot.value = live(0) }
        overlay.assertTextContains("NetBird напрямую · управление и сигнализация доступны")
        for (invalid in listOf("edge-a", JSONObject.NULL)) {
            compose.runOnIdle {
                snapshot.value = live(0).also {
                    it.getJSONObject("netbird").getJSONObject("peer_state").put("selected_proxy", invalid)
                }
            }
            overlay.assertTextContains("NetBird · ждём свежие данные")
            compose.onNodeWithTag("vpn-status").assertTextContains("Работает")
            compose.runOnIdle { snapshot.value = live(0) }
            overlay.assertTextContains("NetBird напрямую · управление и сигнализация доступны")
        }
        compose.runOnIdle { snapshot.value = status(true, "future-state") }
        overlay.assertTextContains("NetBird · ждём свежие данные")
        compose.runOnIdle { snapshot.value = status(false, "DIRECT") }
        overlay.assertDoesNotExist()
        compose.runOnIdle { snapshot.value = status(null, "DIRECT") }
        overlay.assertDoesNotExist()
        compose.runOnIdle { snapshot.value = status(true, "DIRECT").put("desiredOn", false) }
        overlay.assertDoesNotExist()
        compose.runOnIdle { snapshot.value = status(true, "DIRECT").put("engineStateKnown", false) }
        overlay.assertDoesNotExist()
    }
}
