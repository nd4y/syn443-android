package io.syn443.android

import io.syn443.android.vpn.NetBirdPresentation
import io.syn443.android.vpn.OverlaySnapshot
import io.syn443.android.vpn.OverlayTarget
import io.syn443.recovery.RouteEvidence
import java.time.Instant
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

/** Synthetic bounded reports only; no SDK, identity, provider or network access. */
internal object NetBirdReportFixture {
    const val NOW = 1_800_000_000_000L

    fun tcpPath(state: String = "single", count: Int = 1, proxy: String = "edge-open") =
        JSONObject().put("state", state).put("count", count).put("proxy", proxy)

    fun peerService(result: Any = "connected", age: Long = 0, total: Int = 1): JSONObject =
        overlay(total = total).put("phase", "Started").put("configuredInRunningProfile", true)
            .put("connectionState", "DIRECT").also { value ->
                value.getJSONObject("peer_state").put("connection_unknown", false).put("label_limit", 256)
                value.getJSONObject("diagnostics").put("peer_service", result)
                    .put("started", Instant.ofEpochMilli(NOW - age - 500).toString())
                    .put("finished", Instant.ofEpochMilli(NOW - age).toString())
            }

    fun resourceHealth(state: String, vararg checks: Pair<String, String>): JSONObject {
        val entries = JSONArray()
        for ((method, result) in checks) entries.put(JSONObject().put("method", method).put("state", result))
        val row = JSONObject().put("type", "netbird").put("configured", true).put("ageMs", 0)
            .put("state", state).put("checkPending", false).put("resourceChecks", entries)
        return JSONObject().put("routes", JSONArray().put(row))
    }

    fun overlay(total: Int = 40, retained: Int = minOf(total, 1024), peerPage: Int = 0, diagnosticPage: Int = 0,
        peerRequest: String = "", diagnosticRequest: String = ""): JSONObject {
        fun section(page: Int, request: String, diagnostics: Boolean): JSONObject {
            val shown = minOf(16, maxOf(0, retained - page * 16))
            val rows = JSONArray()
            repeat(shown) { offset ->
                val index = page * 16 + offset
                rows.put(JSONObject().put("fqdn", "synthetic-$index.example.invalid").put("ip", "192.0.2.7")
                    .put("ip_valid", true).put("fqdn_truncated", false)
                    .put("state", if (diagnostics) "reply" else "connected").put("relayed", false).put("rtt_ms", 7))
            }
            val value = JSONObject().put(if (diagnostics) "results" else "peers", rows).put("metadata_unknown", false)
                .put("view", JSONObject().put("page", page).put("page_size", 16).put("total", total)
                    .put("retained", retained).put("shown", shown).put("omitted", total - retained)
                    .put("pages", (retained + 15) / 16).put("request", request))
            if (diagnostics) value.put("state", if (total == retained) "completed" else "partial")
                .put("stale", false).put("coverage", JSONObject().put("total", total).put("planned", retained)
                    .put("checked", retained).put("unprobed", total - retained).put("omitted", total - retained))
            else value.put("active", true).put("mode", "direct").put("selected_proxy", "")
                .put("management_connected", true).put("signal_connected", true)
                .put("sampled_at", Instant.ofEpochMilli(NOW).toString())
            return value
        }
        return JSONObject().put("active", true).put("phase", "Connected").put("mode", "direct")
            .put("snapshotAgeMs", 0).put("peer_state", section(peerPage, peerRequest, false))
            .put("diagnostics", section(diagnosticPage, diagnosticRequest, true))
    }
}

class NetBirdReportTest {
    private fun read(value: JSONObject) = NetBirdPresentation.read(value, NetBirdReportFixture.NOW)

    @Test fun peerServiceRequiresScopedFreshTerminalEvidence() {
        val ready = NetBirdPresentation.PeerService.READY
        val connected = NetBirdPresentation.PeerService.CONNECTED
        assertNull(read(NetBirdReportFixture.overlay()).peerService)
        for (invalid in listOf("private.example.invalid", "CONNECTED", true, 1, JSONObject.NULL, JSONObject()))
            assertNull(read(NetBirdReportFixture.peerService(invalid)).peerService)
        val empty = NetBirdReportFixture.peerService("ready", total = 0)
        empty.getJSONObject("diagnostics").put("state", "unavailable").put("metadata_unknown", true)
        assertEquals(ready, read(empty).peerService)
        assertNull(ready.label)
        for (phase in listOf("preparing", "running")) {
            val pending = NetBirdReportFixture.peerService("pending")
            pending.getJSONObject("diagnostics").put("state", phase).remove("finished")
            assertEquals(NetBirdPresentation.PeerService.PENDING, read(pending).peerService)
            pending.getJSONObject("diagnostics").put("state", "completed")
            assertEquals(ready, read(pending).peerService)
        }
        for (result in listOf(connected, NetBirdPresentation.PeerService.UNCONFIRMED,
            NetBirdPresentation.PeerService.NOT_ASSIGNED, NetBirdPresentation.PeerService.UNAVAILABLE)) {
            for (age in listOf(0L, 60_000L)) {
                val value = NetBirdReportFixture.peerService(result.wire, age)
                assertEquals(result, read(value).peerService)
                val job = value.getJSONObject("diagnostics").put("state", "partial")
                job.getJSONArray("results").getJSONObject(0).put("state", "no_reply")
                assertEquals(result, read(value).peerService)
                assertEquals(1, read(value).probePage?.noReply)
            }
            for (age in listOf(-1L, 60_001L))
                assertEquals(ready, read(NetBirdReportFixture.peerService(result.wire, age)).peerService)
        }
        val viaProxy = NetBirdReportFixture.peerService().put("mode", "vless").put("connectionState", "VLESS")
        viaProxy.getJSONObject("peer_state").put("mode", "vless").put("selected_proxy", "synthetic-edge")
        assertEquals(connected, read(viaProxy).peerService)
        assertEquals(connected, read(NetBirdReportFixture.peerService(total = 1024)).peerService)
        assertEquals(ready, read(NetBirdReportFixture.peerService(total = 1025)).peerService)
        assertEquals(NetBirdPresentation.PeerService.UNAVAILABLE,
            read(NetBirdReportFixture.peerService("unavailable", total = 1025)).peerService)
    }

    @Test fun peerServiceWithdrawsOnNetworkLossAndInvalidMetadata() {
        fun rejected(edit: (JSONObject) -> Unit) {
            val report = read(NetBirdReportFixture.peerService().also(edit))
            assertNull(report.peerService?.label)
        }
        for (name in listOf("configuredInRunningProfile", "connectionState", "snapshotAgeMs", "active", "mode"))
            rejected { it.remove(name) }
        rejected { it.put("active", false) }
        rejected { it.put("connectionState", "UNKNOWN") }
        rejected { it.put("phase", "Recovering") }
        rejected { it.put("last_failure", "unavailable") }
        rejected { it.put("last_failure", JSONObject.NULL) }
        rejected { it.put("last_failure_truncated", true) }
        rejected { it.put("connectionState", "NO_MANAGEMENT").getJSONObject("peer_state").put("management_connected", false) }
        rejected { it.put("snapshotAgeMs", 25_001) }
        rejected { it.getJSONObject("peer_state").put("sampled_at",
            Instant.ofEpochMilli(NetBirdReportFixture.NOW - 25_001).toString()) }
        rejected { it.put("connectionState", "NO_SIGNAL").getJSONObject("peer_state").put("signal_connected", false) }
        rejected { it.getJSONObject("peer_state").put("connection_unknown", true) }
        for (section in listOf("peer_state", "diagnostics")) {
            rejected { it.getJSONObject(section).remove("metadata_unknown") }
            rejected { it.getJSONObject(section).put("metadata_unknown", true) }
            rejected { it.getJSONObject(section).put("metadata_unknown", "false") }
        }
        for (field in listOf("stale", "started", "finished", "coverage", "view"))
            rejected { it.getJSONObject("diagnostics").remove(field) }
        for (phase in listOf("preparing", "running", "cancelled", "unavailable", "no_peers", "unknown"))
            rejected { it.getJSONObject("diagnostics").put("state", phase) }
        for (stale in listOf(true, "false", 0))
            rejected { it.getJSONObject("diagnostics").put("stale", stale) }
        for (time in listOf("invalid", Instant.EPOCH.toString(), NetBirdReportFixture.NOW,
            Instant.ofEpochMilli(NetBirdReportFixture.NOW - 501).toString()))
            rejected { it.getJSONObject("diagnostics").put("finished", time) }
        for (peer in listOf(false, true)) {
            val expired = NetBirdPresentation.read(NetBirdReportFixture.peerService(), NetBirdReportFixture.NOW,
                peerExpired = peer, snapshotExpired = !peer)
            assertNull(expired.peerService)
        }
    }

    @Test fun assignedResourceChecksRequireOrderedOutcomesMatchingTheFreshRoute() {
        val passing = NetBirdReportFixture.resourceHealth("working", "tcp" to "passed", "ssh_banner" to "passed",
            "tls" to "passed", "https_204" to "passed")
        val row = passing.getJSONArray("routes").getJSONObject(0)
        row.put("ageMs", RouteEvidence.DEFAULT_TTL_MS)
        val healthy = NetBirdPresentation.resources(passing)
        assertEquals(OverlayTarget.WORKING, healthy.target)
        assertTrue(healthy.multiple)
        assertEquals(listOf("1. Соединение TCP · проверка пройдена", "2. Приветствие SSH · проверка пройдена",
            "3. Соединение TLS · проверка пройдена", "4. Ответ HTTPS 204 · проверка пройдена"), healthy.lines)
        // The entire ordered batch has one observation. The source clock
        // includes time spent delivering or redisplaying the same JSON.
        val captured = 500_000L
        val timed = JSONObject(passing.toString()).put("snapshotElapsedMs", captured)
        val exact = NetBirdPresentation.resources(timed, captured)
        assertEquals(healthy.lines, exact.lines)
        assertEquals(captured + 1, exact.expiresAtMs)
        val stale = NetBirdPresentation.resources(timed, captured + 1)
        assertEquals(OverlayTarget.UNKNOWN, stale.target)
        assertTrue(stale.lines.isEmpty())
        assertNull(stale.expiresAtMs)
        // Summary readers share the screen's timestamp validation.
        val future = JSONObject(timed.toString()).put("snapshotElapsedMs", Long.MAX_VALUE)
        assertEquals(OverlayTarget.UNKNOWN, NetBirdPresentation.target(future))
        assertEquals(OverlayTarget.UNKNOWN.label, NetBirdPresentation.resourceStatus(future))
        for (invalid in listOf(JSONObject.NULL, false, "500000", -1, 119_999, captured + 1, Long.MAX_VALUE)) {
            val invalidView = NetBirdPresentation.resources(timed.put("snapshotElapsedMs", invalid), captured)
            assertEquals(OverlayTarget.UNKNOWN, invalidView.target)
            assertTrue(invalidView.lines.isEmpty())
            assertNull(invalidView.legacyLifetimeMs)
        }
        timed.put("snapshotElapsedMs", captured)
        val batch = timed.getJSONArray("routes").getJSONObject(0)
        batch.put("ageMs", 119_000)
        timed.getJSONArray("routes").put(JSONObject().put("type", "direct").put("ageMs", 0))
        assertEquals(captured + 1_001, NetBirdPresentation.resources(timed, captured + 999).expiresAtMs)
        assertEquals(OverlayTarget.WORKING, NetBirdPresentation.resources(timed, captured + 1_000).target)
        assertEquals(OverlayTarget.UNKNOWN, NetBirdPresentation.resources(timed, captured + 1_001).target)
        batch.put("state", "incomplete")
        assertEquals(OverlayTarget.INCOMPLETE, NetBirdPresentation.resources(timed, captured + 1_000).target)
        assertEquals(OverlayTarget.UNKNOWN, NetBirdPresentation.resources(timed, captured + 1_001).target)
        batch.put("checkPending", true)
        val pending = NetBirdPresentation.resources(timed, captured + 1_001)
        assertEquals(OverlayTarget.PENDING, pending.target)
        assertNull(pending.expiresAtMs)
        assertNull(pending.legacyLifetimeMs)
        // An older report has no source timestamp. Keep only the remaining budget.
        assertEquals(1L, healthy.legacyLifetimeMs)
        for ((field, value) in listOf("ageMs" to RouteEvidence.DEFAULT_TTL_MS + 1, "ageMs" to -1, "ageMs" to "0",
            "checkPending" to true, "checkPending" to "false", "configured" to false, "type" to "direct",
            "state" to "incomplete", "state" to "checking", "state" to "failed")) {
            val changed = JSONObject(passing.toString())
            changed.getJSONArray("routes").getJSONObject(0).put(field, value)
            assertTrue(NetBirdPresentation.resources(changed).lines.isEmpty())
        }
        passing.getJSONArray("routes").put(row)
        assertTrue(NetBirdPresentation.resources(passing).lines.isEmpty())

        val mixed = NetBirdReportFixture.resourceHealth("failed", "https_status" to "passed", "https_body" to "failed",
            "https_exit_ip" to "skipped", "https_exit_country" to "skipped")
        val failed = NetBirdPresentation.resources(mixed)
        assertEquals(OverlayTarget.FAILED, failed.target)
        assertEquals(listOf("1. Код ответа HTTPS · проверка пройдена", "2. Содержимое ответа HTTPS · проверка не пройдена",
            "3. IP выхода по HTTPS · проверка пропущена", "4. Страна выхода по HTTPS · проверка пропущена"), failed.lines)
        fun outcomes(state: String, vararg results: String) = NetBirdPresentation.resources(
            NetBirdReportFixture.resourceHealth(state, *results.map { "tcp" to it }.toTypedArray())).lines
        assertEquals(2, outcomes("failed", "failed", "skipped").size)
        assertEquals(2, outcomes("failed", "passed", "failed").size)
        assertTrue(outcomes("working", "passed", "failed").isEmpty())
        assertTrue(outcomes("working", "passed", "skipped").isEmpty())
        assertTrue(outcomes("failed", "failed", "passed").isEmpty())
        assertTrue(outcomes("failed", "skipped", "failed").isEmpty())
        assertTrue(outcomes("failed", "failed", "failed").isEmpty())
        assertTrue(outcomes("failed", "failed", "skipped", "passed").isEmpty())
    }

    @Test fun assignedResourceChecksRejectMalformedRowsAndUnknownMethods() {
        val health = NetBirdReportFixture.resourceHealth("working", "tcp" to "passed", "tls" to "passed")
        val row = health.getJSONArray("routes").getJSONObject(0)
        val item = JSONObject().put("method", "tls").put("state", "passed")
        fun reject(value: Any) {
            row.put("resourceChecks", value)
            val view = NetBirdPresentation.resources(health)
            assertTrue(view.lines.isEmpty())
            assertEquals(OverlayTarget.WORKING, view.target)
        }
        reject(JSONObject.NULL)
        reject("[]")
        for (count in listOf(0, 1, 5)) reject(JSONArray().apply { repeat(count) { put(item) } })
        for (bad in listOf(JSONObject.NULL, "untrusted", JSONArray(), JSONObject(),
            JSONObject().put("method", "tcp").put("result", "passed"),
            JSONObject().put("method", 123).put("state", "passed"),
            JSONObject().put("method", "https").put("state", "passed"),
            JSONObject().put("method", "TCP").put("state", "passed"),
            JSONObject().put("method", "tls").put("state", true),
            JSONObject().put("method", "tls").put("state", "future"),
            JSONObject(item.toString()).put("target", "private.example.invalid"))) {
            reject(JSONArray().put(item).put(bad))
        }
        row.remove("resourceChecks")
        assertFalse(NetBirdPresentation.resources(health).multiple)
        assertEquals("проверка пройдена", NetBirdPresentation.resourceStatus(health))
    }

    @Test fun selectedVlessLeafNeedsFreshActiveAndConsistentConnectionEvidence() {
        fun sample(): JSONObject = NetBirdReportFixture.overlay(total = 2).put("mode", "vless").also {
            it.getJSONObject("peer_state").put("mode", "vless").put("proxy_group", "auto")
                .put("selected_proxy", "edge-a")
        }
        val current = sample()
        assertEquals("edge-a", read(current).proxy)
        current.put("snapshotAgeMs", 25_001)
        assertNull(read(current).proxy)
        assertEquals("Через VLESS: ожидание", read(current).transport)
        assertNull(read(sample().put("active", false)).proxy)
        assertNull(read(sample().put("mode", "direct")).proxy)
        for ((field, bad) in listOf(
            "connection_unknown" to true, "connection_unknown" to "false", "mode" to "direct",
            "active" to false, "sampled_at" to Instant.ofEpochMilli(NetBirdReportFixture.NOW - 25_001).toString(),
            "selected_proxy" to "", "selected_proxy" to " ", "selected_proxy" to "a\u0085b",
            "selected_proxy" to "x".repeat(97), "selected_proxy" to JSONObject.NULL,
        )) {
            val value = sample()
            value.getJSONObject("peer_state").put(field, bad)
            val parsed = read(value)
            assertNull(parsed.proxy)
            assertFalse(parsed.transport.contains("edge-a"))
            assertFalse(parsed.transport.contains("auto"))
            assertEquals(2, parsed.peers.rows.size)
        }
        val fresh = sample()
        fresh.getJSONObject("peer_state").put("selected_proxy", "edge-b")
        assertEquals("edge-b", read(fresh).proxy)
    }

    private fun vlessWithPath(path: Any = NetBirdReportFixture.tcpPath()) =
        NetBirdReportFixture.overlay(total = 1).put("mode", "vless").also {
            it.getJSONObject("peer_state").put("mode", "vless").put("proxy_group", "auto")
                .put("selected_proxy", "edge-next").put("tcp_path", path)
                .getJSONArray("peers").getJSONObject(0).put("relayed", true)
        }

    @Test fun selectedProxyAndObservedTcpPathRemainIndependent() {
        val overlay = vlessWithPath()
        val peer = overlay.getJSONObject("peer_state")
        val open = checkNotNull(read(overlay).tcpPathLabel)
        assertTrue(open.contains("edge-open"))
        assertFalse(open.contains("edge-next"))
        assertEquals("Через VLESS: edge-next", read(overlay).transport)
        assertFalse(read(overlay).toString().contains("edge-open"))
        peer.put("selected_proxy", "edge-new")
        assertEquals("edge-new", read(overlay).proxy)
        assertEquals(open, read(overlay).tcpPathLabel)
        peer.remove("selected_proxy")
        assertNull(read(overlay).proxy)
        assertEquals(open, read(overlay).tcpPathLabel)
        peer.put("selected_proxy", "edge-new")
        fun label(state: String, count: Int): String {
            peer.put("tcp_path", NetBirdReportFixture.tcpPath(state, count, ""))
            return checkNotNull(read(overlay).tcpPathLabel).also {
                assertFalse(it.contains("edge-"))
                assertEquals("edge-new", read(overlay).proxy)
            }
        }
        assertTrue(label("idle", 0).contains(" - 0. Ожидание подключения"))
        assertTrue(label("multiple", 2).contains("Используются разные прокси"))
        assertTrue(label("multiple", 65_535).contains("65535"))
        val unknown = label("unknown", 0)
        assertTrue(unknown.contains("количество неизвестно. Данные о прокси недоступны"))
        assertFalse(unknown.any(Char::isDigit))
        assertTrue(label("unknown", 3).contains(" - 3. Данные о прокси недоступны"))
        peer.put("tcp_path", NetBirdReportFixture.tcpPath().put("count", 65_535L))
        assertTrue(checkNotNull(read(overlay).tcpPathLabel).contains("65535"))
        peer.remove("tcp_path")
        assertNull(read(overlay).tcpPathLabel)
        assertEquals("edge-new", read(overlay).proxy)
        overlay.put("tcp_path", NetBirdReportFixture.tcpPath())
        overlay.getJSONObject("diagnostics").put("tcp_path", NetBirdReportFixture.tcpPath())
        assertNull(read(overlay).tcpPathLabel)
        assertNull(read(vlessWithPath().also { it.remove("mode") }).tcpPathLabel)
        for (field in listOf("management_connected", "signal_connected")) {
            val legacy = vlessWithPath()
            val state = legacy.getJSONObject("peer_state")
            state.remove("metadata_unknown")
            state.put(field, false)
            assertEquals(open, read(legacy).tcpPathLabel)
            state.put(field, "false")
            assertNull(read(legacy).tcpPathLabel)
            state.remove(field)
            assertNull(read(legacy).tcpPathLabel)
        }
    }

    @Test fun tcpPathRejectsMalformedOrInconsistentSocketEvidence() {
        fun reject(value: Any) {
            val report = read(vlessWithPath(value))
            assertNull(report.tcpPathLabel)
            assertEquals("edge-next", report.proxy)
        }
        for (bad in listOf(JSONObject.NULL, false, "single", JSONArray(), JSONObject(),
            NetBirdReportFixture.tcpPath().put("extra", "ignored"),
            NetBirdReportFixture.tcpPath("idle", 1, ""), NetBirdReportFixture.tcpPath("single", 0),
            NetBirdReportFixture.tcpPath("multiple", 1, ""), NetBirdReportFixture.tcpPath("unknown", -1, ""),
            NetBirdReportFixture.tcpPath("idle", 0), NetBirdReportFixture.tcpPath("multiple", 2),
            NetBirdReportFixture.tcpPath("unknown", 1), NetBirdReportFixture.tcpPath("SINGLE"),
        )) reject(bad)
        for (key in listOf("state", "count", "proxy")) {
            reject(NetBirdReportFixture.tcpPath().also { it.remove(key) })
            for (bad in listOf(JSONObject.NULL, false, JSONObject(), JSONArray(), 1.0)) {
                reject(NetBirdReportFixture.tcpPath().put(key, bad))
            }
        }
        for (bad in listOf("1", 1.5, -1, 65_536, 4_294_967_297L, Long.MAX_VALUE)) {
            reject(NetBirdReportFixture.tcpPath().put("count", bad))
        }
        for (bad in listOf("", " ", 1, true)) reject(NetBirdReportFixture.tcpPath().put("proxy", bad))
    }

    @Test fun tcpPathAndSelectionRespectUtf8ByteBoundaries() {
        fun report(selected: String, open: String, limit: Any? = null): NetBirdPresentation.Report {
            val overlay = vlessWithPath(NetBirdReportFixture.tcpPath(proxy = open))
            val peer = overlay.getJSONObject("peer_state").put("selected_proxy", selected)
            if (limit != null) peer.put("label_limit", limit)
            return read(overlay)
        }
        val ordinary = "я".repeat(48)
        val extended = "\uD83C\uDF10".repeat(64)
        for ((limit, label) in listOf<Pair<Any?, String>>(null to ordinary, 256 to extended, 256L to extended)) {
            val exact = report(label, label, limit)
            assertEquals(label, exact.proxy)
            assertTrue(checkNotNull(exact.tcpPathLabel).contains(label))
            for (bad in listOf(label + "x", "a\u0000b", "a\u0085b", "\uD800x", "x\uDC00")) {
                val badOpen = report(label, bad, limit)
                assertNull(badOpen.tcpPathLabel)
                assertEquals(label, badOpen.proxy)
                val badSelection = report(bad, label, limit)
                assertNull(badSelection.proxy)
                assertEquals(exact.tcpPathLabel, badSelection.tcpPathLabel)
            }
        }
        for (limit in listOf(null, "256", 256.0, true, JSONObject.NULL, 97, 255, 257, 4_294_967_552L)) {
            val invalid = report(ordinary + "x", ordinary + "x", limit)
            assertNull(invalid.proxy)
            assertNull(invalid.tcpPathLabel)
        }
    }

    @Test fun unknownConnectionFieldsNeverBecomeDisconnectedZeroPeersOrVless() {
        val unknown = read(JSONObject())
        assertNull(unknown.active); assertNull(unknown.management); assertNull(unknown.signal)
        assertNull(unknown.peers.reported); assertNull(unknown.peers.view)
        assertEquals("Cloud: н/д; signal: н/д", unknown.connection)
        assertEquals("Способ подключения: неизвестно", unknown.transport)
        assertFalse(unknown.canDiagnose)
        for (bad in listOf("true", 1, JSONObject.NULL, JSONObject())) {
            val value = NetBirdReportFixture.overlay(total = 2)
            value.put("active", bad).put("mode", bad)
            value.getJSONObject("peer_state").put("management_connected", bad).put("signal_connected", bad).put("active", bad)
            val report = read(value)
            assertNull(report.active); assertNull(report.management); assertNull(report.signal)
            assertFalse(report.canDiagnose)
            assertFalse(report.transport.contains("VLESS"))
            assertFalse(report.connection.contains("false"))
        }
        for (unknownMarker in listOf(true, "false", 1, JSONObject.NULL)) {
            val value = NetBirdReportFixture.overlay(total = 2)
            value.getJSONObject("peer_state").put("connection_unknown", unknownMarker)
            val report = read(value)
            assertNull(report.management); assertNull(report.signal)
            assertEquals("Cloud: н/д; signal: н/д", report.connection)
            assertEquals("Подключение напрямую; relay используется как резерв", report.transport)
            assertFalse(report.canDiagnose)
        }
    }

    private fun verifyPeerFactsAndResourceEvidence() {
        val overlay = NetBirdReportFixture.overlay(total = 3)
        val state = overlay.getJSONObject("peer_state").put("relay_servers", 2).put("relay_connected", 1)
            .put("stats_unavailable", false)
        val peers = state.getJSONArray("peers")
        val instant = Instant.ofEpochMilli(NetBirdReportFixture.NOW - 1)
        val peer = peers.getJSONObject(0).put("local_ice", "host").put("remote_ice", "prflx")
            .put("last_handshake", instant.toString()).put("stats_valid", true)
            .put("bytes_tx", 9_007_199_254_740_991L).put("bytes_rx", 0)
        // Both ICE fields were absent in legacy reports for relayed peers.
        val relay = peers.getJSONObject(1).put("relayed", true)
        peers.getJSONObject(2).put("state", "connecting")
        val report = read(overlay)
        assertEquals("подключено 1 из 2", report.relayStatus)
        val rows = report.peers.rows
        assertEquals("P2P · ICE host → prflx", rows[0].peerPath)
        assertEquals(instant, rows[0].handshake)
        assertEquals(9_007_199_254_740_991L, rows[0].sent)
        assertEquals(0L, rows[0].received)
        assertEquals("relay", rows[1].peerPath)
        assertNull(rows[1].remoteIce)
        assertEquals("путь н/д", rows[2].peerPath)
        relay.put("remote_ice", "host")
        assertEquals("путь н/д", read(overlay).peers.rows[1].peerPath)
        relay.put("remote_ice", JSONObject.NULL)
        assertEquals("путь н/д", read(overlay).peers.rows[1].peerPath)
        relay.remove("remote_ice")
        relay.remove("relayed")
        assertEquals("путь н/д", read(overlay).peers.rows[1].peerPath)
        relay.put("relayed", false)
        assertEquals("путь н/д", read(overlay).peers.rows[1].peerPath)
        state.put("relay_connected", 3)
        peer.put("local_ice", "invalid.example.invalid").put("remote_ice", "x")
        assertNull(read(overlay).relayStatus)
        assertNull(read(overlay).peers.rows[0].localIce)
        assertNull(read(overlay).peers.rows[0].remoteIce)
        for (bad in listOf(-1L, 1.0, "1", true, JSONObject.NULL, 9_007_199_254_740_992L)) {
            peer.put("bytes_tx", bad)
            assertNull(read(overlay).peers.rows[0].sent)
        }
        for (bad in listOf("0001-01-01T00:00:00Z", "bad", instant.plusMillis(2).toString(), 0)) {
            peer.put("last_handshake", bad)
            assertNull(read(overlay).peers.rows[0].handshake)
        }
        state.put("stats_unavailable", true)
        peer.put("bytes_tx", 12).put("last_handshake", instant.toString())
        val unavailable = read(overlay).peers.rows[0]
        assertNull(unavailable.sent)
        assertNull(unavailable.received)
        assertNull(unavailable.handshake)

        val row = JSONObject().put("type", "netbird").put("configured", true).put("ageMs", 0)
            .put("state", "working").put("checkPending", false)
        val health = JSONObject().put("routes", JSONArray().put(row))
        fun status() = NetBirdPresentation.resourceStatus(health)
        assertEquals("проверка пройдена", status())
        row.put("state", "failed")
        assertEquals("проверка не пройдена", status())
        row.put("state", "working").put("ageMs", io.syn443.recovery.RouteEvidence.DEFAULT_TTL_MS + 1)
        assertEquals("нет свежей проверки", status())
        row.put("ageMs", 0).put("type", "direct")
        assertEquals("нет свежей проверки", status())
        row.put("type", "netbird").put("configured", false)
        assertEquals("проверка не назначена", status())
        row.put("configured", true)
        health.getJSONArray("routes").put(row)
        assertEquals("нет свежей проверки", status())
    }

    @Test fun knownAndLegacySnapshotsRetainExplicitConnectionAndProxyLabels() {
        verifyPeerFactsAndResourceEvidence()
        val value = NetBirdReportFixture.overlay(total = 2)
        val direct = read(value)
        assertEquals("Cloud: true; signal: true", direct.connection)
        assertEquals("Подключение напрямую; relay используется как резерв", direct.transport)
        assertTrue(direct.canDiagnose); assertFalse(direct.stale)
        for (message in listOf("connection refused", "tls_failed", "Нет ответа от узла", "я".repeat(256))) {
            value.put("last_failure", message)
            assertEquals(message, read(value).failure)
        }
        value.put("last_failure_truncated", true)
        assertEquals(true, read(value).failureTruncated)
        assertEquals("NetBirdReport([redacted])", read(value).toString())
        value.put("last_failure_truncated", "true")
        assertNull(read(value).failureTruncated)
        value.put("last_failure_truncated", false)
        assertEquals(false, read(value).failureTruncated)
        for (bad in listOf("", "connection\nrefused", "control\u0085value", "x".repeat(513), "я".repeat(257), "\uD800",
            1, true, JSONObject.NULL, JSONObject())) {
            value.put("last_failure", bad)
            assertNull(read(value).failure)
        }
        value.put("last_failure", "connection refused").put("last_failure_truncated", true)
        value.getJSONObject("peer_state").put("connection_unknown", false).put("metadata_unknown", true)
        val boundedFallback = read(value)
        assertEquals("Cloud: true; signal: true", boundedFallback.connection)
        assertNull(boundedFallback.peers.view)
        value.getJSONObject("peer_state").put("metadata_unknown", false)
        value.put("mode", "vless")
        value.getJSONObject("peer_state").put("mode", "vless").put("selected_proxy", "synthetic-egress")
        assertEquals("Через VLESS: synthetic-egress", read(value).transport)
        value.getJSONObject("peer_state").put("management_connected", false)
        assertEquals("Cloud: false; signal: true", read(value).connection)
        value.getJSONObject("peer_state").remove("view")
        value.getJSONObject("diagnostics").remove("view")
        value.getJSONObject("diagnostics").remove("coverage")
        val legacy = read(value)
        assertEquals(2, legacy.peers.rows.size); assertEquals(2, legacy.peers.reported)
        assertNull(legacy.peers.view); assertNull(legacy.coverage)
        assertTrue(legacy.diagnosticLabel.contains("полный охват не подтверждён"))
        assertEquals("NetBirdReport([redacted])", legacy.toString())
        assertEquals("NetBirdRow([redacted])", legacy.peers.rows.first().toString())
    }

    @Test fun pagedPeerCountsDistinguishDisplayedRetainedAndOmittedRows() {
        val report = read(NetBirdReportFixture.overlay(total = 5_000, retained = 1024, peerPage = 63, diagnosticPage = 63))
        val view = checkNotNull(report.peers.view)
        assertEquals(5_000, view.total); assertEquals(1024, view.retained); assertEquals(16, view.shown)
        assertEquals(3976, view.omitted); assertEquals(64, view.pages); assertEquals(63, view.page)
        assertEquals(16, report.peers.rows.size)
        assertEquals("synthetic-1008.example.invalid", report.peers.rows.first().fqdn)
        try { (report.peers.rows as MutableList<*>).clear(); fail("mutable rows") } catch (_: UnsupportedOperationException) { }
        val legacy = NetBirdReportFixture.overlay(total = 0)
        val rows = JSONArray()
        repeat(128) { rows.put(JSONObject().put("fqdn", "legacy-$it.example.invalid").put("state", "connected")) }
        legacy.getJSONObject("peer_state").put("peers", rows).remove("view")
        val bounded = read(legacy)
        assertEquals(16, bounded.peers.rows.size); assertEquals(128, bounded.peers.reported)
        assertNull(bounded.peers.view)
        val empty = checkNotNull(read(NetBirdReportFixture.overlay(total = 0)).peers.view)
        assertEquals(0, empty.total); assertEquals(0, empty.pages); assertEquals(0, empty.shown)
    }

    @Test fun completedPartialCancelledAndUnknownCoverageNeverClaimAllChecked() {
        val tail = NetBirdReportFixture.overlay(total = 1027, retained = 3)
        val batch = tail.getJSONObject("diagnostics")
        val window = batch.getJSONObject("view").put("start", 1024)
        val row = batch.getJSONArray("results").getJSONObject(0).put("state", "no_reply")
        assertEquals(1024, read(tail).diagnostics.view?.start)
        assertEquals("нет ответа ICMP", read(tail).diagnostics.rows.first().probeLabel)
        assertNull(read(tail).diagnostics.rows.first().rttMs)
        assertFalse(read(tail).hasMore)
        assertEquals("Частичная", read(tail).diagnosticLabel)
        row.put("state", "not_sent")
        assertNull(read(tail).coverage)
        batch.getJSONObject("coverage").put("checked", 2).put("unprobed", 1025)
        assertEquals(2, read(tail).coverage?.checked)
        assertTrue(read(tail).diagnostics.rows.first().probeLabel.contains("не отправлен"))
        for (bad in listOf(-1, 1023, 1025, 1027, "1024", true, JSONObject.NULL)) {
            window.put("start", bad)
            assertNull(read(tail).diagnostics.view)
            assertNull(read(tail).coverage)
        }
        val prefix = NetBirdReportFixture.overlay(total = 1027)
        val continuation = prefix.getJSONObject("diagnostics").put("has_more", true)
        continuation.getJSONObject("view").put("start", 0)
        assertTrue(read(prefix).hasMore)
        continuation.put("stale", true)
        assertFalse(read(prefix).hasMore)
        continuation.put("stale", false).put("has_more", "true")
        assertFalse(read(prefix).hasMore)
        assertNotEquals("Завершена", read(NetBirdReportFixture.overlay(total = 0)).diagnosticLabel)
        assertEquals("Завершена", read(NetBirdReportFixture.overlay(total = 2)).diagnosticLabel)
        val value = NetBirdReportFixture.overlay(total = 100, retained = 80)
        val diagnostics = value.getJSONObject("diagnostics")
        diagnostics.getJSONObject("coverage").put("checked", 50).put("unprobed", 50)
        assertEquals("Частичная", read(value).diagnosticLabel)
        assertEquals(50, checkNotNull(read(value).coverage).unprobed)
        for (state in listOf("cancelled", "unavailable", "completed", "unexpected")) {
            diagnostics.put("state", state)
            val report = read(value)
            assertFalse(checkNotNull(report.coverage).complete)
            assertNotEquals("Завершена", report.diagnosticLabel)
        }
        for (bad in listOf("50", 50.0, true, JSONObject.NULL)) {
            diagnostics.getJSONObject("coverage").put("checked", bad)
            assertNull(read(value).coverage)
        }
        diagnostics.put("coverage", JSONObject().put("total", 100).put("planned", 80).put("checked", 50)
            .put("unprobed", 50).put("omitted", 20))
        diagnostics.put("metadata_unknown", true)
        assertNull(read(value).coverage); assertNull(read(value).diagnostics.view)
    }

    @Test fun malformedPagesFieldsUtf8AndOverLimitPayloadsFailBounded() {
        val mutations = listOf<(JSONObject) -> Unit>(
            { it.put("page", 64) }, { it.put("page_size", 17) }, { it.put("pages", 65) },
            { it.put("shown", 17) }, { it.put("retained", 1025) }, { it.put("total", "2") },
            { it.put("total", 2.0) }, { it.put("total", true) }, { it.put("omitted", 1) },
            { it.put("request", "x".repeat(65)) }, { it.put("extra", 1) },
        )
        for (mutate in mutations) {
            val value = NetBirdReportFixture.overlay(total = 2)
            mutate(value.getJSONObject("peer_state").getJSONObject("view"))
            assertNull(read(value).peers.view)
        }
        val value = NetBirdReportFixture.overlay(total = 2)
        val rows = value.getJSONObject("peer_state").getJSONArray("peers")
        rows.put(0, JSONObject.NULL)
        rows.getJSONObject(1).put("fqdn", "я".repeat(48)).put("fqdn_truncated", true)
        assertEquals("неизвестно", read(value).peers.rows.first().state)
        assertEquals("я".repeat(48), read(value).peers.rows[1].fqdn)
        assertTrue(read(value).peers.rows[1].truncated)
        rows.getJSONObject(1).put("fqdn", "я".repeat(49)).put("ip", "x".repeat(65))
        assertNull(read(value).peers.rows[1].fqdn); assertNull(read(value).peers.rows[1].ip)
        value.getJSONObject("peer_state").put("metadata_unknown", "false")
        assertNull(read(value).peers.view)
        try {
            val empty = "{\"pad\":\"\"}"
            val exact = empty.replace("\"\"", "\"" + "a".repeat(65_536 - empty.toByteArray().size) + "\"")
            OverlaySnapshot.update(exact, 1, 1)
            for (raw in listOf(JSONObject().put("pad", "я".repeat(32_768)).toString(), "{", "{\"pad\":\"\uD800\"}")) {
                try { OverlaySnapshot.update(raw, 1, 1); fail("invalid report admitted") }
                catch (_: IllegalArgumentException) { } catch (_: org.json.JSONException) { }
                assertEquals(65_536 - empty.toByteArray().size, OverlaySnapshot.read().getString("pad").length)
            }
        } finally { OverlaySnapshot.clear() }
    }
}
