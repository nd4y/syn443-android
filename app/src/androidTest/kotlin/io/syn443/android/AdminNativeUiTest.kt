package io.syn443.android

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createComposeRule
import io.syn443.android.admin.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test

/** Pure presentation/decoder fixtures. No controller, account, keys, device
 * identity, browser, server, VPN state or settings are mutated by these cases. */
class AdminNativeUiTest {
    @get:Rule val compose=createComposeRule()
    private val signedOut=AdminUiStatus(7,AdminUiPhase.SIGNED_OUT)
    private val authenticated=AdminUiStatus(8,AdminUiPhase.AUTHENTICATED)
    private fun scroll(tag:String)=compose.onNodeWithTag("admin-content").performScrollToNode(hasTestTag(tag))

    @Test fun signedOutOffersSeparateAdminLoginAndFullPanelWithoutVpnActions() {
        val commands=mutableListOf<String>()
        compose.setContent {MaterialTheme(colorScheme=darkColorScheme()) {
            AdminScreen(AdminUiModel(status=signedOut),AdminUiActions(login={commands+="login"},web={commands+="web"}))
        }}
        compose.onNodeWithTag("admin-title").assertTextEquals("Администрирование")
        compose.onNodeWithTag("admin-login").assertIsEnabled().performClick()
        compose.onNodeWithTag("admin-full-web").performClick()
        compose.onNodeWithTag("vpn-connect").assertDoesNotExist()
        compose.onNodeWithTag("vpn-disconnect").assertDoesNotExist()
        compose.runOnIdle {assertEquals(listOf("login","web"),commands)}
    }
    @Test fun authorizedPageUsesExplicitNextCursorAndReadOnlyDeviceSelection() {
        val selected=mutableListOf<String>();val pages=mutableListOf<String>()
        val rows=(0 until 32).map {AdminDeviceRow("device-%02d".format(it),2,3,"Получен отчёт о применении")}
        val model=AdminUiModel(status=authenticated,page=AdminDevicesPage(rows,"device-31",1000))
        compose.setContent {MaterialTheme(colorScheme=darkColorScheme()) {
            AdminScreen(model,AdminUiActions(select={selected+=it},page={pages+=it}))
        }}
        scroll("admin-device-device-00")
        compose.onNodeWithTag("admin-device-device-00").performClick()
        scroll("admin-devices-next")
        compose.onNodeWithTag("admin-devices-next").performClick()
        compose.onNodeWithTag("admin-devices-first").assertDoesNotExist()
        compose.onNodeWithText("Подключено").assertDoesNotExist()
        compose.runOnIdle {assertEquals(listOf("device-00"),selected);assertEquals(listOf("device-31"),pages)}
    }
    @Test fun configurationAndStaleRuntimeStayReadOnlyCollapsedAndExplicitlyLastReported() {
        val state=mutableStateOf(AdminUiModel(status=authenticated,
            page=AdminDevicesPage(listOf(AdminDeviceRow("device-a",2,3,"Исторический отчёт о применении")),"",1000),
            selected="device-a",configuration=AdminDocument(listOf("synthetic configuration text"),"Конфигурация сервера. Применение политики не подтверждает текущее соединение."),
            runtime=AdminDocument(listOf("synthetic runtime text"),"Последний отчёт устройства устарел. Текущее состояние неизвестно.")))
        compose.setContent {MaterialTheme(colorScheme=darkColorScheme()) {
            AdminScreen(state.value,AdminUiActions(
                toggleConfiguration={state.value=state.value.copy(showConfiguration=!state.value.showConfiguration)},
                toggleRuntime={state.value=state.value.copy(showRuntime=!state.value.showRuntime)}))
        }}
        compose.onNodeWithText("synthetic configuration text").assertDoesNotExist()
        compose.onNodeWithText("synthetic runtime text").assertDoesNotExist()
        scroll("admin-config-toggle");compose.onNodeWithTag("admin-config-toggle").performClick()
        scroll("admin-config-chunk-0");compose.onNodeWithTag("admin-config-chunk-0").assertTextEquals("synthetic configuration text")
        scroll("admin-runtime-summary");compose.onNodeWithTag("admin-runtime-summary")
            .assertTextEquals("Последний отчёт устройства устарел. Текущее состояние неизвестно.")
        scroll("admin-runtime-toggle");compose.onNodeWithTag("admin-runtime-toggle").performClick()
        scroll("admin-runtime-chunk-0");compose.onNodeWithTag("admin-runtime-chunk-0").assertTextEquals("synthetic runtime text")
        compose.onNodeWithText("Подключено").assertDoesNotExist()
        compose.onNodeWithText("Опубликовать").assertDoesNotExist()
        compose.onNodeWithText("Сохранить").assertDoesNotExist()
    }
    @Test fun busyReadBlocksAnotherReadButLeavesAdministrativeLogoutAvailable() {
        var logout=0
        val model=mutableStateOf(AdminUiModel(status=authenticated,working=true,
            page=AdminDevicesPage(listOf(AdminDeviceRow("device-a",1,1,"Ожидается отчёт о применении")),"",1000),selected="device-a"))
        compose.setContent {MaterialTheme(colorScheme=darkColorScheme()) {AdminScreen(model.value,AdminUiActions(logout={logout++}))}}
        compose.onNodeWithTag("admin-refresh").assertIsNotEnabled()
        scroll("admin-device-device-a");compose.onNodeWithTag("admin-device-device-a").assertIsNotEnabled()
        scroll("admin-runtime-unknown");compose.onNodeWithTag("admin-runtime-unknown")
            .assertTextEquals("Текущее состояние неизвестно: отчёт ещё не получен.")
        scroll("admin-issues-only");compose.onNodeWithTag("admin-issues-only").assertIsNotEnabled()
        scroll("admin-logout");compose.onNodeWithTag("admin-logout").assertIsEnabled().performClick()
        compose.runOnIdle {assertEquals(1,logout)}
        compose.runOnIdle {model.value=model.value.copy(working=false,status=authenticated.copy(busy=true))}
        scroll("admin-refresh");compose.onNodeWithTag("admin-refresh").assertIsEnabled()
        scroll("admin-device-device-a");compose.onNodeWithTag("admin-device-device-a").assertIsNotEnabled()
    }
    @Test fun unknownErrorsRenderFiniteRussianTextWithoutRawControllerReason() {
        val reason="synthetic-private-error-value"
        assertEquals(adminErrorText("TRANSPORT"),adminErrorText("transport"))
        assertEquals("REAUTHENTICATE",AdminUiFailure("reauthenticate").code)
        compose.setContent {MaterialTheme(colorScheme=darkColorScheme()) {
            AdminScreen(AdminUiModel(status=AdminUiStatus(8,AdminUiPhase.UNAVAILABLE,reason=reason)),AdminUiActions())
        }}
        compose.onNodeWithTag("admin-reason").assertTextEquals("Данные временно недоступны. Обновите состояние и повторите попытку.")
        compose.onNodeWithText(reason).assertDoesNotExist()
        compose.onNodeWithTag("admin-login").assertDoesNotExist()
        compose.onNodeWithTag("admin-refresh").assertIsEnabled()
    }
    @Test fun documentDecoderBoundsUtf8AndSplitsFullTextOffMainWithoutBreakingSurrogates():Unit=runBlocking(Dispatchers.IO) {
        val prefix="{\"device\":\"device-a\",\"data\":\"";val suffix="\"}"
        val nearBoundary=prefix+"x".repeat(2047-prefix.length)+"\uD83D\uDE00"+"tail"+suffix
        val unicode=AdminWire.document(nearBoundary.toByteArray(),AdminReadAction.CONFIGURATION,"device-a")
        assertEquals(nearBoundary,unicode.chunks.joinToString(""))
        assertTrue(unicode.chunks.all {it.length<=2048 && !it.last().isHighSurrogate() && !it.first().isLowSurrogate()})
        val full=prefix+"x".repeat(AdminWire.MAX_BODY-prefix.length-suffix.length)+suffix
        val document=AdminWire.document(full.toByteArray(),AdminReadAction.CONFIGURATION,"device-a")
        assertEquals(AdminWire.MAX_BODY,full.toByteArray().size);assertEquals(full,document.chunks.joinToString(""))
        assertTrue(document.chunks.size<=512)
        assertEquals("AdminDocument([redacted])",document.toString())
        assertThrows(IllegalArgumentException::class.java) {AdminWire.document(ByteArray(AdminWire.MAX_BODY+1),AdminReadAction.CONFIGURATION,"device-a")}
        assertThrows(Exception::class.java) {AdminWire.document(byteArrayOf(0xc3.toByte(),0x28),AdminReadAction.RUNTIME,"device-a")}
        assertThrows(IllegalArgumentException::class.java) {AdminWire.document("{\"device\":\"foreign\"}".toByteArray(),AdminReadAction.CONFIGURATION,"device-a")}
    }
    @Test fun runtimeEvidenceDatesBothClocksAndExpiresWithoutClaimingLiveConnectivity(): Unit = runBlocking(Dispatchers.IO) {
        fun sample() = JSONObject().put("version", 1).put("sequence", 37).put("build", 74)
            .put("phase", "online").put("policyRevision", 23).put("engineKnown", true).put("engineActive", true)
            .put("network", "wifi").put("sampledAtMs", 98_000).put("receivedAtMs", 100_000)
        fun response(report: JSONObject? = sample(), state: String = "recent", observed: Long = 101_000L) =
            JSONObject().put("device", "device-a").put("observedAtMs", observed).put("state", state)
                .apply { if (report != null) put("report", report) }.toString()
        fun read(wire: String, now: Long = 4_000L) = AdminWire.document(wire.toByteArray(),
            AdminReadAction.RUNTIME, "device-a", startedElapsedMs = 4_000L, nowElapsedMs = now)
        val raw = response()
        val document = read(raw)
        assertEquals(181_000L, document.validUntilElapsedMs)
        val date = java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.SHORT, java.text.DateFormat.MEDIUM)
        val measured = date.format(java.util.Date(98_000L))
        val received = date.format(java.util.Date(100_000L))
        assertTrue(document.summary.contains("Замер $measured. Получен $received."))
        assertTrue(document.summary.contains("Сборка 74 · политика 23"))
        assertTrue(document.summary.contains("На момент замера VPN - подключён. Движок - активен. Сеть - Wi-Fi."))
        assertTrue(document.summary.contains("Текущее соединение не проверялось."))
        assertFalse(document.summary.contains("device-a"))
        assertEquals(raw, document.chunks.joinToString(""))
        assertSame(document, document.expire(180_999L))
        val archived = read(raw, now = 181_000L)
        assertEquals(archived, document.expire(181_000L))
        assertTrue(archived.summary.startsWith("Архивный отчёт."))
        assertTrue(archived.summary.contains(document.summary))
        assertNull(archived.validUntilElapsedMs)
        assertEquals(raw, archived.chunks.joinToString(""))
        fun observed(selector: Any = 1, member: Any = 6, at: Long = 95_000L) = JSONObject()
            .put("selectorIndex", selector).put("memberIndex", member).put("observedAtMs", at)
        fun routed(choice: JSONObject = observed(), until: Any = 153_000L, report: JSONObject = sample()) =
            JSONObject(response(report.put("version", 2).put("selectedRoute", choice)))
                .put("selectedRouteValidUntilMs", until).toString()
        val via = read(routed())
        val route = checkNotNull(via.route)
        assertEquals(56_000L, route.validUntilElapsedMs)
        assertEquals(181_000L, via.validUntilElapsedMs)
        assertEquals("device-a", route.device)
        assertEquals(23L, route.policy)
        assertEquals(1, route.selectorIndex)
        assertEquals(6, route.memberIndex)
        assertEquals(95_000L, route.observedAtMs)
        assertFalse(via.toString().contains("device-a"))
        assertFalse(route.toString().contains("device-a"))
        assertSame(via, via.expire(55_999L))
        val aged = via.expire(56_000L)
        assertNull(aged.route)
        assertEquals(aged, read(routed(), now = 56_000L))
        assertEquals(via.summary, aged.summary)
        assertEquals(181_000L, aged.validUntilElapsedMs)
        assertSame(aged, aged.expire(31_000L))
        assertNull(via.expire(-1L).route)
        assertNull(via.expire(181_000L).route)
        val aheadChoice = read(routed(observed(0, 255, 115_000L), 160_000L,
            sample().put("sampledAtMs", 115_000L)))
        assertEquals(63_000L, checkNotNull(aheadChoice.route).validUntilElapsedMs)
        val view = AdminUiModel(selected = "device-a", configuration = AdminDocument(emptyList(),
            "policy", issuedRevision = 23L), runtime = via)
        assertEquals(56_000L, view.nextReportDeadline())
        assertTrue(checkNotNull(view.selectedRouteText()).contains("группа №2 выбрала выход №7 по политике 23."))
        assertNull(view.copy(selected = "device-b").selectedRouteText())
        assertNull(view.copy(configuration = view.configuration?.copy(issuedRevision = 22L)).selectedRouteText())
        assertNull(view.copy(configuration = null).selectedRouteText())
        assertNull(view.expireReports(56_000L).selectedRouteText())
        assertEquals(181_000L, view.expireReports(56_000L).nextReportDeadline())
        assertNull(view.expireReports(181_000L).nextReportDeadline())
        for (invalid in listOf(
            response(sample().put("version", 2)), response(sample().put("selectedRoute", observed())),
            response(sample().put("version", 2).put("selectedRoute", observed())),
            JSONObject(response()).put("selectedRouteValidUntilMs", 160_000L).toString(),
            routed().replace("\"version\":2", "\"version\":3"),
            routed(observed(6, 6)), routed(observed(-1, 0)), routed(observed(0, 256)),
            routed(observed("1", 6)), routed(observed(0, true)), routed(observed().put("tag", "never-shown")),
            routed(observed(at = 98_001L)), routed(observed(at = 37_999L)), routed(until = 155_001L),
            routed(until = 101_000L), routed(until = "152000"),
            routed(observed(at = 115_000L), 160_001L, sample().put("sampledAtMs", 115_000L)),
            routed(report = sample().put("phase", "recovering")), routed(report = sample().put("policyRevision", 0)),
        )) assertTrue(runCatching { read(invalid) }.isFailure)
        val stale = read(response(state = "stale", observed = 278_000L))
        assertTrue(stale.summary.startsWith("Архивный отчёт."))
        assertNull(stale.validUntilElapsedMs)
        val none = read(response(null, "none"))
        assertTrue(none.summary.contains("Отчёт устройства отсутствует."))
        assertNull(none.validUntilElapsedMs)
        val ahead = read(response(sample().put("sampledAtMs", 100_001)))
        assertEquals(183_000L, ahead.validUntilElapsedMs)
        for ((phase, title) in mapOf("off" to "выключен", "starting" to "запускается",
            "recovering" to "восстанавливается", "no_network" to "нет сети", "blocked" to "заблокирован",
            "unknown" to "неизвестно")) {
            val report = sample().put("phase", phase).put("policyRevision", 0).put("engineActive", false)
                .put("engineKnown", phase == "off").put("network", "cellular")
            val text = read(response(report)).summary
            assertTrue(text.contains("VPN - $title."))
            assertTrue(text.contains("Сеть - мобильная."))
            assertTrue(text.contains("версия политики не указана"))
        }
        for (invalid in listOf(response(state = "none"), response(null), response(state = "stale"),
            response(observed = 278_000L), response(observed = 99_999L),
            response(sample().put("engineKnown", "true")), response(sample().put("engineActive", false)),
            response(sample().put("network", "other")), response(sample().put("build", "74")),
            response(sample().put("sampledAtMs", 130_001)), response(sample().put("extra", "text")),
            raw.replace("device-a", "device-b"), raw.padEnd(4_097), raw.dropLast(1) + ",\"state\":\"recent\"}")) {
            assertTrue(runCatching { read(invalid) }.isFailure)
        }
    }

    @Test fun devicePageDecoderKeepsThirtyTwoRowBoundOrderingAndCursor():Unit=runBlocking(Dispatchers.IO) {
        fun page(count:Int,next:String):ByteArray {
            val rows=JSONArray()
            repeat(count) {index->rows.put(JSONObject().put("device","device-%02d".format(index)).put("policyRevision",1)
                .put("desiredRevision",2).put("reportValidUntilMs",121000)
                .put("report",JSONObject().put("state","reported")
                    .put("policyRevision",1).put("activePolicyRevision",1).put("receivedAtMs",900).put("outcome","committed")))}
            return JSONObject().put("devices",rows).put("next",next).put("observedAtMs",1000)
                .put("reportExpiry",true).toString().toByteArray()
        }
        val accepted=AdminWire.page(page(32,"device-31"),"")
        assertEquals(32,accepted.devices.size);assertEquals("device-31",accepted.next)
        assertTrue(accepted.devices.all {it.currentOutcome==AdminPolicyOutcome.COMMITTED && it.activePolicyRevision==1L && !it.hasPolicyIssue})
        assertThrows(IllegalArgumentException::class.java) {AdminWire.page(page(33,"device-32"),"")}
        assertThrows(IllegalArgumentException::class.java) {AdminWire.page(page(31,"device-30"),"")}
        assertThrows(IllegalArgumentException::class.java) {AdminWire.page(page(32,"foreign"),"")}
        assertThrows(IllegalArgumentException::class.java) {AdminWire.page(page(1,""),"device-00")}
    }
}
