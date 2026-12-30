package io.syn443.android

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.MutableState
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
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
        compose.onNodeWithTag("admin-invitations").assertDoesNotExist()
        compose.onNodeWithTag("admin-login").assertIsEnabled().performClick()
        compose.onNodeWithTag("admin-full-web").performClick()
        compose.onNodeWithTag("vpn-connect").assertDoesNotExist()
        compose.onNodeWithTag("vpn-disconnect").assertDoesNotExist()
        compose.runOnIdle {assertEquals(listOf("login","web"),commands)}
    }
    @Test fun authorizedPageUsesExplicitNextCursorAndReadOnlyDeviceSelection() {
        val selected=mutableListOf<String>();val pages=mutableListOf<String>()
        var invitations = 0
        val rows=(0 until 32).map {AdminDeviceRow("device-%02d".format(it),2,3,"Получен отчёт о применении")}
        val model=AdminUiModel(status=authenticated,page=AdminDevicesPage(rows,"device-31",1000))
        compose.setContent {MaterialTheme(colorScheme=darkColorScheme()) {
            AdminScreen(model,AdminUiActions(select={selected+=it},page={pages+=it},invitations={invitations++}))
        }}
        scroll("admin-invitations")
        compose.onNodeWithTag("admin-invitations").assertIsEnabled().performClick()
        compose.runOnIdle { assertEquals(1, invitations); assertTrue(selected.isEmpty() && pages.isEmpty()) }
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
            page=AdminDevicesPage(listOf(AdminDeviceRow("device-a",1,1,"Ожидается отчёт о применении")),"",1000)))
        compose.setContent {MaterialTheme(colorScheme=darkColorScheme()) {AdminScreen(model.value,AdminUiActions(logout={logout++}))}}
        // Invitations belong to the inventory. The selected card has its own read action.
        scroll("admin-invitations");compose.onNodeWithTag("admin-invitations").assertIsNotEnabled()
        compose.runOnIdle {model.value=model.value.copy(selected="device-a")}
        scroll("admin-refresh");compose.onNodeWithTag("admin-refresh").assertIsNotEnabled()
        scroll("admin-card-refresh");compose.onNodeWithTag("admin-card-refresh").assertIsNotEnabled()
        compose.onNodeWithTag("admin-invitations").assertDoesNotExist()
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
        val owner = io.syn443.identity.Identity.hash("inventory-test".toByteArray())
        val wire = """{"device":"device-a","owner":"$owner","layers":[{"changes":[{"value":1e0},{"value":30.125}],"permissions":[{"choices":[1e-308]}]}]}"""
        val layered = AdminWire.document(wire.toByteArray(), AdminReadAction.CONFIGURATION, "device-a")
        assertEquals(owner, layered.owner)
        assertEquals(wire, layered.chunks.joinToString(""))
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
    @Test fun runtimeEvidenceDatesBothClocksAndExpiresWithoutClaimingLiveConnectivity() {
        verifyRuntimeReceipts()
        verifyReadOnlyDiagnostics()
    }

    private fun verifyReadOnlyDiagnostics() {
        val device = "device-fixture"
        val first = "A".repeat(43)
        val second = "B".repeat(42) + "A"
        val requested = 1_700_000_000_000L
        val received = requested + 12_000
        val values = listOf(0, 1, 2, 3, 4, 5, 6)
        fun snapshot(state: String, outcome: String = "window", id: String = first): AdminDiagnosticView {
            val none = state == "none"
            val available = outcome == "available"
            val observed = when {
                outcome == "retired" -> received + 86_400_000
                state == "expired" -> requested + 65_000
                else -> requested + 25_000
            }
            return AdminDiagnosticView(device, if (none) "" else id, state,
                if (none) 0L else requested, if (none) 0L else requested + 60_000, observed, outcome,
                if (available) received else 0L, if (available) values else emptyList(),
                if (state == "requested") 35_000L else null, if (available) 86_347_000L else null)
        }
        val model = mutableStateOf<AdminDiagnosticView?>(null)
        val access = mutableStateOf<AdminAccessView?>(null)
        val outcome = mutableStateOf<AdminBlockNotice?>(null)
        val clock = mutableStateOf(10_000L)
        val enabled = mutableStateOf(true)
        val calls = mutableListOf<String>()
        compose.setContent {
            val base = LocalDensity.current
            CompositionLocalProvider(LocalDensity provides Density(base.density, 2f)) {
                MaterialTheme(colorScheme = darkColorScheme()) {
                    // A 320 dp card viewport after AdminScreen's horizontal insets.
                    Box(Modifier.fillMaxSize()) {
                        Column(Modifier.width(280.dp).fillMaxHeight().verticalScroll(rememberScrollState())) {
                            val result = access.value
                            val notice = outcome.value
                            if (notice != null) {
                                AdminBlockResult(notice, enabled.value, verify = { calls += "verify" },
                                    clear = { calls += "close"; outcome.value = null })
                            } else if (result == null) {
                                AdminDiagnosticControls(model.value, enabled.value, { calls += "window" }, { calls += it })
                            } else {
                                AdminAccessReceipt(result, enabled.value,
                                    clear = { calls += "clear"; access.value = null },
                                    block = { calls += "block:$it" }, elapsedMs = { clock.value })
                            }
                        }
                    }
                }
            }
        }
        fun node(suffix: String) = compose.onNodeWithTag("admin-diagnostics-$suffix")
        fun show(view: AdminDiagnosticView) = compose.runOnIdle { model.value = view }
        fun click(suffix: String) = node(suffix).performScrollTo().assertIsDisplayed()
            .assertHeightIsAtLeast(48.dp).assertIsEnabled().assertHasClickAction().performClick()
        fun hidden() {
            node("counters").assertDoesNotExist()
            node("counter-engine_failure").assertDoesNotExist()
            compose.onNodeWithText("Сервер получил отчёт", substring = true).assertDoesNotExist()
        }
        compose.onNodeWithText("Диагностика устройства")
            .assert(SemanticsMatcher.keyIsDefined(SemanticsProperties.Heading))
        compose.onNodeWithText("Просмотр не запускает сбор.", substring = true).assertExists()
        node("result").assertDoesNotExist()
        hidden()
        click("window")
        show(snapshot("none"))
        node("state").assertTextEquals("Запроса на диагностику нет.")
        node("result").assertDoesNotExist()
        click("window")
        show(snapshot("requested"))
        node("state").assert(hasText("Запрос действует до", substring = true))
        node("outcome").assertTextEquals("Результат ещё не проверен.")
        hidden()
        compose.runOnIdle { enabled.value = false }
        node("window").assertIsNotEnabled()
        node("result").assertIsNotEnabled()
        compose.runOnIdle { enabled.value = true }
        click("result")
        show(snapshot("requested", "unavailable"))
        node("outcome").assertTextEquals("Результат недоступен. Причина неизвестна.")
        hidden()
        show(snapshot("expired", id = second))
        node("state").assert(hasText("Срок запроса истёк", substring = true))
        click("result")
        show(snapshot("expired", "available", second))
        val date = java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.SHORT, java.text.DateFormat.MEDIUM)
            .format(java.util.Date(received))
        node("outcome").performScrollTo().assertIsDisplayed().assertTextEquals("Сервер получил отчёт $date.")
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.LiveRegion, LiveRegionMode.Polite))
        compose.onNodeWithText("Счётчики не подтверждают текущее подключение VPN.").assertExists()
        compose.onNodeWithText("События за время сбора - 21").assertExists()
        assertEquals(7, node("counters").fetchSemanticsNode().config[SemanticsProperties.CollectionInfo].rowCount)
        val labels = listOf("lifecycle" to "Этапы работы VPN", "recovery" to "Восстановление",
            "network" to "Смена и доступность сети", "dns" to "DNS", "transport" to "Проверки транспорта",
            "engine" to "События движка", "engine_failure" to "Ошибки движка")
        labels.forEachIndexed { index, (tag, label) ->
            val counter = node("counter-$tag").performScrollTo().assertIsDisplayed()
                .assertTextEquals("$label - ${values[index]}")
            assertEquals(index, counter.fetchSemanticsNode().config[SemanticsProperties.CollectionItemInfo].rowIndex)
            assertFullText(counter)
        }
        for (privateValue in listOf(device, first, second)) {
            compose.onAllNodes(hasText(privateValue, substring = true) or
                hasContentDescription(privateValue, substring = true), useUnmergedTree = true).assertCountEquals(0)
        }
        show(snapshot("expired", "retired", second))
        node("outcome").assertTextEquals("Срок показа результата истёк. Счётчики скрыты.")
        hidden()
        node("result").assertIsEnabled()
        show(snapshot("canceled", id = second))
        node("state").assertTextEquals("Запрос отменён.")
        node("result").assertDoesNotExist()
        hidden()
        compose.runOnIdle {
            assertEquals(listOf("window", "window", first, second), calls)
            model.value = null
        }
        node("state").assertDoesNotExist()
        node("result").assertDoesNotExist()
        hidden()
        verifyAccessReceipt(access, enabled, calls)
        verifyDeviceBlock(access, outcome, clock, enabled, calls)
    }

    private fun assertFullText(node: SemanticsNodeInteraction) {
        val layouts = mutableListOf<TextLayoutResult>()
        node.performSemanticsAction(SemanticsActions.GetTextLayoutResult) { it(layouts) }
        val layout = layouts.single()
        assertEquals(2f, layout.layoutInput.density.fontScale, .001f)
        assertFalse(layout.didOverflowHeight || layout.multiParagraph.didExceedMaxLines)
        assertEquals(layout.layoutInput.text.length, layout.getLineEnd(layout.lineCount - 1))
        for (line in 0 until layout.lineCount) {
            assertFalse(layout.isLineEllipsized(line))
            val width = layout.getLineRight(line) - layout.getLineLeft(line)
            assertTrue(width in 0f..layout.size.width.toFloat())
        }
    }

    private fun verifyAccessReceipt(
        access: MutableState<AdminAccessView?>,
        enabled: MutableState<Boolean>,
        calls: List<String>,
    ) {
        val id = "Wa_-" + "W".repeat(60)
        val checked = 1_700_000_123_000L
        val time = java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.SHORT, java.text.DateFormat.MEDIUM)
            .format(java.util.Date(checked))
        fun node(suffix: String) = compose.onNodeWithTag("admin-access-$suffix")
        fun show(device: String, registration: String, peer: String) = compose.runOnIdle {
            access.value = AdminAccessView(device, registration, peer, checked)
        }
        node("receipt").assertDoesNotExist()
        show(id, "active", "managed")
        node("receipt").assertWidthIsEqualTo(280.dp)
        compose.onNodeWithText("Результат проверки доступа")
            .assert(SemanticsMatcher.keyIsDefined(SemanticsProperties.Heading))
        assertFullText(node("device").performScrollTo().assertIsDisplayed().assertTextEquals("ID устройства - $id"))
        node("time").assertTextEquals("Проверено $time")
        node("registration").assertTextEquals("Регистрация в SYN443 активна.")
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.LiveRegion, LiveRegionMode.Polite))
        node("peer").assertTextEquals("NetBird. Пир зарегистрирован.")
        compose.onNodeWithTag("admin-block-start").assertDoesNotExist()
        compose.onAllNodes(hasClickAction()).assertCountEquals(1)
        compose.onNodeWithText("Проверка не показывает, работает ли VPN и очищен ли кеш устройства.").assertExists()
        compose.onNodeWithText("SYN443 не отзывает доступ к внешним прокси. Для отзыва обратитесь к провайдеру.")
            .assertExists()
        compose.runOnIdle { enabled.value = false }
        node("clear").assertIsNotEnabled()
        compose.runOnIdle { enabled.value = true }

        // Registration and the outcome of an operation on a peer are independent.
        val cases = listOf(
            "untracked" to "Нет сведений об операциях с пиром.",
            "never_issued" to "В учтённых операциях пир не был зарегистрирован.",
            "pending" to "Операция с пиром ещё не подтверждена.",
            "blocked" to "Операция с пиром заблокирована. Требуется проверка администратора.",
            "confirmed" to "Отзыв пира подтверждён.",
        )
        for (registration in listOf("active", "revoked")) {
            for ((peer, text) in cases) {
                show("device-b", registration, peer)
                node("device").assertTextEquals("ID устройства - device-b")
                node("registration").assertTextEquals(if (registration == "active")
                    "Регистрация в SYN443 активна." else "Регистрация в SYN443 отозвана.")
                node("peer").assertTextEquals("NetBird. $text")
                if (peer == "blocked") assertFullText(node("peer").performScrollTo().assertIsDisplayed())
                if (peer != "confirmed") compose.onNodeWithText("Отзыв пира подтверждён.", substring = true)
                    .assertDoesNotExist()
            }
        }
        compose.onNodeWithText(id, substring = true).assertDoesNotExist()
        node("clear").performScrollTo().assertIsDisplayed().assertHeightIsAtLeast(48.dp)
            .assertTextEquals("Скрыть результат").assertIsEnabled().assertHasClickAction().performClick()
        node("receipt").assertDoesNotExist()
        node("device").assertDoesNotExist()
        node("peer").assertDoesNotExist()
        compose.runOnIdle { assertEquals(1, calls.count { it == "clear" }) }
    }

    private fun verifyDeviceBlock(
        access: MutableState<AdminAccessView?>,
        outcome: MutableState<AdminBlockNotice?>,
        clock: MutableState<Long>,
        enabled: MutableState<Boolean>,
        calls: List<String>,
    ) {
        val id = "Wa_-" + "W".repeat(60)
        val checked = 1_700_000_123_000L
        val handle = "a".repeat(42) + "A"
        val review = AdminAccessView(id, "active", "managed", checked,
            reviewUntilElapsedMs = 189_000L, reviewHandle = handle)
        val before = calls.toList()
        fun node(suffix: String) = compose.onNodeWithTag("admin-block-$suffix")
        fun button(suffix: String) = node(suffix).performScrollTo().assertIsDisplayed()
            .assertHeightIsAtLeast(48.dp).assertHasClickAction().assertIsEnabled()
        fun open() {
            button("start").performClick()
            node("confirm").performScrollTo().assertIsDisplayed()
                .assert(SemanticsMatcher.expectValue(SemanticsProperties.EditableText, AnnotatedString("")))
            node("apply").assertIsNotEnabled()
        }
        fun enter(text: String) = node("confirm").performScrollTo().performTextReplacement(text)
        compose.runOnIdle { access.value = review }
        open()
        assertFullText(node("device").performScrollTo().assertIsDisplayed().assertTextEquals("ID устройства - $id"))
        compose.onAllNodes(hasText(handle, substring = true) or hasContentDescription(handle, substring = true),
            useUnmergedTree = true).assertCountEquals(0)
        enter(id.lowercase())
        node("apply").assertIsNotEnabled()
        enter(id)
        node("apply").assertIsEnabled()
        enter(id + "x")
        node("apply").assertIsNotEnabled()
        node("confirm").assert(SemanticsMatcher.expectValue(SemanticsProperties.EditableText, AnnotatedString("")))
        node("confirm").performTextInput(id)
        node("confirm").performImeAction()
        node("apply").assertIsEnabled()
        compose.runOnIdle { assertEquals(before, calls); enabled.value = false }
        for (tag in listOf("confirm", "apply", "cancel")) node(tag).assertIsNotEnabled()
        compose.runOnIdle { enabled.value = true }
        button("cancel").performClick()
        node("confirm").assertDoesNotExist()
        open()
        enter(id)
        compose.runOnIdle { access.value = review.copy(device = "device-b") }
        node("confirm").assertDoesNotExist()
        open()
        enter("device-b")
        // Expire exactly on the click, before a frame can remove the enabled action.
        button("apply").performSemanticsAction(SemanticsActions.OnClick) { click ->
            clock.value = review.reviewUntilElapsedMs
            click()
        }
        node("expired").assertExists()
        for (tag in listOf("start", "confirm", "apply")) node(tag).assertDoesNotExist()
        compose.runOnIdle {
            assertEquals(before, calls)
            access.value = review.copy(reviewUntilElapsedMs = clock.value + 179_000L,
                reviewHandle = "b".repeat(42) + "A")
        }
        open()
        enter(id)
        button("apply").performSemanticsAction(SemanticsActions.OnClick) { click -> click(); click() }
        node("confirm").assertDoesNotExist()
        node("start").assertDoesNotExist()
        compose.runOnIdle {
            assertEquals(before + "block:$id", calls)
            access.value = null
        }
        for (error in listOf("ACCESS_DENIED", "CONFLICT", "REAUTHENTICATE", "REVIEW_EXPIRED",
            "UNAVAILABLE", "INVALID_REPLY")) {
            compose.runOnIdle { outcome.value = AdminBlockNotice(id, error = error) }
            node("notice").assertTextEquals("Отзыв регистрации не подтверждён")
            node("apply").assertDoesNotExist()
            node("verify").assertIsEnabled()
            if (error == "REAUTHENTICATE") node("detail").assert(hasText("Keycloak", substring = true))
            if (error == "ACCESS_DENIED") node("detail")
                .assert(hasText("Проверьте доступ заново", substring = true))
                .assert(hasText("истёк срок проверки", substring = true))
                .assert(hasText("недостаточно прав", substring = true))
        }
        compose.runOnIdle {
            assertEquals(before + "block:$id", calls)
            outcome.value = AdminBlockNotice(id, recordedAtMs = checked)
            enabled.value = false
        }
        node("verify").assertIsNotEnabled()
        node("clear").assertIsNotEnabled()
        assertFullText(node("notice").performScrollTo().assertIsDisplayed().assertTextEquals("Регистрация отозвана")
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.LiveRegion, LiveRegionMode.Polite)))
        node("device").assertTextEquals("ID устройства - $id")
        val time = java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.SHORT, java.text.DateFormat.MEDIUM)
            .format(java.util.Date(checked))
        node("detail").assert(hasText(time, substring = true))
        compose.runOnIdle { enabled.value = true }
        button("verify").performSemanticsAction(SemanticsActions.OnClick) { click -> click(); click() }
        button("clear").performClick()
        node("notice").assertDoesNotExist()
        compose.runOnIdle { assertEquals(before + listOf("block:$id", "verify", "close"), calls) }
    }

    private fun verifyRuntimeReceipts(): Unit = runBlocking(Dispatchers.IO) {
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
