package io.syn443.android

import androidx.activity.ComponentActivity
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.lifecycle.Lifecycle
import io.syn443.android.admin.*
import io.syn443.android.vpn.AdminEditorCoordinator
import io.syn443.identity.AdminPublicationDelta
import io.syn443.identity.Identity
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger

/** Disposable UI/bridge fixtures only. Actual authenticated controller/DPoP
 * is covered separately; these cases change no server or device VPN state. */
class AdminPublicationUiTest {
    @get:Rule val compose=createAndroidComposeRule<ComponentActivity>()
    private val author="A".repeat(43)
    private val reference=AdminPublicationRef("synthetic-device",2,"a".repeat(64))
    private open class Bridge(private val reference:AdminPublicationRef):AdminUiBridge {
        @Volatile var current=AdminUiStatus(8,AdminUiPhase.AUTHENTICATED)
        val calls=CopyOnWriteArrayList<AdminPublicationRef>()
        val completed=AtomicInteger()
        val deviceReads=AtomicInteger()
        val documentReads=AtomicInteger()
        var intercept:(suspend (AdminPublicationRef)->AdminPublicationInfo)?=null
        override suspend fun status()=current
        override suspend fun devices(generation:Long,after:String,prefix:String)=AdminDevicesPage(
            listOf(AdminDeviceRow(reference.device,4,reference.revision,"Отчёт об активации; соединение неизвестно")),"",1000)
            .also {deviceReads.incrementAndGet()}
        override suspend fun document(generation:Long,action:AdminReadAction,target:String)=AdminDocument(
            listOf("synthetic document"),"Сведения сервера; текущее соединение неизвестно",
            if(action==AdminReadAction.CONFIGURATION)reference else null).also {documentReads.incrementAndGet()}
        override suspend fun publication(generation:Long,reference:AdminPublicationRef):AdminPublicationInfo {
            check(generation==current.generation);calls+=reference
            return (intercept?.invoke(reference)?:AdminPublicationInfo(reference,"A".repeat(43),1_800_000_000_000)).also {completed.incrementAndGet()}
        }
        override suspend fun login(generation:Long)=false
        override suspend fun logout(generation:Long):Boolean {current=AdminUiStatus(generation+1,AdminUiPhase.SIGNED_OUT);return true}
        override suspend fun browser(generation:Long):AdminBrowserLaunch=error("unexpected_browser")
        override suspend fun callback(raw:String)=error("unexpected_callback")
        override suspend fun webPanel():String=error("unexpected_web")
    }
    private fun waitNode(tag:String)=compose.waitUntil(5000) {
        compose.onAllNodesWithTag(tag).fetchSemanticsNodes(atLeastOneRootRequired=false).isNotEmpty()
    }
    private fun scroll(tag:String)=compose.onNodeWithTag("admin-content").performScrollToNode(hasTestTag(tag))
    private fun absentMatcherFromLazyList(matcher:SemanticsMatcher) {
        compose.onNodeWithTag("admin-content").assert(hasScrollToIndexAction())
        val error=assertThrows(AssertionError::class.java) {
            compose.onNodeWithTag("admin-content").performScrollToNode(matcher)
        }
        // A generic assertion/timeout is not absence evidence. Compose1.13.0
        // reaches this fixed error only after searching the entire lazy list.
        assertTrue("The current lazy list must be exhausted",error.message?.contains(
            "No node found that matches ${matcher.description} in scrollable container")==true)
    }
    private fun absentFromLazyList(tag:String) {
        absentMatcherFromLazyList(hasTestTag(tag))
        compose.onNodeWithTag(tag).assertDoesNotExist()
    }
    private fun open(bridge:Bridge) {
        compose.setContent {MaterialTheme(colorScheme=darkColorScheme()) {AdminRoute(bridge)}}
        compose.waitUntil(5000) {bridge.deviceReads.get()==1}
        compose.waitForIdle();scroll("admin-device-"+reference.device)
        compose.onNodeWithTag("admin-device-"+reference.device).performClick()
        compose.waitUntil(5000) {bridge.documentReads.get()==2}
        compose.waitForIdle();scroll("admin-publication-load")
        waitNode("admin-publication-load")
    }

    @Test fun publicationFactsRequireOneExplicitActionAndKeepDesiredAndActiveLabelsSeparate() {
        val bridge = HistoryBridge(reference, owner) { throw AdminUiFailure("CONFLICT") }
        open(bridge)
        compose.runOnIdle {assertTrue(bridge.calls.isEmpty())}
        historyClick()
        historyText("admin-history-error", "Публикация изменилась")
        onlyHistoryReads(bridge, 1)
        absentFromLazyList("admin-publication-facts");scroll("admin-publication-load")
        compose.onNodeWithTag("admin-publication-load").assertIsEnabled().performClick()
        compose.waitUntil(5000) {bridge.completed.get()==1}
        compose.waitForIdle();scroll("admin-publication-author")
        compose.onNodeWithTag("admin-publication-facts").assertExists()
        compose.onNodeWithTag("admin-publication-author").assertTextEquals(author)
        scroll("admin-publication-time")
        compose.onNodeWithTag("admin-publication-time").assertIsDisplayed()
        compose.onNodeWithTag("admin-content").performScrollToNode(hasText("Ревизия 2"))
        compose.onNodeWithText("Ревизия 2").assertIsDisplayed()
        scroll("admin-device-"+reference.device)
        compose.onNodeWithText("Выданная политика: 4; желаемая ревизия: 2").assertIsDisplayed()
        compose.runOnIdle {
            assertEquals(listOf(reference), bridge.calls.toList())
            assertEquals(listOf(8L to reference), bridge.history.toList())
            assertEquals(2, bridge.documentReads.get())
        }
        absentMatcherFromLazyList(hasTestTag("admin-history-error") or historyResult)
        absentMatcherFromLazyList(hasText("Подключено"));compose.onNodeWithText("Подключено").assertDoesNotExist()
        absentMatcherFromLazyList(hasText("Опубликовать"));compose.onNodeWithText("Опубликовать").assertDoesNotExist()
    }

    @Test fun foreignPublicationReplyDoesNotReplaceTheSelectedDeviceFacts() {
        val bridge=Bridge(reference)
        bridge.intercept={AdminPublicationInfo(it.copy(device="foreign-device"),author,1_800_000_000_000)}
        open(bridge);compose.onNodeWithTag("admin-publication-load").performClick()
        compose.waitUntil(5000) {bridge.completed.get()==1}
        compose.waitForIdle();absentFromLazyList("admin-publication-facts")
        compose.runOnIdle {assertEquals(1,bridge.calls.size)}
        scroll("admin-selected");compose.onNodeWithTag("admin-selected").assertTextEquals("Устройство: "+reference.device)
    }

    @Test fun changedAdministrativeSessionDiscardsTheReplyWithoutAutomaticRetry() {
        val bridge=Bridge(reference)
        bridge.intercept={AdminPublicationInfo(it,author,1_800_000_000_000).also {
            bridge.current=AdminUiStatus(9,AdminUiPhase.SIGNED_OUT)
        }}
        open(bridge);compose.onNodeWithTag("admin-publication-load").performClick()
        compose.waitUntil(5000) {bridge.completed.get()==1}
        compose.waitForIdle();scroll("admin-login");waitNode("admin-login")
        absentFromLazyList("admin-publication-facts");absentFromLazyList("admin-selected")
        compose.runOnIdle {assertEquals(1,bridge.calls.size)}
    }

    @Test fun stoppedHostCannotRestoreALateReplyAndDoesNotRefetchPublicationOnReturn() {
        val bridge=Bridge(reference);val gate=CompletableDeferred<Unit>();val produced=AtomicInteger()
        bridge.intercept={withContext(NonCancellable) {
            gate.await();AdminPublicationInfo(it,author,1_800_000_000_000).also {produced.incrementAndGet()}
        }}
        try {
            open(bridge);compose.onNodeWithTag("admin-publication-load").performClick()
            compose.waitUntil(5000) {bridge.calls.size==1}
            compose.activityRule.scenario.moveToState(Lifecycle.State.CREATED)
            gate.complete(Unit)
            compose.waitUntil(5000) {produced.get()==1}
            compose.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)
            compose.waitUntil(5000) {bridge.deviceReads.get()==2}
            compose.waitForIdle();scroll("admin-device-"+reference.device)
            absentFromLazyList("admin-publication-facts");absentFromLazyList("admin-selected")
            compose.runOnIdle {assertEquals(1,bridge.calls.size)}
        } finally {
            gate.complete(Unit)
            compose.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)
        }
    }

    @Test fun absentOrForeignDocumentReferenceAndMalformedProjectionCannotDisplayCachedFacts() {
        var calls=0
        val other=reference.copy(device="other-device")
        val state=mutableStateOf(AdminUiModel(status=AdminUiStatus(8,AdminUiPhase.AUTHENTICATED),selected=other.device,
            configuration=AdminDocument(emptyList(),"synthetic",other),publication=AdminPublicationInfo(reference,author,1_800_000_000_000)))
        compose.setContent {MaterialTheme(colorScheme=darkColorScheme()) {AdminScreen(state.value,AdminUiActions(publication={calls++}))}}
        scroll("admin-publication-load");absentFromLazyList("admin-publication-facts")
        compose.runOnIdle {state.value=state.value.copy(configuration=AdminDocument(emptyList(),"unassigned"))}
        absentFromLazyList("admin-publication-load");absentFromLazyList("admin-publication-facts")
        assertEquals(0,calls)
        runBlocking(Dispatchers.IO) {
            val raw="""{"device":"${reference.device}","revision":2,"hash":"${reference.hash}","authorRef":"$author","publishedAtMs":1800000000000}"""
            assertEquals(reference,AdminPublicationWire.decode(raw.toByteArray(),reference).reference)
            for(bad in listOf(raw.replace("\"revision\":2","\"revision\":3"),raw.replace("\"authorRef\":\"$author\"","\"authorRef\":false"),
                raw.replace("1800000000000","0"),raw.replace("1800000000000","\"1800000000000\""),
                raw.dropLast(1)+",\"extra\":true}",raw.replace("\"device\":","\"device\":\"duplicate\",\"device\":"))) {
                assertThrows(Exception::class.java) {AdminPublicationWire.decode(bad.toByteArray(),reference)}
            }
            assertThrows(IllegalArgumentException::class.java) {AdminPublicationWire.decode(ByteArray(1025),reference)}
        }
    }

    private class HistoryBridge(
        reference: AdminPublicationRef,
        private val owner: String,
        private val read: suspend () -> AdminPublicationDelta
    ) : Bridge(reference) {
        val history = CopyOnWriteArrayList<Pair<Long, AdminPublicationRef>>()
        val delivered = AtomicInteger()
        val editorCalls = AtomicInteger()

        override suspend fun document(generation: Long, action: AdminReadAction, target: String): AdminDocument {
            val result = super.document(generation, action, target)
            return if (action == AdminReadAction.CONFIGURATION) result.copy(owner = owner) else result
        }

        override suspend fun publicationDelta(generation: Long, reference: AdminPublicationRef): AdminPublicationDelta {
            history.add(generation to reference)
            return read().also { delivered.incrementAndGet() }
        }

        override suspend fun editor(generation: Long, command: AdminEditorCoordinator.Command): AdminEditorModel {
            editorCalls.incrementAndGet()
            throw AdminUiFailure("UNAVAILABLE")
        }
    }

    private val owner = Identity.hash("history-owner".toByteArray())
    private val historyResult = hasTestTag("admin-history-summary") or hasTestTag("admin-history-row-0") or
        hasTestTag("admin-history-mode") or hasTestTag("admin-history-deadline") or hasTestTag("admin-history-more")

    private fun historyDelta(): AdminPublicationDelta = runBlocking(Dispatchers.IO) {
        val rows = listOf("/activation/allowDegraded", "/activation/checks", "/activation/timeoutSeconds",
            "/graph/final", "/graph/profiles", "/network/dnsFinal", "/network/dnsStrategy", "/network/requiredNetworks")
            .joinToString(",") { path ->
                val kind = if (path == "/network/dnsStrategy") "origin" else "changed"
                """{"path":"$path","kind":"$kind"}"""
            }
        val raw = """{"device":"${reference.device}","revision":2,"hash":"${reference.hash}","owner":"$owner",
            "beforeMode":"wifi","afterMode":"cellular","beforeUntilMs":1800000000000,"afterUntilMs":1800000000001,
            "total":9,"rows":[$rows]}"""
        AdminPublicationDelta.decode(raw.toByteArray(), reference.device, reference.revision, reference.hash)
    }

    private fun historyClick(tag: String = "admin-history-load") {
        scroll(tag)
        compose.onNodeWithTag(tag).assertIsEnabled().assertIsDisplayed().performClick()
    }

    private fun historyText(tag: String, text: String) {
        scroll(tag)
        compose.onNodeWithTag(tag).assertIsDisplayed().assertTextContains(text, substring = true)
    }

    private fun onlyHistoryReads(bridge: HistoryBridge, count: Int) {
        compose.runOnIdle {
            assertEquals(List(count) { 8L to reference }, bridge.history.toList())
            assertTrue(bridge.calls.isEmpty())
            assertEquals(0, bridge.editorCalls.get())
        }
    }

    @Test fun historyComparisonRequiresOneExplicitReadAndShowsOriginsAndMetadata() {
        val delta = historyDelta()
        val gate = CompletableDeferred<Unit>()
        val bridge = HistoryBridge(reference, owner) { gate.await(); delta }
        try {
            open(bridge)
            absentMatcherFromLazyList(historyResult)
            onlyHistoryReads(bridge, 0)
            historyClick()
            compose.waitUntil(5000) { bridge.history.size == 1 }
            scroll("admin-history-load")
            compose.onNodeWithTag("admin-history-load").assertIsNotEnabled()
            absentMatcherFromLazyList(historyResult)
            onlyHistoryReads(bridge, 1)
            gate.complete(Unit)
            compose.waitUntil(5000) { bridge.delivered.get() == 1 }
            compose.waitForIdle()
            historyText("admin-history-summary", "Ревизии 1 → 2")
            historyText("admin-history-mode", "Режим сети")
            historyText("admin-history-deadline", "Срок действия")
            compose.onNodeWithTag("admin-history-deadline")
                .assertTextContains(".000", substring = true)
                .assertTextContains(".001", substring = true)
            historyText("admin-history-row-0", "/activation/allowDegraded")
            historyText("admin-history-row-6", "/network/dnsStrategy")
            compose.onNodeWithTag("admin-history-row-6").assertTextContains("Изменился источник", substring = true)
            historyText("admin-history-row-7", "/network/requiredNetworks")
            scroll("admin-history-more")
            compose.onNodeWithTag("admin-history-more").assertIsDisplayed()
            absentFromLazyList("admin-history-row-8")
            onlyHistoryReads(bridge, 1)
            assertEquals(2, bridge.documentReads.get())
        } finally {
            gate.complete(Unit)
        }
    }

    @Test fun firstPublicationExplainsWhyThereIsNoComparison() {
        val bridge = HistoryBridge(reference.copy(revision = 1), owner) { error("unexpected_history_read") }
        open(bridge)
        scroll("admin-history-first")
        compose.onNodeWithTag("admin-history-first").assertIsDisplayed()
        absentMatcherFromLazyList(historyResult or hasTestTag("admin-history-load"))
        onlyHistoryReads(bridge, 0)
    }

    @Test fun historyComparisonRejectsStaleAndForeignCardBindings() {
        val wanted = AdminDeviceRow(reference.device, 4, reference.revision, "synthetic")
        val page = AdminDevicesPage(listOf(wanted.copy(id = "Synthetic-device")), "more", 1000)
        assertEquals("UNAVAILABLE", assertThrows(AdminUiFailure::class.java) {
            page.requireExact(reference.device)
        }.code)
        assertEquals("ACCESS_DENIED", assertThrows(AdminUiFailure::class.java) {
            page.copy(next = "").requireExact(reference.device)
        }.code)
        assertEquals(wanted, page.copy(devices = page.devices + wanted).requireExact(reference.device))
        val document = AdminDocument(emptyList(), "synthetic", reference, owner = owner)
        val model = AdminUiModel(status = AdminUiStatus(8, AdminUiPhase.AUTHENTICATED), selected = reference.device,
            configuration = document, runtime = AdminDocument(emptyList(), "synthetic"), publicationDelta = historyDelta())
        val state = mutableStateOf(model)
        compose.setContent {
            MaterialTheme(colorScheme = darkColorScheme()) { AdminScreen(state.value, AdminUiActions()) }
        }
        historyText("admin-history-summary", "Ревизии 1 → 2")
        val otherOwner = Identity.hash("second-history-owner".toByteArray())
        for (replacement in listOf(
            document.copy(publicationRef = reference.copy(hash = "b".repeat(64))),
            document.copy(publicationRef = reference.copy(revision = 3)),
            document.copy(owner = otherOwner)
        )) {
            compose.runOnIdle { state.value = model.copy(configuration = replacement) }
            absentMatcherFromLazyList(historyResult)
        }
        for (replacement in listOf(
            model.copy(configuration = document.copy(owner = "")),
            model.copy(configuration = document.copy(publicationRef = reference.copy(device = "foreign-device"))),
            model.copy(userFilter = AdminUserFilter(owner = otherOwner))
        )) {
            compose.runOnIdle { state.value = replacement }
            absentMatcherFromLazyList(historyResult or hasTestTag("admin-history-load"))
        }
    }

    @Test fun historyComparisonDiscardsALateReplyAfterSessionReplacement() {
        val delta = historyDelta()
        val gate = CompletableDeferred<Unit>()
        val bridge = HistoryBridge(reference, owner) { gate.await(); delta }
        try {
            open(bridge)
            historyClick()
            compose.waitUntil(5000) { bridge.history.size == 1 }
            // The replacement is authenticated too. Checking only the phase would leak the previous card.
            bridge.current = AdminUiStatus(9, AdminUiPhase.AUTHENTICATED)
            gate.complete(Unit)
            compose.waitUntil(5000) { bridge.delivered.get() == 1 }
            compose.waitForIdle()
            absentMatcherFromLazyList(historyResult or hasTestTag("admin-history-load") or hasTestTag("admin-selected"))
            onlyHistoryReads(bridge, 1)
        } finally {
            gate.complete(Unit)
        }
    }

    @Test fun historyComparisonClearsOnCardRefreshAndLogoutWithoutAutomaticRetry() {
        val delta = historyDelta()
        val bridge = HistoryBridge(reference, owner) { delta }
        open(bridge)
        historyClick()
        compose.waitUntil(5000) { bridge.delivered.get() == 1 }
        historyText("admin-history-summary", "Ревизии 1 → 2")
        historyClick("admin-card-refresh")
        compose.waitUntil(5000) { bridge.documentReads.get() == 4 }
        compose.waitForIdle()
        historyText("admin-selected", reference.device)
        absentMatcherFromLazyList(historyResult)
        onlyHistoryReads(bridge, 1)
        historyClick()
        compose.waitUntil(5000) { bridge.delivered.get() == 2 }
        historyText("admin-history-summary", "Ревизии 1 → 2")
        historyClick("admin-logout")
        scroll("admin-login")
        compose.onNodeWithTag("admin-login").assertIsEnabled()
        absentMatcherFromLazyList(historyResult or hasTestTag("admin-history-load") or hasTestTag("admin-selected"))
        onlyHistoryReads(bridge, 2)
    }
}
