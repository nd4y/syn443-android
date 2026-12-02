package io.syn443.android

import androidx.activity.ComponentActivity
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.lifecycle.Lifecycle
import io.syn443.android.admin.*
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
    private class Bridge(private val reference:AdminPublicationRef):AdminUiBridge {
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
        val bridge=Bridge(reference);open(bridge)
        compose.runOnIdle {assertTrue(bridge.calls.isEmpty())}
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
        compose.runOnIdle {assertEquals(listOf(reference),bridge.calls.toList())}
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
}
