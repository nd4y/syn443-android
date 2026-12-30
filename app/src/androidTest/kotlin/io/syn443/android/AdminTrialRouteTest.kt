package io.syn443.android

import android.os.SystemClock
import androidx.activity.ComponentActivity
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.text.AnnotatedString
import androidx.lifecycle.Lifecycle
import io.syn443.android.admin.*
import io.syn443.android.vpn.AdminEditorCoordinator.Command
import io.syn443.android.vpn.AdminEditorCoordinator.Kind
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/** Real foreground route, synthetic editor and a deliberately late controller
 * response. No authorization, real configuration or network is involved. */
class AdminTrialRouteTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()
    private val mounted = mutableStateOf(true)

    private class Call(val generation: Long, val source: AdminEditorModel, val screen: AdvisoryScreen) {
        val answer = CompletableDeferred<Boolean>()
        val returned = CompletableDeferred<Unit>()
    }

    private class Bridge : AdminUiBridge {
        val device = "synthetic-device"
        val now = AtomicLong(SystemClock.elapsedRealtime())
        val statusReads = AtomicInteger()
        @Volatile var generation = 8L
        val commands = CopyOnWriteArrayList<Kind>()
        val calls = CopyOnWriteArrayList<Call>()
        private var previews = 0

        override suspend fun status(): AdminUiStatus {
            statusReads.incrementAndGet()
            return AdminUiStatus(generation, AdminUiPhase.AUTHENTICATED)
        }

        override suspend fun devices(generation: Long, after: String, prefix: String) =
            AdminDevicesPage(listOf(AdminDeviceRow(device, 4L, 4L, "Синтетический отчёт")), "", 1000L)

        override suspend fun document(generation: Long, action: AdminReadAction, target: String) =
            AdminDocument(listOf("synthetic"), "Синтетическое устройство")

        override suspend fun editor(generation: Long, command: Command): AdminEditorModel {
            check(generation == this.generation && command.device == device)
            commands.add(command.kind)
            val reviewing = when (command.kind) {
                Kind.OPEN -> false
                Kind.PREVIEW -> {
                    check(command.binding == "document-a" && command.localRevision == 2L)
                    previews++
                    true
                }
                else -> throw AssertionError("unexpected editor mutation")
            }
            return AdminEditorModel(device = device, localRevision = 2L, privateDraftRevision = 1L,
                desiredHeadRevision = 4L, documentBinding = "document-a", pages = listOf("{}"),
                phase = if (reviewing) AdminEditorPhase.REVIEW else AdminEditorPhase.EDITING,
                reviewBinding = if (reviewing) "review-$previews" else "",
                reviewDeadlineElapsed = if (reviewing) now.get() + 90_000L else 0L,
                recipients = if (reviewing) listOf(device) else emptyList(), canCheckLocalTrial = reviewing)
        }

        override suspend fun checkLocalTrial(generation: Long, review: AdminEditorModel, owner: AdvisoryScreen): Boolean {
            check(owner.active && !review.busy && review.canCheckLocalTrial)
            val call = Call(generation, review, owner)
            calls.add(call)
            return try {
                withContext(NonCancellable) { call.answer.await() }
            } finally {
                call.returned.complete(Unit)
            }
        }

        override suspend fun login(generation: Long): Boolean = error("unexpected login")
        override suspend fun logout(generation: Long): Boolean = error("unexpected logout")
        override suspend fun browser(generation: Long): AdminBrowserLaunch = error("unexpected browser")
        override suspend fun callback(raw: String) { error("unexpected callback") }
        override suspend fun webPanel(): String = error("unexpected panel")
    }

    private fun content(): Bridge = Bridge().also { bridge ->
        compose.setContent {
            MaterialTheme { if (mounted.value) AdminRoute(bridge, elapsedMs = bridge.now::get) }
        }
    }

    private fun item(tag: String, enabled: Boolean? = null): SemanticsNodeInteraction {
        val list = if (tag.startsWith("admin-")) "admin-content" else "editor-content"
        compose.waitUntil(10_000L) {
            try {
                compose.onNodeWithTag(list).performScrollToNode(hasTestTag(tag))
                val node = compose.onAllNodesWithTag(tag).fetchSemanticsNodes(atLeastOneRootRequired = false).singleOrNull()
                node != null && (enabled == null || enabled != node.config.contains(SemanticsProperties.Disabled))
            } catch (_: AssertionError) { false }
        }
        return compose.onNodeWithTag(tag)
    }

    private fun open(bridge: Bridge) {
        item("admin-device-" + bridge.device, true).performClick()
        item("admin-edit-configuration", true).performClick()
        item("editor-preview", true).performClick()
        item("editor-trial-check", true)
    }

    private fun start(bridge: Bridge): Call {
        val count = bridge.calls.size
        item("editor-trial-check", true).performSemanticsAction(SemanticsActions.OnClick) { click -> click(); click() }
        compose.waitUntil(10_000L) { bridge.calls.size > count }
        assertEquals(count + 1, bridge.calls.size)
        return bridge.calls[count]
    }

    private fun finish(call: Call, verified: Boolean) {
        call.answer.complete(verified)
        compose.waitUntil(10_000L) { call.returned.isCompleted && !call.screen.active }
        compose.waitForIdle()
    }

    @Test fun trialRouteDispatchesOneBoundReviewAndWaitsForVerifiedResult() {
        val bridge = content()
        open(bridge)
        assertTrue(bridge.calls.isEmpty())
        val call = start(bridge)
        try {
            assertEquals(8L, call.generation)
            assertEquals("document-a", call.source.documentBinding)
            assertEquals(2L, call.source.localRevision)
            assertEquals("review-1", call.source.reviewBinding)
            assertEquals(bridge.now.get() + 90_000L, call.source.reviewDeadlineElapsed)
            assertTrue(call.screen.active)
            item("editor-trial-status").assertTextContains("Проверяем доступ", substring = true)
            item("editor-publish", false).assertIsNotEnabled()
            finish(call, true)
            item("editor-trial-status").assertTextContains("Панель ответила", substring = true)
            item("editor-publish", true).assertIsEnabled()
            compose.onNodeWithTag("editor-trial-check").assertDoesNotExist()
            assertEquals(listOf(Kind.OPEN, Kind.PREVIEW), bridge.commands.toList())
        } finally { call.answer.complete(false) }
    }

    @Test fun trialPauseRetiresOwnerAndRejectsLateReplyAfterNewPreview() {
        val bridge = content()
        open(bridge)
        val first = start(bridge)
        try {
            val reads = bridge.statusReads.get()
            compose.activityRule.scenario.moveToState(Lifecycle.State.STARTED)
            assertFalse(first.screen.active)
            assertEquals(reads, bridge.statusReads.get())
            compose.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)
            item("editor-preview", true).performClick()
            val next = start(bridge)
            try {
                assertNotSame(first.screen, next.screen)
                assertEquals("review-2", next.source.reviewBinding)
                finish(first, true)
                assertTrue(next.screen.active)
                item("editor-trial-status").assertTextContains("Проверяем доступ", substring = true)
                finish(next, false)
                item("editor-trial-status").assertTextContains("Не удалось подтвердить", substring = true)
                assertEquals(listOf(Kind.OPEN, Kind.PREVIEW, Kind.PREVIEW), bridge.commands.toList())
            } finally { next.answer.complete(false) }
        } finally { first.answer.complete(false) }
    }

    @Test fun trialRouteDiscardsResultsAfterGenerationChangeOrDisposal() {
        val bridge = content()
        open(bridge)
        val disposed = start(bridge)
        try {
            compose.runOnIdle { mounted.value = false }
            compose.waitForIdle()
            assertFalse(disposed.screen.active)
            compose.runOnIdle { mounted.value = true }
            open(bridge)
            finish(disposed, true)
            item("editor-trial-check", true).assertIsEnabled()
            val replaced = start(bridge)
            bridge.generation++
            finish(replaced, true)
            item("admin-login", true).assertIsDisplayed()
            compose.onNodeWithTag("editor-content").assertDoesNotExist()
            assertFalse(Kind.PUBLISH in bridge.commands)
        } finally { disposed.answer.complete(false) }
    }

    @Test fun trialRouteExpiresAndPreservesUnsentEditsAcrossPause() {
        val bridge = content()
        open(bridge)
        val call = start(bridge)
        bridge.now.set(call.source.reviewDeadlineElapsed)
        finish(call, true)
        item("editor-preview", true)
        compose.onNodeWithTag("editor-trial-status").assertDoesNotExist()
        item("editor-preview", true).performClick()
        item("editor-trial-check", true)
        item("editor-page-input").performTextReplacement("unsent")
        compose.activityRule.scenario.moveToState(Lifecycle.State.STARTED)
        compose.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)
        item("editor-page-input").assert(SemanticsMatcher.expectValue(
            SemanticsProperties.EditableText, AnnotatedString("unsent")))
        item("editor-save-local", true).assertIsEnabled()
        compose.onNodeWithTag("editor-publish").assertDoesNotExist()
        assertEquals(1, bridge.calls.size)
        assertEquals(listOf(Kind.OPEN, Kind.PREVIEW, Kind.PREVIEW), bridge.commands.toList())
    }
}
