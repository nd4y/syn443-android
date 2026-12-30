package io.syn443.android

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import io.syn443.android.admin.*
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test

/** Only synthetic presentations and explicit button callbacks. */
class AdminTrialUiTest {
    @get:Rule val compose = createComposeRule()

    private fun review(
        binding: String = "review-a", revision: Long = 2L, document: String = "document-a",
        until: Long = 60_000L, recipients: List<String> = listOf("device-a"),
        initial: Boolean = false, unassigned: Boolean = initial, eligible: Boolean = true,
    ) = AdminEditorModel(
        device = "device-a", privateDraftRevision = 1, desiredHeadRevision = if (unassigned) 0L else 4L,
        localRevision = revision, documentBinding = document, phase = AdminEditorPhase.REVIEW,
        pages = listOf("{}"), reviewBinding = binding, reviewDeadlineElapsed = until,
        recipients = recipients, initialAssignment = initial, unassigned = unassigned,
        canCheckLocalTrial = eligible,
    )

    private fun node(tag: String): SemanticsNodeInteraction {
        compose.onNodeWithTag("editor-content").performScrollToNode(hasTestTag(tag))
        return compose.onNodeWithTag(tag)
    }

    @Test fun trialCheckRequiresOneLiveRecipientAndOneExplicitTap() {
        for (recipients in listOf(emptyList(), listOf("device-b"), listOf("device-a", "device-b"))) {
            assertThrows(IllegalArgumentException::class.java) { review(recipients = recipients) }
        }
        assertThrows(IllegalArgumentException::class.java) { review(initial = true) }
        assertThrows(IllegalArgumentException::class.java) { review(unassigned = true) }
        assertThrows(IllegalArgumentException::class.java) { review(binding = "") }
        assertThrows(IllegalArgumentException::class.java) { review(until = 0L) }
        assertThrows(IllegalArgumentException::class.java) { review(revision = 0L) }
        val model = mutableStateOf(review(eligible = false))
        val status = mutableStateOf(AdminTrialStatus.HIDDEN)
        val calls = mutableListOf<String>()
        compose.setContent {
            MaterialTheme {
                AdminEditorScreen(model.value, AdminEditorActions(
                    checkLocalTrial = { calls += "check" }, publish = { _, _ -> calls += "publish" },
                    preview = { calls += "preview" }, saveDraft = { calls += "save" },
                ), elapsed = { 1000L }, trialStatus = status.value)
            }
        }
        node("editor-publish").assertIsEnabled()
        compose.onNodeWithTag("editor-trial-check").assertDoesNotExist()
        compose.onNodeWithTag("editor-trial-status").assertDoesNotExist()
        compose.runOnIdle { model.value = review() }
        node("editor-publish").assertIsEnabled()
        compose.onNodeWithTag("editor-trial-check").assertDoesNotExist()
        compose.runOnIdle {
            model.value = review(eligible = false)
            status.value = AdminTrialStatus.AVAILABLE
        }
        node("editor-publish").assertIsNotEnabled()
        compose.onNodeWithTag("editor-trial-check").assertDoesNotExist()
        compose.runOnIdle { model.value = review() }
        node("editor-trial-help").assertTextContains("не переключает VPN и не публикует изменения", substring = true)
        val check = node("editor-trial-check").assertTextEquals("Проверить на этом устройстве").assertIsEnabled()
        compose.runOnIdle { assertTrue(calls.isEmpty()) }
        check.performSemanticsAction(SemanticsActions.OnClick) { click -> click(); click() }
        node("editor-publish").assertIsNotEnabled()
        node("editor-title")
        node("editor-trial-check").assertIsNotEnabled()
        compose.runOnIdle { assertEquals(listOf("check"), calls) }
    }

    @Test fun trialProgressAndResultStaySeparateFromPublication() {
        val original = review()
        val model = mutableStateOf(original)
        val status = mutableStateOf(AdminTrialStatus.AVAILABLE)
        var published = 0
        var checks = 0
        compose.setContent {
            CompositionLocalProvider(LocalDensity provides Density(LocalDensity.current.density, 1.6f)) {
                MaterialTheme {
                    Box(Modifier.size(320.dp, 460.dp)) {
                        AdminEditorScreen(model.value, AdminEditorActions(
                            publish = { _, _ -> published++ }, checkLocalTrial = { checks++ },
                        ), elapsed = { 1000L }, trialStatus = status.value)
                    }
                }
            }
        }
        node("editor-trial-check").assertIsDisplayed().assertIsEnabled()
        node("editor-publish").performClick()
        compose.onNodeWithTag("editor-confirm-dialog").assertIsDisplayed()
        compose.runOnIdle {
            model.value = original.withBusy(true)
            assertTrue(model.value.canCheckLocalTrial)
            status.value = AdminTrialStatus.CHECKING
        }
        compose.onNodeWithTag("editor-confirm-dialog").assertDoesNotExist()
        node("editor-trial-status").assertTextContains("Проверяем доступ", substring = true)
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.LiveRegion, LiveRegionMode.Polite))
        compose.runOnIdle { model.value = original }
        node("editor-publish").assertIsNotEnabled()
        compose.onNodeWithTag("editor-trial-check").assertDoesNotExist()
        compose.runOnIdle { status.value = AdminTrialStatus.VERIFIED }
        node("editor-trial-status").assertTextContains("Панель ответила", substring = true)
            .assertTextContains("изменения не опубликованы", substring = true)
        node("editor-publish").assertIsEnabled()
        compose.runOnIdle { status.value = AdminTrialStatus.FAILED }
        node("editor-trial-status").assertTextContains("Не удалось подтвердить", substring = true)
        compose.onNodeWithTag("editor-confirm-dialog").assertDoesNotExist()
        compose.runOnIdle {
            assertEquals(0, published)
            assertEquals(0, checks)
            model.value = original.withFailure("REAUTHENTICATE")
            assertFalse(model.value.canCheckLocalTrial)
        }
        compose.onNodeWithTag("editor-trial-status").assertDoesNotExist()
    }

    @Test fun trialReviewRefusesStaleBusyEditedAndExpiredActions() {
        val original = review()
        val source = mutableStateOf(original)
        val mounted = mutableStateOf(true)
        var now = 1000L
        var calls = 0
        lateinit var guarded: () -> Unit
        compose.setContent {
            if (mounted.value) MaterialTheme {
                // Capture the screen's one-shot application guard, never a
                // detached Android accessibility action.
                val confirm = rememberDraftConfirmation(source.value) { calls++ }
                SideEffect { guarded = confirm }
                AdminEditorScreen(source.value, AdminEditorActions(
                    checkLocalTrial = { calls++ }, publish = { _, _ -> calls++ },
                ), elapsed = { now }, trialStatus = AdminTrialStatus.AVAILABLE)
            }
        }
        node("editor-trial-check").assertIsEnabled()
        val stale = compose.runOnIdle { guarded }
        for (changed in listOf(original.withBusy(true), review(revision = 3L), review(document = "document-b"),
                review(until = 70_000L), review(eligible = false, recipients = listOf("device-b")))) {
            compose.runOnIdle { source.value = changed }
            node("editor-publish").assertIsNotEnabled()
            compose.onNodeWithTag("editor-trial-check").assertDoesNotExist()
        }
        compose.runOnIdle { source.value = original }
        node("editor-trial-check").assertIsEnabled()
        val removed = compose.runOnIdle { stale(); guarded }
        compose.runOnIdle { mounted.value = false }
        compose.onNodeWithTag("editor-content").assertDoesNotExist()
        compose.runOnIdle { mounted.value = true }
        node("editor-trial-check").assertIsEnabled()
        compose.runOnIdle { removed(); assertEquals(0, calls) }
        node("editor-page-input").performTextReplacement("edited")
        node("editor-publish").assertIsNotEnabled()
        compose.onNodeWithTag("editor-trial-check").assertDoesNotExist()
        compose.runOnIdle { source.value = review(binding = "review-b", document = "document-b") }
        val check = node("editor-trial-check").assertIsEnabled()
        compose.runOnIdle { now = 60_000L }
        check.performSemanticsAction(SemanticsActions.OnClick) { it() }
        node("editor-review-expired").assertExists()
        node("editor-publish").assertIsNotEnabled()
        compose.runOnIdle { assertEquals(0, calls) }
    }
}
