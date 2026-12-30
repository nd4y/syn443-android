package io.syn443.android

import android.view.KeyEvent
import android.view.View
import android.view.ViewGroup
import android.view.inspector.WindowInspector
import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.window.DialogWindowProvider
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.lifecycle.Lifecycle
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.admin.*
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test

/** Only synthetic editor state. The independent publish action must never run. */
class AdminTrialConsentTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()
    private var now = 1_000L
    private var confirmed = 0
    private var published = 0
    private val source = mutableStateOf(review())
    private val status = mutableStateOf(AdminTrialStatus.VERIFIED)
    private val offer = mutableStateOf<AdminTrialOffer?>(null)
    private val overlay = mutableStateOf(false)

    private fun review(device: String = "device-a", binding: String = "review-a", eligible: Boolean = true) =
        AdminEditorModel(device = device, localRevision = 2L, privateDraftRevision = 1L, desiredHeadRevision = 4L,
            phase = AdminEditorPhase.REVIEW, documentBinding = "document-a", pages = listOf("{}"),
            reviewBinding = binding, reviewDeadlineElapsed = 61_000L, canCheckLocalTrial = eligible,
            recipients = listOf(if (eligible) device else "other-device"))

    private fun fresh(until: Long = 31_000L, restore: Long = 46_000L) =
        AdminTrialOffer(until, restore) { confirmed++ }

    private fun show(large: Boolean = false) {
        compose.setContent {
            val density = LocalDensity.current
            CompositionLocalProvider(LocalDensity provides if (large) Density(density.density, 2f) else density) {
                MaterialTheme {
                    Box(if (large) Modifier.size(300.dp, 460.dp) else Modifier) {
                        AdminEditorScreen(source.value, AdminEditorActions(
                            publish = { _, _ -> published++ }, checkLocalTrial = { error("unexpected preflight") },
                        ), elapsed = { now }, trialStatus = status.value, trialOffer = offer.value)
                    }
                    if (overlay.value) Dialog(onDismissRequest = {}) { Text("Другое окно") }
                }
            }
        }
    }

    private fun editor(tag: String): SemanticsNodeInteraction {
        compose.onNodeWithTag("editor-content").performScrollToNode(hasTestTag(tag))
        return compose.onNodeWithTag(tag)
    }

    private fun open(): SemanticsNodeInteraction {
        compose.waitUntil(5_000) { compose.activity.hasWindowFocus() }
        editor("editor-trial-open").assertIsEnabled().assertIsDisplayed().performClick()
        compose.waitUntil(5_000) {
            compose.onAllNodes(hasTestTag("editor-trial-confirm") and isEnabled()).fetchSemanticsNodes().size == 1
        }
        compose.onNodeWithTag("editor-trial-dialog").assertIsDisplayed()
        compose.onNodeWithTag("editor-confirm-dialog").assertDoesNotExist()
        return compose.onNodeWithTag("editor-trial-confirm").assertIsDisplayed()
    }

    private fun unavailable() {
        editor("editor-publish")
        compose.onNodeWithTag("editor-trial-open").assertDoesNotExist()
        compose.onNodeWithTag("editor-trial-dialog").assertDoesNotExist()
        compose.runOnIdle { assertEquals(0, confirmed); assertEquals(0, published) }
    }

    @Test fun trialOfferNeedsVerifiedCurrentReviewAndBothTimeBounds() {
        show()
        unavailable()
        for (phase in AdminTrialStatus.entries.filter { it != AdminTrialStatus.VERIFIED }) {
            compose.runOnIdle { status.value = phase; offer.value = fresh() }
            unavailable()
        }
        for (invalid in listOf(fresh(until = now), fresh(restore = 31_000L), fresh(restore = 30_999L))) {
            compose.runOnIdle { status.value = AdminTrialStatus.VERIFIED; offer.value = invalid }
            unavailable()
        }
        compose.runOnIdle { source.value = review(eligible = false); offer.value = fresh() }
        unavailable()
        compose.runOnIdle { source.value = review(); offer.value = fresh() }
        editor("editor-trial-open").performSemanticsAction(SemanticsActions.OnClick) { click ->
            now = 31_000L
            click()
        }
        unavailable()
        compose.runOnIdle { offer.value = fresh(70_000L, 80_000L) }
        open().performSemanticsAction(SemanticsActions.OnClick) { click ->
            now = 30_999L
            click()
        }
        unavailable()
        compose.runOnIdle { offer.value = fresh(70_000L, 80_000L) }
        open().performSemanticsAction(SemanticsActions.OnClick) { click ->
            now = 61_000L
            click()
        }
        unavailable()
        editor("editor-publish").assertIsNotEnabled()
    }

    @Test fun trialConsentKeyboardConfirmsOnceAtLargeTextWithoutPublishing() {
        offer.value = fresh()
        show(large = true)
        val confirm = open()
        compose.onNodeWithText("Изменения не публикуются", substring = true).performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("связь ненадолго прервётся", substring = true).performScrollTo().assertIsDisplayed()
        compose.onNodeWithTag("editor-trial-time").performScrollTo().assertTextContains("30 с", substring = true)
        compose.onNodeWithTag("editor-trial-recovery").performScrollTo().assertIsDisplayed()
            .assertTextContains("45 с", substring = true).assertTextContains("VPN может остаться выключенным", substring = true)
        compose.runOnIdle { assertEquals(0, confirmed) }
        // Compose key injection bypasses the window's touch-mode transition.
        // Verify real keyboard traversal after touch scrolling, including the
        // dialog's own window. Never activate an unfocused or substituted node.
        fun dialog(view: View): Boolean =
            if (view is DialogWindowProvider) view.isAttachedToWindow && view.isShown && view.hasWindowFocus()
            else view is ViewGroup && (0 until view.childCount).any { dialog(view.getChildAt(it)) }
        val instrument = InstrumentationRegistry.getInstrumentation()
        fun key(code: Int) {
            compose.runOnIdle {
                check(!compose.activity.hasWindowFocus() &&
                    WindowInspector.getGlobalWindowViews().count(::dialog) == 1)
                assertEquals(0, confirmed)
                assertEquals(0, published)
            }
            instrument.sendKeyDownUpSync(code)
            compose.waitForIdle()
        }
        val focused = hasTestTag("editor-trial-confirm") and isFocused() and isEnabled()
        for (step in 1..6) {
            key(KeyEvent.KEYCODE_TAB)
            if (compose.onAllNodes(focused).fetchSemanticsNodes().size == 1) break
        }
        confirm.assertIsDisplayed().assertIsEnabled().assertIsFocused()
        key(KeyEvent.KEYCODE_ENTER)
        compose.onNodeWithTag("editor-trial-dialog").assertDoesNotExist()
        editor("editor-publish").assertIsNotEnabled()
        compose.runOnIdle { assertEquals(1, confirmed); assertEquals(0, published) }
    }

    @Test fun trialConsentExcludesPublicationAndRejectsLateOrRepeatedTaps() {
        offer.value = fresh()
        show()
        editor("editor-publish").performClick()
        compose.onNodeWithTag("editor-confirm-dialog").assertIsDisplayed()
        compose.onNodeWithTag("editor-trial-dialog").assertDoesNotExist()
        compose.onNodeWithTag("editor-confirm-cancel").performClick()
        open()
        compose.onNodeWithTag("editor-publish").assertIsNotEnabled()
        compose.onNodeWithTag("editor-trial-cancel").performClick()
        compose.onNodeWithTag("editor-trial-dialog").assertDoesNotExist()
        compose.runOnIdle { assertEquals(0, confirmed); assertEquals(0, published) }
        open().performSemanticsAction(SemanticsActions.OnClick) { click ->
            now = 31_000L
            click()
        }
        unavailable()
        compose.runOnIdle { offer.value = fresh(51_000L, 58_000L) }
        open().performSemanticsAction(SemanticsActions.OnClick) { click -> click(); click() }
        editor("editor-title")
        editor("editor-publish").assertIsNotEnabled()
        compose.onNodeWithTag("editor-trial-open").assertDoesNotExist()
        compose.runOnIdle { assertEquals(1, confirmed); assertEquals(0, published) }
    }

    @Test fun trialConsentRetiresOnPauseFocusBusyAndReviewChanges() {
        val original = source.value
        offer.value = fresh()
        show()
        open()
        compose.activityRule.scenario.moveToState(Lifecycle.State.STARTED)
        compose.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)
        unavailable()
        compose.runOnIdle { offer.value = fresh() }
        open()
        compose.runOnIdle { overlay.value = true }
        compose.waitUntil(5_000) {
            compose.onAllNodesWithTag("editor-trial-dialog").fetchSemanticsNodes().isEmpty()
        }
        compose.runOnIdle { overlay.value = false }
        unavailable()
        for (changed in listOf(original.withBusy(true), review(device = "device-b"), review(binding = "review-b"))) {
            compose.runOnIdle { offer.value = fresh() }
            open()
            compose.runOnIdle { source.value = changed }
            unavailable()
            compose.runOnIdle { source.value = original }
            unavailable()
        }
        compose.runOnIdle { offer.value = fresh() }
        open()
        compose.runOnIdle { offer.value = null }
        unavailable()
    }
}
