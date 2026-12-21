package io.syn443.android

import android.os.SystemClock
import android.view.KeyEvent
import android.view.View
import android.view.ViewGroup
import android.view.inspector.WindowInspector
import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.window.DialogWindowProvider
import androidx.lifecycle.Lifecycle
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.support.DiagnosticWindowScreenOwner
import io.syn443.android.support.SupportStatusPanel
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicReference
import kotlin.coroutines.Continuation
import kotlin.coroutines.resume
import kotlin.coroutines.suspendCoroutine

class SupportStatusPanelTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()

    private fun state(value: String) = JSONObject().put("schemaVersion", 1).put("state", value)

    private fun review(value: String) = state(value).put("recipient", "control_plane")
        .put("expiresAtMs", 1_800_000_060_000L).put("remainingMs", 60_000L).also {
            if (value == "preview") it.put("capturedAfterMs", 1_800_000_000_000L)
                .put("capturedBeforeMs", 1_800_000_004_000L)
                .put("snapshot", JSONObject().put("build", 1).put("phase", "off")
                    .put("policyRevision", 0).put("engineKnown", true).put("engineActive", false).put("network", "wifi"))
        }

    private fun content(reconnect: Boolean = false, rpc: suspend (String, DiagnosticWindowScreenOwner) -> JSONObject) {
        compose.setContent {
            MaterialTheme {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    SupportStatusPanel(compose.activity.lifecycle, reconnect, rpc)
                }
            }
        }
    }

    @Test fun statusRequiresLookupPreviewAndSeparateSend() {
        val calls = CopyOnWriteArrayList<Pair<String, String>>()
        content { action, owner ->
            calls += action to owner.id
            when (action) {
                "support-status-start" -> state("pending")
                "support-status-status" -> review("offer")
                "support-status-preview" -> review("preview")
                "support-status-submit" -> state("completed").put("acceptedAtMs", 1_800_000_005_000L)
                "support-status-cancel" -> {
                    assertFalse(owner.foreground.get())
                    state("unavailable")
                }
                else -> error("unexpected status action")
            }
        }
        compose.runOnIdle { assertTrue(calls.isEmpty()) }
        compose.onNodeWithTag("support-status-start").performClick()
        compose.waitUntil(5_000) { calls.any { it.first == "support-status-status" } }
        compose.onNodeWithTag("support-status-deadline").assert(hasText("Время на отправку:", substring = true))
        compose.onNodeWithTag("support-status-submit").assertDoesNotExist()
        compose.onNodeWithTag("support-status-preview").performScrollTo().performClick()
        compose.onNodeWithTag("support-status-phase").assertTextEquals("VPN: выключен")
        compose.onNodeWithTag("support-status-deadline").assertExists()
        compose.runOnIdle { assertFalse(calls.any { it.first == "support-status-submit" }) }
        compose.onNodeWithTag("support-status-submit").performScrollTo().performClick()
        compose.onNodeWithTag("support-status-completed").assertExists()
        compose.waitUntil(5_000) { calls.lastOrNull()?.first == "support-status-cancel" }
        assertEquals(1, calls.map { it.second }.distinct().size)
        assertEquals(listOf("support-status-start", "support-status-status", "support-status-preview",
            "support-status-submit", "support-status-cancel"), calls.map { it.first })
    }

    @Test fun leavingStatusScreenDiscardsLateOfferAndDoesNotLookupOnReturn() {
        val answer = AtomicReference<Continuation<JSONObject>?>()
        val calls = CopyOnWriteArrayList<String>()
        content { action, owner ->
            calls += action
            when (action) {
                "support-status-start" -> suspendCoroutine { answer.set(it) }
                "support-status-cancel" -> {
                    assertFalse(owner.foreground.get())
                    state("unavailable")
                }
                else -> error("unexpected status action")
            }
        }
        try {
            compose.onNodeWithTag("support-status-start").performClick()
            compose.waitUntil(5_000) { answer.get() != null }
            compose.activityRule.scenario.moveToState(Lifecycle.State.STARTED)
            compose.waitUntil(5_000) { calls.contains("support-status-cancel") }
            compose.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)
            checkNotNull(answer.getAndSet(null)).resume(review("offer"))
            compose.onNodeWithTag("support-status-start").assertIsEnabled()
            compose.onNodeWithTag("support-status-preview").assertDoesNotExist()
            assertEquals(listOf("support-status-start", "support-status-cancel"), calls.toList())
        } finally { answer.getAndSet(null)?.resume(state("unavailable")) }
    }

    @Test fun missingSubmitReceiptRemainsUnconfirmedWithoutAutomaticRetry() {
        val calls = CopyOnWriteArrayList<String>()
        content { action, _ ->
            calls += action
            when (action) {
                "support-status-start" -> review("offer")
                "support-status-preview" -> review("preview")
                "support-status-submit", "support-status-cancel" -> state("unavailable")
                else -> error("unexpected status action")
            }
        }
        compose.onNodeWithTag("support-status-start").performClick()
        compose.onNodeWithTag("support-status-preview").performScrollTo().performClick()
        compose.onNodeWithTag("support-status-submit").performScrollTo().performClick()
        compose.onNodeWithTag("support-status-unknown").assertExists()
        compose.onNodeWithTag("support-status-completed").assertDoesNotExist()
        compose.waitUntil(5_000) { calls.lastOrNull() == "support-status-cancel" }
        assertEquals(listOf("support-status-start", "support-status-preview", "support-status-submit",
            "support-status-cancel"), calls.toList())
    }

    @Test fun reconnectForegroundRequiresExplicitLookupAndSendsOneDisposition() {
        val calls = CopyOnWriteArrayList<Pair<String, String>>()
        content(reconnect = true) { action, owner ->
            calls += action to owner.id
            when (action) {
                "support-reconnect-start" -> review("offer")
                "support-reconnect-dismiss" -> state("completed").put("acceptedAtMs", 1_800_000_005_000L)
                "support-reconnect-cancel" -> {
                    assertFalse(owner.foreground.get())
                    state("unavailable")
                }
                else -> error("unexpected reconnect action")
            }
        }
        compose.runOnIdle { assertTrue(calls.isEmpty()) }
        compose.onNodeWithTag("support-reconnect-start").performClick()
        compose.onNodeWithTag("support-reconnect-dialog").assertExists()
        compose.runOnIdle { assertEquals(listOf("support-reconnect-start"), calls.map { it.first }) }
        compose.onNodeWithTag("support-reconnect-dismiss").performClick()
        compose.onNodeWithTag("support-reconnect-completed").assertTextEquals("Ответ доставлен.")
        compose.waitUntil(5_000) { calls.lastOrNull()?.first == "support-reconnect-cancel" }
        assertEquals(1, calls.map { it.second }.distinct().size)
        assertEquals(listOf("support-reconnect-start", "support-reconnect-dismiss", "support-reconnect-cancel"),
            calls.map { it.first })
    }

    @Test fun reconnectForegroundBackCancelsWithoutSubmittingOrReopening() {
        val calls = CopyOnWriteArrayList<String>()
        content(reconnect = true) { action, owner ->
            calls += action
            when (action) {
                "support-reconnect-start" -> review("offer")
                "support-reconnect-cancel" -> {
                    assertFalse(owner.foreground.get())
                    state("unavailable")
                }
                else -> error("unexpected reconnect action")
            }
        }
        compose.onNodeWithTag("support-reconnect-start").performClick()
        // The semantics node can already exist while Android still sends Back
        // to the activity. Wait for the dialog window itself to own input.
        fun focusedDialog(view: View): Boolean =
            if (view is DialogWindowProvider) view.isAttachedToWindow && view.isShown && view.hasWindowFocus()
            else view is ViewGroup && (0 until view.childCount).any { focusedDialog(view.getChildAt(it)) }

        val deadline = SystemClock.uptimeMillis() + 5_000L
        compose.waitUntil(5_000) {
            compose.onAllNodesWithTag("support-reconnect-dialog").fetchSemanticsNodes().size == 1 &&
                compose.runOnIdle { WindowInspector.getGlobalWindowViews().any(::focusedDialog) }
        }
        compose.onNodeWithTag("support-reconnect-dialog").assertExists().assertIsDisplayed()
        assertEquals(listOf("support-reconnect-start"), calls.toList())
        InstrumentationRegistry.getInstrumentation().sendKeyDownUpSync(KeyEvent.KEYCODE_BACK)
        compose.waitUntil((deadline - SystemClock.uptimeMillis()).coerceAtLeast(0L)) {
            calls.lastOrNull() == "support-reconnect-cancel" &&
                compose.onAllNodesWithTag("support-reconnect-dialog").fetchSemanticsNodes().isEmpty()
        }
        compose.onNodeWithTag("support-reconnect-dialog").assertDoesNotExist()
        compose.onNodeWithTag("support-reconnect-start").assertIsEnabled()
        assertEquals(listOf("support-reconnect-start", "support-reconnect-cancel"), calls.toList())
    }
}
