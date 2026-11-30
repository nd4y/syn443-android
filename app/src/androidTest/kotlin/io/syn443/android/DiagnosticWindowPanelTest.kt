package io.syn443.android

import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.Modifier
import androidx.lifecycle.Lifecycle
import io.syn443.android.observability.DiagnosticWindowCounters.Category
import io.syn443.android.support.DiagnosticWindowPanel
import io.syn443.android.support.DiagnosticWindowScreenOwner
import io.syn443.android.support.DiagnosticWindowSendFence
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

class DiagnosticWindowPanelTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()

    private fun window(state: String, dns: Int = 0): JSONObject = JSONObject().put("state", state)
        .put("remainingMs", 300_000).put("recipient", "https://control.example.invalid").also { view ->
            if (state == "accepted" || state == "preview") {
                val counts = JSONObject()
                for (category in Category.entries) counts.put(category.wire, if(category==Category.DNS)dns else 0)
                view.put("counters", counts)
            }
        }

    @Test fun diagnosticWindowReviewRequiresExplicitCheckConsentAndRevocation() {
        val calls = CopyOnWriteArrayList<Pair<String, String>>()
        compose.setContent {
            MaterialTheme {
                Column {
                    DiagnosticWindowPanel(compose.activity.lifecycle) { action, owner ->
                        calls += action to owner.id
                        when (action) {
                            "diagnostic-window-start" -> JSONObject().put("state", "pending")
                            "diagnostic-window-status" -> if(calls.any { it.first=="diagnostic-window-accept" })
                                window("accepted",dns=2) else window("offer")
                            "diagnostic-window-accept" -> window("accepted")
                            "diagnostic-window-revoke" -> JSONObject().put("state", "unavailable")
                            else -> error("unexpected diagnostic action")
                        }
                    }
                }
            }
        }
        compose.runOnIdle { assertTrue(calls.isEmpty()) }
        compose.onNodeWithTag("diagnostic-window-start").performClick()
        compose.waitUntil(5_000) { calls.any { it.first == "diagnostic-window-status" } }
        compose.onNodeWithTag("diagnostic-window-recipient").assertTextEquals("Получатель: https://control.example.invalid")
        compose.onNodeWithTag("diagnostic-window-counter-total").assertDoesNotExist()
        compose.runOnIdle {
            assertEquals(listOf("diagnostic-window-start", "diagnostic-window-status"), calls.map { it.first })
        }
        compose.onNodeWithTag("diagnostic-window-accept").performClick()
        compose.onNodeWithTag("diagnostic-window-accepted").assertExists()
        compose.onNodeWithTag("diagnostic-window-counter-total").assertTextEquals("Учтено событий: 0")
        compose.onNodeWithTag("diagnostic-window-counter-refresh").performClick()
        compose.onNodeWithTag("diagnostic-window-counter-dns").assertTextEquals("DNS: 2")
        compose.onNodeWithTag("diagnostic-window-revoke").performClick()
        compose.waitUntil(5_000) { calls.lastOrNull()?.first == "diagnostic-window-revoke" }
        compose.onNodeWithTag("diagnostic-window-accepted").assertDoesNotExist()
        compose.onNodeWithTag("diagnostic-window-counter-total").assertDoesNotExist()
        assertEquals(1, calls.map { it.second }.distinct().size)
        assertEquals(listOf("diagnostic-window-start", "diagnostic-window-status",
            "diagnostic-window-accept", "diagnostic-window-status", "diagnostic-window-revoke"), calls.map { it.first })
    }

    @Test fun leavingDiagnosticsRevokesTheOfferWithoutAcceptingOrRestartingOnReturn() {
        val calls = CopyOnWriteArrayList<String>()
        compose.setContent {
            MaterialTheme {
                Column {
                    DiagnosticWindowPanel(compose.activity.lifecycle) { action, owner ->
                        calls += action
                        if (action == "diagnostic-window-revoke") assertFalse(owner.foreground.get())
                        if (action == "diagnostic-window-start") window("offer")
                        else JSONObject().put("state", "unavailable")
                    }
                }
            }
        }
        compose.onNodeWithTag("diagnostic-window-start").performClick()
        compose.onNodeWithTag("diagnostic-window-accept").assertExists()
        compose.activityRule.scenario.moveToState(Lifecycle.State.STARTED)
        compose.waitUntil(5_000) { calls.contains("diagnostic-window-revoke") }
        compose.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)
        compose.onNodeWithTag("diagnostic-window-start").assertExists()
        compose.onNodeWithTag("diagnostic-window-accept").assertDoesNotExist()
        assertEquals(listOf("diagnostic-window-start", "diagnostic-window-revoke"), calls.toList())
    }

    @Test fun frozenPreviewRequiresSeparateExplicitSendAndShowsConfirmedReceipt() {
        val calls = CopyOnWriteArrayList<String>()
        compose.setContent {
            MaterialTheme {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    DiagnosticWindowPanel(compose.activity.lifecycle) { action, _ ->
                        calls += action
                        when (action) {
                            "diagnostic-window-start" -> window("offer")
                            "diagnostic-window-accept" -> window("accepted", dns=1)
                            "diagnostic-window-prepare-send" -> window("preview", dns=3)
                            "diagnostic-window-send" -> JSONObject().put("state", "sent")
                            "diagnostic-window-revoke" -> JSONObject().put("state", "unavailable")
                            else -> error("unexpected diagnostic action")
                        }
                    }
                }
            }
        }
        compose.onNodeWithTag("diagnostic-window-start").performClick()
        compose.onNodeWithTag("diagnostic-window-accept").performClick()
        compose.onNodeWithTag("diagnostic-window-send").assertDoesNotExist()
        compose.onNodeWithTag("diagnostic-window-prepare-send").performScrollTo().performClick()
        compose.onNodeWithTag("diagnostic-window-counter-dns").assertTextEquals("DNS: 3")
        assertEquals(listOf("diagnostic-window-start", "diagnostic-window-accept", "diagnostic-window-prepare-send"), calls.toList())
        compose.onNodeWithTag("diagnostic-window-send").performScrollTo().performClick()
        compose.onNodeWithTag("diagnostic-window-sent").assertExists()
        assertEquals(1, calls.count { it == "diagnostic-window-send" })
    }

    @Test fun foregroundLossClosesTheSendFenceAndNotifiesTheControllerWithoutPolling() {
        val owner=DiagnosticWindowScreenOwner()
        DiagnosticWindowSendFence(owner.startSend()).use { fence ->
            assertTrue(fence.open())
            val closed=CountDownLatch(1)
            fence.watch { closed.countDown() }
            owner.leaveForeground()
            assertFalse(fence.open())
            assertTrue(closed.await(5,TimeUnit.SECONDS))
            assertThrows(IllegalStateException::class.java) { owner.startSend() }
        }
    }
}
