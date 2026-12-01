package io.syn443.android

import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.lifecycle.Lifecycle
import io.syn443.android.support.*
import io.syn443.android.vpn.AssignedRouteForegroundBridge
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicReference
import kotlin.coroutines.Continuation
import kotlin.coroutines.resume
import kotlin.coroutines.suspendCoroutine

class AssignedRouteDiagnosticPanelTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()
    private fun state(name: String, revision: Long = 1, remaining: Long = 60_000) = JSONObject()
        .put("schemaVersion", 1).put("state", name).put("revision", revision).also {
            if (name in setOf("offer", "preview", "uncertain")) it.put("remainingMs", remaining)
            if (name in setOf("preview", "uncertain")) it.put("outcome", "UNKNOWN").put("checks", 2)
                .put("observations", JSONArray().put(JSONObject().put("outcome", "UNKNOWN").put("code", "probe_unavailable"))
                    .put(JSONObject().put("outcome", "SKIPPED").put("code", "not_checked")))
        }
    private fun content(rpc: suspend (String, DiagnosticWindowScreenOwner, Long) -> JSONObject) {
        compose.setContent { MaterialTheme { Column(Modifier.verticalScroll(rememberScrollState())) {
            AssignedRouteDiagnosticPanel(compose.activity.lifecycle, rpc)
        } } }
    }
    private fun click(tag: String) = compose.onNodeWithTag(tag).performScrollTo().performClick()

    @Test fun openingIsIdleThenExplicitCheckRunReviewAndSendShowEveryOrdinal() {
        val calls = CopyOnWriteArrayList<Pair<String, String>>()
        var current = state("offer")
        content { method, owner, _ ->
            calls += method to owner.id
            when (method) {
                AssignedRouteForegroundBridge.CHECK -> current
                AssignedRouteForegroundBridge.RUN -> state("preview", 2).also { current = it }
                AssignedRouteForegroundBridge.SEND -> state("stored", 3)
                AssignedRouteForegroundBridge.STATE -> current
                else -> state("unavailable")
            }
        }
        compose.runOnIdle { assertTrue(calls.isEmpty()) }
        click("assigned-route-check"); compose.onNodeWithTag("assigned-route-send").assertDoesNotExist()
        click("assigned-route-run")
        compose.onNodeWithTag("assigned-route-observation-1").assertTextEquals("1. Неизвестно - проверка недоступна.")
        compose.onNodeWithTag("assigned-route-observation-2").assertTextEquals("2. Пропущена - проверка не выполнялась.")
        assertEquals(0, calls.count { it.first == AssignedRouteForegroundBridge.SEND })
        click("assigned-route-send"); compose.onNodeWithTag("assigned-route-stored").assertExists()
        assertEquals(1, calls.count { it.first == AssignedRouteForegroundBridge.CHECK })
        assertEquals(1, calls.count { it.first == AssignedRouteForegroundBridge.RUN })
        assertEquals(1, calls.count { it.first == AssignedRouteForegroundBridge.SEND })
        assertEquals(1, calls.map { it.second }.distinct().size)
    }

    @Test fun uncertainDeliveryRequiresExplicitRetryWithSameOwnerAndNewExactRevision() {
        val sends = CopyOnWriteArrayList<Pair<String, Long>>()
        var current = state("offer"); var runs = 0
        content { method, owner, revision -> when (method) {
            AssignedRouteForegroundBridge.CHECK -> current
            AssignedRouteForegroundBridge.RUN -> state("preview", 2).also { runs++; current = it }
            AssignedRouteForegroundBridge.SEND -> {
                sends += owner.id to revision
                (if (sends.size == 1) state("uncertain", 3) else state("stored", 4)).also { current = it }
            }
            AssignedRouteForegroundBridge.STATE -> current
            else -> state("unavailable")
        } }
        click("assigned-route-check"); click("assigned-route-run"); click("assigned-route-send")
        compose.onNodeWithTag("assigned-route-uncertain").assertExists()
        compose.onNodeWithTag("assigned-route-stored").assertDoesNotExist()
        compose.runOnIdle { assertEquals(1, sends.size) }
        click("assigned-route-send"); compose.onNodeWithTag("assigned-route-stored").assertExists()
        assertEquals(listOf(2L, 3L), sends.map { it.second }); assertEquals(1, sends.map { it.first }.distinct().size)
        assertEquals(1, runs)
    }

    @Test fun backDuringRunRevokesForegroundAndDiscardsLatePreviewWithoutSending() {
        val pending = AtomicReference<Continuation<JSONObject>?>()
        val captured = AtomicReference<DiagnosticWindowScreenOwner?>()
        val calls = CopyOnWriteArrayList<String>()
        content { method, owner, _ ->
            calls += method; captured.set(owner)
            when (method) {
                AssignedRouteForegroundBridge.CHECK -> state("offer")
                AssignedRouteForegroundBridge.RUN -> suspendCoroutine { pending.set(it) }
                AssignedRouteForegroundBridge.STATE -> state("offer")
                else -> state("unavailable")
            }
        }
        click("assigned-route-check"); click("assigned-route-run")
        compose.waitUntil(5_000) { pending.get() != null }
        compose.runOnIdle { compose.activity.onBackPressedDispatcher.onBackPressed() }
        compose.waitUntil(5_000) { captured.get()?.foreground?.get() == false }
        try { pending.getAndSet(null)?.resume(state("preview", 2)) }
        finally { pending.getAndSet(null)?.resume(state("unavailable")) }
        compose.onNodeWithTag("assigned-route-send").assertDoesNotExist()
        compose.onNodeWithTag("assigned-route-check").assertIsEnabled()
        assertFalse(calls.contains(AssignedRouteForegroundBridge.SEND))
    }

    @Test fun pauseDuringCheckRejectsLateOfferAndResumeDoesNotRestartLookup() {
        val pending = AtomicReference<Continuation<JSONObject>?>()
        val captured = AtomicReference<DiagnosticWindowScreenOwner?>()
        var checks = 0
        content { method, owner, _ ->
            captured.set(owner)
            if (method == AssignedRouteForegroundBridge.CHECK) { checks++; suspendCoroutine { pending.set(it) } }
            else state("unavailable")
        }
        click("assigned-route-check"); compose.waitUntil(5_000) { pending.get() != null }
        compose.activityRule.scenario.moveToState(Lifecycle.State.STARTED)
        compose.waitUntil(5_000) { captured.get()?.foreground?.get() == false }
        pending.getAndSet(null)?.resume(state("offer"))
        compose.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)
        compose.onNodeWithTag("assigned-route-run").assertDoesNotExist()
        compose.onNodeWithTag("assigned-route-check").assertIsEnabled(); assertEquals(1, checks)
    }

    @Test fun revisionReplacementOrPanelCollapseClosesOldOwnerWithoutFurtherRequests() {
        val generation = mutableStateOf(0)
        val expanded = mutableStateOf(true)
        val captured = AtomicReference<DiagnosticWindowScreenOwner?>()
        var checks = 0
        compose.setContent { MaterialTheme { Column(Modifier.verticalScroll(rememberScrollState())) { if (expanded.value) key(generation.value) {
            AssignedRouteDiagnosticPanel(compose.activity.lifecycle) { method, owner, _ ->
                captured.set(owner)
                if (method == AssignedRouteForegroundBridge.CHECK) checks++
                state("offer")
            }
        } } } }
        click("assigned-route-check"); val old = checkNotNull(captured.get())
        compose.runOnIdle { generation.value++ }
        compose.runOnIdle { assertFalse(old.foreground.get()); assertEquals(1, checks) }
        compose.onNodeWithTag("assigned-route-run").assertDoesNotExist()
        click("assigned-route-check"); val replacement = checkNotNull(captured.get())
        assertNotSame(old, replacement)
        compose.runOnIdle { expanded.value = false }
        compose.runOnIdle { assertFalse(replacement.foreground.get()); assertEquals(2, checks) }
    }

    @Test fun deadlineDuringPreviewRemovesSendAndDoesNotTransmitExpiredData() {
        var current = state("offer"); var sends = 0
        content { method, _, _ -> when (method) {
            AssignedRouteForegroundBridge.CHECK -> current
            AssignedRouteForegroundBridge.RUN -> state("preview", 2, 1_000).also { current = it }
            AssignedRouteForegroundBridge.STATE -> current
            AssignedRouteForegroundBridge.SEND -> { sends++; state("stored", 3) }
            else -> state("unavailable")
        } }
        click("assigned-route-check"); click("assigned-route-run")
        compose.onNodeWithTag("assigned-route-send").assertExists()
        compose.waitUntil(5_000) { compose.onAllNodesWithTag("assigned-route-unavailable").fetchSemanticsNodes().isNotEmpty() }
        compose.onNodeWithTag("assigned-route-send").assertDoesNotExist(); assertEquals(0, sends)
    }

    @Test fun staleRevisionNeverPublishesPreviewOrTransmitsAnyResult() {
        var current = state("offer", 3); var sends = 0
        content { method, _, _ -> when (method) {
            AssignedRouteForegroundBridge.CHECK -> current
            AssignedRouteForegroundBridge.RUN -> state("preview", 2)
            AssignedRouteForegroundBridge.SEND -> { sends++; state("unavailable") }
            AssignedRouteForegroundBridge.STATE -> current
            else -> state("unavailable")
        } }
        click("assigned-route-check"); click("assigned-route-run")
        compose.onNodeWithTag("assigned-route-unavailable").assertExists()
        compose.onNodeWithTag("assigned-route-send").assertDoesNotExist(); assertEquals(0, sends)
        compose.onNodeWithTag("assigned-route-stored").assertDoesNotExist()
    }

    @Test fun unavailableSendReceiptShowsUnconfirmedWithoutAnotherRunOrSend() {
        var current = state("offer"); var runs = 0; var sends = 0
        content { method, _, _ -> when (method) {
            AssignedRouteForegroundBridge.CHECK -> current
            AssignedRouteForegroundBridge.RUN -> state("preview", 2).also { runs++; current = it }
            AssignedRouteForegroundBridge.SEND -> { sends++; state("unavailable", 3) }
            AssignedRouteForegroundBridge.STATE -> current
            else -> state("unavailable")
        } }
        click("assigned-route-check"); click("assigned-route-run"); click("assigned-route-send")
        compose.onNodeWithTag("assigned-route-unknown").assertExists()
        compose.onNodeWithTag("assigned-route-stored").assertDoesNotExist()
        compose.onNodeWithTag("assigned-route-send").assertDoesNotExist()
        compose.runOnIdle { assertEquals(1, runs); assertEquals(1, sends) }
    }

    @Test fun closedPreviewDecoderRejectsExtraTargetsUnknownCodesAndOutOfBoundsRows() {
        val valid = state("preview", 2)
        assertEquals(2, AssignedRouteUiView.decode(valid).observations.size)
        val mutations: List<(JSONObject) -> Unit> = listOf(
            { it.put("target", "https://probe.example.invalid") }, { it.put("remainingMs", 0) },
            { it.put("revision", 1.5) }, { it.put("checks", 5) }, { it.put("checks", 1) },
            { it.getJSONArray("observations").getJSONObject(0).put("code", "raw_message") },
            { it.getJSONArray("observations").getJSONObject(1).put("outcome", "TRUE") },
            { it.put("state", "done") })
        mutations.forEach { change ->
            val bad = JSONObject(valid.toString()); change(bad)
            assertThrows(Exception::class.java) { AssignedRouteUiView.decode(bad) }
        }
    }
}
