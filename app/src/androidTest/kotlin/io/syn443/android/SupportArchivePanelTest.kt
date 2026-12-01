package io.syn443.android

import android.os.ParcelFileDescriptor
import android.view.KeyEvent
import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.lifecycle.Lifecycle
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.support.*
import io.syn443.identity.Identity
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import kotlin.coroutines.Continuation
import kotlin.coroutines.resume
import kotlin.coroutines.suspendCoroutine

class SupportArchivePanelTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()
    private fun state(value: String) = JSONObject().put("schemaVersion", 1).put("state", value)
    private fun review(value: String): JSONObject = state(value).put("recipient", "control_plane")
        .put("expiresAtMs", 1_800_000_060_000L).put("remainingMs", 60_000L).also { row ->
            if (value in setOf("preview", "confirmed")) DiagnosticArchive.create(emptyList()).use {
                row.put("previewToken", Identity.hash("synthetic-preview".toByteArray()))
                    .put("archiveBytes", it.bytes.size).put("manifest", it.manifest)
            }
        }
    private fun content(clock: () -> Long = android.os.SystemClock::elapsedRealtime,
        rpc: suspend (String, DiagnosticWindowScreenOwner, String?) -> JSONObject) {
        compose.setContent { MaterialTheme {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                SupportArchivePanel(compose.activity.lifecycle, clock, rpc)
            }
        } }
    }
    private fun click(tag: String) = compose.onNodeWithTag("support-archive-$tag").performScrollTo().performClick()

    @Test fun lookupPreparationActualPreviewConfirmationAndSendAreSeparateExplicitChoices() {
        val calls = CopyOnWriteArrayList<String>(); val phase = AtomicReference("offer")
        val offered = AtomicReference<DiagnosticWindowScreenOwner>()
        content { method, owner, token ->
            calls += method; offered.set(owner)
            when (method) {
                "support-archive-start" -> review("offer")
                "support-archive-prepare" -> { phase.set("preview"); review("preview") }
                "support-archive-confirm" -> {
                    assertEquals(review("preview").getString("previewToken"), token)
                    phase.set("confirmed"); review("confirmed")
                }
                "support-archive-send" -> state("stored").put("acceptedAtMs", 1_800_000_005_000L)
                "support-archive-status" -> review(phase.get())
                "support-archive-cancel" -> { assertFalse(owner.foreground.get()); state("unavailable") }
                else -> error("unexpected archive action")
            }
        }
        compose.runOnIdle { assertTrue(calls.isEmpty()) }
        click("start")
        compose.onNodeWithTag("support-archive-recipient").assertTextEquals("Получатель: контрольная панель SYN443")
        compose.onNodeWithTag("support-archive-confirm").assertDoesNotExist()
        click("prepare")
        compose.onNodeWithTag("support-archive-size").assertTextEquals("Размер: ${review("preview").getLong("archiveBytes")} байт")
        compose.onNodeWithTag("support-archive-component-8").assertExists()
        compose.onNodeWithTag("support-archive-send").assertDoesNotExist()
        click("confirm")
        compose.runOnIdle { assertFalse(calls.contains("support-archive-send")) }
        click("send")
        compose.onNodeWithTag("support-archive-stored").assertTextEquals("Доставка архива подтверждена.")
        compose.waitUntil(5_000) { calls.contains("support-archive-cancel") }
        assertFalse(offered.get().foreground.get())
        assertEquals(listOf("support-archive-start", "support-archive-prepare", "support-archive-confirm", "support-archive-send"),
            calls.filter { it !in setOf("support-archive-status", "support-archive-cancel") })
        compose.onNodeWithTag("support-archive-send").assertDoesNotExist()
    }

    @Test fun backAndBackgroundCloseTheOnlyWriterWithoutAutomaticReentryOrSend() {
        val calls = CopyOnWriteArrayList<String>()
        val owner = AtomicReference<DiagnosticWindowScreenOwner>()
        val reads = CopyOnWriteArrayList<ParcelFileDescriptor>()
        content { method, window, _ ->
            calls += method
            when (method) {
                "support-archive-start" -> { owner.set(window); reads += window.startSend(); review("offer") }
                "support-archive-status" -> review("offer")
                "support-archive-cancel" -> state("unavailable")
                else -> error("capture or send must remain absent")
            }
        }
        try {
            click("start")
            // Wait for the offer composition to install the enabled BackHandler
            // before injecting a platform event outside Compose's test clock.
            compose.onNodeWithTag("support-archive-prepare").assertIsEnabled()
            assertTrue(DiagnosticWindowSendFence(reads.last()).open())
            InstrumentationRegistry.getInstrumentation().sendKeyDownUpSync(KeyEvent.KEYCODE_BACK)
            compose.onNodeWithTag("support-archive-start").assertExists()
            assertFalse(owner.get().foreground.get()); assertFalse(DiagnosticWindowSendFence(reads.last()).open())
            click("start")
            compose.onNodeWithTag("support-archive-prepare").assertIsEnabled()
            compose.activityRule.scenario.moveToState(Lifecycle.State.STARTED)
            assertFalse(owner.get().foreground.get()); assertFalse(DiagnosticWindowSendFence(reads.last()).open())
            compose.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)
            compose.onNodeWithTag("support-archive-start").assertIsEnabled()
            assertEquals(2, calls.count { it == "support-archive-start" })
            assertFalse(calls.any { it in setOf("support-archive-prepare", "support-archive-confirm", "support-archive-send") })
        } finally { reads.forEach { it.close() } }
    }

    @Test fun previewDeadlineAndSessionInvalidationClearVisibleConsentBeforeAnySend() {
        val now = AtomicLong(1000); val phase = AtomicReference("offer"); val invalid = AtomicReference(false)
        val calls = CopyOnWriteArrayList<String>()
        content(now::get) { method, _, _ ->
            calls += method
            when (method) {
                "support-archive-start" -> { phase.set("offer"); review("offer") }
                "support-archive-prepare" -> { phase.set("preview"); review("preview") }
                "support-archive-status" -> if (invalid.get()) state("unavailable") else review(phase.get())
                "support-archive-cancel" -> state("unavailable")
                else -> error("stale choice must not send")
            }
        }
        click("start"); click("prepare")
        now.set(61_000)
        compose.waitUntil(5_000) { compose.onAllNodesWithTag("support-archive-confirm").fetchSemanticsNodes().isEmpty() }
        compose.onNodeWithTag("support-archive-unavailable").assertExists()
        click("start"); click("prepare"); invalid.set(true)
        compose.waitUntil(5_000) { compose.onAllNodesWithTag("support-archive-confirm").fetchSemanticsNodes().isEmpty() }
        assertFalse(calls.contains("support-archive-confirm")); assertFalse(calls.contains("support-archive-send"))
    }

    @Test fun lateOldGenerationReplyCannotReplaceANewWindowOrRestoreItsPreview() {
        val held = AtomicReference<Continuation<JSONObject>>()
        val first = AtomicReference<DiagnosticWindowScreenOwner>()
        val calls = CopyOnWriteArrayList<Pair<String, String>>()
        content { method, owner, _ ->
            calls += method to owner.id
            when (method) {
                "support-archive-start" -> if (first.compareAndSet(null, owner)) suspendCoroutine { held.set(it) } else state("no_offer")
                "support-archive-cancel" -> state("unavailable")
                else -> error("no second action")
            }
        }
        click("start"); compose.waitUntil(5_000) { held.get() != null }
        click("cancel"); click("start")
        compose.onNodeWithText("Запроса архива нет.").assertExists()
        held.get().resume(review("offer")); compose.waitForIdle()
        compose.onNodeWithText("Запроса архива нет.").assertExists()
        compose.onNodeWithTag("support-archive-prepare").assertDoesNotExist()
        assertFalse(first.get().foreground.get())
        assertEquals(2, calls.filter { it.first == "support-archive-start" }.map { it.second }.distinct().size)
    }

    @Test fun changedConfirmationAndUncertainDeliveryNeverShowStoredOrRepeatBytes() {
        val phase = AtomicReference("offer"); val altered = AtomicReference(true)
        val calls = CopyOnWriteArrayList<String>()
        content { method, _, _ ->
            calls += method
            when (method) {
                "support-archive-start" -> { phase.set("offer"); review("offer") }
                "support-archive-prepare" -> { phase.set("preview"); review("preview") }
                "support-archive-confirm" -> {
                    phase.set("confirmed")
                    review("confirmed").also { if (altered.get()) it.put("archiveBytes", it.getLong("archiveBytes") + 1) }
                }
                "support-archive-send" -> state("delivery_unknown")
                "support-archive-status" -> review(phase.get())
                "support-archive-cancel" -> state("unavailable")
                else -> error("unexpected action")
            }
        }
        click("start"); click("prepare"); click("confirm")
        compose.onNodeWithTag("support-archive-unavailable").assertExists()
        assertFalse(calls.contains("support-archive-send"))
        altered.set(false); click("start"); click("prepare"); click("confirm"); click("send")
        compose.onNodeWithTag("support-archive-unknown").assertExists()
        compose.onNodeWithTag("support-archive-stored").assertDoesNotExist()
        compose.onNodeWithTag("support-archive-send").assertDoesNotExist()
        assertEquals(1, calls.count { it == "support-archive-send" })
        assertEquals(2, calls.count { it == "support-archive-prepare" })
    }

    @Test fun closedPreviewDecoderRejectsExtraFieldsOversizeLocalComponentsAndMutableInput() {
        val original = review("preview")
        val decoded = ArchiveReview.decode(original)
        original.put("archiveBytes", 22)
        original.getJSONObject("manifest").getJSONArray("components").getJSONObject(0).put("bytes", 9)
        assertNotEquals(22L, decoded.bytes); assertEquals(0L, decoded.rows[0].bytes)
        val bad = listOf(
            review("preview").put("zip", "forbidden"),
            review("preview").put("archiveBytes", 524_289),
            review("preview").put("recipient", "other"),
            review("preview").put("remainingMs", 0),
            review("preview").put("previewToken", "A".repeat(44)),
            review("preview").also { it.getJSONObject("manifest").getJSONArray("components").getJSONObject(2)
                .put("state", "available").put("reason", "projection_only").put("sha256", "a".repeat(64)) },
            review("preview").also { it.getJSONObject("manifest").put("unapproved", true) },
        )
        bad.forEach { assertThrows(IllegalArgumentException::class.java) { ArchiveReview.decode(it) } }
        assertThrows(IllegalArgumentException::class.java) { ArchiveReview.decode(state("stored")) }
    }
}
