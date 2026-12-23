package io.syn443.android

import android.os.Build
import android.os.SystemClock
import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.lifecycle.Lifecycle
import io.syn443.android.support.ArchiveSubmitButton
import io.syn443.android.support.DiagnosticWindowScreenOwner
import io.syn443.android.support.SupportArchivePanel
import io.syn443.identity.RemoteSupportArchive
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import java.time.Instant
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import kotlin.coroutines.Continuation
import kotlin.coroutines.resume
import kotlin.coroutines.suspendCoroutine

class SupportArchivePanelTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()

    private val expiry = 1_800_000_060_000L
    private val accepted = expiry - 10_000L
    private fun state(value: String) = JSONObject().put("schemaVersion", 1).put("state", value)
    private fun offer(stage: String = "offer") = state(stage).put("recipient", "control_plane")
        .put("expiresAtMs", expiry).put("remainingMs", 60_000L)

    private fun preview(extraCounter: Boolean = false, unknownEngine: Boolean = false): JSONObject {
        val versions = JSONObject().put("schemaVersion", 1).put("versionName", BuildConfig.VERSION_NAME)
            .put("versionCode", BuildConfig.VERSION_CODE).put("sdk", Build.VERSION.SDK_INT)
        val health = JSONObject().put("schemaVersion", 1).put("phase", "Online").put("reason", "required_https_ok")
            .put("desiredOn", true).put("engineActive", true).put("resumeRequired", false)
        if (unknownEngine) health.remove("engineActive")
        if (extraCounter) health.put("networkEpoch", 1)
        val archive = RemoteSupportArchive.create(mapOf("versions.json" to versions.toString().encodeToByteArray(),
            "health.json" to health.toString().encodeToByteArray()))
        return offer("preview").put("archiveBytes", archive.size).put("archiveSha256", archive.sha256)
            .put("components", JSONObject().put("versions.json", versions).put("health.json", health))
    }

    private fun content(elapsed: () -> Long = SystemClock::elapsedRealtime,
                        submitButton: @Composable (Boolean, () -> Unit) -> Unit = ArchiveSubmitButton,
                        rpc: suspend (String, DiagnosticWindowScreenOwner) -> JSONObject) {
        compose.setContent {
            MaterialTheme {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    SupportArchivePanel(compose.activity.lifecycle, elapsed, submitButton, rpc)
                }
            }
        }
        awaitStart()
    }

    private fun awaitStart() = compose.waitUntil(5_000) {
        compose.onAllNodes(hasTestTag("support-archive-start") and isEnabled()).fetchSemanticsNodes().size == 1
    }

    private fun node(part: String) = compose.onNodeWithTag("support-archive-$part")
    private fun click(part: String) = node(part).performScrollTo().performClick()
    private fun await(part: String) = compose.waitUntil(5_000) {
        compose.onAllNodesWithTag("support-archive-$part").fetchSemanticsNodes().size == 1
    }

    @Test fun archiveNeedsExplicitLookupPreparationReviewAndSend() {
        val calls = CopyOnWriteArrayList<Pair<String, String>>()
        val prepared = preview()
        var poll = 0
        content { method, owner ->
            calls += method to owner.id
            when (method) {
                "support-archive-start" -> state("pending")
                "support-archive-preview" -> state("preparing")
                "support-archive-submit" -> state("sending")
                "support-archive-status" -> when (poll++) {
                    0 -> offer()
                    1 -> prepared
                    2 -> state("completed").put("acceptedAtMs", accepted)
                    else -> error("unexpected poll")
                }
                "support-archive-cancel" -> {
                    assertFalse(owner.foreground.get())
                    state("unavailable")
                }
                else -> error("unexpected operation")
            }
        }
        compose.runOnIdle { assertTrue(calls.isEmpty()) }
        node("preview").assertDoesNotExist()
        click("start")
        await("preview")
        node("recipient").assert(hasText("SYN443", substring = true))
        node("deadline").assert(hasText(Instant.ofEpochMilli(expiry).toString(), substring = true))
        node("preview").assertTextEquals("Подготовить отчёт")
        node("submit").assertDoesNotExist()
        assertEquals(listOf("support-archive-start", "support-archive-status"), calls.map { it.first })
        click("preview")
        await("submit")
        node("versions").performScrollTo().assertIsDisplayed().assertTextEquals(
            "versions.json (схема 1)\nSYN443 ${BuildConfig.VERSION_NAME}, сборка ${BuildConfig.VERSION_CODE}\nAndroid SDK ${Build.VERSION.SDK_INT}")
        node("health").performScrollTo().assertIsDisplayed().assertTextEquals(
            "health.json (схема 1)\nСостояние VPN - Online\nКод причины - required_https_ok\n" +
                "Включение VPN запрошено - да\nДвижок работает - да\nНужно возобновить вручную - нет")
        node("manifest").performScrollTo().assertIsDisplayed().assert(hasText("manifest.json", substring = true))
        node("digest").performScrollTo().assertIsDisplayed().assertTextEquals(
            "Размер ZIP - ${prepared.getInt("archiveBytes")} байт\nSHA-256\n${prepared.getString("archiveSha256")}")
        node("submit").assertTextEquals("Отправить")
        assertFalse(calls.any { it.first == "support-archive-submit" })
        click("submit")
        await("completed")
        node("completed").assert(hasText(Instant.ofEpochMilli(accepted).toString(), substring = true))
        node("digest").assertDoesNotExist()
        compose.waitUntil(5_000) { calls.lastOrNull()?.first == "support-archive-cancel" }
        assertEquals(1, calls.map { it.second }.distinct().size)
        assertEquals(listOf("start", "status", "preview", "status", "submit", "status", "cancel"),
            calls.map { it.first.removePrefix("support-archive-") })
    }

    @Test fun archiveRejectsHiddenFieldsAndChangedBytesBeforeSend() {
        val calls = CopyOnWriteArrayList<String>()
        val response = AtomicReference<JSONObject>()
        content { method, _ ->
            calls += method
            when (method) {
                "support-archive-start" -> offer()
                "support-archive-preview" -> response.get()
                "support-archive-cancel" -> state("unavailable")
                else -> error("unexpected operation")
            }
        }
        val marker = "synthetic-private-diagnostic-canary"
        val replies = listOf(
            // A broader member with a valid ZIP and digest must still fail the narrower review.
            preview(extraCounter = true),
            preview().apply { getJSONObject("components").getJSONObject("health.json").put("note", marker) },
            preview().apply { getJSONObject("components").getJSONObject("health.json").put("phase", marker) },
            preview().apply { getJSONObject("components").getJSONObject("health.json").put("engineActive", "true") },
            preview().apply { getJSONObject("components").put("events.jsonl", marker) },
            preview().apply { getJSONObject("components").getJSONObject("versions.json").put("versionName", marker) },
            preview().put("recipient", marker),
            preview().put("expiresAtMs", expiry + 1),
            preview().put("remainingMs", 0),
            preview().put("remainingMs", 120_001),
            preview().put("archiveBytes", 42),
            preview().put("archiveSha256", "f".repeat(64)),
            state("completed").put("acceptedAtMs", accepted),
        )
        for ((i, reply) in replies.withIndex()) {
            response.set(reply)
            click("start")
            click("preview")
            node("unavailable").assertExists()
            node("submit").assertDoesNotExist()
            node("health").assertDoesNotExist()
            compose.onNodeWithText(marker, substring = true).assertDoesNotExist()
            compose.waitUntil(5_000) { calls.count { it == "support-archive-cancel" } == i + 1 }
        }
        assertFalse("support-archive-submit" in calls)
    }

    @Test fun archiveDiscardsPreparedBytesAndLateReplyOnPause() {
        val calls = CopyOnWriteArrayList<Pair<String, String>>()
        val answer = AtomicReference<Continuation<JSONObject>?>()
        var first = true
        content { method, owner ->
            calls += method to owner.id
            when (method) {
                "support-archive-start" -> offer()
                "support-archive-preview" -> if (first) {
                    first = false
                    preview()
                } else suspendCoroutine { answer.set(it) }
                "support-archive-cancel" -> {
                    assertFalse(owner.foreground.get())
                    state("unavailable")
                }
                else -> error("unexpected operation")
            }
        }
        fun leave(count: Int) {
            compose.activityRule.scenario.moveToState(Lifecycle.State.STARTED)
            compose.waitUntil(5_000) { calls.count { it.first == "support-archive-cancel" } == count }
            compose.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)
            awaitStart()
            node("start").assertIsEnabled()
            node("health").assertDoesNotExist()
            node("digest").assertDoesNotExist()
            node("submit").assertDoesNotExist()
        }
        try {
            click("start")
            click("preview")
            node("submit").assertExists()
            leave(1)
            click("start")
            click("preview")
            compose.waitUntil(5_000) { answer.get() != null }
            leave(2)
            checkNotNull(answer.getAndSet(null)).resume(preview())
            node("start").assertIsEnabled()
            node("submit").assertDoesNotExist()
            assertEquals(2, calls.map { it.second }.distinct().size)
            assertEquals(List(2) { listOf("support-archive-start", "support-archive-preview", "support-archive-cancel") }.flatten(),
                calls.map { it.first })
        } finally { answer.getAndSet(null)?.resume(state("unavailable")) }
    }

    @Test fun archiveCancelAndExpiryPreventSubmission() {
        val now = AtomicLong(1_000L)
        val calls = CopyOnWriteArrayList<Pair<String, String>>()
        val prepared = preview(unknownEngine = true).put("remainingMs", 120_000L)
        val action = AtomicReference<(() -> Unit)?>()
        content(now::get, submitButton = { enabled, submit ->
            // Preserve the application callback, not a semantics action on a detached button.
            SideEffect { action.set(submit) }
            ArchiveSubmitButton(enabled, submit)
        }) { method, owner ->
            calls += method to owner.id
            when (method) {
                "support-archive-start" -> offer()
                "support-archive-preview" -> prepared
                "support-archive-cancel" -> state("unavailable")
                else -> error("unexpected operation")
            }
        }
        click("start")
        click("preview")
        compose.onNodeWithText("Движок работает - неизвестно, поле не отправляется", substring = true).assertExists()
        node("submit").assertIsEnabled()
        val stale = compose.runOnIdle { checkNotNull(action.get()) }
        click("cancel")
        node("submit").assertDoesNotExist()
        compose.waitUntil(5_000) { calls.count { it.first == "support-archive-cancel" } == 1 }
        compose.runOnIdle { action.set(null) }
        click("start")
        click("preview")
        node("submit").assertIsEnabled()
        compose.runOnIdle {
            assertNotSame(stale, checkNotNull(action.get()))
            stale()
        }
        node("submit").assertIsEnabled()
        assertFalse(calls.any { it.first == "support-archive-submit" })
        // Advance the elapsed clock and click in one UI turn, before the next countdown tick.
        // A preview may shorten, but cannot extend, the original lookup deadline.
        node("submit").performSemanticsAction(SemanticsActions.OnClick) { send ->
            now.addAndGet(60_000L)
            send()
        }
        node("unavailable").assertExists()
        node("submit").assertDoesNotExist()
        compose.waitUntil(5_000) { calls.count { it.first == "support-archive-cancel" } == 2 }
        assertFalse(calls.any { it.first == "support-archive-submit" })
        val owners = calls.map { it.second }.distinct()
        assertEquals(2, owners.size)
        assertEquals(owners.flatMap { id -> listOf("start", "preview", "cancel").map { "support-archive-$it" to id } },
            calls.toList())
    }

    @Test fun archiveMissingReceiptDoesNotRetry() {
        val calls = CopyOnWriteArrayList<String>()
        content { method, _ ->
            calls += method
            when (method) {
                "support-archive-start" -> offer()
                "support-archive-preview" -> preview()
                "support-archive-submit" -> state("completed")
                "support-archive-cancel" -> state("unavailable")
                else -> error("unexpected operation")
            }
        }
        click("start")
        click("preview")
        click("submit")
        node("unknown").assertExists()
        node("completed").assertDoesNotExist()
        node("submit").assertDoesNotExist()
        compose.waitUntil(5_000) { calls.lastOrNull() == "support-archive-cancel" }
        assertEquals(listOf("support-archive-start", "support-archive-preview", "support-archive-submit",
            "support-archive-cancel"), calls.toList())
    }
}
