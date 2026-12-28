package io.syn443.android

import android.os.Bundle
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import io.syn443.android.vpn.RestrictedInventoryControls
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

class RestrictedInventoryControlsTest {
    @get:Rule val ui = createComposeRule()

    private class Fixture {
        var resumed by mutableStateOf(true)
        var stopped by mutableStateOf(true)
        var busy by mutableStateOf(false)
        var phase by mutableStateOf("POLICY_CACHED")
        var visit by mutableStateOf(0L)
        var replyVisit by mutableStateOf<Long?>(null)
        var generation by mutableStateOf(3L)
        var revision by mutableStateOf(8L)
        var live = true
        var now = 1_000L
        var state = "AVAILABLE"
        var after = "PENDING"
        var invalidTicket = false
        var busyReads = 0
        val reads = mutableListOf<String>()
        val remote = mutableListOf<Pair<String, String>>()

        fun reply(method: String, arg: String): Bundle {
            if (method == "auth-netbird-availability") {
                reads += arg
                if (busyReads > 0) {
                    busyReads--
                    return Bundle().apply { putString("state", "HIDDEN"); putBoolean("busy", true) }
                }
                return Bundle().apply {
                    putString("state", state)
                    if (state !in setOf("APPROVED", "HIDDEN"))
                        putString("ticket", if (invalidTicket) "invalid" else reads.size.toString(16).padStart(32, '0'))
                }
            }
            remote += method to arg
            state = after
            return Bundle().apply { putBoolean("admitted", true) }
        }
    }

    private fun show(f: Fixture) {
        ui.setContent {
            MaterialTheme {
                Column {
                    RestrictedInventoryControls(
                        f.resumed, f.stopped, f.phase, f.busy, f.generation, f.revision,
                        current = { f.live }, command = { method, arg -> f.reply(method, arg) }, visit = f.visit,
                        replyVisit = f.replyVisit ?: f.visit, elapsed = { f.now },
                    )
                }
            }
        }
    }

    private fun node(action: String) = ui.onNodeWithTag("netbird-inventory-$action")

    @Test fun unchangedOwnerWaitsForNewVisitBeforeReadingAvailabilityOnce() {
        val f = Fixture()
        f.replyVisit = 0L
        show(f)
        node("review").assertIsDisplayed()
        node("confirm").assertDoesNotExist()
        ui.runOnIdle {
            assertEquals(listOf("3:8"), f.reads)
            f.visit++
        }
        node("review").assertDoesNotExist()
        node("confirm").assertDoesNotExist()
        ui.runOnIdle {
            assertEquals(listOf("3:8"), f.reads)
            f.replyVisit = f.visit
        }
        node("review").assertIsDisplayed()
        node("confirm").assertDoesNotExist()
        ui.runOnIdle {
            assertEquals(listOf("3:8", "3:8"), f.reads)
            assertTrue(f.remote.isEmpty())
        }
    }

    @Test fun proposalRequiresFreshConfirmationAndPendingOnlyChecks() {
        val f = Fixture()
        show(f)
        node("review").assertIsDisplayed().performClick()
        node("cancel").performClick()
        ui.runOnIdle {
            assertEquals(listOf("3:8", "3:8"), f.reads)
            assertTrue(f.remote.isEmpty())
        }
        node("review").performClick()
        node("confirm").performClick()
        node("check").assertIsDisplayed()
        node("state").assertTextContains("Сервер пока не подтвердил возможности устройства", substring = true)
        node("review").assertDoesNotExist()
        ui.mainClock.advanceTimeBy(15_100)
        ui.runOnIdle {
            assertEquals(4, f.reads.size)
            assertEquals(listOf("auth-netbird-request" to "3".padStart(32, '0')), f.remote)
            f.after = "APPROVED"
        }
        node("check").performClick()
        node("state").assertTextContains("отдельная политика", substring = true)
        node("review").assertDoesNotExist()
        node("check").assertDoesNotExist()
        ui.runOnIdle {
            assertEquals(2, f.remote.size)
            assertEquals("auth-netbird-check" to "5".padStart(32, '0'), f.remote.last())
        }
    }

    @Test fun staleOrExpiredReviewCannotSubmitAfterOwnerOrVisibilityChanges() {
        val f = Fixture()
        show(f)
        fun open() {
            node("review").performClick()
            node("confirm").assertIsDisplayed()
        }
        open()
        // Pause and resume can be coalesced. The current generation alone
        // cannot authorize reuse of an old confirmation on the next visit.
        ui.runOnIdle { f.visit++ }
        node("confirm").assertDoesNotExist()
        open()
        ui.runOnIdle { f.generation++ }
        node("confirm").assertDoesNotExist()
        open()
        ui.runOnIdle { f.revision++ }
        node("confirm").assertDoesNotExist()
        open()
        ui.runOnIdle { f.resumed = false }
        node("confirm").assertDoesNotExist()
        ui.runOnIdle { f.resumed = true }
        open()
        ui.runOnIdle { f.stopped = false }
        node("confirm").assertDoesNotExist()
        ui.runOnIdle { f.stopped = true }
        open()
        ui.runOnIdle { f.now += 90_000 }
        node("confirm").performClick()
        node("confirm").assertDoesNotExist()
        open()
        ui.runOnIdle { f.live = false }
        node("confirm").performClick()
        node("confirm").assertDoesNotExist()
        ui.runOnIdle {
            assertTrue(f.remote.isEmpty())
            assertEquals("4:9", f.reads.last())
        }
    }

    @Test fun hiddenMalformedAndBusyStatesNeverStartRemoteWork() {
        val f = Fixture().apply { busy = true }
        show(f)
        node("title").assertDoesNotExist()
        ui.runOnIdle { f.phase = "REFRESHING"; f.busy = false }
        node("title").assertDoesNotExist()
        ui.runOnIdle { f.phase = "POLICY_CACHED"; f.stopped = false }
        node("title").assertDoesNotExist()
        ui.runOnIdle { f.stopped = true; f.resumed = false }
        node("title").assertDoesNotExist()
        ui.runOnIdle { assertTrue(f.reads.isEmpty()); f.state = "HIDDEN"; f.resumed = true }
        node("title").assertDoesNotExist()
        node("refresh").assertDoesNotExist()
        ui.runOnIdle { f.state = "AVAILABLE"; f.invalidTicket = true; f.revision++ }
        node("title").assertDoesNotExist()
        ui.runOnIdle { f.invalidTicket = false; f.state = "FUTURE"; f.revision++ }
        node("title").assertDoesNotExist()
        ui.runOnIdle { f.state = "PENDING"; f.after = "HIDDEN"; f.revision++ }
        node("check").performClick()
        node("title").assertDoesNotExist()
        ui.runOnIdle { f.state = "APPROVED" }
        node("refresh").performClick()
        node("state").assertTextContains("подтвердил", substring = true)
        ui.runOnIdle { assertEquals(listOf("auth-netbird-check"), f.remote.map { it.first }) }
    }

    @Test fun transientWorkerRetriesLocalReadOnceWithoutSubmitting() {
        val f = Fixture().apply { busyReads = 1 }
        show(f)
        node("title").assertDoesNotExist()
        ui.runOnIdle { assertEquals(listOf("3:8"), f.reads) }
        ui.mainClock.advanceTimeBy(1_500)
        node("review").assertIsDisplayed()
        ui.runOnIdle {
            assertEquals(listOf("3:8", "3:8"), f.reads)
            f.busyReads = 2
            f.revision++
        }
        node("title").assertDoesNotExist()
        ui.mainClock.advanceTimeBy(15_100)
        node("title").assertDoesNotExist()
        ui.runOnIdle { assertEquals(4, f.reads.size); f.state = "HIDDEN"; f.revision++ }
        node("title").assertDoesNotExist()
        ui.mainClock.advanceTimeBy(15_100)
        ui.runOnIdle { assertEquals(5, f.reads.size); f.state = "PENDING"; f.revision++ }
        node("check").assertIsDisplayed()
        ui.runOnIdle { f.busyReads = 1 }
        node("check").performClick()
        node("check").assertDoesNotExist()
        ui.mainClock.advanceTimeBy(1_500)
        node("check").assertIsDisplayed()
        ui.runOnIdle { assertEquals(8, f.reads.size); assertTrue(f.remote.isEmpty()) }
    }

    @Test fun transientWorkerRetryIsCancelledOnOwnerOrEligibilityChange() {
        val f = Fixture().apply { busyReads = 1 }
        show(f)
        ui.runOnIdle { assertEquals(listOf("3:8"), f.reads); f.generation++ }
        node("review").assertIsDisplayed()
        ui.mainClock.advanceTimeBy(1_500)
        ui.runOnIdle { assertEquals(listOf("3:8", "4:8"), f.reads) }
        fun verifyCancelled(eligible: (Boolean) -> Unit) {
            val before = ui.runOnIdle { f.busyReads = 1; f.revision++; f.reads.size }
            node("title").assertDoesNotExist()
            ui.runOnIdle { assertEquals(before + 1, f.reads.size); eligible(false) }
            node("title").assertDoesNotExist()
            ui.mainClock.advanceTimeBy(1_500)
            ui.runOnIdle { assertEquals(before + 1, f.reads.size); eligible(true) }
            node("review").assertIsDisplayed()
        }
        verifyCancelled { f.resumed = it }
        verifyCancelled { f.stopped = it }
        verifyCancelled { f.busy = !it }
        verifyCancelled { f.phase = if (it) "POLICY_CACHED" else "REFRESHING" }
        ui.runOnIdle { assertTrue(f.remote.isEmpty()) }
    }

    @Test fun declinedAndRetryNeedExplicitConsentAfterEachAttempt() {
        val f = Fixture().apply { state = "DECLINED"; after = "RETRY" }
        show(f)
        node("state").assertTextContains("отклонил", substring = true)
        node("review").performClick()
        ui.runOnIdle { assertTrue(f.remote.isEmpty()) }
        node("confirm").performClick()
        node("state").assertTextContains("повторно", substring = true)
        node("review").performClick()
        node("cancel").performClick()
        ui.runOnIdle { assertEquals(1, f.remote.size); f.after = "PENDING" }
        node("review").performClick()
        node("confirm").performClick()
        node("check").assertIsDisplayed()
        ui.runOnIdle { assertEquals(listOf("auth-netbird-request", "auth-netbird-request"), f.remote.map { it.first }) }
    }
}
