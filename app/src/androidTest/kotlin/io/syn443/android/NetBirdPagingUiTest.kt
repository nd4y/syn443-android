package io.syn443.android

import android.os.Bundle
import android.os.Looper
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createComposeRule
import io.syn443.android.vpn.NetBirdCancellation
import io.syn443.android.vpn.NetBirdCommandOwner
import io.syn443.android.vpn.NetBirdControls
import io.syn443.android.vpn.NetBirdPageButtons
import io.syn443.android.vpn.NetBirdStart
import io.syn443.android.vpn.rememberNetBirdPages
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.rules.RuleChain
import org.junit.Test

/** Synthetic callbacks only. No real provider, Binder, SDK or diagnostic work. */
class NetBirdPagingUiTest {
    private val compose = createComposeRule()
    private val probe = UiOwnerEvidence("peerAndDiagnosticPagingControlsRespectBoundsAndOutstandingRequests")
    @get:Rule val recorded = RuleChain.outerRule(probe).around(compose)

    private fun status(overlay: JSONObject, generation: Long = 2L, epoch: Long = 3L) =
        JSONObject().put("netbird", overlay).put("generation", generation)
            .put("networkEpoch", epoch).put("netbirdDiagnosticCancellation", true)
            .put("desiredOn", true).put("engineActive", true).put("engineStateKnown", true)

    private fun withRestoredClock(block: () -> Unit) {
        val original = compose.mainClock.autoAdvance
        try { block() } finally { compose.mainClock.autoAdvance = original }
    }

    private fun advanceRendering() {
        repeat(3) { compose.mainClock.advanceTimeByFrame() }
    }

    private fun settleAcknowledgement(section: String) {
        // The ACK effect changes state after composition; rendering that change
        // needs another frame. This bound cannot consume the 8s request lease.
        // Clock callbacks execute on the UI thread, where synchronized
        // semantics queries are forbidden. Read only after each clock call has
        // returned to the instrumentation thread.
        repeat(16) {
            compose.mainClock.advanceTimeByFrame()
            if (compose.onAllNodesWithTag("netbird-$section-pending").fetchSemanticsNodes().isEmpty()) {
                compose.waitForIdle()
                return
            }
        }
        throw AssertionError("Matching view acknowledgement did not render within 256ms")
    }

    private fun SemanticsNodeInteraction.scrollWithAdvancingClock(): SemanticsNodeInteraction {
        val original = compose.mainClock.autoAdvance
        val before = compose.mainClock.currentTime
        try {
            // Scroll semantics can await animation frames. Advance only while
            // scrolling, then restore the caller's clock mode before clicks.
            compose.mainClock.autoAdvance = true
            val result = performScrollTo()
            assertTrue("Scrolling must not exhaust an 8s pending interval",
                compose.mainClock.currentTime - before < 8_000)
            return result
        } finally { compose.mainClock.autoAdvance = original }
    }

    @Test fun peerServiceExpiresIndependentlyOfEchoAndRouteChecks() {
        val sample = mutableStateOf(NetBirdReportFixture.peerService("ready").also {
            it.getJSONObject("diagnostics").put("state", "unavailable").put("metadata_unknown", true)
        })
        val routes = mutableStateOf(NetBirdReportFixture.resourceHealth("unknown").also {
            it.getJSONArray("routes").getJSONObject(0).put("configured", false)
        })
        var elapsed = 500_000L
        compose.setContent {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                NetBirdControls(sample.value, routeHealth = routes.value, resourceClock = { elapsed },
                    wallClock = { NetBirdReportFixture.NOW }) { _, _ -> error("unexpected command") }
            }
        }
        val note = compose.onNodeWithTag("netbird-peer-service-note")
        val result = compose.onNodeWithTag("netbird-peer-service")
        val route = compose.onNodeWithTag("netbird-assigned-target")
        note.assertTextContains("TCP-подключения к назначенному сервису", substring = true)
        result.assertDoesNotExist()
        route.assertDoesNotExist()
        compose.onNodeWithTag("netbird-diagnose").assertIsNotEnabled()
        compose.runOnIdle {
            sample.value = NetBirdReportFixture.peerService("pending").also {
                it.getJSONObject("diagnostics").put("state", "running").remove("finished")
            }
        }
        result.assertTextContains("Идёт ручная проверка", substring = true)
        val connected = NetBirdReportFixture.peerService(age = 59_000).also {
            it.getJSONObject("diagnostics").getJSONArray("results").getJSONObject(0).put("state", "no_reply")
        }
        withRestoredClock {
            compose.mainClock.autoAdvance = false
            fun display(report: JSONObject) {
                compose.runOnIdle { sample.value = report }
                advanceRendering()
            }
            display(connected)
            result.assertTextContains("TCP-соединение установлено", substring = true)
            compose.onNodeWithTag("netbird-probe-counts").assertTextContains("без ответа ICMP 1", substring = true)
            compose.mainClock.advanceTimeBy(600)
            display(JSONObject(connected.toString()))
            result.assertExists()
            compose.mainClock.advanceTimeBy(450)
            advanceRendering()
            result.assertDoesNotExist()
            note.assertExists()
            display(JSONObject(connected.toString()))
            result.assertDoesNotExist()
            compose.runOnIdle { routes.value = NetBirdReportFixture.resourceHealth("working", "tcp" to "passed") }
            display(NetBirdReportFixture.peerService("unconfirmed", age = 3_000))
            result.assertTextContains("Не удалось подтвердить TCP-соединение", substring = true)
            route.assertTextEquals("Проверка маршрута NetBird · проверка пройдена")
            compose.onNodeWithTag("netbird-probe-counts").assertTextContains("Ответили 1", substring = true)
            display(NetBirdReportFixture.peerService())
            result.assertTextContains("TCP-соединение установлено", substring = true)
            elapsed += 60_001L
            display(JSONObject(sample.value.toString()))
            result.assertDoesNotExist()
            display(NetBirdReportFixture.peerService().put("connectionState", "UNKNOWN"))
            result.assertDoesNotExist()
            note.assertDoesNotExist()
            display(NetBirdReportFixture.overlay(total = 1))
            note.assertDoesNotExist()
            route.assertTextEquals("Назначенная цель NetBird · проверка пройдена")
        }
    }

    @Test fun recentEchoSummarySurvivesPagingAndExpiresWithoutANewRequest() {
        val finished = java.time.Instant.ofEpochMilli(NetBirdReportFixture.NOW)
        var elapsed = 500_000L
        fun now() = NetBirdReportFixture.NOW + (elapsed - 500_000L)
        fun page(index: Int) = NetBirdReportFixture.overlay(total = 20, peerPage = index, diagnosticPage = index)
            .put("phase", "Started").put("configuredInRunningProfile", true).put("connectionState", "DIRECT")
            .also { report ->
                report.getJSONObject("peer_state").put("connection_unknown", false)
                    .put("sampled_at", java.time.Instant.ofEpochMilli(now()).toString())
                val job = report.getJSONObject("diagnostics")
                    .put("started", finished.minusSeconds(1).toString()).put("finished", finished.toString())
                    .put("echo_counts", JSONObject().put("replies", 17).put("no_reply", 3))
                if (index == 1) for (row in 1..3) {
                    job.getJSONArray("results").getJSONObject(row).put("state", "no_reply").remove("rtt_ms")
                }
            }
        val report = mutableStateOf(page(0))
        compose.setContent {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                NetBirdControls(report.value, resourceClock = { elapsed }, wallClock = { now() }) { _, _ ->
                    error("unexpected command")
                }
            }
        }
        val summary = compose.onNodeWithTag("netbird-echo-summary")
        val counts = compose.onNodeWithTag("netbird-probe-counts")
        val total = "Последняя проверка · 20 из 20 пиров\nОтветили 17 · без ответа ICMP 3 · не проверены 0"
        summary.assertTextEquals(total)
        counts.assertTextEquals("На этой странице · пиры 1-16 из 20\nОтветили 16 · без ответа ICMP 0 · без результата 0")
        compose.runOnIdle {
            elapsed += 30_000L
            report.value = page(1)
        }
        summary.assertTextEquals(total)
        counts.assertTextEquals("На этой странице · пиры 17-20 из 20\nОтветили 1 · без ответа ICMP 3 · без результата 0")
        // A fresh SDK sample and controller receipt cannot renew the same finished job.
        compose.runOnIdle {
            elapsed += 30_001L
            report.value = page(1)
        }
        summary.assertDoesNotExist()
        compose.onNodeWithTag("netbird-result-0").assertTextContains("synthetic-16.example.invalid", substring = true)
    }

    @Test fun multipleAssignedResourcesShowOnlyCurrentNumberedChecksWithoutCommands() {
        val mixed = NetBirdReportFixture.resourceHealth("failed", "tcp" to "passed", "tls" to "failed",
            "https_204" to "skipped")
        val healthy = NetBirdReportFixture.resourceHealth("working", "tcp" to "passed", "tls" to "passed")
        val routes = mutableStateOf(mixed)
        val retired = mutableStateOf(false)
        var elapsed = 500_000L
        compose.setContent { MaterialTheme(colorScheme = darkColorScheme()) {
            val overlay = NetBirdReportFixture.overlay(total = 1).put("phase", "Started")
                .put("configuredInRunningProfile", true).put("connectionState", "DIRECT")
                .put("snapshotAgeMs", if (retired.value) 25_001 else 0)
            overlay.getJSONObject("peer_state").put("connection_unknown", false)
                .put("sampled_at", java.time.Instant.now().toString()).put("ip", "192.0.2.1").put("ip_valid", true)
            Column(Modifier.verticalScroll(rememberScrollState())) {
                NetBirdControls(overlay, routeHealth = routes.value, resourceClock = { elapsed }) { _, _ ->
                    error("unexpected command")
                }
            }
        } }
        val summary = compose.onNodeWithTag("netbird-assigned-target")
        fun line(index: Int) = compose.onNodeWithTag("netbird-resource-check-$index")
        summary.assertTextEquals("Назначенные ресурсы NetBird · проверка не пройдена")
        line(0).assertTextEquals("1. Соединение TCP · проверка пройдена")
        line(1).assertTextEquals("2. Соединение TLS · проверка не пройдена")
        line(2).assertTextEquals("3. Ответ HTTPS 204 · проверка пропущена")
        compose.onNodeWithTag("netbird-peer-0").assertTextContains("подключён", substring = true)
        compose.runOnIdle { routes.value = healthy }
        summary.assertTextEquals("Назначенные ресурсы NetBird · проверка пройдена")
        line(1).assertTextEquals("2. Соединение TLS · проверка пройдена")
        line(2).assertDoesNotExist()
        compose.runOnIdle { retired.value = true }
        summary.assertTextContains("нет свежей проверки", substring = true)
        line(0).assertDoesNotExist()
        line(1).assertDoesNotExist()
        compose.runOnIdle {
            retired.value = false
            val malformed = JSONObject(healthy.toString())
            malformed.getJSONArray("routes").getJSONObject(0).getJSONArray("resourceChecks")
                .getJSONObject(1).put("target", "private.example.invalid")
            routes.value = malformed
        }
        summary.assertTextContains("проверка пройдена", substring = true)
        compose.onNodeWithText("private.example.invalid", substring = true).assertDoesNotExist()
        line(0).assertDoesNotExist()
        line(1).assertDoesNotExist()
        compose.runOnIdle {
            val legacy = JSONObject(healthy.toString())
            legacy.getJSONArray("routes").getJSONObject(0).remove("resourceChecks")
            routes.value = legacy
        }
        summary.assertTextEquals("Назначенная цель NetBird · проверка пройдена")
        line(0).assertDoesNotExist()
        withRestoredClock {
            compose.mainClock.autoAdvance = false
            fun display(source: JSONObject, sampled: Long, captured: Long) {
                compose.runOnIdle {
                    elapsed = captured
                    routes.value = JSONObject(source.toString()).put("snapshotElapsedMs", captured).also {
                        it.getJSONArray("routes").getJSONObject(0).put("ageMs", captured - sampled)
                    }
                }
                advanceRendering()
            }
            // Repeated reads at increasing ages must keep the original deadline.
            display(healthy, 381_000, 500_000)
            compose.mainClock.advanceTimeBy(400)
            display(healthy, 381_000, 500_400)
            compose.mainClock.advanceTimeBy(250)
            compose.runOnIdle { routes.value = JSONObject(routes.value.toString()) }
            advanceRendering()
            summary.assertTextContains("проверка пройдена", substring = true)
            line(1).assertExists()
            compose.mainClock.advanceTimeBy(350)
            advanceRendering()
            summary.assertTextEquals("Назначенные ресурсы NetBird · нет свежей проверки")
            line(0).assertDoesNotExist()
            line(1).assertDoesNotExist()
            compose.onNodeWithTag("netbird-peer-0").assertTextContains("подключён", substring = true)
            // A copy must not resurrect the expired result. A new measurement
            // with the same reported age has its own independent deadline.
            compose.runOnIdle { routes.value = JSONObject(routes.value.toString()) }
            advanceRendering()
            summary.assertTextContains("нет свежей проверки", substring = true)
            display(mixed, 382_500, 502_000)
            summary.assertTextContains("проверка не пройдена", substring = true)
            line(1).assertTextContains("не пройдена", substring = true)
            compose.mainClock.advanceTimeBy(600)
            advanceRendering()
            summary.assertTextContains("нет свежей проверки", substring = true)
            line(1).assertDoesNotExist()
            display(healthy, 383_600, 503_000)
            summary.assertTextContains("проверка пройдена", substring = true)
            line(1).assertExists()
            // An incoming JSON snapshot can be obsolete before first render.
            compose.runOnIdle {
                elapsed = 504_000
                routes.value = JSONObject(routes.value.toString())
            }
            advanceRendering()
            summary.assertTextContains("нет свежей проверки", substring = true)
            line(1).assertDoesNotExist()
            // Legacy copies have no monotonic stamp. A copy received halfway
            // through the original budget cannot grant another full interval.
            compose.runOnIdle {
                routes.value = JSONObject(healthy.toString()).also {
                    it.getJSONArray("routes").getJSONObject(0).put("ageMs", 119_000)
                }
            }
            advanceRendering()
            summary.assertTextContains("проверка пройдена", substring = true)
            compose.mainClock.advanceTimeBy(600)
            compose.runOnIdle {
                elapsed += 600
                routes.value = JSONObject(routes.value.toString())
            }
            advanceRendering()
            line(1).assertExists()
            compose.mainClock.advanceTimeBy(450)
            advanceRendering()
            summary.assertTextContains("нет свежей проверки", substring = true)
            line(1).assertDoesNotExist()
        }
    }

    @Test fun onlyCurrentViewResponseCompletesPendingPageWithoutExtraCommands() = withRestoredClock {
        val value = mutableStateOf(NetBirdReportFixture.overlay())
        val commands = mutableListOf<Pair<String, String?>>()
        compose.setContent { MaterialTheme(colorScheme = darkColorScheme()) {
            val scope = rememberCoroutineScope()
            val start = remember(scope) { NetBirdStart(scope) { _, _ -> error("unexpected start") } }
            Column(Modifier.verticalScroll(rememberScrollState())) {
                NetBirdControls(value.value, start = start.action(status(value.value))) { method, arg -> commands += method to arg }
            }
        } }
        compose.onNodeWithTag("netbird-diagnose").assertIsEnabled()
        compose.onNodeWithTag("netbird-peers-next").scrollWithAdvancingClock().performClick()
        compose.onNodeWithTag("netbird-peers-next").assertIsNotEnabled()
        lateinit var request: String
        compose.runOnIdle {
            assertEquals(1, commands.size); assertEquals("netbird-view", commands.single().first)
            val frame = JSONObject(checkNotNull(commands.single().second))
            assertEquals(setOf("kind", "section", "page", "request"), frame.keys().asSequence().toSet())
            assertEquals("overlay-view", frame.getString("kind")); assertEquals("peers", frame.getString("section"))
            assertEquals(1, frame.getInt("page"))
            request = frame.getString("request")
            assertEquals(request, UUID.fromString(request).toString())
            value.value = NetBirdReportFixture.overlay(peerPage = 1, peerRequest = "unrelated", diagnosticRequest = request)
        }
        compose.onNodeWithTag("netbird-peers-pending").assertExists()
        compose.onNodeWithTag("netbird-peers-next").assertIsNotEnabled()
        compose.runOnIdle {
            assertEquals(1, commands.size)
            // Roster shrink legitimately clamps requested page1 to actualpage0.
            value.value = NetBirdReportFixture.overlay(total = 3, peerRequest = request)
        }
        compose.onNodeWithTag("netbird-peers-pending").assertDoesNotExist()
        compose.runOnIdle { value.value = NetBirdReportFixture.overlay() }
        compose.onNodeWithTag("netbird-peers-next").scrollWithAdvancingClock().assertIsEnabled()
        compose.mainClock.autoAdvance = false
        compose.onNodeWithTag("netbird-peers-next").performClick()
        advanceRendering()
        compose.onNodeWithTag("netbird-peers-pending").assertExists()
        lateinit var retiredRequest: String
        compose.runOnIdle {
            retiredRequest = JSONObject(checkNotNull(commands.last().second)).getString("request")
            value.value = NetBirdReportFixture.overlay().also {
                it.getJSONObject("peer_state").put("connection_unknown", true)
            } // A replacement owner has no echo of the prior outstanding UUID.
        }
        advanceRendering()
        compose.onNodeWithTag("netbird-connection").assertTextEquals("Cloud: н/д; signal: н/д")
        compose.onNodeWithTag("netbird-diagnose").assertIsNotEnabled()
        compose.onNodeWithTag("netbird-peers-pending").assertExists()
        compose.runOnIdle {
            value.value = NetBirdReportFixture.overlay().also {
                it.getJSONObject("peer_state").put("connection_unknown", false)
            } // A new SDK sample still has no prior request echo.
        }
        advanceRendering()
        compose.onNodeWithTag("netbird-peers-pending").assertExists()
        compose.mainClock.advanceTimeBy(8_100)
        advanceRendering()
        compose.onNodeWithTag("netbird-peers-timeout").assertExists()
        compose.onNodeWithTag("netbird-peers-next").assertIsEnabled()
        compose.runOnIdle { assertEquals(2, commands.size) }
        compose.onNodeWithTag("netbird-peers-next").performClick()
        advanceRendering()
        lateinit var fresh: String
        compose.runOnIdle {
            assertEquals(3, commands.size)
            fresh = JSONObject(checkNotNull(commands.last().second)).getString("request")
            assertNotEquals(retiredRequest, fresh)
            value.value = NetBirdReportFixture.overlay(peerPage = 1, peerRequest = retiredRequest)
        }
        advanceRendering()
        compose.onNodeWithTag("netbird-peers-pending").assertExists()
        compose.runOnIdle {
            value.value = NetBirdReportFixture.overlay(peerPage = 1, peerRequest = fresh).also {
                it.getJSONObject("peer_state").put("connection_unknown", false)
            }
        }
        settleAcknowledgement("peers")
        compose.onNodeWithTag("netbird-peers-pending").assertDoesNotExist()
        compose.runOnIdle { assertEquals(3, commands.size) }
    }

    @Test fun latePageReceiptsStayWithTheirSectionRequestAndOwner() = withRestoredClock {
        val owner = mutableStateOf(1)
        var controllerEpoch = 1L
        var rejected = 0
        val report = mutableStateOf(NetBirdReportFixture.overlay())
        val commands = mutableListOf<JSONObject>()
        var nextPeer: (() -> Unit)? = null
        val expanded = mutableStateOf(true)
        compose.setContent {
            val snapshot = status(report.value, epoch = owner.value.toLong())
            val pages = rememberNetBirdPages(snapshot)
            if (expanded.value) Column(Modifier.verticalScroll(rememberScrollState())) {
                key(owner.value) {
                    val displayed = checkNotNull(NetBirdCommandOwner.read(snapshot))
                    NetBirdControls(report.value, pages = pages, pager = { page ->
                        if (page.section == "peers") SideEffect { nextPeer = page.next }
                        NetBirdPageButtons(page)
                    }) { method, raw ->
                        assertEquals("netbird-view", method)
                        val live = checkNotNull(NetBirdCommandOwner.read(status(report.value, epoch = controllerEpoch)))
                        if (live.acceptsView(displayed.viewExtras(), shell = false)) commands += JSONObject(checkNotNull(raw))
                        else rejected++
                    }
                }
            }
        }
        compose.waitForIdle()
        compose.mainClock.autoAdvance = false
        fun next(section: String) = compose.onNodeWithTag("netbird-$section-next")
        fun waiting(section: String) = compose.onNodeWithTag("netbird-$section-pending")
        fun warning(section: String) = compose.onNodeWithTag("netbird-$section-timeout")
        fun request(section: String): String {
            val before = compose.runOnIdle { commands.size }
            next(section).assertIsEnabled().performSemanticsAction(SemanticsActions.OnClick) { click ->
                click(); click()
            }
            advanceRendering()
            waiting(section).assertExists()
            warning(section).assertDoesNotExist()
            return compose.runOnIdle {
                assertEquals(before + 1, commands.size)
                assertEquals(section, commands.last().getString("section"))
                commands.last().getString("request")
            }
        }
        fun show(snapshot: JSONObject) {
            compose.runOnIdle { report.value = snapshot }
            advanceRendering()
        }
        fun expire() {
            compose.mainClock.advanceTimeBy(8_100)
            advanceRendering()
        }

        val originalAction = compose.runOnIdle { checkNotNull(nextPeer) }
        val peer = request("peers")
        // The two clocks must remain independent while the panel is hidden.
        compose.mainClock.advanceTimeBy(1_500)
        val result = request("diagnostics")
        fun expand(value: Boolean) {
            compose.runOnIdle { expanded.value = value }
            advanceRendering()
        }
        expand(false)
        next("peers").assertDoesNotExist()
        next("diagnostics").assertDoesNotExist()
        compose.mainClock.advanceTimeBy(4_000)
        expand(true)
        for (section in listOf("peers", "diagnostics")) {
            waiting(section).assertExists()
            next(section).assertIsNotEnabled()
        }
        compose.runOnIdle {
            originalAction()
            assertEquals(2, commands.size)
        }
        compose.mainClock.advanceTimeBy(2_800)
        advanceRendering()
        warning("peers").assertExists()
        next("peers").assertIsEnabled()
        waiting("diagnostics").assertExists()
        next("diagnostics").assertIsNotEnabled()
        warning("diagnostics").assertDoesNotExist()
        compose.mainClock.advanceTimeBy(1_500)
        advanceRendering()
        warning("peers").assertExists()
        warning("diagnostics").assertExists()
        show(NetBirdReportFixture.overlay(peerRequest = result, diagnosticRequest = peer))
        warning("peers").assertExists()
        warning("diagnostics").assertExists()
        val sameFrameTap = compose.runOnIdle { checkNotNull(nextPeer) }
        // The peer list shrank. The requested page is gone, but this echo is valid.
        show(NetBirdReportFixture.overlay(total = 3, peerRequest = peer))
        warning("peers").assertDoesNotExist()
        warning("diagnostics").assertExists()
        compose.runOnIdle {
            assertNull(nextPeer)
            sameFrameTap()
            originalAction()
            assertEquals(2, commands.size)
        }
        show(NetBirdReportFixture.overlay(diagnosticPage = 1, diagnosticRequest = result))
        warning("diagnostics").assertDoesNotExist()

        val retired = request("diagnostics")
        expire()
        val current = request("diagnostics")
        assertNotEquals(retired, current)
        show(NetBirdReportFixture.overlay(diagnosticPage = 2, diagnosticRequest = retired))
        waiting("diagnostics").assertExists()
        expire()
        show(NetBirdReportFixture.overlay(diagnosticPage = 2, diagnosticRequest = retired))
        warning("diagnostics").assertExists()
        show(NetBirdReportFixture.overlay(diagnosticPage = 2, diagnosticRequest = current))
        warning("diagnostics").assertDoesNotExist()

        val oldPeer = request("peers")
        expire()
        warning("peers").assertExists()
        // Preserve the actual submit function, independent of the semantics
        // wrapper which becomes detached when the owner is replaced.
        next("peers").assertIsEnabled()
        val oldTap = compose.runOnIdle { checkNotNull(nextPeer) }
        show(NetBirdReportFixture.overlay())
        request("diagnostics")
        compose.runOnIdle {
            // The controller has moved, but the original button is still on screen.
            assertEquals(0, rejected)
            controllerEpoch++
            checkNotNull(nextPeer).invoke()
            assertEquals(1, rejected)
            assertEquals(6, commands.size)
            owner.value++
        }
        advanceRendering()
        warning("peers").assertDoesNotExist()
        waiting("diagnostics").assertDoesNotExist()
        compose.runOnIdle {
            assertNotSame(oldTap, checkNotNull(nextPeer))
            oldTap()
            assertEquals(1, rejected)
            assertEquals(6, commands.size)
        }
        val newPeer = request("peers")
        expand(false)
        compose.runOnIdle { report.value = NetBirdReportFixture.overlay(peerPage = 1, peerRequest = oldPeer) }
        advanceRendering()
        next("peers").assertDoesNotExist()
        expand(true)
        waiting("peers").assertExists()
        expand(false)
        compose.runOnIdle { report.value = NetBirdReportFixture.overlay(peerPage = 1, peerRequest = newPeer) }
        advanceRendering()
        next("peers").assertDoesNotExist()
        expand(true)
        waiting("peers").assertDoesNotExist()
        expire()
        warning("peers").assertDoesNotExist()
        warning("diagnostics").assertDoesNotExist()
        compose.runOnIdle { assertEquals(7, commands.size) }
    }

    /** Bound the fake Binder independently of the Compose clock. */
    private class CancelCall(private val pending: Boolean) {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        private val returned = CountDownLatch(1)
        val jobs = CopyOnWriteArrayList<String>()
        @Volatile var onMain = false

        fun dispatch(job: String): Bundle {
            jobs.add(job)
            onMain = Looper.myLooper() == Looper.getMainLooper()
            entered.countDown()
            check(!onMain && release.await(20, TimeUnit.SECONDS))
            val result = Bundle().apply {
                putBoolean("ok", true)
                putString("json", JSONObject().put("pending", pending).toString())
            }
            returned.countDown()
            return result
        }

        fun complete() {
            release.countDown()
            // The fake Binder runs on real Dispatchers.IO. Wait for its reply
            // to be built before advancing the paused animation clock.
            assertTrue(returned.await(5, TimeUnit.SECONDS))
        }
    }

    private fun settleCancellation(matcher: SemanticsMatcher) {
        // IO completion returns to the paused composition independently of the
        // semantics tree. Bound the frames well below the two-second deadline.
        repeat(32) {
            compose.mainClock.advanceTimeByFrame()
            if (compose.onAllNodes(matcher).fetchSemanticsNodes().isNotEmpty()) return
        }
        compose.onNode(matcher).assertExists()
    }

    @Test fun peerStartRequiresStrictDisplayedNetworkOwner() = withRestoredClock {
        val overlay = NetBirdReportFixture.overlay(total = 1)
        val value = mutableStateOf(status(overlay))
        val calls = CopyOnWriteArrayList<Pair<String, String>>()
        val transport = AtomicReference<CancelCall?>()
        val visible = mutableStateOf(true)
        val displayed = AtomicReference<NetBirdStart.Action?>()
        compose.setContent {
            val scope = rememberCoroutineScope()
            val gate = remember(scope) {
                NetBirdStart(scope, clock = { 0L }) { method, arg ->
                    calls.add(method to arg)
                    checkNotNull(transport.get()).dispatch(arg)
                }
            }
            if (visible.value) Column(Modifier.verticalScroll(rememberScrollState())) {
                val action = gate.action(value.value)
                SideEffect { displayed.set(action) }
                NetBirdControls(overlay, start = action) { _, _ -> error("unexpected command") }
            }
        }
        val button = compose.onNodeWithTag("netbird-diagnose")
        val notice = compose.onNodeWithTag("netbird-start-status")
        button.scrollWithAdvancingClock().assertIsEnabled()
        compose.mainClock.autoAdvance = false
        val originalTap = checkNotNull(displayed.get()).submit
        fun display(next: JSONObject) {
            compose.runOnIdle { value.value = next }
            advanceRendering()
        }
        for (key in listOf("generation", "networkEpoch")) {
            for (invalid in listOf(null, "1", -1L, 1.5, true, JSONObject.NULL)) {
                display(status(overlay).also { if (invalid == null) it.remove(key) else it.put(key, invalid) })
                button.assertIsNotEnabled()
                notice.assertTextEquals(NetBirdStart.Notice.NO_OWNER.text)
            }
        }
        for (key in listOf("desiredOn", "engineActive", "engineStateKnown")) {
            display(status(overlay).put(key, "true"))
            button.assertIsNotEnabled()
        }
        display(status(overlay))
        compose.runOnIdle { originalTap() }
        advanceRendering()
        assertTrue(calls.isEmpty())

        fun tap(pending: Boolean) {
            val call = CancelCall(pending)
            call.release.countDown()
            transport.set(call)
            button.assertIsEnabled().performClick()
            advanceRendering()
            assertTrue(call.entered.await(5, TimeUnit.SECONDS))
            assertFalse(call.onMain)
        }
        display(status(overlay, Long.MAX_VALUE, 0L))
        tap(false)
        settleCancellation(hasTestTag("netbird-start-status") and hasText(NetBirdStart.Notice.REJECTED.text))
        button.assertIsEnabled()
        display(status(overlay).put("generation", 0).put("networkEpoch", 7))
        tap(true)
        settleCancellation(hasTestTag("netbird-start-status") and hasText(NetBirdStart.Notice.QUEUED.text))
        button.assertIsNotEnabled()
        val queuedAt = compose.mainClock.currentTime
        compose.mainClock.advanceTimeBy(6_000)
        compose.runOnIdle { visible.value = false }
        advanceRendering()
        button.assertDoesNotExist()
        compose.mainClock.advanceTimeBy(3_000)
        compose.runOnIdle { visible.value = true }
        advanceRendering()
        notice.assertTextEquals(NetBirdStart.Notice.QUEUED.text)
        button.assertIsNotEnabled()
        compose.mainClock.advanceTimeBy(queuedAt + 10_100 - compose.mainClock.currentTime, ignoreFrameDuration = true)
        advanceRendering()
        notice.assertTextEquals(NetBirdStart.Notice.QUEUED.text)
        button.assertIsNotEnabled()
        // Include a few frames of slack around the effect's first render.
        compose.mainClock.advanceTimeBy(queuedAt + 17_750 - compose.mainClock.currentTime, ignoreFrameDuration = true)
        advanceRendering()
        notice.assertTextEquals(NetBirdStart.Notice.QUEUED.text)
        button.assertIsNotEnabled()
        compose.mainClock.advanceTimeBy(queuedAt + 18_100 - compose.mainClock.currentTime, ignoreFrameDuration = true)
        advanceRendering()
        notice.assertTextEquals(NetBirdStart.Notice.UNCONFIRMED.text)
        button.assertIsEnabled()
        assertEquals(listOf("netbird-diagnose" to "${Long.MAX_VALUE}:0", "netbird-diagnose" to "0:7"), calls)
    }

    @Test fun fastPeerCompletionRetiresPendingStartAndLateAcknowledgement() = withRestoredClock {
        // No running report and no job_id: two completed jobs can even share
        // the same millisecond. Polls, stale data and paging are not receipts.
        fun completed(finished: String, stale: Boolean = false) =
            NetBirdReportFixture.overlay(total = 1).also {
                it.getJSONObject("diagnostics").put("started", "2026-01-01T00:00:00Z")
                    .put("finished", finished).put("stale", stale)
            }
        val first = "2026-01-01T00:00:01.000000001Z"
        val second = "2026-01-01T00:00:01.000000002Z"
        val third = "2026-01-01T00:00:01.000000003Z"
        val overlay = mutableStateOf(completed(first))
        val quick = CancelCall(true).also { it.release.countDown() }
        val slow = CancelCall(true)
        val transport = AtomicReference(quick)
        compose.setContent {
            val scope = rememberCoroutineScope()
            val gate = remember(scope) {
                NetBirdStart(scope, clock = { 0L }) { method, arg ->
                    check(method == "netbird-diagnose")
                    transport.get().dispatch(arg)
                }
            }
            Column(Modifier.verticalScroll(rememberScrollState())) {
                NetBirdControls(overlay.value, start = gate.action(status(overlay.value))) { _, _ ->
                    error("unexpected command")
                }
            }
        }
        val button = compose.onNodeWithTag("netbird-diagnose")
        val notice = compose.onNodeWithTag("netbird-start-status")
        fun display(report: JSONObject) {
            compose.runOnIdle { overlay.value = report }
            advanceRendering()
        }
        try {
            button.scrollWithAdvancingClock().assertIsEnabled()
            compose.mainClock.autoAdvance = false
            button.performClick()
            advanceRendering()
            assertTrue(quick.entered.await(5, TimeUnit.SECONDS))
            settleCancellation(hasTestTag("netbird-start-status") and hasText(NetBirdStart.Notice.QUEUED.text))
            for (unchanged in listOf(completed(first).also {
                it.getJSONObject("diagnostics").getJSONObject("view").put("request", "page-echo")
            }, completed(second, stale = true), completed("malformed"), completed("2026-01-01T00:00:00Z"))) {
                display(unchanged)
                notice.assertTextEquals(NetBirdStart.Notice.QUEUED.text)
                button.assertIsNotEnabled()
            }
            // The preceding host pulse missed the fresh terminal snapshot.
            compose.mainClock.advanceTimeBy(12_000)
            advanceRendering()
            notice.assertTextEquals(NetBirdStart.Notice.QUEUED.text)
            button.assertIsNotEnabled()
            display(completed(second))
            notice.assertDoesNotExist()
            button.assertIsEnabled()

            transport.set(slow)
            button.performClick()
            advanceRendering()
            assertTrue(slow.entered.await(5, TimeUnit.SECONDS))
            display(completed(third))
            button.assertIsNotEnabled()
            notice.assertTextEquals(NetBirdStart.Notice.BUSY.text)
            slow.release.countDown()
            settleCancellation(hasTestTag("netbird-diagnose") and isEnabled())
            notice.assertDoesNotExist()
            compose.mainClock.advanceTimeBy(18_100)
            advanceRendering()
            notice.assertDoesNotExist()
            button.assertIsEnabled()
            assertEquals(listOf("2:3"), quick.jobs)
            assertEquals(listOf("2:3"), slow.jobs)
        } finally {
            slow.release.countDown()
        }
    }

    @Test fun slowPeerStartHasOneSlotAndNeverBlocksCancellation() = withRestoredClock {
        val overlay = mutableStateOf(NetBirdReportFixture.overlay(total = 1))
        val epoch = mutableStateOf(3L)
        val visible = mutableStateOf(true)
        val slow = CancelCall(true)
        val cancel = CancelCall(true)
        val transport = AtomicReference(slow)
        val replacement = CancelCall(true)
        val job = "ef".repeat(16)
        compose.setContent {
            val scope = rememberCoroutineScope()
            val starters = remember(scope) {
                NetBirdStart(scope, clock = { 0L }) { method, arg ->
                    check(method == "netbird-diagnose")
                    transport.get().dispatch(arg)
                }
            }
            val cancels = remember(scope) {
                NetBirdCancellation(scope, clock = { 0L }, send = cancel::dispatch)
            }
            if (visible.value) {
                val snapshot = status(overlay.value, epoch = epoch.value)
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    NetBirdControls(overlay.value, cancels.action(snapshot), starters.action(snapshot)) { _, _ ->
                        error("unexpected command")
                    }
                }
            }
        }
        val start = compose.onNodeWithTag("netbird-diagnose")
        val notice = compose.onNodeWithTag("netbird-start-status")
        val enabled = hasTestTag("netbird-diagnose") and isEnabled()
        try {
            start.scrollWithAdvancingClock().assertIsEnabled()
            compose.mainClock.autoAdvance = false
            val sent = compose.mainClock.currentTime
            start.performSemanticsAction(SemanticsActions.OnClick) { click -> click(); click() }
            advanceRendering()
            assertTrue(slow.entered.await(5, TimeUnit.SECONDS))
            assertFalse(slow.onMain)
            start.assertIsNotEnabled()
            compose.mainClock.advanceTimeBy(sent + 1_999 - compose.mainClock.currentTime, ignoreFrameDuration = true)
            notice.assertTextEquals(NetBirdStart.Notice.SENDING.text)
            compose.mainClock.advanceTimeBy(1, ignoreFrameDuration = true)
            advanceRendering()
            notice.assertTextEquals(NetBirdStart.Notice.UNCONFIRMED.text)
            start.assertIsNotEnabled()
            slow.release.countDown()
            settleCancellation(enabled)
            notice.assertTextEquals(NetBirdStart.Notice.UNCONFIRMED.text)
            assertEquals(listOf("2:3"), slow.jobs)

            transport.set(replacement)
            start.performClick()
            advanceRendering()
            assertTrue(replacement.entered.await(5, TimeUnit.SECONDS))
            compose.runOnIdle { visible.value = false }
            advanceRendering()
            compose.runOnIdle { epoch.value = 4L; visible.value = true }
            advanceRendering()
            start.assertIsNotEnabled()
            notice.assertTextEquals(NetBirdStart.Notice.BUSY.text)
            compose.runOnIdle {
                overlay.value = NetBirdReportFixture.overlay(total = 1).also {
                    it.getJSONObject("diagnostics").put("state", "running").put("stale", false).put("job_id", job)
                }
            }
            advanceRendering()
            cancel.release.countDown()
            compose.onNodeWithTag("netbird-cancel").scrollWithAdvancingClock().assertIsEnabled().performClick()
            advanceRendering()
            assertTrue(cancel.entered.await(5, TimeUnit.SECONDS))
            assertFalse(cancel.onMain)
            assertEquals(listOf(job), cancel.jobs)
            settleCancellation(hasTestTag("netbird-cancel-status") and hasText(NetBirdCancellation.Notice.QUEUED.text))
            compose.runOnIdle { overlay.value = NetBirdReportFixture.overlay(total = 1) }
            advanceRendering()
            start.assertIsNotEnabled()
            replacement.release.countDown()
            settleCancellation(enabled)
            notice.assertDoesNotExist()
            assertEquals(listOf("2:3"), replacement.jobs)
        } finally {
            slow.release.countDown()
            replacement.release.countDown()
            cancel.release.countDown()
        }
    }

    @Test fun peerAndDiagnosticPagingControlsRespectBoundsAndOutstandingRequests() = withRestoredClock {
        val value = mutableStateOf(NetBirdReportFixture.overlay(total = 1027).also { overlay ->
            val peers = overlay.getJSONObject("peer_state").put("relay_connected", 1).put("relay_servers", 2)
                .put("sampled_at", java.time.Instant.now().toString())
            peers.getJSONObject("view").put("start", 0)
            peers.getJSONArray("peers").getJSONObject(0).put("local_ice", "host").put("remote_ice", "srflx")
                .put("last_handshake", "2020-01-01T00:00:00Z").put("bytes_tx", 23).put("bytes_rx", 41)
            peers.getJSONArray("peers").getJSONObject(1).put("relayed", true)
            val diagnostics = overlay.getJSONObject("diagnostics").put("has_more", true)
            diagnostics.getJSONObject("view").put("start", 0)
            diagnostics.getJSONArray("results").getJSONObject(0).put("state", "no_reply")
        })
        val commands = CopyOnWriteArrayList<Pair<String, String?>>()
        val requested = CountDownLatch(1)
        val visible = mutableStateOf(true)
        val generation = mutableStateOf(2L)
        val epoch = mutableStateOf(3L)
        val transport = AtomicReference<CancelCall?>()
        val displayed = AtomicReference<NetBirdCancellation.Action?>()
        probe.stage = UiOwnerEvidence.Stage.PAGES_OPEN
        compose.setContent { MaterialTheme(colorScheme = darkColorScheme()) {
            val scope = rememberCoroutineScope()
            val gate = remember(scope) {
                NetBirdCancellation(scope, clock = { 0L }) { job -> checkNotNull(transport.get()).dispatch(job) }
            }
            val start = remember(scope) {
                NetBirdStart(scope, clock = { 0L }) { method, arg ->
                    commands.add(method to arg)
                    requested.countDown()
                    Bundle().apply { putBoolean("ok", true); putString("json", """{"pending":true}""") }
                }
            }
            if (visible.value) {
                val status = status(value.value, generation.value, epoch.value)
                val cancel = gate.action(status)
                SideEffect { displayed.set(cancel) }
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    NetBirdControls(value.value, cancel, start.action(status)) { method, arg -> commands.add(method to arg) }
                }
            }
        } }
        compose.waitForIdle()
        compose.mainClock.autoAdvance = false
        compose.onNodeWithTag("netbird-relay").assertTextContains("подключено 1 из 2", substring = true)
        compose.onNodeWithTag("netbird-peer-0").assertTextContains("P2P · ICE host → srflx", substring = true)
            .assertTextContains("2020-01-01T00:00:00Z", substring = true)
            .assertTextContains("Отправлено 23 Б · получено 41 Б", substring = true)
        compose.onNodeWithTag("netbird-peer-1").assertTextContains("подключён · relay", substring = true)
        compose.onNodeWithTag("netbird-assigned-target").assertTextContains("нет свежей проверки", substring = true)
        compose.onNodeWithTag("netbird-result-0").assertTextContains("нет ответа ICMP", substring = true)
        compose.onNodeWithTag("netbird-icmp-note").assertTextContains("не означает", substring = true)
        compose.onNodeWithTag("netbird-continue").assertExists()
        compose.onNodeWithTag("netbird-diagnostics-window").assertTextContains("1-1024 из 1027", substring = true)
        compose.onNodeWithTag("netbird-diagnose").assertTextContains("Продолжить проверку пиров")
        compose.runOnIdle { assertTrue(commands.isEmpty()) }
        compose.onNodeWithTag("netbird-peer-16").assertDoesNotExist()
        compose.onNodeWithTag("netbird-result-16").assertDoesNotExist()
        compose.onNodeWithTag("netbird-peers-prev").assertIsNotEnabled()
        probe.stage = UiOwnerEvidence.Stage.PAGES_REQUEST
        compose.onNodeWithTag("netbird-peers-next").scrollWithAdvancingClock().performClick()
        advanceRendering()
        compose.onNodeWithTag("netbird-diagnostics-next").scrollWithAdvancingClock().assertIsEnabled().performClick()
        advanceRendering()
        compose.onNodeWithTag("netbird-peers-next").assertIsNotEnabled()
        compose.onNodeWithTag("netbird-diagnostics-next").assertIsNotEnabled()
        lateinit var peer: String
        lateinit var diagnostic: String
        compose.runOnIdle {
            assertEquals(2, commands.size)
            val first = JSONObject(checkNotNull(commands[0].second))
            val second = JSONObject(checkNotNull(commands[1].second))
            assertEquals("peers", first.getString("section")); assertEquals("diagnostics", second.getString("section"))
            peer = first.getString("request"); diagnostic = second.getString("request")
            assertNotEquals(peer, diagnostic)
            value.value = NetBirdReportFixture.overlay(total = 1024, peerPage = 1, diagnosticPage = 1,
                peerRequest = peer, diagnosticRequest = "unrelated")
        }
        probe.stage = UiOwnerEvidence.Stage.PEERS_ACK
        settleAcknowledgement("peers")
        compose.onNodeWithTag("netbird-peers-prev").assertIsEnabled()
        compose.onNodeWithTag("netbird-diagnostics-next").assertIsNotEnabled()
        compose.runOnIdle {
            value.value = NetBirdReportFixture.overlay(total = 1024, peerPage = 63, diagnosticPage = 63,
                diagnosticRequest = diagnostic)
        }
        probe.stage = UiOwnerEvidence.Stage.RESULTS_ACK
        settleAcknowledgement("diagnostics")
        compose.onNodeWithTag("netbird-peers-next").assertIsNotEnabled()
        compose.onNodeWithTag("netbird-diagnostics-next").assertIsNotEnabled()
        compose.onNodeWithTag("netbird-peers-prev").assertIsEnabled()
        compose.onNodeWithTag("netbird-diagnostics-prev").assertIsEnabled()
        compose.onNodeWithTag("netbird-peer-0").assertTextContains("synthetic-1008.example.invalid", substring = true)
        compose.onNodeWithTag("netbird-result-0").assertTextContains("synthetic-1008.example.invalid", substring = true)
        probe.stage = UiOwnerEvidence.Stage.START_PROBE
        compose.onNodeWithTag("netbird-diagnose").scrollWithAdvancingClock().performClick()
        advanceRendering()
        assertTrue(requested.await(5, TimeUnit.SECONDS))
        probe.stage = UiOwnerEvidence.Stage.REFRESH_PROBE
        compose.onNodeWithTag("netbird-refresh").scrollWithAdvancingClock().performClick()
        advanceRendering()
        compose.runOnIdle {
            assertEquals(listOf("netbird-view", "netbird-view", "netbird-diagnose", "status"), commands.map { it.first })
            assertEquals("2:3", commands[2].second)
            value.value = JSONObject().put("active", "true").put("peer_state", JSONObject().put("active", "true"))
        }
        advanceRendering()
        compose.onNodeWithTag("netbird-diagnose").assertIsNotEnabled()
        compose.onNodeWithTag("netbird-connection").assertTextEquals("Cloud: н/д; signal: н/д")
        compose.onNodeWithTag("netbird-transport").assertTextEquals("Способ подключения: неизвестно")
        compose.onNodeWithTag("netbird-cancel").assertDoesNotExist()
        var job = "ab".repeat(16)
        fun showJob(state: String, stale: Boolean) {
            compose.runOnIdle {
                value.value = NetBirdReportFixture.overlay(total = 1).also {
                    it.getJSONObject("diagnostics").put("state", state).put("stale", stale).put("job_id", job)
                }
            }
            advanceRendering()
        }
        val button = compose.onNodeWithTag("netbird-cancel")
        val notice = compose.onNodeWithTag("netbird-cancel-status")
        val enabled = hasTestTag("netbird-cancel") and isEnabled()
        val sending = NetBirdCancellation.Notice.SENDING.text
        fun tap(pending: Boolean = true, twice: Boolean = false): CancelCall {
            val call = CancelCall(pending)
            transport.set(call)
            if (!twice) button.scrollWithAdvancingClock()
            button.assertIsEnabled()
            if (twice) button.performSemanticsAction(SemanticsActions.OnClick) { click -> click(); click() }
            else button.performClick()
            advanceRendering()
            assertTrue(call.entered.await(5, TimeUnit.SECONDS))
            assertFalse(call.onMain)
            assertEquals(listOf(job), call.jobs)
            button.assertIsNotEnabled()
            notice.assertTextEquals(sending)
            return call
        }
        fun reopen() {
            compose.runOnIdle { visible.value = false }
            advanceRendering()
            button.assertDoesNotExist()
            compose.runOnIdle { visible.value = true }
            advanceRendering()
        }
        try {
            probe.stage = UiOwnerEvidence.Stage.CANCEL_REOPEN
            showJob("preparing", false)
            val old = checkNotNull(displayed.get())
            assertTrue(old.enabled)
            val retired = CancelCall(false).also { it.release.countDown() }
            transport.set(retired)
            reopen()
            compose.runOnIdle {
                assertNotSame(old, displayed.get())
                old.submit()
            }
            advanceRendering()
            button.assertIsEnabled()
            notice.assertDoesNotExist()
            assertTrue(retired.jobs.isEmpty())
            button.scrollWithAdvancingClock()
            val start = compose.mainClock.currentTime
            probe.stage = UiOwnerEvidence.Stage.CANCEL_WAIT
            val slow = tap(twice = true)
            reopen()
            button.assertIsNotEnabled()
            compose.mainClock.advanceTimeBy(start + 1_999 - compose.mainClock.currentTime, ignoreFrameDuration = true)
            notice.assertTextEquals(sending)
            compose.mainClock.advanceTimeBy(1, ignoreFrameDuration = true)
            advanceRendering()
            val timeout = NetBirdCancellation.Notice.UNCONFIRMED.text
            notice.assertTextEquals(timeout)
            button.assertIsNotEnabled()
            slow.complete()
            settleCancellation(enabled)
            notice.assertTextEquals(timeout)
            assertEquals(listOf(job), slow.jobs)

            // Returning to the same job on a different network or VPN intent
            // must never publish the previous command's acknowledgement.
            probe.stage = UiOwnerEvidence.Stage.CANCEL_REPLACE
            for (change in 0..2) {
                val previous = tap()
                when (change) {
                    0 -> {
                        job = "cd".repeat(16)
                        showJob("running", false)
                    }
                    1 -> compose.runOnIdle { epoch.value++ }
                    else -> compose.runOnIdle { generation.value++ }
                }
                advanceRendering()
                button.assertIsNotEnabled()
                notice.assertTextEquals(NetBirdCancellation.Notice.BUSY.text)
                previous.complete()
                settleCancellation(enabled)
                notice.assertDoesNotExist()
            }
            probe.stage = UiOwnerEvidence.Stage.CANCEL_REJECT
            tap(pending = false).complete()
            settleCancellation(enabled)
            notice.assertTextEquals(NetBirdCancellation.Notice.REJECTED.text)
            probe.stage = UiOwnerEvidence.Stage.CANCEL_QUEUE
            tap().complete()
            val queued = NetBirdCancellation.Notice.QUEUED.text
            settleCancellation(hasTestTag("netbird-cancel-status") and hasText(queued))
            reopen()
            notice.assertTextEquals(queued)
            button.assertIsNotEnabled()
            compose.onNodeWithTag("netbird-diagnostic-state").assertTextEquals("Проверка пиров: Выполняется")
            probe.stage = UiOwnerEvidence.Stage.CANCEL_CLOSED
            showJob("running", true)
            button.assertDoesNotExist()
            notice.assertDoesNotExist()
            showJob("cancelled", false)
            button.assertDoesNotExist()
            compose.onNodeWithTag("netbird-diagnostic-state").assertTextEquals("Проверка пиров: Отменена")
            compose.runOnIdle {
                assertFalse(commands.any { it.first == "netbird-cancel" })
                assertTrue(retired.jobs.isEmpty())
            }
        } finally {
            transport.get()?.release?.countDown()
        }
        probe.stage = UiOwnerEvidence.Stage.DISPOSE
    }
}
