package io.syn443.android

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.assertTextEquals
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import io.syn443.android.vpn.NetBirdControls
import io.syn443.android.vpn.NetBirdPresentation
import java.time.Instant
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test

/** All evidence here is synthetic. Reading or paging cannot trigger a peer probe. */
class NetBirdProbeEvidenceTest {
    @get:Rule val compose = createComposeRule()

    private val now = NetBirdReportFixture.NOW
    private fun read(source: JSONObject) = NetBirdPresentation.read(source, now)
    private fun mixed() = NetBirdReportFixture.overlay(total = 3).also {
        val job = it.getJSONObject("diagnostics").put("state", "partial")
        job.getJSONArray("results").getJSONObject(1).put("state", "no_reply")
        job.getJSONArray("results").getJSONObject(2).put("state", "not_sent")
        job.getJSONObject("coverage").put("checked", 2).put("unprobed", 1)
    }

    @Test fun visibleOutcomesDoNotExtrapolateBetweenPagesOrChunks() {
        val all = read(mixed())
        assertEquals(2, all.coverage?.checked)
        val single = checkNotNull(all.probePage)
        assertTrue(single.entireRoster)
        assertEquals(NetBirdPresentation.ProbePage(1, 3, 3, 1, 1, 1), single)
        assertEquals("NetBirdProbePage([redacted])", single.toString())
        val paged = NetBirdReportFixture.overlay(total = 17, diagnosticPage = 1)
        val last = checkNotNull(read(paged).probePage)
        assertFalse(last.entireRoster)
        assertEquals(NetBirdPresentation.ProbePage(17, 17, 17, 1, 0, 0), last)
        val tail = NetBirdReportFixture.overlay(total = 1027, retained = 3)
        val job = tail.getJSONObject("diagnostics")
        job.getJSONObject("view").put("start", 1024)
        job.getJSONArray("results").getJSONObject(0).put("state", "no_reply")
        assertEquals(NetBirdPresentation.ProbePage(1025, 1027, 1027, 2, 1, 0), read(tail).probePage)
        assertNull(read(NetBirdReportFixture.overlay(total = 0)).probePage)
    }

    @Test fun malformedOrRetiredJobsNeverPublishCurrentReplyTotals() {
        val source = mixed().put("snapshotAgeMs", 25_000)
        val job = source.getJSONObject("diagnostics").put("has_more", true)
        assertNotNull(read(source).probePage)
        assertTrue(read(source).hasMore)
        assertEquals(1L, NetBirdPresentation.snapshotLifetimeMs(source))
        val elapsed = NetBirdPresentation.read(source, now, snapshotExpired = true)
        assertNull(elapsed.probePage)
        assertNotNull(elapsed.diagnosticWarning)
        assertFalse(elapsed.hasMore)
        assertFalse(elapsed.canDiagnose)
        assertTrue(elapsed.stale)
        assertEquals("reply", elapsed.diagnostics.rows.first().state)
        assertEquals(7L, elapsed.diagnostics.rows.first().rttMs)
        val oldSdk = JSONObject(source.toString())
        val peers = oldSdk.getJSONObject("peer_state")
        peers.put("sampled_at", Instant.ofEpochMilli(now - 25_001).toString())
        for (missing in listOf(false, true)) {
            if (missing) peers.remove("sampled_at")
            val currentJob = read(oldSdk)
            assertTrue(currentJob.stale)
            assertNull(currentJob.diagnosticWarning)
            assertNotNull(currentJob.probePage)
            assertTrue(currentJob.hasMore)
            assertTrue(currentJob.canDiagnose)
        }
        for (bad in listOf(25_001L, -1, "1", true, JSONObject.NULL)) {
            val report = read(source.put("snapshotAgeMs", bad))
            assertEquals(0L, NetBirdPresentation.snapshotLifetimeMs(source))
            assertNull(report.probePage)
            assertNotNull(report.diagnosticWarning)
            assertFalse(report.hasMore)
            assertFalse(report.canDiagnose)
        }
        source.put("snapshotAgeMs", 0)
        for (bad in listOf(true, "false", 0, JSONObject.NULL)) {
            job.put("stale", bad)
            assertNull(read(source).probePage)
            assertNotNull(read(source).diagnosticWarning)
        }
        job.put("stale", false).put("state", "running")
        assertNotNull(read(source).probePage)
        val running = JSONObject(source.toString())
        val id = "a".repeat(32)
        running.getJSONObject("diagnostics").put("job_id", id)
        val delayed = NetBirdPresentation.read(running, now, snapshotExpired = true)
        assertNull(delayed.probePage)
        assertEquals("Статус не подтверждён", delayed.diagnosticLabel)
        assertEquals(id, delayed.cancellableJob)
        job.put("state", "completed")
        assertNull(read(source).probePage)
        job.put("state", "partial")
        val rows = job.getJSONArray("results")
        rows.getJSONObject(2).put("state", "unrecognized")
        assertNull(read(source).probePage)
        rows.getJSONObject(2).put("state", "not_sent")
        rows.getJSONObject(0).put("ip_valid", false)
        assertNull(read(source).coverage)
        assertNull(read(source).probePage)
        rows.getJSONObject(0).put("ip_valid", true)
        job.getJSONObject("coverage").put("checked", 3).put("unprobed", 0)
        assertNull(read(source).probePage)
    }

    @Test fun finishTimeBelongsToTheJobAndRequiresOrderedPlausibleTimestamps() {
        val source = mixed()
        val job = source.getJSONObject("diagnostics")
        assertNull(read(source).finishedAt)
        val instant = Instant.ofEpochMilli(now)
        job.put("started", instant.minusSeconds(10).toString()).put("finished", instant.toString())
        assertEquals(instant, read(source).finishedAt)
        for (bad in listOf(instant.plusMillis(1).toString(), instant.minusSeconds(11).toString(),
            "0001-01-01T00:00:00Z", "time", now, true, JSONObject.NULL)) {
            job.put("finished", bad)
            assertNull(read(source).finishedAt)
        }
        val old = instant.minusSeconds(86_400)
        job.put("started", old.toString()).put("finished", old.toString())
        assertEquals(old, read(source).finishedAt)
        job.put("state", "running")
        assertNull(read(source).finishedAt)
        job.put("state", "cancelled").remove("started")
        assertNull(read(source).finishedAt)
    }

    @Test fun screenSeparatesHistoricalResultsFromCurrentPageWithoutRequests() {
        val current = mutableStateOf(mixed())
        compose.setContent {
            MaterialTheme(colorScheme = darkColorScheme()) {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    NetBirdControls(current.value) { _, _ -> error("unexpected command") }
                }
            }
        }
        val counts = compose.onNodeWithTag("netbird-probe-counts")
        counts.assertTextContains("По всему списку", substring = true)
        counts.assertTextContains("Ответили 1 · без ответа ICMP 1 · без результата 1", substring = true)
        val finish = compose.onNodeWithTag("netbird-check-finished")
        finish.assertTextEquals("Время окончания проверки неизвестно")
        compose.runOnIdle {
            current.value = NetBirdReportFixture.overlay(total = 17, diagnosticPage = 1).also {
                it.getJSONObject("diagnostics").put("started", "2020-01-01T00:00:00Z")
                    .put("finished", "2020-01-01T00:00:01Z")
            }
        }
        counts.assertTextContains("На этой странице · пир 17 из 17", substring = true)
        finish.assertTextContains("Проверка окончена", substring = true)
        compose.runOnIdle {
            current.value = mixed().also {
                val job = it.getJSONObject("diagnostics").put("state", "running").put("stale", true)
                job.getJSONArray("results").getJSONObject(2).put("state", "checking")
            }
        }
        counts.assertDoesNotExist()
        finish.assertDoesNotExist()
        compose.onNodeWithTag("netbird-check-history").assertTextContains("предыдущей сети", substring = true)
        compose.onNodeWithTag("netbird-diagnostic-state").assertTextContains("Статус не подтверждён", substring = true)
        compose.onNodeWithTag("netbird-result-2").assertTextContains("состояние проверки неизвестно", substring = true)
        compose.onNodeWithTag("netbird-icmp-note").assertTextContains("не означает", substring = true)

        // A missing SDK sample cannot expire a fresh job or prevent the
        // controller's independent deadline from firing while polling stalls.
        val snapshot = mixed().put("snapshotAgeMs", 24_000)
        snapshot.getJSONObject("peer_state").remove("sampled_at")
        snapshot.getJSONObject("diagnostics").put("has_more", true)
            .put("started", "2020-01-01T00:00:00Z").put("finished", "2020-01-01T00:00:01Z")
        val previous = compose.mainClock.autoAdvance
        try {
            compose.mainClock.autoAdvance = false
            compose.runOnIdle { current.value = snapshot }
            repeat(3) { compose.mainClock.advanceTimeByFrame() }
            val continuation = compose.onNodeWithTag("netbird-continue")
            counts.assertTextContains("Ответили 1", substring = true)
            continuation.assertExists()
            compose.onNodeWithTag("netbird-check-history").assertDoesNotExist()
            compose.mainClock.advanceTimeBy(1_100)
            repeat(3) { compose.mainClock.advanceTimeByFrame() }
            counts.assertDoesNotExist()
            continuation.assertDoesNotExist()
            compose.onNodeWithTag("netbird-check-history").assertTextEquals("Нет свежего отчёта о проверке")
            compose.onNodeWithTag("netbird-result-0").assertTextContains("есть ответ · 7 мс", substring = true)
            finish.assertTextContains("Проверка окончена", substring = true)
            assertEquals(24_000, snapshot.getInt("snapshotAgeMs"))
        } finally {
            compose.mainClock.autoAdvance = previous
        }
    }
}
