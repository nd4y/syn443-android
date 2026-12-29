package io.syn443.android

import androidx.test.platform.app.InstrumentationRegistry
import androidx.core.net.toUri
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import androidx.compose.ui.test.*
import androidx.compose.ui.semantics.SemanticsProperties

/** Safe on a configured physical phone: no imports, Connect, Stop or fault injection. */
class ResourceDiagnosticsTest {
    @get:org.junit.Rule val compose = androidx.compose.ui.test.junit4.createAndroidComposeRule<MainActivity>()

    private fun openDiagnostics() {
        // Both replies can move the disclosure on a cold launch. Wait for the
        // real controls and the automatic reveal before scrolling to a target.
        val home = compose.activity
        val account = hasTestTag("auth-setup") or hasTestTag("auth-start") or hasTestTag("auth-title")
        val vpn = hasTestTag("vpn-intent") and (hasText("VPN выключен") or hasText("VPN включён"))
        compose.waitUntil(8_000) {
            compose.runOnIdle { home.hasWindowFocus() } &&
                compose.onAllNodes(account).fetchSemanticsNodes().size == 1 &&
                compose.onAllNodes(vpn).fetchSemanticsNodes().size == 1
        }
        val toggle = compose.onNodeWithTag("vpn-details")
        toggle.assertIsEnabled().assertHasClickAction()
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.StateDescription, "Свёрнуто"))
        toggle.performScrollTo().assertIsDisplayed().performClick()
        toggle.assert(SemanticsMatcher.expectValue(SemanticsProperties.StateDescription, "Раскрыто"))
        val heading = compose.onNodeWithTag("routes-title")
        compose.waitUntil(8_000) { heading.isDisplayed() }
        heading.assertIsDisplayed()
        compose.waitUntil(8_000) {
            compose.onAllNodesWithTag("local-routes-receive").fetchSemanticsNodes().size == 1 ||
                compose.onAllNodesWithTag("policy-status").fetchSemanticsNodes().size == 1
        }
    }

    @Test fun routesAndSystemPolicyHaveVisibleControlsWithoutChangingIntent() {
        val context=InstrumentationRegistry.getInstrumentation().targetContext
        val uri="content://io.syn443.control".toUri()
        val before=JSONObject(checkNotNull(context.contentResolver.call(uri,"status",null,null)?.getString("json")))
        openDiagnostics()
        compose.onNodeWithTag("routes-check").performScrollTo().assertIsDisplayed()
        compose.onNodeWithTag("os-vpn-policy").performScrollTo().assertIsDisplayed()
        compose.onNodeWithTag("vpn-system-settings").performScrollTo().assertIsDisplayed()
        val after=JSONObject(checkNotNull(context.contentResolver.call(uri,"status",null,null)?.getString("json")))
        assertEquals(before.getLong("generation"),after.getLong("generation"));assertEquals(before.getBoolean("desiredOn"),after.getBoolean("desiredOn"))
        val os=after.getJSONObject("osPolicy")
        if(os.getBoolean("known")){assertEquals(os.getBoolean("alwaysOn"),after.getBoolean("alwaysOn"));assertEquals(os.getBoolean("lockdown"),after.getBoolean("lockdown"))}
        else {assertTrue(after.isNull("alwaysOn"));assertTrue(after.isNull("lockdown"))}
    }
    @Test fun engineExitHistoryHasVisibleOnDemandControls() {
        openDiagnostics()
        compose.onNodeWithTag("exit-status").assertDoesNotExist()
        val refresh = compose.onNodeWithTag("exit-refresh")
        refresh.performScrollTo().assertIsDisplayed().assertIsEnabled().assertHasClickAction()
        refresh.performScrollTo().performClick()
        compose.waitUntil(10_000) { compose.onAllNodesWithTag("exit-status").fetchSemanticsNodes().isNotEmpty() }
        val result = compose.onNodeWithTag("exit-status").performScrollTo().assertIsDisplayed()
        if (android.os.Build.VERSION.SDK_INT < 30) {
            result.assertTextEquals("Эта версия Android не предоставляет историю завершений")
        }
    }
    @Test fun resourceRequestsAreBoundedRedactedAndDoNotChangeIntent() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val uri = "content://io.syn443.control".toUri()
        fun call(method: String): JSONObject {
            val result = checkNotNull(context.contentResolver.call(uri, method, null, null))
            assertTrue(result.getBoolean("ok"))
            return JSONObject(checkNotNull(result.getString("json")))
        }
        val before = call("status")
        val first = call("resources")
        val second = call("resources")
        assertEquals(1, first.getInt("schemaVersion"))
        assertEquals(30_000L, first.getLong("minIntervalMs"))
        assertTrue(second.getBoolean("cached"))
        assertEquals(first.getLong("sampledElapsedMs"), second.getLong("sampledElapsedMs"))
        val processes = first.getJSONArray("processes")
        assertEquals(2, processes.length())
        assertEquals("controller", processes.getJSONObject(0).getString("role"))
        assertEquals("available", processes.getJSONObject(0).getString("state"))
        assertTrue(processes.getJSONObject(0).getLong("cpuTimeMs") >= 0)
        for (i in 0 until processes.length()) {
            val process = processes.getJSONObject(i)
            assertEquals(setOf("role", "state", "cpuTimeMs", "rssBytes", "threads", "fileDescriptors", "window"), process.keys().asSequence().toSet())
            assertEquals(setOf("state", "elapsedMs", "awakeMs", "cpuMs", "cpuPermille"), process.getJSONObject("window").keys().asSequence().toSet())
        }
        val workers=call("health-workers");val cachedWorkers=call("health-workers")
        assertTrue(cachedWorkers.getBoolean("cached"));assertEquals(workers.getLong("sampledElapsedMs"),cachedWorkers.getLong("sampledElapsedMs"))
        assertEquals(setOf("schemaVersion","sampledElapsedMs","minIntervalMs","cached","pool","threads"),workers.keys().asSequence().toSet())
        val capacity=workers.getJSONObject("pool")
        assertEquals(setOf("workers","active","queued","completed","shutdown"),capacity.keys().asSequence().toSet())
        assertTrue(capacity.getLong("workers") in 0..2);assertTrue(capacity.getLong("active") in 0..2);assertTrue(capacity.getLong("queued") in 0..1)
        val threads=workers.getJSONArray("threads");assertTrue(threads.length()<=2)
        for(i in 0 until threads.length()) {
            val thread=threads.getJSONObject(i);assertEquals(setOf("state","frames"),thread.keys().asSequence().toSet())
            assertTrue(thread.getString("state") in Thread.State.values().map {it.name})
            val frames=thread.getJSONArray("frames");assertTrue(frames.length()<=12)
            for(j in 0 until frames.length())assertEquals(setOf("class","method"),frames.getJSONObject(j).keys().asSequence().toSet())
        }
        val after = call("status")
        for (key in listOf("generation", "desiredOn", "configRevision")) assertEquals(before.opt(key), after.opt(key))
    }
}
