package io.syn443.android

import android.os.Bundle
import android.os.Looper
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.isEnabled
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import io.syn443.android.vpn.LoginControls
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

class AccountLifecycleTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()

    private enum class Reply { GRANTED, REVOKED, HELD_GRANT }

    private fun install(activity: ComponentActivity, read: () -> Bundle) {
        activity.setContent {
            Syn443Theme {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    LoginControls(vpnStopped = false) { read() }
                }
            }
        }
    }

    private fun awaitPanel(granted: Boolean) {
        val portal = hasTestTag("auth-service-panel")
        compose.waitUntil(5_000) {
            // The replacement activity can be resumed before Compose attaches
            // its first root. Absence of the root cannot count as a revocation.
            val matches = if (granted)
                compose.onAllNodes(portal and isEnabled()).fetchSemanticsNodes(atLeastOneRootRequired = false).size == 1
            else compose.onAllNodes(portal).fetchSemanticsNodes(atLeastOneRootRequired = false).isEmpty()
            matches && compose.onAllNodesWithTag("auth-start").fetchSemanticsNodes(atLeastOneRootRequired = false).size == 1
        }
        compose.onNodeWithTag("auth-start").assertIsNotEnabled()
        val panel = compose.onNodeWithTag("auth-service-panel")
        if (granted) panel.assertIsEnabled() else panel.assertDoesNotExist()
    }

    @Test fun resumedAccountWaitsForFreshReadBeforeReenablingUnchangedPortal() {
        val scenario = compose.activityRule.scenario
        val snapshot = JSONObject().put("phase", "SIGNED_OUT").put("configured", true)
            .put("generation", 0).put("busy", false).put("profilePanel", true).toString()
        val resumed = CountDownLatch(1)
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val returned = CountDownLatch(1)
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) resumed.countDown()
        }
        lateinit var original: ComponentActivity
        scenario.onActivity { activity ->
            original = activity
            install(activity) {
                if (resumed.count == 0L && release.count != 0L) {
                    entered.countDown()
                    check(Looper.myLooper() != Looper.getMainLooper() && release.await(15, TimeUnit.SECONDS))
                    returned.countDown()
                }
                Bundle().apply { putString("json", snapshot) }
            }
        }
        awaitPanel(true)
        // Stay STARTED so the same reader keeps its deduplication history.
        scenario.moveToState(Lifecycle.State.STARTED)
        scenario.onActivity {
            assertEquals(Lifecycle.State.STARTED, it.lifecycle.currentState)
            it.lifecycle.addObserver(observer)
        }
        try {
            scenario.moveToState(Lifecycle.State.RESUMED)
            scenario.onActivity {
                it.lifecycle.removeObserver(observer)
                assertSame(original, it)
                assertEquals(Lifecycle.State.RESUMED, it.lifecycle.currentState)
            }
            compose.waitUntil(5_000) { entered.count == 0L }
            compose.onNodeWithTag("auth-service-panel").assertIsNotEnabled()
            compose.onNodeWithTag("auth-start").assertIsNotEnabled()
        } finally {
            release.countDown()
        }
        assertTrue(returned.await(5, TimeUnit.SECONDS))
        awaitPanel(true)
    }

    @Test fun recreatedAccountIgnoresLatePortalGrantUntilANewGrantArrives() {
        val scenario = compose.activityRule.scenario
        val reply = AtomicReference(Reply.GRANTED)
        val oldReads = AtomicInteger()
        val replacementRead = AtomicReference<Reply>()
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val returned = CountDownLatch(1)
        fun snapshot(value: Reply) = Bundle().apply {
            putString("json", JSONObject().put("phase", "SIGNED_OUT").put("configured", true)
                .put("generation", 0).put("busy", false).put("profilePanel", value != Reply.REVOKED).toString())
        }

        lateinit var original: ComponentActivity
        scenario.onActivity { activity ->
            original = activity
            install(activity) {
                oldReads.incrementAndGet()
                val value = reply.get()
                val result = snapshot(value)
                if (value == Reply.HELD_GRANT) {
                    entered.countDown()
                    check(Looper.myLooper() != Looper.getMainLooper() && release.await(15, TimeUnit.SECONDS))
                    returned.countDown()
                }
                result
            }
        }
        awaitPanel(true)
        reply.set(Reply.REVOKED)
        awaitPanel(false)

        val readsAtClose: Int
        try {
            // Advance the Compose poll while the delayed read waits on a real IO thread.
            reply.set(Reply.HELD_GRANT)
            compose.waitUntil(5_000) { entered.count == 0L }
            readsAtClose = oldReads.get()
            reply.set(Reply.REVOKED)
            scenario.recreate()
            scenario.onActivity { replacement ->
                assertNotSame(original, replacement)
                assertEquals(Lifecycle.State.DESTROYED, original.lifecycle.currentState)
                assertEquals(Lifecycle.State.RESUMED, replacement.lifecycle.currentState)
                install(replacement) {
                    val value = reply.get()
                    replacementRead.set(value)
                    snapshot(value)
                }
            }
            awaitPanel(false)
            assertEquals(Reply.REVOKED, replacementRead.get())
        } finally {
            release.countDown()
        }
        // LoginControls catches reader failures, so require a timely, successful return.
        assertTrue(returned.await(5, TimeUnit.SECONDS))
        compose.waitForIdle()
        compose.onNodeWithTag("auth-service-panel").assertDoesNotExist()
        compose.onNodeWithTag("auth-start").assertIsNotEnabled()
        reply.set(Reply.GRANTED)
        awaitPanel(true)
        assertEquals(Reply.GRANTED, replacementRead.get())
        assertEquals(readsAtClose, oldReads.get())
    }
}
