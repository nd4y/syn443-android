package io.syn443.android

import android.os.Bundle
import android.os.Looper
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.ui.Modifier
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import io.syn443.android.vpn.LoginControls
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.job
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.RuleChain
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

class AccountLifecycleTest {
    private val compose = createAndroidComposeRule<ComponentActivity>()
    private val probe = UiOwnerEvidence("recreatedAccountIgnoresLatePortalGrantUntilANewGrantArrives")
    @get:Rule val recorded = RuleChain.outerRule(probe).around(compose)

    private enum class Reply { GRANTED, REVOKED, HELD_GRANT }

    // Observe callbacks without throwing inside a traversal or retaining a view.
    // A subsequent main-thread callback must never erase a violation.
    private class LayoutWitness {
        private val seen = AtomicBoolean()
        private val wrongThread = AtomicBoolean()

        fun observe() {
            if (Looper.myLooper() !== Looper.getMainLooper()) wrongThread.set(true)
            seen.set(true)
        }

        fun verify() {
            assertTrue("No positioned account root", seen.get())
            if (wrongThread.get()) throw UiOwnerEvidence.LayoutOutsideMainLooper()
        }
    }

    private fun install(activity: ComponentActivity, layout: LayoutWitness, read: suspend () -> Bundle) {
        activity.setContent {
            Syn443Theme {
                Column(Modifier.onGloballyPositioned { layout.observe() }.verticalScroll(rememberScrollState())) {
                    LoginControls(vpnStopped = false) { read() }
                }
            }
        }
    }

    private fun awaitPanel(granted: Boolean) {
        val controls = hasTestTag("auth-service-panel") or hasTestTag("auth-start")
        compose.waitUntil(5_000) {
            // The replacement activity can be resumed before Compose attaches
            // its first root. Absence of the root cannot count as a revocation.
            val nodes = compose.onAllNodes(controls).fetchSemanticsNodes(atLeastOneRootRequired = false)
            val portal = nodes.filter { it.config[SemanticsProperties.TestTag] == "auth-service-panel" }
            nodes.size == portal.size + 1 && if (granted)
                portal.size == 1 && !portal.single().config.contains(SemanticsProperties.Disabled)
            else portal.isEmpty()
        }
        compose.onNodeWithTag("auth-start").assertIsNotEnabled()
        val panel = compose.onNodeWithTag("auth-service-panel")
        if (granted) panel.assertIsEnabled() else panel.assertDoesNotExist()
    }

    @Test fun resumedAccountWaitsForFreshReadBeforeReenablingUnchangedPortal() {
        val scenario = compose.activityRule.scenario
        val layout = LayoutWitness()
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
            install(activity, layout) {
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
        layout.verify()
    }

    @Test fun recreatedAccountIgnoresLatePortalGrantUntilANewGrantArrives() {
        // Each cycle must complete. Do not retry a failed owner. Retire the last
        // replacement before installing the next cycle's initial composition.
        repeat(3) { cycle ->
            if (cycle != 0) compose.activityRule.scenario.recreate()
            requireAccountReplacement()
        }
    }

    private fun requireAccountReplacement() {
        val scenario = compose.activityRule.scenario
        val originalLayout = LayoutWitness()
        val replacementLayout = LayoutWitness()
        val reply = AtomicReference(Reply.GRANTED)
        val oldReads = AtomicInteger()
        val replacementRead = AtomicReference<Reply>()
        val held = AtomicReference<Job?>()
        val release = CompletableDeferred<Unit>()
        val returned = CountDownLatch(1)
        fun snapshot(value: Reply) = Bundle().apply {
            putString("json", JSONObject().put("phase", "SIGNED_OUT").put("configured", true)
                .put("generation", 0).put("busy", false).put("profilePanel", value != Reply.REVOKED).toString())
        }

        probe.stage = UiOwnerEvidence.Stage.FIRST_GRANT
        lateinit var original: ComponentActivity
        scenario.onActivity { activity ->
            original = activity
            install(activity, originalLayout) {
                oldReads.incrementAndGet()
                val value = reply.get()
                val result = snapshot(value)
                if (value == Reply.HELD_GRANT) {
                    check(Looper.myLooper() != Looper.getMainLooper())
                    // Model an in-flight Binder call that returns after its caller is cancelled.
                    val readJob = currentCoroutineContext().job
                    withContext(NonCancellable) {
                        check(held.compareAndSet(null, readJob))
                        withTimeout(15_000L) { release.await() }
                    }
                    returned.countDown()
                }
                result
            }
        }
        awaitPanel(true)
        probe.stage = UiOwnerEvidence.Stage.REVOKED
        reply.set(Reply.REVOKED)
        compose.mainClock.advanceTimeBy(1_000L)
        awaitPanel(false)

        val readsAtClose: Int
        val oldRead: Job
        try {
            probe.stage = UiOwnerEvidence.Stage.HELD_READ
            reply.set(Reply.HELD_GRANT)
            compose.mainClock.advanceTimeBy(1_000L)
            compose.waitUntil(5_000) { held.get() != null }
            oldRead = checkNotNull(held.get())
            readsAtClose = oldReads.get()
            reply.set(Reply.REVOKED)
            probe.stage = UiOwnerEvidence.Stage.RECREATE
            scenario.recreate()
            originalLayout.verify()
            probe.stage = UiOwnerEvidence.Stage.REPLACEMENT
            scenario.onActivity { replacement ->
                assertNotSame(original, replacement)
                assertEquals(Lifecycle.State.DESTROYED, original.lifecycle.currentState)
                assertEquals(Lifecycle.State.RESUMED, replacement.lifecycle.currentState)
                install(replacement, replacementLayout) {
                    val value = reply.get()
                    replacementRead.set(value)
                    snapshot(value)
                }
            }
            awaitPanel(false)
            assertEquals(Reply.REVOKED, replacementRead.get())
            assertTrue(oldRead.isCancelled && !oldRead.isCompleted)
        } finally {
            release.complete(Unit)
        }
        // Returning a Bundle alone does not mean the cancelled IO context has finished.
        probe.stage = UiOwnerEvidence.Stage.LATE_READ
        compose.waitUntil(5_000) { oldRead.isCompleted }
        assertEquals(0L, returned.count)
        assertTrue(oldRead.isCancelled)
        compose.waitForIdle()
        compose.onNodeWithTag("auth-service-panel").assertDoesNotExist()
        compose.onNodeWithTag("auth-start").assertIsNotEnabled()
        probe.stage = UiOwnerEvidence.Stage.NEW_GRANT
        reply.set(Reply.GRANTED)
        compose.mainClock.advanceTimeBy(1_000L)
        awaitPanel(true)
        assertEquals(Reply.GRANTED, replacementRead.get())
        assertEquals(readsAtClose, oldReads.get())
        replacementLayout.verify()
        probe.stage = UiOwnerEvidence.Stage.DISPOSE
    }
}
