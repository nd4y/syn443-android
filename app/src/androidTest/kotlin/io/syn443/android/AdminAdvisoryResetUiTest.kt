package io.syn443.android

import androidx.activity.ComponentActivity
import androidx.compose.material3.MaterialTheme
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.lifecycle.Lifecycle
import io.syn443.android.admin.*
import io.syn443.android.support.DiagnosticWindowSendFence
import kotlinx.coroutines.CompletableDeferred
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import java.util.concurrent.atomic.AtomicInteger

class AdminAdvisoryResetUiTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()

    private class Bridge : AdvisoryResetBridge, AutoCloseable {
        val sends = AtomicInteger()
        val completed = AtomicInteger()
        @Volatile var gate: CompletableDeferred<Unit>? = null
        @Volatile var fence: DiagnosticWindowSendFence? = null
        @Volatile var original: AdvisoryScreen? = null
        @Volatile var status = "preview"
        @Volatile var observedRoute = -1

        override suspend fun begin(generation: Long, owner: AdvisoryScreen): Boolean {
            check(generation == 17L)
            original = owner
            fence = DiagnosticWindowSendFence(owner.pipe())
            return true
        }

        override suspend fun view(generation: Long, owner: AdvisoryScreen): AdvisoryView {
            check(generation == 17L && owner === original)
            return if (status == "preview")
                AdvisoryView(status, listOf(AdvisoryRow(0, "Тестовый путь", "Синтетический узел")))
            else AdvisoryView(status, reason = "ACCESS_DENIED")
        }

        override suspend fun confirm(generation: Long, owner: AdvisoryScreen, route: Int): Boolean {
            check(generation == 17L && owner === original && fence?.open() == true)
            observedRoute = route
            sends.incrementAndGet()
            gate?.await()
            completed.incrementAndGet()
            return true
        }

        override fun close() {
            original?.close()
            fence?.close()
        }
    }

    private fun waitNode(tag: String) {
        compose.waitUntil(5000) {
            compose.onAllNodesWithTag(tag).fetchSemanticsNodes(atLeastOneRootRequired = false).isNotEmpty()
        }
    }

    private fun prepare(bridge: Bridge) {
        compose.setContent { MaterialTheme { AdminAdvisoryReset(17, bridge, enabled = true) } }
        compose.onNodeWithTag("admin-advisory-start").performClick()
        waitNode("admin-advisory-route-0")
        assertEquals(0, bridge.sends.get())
        compose.onNodeWithTag("admin-advisory-route-0").performClick()
        waitNode("admin-advisory-confirm")
        assertEquals(0, bridge.sends.get())
    }

    @Test fun explicitLocalPathConfirmationShowsDenialWithoutRetryOrSuccess() {
        Bridge().use { bridge ->
            prepare(bridge)
            bridge.status = "failed"
            compose.onNodeWithTag("admin-advisory-confirm").performClick()
            waitNode("admin-advisory-failed")
            compose.onNodeWithTag("admin-advisory-done").assertDoesNotExist()
            assertEquals(0, bridge.observedRoute)
            assertEquals(1, bridge.sends.get())
            assertFalse(checkNotNull(bridge.fence).open())
        }
    }

    @Test fun pauseClosesForegroundPipeAndCannotSurfaceLateAdvisoryConfirmation() {
        Bridge().use { bridge ->
            val awaiting = CompletableDeferred<Unit>()
            bridge.gate = awaiting
            prepare(bridge)
            compose.onNodeWithTag("admin-advisory-confirm").performClick()
            compose.waitUntil(5000) { bridge.sends.get() == 1 }
            assertTrue(checkNotNull(bridge.fence).open())
            compose.activityRule.scenario.moveToState(Lifecycle.State.STARTED)
            assertFalse(checkNotNull(bridge.fence).open())
            bridge.status = "done"
            awaiting.complete(Unit)
            compose.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)
            waitNode("admin-advisory-start")
            compose.onNodeWithTag("admin-advisory-done").assertDoesNotExist()
            assertEquals(0, bridge.completed.get())
            assertEquals(1, bridge.sends.get())
        }
    }

    @Test fun foregroundCloseDuringReceiptVerificationBlocksTheSynchronousEffect() {
        AdvisoryScreen().use { screen ->
            DiagnosticWindowSendFence(screen.pipe()).use { fence ->
                var effects = 0
                val apply = { effects++; true }
                assertTrue(fence.open())
                assertFalse(fence.applyIfOpenAfter(authorize = { false }, effect = apply))
                assertTrue(fence.applyIfOpenAfter(authorize = { true }, effect = apply))
                assertTrue(fence.open())

                val applied = fence.applyIfOpenAfter(authorize = {
                    // The UI can close the writer while receipt verification holds the controller lock.
                    screen.close()
                    true
                }, effect = apply)
                assertFalse(applied)
                assertFalse(fence.open())
                assertEquals(1, effects)
            }
        }
    }
}
