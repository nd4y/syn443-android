package io.syn443.android

import androidx.activity.ComponentActivity
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.lifecycle.Lifecycle
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.chat.SupportActivity
import io.syn443.android.support.DiagnosticsActivity
import io.syn443.android.update.UpdateActivity
import org.junit.Assert.assertFalse
import org.junit.Rule
import org.junit.Test

class HomeDestinationRoundTripTest {
    @get:Rule val compose = createAndroidComposeRule<MainActivity>()
    private val instrumentation = InstrumentationRegistry.getInstrumentation()

    private fun awaitForeground(activity: ComponentActivity) {
        compose.waitUntil(10_000) {
            var ready = false
            instrumentation.runOnMainSync {
                ready = !activity.isFinishing && activity.lifecycle.currentState == Lifecycle.State.RESUMED &&
                    activity.hasWindowFocus()
            }
            ready
        }
    }

    @Test fun homeDestinationsOpenRealScreensAndBackReturnsToTheSameHome() {
        val home = compose.activity
        val targets = mapOf(
            "support-diagnostics" to DiagnosticsActivity::class.java,
            "manual-enrollment" to EnrollmentActivity::class.java,
            "support-chat" to SupportActivity::class.java,
            "application-update" to UpdateActivity::class.java,
        )
        for ((tag, target) in targets) {
            val monitor = instrumentation.addMonitor(target.name, null, false)
            var opened: ComponentActivity? = null
            try {
                compose.onNodeWithTag(tag).performScrollTo().assertIsDisplayed().performClick()
                val destination = requireNotNull(
                    instrumentation.waitForMonitorWithTimeout(monitor, 10_000) as? ComponentActivity,
                )
                opened = destination
                awaitForeground(destination)
                instrumentation.runOnMainSync {
                    assertFalse(destination.intent.getBooleanExtra(SupportActivity.REPORT_PROBLEM, false))
                    destination.onBackPressedDispatcher.onBackPressed()
                }
                awaitForeground(home)
                compose.onNodeWithTag(tag).performScrollTo().assertIsDisplayed()
            } finally {
                instrumentation.removeMonitor(monitor)
                instrumentation.runOnMainSync { opened?.takeUnless { it.isFinishing || it.isDestroyed }?.finish() }
            }
        }
        compose.onNodeWithTag("developer-tools").performScrollTo().performClick()
        compose.onNodeWithTag("prototype").assertExists()
        compose.runOnIdle { home.onBackPressedDispatcher.onBackPressed() }
        compose.onNodeWithTag("prototype").assertDoesNotExist()
        awaitForeground(home)
    }
}
