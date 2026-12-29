package io.syn443.android

import androidx.compose.foundation.layout.Column
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createComposeRule
import io.syn443.android.vpn.rememberAdminPanelEntry
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test

class AdminEntryControlsTest {
    @get:Rule val compose=createComposeRule()

    @Test fun separateAdminAccountDoesNotRequireWebGrantAndStaysCollapsedByDefault() {
        val generation = mutableStateOf(7L)
        val foreground = mutableStateOf(true)
        val visit = mutableStateOf(0L)
        var openLogin: () -> Unit = { error("missing_login_action") }
        val native = mutableListOf<Long>()
        val lookups = mutableListOf<Long>()
        compose.setContent { MaterialTheme(colorScheme = darkColorScheme()) { Column {
            val current = generation.value
            val admin = rememberAdminPanelEntry(true, false, false, current, foreground.value,
                requestPanel = { lookups.add(it); null }, openPanel = { error("unexpected_browser") },
                onSeparateLogin = { native.add(current) }, onFailure = { error("unexpected_web_failure") },
                visit = visit.value, liveVisit = { false }) // This predicate includes the missing web grant.
            SideEffect { openLogin = admin.separateLogin.open }
            admin.AccountLinks()
        } } }
        val panel = compose.onNodeWithTag("auth-admin-panel")
        val separate = compose.onNodeWithTag("auth-separate-admin-login")
        val options = compose.onNodeWithTag("auth-additional-options")
        panel.assertDoesNotExist()
        separate.assertDoesNotExist()
        options.assertIsEnabled().performClick()
        separate.assertIsDisplayed().assertIsEnabled()
        val beforePause = compose.runOnIdle { openLogin }
        compose.runOnIdle {
            visit.value++
            foreground.value = false
        }
        // The account stays on screen while the first status for this visit is pending.
        separate.assertIsDisplayed().assertIsNotEnabled()
        val waiting = compose.runOnIdle { openLogin }
        compose.runOnIdle {
            beforePause()
            waiting()
            assertEquals(emptyList<Long>(), native)
            foreground.value = true
        }
        separate.assertIsEnabled()
        compose.runOnIdle {
            beforePause()
            waiting()
            assertEquals(emptyList<Long>(), native)
        }
        separate.assertIsDisplayed().assertIsEnabled().performClick()
        val current = compose.runOnIdle { openLogin }
        compose.runOnIdle {
            assertEquals(listOf(7L), native)
            assertEquals(emptyList<Long>(), lookups)
            // A whole pause/resume can also pass between two frames.
            visit.value++
        }
        separate.assertIsEnabled()
        compose.runOnIdle {
            current()
            assertEquals(listOf(7L), native)
            generation.value++
        }
        panel.assertDoesNotExist()
        separate.assertDoesNotExist()
        compose.onNode(isDialog()).assertDoesNotExist()
        options.performClick()
        separate.assertIsDisplayed().assertIsEnabled().performClick()
        val previousAccount = compose.runOnIdle { openLogin }
        compose.runOnIdle {
            assertEquals(listOf(7L, 8L), native)
            assertEquals(emptyList<Long>(), lookups)
            generation.value = -1L
        }
        separate.assertDoesNotExist()
        options.performClick()
        separate.assertIsDisplayed().assertIsNotEnabled()
        compose.runOnIdle {
            previousAccount()
            openLogin()
            assertEquals(listOf(7L, 8L), native)
            assertEquals(emptyList<Long>(), lookups)
        }
    }

    @Test fun currentWebGrantShowsHomeShortcutAndUnprovisionedAccountCannotOfferSeparateLogin() {
        val lookups = mutableListOf<Long>()
        val opened = mutableListOf<String>()
        val target = "https://control.example.invalid"
        compose.setContent { MaterialTheme(colorScheme = darkColorScheme()) { Column {
            val admin = rememberAdminPanelEntry(false, true, false, 7L, true,
                requestPanel = { lookups.add(it); target }, openPanel = { opened.add(it) },
                onSeparateLogin = { error("unexpected_native_entry") }, onFailure = { error("unexpected_failure") })
            admin.AccountLinks()
        } } }
        compose.onNodeWithTag("auth-admin-panel").assertIsDisplayed().assertIsEnabled().performClick()
        compose.onNodeWithTag("auth-additional-options").assertDoesNotExist()
        compose.onNodeWithTag("auth-separate-admin-login").assertDoesNotExist()
        compose.onNode(isDialog()).assertDoesNotExist()
        compose.runOnIdle {
            assertEquals(listOf(7L), lookups)
            assertEquals(listOf(target), opened)
        }
    }
}
