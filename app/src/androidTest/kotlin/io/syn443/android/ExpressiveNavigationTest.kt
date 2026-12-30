package io.syn443.android

import android.content.Intent
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.MotionScheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.chat.SupportActivity
import io.syn443.android.vpn.AdminPanelShortcut
import io.syn443.android.update.UpdateActivity
import io.syn443.android.update.UpdateScreen
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test

/** Actual UI and navigation intents, without opening a camera or handing files to the installer. */
class ExpressiveNavigationTest {
    @get:Rule val compose = createComposeRule()

    @Composable
    private fun CompactViewport(content: @Composable () -> Unit) {
        val density = LocalDensity.current
        CompositionLocalProvider(LocalDensity provides Density(density.density, fontScale = 2f)) {
            Syn443Theme { Surface(Modifier.size(280.dp, 360.dp), content = content) }
        }
    }

    @Test fun expressiveDarkThemeAndBackButtonRespectTheNavigationGuard() {
        val enabled = mutableStateOf(false)
        var exits = 0
        compose.setContent {
            Syn443Theme {
                assertSame(MotionScheme.expressive(), MaterialTheme.motionScheme)
                val colors = MaterialTheme.colorScheme
                assertTrue(colors.surface.luminance() < 0.1f)
                fun contrast(a: Color, b: Color): Float {
                    val l1 = a.luminance()
                    val l2 = b.luminance()
                    return (maxOf(l1, l2) + 0.05f) / (minOf(l1, l2) + 0.05f)
                }
                assertTrue(contrast(colors.onSurface, colors.surface) >= 4.5f)
                assertTrue(contrast(colors.onSurfaceVariant, colors.surface) >= 4.5f)
                assertTrue(contrast(colors.onPrimary, colors.primary) >= 4.5f)
                assertTrue(contrast(colors.onSecondaryContainer, colors.secondaryContainer) >= 4.5f)
                Syn443BackButton(onClick = { exits++ }, enabled = enabled.value)
            }
        }
        val back = compose.onNodeWithContentDescription("Назад").assertIsNotEnabled()
        back.performTouchInput { click() }
        compose.runOnIdle {
            assertEquals(0, exits)
            enabled.value = true
        }
        back.assertIsEnabled().performClick()
        compose.runOnIdle { assertEquals(1, exits) }
    }

    @Test fun compactHomeLinksTargetDistinctActivitiesAndNeverStartIncidentOrPairing() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val opened = mutableListOf<Intent>()
        val allowed = mutableStateOf(false)
        var panels = 0
        compose.setContent {
            CompactViewport {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    val admin = if (allowed.value) AdminPanelShortcut(true) { panels++ } else null
                    HomeNavigation(admin) { opened.add(it.intent(context)) }
                }
            }
        }
        val targets = mapOf(
            "manual-enrollment" to EnrollmentActivity::class.java,
            "support-chat" to SupportActivity::class.java,
            "application-update" to UpdateActivity::class.java,
        )
        val menu = compose.onNodeWithTag("menu-admin-panel")
        menu.assertDoesNotExist()
        for ((tag, activity) in targets) {
            val link = compose.onNodeWithTag(tag).performScrollTo().assertIsDisplayed().assertHasClickAction()
            val bounds = link.getUnclippedBoundsInRoot()
            assertTrue(bounds.bottom - bounds.top >= 48.dp && bounds.right - bounds.left >= 48.dp)
            link.performClick()
            compose.runOnIdle {
                val intent = opened.single()
                assertEquals(context.packageName, intent.component?.packageName)
                assertEquals(activity.name, intent.component?.className)
                assertTrue(intent.flags and Intent.FLAG_ACTIVITY_SINGLE_TOP != 0)
                assertNull(intent.data)
                assertNull(intent.extras)
                opened.clear()
            }
        }
        compose.runOnIdle { allowed.value = true }
        val link = menu.performScrollTo().assertIsDisplayed().assertHasClickAction().assertTextEquals("Администрирование")
        val bounds = link.getUnclippedBoundsInRoot()
        assertTrue(bounds.bottom - bounds.top >= 48.dp && bounds.right - bounds.left >= 48.dp)
        link.performClick()
        compose.runOnIdle { assertEquals(1, panels); assertTrue(opened.isEmpty()); allowed.value = false }
        menu.assertDoesNotExist()
        compose.onNodeWithTag("application-update").performScrollTo().assertIsDisplayed()
    }

    @Test fun scannerPreviewAndBackRemainReachableWhileInstructionsWrap() {
        val landscape = mutableStateOf(false)
        var exits = 0
        compose.setContent {
            val density = LocalDensity.current
            CompositionLocalProvider(LocalDensity provides Density(density.density, fontScale = 2f)) {
                Syn443Theme {
                    Box(Modifier.fillMaxSize().wrapContentSize(Alignment.TopStart, unbounded = true)) {
                        val size = if (landscape.value) Modifier.size(480.dp, 240.dp) else Modifier.size(280.dp, 360.dp)
                        Surface(size) {
                            InvitationScannerScreen(
                                "Нужен QR-код сервиса или приглашения SYN443.", onBack = { exits++ },
                            ) { Box(Modifier.fillMaxSize().testTag("test-camera")) }
                        }
                    }
                }
            }
        }
        for (wide in listOf(false, true)) {
            compose.runOnIdle { landscape.value = wide }
            val back = compose.onNodeWithTag("scanner-back").assertIsDisplayed()
            val backBounds = back.getUnclippedBoundsInRoot()
            val preview = compose.onNodeWithTag("test-camera").getUnclippedBoundsInRoot()
            assertTrue(preview.bottom - preview.top > 64.dp && preview.right - preview.left > 64.dp)
            if (wide) assertTrue(preview.left >= backBounds.right)
            else assertTrue(preview.top >= backBounds.bottom)
            back.performClick()
        }
        compose.runOnIdle { assertEquals(2, exits) }
    }

    @Test fun compactUpdatesExposeOnlyPermittedStepsAndRecoverAfterCancellation() {
        val channel = mutableStateOf<String?>(null)
        val version = mutableStateOf<Long?>(null)
        val approved = mutableStateOf(false)
        val busy = mutableStateOf(false)
        val blocked = mutableStateOf(false)
        val actions = mutableListOf<String>()
        compose.setContent {
            CompactViewport {
                UpdateScreen(
                    channel = channel.value, loadingChannel = false, version = version.value,
                    staged = approved.value, busy = busy.value, blocked = blocked.value, message = "",
                    onBack = { actions.add("back") }, onManifest = { actions.add("manifest") },
                    onApk = { actions.add("apk") }, onInstall = { actions.add("install") },
                )
            }
        }
        val manifest = compose.onNodeWithTag("update-manifest")
        val apk = compose.onNodeWithTag("update-apk")
        val install = compose.onNodeWithTag("update-install")
        manifest.assertDoesNotExist()
        compose.runOnIdle { channel.value = "test" }
        apk.assertDoesNotExist()
        install.assertDoesNotExist()
        manifest.performScrollTo().assertIsDisplayed().performClick()
        compose.runOnIdle { version.value = 42L }
        install.assertDoesNotExist()
        apk.performScrollTo().assertIsDisplayed().performClick()
        compose.runOnIdle { busy.value = true }
        apk.assertIsNotEnabled()
        manifest.assertIsNotEnabled()
        compose.runOnIdle {
            busy.value = false
            approved.value = true
        }
        install.performScrollTo().assertIsDisplayed().performClick()
        compose.runOnIdle { blocked.value = true }
        install.assertIsNotEnabled()
        apk.assertIsNotEnabled()
        manifest.assertIsNotEnabled()
        compose.runOnIdle {
            blocked.value = false
            version.value = null
            approved.value = false
        }
        install.assertDoesNotExist()
        apk.assertDoesNotExist()
        manifest.performScrollTo().assertIsEnabled().performClick()
        compose.onNodeWithTag("update-back").performScrollTo().assertIsDisplayed().performClick()
        compose.runOnIdle { assertEquals(listOf("manifest", "apk", "install", "manifest", "back"), actions) }
    }
}
