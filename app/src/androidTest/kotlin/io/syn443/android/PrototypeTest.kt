package io.syn443.android

import android.content.Context
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.graphics.Color as AndroidColor
import android.os.Build
import android.view.ContextThemeWrapper
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.graphics.toPixelMap
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

class PrototypeTest {
    @get:Rule val compose = createAndroidComposeRule<MainActivity>()

    private fun awaitHomeContents() {
        // A cold activity shows the disclosure before either asynchronous
        // reply. Both the account and VPN content can move its touch bounds.
        val account = hasTestTag("auth-setup") or hasTestTag("auth-start") or hasTestTag("auth-title")
        val vpn = hasTestTag("vpn-intent") and (hasText("VPN выключен") or hasText("VPN включён"))
        val home = compose.activity
        compose.waitUntil(8_000) {
            compose.runOnIdle { home.hasWindowFocus() } &&
                compose.onAllNodes(account).fetchSemanticsNodes().size == 1 &&
                compose.onAllNodes(vpn).fetchSemanticsNodes().size == 1
        }
        compose.onNodeWithTag("vpn-details").assertIsEnabled().assertHasClickAction()
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.StateDescription, "Свёрнуто"))
    }

    @Test fun resourceSnapshotIsExplicitAndVisible() {
        awaitHomeContents()
        compose.onNodeWithTag("resource-status").assertDoesNotExist()
        compose.onNodeWithTag("vpn-details").performScrollTo().performClick()
        compose.onNodeWithTag("vpn-details")
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.StateDescription, "Раскрыто"))
        val heading = compose.onNodeWithTag("routes-title")
        compose.waitUntil(8_000) { heading.isDisplayed() }
        heading.assertIsDisplayed()
        // The local profile loads above the resource action. Wait for the
        // actual picker or a current policy on an enrolled test installation.
        compose.waitUntil(8_000) {
            compose.onAllNodesWithTag("local-routes-receive").fetchSemanticsNodes().size == 1 ||
                compose.onAllNodesWithTag("policy-status").fetchSemanticsNodes().size == 1
        }
        compose.onNodeWithTag("resource-status").assertDoesNotExist()
        compose.onNodeWithTag("resource-sample").assertDoesNotExist()
        compose.onNodeWithTag("resource-refresh").assertIsEnabled().assertHasClickAction()
        compose.onNodeWithTag("resource-refresh").performScrollTo().assertIsDisplayed()
        compose.onNodeWithTag("resource-refresh").performScrollTo().performClick()
        try {
            compose.waitUntil(10_000) { compose.onAllNodesWithTag("resource-status").fetchSemanticsNodes().isNotEmpty() }
        } catch (failure: ComposeTimeoutException) {
            failure.addSuppressed(AssertionError(resourceTimeoutCheckpoint()))
            throw failure
        }
        compose.onNodeWithTag("resource-status").assertTextContains("без фонового сбора", substring = true)
        compose.onNodeWithTag("resource-refresh").assertIsEnabled()
        fun sample() = compose.onNodeWithTag("resource-sample").performScrollTo().assertIsDisplayed()
            .fetchSemanticsNode().config[SemanticsProperties.Text].single().text
        val measured = sample()
        assertTrue("Missing process readings", measured.contains("Контроллер:") && measured.contains("Движок:"))

        compose.onNodeWithTag("vpn-details").performScrollTo().performClick()
        compose.onNodeWithTag("resource-refresh").assertDoesNotExist()
        compose.onNodeWithTag("resource-status").assertDoesNotExist()
        compose.onNodeWithTag("resource-sample").assertDoesNotExist()
        compose.onNodeWithTag("vpn-details").performScrollTo().performClick()
        compose.onNodeWithTag("resource-refresh").assertIsEnabled()
        compose.onNodeWithTag("resource-status").assertTextContains("без фонового сбора", substring = true)
        assertTrue("Reopening diagnostics lost the measured snapshot", sample() == measured)
    }

    private fun resourceTimeoutCheckpoint(): String {
        val lifecycle = runCatching { compose.activityRule.scenario.state.name }.getOrDefault("UNKNOWN")
        val state = lifecycle.takeIf { it in setOf("DESTROYED", "INITIALIZED", "CREATED", "STARTED", "RESUMED") } ?: "UNKNOWN"
        val fields = runCatching {
            val roots = compose.onAllNodes(isRoot(), useUnmergedTree = true)
                .fetchSemanticsNodes(atLeastOneRootRequired = false)
            require(roots.size in 1..8)
            val pending = ArrayDeque<Pair<SemanticsNode, Int>>()
            roots.forEach { pending.addLast(it to 0) }
            val visited = mutableSetOf<Int>()
            var buttons = 0; var disabled = false; var results = 0; var rejected = false
            while (pending.isNotEmpty()) {
                val (node, depth) = pending.removeFirst()
                require(depth <= 32 && visited.size < 512 && visited.add(node.id))
                val config = node.config
                val tag = if (config.contains(SemanticsProperties.TestTag)) config[SemanticsProperties.TestTag] else ""
                if (tag == "resource-refresh") { buttons++; disabled = config.contains(SemanticsProperties.Disabled) }
                if (tag == "resource-status") results++
                if (config.contains(SemanticsProperties.Text)) {
                    rejected = rejected || config[SemanticsProperties.Text].any { it.text == "Не удалось получить показатели ресурсов" }
                }
                node.children.forEach { pending.addLast(it to depth + 1) }
                require(pending.size <= 512)
            }
            val button = when { buttons == 0 -> "absent"; buttons > 1 -> "multiple"; disabled -> "disabled"; else -> "enabled" }
            val result = when (results) { 0 -> "absent"; 1 -> "present"; else -> "multiple" }
            "button=$button result=$result error=${if (rejected) "present" else "absent"}"
        }.getOrDefault("button=unavailable result=unavailable error=unavailable")
        return "SYN443_RESOURCE_UI_V1 $fields lifecycle=$state"
    }

    @Test fun launchWindowUsesTheSameDarkSurfaceInBothSystemModes() {
        val app = compose.activity.applicationContext
        val activities = requireNotNull(app.packageManager
            .getPackageInfo(app.packageName, PackageManager.GET_ACTIVITIES).activities)
        assertTrue(activities.isNotEmpty())
        val attributes = mutableListOf(android.R.attr.windowBackground, android.R.attr.statusBarColor,
            android.R.attr.navigationBarColor)
        if (Build.VERSION.SDK_INT >= 31) attributes += android.R.attr.windowSplashScreenBackground
        for (mode in listOf(Configuration.UI_MODE_NIGHT_NO, Configuration.UI_MODE_NIGHT_YES)) {
            val config = Configuration(app.resources.configuration)
            config.uiMode = (config.uiMode and Configuration.UI_MODE_NIGHT_MASK.inv()) or mode
            val configured = app.createConfigurationContext(config)
            val expected = configured.getColor(R.color.syn443_surface)
            assertEquals(255, AndroidColor.alpha(expected))
            assertTrue(AndroidColor.luminance(expected) < 0.1f)
            for (activity in activities) {
                val window: Context = ContextThemeWrapper(configured, activity.themeResource)
                val colors = window.obtainStyledAttributes(attributes.toIntArray())
                try {
                    for (index in attributes.indices) assertEquals(activity.name, expected, colors.getColor(index, 0))
                } finally {
                    colors.recycle()
                }
                val icons = window.obtainStyledAttributes(intArrayOf(android.R.attr.windowLightStatusBar,
                    android.R.attr.windowLightNavigationBar, android.R.attr.forceDarkAllowed))
                try {
                    for (index in 0 until icons.length()) assertTrue(activity.name, !icons.getBoolean(index, true))
                } finally {
                    icons.recycle()
                }
            }
        }
    }

    @OptIn(ExperimentalTestApi::class)
    @Test fun darkThemeByDefault() {
        compose.onNodeWithTag("prototype").assertDoesNotExist()
        val screen = compose.onRoot().captureToImage()
        // Read the exact same background pixel without copying the whole screen
        // into a second multi-megabyte IntArray on low-memory Android images.
        val rendered = screen.toPixelMap(startX=1,startY=screen.height-2,width=1,height=1)[0,0]
        assertEquals("Rendered home surface differs from the launch window",
            compose.activity.getColor(R.color.syn443_surface), rendered.toArgb())
        val background = rendered.luminance()
        assertTrue("Default surface is not dark", background < 0.1f)
        val title = compose.onNodeWithText("SYN443").captureToImage().toPixelMap()
        var foreground = 0f
        for (y in 0 until title.height) for (x in 0 until title.width) {
            foreground = maxOf(foreground, title[x, y].luminance())
        }
        assertTrue("Title lacks readable contrast on dark surface", (foreground + 0.05f) / (background + 0.05f) >= 4.5f)
    }

    @Test fun selectionAndStaleNetworkResult() {
        val titleTop = compose.onNodeWithText("SYN443").fetchSemanticsNode().boundsInWindow.top
        val safeTop = compose.runOnIdle {
            checkNotNull(ViewCompat.getRootWindowInsets(compose.activity.window.decorView))
                .getInsets(WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout()).top
        }
        assertTrue("Title overlaps system bars/cutout", titleTop >= safeTop)
        compose.onNodeWithTag("developer-tools").performScrollTo().performClick()
        compose.onNodeWithTag("prototype").assertTextContains("тестовые данные", substring = true)
        compose.onNodeWithTag("state").assertTextEquals("Остановлено")
        compose.onNodeWithTag("start").performScrollTo().performClick()
        compose.onNodeWithTag("apply").performScrollTo().performClick()
        compose.onNodeWithTag("outcome").assertTextEquals("Выбран тестовый маршрут: stable")
        compose.onNodeWithTag("network").performScrollTo().performClick()
        compose.onNodeWithTag("apply").performScrollTo().performClick()
        compose.onNodeWithTag("outcome").assertTextEquals("Устаревший результат отклонён")
        compose.onNodeWithTag("start").performScrollTo().performClick()
        compose.onNodeWithTag("apply").performScrollTo().performClick()
        compose.onNodeWithTag("outcome").assertTextEquals("Выбран тестовый маршрут: stable")
    }

    @Test fun explicitStopRejectsLateCompletion() {
        awaitHomeContents()
        // The final layout above the toggle can still move it after scrolling.
        // Only reposition the viewport. The disclosure is activated exactly once.
        val tools = compose.onNodeWithTag("developer-tools")
        compose.waitUntil(8_000) {
            tools.performScrollTo()
            tools.isDisplayed()
        }
        tools.assertIsDisplayed().assertIsEnabled().assertHasClickAction()
        tools.performSemanticsAction(SemanticsActions.OnClick) { open -> assertTrue(open()) }
        tools.assert(SemanticsMatcher.expectValue(SemanticsProperties.StateDescription, "Раскрыто"))
        compose.onNodeWithTag("prototype").assertTextContains("тестовые данные", substring = true)
        compose.onNodeWithTag("state").assertTextEquals("Остановлено")
        compose.onNodeWithTag("outcome").assertTextEquals("Проверка ещё не запускалась")

        // These are the synthetic routing model's buttons, never the real VPN.
        // A missing job also yields rejection, so prove the pending job existed.
        val start = compose.onNodeWithTag("start")
        start.performScrollTo()
        start.assertIsDisplayed().assertIsEnabled().assertHasClickAction()
        start.performTouchInput { click() }
        compose.onNodeWithTag("state").assertTextEquals("Модель запущена")
        compose.onNodeWithTag("outcome").assertTextEquals("Результат ожидает применения")

        val stop = compose.onNodeWithTag("stop")
        stop.performScrollTo()
        stop.assertIsDisplayed().assertIsEnabled().assertHasClickAction()
        stop.performTouchInput { click() }
        compose.onNodeWithTag("state").assertTextEquals("Остановлено")
        compose.onNodeWithTag("outcome").assertTextEquals("Остановлено пользователем")

        val apply = compose.onNodeWithTag("apply")
        apply.performScrollTo()
        apply.assertIsDisplayed().assertIsEnabled().assertHasClickAction()
        apply.performTouchInput { click() }
        compose.onNodeWithTag("state").assertTextEquals("Остановлено")
        compose.onNodeWithTag("outcome").assertTextEquals("Устаревший результат отклонён")
    }

    @Test fun homeShowsVpnBeforeAccountAndKeepsToolsCollapsed() {
        // Check the initial ordering and perform a single physical tap after
        // both local snapshots have settled, as in the measurement scenario.
        awaitHomeContents()
        val action = compose.onNode(hasTestTag("vpn-connect") or hasTestTag("vpn-disconnect"))
        val top = action.assertIsDisplayed().fetchSemanticsNode().boundsInWindow.top
        val account = compose.onNodeWithTag("manual-enrollment").fetchSemanticsNode().boundsInWindow.top
        assertTrue("Account action is above the VPN action", top < account)
        compose.onNodeWithTag("routes-title").assertDoesNotExist()
        compose.onNodeWithTag("prototype").assertDoesNotExist()
        compose.onNodeWithTag("vpn-details").performScrollTo().performClick()
        compose.onNodeWithTag("vpn-details")
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.StateDescription, "Раскрыто"))
        val heading = compose.onNodeWithTag("routes-title")
        compose.waitUntil(8_000) { heading.isDisplayed() }
        heading.assertIsDisplayed()
        compose.onNodeWithTag("vpn-details").performScrollTo().performClick()
        heading.assertDoesNotExist()
        compose.activityRule.scenario.recreate()
        awaitHomeContents()
        heading.assertDoesNotExist()
    }
}

