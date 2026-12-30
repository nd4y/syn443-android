package io.syn443.android

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.os.Bundle
import android.provider.Browser
import androidx.browser.customtabs.CustomTabsIntent
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import androidx.test.core.app.ApplicationProvider
import io.syn443.android.vpn.AdminPanelBrowser
import io.syn443.android.vpn.AdminPanelChoice
import io.syn443.android.vpn.AdminPanelChoiceContent
import io.syn443.android.vpn.rememberAdminPanelEntry
import io.syn443.identity.Identity
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.withContext
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger

/** Actual button-to-Custom-Tab intent, without launching a browser or granting
 * a browser session. Controller authorization has its separate existing tests. */
class AdminPanelEntryTest {
    @get:Rule val compose=createComposeRule()
    private val target=AdminPanelBrowser.target("https://control.example.invalid",
        Identity.hash("synthetic-mobile-admin-entry".toByteArray()))

    private fun browser(attempts:MutableList<Intent>,missing:Boolean=false):Context =
        object:ContextWrapper(ApplicationProvider.getApplicationContext<Context>()) {
            override fun startActivity(intent:Intent) {
                attempts+=Intent(intent)
                if(missing)throw ActivityNotFoundException("synthetic_browser_unavailable")
            }
            override fun startActivity(intent:Intent,options:Bundle?) {startActivity(intent)}
        }

    private fun dialogAction(action: String) =
        compose.onNode(hasTestTag("auth-admin-$action") and hasAnyAncestor(isDialog()))
            .performScrollTo().assertIsDisplayed().assertIsEnabled().assertHasClickAction()

    // Admission races below are about one destination action, independent of window animations.
    private fun chooseWeb() {
        dialogAction("web").performSemanticsAction(SemanticsActions.OnClick) { assertTrue(it()) }
    }

    @Test fun authorizedHomeActionOpensExactCustomTabAndSeparateLoginKeepsNativeRoute() {
        val attempts=CopyOnWriteArrayList<Intent>();val context=browser(attempts)
        val lookups=AtomicInteger();val native=AtomicInteger();val failures=AtomicInteger()
        compose.setContent {MaterialTheme(colorScheme=darkColorScheme()) {Column {
            val admin=rememberAdminPanelEntry(true,true,false,7,true,
                requestPanel={generation->assertEquals(7L,generation);lookups.incrementAndGet();target},
                openPanel={AdminPanelBrowser.open(context,it,0xff20242a.toInt(),0xff101419.toInt())},
                onSeparateLogin={native.incrementAndGet()},onFailure={failures.incrementAndGet()})
            admin.AccountLinks()
            HomeNavigation(admin.shortcut) { error("unexpected destination") }
        }}}
        compose.onNodeWithTag("auth-admin-panel").assertIsDisplayed().performClick()
        compose.onNode(isDialog()).assertExists()
        compose.onNodeWithTag("auth-admin-panel").assertIsNotEnabled()
        compose.onNodeWithTag("menu-admin-panel").assertIsNotEnabled()
        compose.runOnIdle { assertEquals(0,lookups.get());assertEquals(0,native.get());assertTrue(attempts.isEmpty()) }
        dialogAction("web").assertTextEquals("Полная веб-панель").performClick()
        compose.waitUntil(5000) {attempts.size==1}
        compose.onNode(isDialog()).assertDoesNotExist()
        val intent=attempts.single()
        assertEquals(Intent.ACTION_VIEW,intent.action);assertEquals(target,intent.dataString)
        assertTrue(intent.hasExtra(CustomTabsIntent.EXTRA_SESSION));assertFalse(intent.hasExtra(Browser.EXTRA_HEADERS))
        assertNull(intent.data?.query);assertNull(intent.data?.userInfo)
        assertEquals(1,lookups.get());assertEquals(0,native.get());assertEquals(0,failures.get())
        compose.onNodeWithTag("auth-additional-options").performClick()
        compose.onNodeWithTag("auth-separate-admin-login").performClick()
        compose.runOnIdle {assertEquals(1,native.get());assertEquals(1,lookups.get());assertEquals(1,attempts.size)}
        compose.onNodeWithTag("menu-admin-panel").assertTextEquals("Администрирование").assertIsEnabled().performClick()
        compose.runOnIdle { assertEquals(1,lookups.get());assertEquals(1,native.get());assertEquals(1,attempts.size) }
        dialogAction("web").performClick()
        compose.waitUntil(5000) { attempts.size==2 }
        compose.runOnIdle {
            assertEquals(2,lookups.get());assertEquals(0,failures.get())
            val menu=attempts.last()
            assertEquals(intent.action,menu.action);assertEquals(intent.dataString,menu.dataString)
            assertTrue(menu.hasExtra(CustomTabsIntent.EXTRA_SESSION));assertFalse(menu.hasExtra(Browser.EXTRA_HEADERS))
        }
        compose.onNodeWithTag("auth-admin-panel").assertIsEnabled().performClick()
        dialogAction("native").assertTextEquals("Управление в приложении").performClick()
        compose.onNode(isDialog()).assertDoesNotExist()
        compose.runOnIdle {
            assertEquals(2,native.get());assertEquals(2,lookups.get())
            assertEquals(2,attempts.size);assertEquals(0,failures.get())
        }
    }

    @Test fun ordinaryAccountAndLostGrantGenerationForegroundOrCompositionNeverLaunchLatePanel() {
        val granted=mutableStateOf(false);val foreground=mutableStateOf(true)
        val generation=mutableStateOf(7L);val mounted=mutableStateOf(true)
        val visit=mutableStateOf(0L);val liveVisit=AtomicInteger()
        var reply=CompletableDeferred<String?>()
        val entered=AtomicInteger();val exited=AtomicInteger();val launched=AtomicInteger()
        val failures=AtomicInteger()
        var lastMenu: (() -> Unit)? = null
        compose.setContent {MaterialTheme(colorScheme=darkColorScheme()) {Column {
            val displayedVisit=visit.value
            if(mounted.value) {
                val admin=rememberAdminPanelEntry(true,granted.value,false,generation.value,foreground.value,
                    requestPanel={entered.incrementAndGet();try {reply.await()}finally {exited.incrementAndGet()}},
                    openPanel={launched.incrementAndGet()},onSeparateLogin={},onFailure={failures.incrementAndGet()},
                    visit=displayedVisit,liveVisit={liveVisit.get().toLong()==displayedVisit})
                SideEffect { lastMenu=admin.shortcut?.open }
                admin.AccountLinks()
                HomeNavigation(admin.shortcut) { error("unexpected destination") }
            }
        }}}
        compose.onNodeWithTag("auth-admin-panel").assertDoesNotExist()
        val menu=compose.onNodeWithTag("menu-admin-panel")
        menu.assertDoesNotExist()
        compose.runOnIdle {assertEquals(0,entered.get())}
        var stale: (() -> Unit)? = null
        val changes=listOf("grant","generation","foreground","composition","visit","beforeFrame")
        for((index,change) in changes.withIndex()) {
            compose.runOnIdle {reply=CompletableDeferred();granted.value=true;foreground.value=true;mounted.value=true}
            menu.assertIsEnabled()
            compose.runOnIdle {
                stale?.invoke()
                stale=checkNotNull(lastMenu)
            }
            compose.waitForIdle()
            compose.runOnIdle {assertEquals(index,entered.get())}
            compose.onNode(isDialog()).assertDoesNotExist()
            if (index%2==0) menu.performClick() else compose.onNodeWithTag("auth-admin-panel").performClick()
            chooseWeb()
            compose.waitUntil(5000) {entered.get()==index+1}
            menu.assertIsNotEnabled()
            compose.onNodeWithTag("auth-admin-panel").assertIsNotEnabled()
            compose.runOnIdle {
                when(change) {
                    "grant"->granted.value=false
                    "generation"->generation.value++
                    "foreground"->foreground.value=false
                    "composition"->mounted.value=false
                    "visit"->{
                        // Pause and resume coalesce into one frame with the same generation.
                        foreground.value=false
                        visit.value=liveVisit.incrementAndGet().toLong()
                        foreground.value=true
                    }
                    "beforeFrame"->{
                        // Lifecycle already advanced, but Compose still sees the previous visit.
                        liveVisit.incrementAndGet()
                        reply.complete(target)
                    }
                    else->error("unknown transition")
                }
                Unit
            }
            compose.waitUntil(5000) {exited.get()==index+1}
            if(change in setOf("grant","foreground","composition"))menu.assertDoesNotExist()
            compose.runOnIdle {reply.complete(target);assertEquals(0,launched.get())}
        }
        // A stale click cannot replay the request, even with no new frame yet.
        compose.onNodeWithTag("auth-admin-panel").performClick()
        compose.onNode(isDialog()).assertDoesNotExist()
        compose.runOnIdle {
            assertEquals(changes.size,entered.get());assertEquals(0,launched.get());assertEquals(0,failures.get())
            visit.value=liveVisit.get().toLong()
            reply=CompletableDeferred<String?>().also {it.complete(target)}
        }
        compose.onNodeWithTag("auth-admin-panel").assertIsEnabled().performClick()
        chooseWeb()
        compose.waitUntil(5000) {launched.get()==1}
        compose.runOnIdle {
            assertEquals(changes.size+1,entered.get());assertEquals(1,launched.get());assertEquals(0,failures.get())
        }
    }

    @Test fun busyDuplicateDeniedAndUnavailableBrowserNeverRetryOrFallback() {
        val busy=mutableStateOf(true);var reply=CompletableDeferred<String?>()
        val calls=AtomicInteger();val failures=AtomicInteger();val native=AtomicInteger()
        val cleanupEntered=CompletableDeferred<Unit>();val releaseCleanup=CompletableDeferred<Unit>()
        val oldFinished=AtomicInteger()
        var menuClick: (() -> Unit)? = null
        val attempts=CopyOnWriteArrayList<Intent>();val context=browser(attempts,missing=true)
        compose.setContent {MaterialTheme(colorScheme=darkColorScheme()) {Column {
            val admin=rememberAdminPanelEntry(true,true,busy.value,7,true,
                requestPanel={
                    val call=calls.incrementAndGet()
                    if(call==4)currentCoroutineContext()[Job]!!.invokeOnCompletion {oldFinished.incrementAndGet()}
                    try {reply.await()}finally {
                        if(call==4)withContext(NonCancellable) {
                            cleanupEntered.complete(Unit)
                            releaseCleanup.await()
                        }
                    }
                },
                openPanel={AdminPanelBrowser.open(context,it,0xff20242a.toInt(),0xff101419.toInt())},
                onSeparateLogin={native.incrementAndGet()},onFailure={failures.incrementAndGet()})
            SideEffect { menuClick=admin.shortcut?.open }
            admin.AccountLinks()
            HomeNavigation(admin.shortcut) { error("unexpected destination") }
        }}}
        compose.onNodeWithTag("auth-admin-panel").assertIsNotEnabled()
        val menu=compose.onNodeWithTag("menu-admin-panel")
        menu.assertIsNotEnabled().performClick()
        compose.runOnIdle {assertEquals(0,calls.get());busy.value=false}
        compose.onNodeWithTag("auth-admin-panel").assertIsEnabled()
            .performSemanticsAction(SemanticsActions.OnClick) { click ->
                // Two entry points before a disabled frame is drawn.
                val other = checkNotNull(menuClick)
                click()
                other()
            }
        compose.onAllNodes(isDialog()).assertCountEquals(1)
        compose.runOnIdle { assertEquals(0,calls.get());assertEquals(0,native.get()) }
        dialogAction("web").performSemanticsAction(SemanticsActions.OnClick) { click -> click(); click() }
        compose.waitUntil(5000) {calls.get()==1}
        compose.onNodeWithTag("auth-admin-panel").assertIsNotEnabled().performClick()
        menu.assertIsNotEnabled().performClick()
        compose.runOnIdle {assertEquals(1,calls.get());reply.complete(null)}
        compose.waitUntil(5000) {failures.get()==1}
        compose.runOnIdle {assertEquals(0,attempts.size);reply=CompletableDeferred<String?>().also {it.complete(target)}}
        compose.onNodeWithTag("auth-admin-panel").assertIsEnabled().performClick()
        chooseWeb()
        compose.waitUntil(5000) {failures.get()==2}
        compose.runOnIdle {assertEquals(2,calls.get());assertEquals(1,attempts.size);assertEquals(0,native.get())}
        // A different explicit navigation choice withdraws the pending browser
        // continuation even before the native Activity produces lifecycle Pause.
        compose.runOnIdle {reply=CompletableDeferred()}
        compose.onNodeWithTag("auth-admin-panel").performClick()
        chooseWeb()
        compose.waitUntil(5000) {calls.get()==3}
        compose.onNodeWithTag("auth-additional-options").performClick()
        compose.onNodeWithTag("auth-separate-admin-login").performClick()
        compose.runOnIdle {assertEquals(1,native.get());reply.complete(target)}
        compose.waitForIdle()
        compose.runOnIdle {assertEquals(3,calls.get());assertEquals(1,attempts.size);assertEquals(2,failures.get())}
        // Old cancellation cleanup is held while a new explicit request starts
        // in the same authorization generation. Its completion cannot clear B.
        try {
            compose.runOnIdle {reply=CompletableDeferred()}
            compose.onNodeWithTag("auth-admin-panel").assertIsEnabled().performClick()
            chooseWeb()
            compose.waitUntil(5000) {calls.get()==4}
            compose.runOnIdle {busy.value=true}
            compose.waitUntil(5000) {cleanupEntered.isCompleted}
            compose.runOnIdle {busy.value=false;reply=CompletableDeferred()}
            compose.onNodeWithTag("auth-admin-panel").assertIsEnabled().performClick()
            chooseWeb()
            compose.waitUntil(5000) {calls.get()==5}
            compose.runOnIdle {releaseCleanup.complete(Unit)}
            compose.waitUntil(5000) {oldFinished.get()==1}
            compose.onNodeWithTag("auth-admin-panel").assertIsNotEnabled()
            compose.runOnIdle {assertEquals(5,calls.get());assertEquals(1,attempts.size);reply.complete(target)}
            compose.waitUntil(5000) {failures.get()==3}
            compose.runOnIdle {assertEquals(2,attempts.size);assertEquals(1,native.get());assertEquals(5,calls.get())}
        } finally {
            releaseCleanup.complete(Unit)
            reply.cancel()
        }
    }

    @Test fun compactPanelChoiceRequiresOneExplicitDestinationAndSupportsCancel() {
        val calls = mutableListOf<String>()
        var displayed: AdminPanelChoice? = null
        compose.setContent {
            val density = LocalDensity.current
            CompositionLocalProvider(LocalDensity provides Density(density.density, fontScale = 2f)) {
                MaterialTheme(colorScheme = darkColorScheme()) {
                    val admin = rememberAdminPanelEntry(true, true, false, 7L, true,
                        requestPanel = { calls.add("lookup"); target },
                        openPanel = { assertEquals(target, it); calls.add("web") },
                        onSeparateLogin = { calls.add("native") }, onFailure = { calls.add("failed") })
                    val choice = admin.choice
                    SideEffect { displayed = choice }
                    // Dialog has a separate window. Constrain its actual content here as well as the menu.
                    Surface(Modifier.size(280.dp, 360.dp)) {
                        if (choice == null) Column(Modifier.verticalScroll(rememberScrollState())) {
                            HomeNavigation(admin.shortcut) { error("unexpected destination") }
                        } else AdminPanelChoiceContent(choice)
                    }
                }
            }
        }
        fun openMenu(): AdminPanelChoice {
            compose.onNodeWithTag("menu-admin-panel").performScrollTo().assertIsDisplayed()
                .assertIsEnabled().performClick()
            return compose.runOnIdle { checkNotNull(displayed) }
        }
        fun button(action: String) = compose.onNodeWithTag("auth-admin-$action").performScrollTo()
            .assertIsDisplayed().assertIsEnabled().assertHasClickAction()

        val cancelled = openMenu()
        for ((action, label) in listOf("native" to "Управление в приложении",
                "web" to "Полная веб-панель", "cancel" to "Отмена")) {
            val bounds = button(action).assertTextEquals(label).getUnclippedBoundsInRoot()
            assertTrue(bounds.bottom - bounds.top >= 48.dp && bounds.right - bounds.left >= 48.dp)
            val text = compose.onNodeWithText(label, useUnmergedTree = true).assertIsDisplayed()
            val box = text.getUnclippedBoundsInRoot()
            assertTrue(box.left >= bounds.left && box.right <= bounds.right)
            assertTrue(box.top >= bounds.top && box.bottom <= bounds.bottom)
            val layouts = mutableListOf<TextLayoutResult>()
            text.performSemanticsAction(SemanticsActions.GetTextLayoutResult) { it(layouts) }
            val layout = layouts.single()
            assertEquals(2f, layout.layoutInput.density.fontScale, .001f)
            assertFalse(layout.didOverflowHeight)
            assertFalse(layout.multiParagraph.didExceedMaxLines)
            assertTrue(layout.lineCount > 0)
            assertEquals(label.length, layout.getLineEnd(layout.lineCount - 1))
            // As in LargeTextViewportTest, semantics can reconstruct the paragraph
            // at the parent's maximum width. Check every rendered line without slack.
            for (line in 0 until layout.lineCount) {
                assertFalse(layout.isLineEllipsized(line))
                val width = layout.getLineRight(line) - layout.getLineLeft(line)
                assertTrue(width in 0f..layout.size.width.toFloat())
                val top = layout.getLineTop(line)
                val bottom = layout.getLineBottom(line)
                assertTrue(top >= 0f && top <= bottom && bottom <= layout.size.height.toFloat())
            }
        }
        button("cancel").performClick()
        compose.runOnIdle { assertNull(displayed); assertTrue(calls.isEmpty()) }

        val current = openMenu()
        compose.runOnIdle { cancelled.native(); cancelled.web(); cancelled.cancel() }
        compose.runOnIdle { assertSame(current, displayed); assertTrue(calls.isEmpty()) }
        button("native").performSemanticsAction(SemanticsActions.OnClick) { click ->
            assertTrue(click())
            current.native()
            current.web()
        }
        compose.runOnIdle { assertNull(displayed); assertEquals(listOf("native"), calls) }
        val browser = openMenu()
        button("web").performSemanticsAction(SemanticsActions.OnClick) { click ->
            assertTrue(click())
            browser.web()
            browser.native()
            browser.cancel()
        }
        compose.runOnIdle { assertNull(displayed); assertEquals(listOf("native", "lookup", "web"), calls) }
    }

    @Test fun panelChoiceCannotOutliveAccessSessionVisitOrComposition() {
        val granted = mutableStateOf(true)
        val provisioned = mutableStateOf(true)
        val busy = mutableStateOf(false)
        val foreground = mutableStateOf(true)
        val generation = mutableStateOf(7L)
        val visit = mutableStateOf(0L)
        val mounted = mutableStateOf(true)
        val live = AtomicInteger()
        val calls = mutableListOf<String>()
        var displayed: AdminPanelChoice? = null
        compose.setContent {
            MaterialTheme {
                if (mounted.value) Column {
                    val frameVisit = visit.value
                    val admin = rememberAdminPanelEntry(provisioned.value, granted.value, busy.value,
                        generation.value, foreground.value, requestPanel = { calls.add("lookup"); target },
                        openPanel = { calls.add("web") }, onSeparateLogin = { calls.add("native") },
                        onFailure = { calls.add("failed") }, visit = frameVisit,
                        liveVisit = { live.get().toLong() == frameVisit })
                    SideEffect { displayed = admin.choice }
                    admin.AccountLinks()
                }
            }
        }
        fun open(): AdminPanelChoice {
            compose.onNodeWithTag("auth-admin-panel").assertIsEnabled()
                .performSemanticsAction(SemanticsActions.OnClick) { assertTrue(it()) }
            compose.onNode(isDialog()).assertExists()
            return compose.runOnIdle { checkNotNull(displayed) }
        }

        var choice = open()
        for (change in listOf("grant", "generation", "foreground", "busy", "provisioned", "visit", "composition")) {
            val old = choice
            compose.runOnIdle {
                when (change) {
                    "grant" -> granted.value = false
                    "generation" -> generation.value++
                    "foreground" -> foreground.value = false
                    "busy" -> busy.value = true
                    "provisioned" -> provisioned.value = false
                    "visit" -> visit.value = live.incrementAndGet().toLong()
                    "composition" -> mounted.value = false
                    else -> error("unknown transition")
                }
                Unit
            }
            compose.onNode(isDialog()).assertDoesNotExist()
            compose.runOnIdle {
                granted.value = true
                foreground.value = true
                busy.value = false
                provisioned.value = true
                mounted.value = true
            }
            compose.onNode(isDialog()).assertDoesNotExist()
            choice = open()
            // Retain application actions only. The previous window and its semantics are detached.
            compose.runOnIdle { old.native(); old.web(); old.cancel() }
            compose.onNode(isDialog()).assertExists()
            compose.runOnIdle { assertSame(change, choice, displayed); assertTrue(change, calls.isEmpty()) }
        }
        // The lifecycle has advanced before Compose can observe the new visit.
        compose.runOnIdle { live.incrementAndGet(); choice.web(); choice.native() }
        compose.onNode(isDialog()).assertDoesNotExist()
        compose.runOnIdle { assertTrue(calls.isEmpty()) }
    }
}
