package io.syn443.android

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.os.Bundle
import android.provider.Browser
import androidx.browser.customtabs.CustomTabsIntent
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.test.core.app.ApplicationProvider
import io.syn443.android.vpn.AdminPanelBrowser
import io.syn443.android.vpn.AdminPanelEntry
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

    @Test fun authorizedHomeActionOpensExactCustomTabAndSeparateLoginKeepsNativeRoute() {
        val attempts=CopyOnWriteArrayList<Intent>();val context=browser(attempts)
        val lookups=AtomicInteger();val native=AtomicInteger();val failures=AtomicInteger()
        compose.setContent {MaterialTheme(colorScheme=darkColorScheme()) {Column {
            AdminPanelEntry(true,true,false,7,true,
                requestPanel={generation->assertEquals(7L,generation);lookups.incrementAndGet();target},
                openPanel={AdminPanelBrowser.open(context,it,0xff20242a.toInt(),0xff101419.toInt())},
                onSeparateLogin={native.incrementAndGet()},onFailure={failures.incrementAndGet()})
        }}}
        compose.onNodeWithTag("auth-admin-panel").assertIsDisplayed().performClick()
        compose.waitUntil(5000) {attempts.size==1}
        val intent=attempts.single()
        assertEquals(Intent.ACTION_VIEW,intent.action);assertEquals(target,intent.dataString)
        assertTrue(intent.hasExtra(CustomTabsIntent.EXTRA_SESSION));assertFalse(intent.hasExtra(Browser.EXTRA_HEADERS))
        assertNull(intent.data?.query);assertNull(intent.data?.userInfo)
        assertEquals(1,lookups.get());assertEquals(0,native.get());assertEquals(0,failures.get())
        compose.onNodeWithTag("auth-additional-options").performClick()
        compose.onNodeWithTag("auth-separate-admin-login").performClick()
        compose.runOnIdle {assertEquals(1,native.get());assertEquals(1,lookups.get());assertEquals(1,attempts.size)}
    }

    @Test fun ordinaryAccountAndLostGrantGenerationForegroundOrCompositionNeverLaunchLatePanel() {
        val granted=mutableStateOf(false);val foreground=mutableStateOf(true)
        val generation=mutableStateOf(7L);val mounted=mutableStateOf(true)
        val visit=mutableStateOf(0L);val liveVisit=AtomicInteger()
        var reply=CompletableDeferred<String?>()
        val entered=AtomicInteger();val exited=AtomicInteger();val launched=AtomicInteger()
        val failures=AtomicInteger()
        compose.setContent {MaterialTheme(colorScheme=darkColorScheme()) {Column {
            val displayedVisit=visit.value
            if(mounted.value)AdminPanelEntry(true,granted.value,false,generation.value,foreground.value,
                requestPanel={entered.incrementAndGet();try {reply.await()}finally {exited.incrementAndGet()}},
                openPanel={launched.incrementAndGet()},onSeparateLogin={},onFailure={failures.incrementAndGet()},
                visit=displayedVisit,liveVisit={liveVisit.get().toLong()==displayedVisit})
        }}}
        compose.onNodeWithTag("auth-admin-panel").assertDoesNotExist()
        compose.runOnIdle {assertEquals(0,entered.get())}
        val changes=listOf("grant","generation","foreground","composition","visit","beforeFrame")
        for((index,change) in changes.withIndex()) {
            compose.runOnIdle {reply=CompletableDeferred();granted.value=true;foreground.value=true;mounted.value=true}
            compose.onNodeWithTag("auth-admin-panel").performClick()
            compose.waitUntil(5000) {entered.get()==index+1}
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
            compose.runOnIdle {reply.complete(target);assertEquals(0,launched.get())}
        }
        // A stale click cannot replay the request, even with no new frame yet.
        compose.onNodeWithTag("auth-admin-panel").performClick()
        compose.waitForIdle()
        compose.runOnIdle {
            assertEquals(changes.size,entered.get());assertEquals(0,launched.get());assertEquals(0,failures.get())
            visit.value=liveVisit.get().toLong()
            reply=CompletableDeferred<String?>().also {it.complete(target)}
        }
        compose.onNodeWithTag("auth-admin-panel").assertIsEnabled().performClick()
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
        val attempts=CopyOnWriteArrayList<Intent>();val context=browser(attempts,missing=true)
        compose.setContent {MaterialTheme(colorScheme=darkColorScheme()) {Column {
            AdminPanelEntry(true,true,busy.value,7,true,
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
        }}}
        compose.onNodeWithTag("auth-admin-panel").assertIsNotEnabled()
        compose.runOnIdle {assertEquals(0,calls.get());busy.value=false}
        compose.onNodeWithTag("auth-admin-panel").performClick()
        compose.waitUntil(5000) {calls.get()==1}
        compose.onNodeWithTag("auth-admin-panel").assertIsNotEnabled().performClick()
        compose.runOnIdle {assertEquals(1,calls.get());reply.complete(null)}
        compose.waitUntil(5000) {failures.get()==1}
        compose.runOnIdle {assertEquals(0,attempts.size);reply=CompletableDeferred<String?>().also {it.complete(target)}}
        compose.onNodeWithTag("auth-admin-panel").assertIsEnabled().performClick()
        compose.waitUntil(5000) {failures.get()==2}
        compose.runOnIdle {assertEquals(2,calls.get());assertEquals(1,attempts.size);assertEquals(0,native.get())}
        // A different explicit navigation choice withdraws the pending browser
        // continuation even before the native Activity produces lifecycle Pause.
        compose.runOnIdle {reply=CompletableDeferred()}
        compose.onNodeWithTag("auth-admin-panel").performClick()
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
            compose.waitUntil(5000) {calls.get()==4}
            compose.runOnIdle {busy.value=true}
            compose.waitUntil(5000) {cleanupEntered.isCompleted}
            compose.runOnIdle {busy.value=false;reply=CompletableDeferred()}
            compose.onNodeWithTag("auth-admin-panel").assertIsEnabled().performClick()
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
}
