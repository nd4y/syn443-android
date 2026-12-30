package io.syn443.android

import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.LifecycleRegistry
import io.syn443.android.vpn.AdminServiceEntry
import io.syn443.android.vpn.LoginControls
import kotlinx.coroutines.CompletableDeferred
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/** Intercept the in-app intent. No account provider, browser or device login is needed. */
class ServiceAdminEntryTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()

    private class Host(base: Context) : ContextWrapper(base), LifecycleOwner {
        override val lifecycle = LifecycleRegistry(this)
        val launches = mutableListOf<Intent>()
        override fun startActivity(intent: Intent) { launches.add(Intent(intent)) }
        override fun startActivity(intent: Intent, options: Bundle?) { startActivity(intent) }
    }

    private class Reply(snapshot: JSONObject) {
        val json = snapshot.toString()
        val reads = AtomicInteger()
    }

    private val first = "a".repeat(32)
    private val second = "b".repeat(32)
    private val reply = AtomicReference<Reply>()
    private val held = AtomicReference<CompletableDeferred<Unit>?>()
    private val deviceLogins = AtomicInteger()
    private lateinit var host: Host
    private var mounted = 0
    private var disposed = 0

    private fun snapshot(selection: Any? = first, generation: Long = 7L) =
        JSONObject().put("phase", "SIGNED_OUT").put("generation", generation)
            .put("configured", true).put("profileReady", true).put("profilePanel", true)
            .put("busy", false).put("serviceAdminSelection", selection)

    private fun install(initial: JSONObject, vpnStopped: Boolean) {
        reply.set(Reply(initial))
        compose.activityRule.scenario.onActivity {
            host = Host(it)
            host.lifecycle.currentState = Lifecycle.State.RESUMED
        }
        compose.setContent {
            CompositionLocalProvider(LocalContext provides host, LocalDensity provides Density(LocalDensity.current.density, 2f)) {
                Syn443Theme {
                    Column(Modifier.size(280.dp, 360.dp).verticalScroll(rememberScrollState())) {
                        LoginControls(vpnStopped = vpnStopped, connection = {
                            DisposableEffect(Unit) {
                                mounted++
                                onDispose { disposed++ }
                            }
                        }, startLogin = { deviceLogins.incrementAndGet(); false }) {
                            held.get()?.await()
                            val current = reply.get()
                            current.reads.incrementAndGet()
                            Bundle().apply { putString("json", current.json) }
                        }
                    }
                }
            }
        }
        compose.waitUntil(10_000) {
            compose.onAllNodes(hasTestTag("auth-service-panel") and isEnabled()).fetchSemanticsNodes().size == 1
        }
    }

    private fun publish(snapshot: JSONObject) {
        val next = Reply(snapshot)
        reply.set(next)
        // A second read proves the first reply crossed back from IO, even when
        // only an opaque selection changed and all the displayed text is identical.
        for (n in 1..2) {
            compose.mainClock.advanceTimeBy(1_100L)
            compose.waitUntil(10_000) { next.reads.get() >= n }
        }
        compose.waitForIdle()
    }

    private fun assertLaunch(generation: Long, selection: String) {
        compose.runOnIdle {
            assertEquals(1, host.launches.size)
            val intent = host.launches.single()
            assertNull(intent.data)
            val entry = checkNotNull(AdminServiceEntry.fromIntent(intent))
            assertEquals(generation, entry.generation)
            assertTrue(entry.selection == selection)
            assertEquals(0, deviceLogins.get())
            assertEquals(1, mounted)
            assertEquals(0, disposed)
        }
    }

    @Test fun selectedServiceOpensOnlyItsNativeAdminWithoutStoppingVpn() {
        install(snapshot(null), vpnStopped = false)
        val native = compose.onNodeWithTag("auth-service-admin")
        val portal = compose.onNodeWithTag("auth-service-panel")
        native.assertDoesNotExist()
        for (bad in listOf(snapshot(first.uppercase()), snapshot(first.dropLast(1)), snapshot(123),
            snapshot().put("profileReady", false), snapshot().put("profilePanel", false))) {
            publish(bad)
            native.assertDoesNotExist()
        }
        publish(snapshot().put("busy", true))
        native.assertIsNotEnabled()
        portal.assertIsNotEnabled()
        publish(snapshot())
        compose.onNodeWithTag("auth-start").assertIsNotEnabled()
        compose.onNodeWithTag("auth-admin-panel").assertDoesNotExist()
        portal.assertIsEnabled().assertTextEquals("Панель администратора")
        compose.onAllNodes(hasText(first, substring = true) or hasContentDescription(first, substring = true),
            useUnmergedTree = true).assertCountEquals(0)
        compose.runOnIdle { assertTrue(host.launches.isEmpty()) }
        native.performScrollTo().assertIsDisplayed().assertIsEnabled()
            .assertTextEquals("Войти как администратор в приложении")
            .performSemanticsAction(SemanticsActions.OnClick) { click -> click(); click() }
        native.assertIsNotEnabled()
        portal.assertIsNotEnabled()
        assertLaunch(7, first)
    }

    @Test fun changedSelectionOrVisitRejectsLateNativeAdminActions() {
        install(snapshot(), vpnStopped = true)
        val native = compose.onNodeWithTag("auth-service-admin")
        compose.onNodeWithTag("auth-start").assertIsEnabled()
        for (changed in listOf(snapshot(second), snapshot(second, 8))) {
            // Press on A, replace the target under the pointer, release on B.
            native.performScrollTo().assertIsDisplayed().performTouchInput { down(center) }
            publish(changed)
            compose.onRoot().performTouchInput { up() }
            native.assertIsEnabled()
            compose.runOnIdle { assertTrue(host.launches.isEmpty()) }
        }
        val wait = CompletableDeferred<Unit>()
        held.set(wait)
        try {
            native.performSemanticsAction(SemanticsActions.OnClick) { click ->
                // The old action is still attached. Both events precede the next frame.
                host.lifecycle.currentState = Lifecycle.State.STARTED
                host.lifecycle.currentState = Lifecycle.State.RESUMED
                click()
            }
            native.assertDoesNotExist()
            compose.runOnIdle { assertTrue(host.launches.isEmpty()) }
        } finally {
            held.set(null)
            wait.complete(Unit)
        }
        publish(snapshot(second, 8))
        compose.runOnIdle { assertTrue(host.launches.isEmpty()) }
        native.performScrollTo().assertIsDisplayed().assertIsEnabled().performClick()
        compose.onNodeWithTag("auth-start").assertIsNotEnabled()
        assertLaunch(8, second)
    }
}
