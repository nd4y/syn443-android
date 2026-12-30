package io.syn443.android

import android.app.Activity
import android.app.Instrumentation
import android.content.ClipData
import android.content.ContentProvider
import android.content.ContentResolver
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.content.pm.ProviderInfo
import android.database.Cursor
import android.net.Uri
import android.os.Bundle
import android.view.ViewGroup
import androidx.compose.ui.platform.ComposeView
import androidx.core.net.toUri
import androidx.core.view.doOnLayout
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.admin.AdminActivity
import io.syn443.android.admin.AdminUiFailure
import io.syn443.android.admin.AdminUiPhase
import io.syn443.android.admin.AdminUiStatus
import io.syn443.android.admin.ResolverAdminUiBridge
import io.syn443.android.vpn.AdminServiceEntry
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** Only the in-process provider below receives calls. No account, browser or device login is opened. */
class AdminServiceBridgeTest {
    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val selected = AdminServiceEntry(7L, "a".repeat(32))

    private fun resolver(answer: (String, String?, Bundle?) -> Bundle): ContentResolver {
        val provider = object : ContentProvider() {
            override fun onCreate() = true
            override fun query(uri: Uri, projection: Array<out String>?, selection: String?,
                selectionArgs: Array<out String>?, sortOrder: String?): Cursor? = error("unused")
            override fun insert(uri: Uri, values: ContentValues?): Uri? = error("unused")
            override fun getType(uri: Uri): String? = error("unused")
            override fun update(uri: Uri, values: ContentValues?, selection: String?,
                selectionArgs: Array<out String>?): Int = error("unused")
            override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int = error("unused")
            override fun call(method: String, arg: String?, extras: Bundle?) = answer(method, arg, extras)
        }
        provider.attachInfo(context, ProviderInfo().apply { authority = "io.syn443.control" })
        return ContentResolver.wrap(provider)
    }

    @Test fun selectedServiceExtrasBelongOnlyToExplicitAdminLogin() {
        val calls = mutableListOf<String>()
        val resolver = resolver { method, arg, extras ->
            calls.add(method)
            assertEquals(listOf("41", "41", "42", "43", "44")[calls.lastIndex], arg)
            if (calls.size <= 2) {
                assertEquals("admin-login", method)
                val input = checkNotNull(extras)
                assertEquals(setOf("profileGeneration", "profileSelection"), input.keySet())
                val entry = AdminServiceEntry.decode(input)
                assertEquals(selected.generation, entry.generation)
                assertTrue(entry.selection == selected.selection)
            } else assertNull(extras)
            Bundle().apply {
                putBoolean("ok", true)
                // A declined service login must not retry with an ordinary login.
                putBoolean("admitted", calls.size != 1)
            }
        }
        val service = ResolverAdminUiBridge(resolver, selected)
        val ordinary = ResolverAdminUiBridge(resolver)
        assertTrue(service.servicePortal)
        assertFalse(ordinary.servicePortal)
        runBlocking {
            assertFalse(service.login(41L))
            assertEquals(listOf("admin-login"), calls)
            assertTrue(service.login(41L))
            assertTrue(service.logout(42L))
            assertTrue(ordinary.login(43L))
            assertTrue(ordinary.logout(44L))
        }
        assertEquals(listOf("admin-login", "admin-login", "admin-logout", "admin-login", "admin-logout"), calls)
    }

    @Test fun goneBrowserHandoffRechecksTheSessionWithoutAnotherLaunch() {
        for ((generation, phase, reason) in listOf(
            Triple(41L, "BROWSER", "UNAVAILABLE"),
            Triple(42L, "BROWSER", "REAUTHENTICATE"),
            Triple(41L, "REAUTHENTICATE", "REAUTHENTICATE")
        )) {
            val calls = mutableListOf<String>()
            var ticket: String? = null
            val resolver = resolver { method, arg, extras ->
                calls.add(method)
                if (method == "admin-status" || method == "auth-status") {
                    assertNull(arg)
                    assertNull(extras)
                } else {
                    if (method == "admin-browser-start") {
                        assertNull(ticket)
                        assertTrue(arg != null && arg.matches(Regex("[0-9a-f]{32}")))
                        ticket = arg
                    }
                    assertTrue(ticket != null && ticket == arg)
                    val request = checkNotNull(extras)
                    assertEquals(setOf("generation"), request.keySet())
                    assertEquals(41L, request.getLong("generation", -1L))
                }
                Bundle().apply {
                    putBoolean("ok", true)
                    when (method) {
                        "admin-browser-start" -> putBoolean("admitted", true)
                        "admin-browser-result" -> putString("json", """{"state":"gone","reason":""}""")
                        "admin-status" -> putString("json", JSONObject().put("generation", generation)
                            .put("phase", phase).put("busy", false).put("reason", "").toString())
                        "auth-status" -> putString("json", status().toString())
                        "admin-browser-cancel" -> putBoolean("admitted", false)
                        else -> throw AssertionError("Unexpected administrative operation")
                    }
                }
            }
            val bridge = ResolverAdminUiBridge(resolver, selected)
            val failure = assertThrows(AdminUiFailure::class.java) { runBlocking { bridge.browser(41L) } }
            assertEquals(reason, failure.code)
            assertEquals(listOf("admin-browser-start", "admin-browser-result", "admin-status", "auth-status", "admin-browser-cancel"), calls)
        }
    }

    private fun status() = JSONObject().put("phase", "SIGNED_OUT").put("configured", true)
        .put("generation", selected.generation).put("profileReady", true).put("profilePanel", true)
        .put("busy", false).put("serviceAdminSelection", selected.selection)
        .put("controlPanelConfigured", false).put("registrationMayExist", false)

    @Test fun restoredServiceCannotAdoptAnotherSelectionEvenWithTheSameGeneration() {
        var current = status()
        val calls = mutableListOf<String>()
        val resolver = resolver { method, arg, extras ->
            assertNull(arg)
            assertNull(extras)
            calls.add(method)
            val state = when (method) {
                "auth-status" -> current
                "admin-status" -> JSONObject().put("generation", 17).put("phase", "AUTHENTICATED")
                    .put("busy", false).put("reason", "")
                else -> throw AssertionError("Unexpected action")
            }
            Bundle().apply { putString("json", state.toString()) }
        }
        val screen = ResolverAdminUiBridge(resolver, selected)
        val ready = AdminUiStatus(17, AdminUiPhase.AUTHENTICATED)
        assertEquals(ready, runBlocking { screen.status() })
        assertEquals(listOf("admin-status", "auth-status"), calls)
        for (replacement in listOf(
            status().put("serviceAdminSelection", "b".repeat(32)),
            status().put("generation", selected.generation + 1),
            status().apply { remove("serviceAdminSelection") },
            status().put("phase", "POLICY_CACHED"),
        )) {
            calls.clear()
            current = replacement
            val failure = assertThrows(AdminUiFailure::class.java) { runBlocking { screen.status() } }
            assertEquals("SERVICE_CHANGED", failure.code)
            assertEquals(listOf("admin-status", "auth-status"), calls)
        }
        calls.clear()
        assertEquals(ready, runBlocking { ResolverAdminUiBridge(resolver).status() })
        assertEquals(listOf("admin-status"), calls)
    }

    @Test fun selectedServicePortalRequiresTheSameSelectionBeforeAndAfterResolution() {
        val origin = "https://panel.example.invalid"
        val complete = listOf("auth-status", "auth-portal-start", "auth-portal-result", "auth-status")
        fun checkPanel(before: JSONObject, after: JSONObject, expected: List<String>,
            admitted: Boolean = true, success: Boolean = false) {
            val calls = mutableListOf<String>()
            var ticket: String? = null
            val resolver = resolver { method, arg, extras ->
                calls.add(method)
                when (method) {
                    "auth-status" -> {
                        assertNull(arg)
                        assertNull(extras)
                        val state = if (calls.size == 1) before else after
                        Bundle().apply { putBoolean("ok", true); putString("json", state.toString()) }
                    }
                    "auth-portal-start" -> {
                        assertNull(ticket)
                        assertTrue(arg != null && arg.matches(Regex("[0-9a-f]{32}")))
                        ticket = arg
                        val input = checkNotNull(extras)
                        assertEquals(setOf("generation"), input.keySet())
                        assertEquals(selected.generation, input.getLong("generation", -1L))
                        Bundle().apply { putBoolean("admitted", admitted) }
                    }
                    "auth-portal-result" -> {
                        assertTrue(ticket != null && ticket == arg)
                        assertNull(extras)
                        Bundle().apply { putString("origin", origin) }
                    }
                    else -> throw AssertionError("Unexpected device or administrative operation")
                }
            }
            val bridge = ResolverAdminUiBridge(resolver, selected)
            if (success) assertEquals(origin, runBlocking { bridge.webPanel() })
            else {
                val failure = assertThrows(AdminUiFailure::class.java) { runBlocking { bridge.webPanel() } }
                assertEquals(if (admitted) "SERVICE_CHANGED" else "UNAVAILABLE", failure.code)
            }
            assertEquals(expected, calls)
        }
        checkPanel(status(), status(), complete, success = true)
        checkPanel(status(), status(), complete.take(2), admitted = false)
        for (invalid in listOf(
            status().put("generation", selected.generation + 1),
            status().put("generation", selected.generation.toString()),
            status().put("generation", 7.5),
            status().put("serviceAdminSelection", "b".repeat(32)),
            status().apply { remove("serviceAdminSelection") },
            status().put("serviceAdminSelection", 1),
            status().put("phase", "POLICY_CACHED"),
            status().put("configured", false),
            status().put("configured", "true"),
            status().put("profileReady", false),
            status().put("profileReady", "true"),
            status().put("profilePanel", false),
            status().put("profilePanel", "true"),
        )) {
            checkPanel(invalid, status(), complete.take(1))
            checkPanel(status(), invalid, complete)
        }
    }

    @Test fun recreatedAdminScreenUsesOnlyTheControllerSelectedReturnRoute() {
        val input = "syn443://admin/oauth/callback?state=synthetic"
        fun result() = Bundle().apply { putBoolean("ok", true); putBoolean("admitted", true) }
        fun route(reply: Bundle): Intent? {
            val bridge = ResolverAdminUiBridge(resolver { method, arg, extras ->
                assertEquals("admin-callback", method)
                assertEquals(input, arg)
                assertNull(extras)
                reply
            })
            return runBlocking { bridge.returnFromBrowser(input)?.intent(context) }
        }
        val intent = checkNotNull(route(result().apply { putBundle("selection", selected.extras()) }))
        assertNull(intent.data)
        val retained = checkNotNull(AdminServiceEntry.fromIntent(intent))
        assertTrue(retained.generation == selected.generation && retained.selection == selected.selection)
        assertEquals(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP, intent.flags)
        val ordinary = checkNotNull(route(result()))
        assertFalse(AdminServiceEntry.requested(ordinary))
        assertNull(ordinary.extras)
        assertNull(route(result().apply { putBoolean("admitted", false) }))
        assertTrue(runCatching { route(result().apply { putBundle("selection", Bundle()) }) }.isFailure)
        assertTrue(runCatching { route(result().apply { putString("untrusted", "value") }) }.isFailure)

        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val launches = mutableListOf<Intent>()
        // Keep two instances of the same component and action out of the same
        // ActivityScenario. Launch the captured replacement in its own scenario.
        val monitor = object : Instrumentation.ActivityMonitor() {
            override fun onStartActivity(intent: Intent): Instrumentation.ActivityResult? {
                if (intent.component?.className != AdminActivity::class.java.name) return null
                launches.add(Intent(intent))
                return Instrumentation.ActivityResult(Activity.RESULT_CANCELED, null)
            }
        }
        fun deliver(activity: AdminActivity, input: Intent) {
            instrumentation.addMonitor(monitor)
            try {
                instrumentation.callActivityOnNewIntent(activity, input)
            } finally {
                instrumentation.removeMonitor(monitor)
            }
        }
        fun awaitScreen(scenario: ActivityScenario<AdminActivity>) {
            // RESUMED can precede the first window traversal, including on recreation.
            val ready = CountDownLatch(1)
            scenario.onActivity { activity ->
                val root = checkNotNull(activity.findViewById<ViewGroup>(android.R.id.content))
                (root.getChildAt(0) as ComposeView).doOnLayout { ready.countDown() }
            }
            assertTrue("Administrative content did not attach", ready.await(10, TimeUnit.SECONDS))
        }
        fun screen(activity: AdminActivity, expected: AdminServiceEntry): ComposeView {
            assertFalse(activity.isFinishing)
            val actual = checkNotNull(AdminServiceEntry.fromIntent(activity.intent))
            assertTrue(expected.generation == actual.generation && expected.selection == actual.selection)
            val root = checkNotNull(activity.findViewById<ViewGroup>(android.R.id.content))
            return (root.getChildAt(0) as ComposeView).also { assertTrue(it.hasComposition) }
        }

        val changed = AdminServiceEntry(selected.generation, "b".repeat(32))
        val incoming = checkNotNull(route(result().apply { putBundle("selection", changed.extras()) }))
        ActivityScenario.launch<AdminActivity>(intent).use { scenario ->
            awaitScreen(scenario)
            lateinit var original: AdminActivity
            scenario.onActivity { activity ->
                original = activity
                val before = screen(activity, selected)
                deliver(activity, Intent(intent))
                assertSame(before, screen(activity, selected))
                assertTrue(launches.isEmpty())
            }
            scenario.recreate()
            awaitScreen(scenario)
            scenario.onActivity { activity ->
                assertNotSame(original, activity)
                val before = screen(activity, selected)
                deliver(activity, incoming)
                assertFalse(before.hasComposition)
                assertTrue(activity.isFinishing)
                assertEquals(1, launches.size)
            }
        }
        val fresh = launches.single()
        assertEquals(0, fresh.flags and (Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP))
        assertEquals(setOf("profileGeneration", "profileSelection"), checkNotNull(fresh.extras).keySet())
        assertNull(fresh.data)
        val next = checkNotNull(AdminServiceEntry.fromIntent(fresh))
        assertTrue(next.generation == changed.generation && next.selection == changed.selection)
        ActivityScenario.launch<AdminActivity>(fresh).use { scenario ->
            awaitScreen(scenario)
            scenario.onActivity { screen(it, changed) }
            scenario.recreate()
            awaitScreen(scenario)
            scenario.onActivity { activity ->
                val before = screen(activity, changed)
                deliver(activity, Intent(incoming).putExtra("unexpected", true))
                assertFalse(before.hasComposition)
                assertTrue(activity.isFinishing)
                assertEquals(1, launches.size)
            }
        }
    }

    @Test fun malformedServiceExtrasAndIntentsCannotDowngradeToOrdinaryLogin() {
        fun rejected(intent: Intent) {
            assertTrue(AdminServiceEntry.requested(intent))
            assertNull(AdminServiceEntry.fromIntent(intent))
        }
        val ordinary = Intent(context, AdminActivity::class.java)
        assertFalse(AdminServiceEntry.requested(ordinary))
        assertNull(AdminServiceEntry.fromIntent(ordinary))
        for (generation in listOf(0L, 9_007_199_254_740_991L)) {
            val entry = AdminServiceEntry(generation, selected.selection)
            val intent = entry.intent(context)
            assertTrue(AdminServiceEntry.requested(intent))
            val restored = checkNotNull(AdminServiceEntry.fromIntent(intent))
            assertEquals(generation, restored.generation)
            assertTrue(entry.selection == restored.selection)
            assertFalse(restored.toString().contains(entry.selection))
        }
        for (bad in listOf(
            Bundle(),
            selected.extras().apply { remove("profileGeneration") },
            selected.extras().apply { remove("profileSelection") },
            selected.extras().apply { putLong("profileGeneration", -1L) },
            selected.extras().apply { putLong("profileGeneration", 9_007_199_254_740_992L) },
            selected.extras().apply { putString("profileGeneration", "7") },
            selected.extras().apply { putInt("profileGeneration", 7) },
            selected.extras().apply { putLong("profileSelection", 1L) },
            selected.extras().apply { putString("profileSelection", "A".repeat(32)) },
            selected.extras().apply { putString("profileSelection", "a".repeat(31)) },
            selected.extras().apply { putString("profileSelection", "a".repeat(33)) },
            selected.extras().apply { putString("profileSelection", "g".repeat(32)) },
            selected.extras().apply { putBoolean("admin", true) },
        )) {
            assertThrows(IllegalArgumentException::class.java) { AdminServiceEntry.decode(bad) }
            rejected(selected.intent(context).replaceExtras(bad))
        }
        rejected(selected.intent(context).setAction(Intent.ACTION_VIEW))
        rejected(selected.intent(context).setAction(null))
        rejected(selected.intent(context).setComponent(null))
        rejected(selected.intent(context).setData("https://panel.example.invalid".toUri()))
        rejected(selected.intent(context).apply { clipData = ClipData.newPlainText("fixture", "value") })
        rejected(selected.intent(context).apply { selector = Intent(Intent.ACTION_VIEW) })
    }
}
