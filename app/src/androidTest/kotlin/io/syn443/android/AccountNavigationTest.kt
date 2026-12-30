package io.syn443.android

import android.os.Bundle
import android.os.Looper
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import io.syn443.android.vpn.LoginControls
import io.syn443.android.vpn.VpnPrimaryAction
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

class AccountNavigationTest {
    @get:Rule val compose = createComposeRule()

    @Test fun cachedPolicyShowsUpdateFailureOnlyWhileOfflineAccessIsAuthorized() {
        fun snapshot(reason: String, authorized: Boolean, panel: Boolean = false) = JSONObject()
            .put("controlPanelAvailable", panel)
            .put("phase", "POLICY_CACHED").put("reason", reason).put("generation", 7)
            // A renewal is already in progress when the permit expires. The fixture
            // never starts a real foreground poll or touches the account provider.
            .put("busy", !authorized)
            .put("assignedPolicy", JSONObject().put("phase", "committed")
                .put("runtimeAuthorized", authorized).put("candidateValidated", false))
            .toString()
        val account = java.util.concurrent.atomic.AtomicReference(snapshot("", true))
        compose.setContent {
            Syn443Theme {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    LoginControls(vpnStopped = false, navigation = { panel ->
                        HomeNavigation(panel) { error("unrequested navigation") }
                    }) { Bundle().apply { putString("json", account.get()) } }
                }
            }
        }
        val verified = "Конфигурация получена и проверена."
        val cached = "Действует сохранённая конфигурация."
        val warning = "Не удалось проверить обновления. Проверьте сеть и повторите попытку."
        fun awaitPhase(text: String) {
            compose.waitUntil(10_000) {
                compose.onAllNodes(hasTestTag("auth-phase") and hasText(text)).fetchSemanticsNodes().size == 1
            }
            compose.onNodeWithTag("auth-title").assertTextEquals("Конфигурация VPN")
            compose.onNodeWithTag("auth-phase").assertTextEquals(text)
            compose.onNodeWithTag("auth-reauth").assertDoesNotExist()
        }
        awaitPhase(verified)
        val links = listOf("auth-admin-panel", "menu-admin-panel")
        links.forEach { compose.onNodeWithTag(it).assertDoesNotExist() }
        // The separate signed service portal is not the personal discovery grant.
        for (grant in listOf(true, false)) {
            account.set(snapshot("", true, panel = grant))
            compose.waitUntil(5_000) {
                links.all { tag ->
                    compose.onAllNodesWithTag(tag).fetchSemanticsNodes().size == if (grant) 1 else 0
                }
            }
            if (grant) links.forEach {
                compose.onNodeWithTag(it).performScrollTo().assertIsDisplayed().assertIsEnabled()
                    .assertTextEquals("Администрирование")
            }
            compose.onNodeWithTag("auth-service-panel").assertDoesNotExist()
        }
        for (reason in listOf("TRANSPORT", "UNAVAILABLE")) {
            account.set(snapshot(reason, true))
            awaitPhase(cached)
            compose.onNodeWithText(warning).performScrollTo().assertIsDisplayed()
            compose.onNodeWithTag("auth-retry").performScrollTo().assertIsDisplayed().assertIsEnabled()

            account.set(snapshot(reason, false))
            awaitPhase("Ожидаем действующую конфигурацию.")
            compose.onNodeWithText(cached).assertDoesNotExist()
            compose.onNodeWithText(verified).assertDoesNotExist()
        }
        account.set(snapshot("", true))
        awaitPhase(verified)
        compose.onNodeWithText(warning).assertDoesNotExist()
        compose.onNodeWithTag("auth-retry").assertDoesNotExist()
    }

    @Test fun signedServiceKeepsPortalSeparateFromDeviceLoginAndRevokesItsShortcut() {
        val portal = java.util.concurrent.atomic.AtomicBoolean(true)
        var mounted = 0
        var disposed = 0
        compose.setContent {
            Syn443Theme {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    LoginControls(vpnStopped = false, connection = {
                        DisposableEffect(Unit) {
                            mounted++
                            onDispose { disposed++ }
                        }
                    }, navigation = { panel ->
                        HomeNavigation(panel) { error("unrequested navigation") }
                    }) {
                        Bundle().apply {
                            putString("json", JSONObject().put("phase", "SIGNED_OUT")
                                .put("generation", 0).put("configured", true).put("profilePanel", portal.get())
                                .put("busy", false).toString())
                        }
                    }
                }
            }
        }
        compose.waitUntil(10_000) {
            compose.onAllNodes(hasTestTag("auth-service-panel") and isEnabled()).fetchSemanticsNodes().size == 1
        }
        compose.onNodeWithTag("auth-start").assertIsNotEnabled()
        val panel = compose.onNodeWithTag("auth-service-panel").performScrollTo().assertIsDisplayed()
        compose.onNodeWithTag("menu-admin-panel").assertDoesNotExist()
        val device = compose.onNodeWithTag("auth-start")
        assertTrue(panel.fetchSemanticsNode().boundsInWindow.top < device.fetchSemanticsNode().boundsInWindow.top)
        portal.set(false)
        compose.waitUntil(10_000) {
            compose.onAllNodesWithTag("auth-service-panel").fetchSemanticsNodes().isEmpty()
        }
        device.assertIsNotEnabled()
        compose.onNodeWithTag("auth-admin-panel").assertDoesNotExist()
        compose.onNodeWithTag("menu-admin-panel").assertDoesNotExist()
        for (granted in listOf(true, false, true, false)) {
            portal.set(granted)
            compose.waitUntil(10_000) {
                val actions = compose.onAllNodesWithTag("auth-service-panel").fetchSemanticsNodes()
                actions.size == if (granted) 1 else 0
            }
            if (granted) compose.onNodeWithTag("auth-service-panel").assertIsEnabled()
            else compose.onNodeWithTag("auth-service-panel").assertDoesNotExist()
            device.assertIsNotEnabled()
            compose.runOnIdle {
                assertEquals(1, mounted)
                assertEquals(0, disposed)
            }
        }
    }

    @Test fun lateAccountSnapshotsKeepConnectionMountedUntilScreenRemoval() {
        fun signedOut(panel: Boolean) = JSONObject().put("phase", "SIGNED_OUT").put("generation", 0)
            .put("configured", true).put("profilePanel", panel).put("busy", false).toString()
        val account = AtomicReference(signedOut(true))
        val routeChoices = mutableListOf<Pair<Long, Boolean>>()
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val delivered = CountDownLatch(1)
        val show = mutableStateOf(true)
        var mounted = 0
        var disposed = 0
        val login = compose.onNodeWithTag("auth-start")
        val panel = compose.onNodeWithTag("auth-service-panel")
        val retry = compose.onNodeWithTag("auth-retry")
        val warning = "Не удалось проверить обновления. Проверьте сеть и повторите попытку."
        val unavailable = "Сервер управления недоступен. Проверьте сеть и повторите попытку."
        val verified = "Конфигурация получена и проверена."

        fun policy(reason: String, authorized: Boolean, expected: String) {
            // Renewal is already running on expiry. No foreground poll or inventory request.
            account.set(JSONObject().put("phase", "POLICY_CACHED").put("generation", 7)
                .put("reason", reason).put("busy", !authorized)
                .put("assignedPolicy", JSONObject().put("phase", "committed")
                    .put("runtimeAuthorized", authorized).put("candidateValidated", false)).toString())
            compose.waitUntil(5_000) {
                compose.onAllNodes(hasTestTag("auth-phase") and hasText(expected)).fetchSemanticsNodes().size == 1
            }
            compose.onNodeWithTag("auth-title").assertTextEquals("Конфигурация VPN")
            compose.onNodeWithTag("auth-phase").assertTextEquals(expected)
            login.assertDoesNotExist()
            panel.assertDoesNotExist()
        }

        try {
            compose.setContent {
                if (show.value) Syn443Theme {
                    Column(Modifier.verticalScroll(rememberScrollState())) {
                        LoginControls(vpnStopped = false, connection = {
                            DisposableEffect(Unit) {
                                mounted++
                                onDispose { disposed++ }
                            }
                        }, chooseRouteSelection = { generation, enabled ->
                            routeChoices += generation to enabled
                            account.set(JSONObject(account.get()).put("telemetryRouteEnabled", enabled).toString())
                            true
                        }) {
                            if (entered.count != 0L) {
                                entered.countDown()
                                check(Looper.myLooper() != Looper.getMainLooper() && release.await(10, TimeUnit.SECONDS))
                                delivered.countDown()
                            }
                            Bundle().apply { putString("json", account.get()) }
                        }
                    }
                }
            }
            compose.waitUntil(5_000) { entered.count == 0L }
            compose.runOnIdle { assertEquals(1, mounted); assertEquals(0, disposed) }
            login.assertDoesNotExist()
            panel.assertDoesNotExist()
            retry.assertDoesNotExist()
            compose.onNodeWithTag("auth-phase").assertDoesNotExist()
        } finally {
            release.countDown()
        }
        compose.waitUntil(5_000) {
            compose.onAllNodes(hasTestTag("auth-service-panel") and isEnabled()).fetchSemanticsNodes().size == 1
        }
        assertEquals(0L, delivered.count)
        panel.assertIsEnabled()
        login.assertIsNotEnabled()
        account.set(signedOut(false))
        compose.waitUntil(5_000) { compose.onAllNodesWithTag("auth-service-panel").fetchSemanticsNodes().isEmpty() }
        login.assertIsNotEnabled()
        retry.assertDoesNotExist()

        policy("", true, verified)
        compose.onNodeWithText(warning).assertDoesNotExist()
        retry.assertDoesNotExist()
        policy("TRANSPORT", true, "Действует сохранённая конфигурация.")
        compose.onNodeWithText(warning).performScrollTo().assertIsDisplayed()
        retry.performScrollTo().assertIsDisplayed().assertTextEquals("Проверить обновления").assertIsEnabled()
        policy("TRANSPORT", false, "Ожидаем действующую конфигурацию.")
        compose.onNodeWithText(warning).assertDoesNotExist()
        compose.onNodeWithText(unavailable).performScrollTo().assertIsDisplayed()
        retry.assertTextEquals("Обновить конфигурацию").assertIsNotEnabled()
        policy("", true, verified)
        compose.onNodeWithText(warning).assertDoesNotExist()
        compose.onNodeWithText(unavailable).assertDoesNotExist()
        retry.assertDoesNotExist()

        fun telemetry(generation: Long, enabled: Boolean, supported: Boolean?) {
            val state = JSONObject(account.get()).put("generation", generation)
                .put("telemetryAvailable", true).put("telemetryEnabled", enabled)
                .put("telemetryRouteTicket", "t".repeat(43))
            if (supported == null) state.remove("telemetryRouteAvailable")
            else state.put("telemetryRouteAvailable", supported)
            account.set(state.toString())
        }
        fun awaitAction(tag: String, text: String) {
            compose.waitUntil(5_000) {
                compose.onAllNodes(hasTestTag(tag) and hasText(text) and isEnabled()).fetchSemanticsNodes().size == 1
            }
        }
        val technical = "auth-technical-telemetry"
        val option = "auth-telemetry-route"
        val confirm = "auth-telemetry-route-confirm"
        val setup = "Настроить сведения о маршруте"
        val revoke = "Отключить сведения о маршруте"
        telemetry(7, false, true)
        awaitAction(technical, "Разрешить телеметрию")
        compose.onNodeWithTag(option).assertDoesNotExist()
        telemetry(7, true, null) // Existing consent on a server with no route capability.
        awaitAction(technical, "Отключить телеметрию")
        compose.onNodeWithTag(option).assertDoesNotExist()
        telemetry(7, true, true)
        awaitAction(option, setup)
        fun review() {
            compose.onNodeWithTag(option).performScrollTo().assertIsEnabled().performClick()
            compose.onNodeWithTag("auth-telemetry-route-details")
                .assertTextContains("номер группы, номер выбранного выхода и время замера", substring = true)
                .assertTextContains("Адреса и названия не передаются", substring = true)
            compose.onNodeWithTag(confirm).assertIsEnabled()
        }
        review()
        compose.onNodeWithTag("auth-telemetry-route-cancel").performClick()
        compose.onNodeWithTag(confirm).assertDoesNotExist()
        review()
        account.set(JSONObject(account.get()).put("telemetryRouteTicket", "n".repeat(43)).toString())
        compose.waitUntil(5_000) { compose.onAllNodesWithTag(confirm).fetchSemanticsNodes().isEmpty() }
        compose.runOnIdle { assertTrue(routeChoices.isEmpty()) }
        review()
        telemetry(8, true, true)
        compose.waitUntil(5_000) { compose.onAllNodesWithTag(confirm).fetchSemanticsNodes().isEmpty() }
        compose.runOnIdle { assertTrue(routeChoices.isEmpty()) }
        review()
        compose.onNodeWithTag(confirm).performClick()
        awaitAction(option, revoke)
        compose.runOnIdle { assertEquals(listOf(8L to true), routeChoices) }
        compose.onNodeWithTag(option).performScrollTo().performClick()
        awaitAction(option, setup)
        compose.onNodeWithTag(confirm).assertDoesNotExist()
        compose.onNodeWithTag(technical).assertTextEquals("Отключить телеметрию")

        compose.runOnIdle {
            assertEquals(listOf(8L to true, 8L to false), routeChoices)
            assertEquals(1, mounted)
            assertEquals(0, disposed)
            show.value = false
        }
        compose.onNodeWithTag("auth-phase").assertDoesNotExist()
        compose.runOnIdle { assertEquals(1, mounted); assertEquals(1, disposed) }
    }

    @Test fun restartingCannotLaunchThePreviousBrowserRequest() {
        val accepted=kotlinx.coroutines.CompletableDeferred<Boolean>()
        var attempts=0
        compose.setContent {
            Syn443Theme {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    LoginControls(vpnStopped=true,restartLogin={ g,r ->
                        assertEquals(7L,g);assertEquals(11L,r)
                        attempts++
                        accepted.await()
                    }) {
                        Bundle().apply {
                            putString("json",JSONObject().put("phase","BROWSER").put("generation",7)
                                .put("intentRevision",11).put("browserReady",true).put("configured",true)
                                .put("canReauthenticate",true).put("registrationMayExist",true)
                                .put("busy",false).toString())
                        }
                    }
                }
            }
        }
        compose.waitUntil(10_000) {
            compose.onAllNodes(hasTestTag("auth-reauth") and isEnabled()).fetchSemanticsNodes().size==1
        }
        val again=compose.onNodeWithTag("auth-reauth")
        val resume=compose.onNodeWithTag("auth-open")
        resume.assertIsEnabled()
        again.performScrollTo().performClick()
        again.assertIsNotEnabled()
        resume.assertIsNotEnabled()
        compose.runOnIdle { assertEquals(1,attempts);accepted.complete(true) }
        compose.waitForIdle()
        resume.assertIsNotEnabled()
        again.assertIsNotEnabled()
    }

    @Test fun stalledLoginReleasesBothActionsWithoutSubmittingTwice() {
        var requests = 0
        compose.setContent {
            Syn443Theme {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    LoginControls(vpnStopped = true, startLogin = { requests++; true }) {
                        Bundle().apply {
                            putString("json", JSONObject().put("phase", "SIGNED_OUT")
                                .put("generation", 0).put("configured", true).put("profilePanel", true)
                                .put("busy", false).toString())
                        }
                    }
                }
            }
        }
        compose.waitUntil(10_000) {
            compose.onAllNodes(hasTestTag("auth-start") and isEnabled()).fetchSemanticsNodes().size == 1
        }
        val login = compose.onNodeWithTag("auth-start")
        val portal = compose.onNodeWithTag("auth-service-panel")
        login.performScrollTo().performClick()
        login.assertIsNotEnabled()
        portal.assertIsNotEnabled()
        compose.mainClock.advanceTimeBy(16_000)
        login.assertIsEnabled()
        portal.assertIsEnabled()
        compose.runOnIdle { assertEquals(1, requests) }
    }

    @Test fun largeTypePreservesStartCancelAndDisconnectActions() {
        var starts = 0
        var stops = 0
        val desired = mutableStateOf<Boolean?>(null)
        val waiting = mutableStateOf(false)
        compose.setContent {
            CompositionLocalProvider(LocalDensity provides Density(LocalDensity.current.density, fontScale = 2f)) {
                Syn443Theme {
                    Column(Modifier.size(260.dp, 280.dp).verticalScroll(rememberScrollState())) {
                        VpnPrimaryAction(desired.value, true, { starts++ }, { stops++ }, waiting.value)
                    }
                }
            }
        }
        compose.onNodeWithTag("vpn-connect").assertIsNotEnabled()
        compose.runOnIdle { desired.value = false }
        compose.onNodeWithTag("vpn-connect").assertIsEnabled().performClick()
        compose.runOnIdle { waiting.value = true }
        compose.onNodeWithTag("vpn-connect").assertDoesNotExist()
        val stop = compose.onNodeWithTag("vpn-disconnect")
        stop.assertTextEquals("Отменить подключение").assertHeightIsAtLeast(48.dp).performClick()
        compose.runOnIdle { desired.value = true; waiting.value = false }
        stop.assertTextEquals("Отключить").assertIsEnabled().performClick()
        compose.runOnIdle { assertEquals(1, starts); assertEquals(2, stops) }
    }
}
