package io.syn443.android

import android.os.Bundle
import android.service.quicksettings.Tile
import androidx.compose.material3.Text
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.isEnabled
import io.syn443.android.vpn.LoginControls
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertTextEquals
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.junit4.StateRestorationTester
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.LifecycleRegistry
import io.syn443.android.vpn.rememberVpnForegroundPoll
import io.syn443.android.vpn.LifecycleAccess
import io.syn443.android.vpn.SignInEntry
import io.syn443.android.vpn.StateStore
import io.syn443.android.vpn.vpnStoppedForAccount
import io.syn443.android.vpn.VpnConsentHandoff
import io.syn443.android.vpn.VpnHomeStatus
import io.syn443.android.vpn.VpnPortalGuidance
import io.syn443.android.vpn.VpnPrimaryAction
import io.syn443.android.vpn.VpnSnapshotDiagnostics
import io.syn443.android.vpn.VpnStatusSummary
import io.syn443.android.vpn.VpnTilePresentation
import io.syn443.android.vpn.VpnTileStatusRefresh
import io.syn443.android.vpn.hasBlockedAccountPolicy
import io.syn443.android.vpn.readyPolicyConnectId
import io.syn443.android.vpn.reconcileForegroundVpn
import io.syn443.android.vpn.vpnPhaseLabel
import io.syn443.android.vpn.vpnStatusLabel
import io.syn443.android.vpn.vpnTileCommand
import io.syn443.android.vpn.vpnTileIntent
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

class VpnPrimaryActionTest {
    @get:Rule val compose = createComposeRule()

    private class Foreground : LifecycleOwner {
        override val lifecycle = LifecycleRegistry(this)
        fun start() { lifecycle.currentState = Lifecycle.State.RESUMED }
        fun stop() { lifecycle.currentState = Lifecycle.State.CREATED }
    }

    @Test fun foregroundPollRejectsThePriorReplyWhenStopAndStartShareAFrame() {
        val foreground = compose.runOnIdle { Foreground().apply { start() } }
        val owners = mutableListOf<() -> Boolean>()
        val delivered = mutableListOf<Int>()
        var hidden = 0
        var reads = 0
        compose.setContent {
            rememberVpnForegroundPoll<Int>(
                foreground.lifecycle,
                hidden = { hidden++ },
                opened = { owners.add(it) },
                read = {
                    val value = ++reads
                    // A suspended controller call can finish before the next
                    // frame cancels its effect. Both events land in one turn.
                    if (value == 1) {
                        foreground.stop()
                        foreground.start()
                    }
                    value
                },
                accept = { delivered.add(it) },
            )
        }
        compose.runOnIdle {
            assertEquals(2, owners.size)
            assertFalse(owners.first()())
            assertTrue(owners.last()())
            assertEquals(1, hidden)
            assertEquals(2, delivered.first())
            foreground.stop()
            assertFalse(owners.last()())
        }
        val stopped = compose.runOnIdle { reads }
        compose.mainClock.advanceTimeBy(2_100L)
        compose.runOnIdle {
            assertEquals(stopped, reads)
            assertEquals(2, hidden)
            foreground.start()
        }
        compose.runOnIdle {
            assertEquals(3, owners.size)
            assertTrue(owners.last()())
            assertEquals(stopped + 1, delivered.last())
        }
    }

    @Test fun foregroundPollStopsWithoutFramesAndDiscardsAnOldOpen() {
        val foreground = compose.runOnIdle { Foreground().apply { start() } }
        val owners = mutableListOf<() -> Boolean>()
        val delivered = mutableListOf<Int>()
        var hidden = 0
        compose.setContent {
            rememberVpnForegroundPoll<Int>(
                foreground.lifecycle,
                hidden = { hidden++ },
                opened = { current ->
                    owners.add(current)
                    if (owners.size == 1) {
                        foreground.stop()
                        assertFalse(current())
                        foreground.start()
                        assertFalse(current())
                    }
                },
                read = { owners.size },
                accept = { delivered.add(it) },
            )
        }
        compose.runOnIdle {
            assertEquals(1, hidden)
            assertEquals(2, owners.size)
            assertEquals(listOf(2), delivered)
            foreground.lifecycle.currentState = Lifecycle.State.STARTED
            foreground.start()
        }
        compose.mainClock.advanceTimeBy(1_100L)
        compose.runOnIdle {
            assertEquals(1, hidden)
            assertEquals(2, owners.size)
            assertEquals(listOf(2, 2), delivered)
        }
    }

    @Test fun publicAccountPollShowsSetupBeforeConnectWithoutStartingAuthorization() {
        compose.setContent {
            MaterialTheme {
                Column {
                    LoginControls(vpnStopped = true, connection = {
                        Text("VPN", modifier = Modifier.testTag("connection-slot"))
                    }) {
                        Bundle().apply {
                            putString("json", JSONObject().put("phase", "SIGNED_OUT").put("configured", false)
                                .put("generation", 0).put("busy", false).toString())
                        }
                    }
                }
            }
        }
        compose.waitUntil(10_000) {
            compose.onAllNodes(hasTestTag("auth-setup") and isEnabled()).fetchSemanticsNodes().size == 1
        }
        val login = compose.onNodeWithTag("auth-setup").fetchSemanticsNode().boundsInWindow
        val connect = compose.onNodeWithTag("connection-slot").fetchSemanticsNode().boundsInWindow
        assertTrue(login.height > 0 && login.bottom <= connect.top)
        compose.onNodeWithTag("auth-start").assertDoesNotExist()
        compose.onNodeWithTag("auth-open").assertDoesNotExist()
    }

    @Test fun onlyConfirmedStopOrPristineGenerationAllowsLogin() {
        val state = JSONObject().put("generation", 0).put("desiredOn", false)
            .put("engineActive", false).put("engineStateKnown", true)
        assertTrue(state.vpnStoppedForAccount(true))
        assertFalse(state.vpnStoppedForAccount(null))
        assertFalse(state.vpnStoppedForAccount(false))
        assertFalse(state.put("generation", 1).vpnStoppedForAccount(true))
        assertTrue(state.put("phase", "Off").vpnStoppedForAccount(true))
        assertFalse(state.put("desiredOn", true).vpnStoppedForAccount(true))
        assertFalse(state.put("desiredOn", false).put("engineActive", true).vpnStoppedForAccount(true))
        assertFalse(state.put("engineActive", JSONObject.NULL).vpnStoppedForAccount(true))
        assertFalse(state.put("engineActive", false).put("engineStateKnown", false).vpnStoppedForAccount(true))
        assertFalse(state.put("engineStateKnown", true).put("phase", "NeedsUnlock").vpnStoppedForAccount(true))
    }

    @Test fun adminPortalUsesASeparateActionWithNoVpnConsent() {
        var opens=0
        val enabled=mutableStateOf(false)
        compose.setContent {
            MaterialTheme {Column {io.syn443.android.vpn.ServicePortalEntry(enabled.value) {opens++}}}
        }
        compose.onNodeWithTag("auth-service-panel").assertIsNotEnabled()
        compose.runOnIdle {enabled.value=true}
        compose.onNodeWithTag("auth-service-panel").assertIsEnabled().assertTextEquals("Панель администратора").performClick()
        compose.runOnIdle {assertEquals(1,opens)}
    }

    @Test fun firstLoginSelectsExactlyOnePathAndRequiresAnIdleController() {
        val configured = mutableStateOf(false)
        val stopped = mutableStateOf(true)
        val ready = mutableStateOf(true)
        var invitations = 0
        var logins = 0
        compose.setContent {
            MaterialTheme {
                SignInEntry(configured.value, stopped.value, ready.value,
                    onLogin = { logins++ }, onInvitation = { invitations++ })
            }
        }
        compose.onNodeWithTag("auth-start").assertDoesNotExist()
        compose.onNodeWithTag("auth-setup").assertTextEquals("Войти через Keycloak").performClick()
        compose.runOnIdle {
            assertEquals(1, invitations)
            assertEquals(0, logins)
            stopped.value = false
        }
        compose.onNodeWithTag("auth-setup").assertIsNotEnabled()
        compose.runOnIdle { configured.value = true }
        compose.onNodeWithTag("auth-setup").assertDoesNotExist()
        compose.onNodeWithTag("auth-start").assertIsNotEnabled()
        compose.runOnIdle { stopped.value = true; ready.value = false }
        compose.onNodeWithTag("auth-start").assertIsNotEnabled()
        compose.runOnIdle { ready.value = true }
        compose.onNodeWithTag("auth-start").assertIsEnabled().performClick()
        compose.runOnIdle {
            assertEquals(1, invitations)
            assertEquals(1, logins)
        }
    }

    @Test fun lateMarkerDenialCannotFenceStopOrItsReplacementConnect() {
        val state = JSONObject().put("generation", 11L).put("desiredOn", true).put("resumeRequired", false)
        val observed = state.getLong("generation")
        state.put("generation", 12L).put("desiredOn", false)
        assertFalse(io.syn443.android.vpn.StateStore.markResumeRequired(state, observed))
        assertFalse(io.syn443.android.vpn.StateStore.markResumeRequired(state, 12L))
        assertFalse(state.getBoolean("resumeRequired"))
        state.put("generation", 13L).put("desiredOn", true)
        assertFalse(io.syn443.android.vpn.StateStore.markResumeRequired(state, observed))
        assertFalse(state.getBoolean("resumeRequired"))
        assertTrue(io.syn443.android.vpn.StateStore.markResumeRequired(state, 13L))
        assertTrue(state.getBoolean("resumeRequired"))

        val revoked = JSONObject().put("generation", 14L).put("desiredOn", false)
            .put("phase", "Off").put("reason", "vpn_permission_revoked")
        assertTrue(StateStore.acceptsLifecycleEvent(revoked, "Off", "vpn_permission_revoked", 14L))
        assertFalse(StateStore.acceptsLifecycleEvent(revoked, "Off", "user_stop", 14L))
        assertFalse(StateStore.acceptsLifecycleEvent(revoked, "NeedsPermission", "vpn_permission_required", 13L))
        assertFalse(StateStore.acceptsLifecycleEvent(revoked, "Off", "policy_response_rejected", 13L))
        assertFalse(StateStore.acceptsLifecycleEvent(revoked, "Off", "policy_checks_incomplete", 13L))
        assertFalse(StateStore.acceptsLifecycleEvent(state, "Off", "vpn_permission_revoked", 13L))
        assertTrue(StateStore.acceptsLifecycleEvent(state, "Connecting", "controller_recreated", 13L))
        assertTrue(StateStore.acceptsLifecycleEvent(revoked.apply { remove("reason") }, "Off", "user_stop", 14L))
    }

    @Test fun vpnConsentDispatchesOnceWithoutWaitingForAStatusPoll() {
        val handoff = VpnConsentHandoff()
        assertNull(handoff.lifecycle(Lifecycle.Event.ON_RESUME, true))
        assertFalse(handoff.begin(-1, true))
        assertFalse(handoff.begin(10, false))
        assertTrue(handoff.begin(10, true))
        assertFalse(handoff.begin(11, true))
        assertEquals(10L, handoff.result(true, Lifecycle.State.RESUMED, true))
        assertNull(handoff.result(true, Lifecycle.State.RESUMED, true))
        assertNull(handoff.lifecycle(Lifecycle.Event.ON_RESUME, true))

        assertTrue(handoff.begin(12, true))
        assertNull(handoff.lifecycle(Lifecycle.Event.ON_PAUSE, false))
        assertNull(handoff.lifecycle(Lifecycle.Event.ON_STOP, false))
        assertNull(handoff.lifecycle(Lifecycle.Event.ON_START, false))
        assertNull(handoff.result(true, Lifecycle.State.STARTED, true))
        assertFalse(handoff.begin(13, true))
        assertEquals(12L, handoff.lifecycle(Lifecycle.Event.ON_RESUME, true))
        assertNull(handoff.lifecycle(Lifecycle.Event.ON_RESUME, true))
    }

    @Test fun vpnConsentDropsDeniedLockedOrAbandonedResultsUntilAnotherTap() {
        val handoff = VpnConsentHandoff()
        for (state in listOf(Lifecycle.State.DESTROYED, Lifecycle.State.CREATED)) {
            assertTrue(handoff.begin(20, true))
            assertNull(handoff.result(true, state, true))
            assertNull(handoff.lifecycle(Lifecycle.Event.ON_RESUME, true))
        }
        assertTrue(handoff.begin(20, true))
        assertNull(handoff.result(false, Lifecycle.State.STARTED, true))
        assertTrue(handoff.begin(20, true))
        assertNull(handoff.result(true, Lifecycle.State.RESUMED, false))
        assertNull(handoff.lifecycle(Lifecycle.Event.ON_RESUME, true))
        for (event in listOf(Lifecycle.Event.ON_RESUME, Lifecycle.Event.ON_STOP, Lifecycle.Event.ON_DESTROY)) {
            assertTrue(handoff.begin(20, true))
            assertNull(handoff.result(true, Lifecycle.State.STARTED, true))
            assertNull(handoff.lifecycle(event, false))
            assertNull(handoff.lifecycle(Lifecycle.Event.ON_RESUME, true))
        }
        val abandoned = handoff.receiver
        assertTrue(handoff.begin(20, true))
        handoff.abandon()
        assertTrue(handoff.begin(21, true))
        assertNull(handoff.result(true, Lifecycle.State.RESUMED, true, abandoned))
        assertEquals(21L, handoff.pending)
        assertEquals(21L, handoff.result(true, Lifecycle.State.RESUMED, true))
    }

    @Test fun vpnConsentRestoresTheOpenDialogButNeverReplaysAnApproval() {
        lateinit var handoff: VpnConsentHandoff
        val restoration = StateRestorationTester(compose)
        restoration.setContent {
            handoff = rememberSaveable(saver = VpnConsentHandoff.saver) { VpnConsentHandoff() }
        }
        compose.runOnIdle {
            assertTrue(handoff.begin(30, true))
            handoff.abandon()
            assertTrue(handoff.begin(31, true))
        }
        restoration.emulateSavedInstanceStateRestore()
        compose.runOnIdle {
            assertEquals(31L, handoff.pending)
            assertEquals(1L, handoff.receiver)
            assertFalse(handoff.begin(32, true))
            assertNull(handoff.result(true, Lifecycle.State.CREATED, true))
            assertNull(handoff.lifecycle(Lifecycle.Event.ON_START, false))
            assertEquals(31L, handoff.lifecycle(Lifecycle.Event.ON_RESUME, true))
            assertTrue(handoff.begin(33, true))
            assertNull(handoff.result(true, Lifecycle.State.STARTED, true))
        }
        restoration.emulateSavedInstanceStateRestore()
        compose.runOnIdle {
            assertNull(handoff.lifecycle(Lifecycle.Event.ON_RESUME, true))
            assertNull(handoff.result(true, Lifecycle.State.RESUMED, true))
            assertTrue(handoff.begin(34, true))
        }
    }

    @Test fun staleConsentResultCannotLaunchAfterStopOrReplacementIntent() {
        fun intent(generation: Long, phase: String, on: Boolean) =
            JSONObject().put("generation", generation).put("phase", phase).put("desiredOn", on)
        var current = intent(11, "Off", false)
        var launches = 0
        fun deliver(generation: Long) = reconcileForegroundVpn(generation, { current }, consentResult = true,
            start = { launches++; current.put("phase", "Connecting") },
            onRestricted = { error("No platform failure was injected") })

        assertFalse(deliver(10))
        current = intent(12, "NeedsPermission", true)
        assertFalse(deliver(10))
        assertEquals(0, launches)
        assertTrue(deliver(12))
        assertFalse(deliver(12))
        assertEquals(1, launches)
    }

    @Test fun foregroundStartDenialOnlyRequestsActionForItsCurrentGeneration() {
        var current = JSONObject().put("generation", 20).put("phase", "Connecting").put("desiredOn", true)
        val restricted = mutableListOf<Long>()
        fun markDenied(generation: Long) {
            restricted += generation
            current.put("phase", "NeedsAction").put("reason", "os_start_restricted").put("resumeRequired", true)
        }
        assertTrue(reconcileForegroundVpn(20, { current }, consentResult = false,
            start = { throw IllegalStateException("Android foreground start restricted") }, onRestricted = ::markDenied))
        assertEquals(listOf(20L), restricted)
        assertEquals("Android отложил запуск VPN. Возобновите подключение.", vpnStatusLabel(current, true, false))
        assertFalse(reconcileForegroundVpn(20, { current }, consentResult = false,
            start = { error("The same generation needs explicit Connect") }, onRestricted = ::markDenied))

        current = JSONObject().put("generation", 21).put("phase", "Connecting").put("desiredOn", true)
        assertTrue(reconcileForegroundVpn(21, { current }, consentResult = false, start = {
            current = JSONObject().put("generation", 22).put("phase", "Off").put("desiredOn", false)
            throw IllegalStateException("Late platform rejection")
        }, onRestricted = ::markDenied))
        assertEquals(listOf(20L), restricted)
        assertEquals("Off", current.getString("phase"))
        assertFalse(current.getBoolean("desiredOn"))
        assertFalse(current.has("resumeRequired"))
    }

    @Test fun homeOffUsesOneLiveHeadingAndKeepsPolicyAndEngineDetails() {
        fun off() = JSONObject().put("phase", "Off").put("desiredOn", false)
            .put("engineStateKnown", true).put("engineActive", false)
        val current = mutableStateOf(off())
        val blocked = mutableStateOf(false)
        val available = mutableStateOf(true)
        compose.setContent {
            MaterialTheme {
                Column { VpnStatusSummary(current.value, available.value, blocked.value, showIntent = true) }
            }
        }
        val heading = compose.onNodeWithTag("vpn-intent")
        val detail = compose.onNodeWithTag("vpn-status")
        fun expectIdle() {
            heading.assertTextEquals("VPN выключен")
            assertEquals(LiveRegionMode.Polite, heading.fetchSemanticsNode().config[SemanticsProperties.LiveRegion])
            detail.assertDoesNotExist()
        }
        fun expectDetail(text: String) {
            heading.assertTextEquals("VPN выключен")
            assertFalse(heading.fetchSemanticsNode().config.contains(SemanticsProperties.LiveRegion))
            detail.assertTextEquals(text)
            assertEquals(LiveRegionMode.Polite, detail.fetchSemanticsNode().config[SemanticsProperties.LiveRegion])
        }
        fun revoked() = off().put("generation", 17L).put("reason", "vpn_permission_revoked")
        expectIdle()
        compose.runOnIdle { current.value = revoked().put("generation", "17") }
        expectIdle()
        compose.runOnIdle { current.value = revoked().put("phase", "Connecting") }
        expectIdle()
        assertEquals("Разрешение VPN отозвано", vpnStatusLabel(revoked(), true, false))
        assertEquals("Ожидаем конфигурацию от сервера", vpnStatusLabel(revoked(), true, true))
        compose.runOnIdle { current.value = revoked() }
        expectDetail("Android отозвал разрешение VPN. Чтобы вернуться к SYN443, нажмите «Подключиться».")
        compose.runOnIdle { current.value = revoked().put("engineActive", true) }
        expectDetail("Останавливаем VPN")
        compose.runOnIdle { current.value = revoked().put("engineStateKnown", false) }
        expectDetail("Проверяем состояние VPN")
        compose.runOnIdle {
            current.value = revoked()
            blocked.value = true
        }
        expectDetail("Ожидаем конфигурацию от сервера")
        compose.runOnIdle { current.value = revoked().put("pendingPolicyConnect", "f".repeat(43)) }
        expectDetail("Обновляем политику VPN")
        compose.runOnIdle {
            blocked.value = false
            current.value = off().put("engineActive", true)
        }
        expectDetail("Останавливаем VPN")
        compose.runOnIdle { current.value = off().put("engineStateKnown", false) }
        expectDetail("Проверяем состояние VPN")
        compose.runOnIdle { available.value = false }
        expectDetail("Состояние VPN временно недоступно")
        compose.runOnIdle {
            current.value = off()
            available.value = true
        }
        expectIdle()
        compose.runOnIdle {
            current.value = off().put("generation", 18L).put("reason", "user_stop")
                .put("events", org.json.JSONArray().put(revoked()))
        }
        expectIdle()
    }

    @Test fun statusRequiresCurrentEngineProofAndKeepsUnrecognizedIntentVisible() {
        val status = mutableStateOf(JSONObject())
        val available = mutableStateOf<Boolean?>(null)
        val policyBlocked = mutableStateOf(false)
        compose.setContent { MaterialTheme { VpnStatusSummary(status.value, available.value, policyBlocked.value) } }
        val label = compose.onNodeWithTag("vpn-status")
        fun expect(phase: String, desired: Boolean?, known: Boolean, active: Boolean, text: String) {
            compose.runOnIdle {
                available.value = true
                status.value = JSONObject().put("phase", phase).put("desiredOn", desired ?: JSONObject.NULL)
                    .put("engineStateKnown", known).put("engineActive", active)
            }
            label.assertTextEquals(text)
        }
        val checking = "Проверяем состояние VPN"
        label.assertTextEquals(checking)
        expect("Online", true, true, true, "Работает")
        expect("Online", true, false, true, checking)
        expect("Degraded", true, false, false, checking)
        expect("Degraded", true, true, true, "Частично работает")
        expect("Connecting", true, true, false, "Подключаемся")
        expect("BlockedByPolicy", true, false, false, "Доступ ограничен политикой")
        expect("Future", true, true, false, checking)
        expect("Off", true, true, false, checking)
        expect("NeedsUnlock", null, false, false, "Нужно разблокировать телефон")
        expect("Online", false, true, true, "Останавливаем VPN")
        expect("Off", false, false, false, checking)
        expect("", false, true, false, "Отключён")
        compose.runOnIdle { policyBlocked.value = true }
        label.assertTextEquals("Ожидаем конфигурацию от сервера")
        compose.runOnIdle { available.value = false }
        label.assertTextEquals("Состояние VPN временно недоступно")
    }

    @Test fun foregroundLabelsAreReadableAndNeverEchoUnknownReasons() {
        val expected = mapOf(
            "Starting" to "Подключаемся",
            "Connecting" to "Подключаемся",
            "Online" to "Работает",
            "Degraded" to "Частично работает",
            "NoNetwork" to "Ожидание сети",
            "Recovering" to "Восстанавливаем соединение",
            "NeedsAction" to "Требуется действие пользователя",
            "NeedsPermission" to "Нужно разрешение Android на VPN",
            "BlockedByPolicy" to "Доступ ограничен политикой",
            "NeedsLogin" to "Требуется вход в аккаунт",
            "NeedsUnlock" to "Нужно разблокировать телефон",
            "unknown_phase" to "Проверяем состояние VPN"
        )
        val status = JSONObject().put("desiredOn", true).put("engineActive", true)
            .put("engineStateKnown", true).put("reason", "unknown_reason")
        for ((phase, label) in expected) {
            assertEquals(label, vpnPhaseLabel(phase, "unknown_reason"))
            assertEquals(label, vpnStatusLabel(status.put("phase", phase), true, false))
        }
        assertEquals("Войдите в сеть Wi-Fi", vpnPhaseLabel("NoNetwork", "captive_portal"))
        assertEquals("Проверяем состояние VPN", vpnPhaseLabel(""))
    }

    @Test fun tileDistinguishesPortalLoginAndUnknownIntentWithoutACommandGuess() {
        val status = JSONObject().put("phase", "NoNetwork").put("desiredOn", true)
            .put("engineStateKnown", true).put("engineActive", true).put("reason", "captive_portal")
        fun expect(text: String) = assertEquals(text, vpnStatusLabel(status, true, status.hasBlockedAccountPolicy()))
        expect("Войдите в сеть Wi-Fi")
        assertEquals(true, vpnTileIntent(status))
        status.put("reason", "network_unavailable")
        expect("Ожидание сети")
        status.put("phase", "NeedsLogin")
        expect("Требуется вход в аккаунт")
        status.put("phase", "NeedsUnlock")
        expect("Нужно разблокировать телефон")
        assertNull(vpnTileIntent(status))
        status.put("phase", "Off").put("desiredOn", false).put("engineActive", false)
            .put("policy", JSONObject().put("source", "account").put("phase", "blocked"))
        assertEquals(false, vpnTileIntent(status))
        expect("Ожидаем конфигурацию от сервера")
        status.put("desiredOn", "false")
        assertNull(vpnTileIntent(status))
        assertNull(vpnTileIntent(null))
        expect("Проверяем состояние VPN")
        assertEquals("Состояние VPN временно недоступно", vpnStatusLabel(JSONObject(), false, false))
    }

    @Test fun portalGuidanceTracksLivePortalAndRespectsAndroidLockdown() {
        fun portal(lockdown: Boolean) = JSONObject().put("phase", "NoNetwork").put("reason", "captive_portal")
            .put("osPolicy", JSONObject().put("lockdown", lockdown))
        val status = mutableStateOf(portal(false))
        val available = mutableStateOf<Boolean?>(null)
        compose.setContent { MaterialTheme { VpnPortalGuidance(status.value, available.value) } }
        val guidance = compose.onNodeWithTag("wifi-portal-help")

        guidance.assertDoesNotExist()
        compose.runOnIdle { available.value = true }
        guidance.assertTextEquals("Откройте системное уведомление о входе в Wi-Fi. SYN443 продолжит подключение после входа.")
        compose.runOnIdle { status.value = portal(true) }
        guidance.assertTextEquals("Android блокирует подключения без VPN. Если системный вход в Wi-Fi недоступен, выберите другую сеть или обратитесь к администратору.")
        compose.runOnIdle { available.value = false }
        guidance.assertDoesNotExist()
        compose.runOnIdle {
            available.value = true
            status.value = portal(true).put("reason", "network_unavailable")
        }
        guidance.assertDoesNotExist()
        compose.runOnIdle { status.value = portal(true).put("phase", "Online") }
        guidance.assertDoesNotExist()
    }

    @Test fun tileRefreshTracksLiveVpnWithoutReopeningQuickSettings() {
        val tile = TileRefreshFixture()
        tile.refresh.startListening()
        tile.refresh.startListening()
        assertEquals(1, tile.reads)
        tile.finish(tileStatus(7L, "Connecting", true, false))
        assertEquals(VpnTilePresentation(Tile.STATE_ACTIVE, "Подключаемся"), tile.lastDisplay)
        assertEquals(1_500L, tile.nextDelay)
        tile.advance()
        tile.finish(tileStatus(7L, "Online", true, true))
        assertEquals(VpnTilePresentation(Tile.STATE_ACTIVE, "Работает"), tile.lastDisplay)
        assertEquals(6_000L, tile.nextDelay)
        tile.advance()
        tile.finish(tileStatus(7L, "NoNetwork", true, true))
        assertEquals(VpnTilePresentation(Tile.STATE_ACTIVE, "Ожидание сети"), tile.lastDisplay)
        tile.advance()
        tile.finish(tileStatus(7L, "Recovering", true, false))
        assertEquals(1_500L, tile.nextDelay)

        val displays = tile.displays.size
        repeat(8) {
            tile.advance()
            tile.finish(tileStatus(7L, "Recovering", true, false))
        }
        assertEquals(displays, tile.displays.size)
        assertEquals(6_000L, tile.nextDelay)
        tile.refresh.stopListening()
        assertNull(tile.nextDelay)
        assertNull(tile.inFlight)
    }

    @Test fun tileRefreshDropsLateReadsAcrossActionsAndListenerLifetimes() {
        val tile = TileRefreshFixture()
        tile.refresh.startListening()
        tile.finish(tileStatus(7L, "Online", true, true))
        tile.advance()
        tile.refresh.refresh(tileStatus(8L, "Off", false, true))
        assertEquals(2, tile.reads)
        assertNull(tile.nextDelay)
        assertEquals(VpnTilePresentation(Tile.STATE_INACTIVE, "Проверяем состояние VPN"), tile.lastDisplay)
        tile.finish(tileStatus(7L, "Online", true, true))
        assertEquals(3, tile.reads)
        assertEquals(VpnTilePresentation(Tile.STATE_INACTIVE, "Проверяем состояние VPN"), tile.lastDisplay)
        tile.finish(tileStatus(7L, "Online", true, true))
        assertEquals(VpnTilePresentation(Tile.STATE_UNAVAILABLE, "Состояние VPN временно недоступно"), tile.lastDisplay)
        tile.advance()

        tile.refresh.stopListening()
        tile.refresh.startListening()
        assertEquals(4, tile.reads)
        assertNull(tile.nextDelay)
        val before = tile.displays.size
        tile.finish(tileStatus(8L, "Online", true, true))
        assertEquals(5, tile.reads)
        assertEquals(before, tile.displays.size)
        tile.finish(tileStatus(8L, "Off", false, false))
        assertEquals(VpnTilePresentation(Tile.STATE_INACTIVE, "Отключён"), tile.lastDisplay)
        tile.advance()
        tile.refresh.stopListening()
        val closedDisplays = tile.displays.size
        tile.finish(tileStatus(9L, "Online", true, true))
        assertEquals(closedDisplays, tile.displays.size)
        assertEquals(6, tile.reads)
        assertNull(tile.nextDelay)
    }

    @Test fun tileRefreshRetriesUnappliedDisplayWhenAndroidTileAppears() {
        val tile = TileRefreshFixture()
        tile.canRender = false
        tile.refresh.startListening()
        val online = tileStatus(7L, "Online", true, true)
        tile.finish(online)
        assertEquals(2, tile.renderAttempts)
        assertTrue(tile.displays.isEmpty())

        tile.canRender = true
        tile.advance()
        tile.finish(online)
        assertEquals(3, tile.renderAttempts)
        assertEquals(VpnTilePresentation(Tile.STATE_ACTIVE, "Работает"), tile.lastDisplay)
        tile.advance()
        tile.finish(online)
        assertEquals(3, tile.renderAttempts)
    }

    private fun tileStatus(generation: Long, phase: String, on: Boolean, active: Boolean) =
        JSONObject().put("generation", generation).put("phase", phase).put("desiredOn", on)
            .put("engineStateKnown", true).put("engineActive", active)

    private class TileRefreshFixture {
        private var now = 0L
        private var scheduled: Pair<Runnable, Long>? = null
        var inFlight: ((JSONObject?) -> Unit)? = null
            private set
        var reads = 0
            private set
        var canRender = true
        var renderAttempts = 0
            private set
        val displays = mutableListOf<VpnTilePresentation>()
        val lastDisplay get() = displays.last()
        val nextDelay get() = scheduled?.second
        val refresh = VpnTileStatusRefresh(
            uptimeMs = { now },
            schedule = { task, delay ->
                assertNull(scheduled)
                scheduled = task to delay
            },
            unschedule = { if (scheduled?.first === it) scheduled = null },
            readStatus = {
                assertNull(inFlight)
                reads++
                inFlight = it
            },
            render = { display ->
                renderAttempts++
                if (canRender) displays += display
                canRender
            },
        )

        fun advance() {
            val (task, delay) = checkNotNull(scheduled)
            scheduled = null
            now += delay
            task.run()
        }

        fun finish(status: JSONObject?) {
            val callback = checkNotNull(inFlight)
            inFlight = null
            callback(status)
        }
    }

    @Test fun waitingPolicyConnectShowsCancelInTheAppAndTileWhileVpnRemainsOff() {
        val status = JSONObject().put("phase", "Off").put("desiredOn", false).put("engineActive", false)
            .put("pendingPolicyConnect", "f".repeat(43)).put("engineStateKnown", true)
        assertEquals(false, vpnTileIntent(status))
        assertEquals("disconnect", vpnTileCommand(status))
        assertEquals("Обновляем политику VPN", vpnStatusLabel(status, true, true))
        status.put("pendingPolicyConnectReady", false)
        assertNull(status.readyPolicyConnectId(activityResumed = true))
        status.put("pendingPolicyConnectReady", true)
        assertNull(status.readyPolicyConnectId(activityResumed = false))
        assertEquals("f".repeat(43), status.readyPolicyConnectId(activityResumed = true))
        var stops = 0
        compose.setContent {
            MaterialTheme { VpnPrimaryAction(false, true, { error("Repeated Connect") }, { stops++ }, waitingForPolicy = true) }
        }
        compose.onNodeWithTag("vpn-connect").assertDoesNotExist()
        compose.onNodeWithTag("vpn-disconnect").assertTextEquals("Отменить подключение").performClick()
        compose.runOnIdle { assertEquals(1, stops) }
    }

    @Test fun diagnosticsShowOnlyBoundedAccountRouteHistoryAsHistorical() {
        fun snapshot(source: String, count: Any) = JSONObject().put("policy", JSONObject()
            .put("managed", true).put("source", source).put("phase", "committed").put("historicalRouteFailures", count))
        val status = mutableStateOf(snapshot("account", 3))
        val shown = mutableStateOf(true)
        compose.setContent {
            MaterialTheme {
                Column {
                    VpnSnapshotDiagnostics(status.value, true, showRouteHistory = shown.value) { _, _ -> error("Unexpected command") }
                }
            }
        }
        val label = compose.onNodeWithTag("route-failure-history")
        label.assertTextEquals("Сохранено подтверждённых сбоев за последние 7 суток - 3")
        compose.runOnIdle { shown.value = false }
        label.assertDoesNotExist()
        compose.runOnIdle { shown.value = true }
        label.assertTextEquals("Сохранено подтверждённых сбоев за последние 7 суток - 3")
        compose.runOnIdle { status.value = snapshot("account", "3") }
        label.assertDoesNotExist()
        compose.runOnIdle { status.value = snapshot("account", 5_001) }
        label.assertDoesNotExist()
        compose.runOnIdle { status.value = snapshot("operator", 3) }
        label.assertDoesNotExist()
    }

    @Test fun diagnosticsDistinguishRollbackPermissionFromPanelReachabilityAndKeepFailuresVisible() {
        fun snapshot(policyPhase: String, confirmed: Boolean? = null, reason: String = "") = JSONObject()
            .put("phase", "Online").put("desiredOn", true).put("engineActive", true)
            .put("policy", JSONObject().put("managed", true).put("source", "account")
                .put("phase", policyPhase).put("reason", reason).put("rollbackLeaseConfirmed", confirmed))
        val state = mutableStateOf(snapshot("prepared", confirmed = true))
        compose.setContent {
            MaterialTheme {
                Column { VpnSnapshotDiagnostics(state.value, true) { _, _ -> error("Unexpected diagnostic command") } }
            }
        }
        val preflight = compose.onNodeWithTag("policy-rollback-preflight")
        val management = compose.onNodeWithTag("policy-management-preflight")
        val failure = compose.onNodeWithTag("policy-rollback-result")
        preflight.assertTextEquals("Срок разрешения на возврат покрывает проверку при запуске сейчас")
        management.assertTextEquals("Доступ к панели после изменения пока неизвестен")
        failure.assertDoesNotExist()

        compose.runOnIdle { state.value = snapshot("prepared", confirmed = false) }
        preflight.assertTextEquals("Возможность возврата к рабочей политике не подтверждена")
        compose.runOnIdle { state.value = snapshot("rolled_back", reason = "required_route_failed") }
        preflight.assertDoesNotExist()
        management.assertDoesNotExist()
        failure.assertTextEquals("Обязательный маршрут не прошёл проверку")
    }

    @Test fun diagnosticsHideCachedResultsAndActionsUntilTheControllerRecovers() {
        fun snapshot(generation: Int, routeState: String, policyPhase: String): JSONObject {
            val route = JSONObject().put("id", "synthetic-route").put("label", "Fixture").put("type", "direct")
                .put("configured", true).put("required", false).put("state", routeState).put("reason", "ok")
            return JSONObject().put("generation", generation).put("desiredOn", true).put("engineActive", true)
                .put("routeHealth", JSONObject().put("routes", JSONArray().put(route)))
                .put("policy", JSONObject().put("managed", true).put("source", "account").put("phase", policyPhase))
        }
        val model = mutableStateOf(VpnHomeStatus())
        val old = snapshot(1, "working", "active")
        compose.setContent {
            MaterialTheme {
                Column {
                    VpnPrimaryAction(model.value.status.opt("desiredOn") as? Boolean, model.value.available == true,
                        { error("No Connect was requested") }, { error("No Stop was requested") })
                    VpnSnapshotDiagnostics(model.value.status, model.value.available) { _, _ ->
                        error("No diagnostic command was requested")
                    }
                }
            }
        }
        val unknown = compose.onNodeWithTag("vpn-diagnostics-unknown")
        val route = compose.onNodeWithTag("route-1-state")
        val check = compose.onNodeWithTag("routes-check")
        val policy = compose.onNodeWithTag("policy-status")
        val stop = compose.onNodeWithTag("vpn-disconnect")
        unknown.assertTextEquals("Проверяем доступность диагностики")
        route.assertDoesNotExist()

        compose.runOnIdle { model.value = model.value.afterPoll(old) }
        route.assertTextEquals("Проверка назначенной цели успешна")
        check.assertIsEnabled()
        policy.assertTextEquals("Политика: active")

        compose.runOnIdle { model.value = model.value.awaitingPoll() }
        unknown.assertTextEquals("Проверяем доступность диагностики")
        route.assertDoesNotExist()
        stop.assertIsEnabled()

        compose.runOnIdle { model.value = model.value.afterPoll(null) }
        unknown.assertTextEquals("Текущая диагностика VPN недоступна")
        route.assertDoesNotExist()
        check.assertDoesNotExist()
        policy.assertDoesNotExist()
        stop.assertIsEnabled()
        compose.onNodeWithTag("vpn-system-settings").assertIsEnabled()

        compose.runOnIdle {
            model.value = model.value.afterPoll(old)
            // The command acknowledgement itself may include old diagnostic fields.
            val ack = JSONObject(old.toString()).put("generation", 2)
            model.value = model.value.afterIntent(ack)
            assertFalse(model.value.status.has("routeHealth"))
            assertFalse(model.value.status.has("engineActive"))
        }
        unknown.assertTextEquals("Проверяем доступность диагностики")
        route.assertDoesNotExist()
        stop.assertIsEnabled()

        compose.runOnIdle { model.value = model.value.afterPoll(old) }
        unknown.assertTextEquals("Текущая диагностика VPN недоступна")
        route.assertDoesNotExist()
        stop.assertIsEnabled()

        compose.runOnIdle { model.value = model.value.afterPoll(snapshot(2, "stale", "refreshing")) }
        unknown.assertDoesNotExist()
        route.assertTextEquals("Результат устарел")
        check.assertIsEnabled()
        policy.assertTextEquals("Политика: refreshing")

        compose.runOnIdle {
            model.value = model.value.afterIntent(JSONObject().put("generation", 3).put("desiredOn", false))
        }
        stop.assertDoesNotExist()
        compose.onNodeWithTag("vpn-connect").assertIsNotEnabled()
        unknown.assertTextEquals("Проверяем доступность диагностики")
        route.assertDoesNotExist()
    }

    @Test fun statusAcceptsOnlyTypedCurrentGenerationsOrExplicitLockedBoot() {
        val initial = JSONObject().put("generation", 0).put("desiredOn", false)
        assertEquals(true, VpnHomeStatus().afterPoll(initial).available)
        val active = JSONObject().put("phase", "Online").put("generation", 3).put("desiredOn", true)
        val state = VpnHomeStatus().afterPoll(active)
        for (bad in listOf(null, JSONObject.NULL, -1, 2, "3", 3.0, true)) {
            val reply = JSONObject(active.toString()).put("generation", bad)
            val rejected = state.afterPoll(reply)
            assertEquals(false, rejected.available)
            assertSame(active, rejected.status)
            assertSame(state, state.afterIntent(reply))
        }
        for (missing in listOf("generation", "desiredOn", "desiredOnKnown", "reason")) {
            val malformed = LifecycleAccess.lockedStatus().apply { remove(missing) }
            assertEquals(false, state.afterPoll(malformed).available)
        }
        val locked = state.afterPoll(LifecycleAccess.lockedStatus())
        assertEquals(true, locked.available)
        assertEquals("Нужно разблокировать телефон", vpnStatusLabel(locked.status, locked.available, false))
        assertNull(vpnTileIntent(locked.status))
        assertEquals(false, locked.afterPoll(JSONObject(active.toString()).put("generation", 2L)).available)
        val unlocked = locked.afterPoll(JSONObject(active.toString()).put("generation", Int.MAX_VALUE.toLong() + 1))
        assertEquals(true, unlocked.available)
        assertTrue(unlocked.status.getBoolean("desiredOn"))
    }

    @Test fun startRequiresKnownReadyStateAndStopDoesNotRequireReadiness() {
        val intent = mutableStateOf<Boolean?>(null)
        val ready = mutableStateOf(false)
        val commands = mutableListOf<String>()
        compose.setContent {
            MaterialTheme {
                VpnPrimaryAction(intent.value, ready.value, { commands.add("connect") }, { commands.add("disconnect") })
            }
        }
        val connect = compose.onNodeWithTag("vpn-connect")
        val stop = compose.onNodeWithTag("vpn-disconnect")
        connect.assertIsNotEnabled()
        stop.assertDoesNotExist()
        compose.runOnIdle { intent.value = false }
        connect.assertIsNotEnabled()
        compose.runOnIdle { ready.value = true }
        connect.assertIsEnabled().performClick()
        compose.runOnIdle {
            intent.value = true
            ready.value = false
        }
        connect.assertDoesNotExist()
        stop.assertIsEnabled().performClick()
        compose.runOnIdle { assertEquals(listOf("connect", "disconnect"), commands) }
    }
}
