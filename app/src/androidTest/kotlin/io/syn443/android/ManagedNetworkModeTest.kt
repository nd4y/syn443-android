package io.syn443.android

import android.os.SystemClock
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createComposeRule
import io.syn443.android.vpn.ManagedNetworkMode
import io.syn443.android.vpn.OperatorNetworkMode
import io.syn443.android.vpn.NetworkModeControls
import io.syn443.decision.NetworkMode
import io.syn443.policy.NetworkModePolicy
import io.syn443.policy.Policy
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test

class ManagedNetworkModeTest {
    @get:Rule val ui = createComposeRule()
    private val scope=ManagedNetworkMode.Scope(7,5,"native","config","authority",1)
    private val rule=NetworkModePolicy.parse(Policy.json.parseToJsonElement(
        """{"preferredMode":"HOME_WIFI","userModes":["WIFI","HOME_WIFI"],"maxOverrideMinutes":30}"""),true)

    private val cellular = NetworkModePolicy.parse(Policy.json.parseToJsonElement(
        """{"preferredMode":"AUTO","userModes":["CELLULAR","CELLULAR_RESTRICTED"],"maxOverrideMinutes":30}"""), false)

    @Test fun durationOnlyEditsPreserveAssignedHomeAndAutomaticRestrictedCellularModes() {
        val state = ManagedNetworkMode()
        val home = checkNotNull(state.observe(scope, rule, NetworkMode.HOME_WIFI, 1, 100_000))
        val restricted = checkNotNull(state.observe(scope.copy(epoch = 6), cellular,
            NetworkMode.CELLULAR_RESTRICTED, 2, 100_000))
        val report = mutableStateOf(home.json())
        val requests = mutableListOf<Triple<String, String, Int>>()
        ui.setContent { NetworkModeControls(report.value) { stamp, mode, minutes ->
            requests += Triple(stamp, mode, minutes)
        } }
        for ((view, origin) in listOf(home to "Назначено администратором", restricted to "Определено автоматически")) {
            ui.runOnIdle { report.value = view.json() }
            ui.onNodeWithTag("effective-network-mode").assertTextContains(origin, substring = true)
            ui.onNodeWithTag("choose-network-mode").performClick()
            ui.onNodeWithTag("mode-choice-${view.effective.name}").assertIsSelected()
            ui.onNodeWithTag("mode-choice-${view.allowed.first().name}").assertIsNotSelected()
            ui.onNodeWithTag("mode-duration").performTextReplacement("7")
            ui.onNodeWithTag("mode-confirm").performClick()
        }
        ui.runOnIdle { assertEquals(listOf(Triple(home.stamp, "HOME_WIFI", 7),
            Triple(restricted.stamp, "CELLULAR_RESTRICTED", 7)), requests) }
    }

    @Test fun unavailableCurrentChoiceRequiresExplicitSelectionAndCancelDropsTheDraft() {
        val policy = NetworkModePolicy.parse(Policy.json.parseToJsonElement(
            """{"preferredMode":"CELLULAR_RESTRICTED","userModes":["CELLULAR"],"maxOverrideMinutes":10}"""), false)
        val view = checkNotNull(ManagedNetworkMode().observe(scope, policy, NetworkMode.CELLULAR, 1, 100_000))
        val requests = mutableListOf<Triple<String, String, Int>>()
        ui.setContent { NetworkModeControls(view.json()) { stamp, mode, minutes ->
            requests += Triple(stamp, mode, minutes)
        } }
        repeat(2) { attempt ->
            ui.onNodeWithTag("choose-network-mode").performClick()
            ui.onNodeWithTag("mode-choice-CELLULAR_RESTRICTED").assertDoesNotExist()
            ui.onNodeWithTag("mode-choice-CELLULAR").assertIsNotSelected()
            ui.onNodeWithTag("mode-confirm").assertIsNotEnabled()
            ui.onNodeWithTag("mode-choice-CELLULAR").performClick()
            ui.onNodeWithTag("mode-choice-CELLULAR").assertIsSelected()
            if (attempt == 0) {
                ui.onNodeWithTag("mode-duration").performTextReplacement("3")
                ui.onNodeWithTag("mode-cancel").performClick()
                ui.runOnIdle { assertTrue(requests.isEmpty()) }
            } else ui.onNodeWithTag("mode-confirm").performClick()
        }
        ui.runOnIdle { assertEquals(listOf(Triple(view.stamp, "CELLULAR", 10)), requests) }
    }

    @Test fun detectorChangeAndNetworkReplacementDismissStaleDialogsAndRejectLateCommands() {
        val state = ManagedNetworkMode()
        fun observe(mode: NetworkMode, epoch: Long, time: Long) =
            checkNotNull(state.observe(scope.copy(epoch = epoch), cellular, mode, time, 100_000))
        val first = observe(NetworkMode.CELLULAR, 5, 1)
        val report = mutableStateOf(first.json())
        ui.setContent { NetworkModeControls(report.value) { _, _, _ -> error("stale command") } }
        ui.onNodeWithTag("choose-network-mode").performClick()
        ui.onNodeWithTag("mode-choice-CELLULAR_RESTRICTED").performClick()
        val poll = observe(NetworkMode.CELLULAR, 5, 2)
        assertEquals(first.stamp, poll.stamp)
        ui.runOnIdle { report.value = poll.json() }
        ui.onNodeWithTag("mode-choice-CELLULAR_RESTRICTED").assertIsSelected()
        val restricted = observe(NetworkMode.CELLULAR_RESTRICTED, 5, 3)
        assertEquals(first.allowed, restricted.allowed)
        assertNotEquals(first.stamp, restricted.stamp)
        assertFalse(state.choose(restricted, first.stamp, "CELLULAR", 2, 3))
        ui.runOnIdle { report.value = restricted.json() }
        ui.onNodeWithTag("mode-confirm").assertDoesNotExist()
        ui.onNodeWithTag("choose-network-mode").performClick()
        ui.onNodeWithTag("mode-choice-CELLULAR_RESTRICTED").assertIsSelected()
        val replacement = observe(NetworkMode.CELLULAR_RESTRICTED, 6, 4)
        assertFalse(state.choose(replacement, restricted.stamp, "CELLULAR", 2, 4))
        ui.runOnIdle { report.value = replacement.json() }
        ui.onNodeWithTag("mode-confirm").assertDoesNotExist()
    }

    @Test fun clearingManualCellularChoiceIgnoresInvalidDraftAndRestoresDetection() {
        val state = ManagedNetworkMode()
        val now = SystemClock.elapsedRealtime()
        fun read() = checkNotNull(state.observe(scope, cellular, NetworkMode.CELLULAR,
            SystemClock.elapsedRealtime(), now + 900_000))
        val automatic = read()
        assertTrue(state.choose(automatic, automatic.stamp, "CELLULAR_RESTRICTED", 10, SystemClock.elapsedRealtime()))
        val manual = read()
        val report = mutableStateOf(manual.json())
        val requests = mutableListOf<Triple<String, String, Int>>()
        ui.setContent { NetworkModeControls(report.value) { stamp, mode, minutes ->
            requests += Triple(stamp, mode, minutes)
            assertTrue(state.choose(manual, stamp, mode, minutes, SystemClock.elapsedRealtime()))
            report.value = read().json()
        } }
        ui.onNodeWithTag("effective-network-mode").assertTextContains("Выбрано вручную", substring = true)
        ui.onNodeWithTag("choose-network-mode").performClick()
        ui.onNodeWithTag("mode-choice-CELLULAR_RESTRICTED").assertIsSelected()
        ui.onNodeWithTag("mode-duration").performTextReplacement("0")
        ui.onNodeWithTag("mode-confirm").assertIsNotEnabled()
        ui.onNodeWithTag("mode-clear").performScrollTo().performClick()
        ui.onNodeWithTag("effective-network-mode").assertTextEquals("Мобильная сеть · Определено автоматически")
        ui.runOnIdle { assertEquals(listOf(Triple(manual.stamp, "AUTO", 0)), requests) }
    }

    @Test fun operatorModeReceiptRequiresCurrentAllowedChoiceAndFreshObservation() {
        val state = ManagedNetworkMode()
        val status = org.json.JSONObject().put("desiredOn", true).put("generation", 7).put("networkEpoch", 5)
        fun view(at: Long) = checkNotNull(state.observe(scope, rule, NetworkMode.HOME_WIFI, at, 120_000))
        val first = view(1)
        val report = OperatorNetworkMode.observe(status, first.json().put("private", "local-fixture"), 1)
        assertFalse(report.has("private"))
        fun rejected(argument: String) {
            var called = false
            assertThrows(IllegalArgumentException::class.java) {
                OperatorNetworkMode.request(report, argument) { _, _, _ -> called = true; true }
            }
            assertFalse(called)
        }
        rejected(first.stamp + ":WIFI:31")
        rejected(first.stamp + ":CELLULAR:1")
        rejected(first.stamp + ":AUTO:0")
        rejected("00000000-0000-0000-0000-000000000000:WIFI:1")
        val receipt = OperatorNetworkMode.request(report, first.stamp + ":WIFI:2") { stamp, mode, duration ->
            state.choose(first, stamp, mode, duration, 1)
        }
        assertTrue(receipt.getBoolean("admitted"))
        assertFalse(receipt.has("effective"))
        val current = view(2)
        val manual = OperatorNetworkMode.observe(status, current.json(), 2)
        assertEquals("WIFI", manual.getString("effective"))
        assertEquals("manual", manual.getString("source"))
        assertEquals(119_998L, manual.getLong("remainingMs"))
        assertEquals("unavailable", OperatorNetworkMode.observe(status, current.json(), 120_000).getString("state"))
        OperatorNetworkMode.request(manual, current.stamp + ":AUTO:0") { stamp, mode, duration ->
            state.choose(current, stamp, mode, duration, 2)
        }
        assertEquals("assigned", view(3).source)
    }

    @Test fun userChoicePrecedesAssignmentAndExpiresAtTheExactMonotonicBoundary() {
        val state=ManagedNetworkMode()
        fun read(now:Long,mode:NetworkMode=NetworkMode.HOME_WIFI)=checkNotNull(state.observe(scope,rule,mode,now,200_000))
        val assigned=read(1000)
        assertEquals("assigned",assigned.source)
        assertFalse(state.choose(assigned,assigned.stamp,"WIFI",31,1000))
        assertTrue(state.choose(assigned,assigned.stamp,"WIFI",1,1000))
        assertFalse(state.choose(assigned,assigned.stamp,"WIFI",1,1000))
        assertEquals(NetworkMode.WIFI,read(60_999).effective)
        assertEquals("manual",read(60_999).source)
        assertEquals(61_000L,read(60_999).until)
        assertEquals(NetworkMode.HOME_WIFI,read(61_000).effective)
        val guest=read(61_001,NetworkMode.WIFI)
        assertEquals("automatic",guest.source)
        assertEquals(listOf(NetworkMode.WIFI),guest.allowed)
        assertFalse(state.choose(guest,guest.stamp,"HOME_WIFI",1,61_001))
    }

    @Test fun changedPhysicalNetworkAuthorityOrExpiredLeaseRetireTheChoiceAndItsCommands() {
        for(replacement in listOf(scope.copy(epoch=6),scope.copy(authority="changed"),scope.copy(engine="replacement"),scope.copy(contentHash="new"))) {
            val state=ManagedNetworkMode()
            fun read(context:ManagedNetworkMode.Scope,now:Long)=state.observe(context,rule,NetworkMode.HOME_WIFI,now,120_000)
            val original=checkNotNull(read(scope,1))
            assertTrue(state.choose(original,original.stamp,"WIFI",20,1))
            val manual=checkNotNull(read(scope,2))
            assertEquals(120_000L,manual.until)
            val next=checkNotNull(read(replacement,3))
            assertEquals("assigned",next.source)
            assertFalse(state.choose(next,manual.stamp,"WIFI",20,4))
            assertNull(read(replacement,120_000))
        }
    }

    @Test fun screenShowsAssignedSourceAndAcceptsOnlyThePermittedDurationAndMode() {
        val state=ManagedNetworkMode()
        val view=checkNotNull(state.observe(scope,rule,NetworkMode.WIFI,1000,200_000))
        var request:Triple<String,String,Int>?=null
        ui.setContent {NetworkModeControls(view.json()){stamp,mode,minutes->request=Triple(stamp,mode,minutes)}}
        ui.onNodeWithTag("effective-network-mode").assertTextContains("Определено автоматически",substring=true)
        ui.onNodeWithTag("choose-network-mode").performClick()
        ui.onNodeWithTag("mode-choice-HOME_WIFI").assertDoesNotExist()
        ui.onNodeWithTag("mode-duration").performTextReplacement("31")
        ui.onNodeWithTag("mode-confirm").assertIsNotEnabled()
        ui.onNodeWithTag("mode-duration").performTextReplacement("1")
        ui.onNodeWithTag("mode-confirm").performClick()
        ui.runOnIdle {assertEquals(Triple(view.stamp,"WIFI",1),request)}
    }
}
