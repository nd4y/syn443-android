package io.syn443.android

import android.net.LinkProperties
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertHasNoClickAction
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.assertTextEquals
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithTag
import io.syn443.android.vpn.PhysicalLinkDetails
import io.syn443.android.vpn.PhysicalLinkFamilies
import io.syn443.android.vpn.PhysicalLinkReport
import io.syn443.android.vpn.VpnHomeStatus
import io.syn443.android.vpn.VpnSnapshotDiagnostics
import io.syn443.android.vpn.VpnStatusSummary
import io.syn443.recovery.PhysicalCandidate
import io.syn443.recovery.PhysicalTransport
import java.net.InetAddress
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test

class PhysicalLinkDetailsTest {
    @get:Rule val compose = createComposeRule()

    @Test fun familyFactsExcludeLinkLocalAndKeepAddressAndDefaultRouteSeparate() {
        fun ips(vararg values: String) = values.map(InetAddress::getByName)
        assertEquals(PhysicalLinkFamilies(false, false, false, false), PhysicalLinkFamilies.observe(LinkProperties()))
        val link = PhysicalLinkFamilies.summarize(
            ips("192.0.2.2", "fe80::1", "::1", "::", "ff02::1"), ips("::"))
        assertEquals(PhysicalLinkFamilies(true, false, false, true), link)
        val internalV6 = PhysicalLinkFamilies.summarize(ips("fd00::1"), ips("0.0.0.0"))
        assertEquals(PhysicalLinkFamilies(false, true, true, false), internalV6)
        val report = PhysicalLinkReport(9, PhysicalTransport.WIFI, link)
        assertNull(report.forStatus(8))
        assertNull(report.forStatus(10))
        val current = requireNotNull(report.forStatus(9))
        assertEquals(setOf("transport", "ipv4Address", "ipv4Default", "ipv6Address", "ipv6Default"), current.keys().asSequence().toSet())
        assertEquals("WIFI", current.getString("transport"))
        assertTrue(current.getBoolean("ipv4Address"))
        assertFalse(current.getBoolean("ipv6Address"))
    }

    @Test fun wifiFactsFollowOnlyTheirCurrentPhysicalLink() {
        val facts = PhysicalLinkFamilies(true, true, false, false)
        val wifi = PhysicalCandidate(42, PhysicalTransport.WIFI, validated = false, captive = false, metered = true)
        val initial = PhysicalLinkReport(9, wifi, facts)
        val changed = PhysicalLinkReport(10, wifi.copy(validated = true, metered = false), facts)
        assertNull(initial.forStatus(10))
        assertNull(changed.forStatus(9))
        val before = checkNotNull(initial.forStatus(9))
        assertEquals(setOf("transport", "ipv4Address", "ipv4Default", "ipv6Address", "ipv6Default",
            "androidValidated", "metered"), before.keys().asSequence().toSet())
        assertEquals(false, before.opt("androidValidated"))
        assertEquals(true, before.opt("metered"))
        val after = checkNotNull(changed.forStatus(10))
        assertEquals(true, after.opt("androidValidated"))
        assertEquals(false, after.opt("metered"))
        for (transport in listOf(PhysicalTransport.CELLULAR, PhysicalTransport.OTHER)) {
            val other = PhysicalLinkReport(11, wifi.copy(transport = transport), facts)
            val snapshot = checkNotNull(other.forStatus(11))
            assertFalse(snapshot.has("androidValidated"))
            assertFalse(snapshot.has("metered"))
        }
    }

    @Test fun wifiDetailsHideInvalidValuesAndDisappearOnTransportChange() {
        fun link(transport: String, validated: Any, metered: Any) =
            JSONObject().put("transport", transport).put("androidValidated", validated).put("metered", metered)
        val current = mutableStateOf<JSONObject?>(link("WIFI", false, true))
        compose.setContent { Column { PhysicalLinkDetails(current.value) } }
        val validation = compose.onNodeWithTag("physical-wifi-validation")
        val billing = compose.onNodeWithTag("physical-wifi-metered")
        validation.assertTextEquals("Android пока не подтвердил доступ в интернет по Wi-Fi")
        billing.assertTextEquals("Android считает эту сеть лимитной")
        compose.runOnIdle { current.value = link("WIFI", true, false) }
        validation.assertTextEquals("Android подтвердил доступ в интернет по Wi-Fi")
        billing.assertTextEquals("Android не считает эту сеть лимитной")
        for (other in listOf(link("CELLULAR", true, false), link("WIFI", "true", 1),
            JSONObject().put("transport", "WIFI"), null)) {
            compose.runOnIdle { current.value = other }
            validation.assertDoesNotExist()
            billing.assertDoesNotExist()
        }
    }

    @Test fun lostPhysicalLinkRemovesFamilyFactsFromVisibleDiagnostics() {
        val facts = PhysicalLinkFamilies(true, true, false, false)
        val current = mutableStateOf<JSONObject?>(PhysicalLinkReport(3, PhysicalTransport.WIFI, facts).forStatus(3))
        compose.setContent { Column { PhysicalLinkDetails(current.value) } }
        compose.onNodeWithTag("physical-link-transport").assertTextContains("Wi-Fi", substring = true)
        compose.onNodeWithTag("physical-link-ipv4").assertTextContains("есть адрес и маршрут", substring = true)
        compose.onNodeWithTag("physical-link-ipv6").assertTextContains("нет адреса и маршрута", substring = true)
        compose.runOnIdle { current.value = null }
        compose.onNodeWithTag("physical-link-ipv4").assertDoesNotExist()
        compose.onNodeWithTag("physical-link-ipv6").assertDoesNotExist()
        compose.onNodeWithTag("physical-link-pending").assertExists()
    }
    @Test fun overlayOverlapOnlyAppearsForCurrentWifiAndBooleanEvidence() {
        fun link(transport: String, value: Any) = JSONObject().put("transport", transport).put("netBirdWifiOverlap", value)
        val current = mutableStateOf<JSONObject?>(link("WIFI", true))
        compose.setContent { Column { PhysicalLinkDetails(current.value) } }
        val warning = compose.onNodeWithTag("physical-netbird-overlap")
        warning.assertTextContains("NetBird и Wi-Fi", substring = true)
        for (changed in listOf(link("CELLULAR", true), link("WIFI", "true"), link("WIFI", false), null)) {
            compose.runOnIdle { current.value = changed }
            warning.assertDoesNotExist()
        }
    }

    private fun overlapSnapshot(generation: Int = 8, phase: String = "Connecting") = JSONObject()
        .put("generation", generation).put("phase", phase).put("desiredOn", true).put("networkEpoch", 11)
        .put("engineStateKnown", true).put("engineActive", phase == "Online")
        .put("netBirdWifiOverlap", true)

    @Test fun overlayOverlapSummaryWarnsBeforeActivationWithoutActions() {
        val current = mutableStateOf(overlapSnapshot(phase = "Starting"))
        compose.setContent {
            MaterialTheme { Column { VpnStatusSummary(current.value, true, false, showIntent = true) } }
        }
        val warning = compose.onNodeWithTag("vpn-netbird-overlap")
        warning.assertIsDisplayed().assertHasNoClickAction()
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.LiveRegion, LiveRegionMode.Polite))
            .assertTextEquals("Маршруты NetBird и Wi-Fi пересекаются. Некоторые устройства в локальной сети могут быть недоступны.")
        for (phase in listOf("Connecting", "Recovering", "Online")) {
            compose.runOnIdle { current.value = overlapSnapshot(phase = phase) }
            warning.assertIsDisplayed()
        }
    }

    @Test fun overlayOverlapSummaryDropsStalePollsAndDetachedNetworks() {
        val old = overlapSnapshot()
        val model = mutableStateOf(VpnHomeStatus().afterPoll(old))
        compose.setContent {
            Column { VpnStatusSummary(model.value.status, model.value.available, false, showIntent = true) }
        }
        val warning = compose.onNodeWithTag("vpn-netbird-overlap")
        warning.assertExists()
        compose.runOnIdle { model.value = model.value.awaitingPoll() }
        warning.assertDoesNotExist()
        compose.runOnIdle { model.value = model.value.afterPoll(old) }
        warning.assertExists()
        compose.runOnIdle { model.value = model.value.afterPoll(null) }
        warning.assertDoesNotExist()
        compose.runOnIdle { model.value = model.value.afterIntent(overlapSnapshot(9)) }
        warning.assertDoesNotExist()
        compose.runOnIdle { model.value = model.value.afterPoll(old) }
        warning.assertDoesNotExist()
        compose.runOnIdle { model.value = model.value.afterPoll(overlapSnapshot(9)) }
        warning.assertExists()
        compose.runOnIdle {
            model.value = model.value.afterPoll(overlapSnapshot(9).apply { remove("netBirdWifiOverlap") })
        }
        warning.assertDoesNotExist()
        compose.runOnIdle { model.value = model.value.afterPoll(overlapSnapshot(9, "Recovering")) }
        warning.assertExists()
        compose.runOnIdle { model.value = model.value.afterPoll(overlapSnapshot(9, "NoNetwork").put("networkEpoch", 12)) }
        warning.assertDoesNotExist()
        // The generation is still current, but the reply describes a lost Wi-Fi.
        compose.runOnIdle { model.value = model.value.afterPoll(overlapSnapshot(9)) }
        warning.assertDoesNotExist()
        compose.runOnIdle { model.value = model.value.afterPoll(overlapSnapshot(9, "Online").put("networkEpoch", 13L)) }
        warning.assertExists()
        compose.runOnIdle { model.value = model.value.afterPoll(overlapSnapshot(10, "NoNetwork")) }
        warning.assertDoesNotExist()
    }

    @Test fun overlayOverlapSummaryRejectsInactiveAndMalformedSnapshots() {
        val current = mutableStateOf(overlapSnapshot())
        compose.setContent { Column { VpnStatusSummary(current.value, true, false) } }
        val warning = compose.onNodeWithTag("vpn-netbird-overlap")
        warning.assertExists()
        for (invalid in listOf(
            overlapSnapshot().put("desiredOn", false),
            overlapSnapshot().put("desiredOn", "true"),
            overlapSnapshot(phase = "Off"),
            overlapSnapshot(phase = "NeedsUnlock"),
            overlapSnapshot().put("generation", "8"),
            overlapSnapshot().put("networkEpoch", "11"),
            overlapSnapshot().put("networkEpoch", JSONObject.NULL),
            overlapSnapshot().put("resumeRequired", true),
            overlapSnapshot().put("resumeRequired", "false"),
            overlapSnapshot().put("netBirdWifiOverlap", "true"),
            overlapSnapshot().put("netBirdWifiOverlap", false),
            overlapSnapshot().put("netBirdWifiOverlap", JSONObject.NULL),
        )) {
            compose.runOnIdle { current.value = invalid }
            warning.assertDoesNotExist()
        }
    }

    @Test fun overlayOverlapDiagnosticsPreserveLegacyWarningWithoutDuplicates() {
        val link = JSONObject().put("transport", "WIFI").put("netBirdWifiOverlap", true)
        val current = mutableStateOf(overlapSnapshot(phase = "Online").put("physicalLink", link))
        val expanded = mutableStateOf(false)
        compose.setContent {
            MaterialTheme {
                Column {
                    VpnStatusSummary(current.value, true, false, showIntent = true)
                    if (expanded.value) VpnSnapshotDiagnostics(current.value, true) { _, _ ->
                        error("Unexpected diagnostic command")
                    }
                }
            }
        }
        val summary = compose.onNodeWithTag("vpn-netbird-overlap")
        val detail = compose.onNodeWithTag("physical-netbird-overlap")
        summary.assertIsDisplayed()
        compose.runOnIdle { expanded.value = true }
        compose.onNodeWithTag("physical-link-transport").assertExists()
        summary.assertIsDisplayed()
        detail.assertDoesNotExist()
        compose.onAllNodesWithText("NetBird и Wi-Fi", substring = true).assertCountEquals(1)
        compose.runOnIdle {
            current.value = overlapSnapshot(phase = "Online").put("physicalLink", link).apply { remove("netBirdWifiOverlap") }
        }
        summary.assertDoesNotExist()
        detail.assertExists()
        for (invalid in listOf(
            overlapSnapshot(phase = "Online").put("resumeRequired", true),
            overlapSnapshot(phase = "Online").put("networkEpoch", "11"),
            overlapSnapshot(0, "Online"),
        )) {
            compose.runOnIdle {
                current.value = invalid.put("physicalLink", link).apply { remove("netBirdWifiOverlap") }
            }
            summary.assertDoesNotExist()
            detail.assertDoesNotExist()
        }
        compose.runOnIdle { current.value = overlapSnapshot(phase = "NoNetwork").put("physicalLink", link) }
        compose.onAllNodesWithText("NetBird и Wi-Fi", substring = true).assertCountEquals(0)
    }

    @Test fun homeProofStatusRequiresCurrentWiFiObservation() {
        val current=mutableStateOf<org.json.JSONObject?>(org.json.JSONObject().put("transport","WIFI").put("homeProof","verified"))
        compose.setContent { Column { PhysicalLinkDetails(current.value) } }
        compose.onNodeWithTag("physical-home-proof").assertTextContains("подтверждён по TLS",substring=true)
        compose.runOnIdle { current.value=org.json.JSONObject().put("transport","WIFI").put("homeProof","unconfirmed") }
        compose.onNodeWithTag("physical-home-proof").assertTextContains("не подтверждён",substring=true)
        compose.runOnIdle { current.value=org.json.JSONObject().put("transport","OTHER").put("homeProof","verified") }
        compose.onNodeWithTag("physical-home-proof").assertDoesNotExist()
        compose.runOnIdle { current.value=null };compose.onNodeWithTag("physical-home-proof").assertDoesNotExist()
    }
}
