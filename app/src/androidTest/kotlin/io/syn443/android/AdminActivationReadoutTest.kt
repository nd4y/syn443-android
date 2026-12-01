package io.syn443.android

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createComposeRule
import io.syn443.android.admin.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test

/** Synthetic already-authorized read models only. No real account, transport,
 * publication, VPN command, settings or connectivity probe is used. */
class AdminActivationReadoutTest {
    @get:Rule val compose=createComposeRule()
    private fun report(state:String="reported",outcome:String="committed",policy:Long=15,active:Long=policy)=
        JSONObject().put("state",state).put("policyRevision",policy).put("outcome",outcome)
            .put("activePolicyRevision",active).put("receivedAtMs",1000)
    private fun configuration(activation:JSONObject=report(),link:String="matches_desired")=
        JSONObject().put("device","device-a").put("revision",7).put("policyRevision",15)
            .put("publicationSource",link).put("activation",activation)
    private fun scroll(tag:String)=compose.onNodeWithTag("admin-content").performScrollToNode(hasTestTag(tag))

    @Test fun reportedOutcomesRetainIssuedReportedAndActivePolicyRevisionDomains() {
        for(outcome in listOf("committed","degraded","rolled_back")) {
            val active=if(outcome=="rolled_back")12L else 15L
            val decoded=AdminActivationReadout.decode(15,report(outcome=outcome,active=active))
            assertEquals(AdminActivationState.REPORTED,decoded.state)
            assertEquals(15L,decoded.reportedPolicyRevision)
            assertEquals(active,decoded.activePolicyRevision)
            assertEquals(when(outcome) {
                "committed"->AdminActivationOutcome.COMMITTED
                "degraded"->AdminActivationOutcome.DEGRADED
                else->AdminActivationOutcome.ROLLED_BACK
            },decoded.outcome)
        }
        val zero=AdminActivationReadout.decode(15,report(outcome="rolled_back",active=0))
        assertEquals(0L,zero.activePolicyRevision)
        assertEquals("Ревизия отчёта: 15. Активная политика по отчёту: отсутствует.",zero.revisionsText)
        assertEquals("Применение по отчёту: выполнен откат.",zero.statusText)
        assertEquals("AdminActivationReadout([redacted])",zero.toString())
    }

    @Test fun missingAwaitingUnissuedAndHistoricalReportsNeverBecomeCurrentSuccess() {
        assertEquals(AdminActivationState.UNKNOWN,AdminActivationReadout.decode(15,null).state)
        for((issued,state) in listOf(0L to "not_issued",15L to "awaiting_report")) {
            val value=AdminActivationReadout.decode(issued,JSONObject().put("state",state).put("activePolicyRevision",0))
            assertEquals(if(issued==0L)AdminActivationState.NOT_ISSUED else AdminActivationState.AWAITING_REPORT,value.state)
            assertNull(value.reportedPolicyRevision);assertNull(value.activePolicyRevision)
        }
        for(policy in listOf(12L,15L)) {
            val old=AdminActivationReadout.decode(15,report(state="historical",policy=policy))
            assertEquals(AdminActivationState.HISTORICAL,old.state)
            assertTrue(old.statusText.startsWith("Исторический отчёт:"))
        }
    }

    @Test fun malformedMetadataStaysUnknownWithoutCoercionOrRemoteText() {
        val secret="synthetic-unsupported-status"
        val invalid=listOf(
            report().put("state",secret),report().put("outcome",secret),report().put("extra",secret),
            report().put("policyRevision","15"),report().put("activePolicyRevision",15.0),
            report().put("receivedAtMs",true),report().put("receivedAtMs",0),
            report().put("policyRevision",16),report().put("activePolicyRevision",14),
            report(outcome="rolled_back",active=15),report(outcome="rolled_back",active=16),
            report().put("activePolicyRevision",-1),report().put("policyRevision",9_007_199_254_740_992L),
            JSONObject().put("state","reported"),report().put("outcome",JSONObject.NULL),
            JSONObject().put("state","awaiting_report").put("activePolicyRevision",0).put("policyRevision",1)
        )
        for(value in invalid) {
            val decoded=AdminActivationReadout.decode(15,value)
            assertEquals(AdminActivationState.UNKNOWN,decoded.state)
            assertNull(decoded.reportedPolicyRevision);assertNull(decoded.activePolicyRevision)
            assertFalse(decoded.statusText.contains(secret));assertFalse(decoded.revisionsText.contains(secret))
        }
        assertEquals(AdminActivationState.UNKNOWN,AdminActivationReadout.decode(-1,report()).state)
        assertEquals(AdminActivationState.UNKNOWN,AdminActivationReadout.decode(null,report()).state)
        val max=9_007_199_254_740_991L
        assertEquals(max,AdminActivationReadout.decode(max,report(policy=max)).reportedPolicyRevision)
    }

    @Test fun publicationLinkUsesExplicitServerProvenanceRatherThanComparingRevisionNumbers() {
        val different=AdminConfigurationReadout.decode(configuration(link="different_revision").put("revision",15))
        assertEquals(AdminPublicationLink.DIFFERENT_REVISION,different.publicationLink)
        val matching=AdminConfigurationReadout.decode(configuration())
        assertEquals(7L,matching.desiredConfigurationRevision);assertEquals(15L,matching.issuedPolicyRevision)
        assertEquals(AdminPublicationLink.MATCHES_DESIRED,matching.publicationLink)
        assertEquals(AdminPublicationLink.UNLINKED,AdminConfigurationReadout.decode(configuration(link="unlinked")).publicationLink)
        assertEquals(AdminPublicationLink.UNKNOWN,AdminConfigurationReadout.decode(configuration(link="unsupported")).publicationLink)
        val missing=AdminConfigurationReadout.decode(JSONObject().put("revision","7").put("publicationSource","matches_desired"))
        assertNull(missing.desiredConfigurationRevision);assertNull(missing.issuedPolicyRevision)
        assertEquals(AdminPublicationLink.UNKNOWN,missing.publicationLink)
        val unissued=AdminConfigurationReadout.decode(JSONObject().put("revision",7).put("policyRevision",0).put("publicationSource","not_issued"))
        assertEquals(AdminPublicationLink.NOT_ISSUED,unissued.publicationLink)
        assertEquals("AdminConfigurationReadout([redacted])",matching.toString())
    }

    @Test fun existingReadDecodersRetainStructuredMetadataAndExactRawDocumentWithoutNewReads():Unit=runBlocking(Dispatchers.IO) {
        val activation=report(outcome="rolled_back",active=12)
        val row=JSONObject().put("device","device-a").put("policyRevision",15).put("desiredRevision",7).put("report",activation)
        val page=AdminWire.page(JSONObject().put("devices",JSONArray().put(row)).put("next","").put("observedAtMs",1000).toString().toByteArray(),"")
        assertEquals("Получен отчёт о применении",page.devices.single().report)
        assertEquals(AdminActivationOutcome.ROLLED_BACK,page.devices.single().activation!!.outcome)
        val raw=configuration(activation).put("data","synthetic\uD83D\uDE00".repeat(600)).toString().toByteArray()
        val document=AdminWire.document(raw,AdminReadAction.CONFIGURATION,"device-a")
        assertArrayEquals(raw,document.chunks.joinToString("").toByteArray())
        assertEquals(7L,document.configurationReadout!!.desiredConfigurationRevision)
        assertEquals(12L,document.configurationReadout!!.activation.activePolicyRevision)
        assertNull(AdminWire.document(raw,AdminReadAction.RUNTIME,"device-a").configurationReadout)
        assertThrows(IllegalArgumentException::class.java) {AdminWire.document(raw,AdminReadAction.CONFIGURATION,"foreign")}
        val minimal=AdminWire.document("{\"device\":\"device-a\"}".toByteArray(),AdminReadAction.CONFIGURATION,"device-a")
        assertEquals(AdminActivationState.UNKNOWN,minimal.configurationReadout!!.activation.state)
    }

    @Test fun deviceRowShowsRollbackAndLastReportedRevisionWithoutInvokingVpnOrReadCallbacks() {
        val selected=mutableListOf<String>();var reads=0
        val activation=AdminActivationReadout.decode(15,report(outcome="rolled_back",active=12))
        val model=AdminUiModel(status=AdminUiStatus(8,AdminUiPhase.AUTHENTICATED),
            page=AdminDevicesPage(listOf(AdminDeviceRow("device-a",15,7,"legacy",activation)),"",1000))
        compose.setContent {MaterialTheme(colorScheme=darkColorScheme()) {
            AdminScreen(model,AdminUiActions(select={selected+=it},refresh={reads++}))
        }}
        scroll("admin-device-device-a")
        compose.onNodeWithText("Применение по отчёту: выполнен откат.",useUnmergedTree=true).assertIsDisplayed()
        compose.onNodeWithText("Ревизия отчёта: 15. Активная политика по отчёту: 12.",useUnmergedTree=true).assertIsDisplayed()
        compose.runOnIdle {assertTrue(selected.isEmpty());assertEquals(0,reads)}
        compose.onNodeWithTag("admin-device-device-a").performClick()
        compose.runOnIdle {assertEquals(listOf("device-a"),selected);assertEquals(0,reads)}
        compose.onNodeWithTag("vpn-connect").assertDoesNotExist();compose.onNodeWithTag("vpn-disconnect").assertDoesNotExist()
    }

    @Test fun configurationCardKeepsHistoricalOutcomeDesiredAndIssuedDomainsWithRawTextCollapsed() {
        val document=runBlocking(Dispatchers.IO) {AdminWire.document(configuration(report(state="historical",outcome="rolled_back",policy=14,active=12))
            .put("data","synthetic-collapsed-configuration").toString().toByteArray(),AdminReadAction.CONFIGURATION,"device-a")}
        val model=AdminUiModel(status=AdminUiStatus(8,AdminUiPhase.AUTHENTICATED),page=AdminDevicesPage(emptyList(),"",1000),
            selected="device-a",configuration=document)
        compose.setContent {MaterialTheme(colorScheme=darkColorScheme()) {AdminScreen(model,AdminUiActions())}}
        scroll("admin-desired-revision");compose.onNodeWithTag("admin-desired-revision").assertTextEquals("Желаемая конфигурация: 7")
        scroll("admin-issued-revision");compose.onNodeWithTag("admin-issued-revision").assertTextEquals("Выданная политика: 15")
        scroll("admin-activation-outcome");compose.onNodeWithTag("admin-activation-outcome").assertTextEquals("Исторический отчёт: выполнен откат.")
        scroll("admin-activation-revisions");compose.onNodeWithTag("admin-activation-revisions").assertTextEquals("Ревизия отчёта: 14. Активная политика по отчёту: 12.")
        compose.onNodeWithTag("admin-config-chunk-0").assertDoesNotExist()
        compose.onNodeWithText("Подключено").assertDoesNotExist()
    }

    @Test fun unknownCardRemainsExplicitAfterRecompositionWithoutInventingDeliveryOrHealth() {
        val model=mutableStateOf(AdminConfigurationReadout.decode(JSONObject()))
        compose.setContent {MaterialTheme(colorScheme=darkColorScheme()) {AdminConfigurationStatus(model.value)}}
        compose.onNodeWithTag("admin-desired-revision").assertTextEquals("Желаемая конфигурация: неизвестна")
        compose.onNodeWithTag("admin-activation-outcome").assertTextEquals("Применение политики: состояние неизвестно.")
        compose.runOnIdle {model.value=AdminConfigurationReadout.decode(configuration().put("activation",JSONObject.NULL).put("publicationSource","different_revision"))}
        compose.onNodeWithTag("admin-publication-link").assertTextEquals("Выданная политика относится к другой ревизии конфигурации.")
        compose.onNodeWithTag("admin-activation-outcome").assertTextEquals("Применение политики: состояние неизвестно.")
        compose.onNodeWithTag("vpn-connect").assertDoesNotExist();compose.onNodeWithText("Подключено").assertDoesNotExist()
    }
}
