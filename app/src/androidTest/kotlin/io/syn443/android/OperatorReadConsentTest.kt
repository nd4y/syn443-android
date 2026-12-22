package io.syn443.android

import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.core.net.toUri
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.support.DiagnosticProjection
import io.syn443.android.support.DiagnosticsRoute
import org.json.JSONArray
import org.json.JSONObject
import io.syn443.android.vpn.NetworkApplyTiming
import io.syn443.android.vpn.OperatorReadGrant
import java.io.FileInputStream
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test

class OperatorReadConsentTest {
    @get:Rule val ui = createComposeRule()
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app = instrumentation.targetContext
    private val privateUri = "content://io.syn443.control"
    private val readUri = "content://io.syn443.operator.read"

    private fun shell(method: String, uri: String = readUri, argument: String = ""): String {
        val command = "content call --uri $uri --method $method" + if (argument.isEmpty()) "" else " --arg $argument"
        return instrumentation.uiAutomation.executeShellCommand(command).use { descriptor ->
            FileInputStream(descriptor.fileDescriptor).use { it.readBytes().toString(Charsets.UTF_8) }
        }
    }

    private fun local(action: String) {
        assertTrue(app.contentResolver.call(privateUri.toUri(), "operator-read-access", action, null)!!.getBoolean("ok"))
    }

    @Test fun shellCanReadOnlyDuringAnExplicitLocalDiagnosticsGrant() {
        local("revoke")
        try {
            assertTrue(shell("status").contains("local_consent_required"))
            assertTrue(shell("routes-status").contains("local_consent_required"))
            assertTrue(shell("routes-stability-status").contains("local_consent_required"))
            assertTrue(shell("routes-cooldown-status").contains("local_consent_required"))
            assertTrue(shell("network-apply-status").contains("local_consent_required"))
            assertTrue(shell("operator-read-access", privateUri, "grant").contains("ok=false"))
            assertTrue(shell("logs").contains("local_consent_required"))
            assertTrue(shell("overlay-status", argument = "netbird").contains("local_consent_required"))
            assertTrue(shell("overlay-health", argument = "netbird").contains("local_consent_required"))
            ui.setContent { DiagnosticsRoute() }
            val enable = ui.onNodeWithText("Разрешить на 15 минут")
            val revoke = ui.onNodeWithText("Отозвать доступ")
            ui.waitUntil(10000) { ui.onAllNodesWithText("Разрешить на 15 минут").fetchSemanticsNodes().isNotEmpty() }
            enable.performScrollTo().performClick()
            ui.waitUntil(10000) { ui.onAllNodesWithText("Отозвать доступ").fetchSemanticsNodes().isNotEmpty() }
            assertTrue(shell("capabilities").contains("optionalOperations"))
            assertTrue(shell("overlay-status", argument = "netbird").contains("\"controlTransport\""))
            assertTrue(shell("overlay-status", argument = "tailscale").contains("not_implemented"))
            assertTrue(shell("overlay-status", argument = "invalid").contains("ok=false"))
            assertTrue(shell("overlay-health", argument = "netbird").contains("\"peerPath\""))
            assertTrue(shell("overlay-health", argument = "zerotier").contains("not_implemented"))
            assertTrue(shell("overlay-health", argument = "invalid").contains("ok=false"))
            assertTrue(shell("capabilities").contains("routes-status"))
            assertTrue(shell("routes-status").contains("\"routes\""))
            assertTrue(shell("routes-status", argument = "unexpected").contains("ok=false"))
            assertTrue(shell("capabilities").contains("routes-stability-status"))
            assertTrue(shell("routes-stability-status").contains("\"routes\""))
            assertTrue(shell("routes-stability-status", argument = "unexpected").contains("ok=false"))
            assertTrue(shell("routes-stability-status", privateUri).contains("ok=false"))
            assertTrue(shell("capabilities").contains("routes-cooldown-status"))
            val cooldown = shell("routes-cooldown-status")
            assertTrue(cooldown.contains("ok=true") && cooldown.contains("\"availability\""))
            assertFalse(listOf("configRevision", "checkContext", "target", "receipt").any { cooldown.contains(it) })
            assertTrue(shell("routes-cooldown-status", argument = "unexpected").contains("ok=false"))
            assertTrue(shell("routes-cooldown-status", privateUri).contains("ok=false"))
            val handover = shell("network-apply-status")
            assertTrue(handover.contains("ok=true") && handover.contains("\"appliedElapsedMs\""))
            assertFalse(listOf("session", "interface", "target", "route").any { "\"$it\"" in handover })
            assertTrue(shell("network-apply-status", argument = "unexpected").contains("ok=false"))
            assertTrue(shell("network-apply-status", privateUri).contains("ok=false"))
            val status = shell("status")
            assertTrue(status.contains("ok=true") && status.contains("\"phase\""))
            assertFalse(status.contains("configRevision") || status.contains("targetDevice"))
            assertTrue(shell("logs").contains("\"events\""))
            assertTrue(shell("connect").contains("ok=false"))
            assertTrue(shell("status", argument = "unexpected").contains("ok=false"))
            val own = app.contentResolver.call(readUri.toUri(), "status", null, null)
            assertEquals("unauthorized", own!!.getString("error"))
            assertEquals("unauthorized",
                app.contentResolver.call(readUri.toUri(), "network-apply-status", null, null)!!.getString("error"))
            revoke.performScrollTo().performClick()
            ui.waitUntil(10000) { ui.onAllNodesWithText("Разрешить на 15 минут").fetchSemanticsNodes().isNotEmpty() }
            assertTrue(shell("status").contains("local_consent_required"))
            assertTrue(shell("routes-status").contains("local_consent_required"))
            assertTrue(shell("routes-stability-status").contains("local_consent_required"))
            assertTrue(shell("routes-cooldown-status").contains("local_consent_required"))
            assertTrue(shell("network-apply-status").contains("local_consent_required"))
        } finally { local("revoke") }
    }

    @Test fun nativeNetworkTimingIgnoresStaleOwnersAndPreservesFirstCurrentCompletion() {
        val samples = NetworkApplyTiming()
        val first = NetworkApplyTiming.Owner("first", 1L, 2L)
        val current = first.copy(epoch = 3L)
        val consent = Any()
        val newConsent = Any()
        samples.sent(first, consent, 100L)
        assertNull(samples.read(current, consent, 105L))
        samples.sent(current, consent, 110L)
        val stale = listOf(first, current.copy(session = "retired"), current.copy(generation = 0L))
        for (owner in stale) samples.applied(owner, current, consent, 112L, 113L)
        samples.applied(current, null, consent, 112L, 113L)
        samples.applied(current, current, newConsent, 112L, 113L)
        samples.applied(current, current, consent, 109L, 113L)
        samples.applied(current, current, consent, 114L, 113L)
        assertEquals(NetworkApplyTiming.Sample(1L, 3L, 110L), samples.read(current, consent, 113L))

        samples.applied(current, current, consent, 112L, 113L)
        samples.applied(current, current, consent, 115L, 116L)
        assertEquals(NetworkApplyTiming.Sample(1L, 3L, 110L, 112L), samples.read(current, consent, 120_110L))
        assertNull(samples.read(current, consent, 120_111L))
        assertNull(samples.read(null, consent, 117L))
        assertNull(samples.read(current.copy(session = "replacement"), consent, 117L))
        assertNull(samples.read(current, newConsent, 117L))
        samples.clear()
        samples.applied(current, current, consent, 118L, 119L)
        assertNull(samples.read(current, consent, 119L))
    }

    @Test fun routeHealthProjectionPreservesOrdinalFreshnessAndDropsPrivateFields() {
        fun row(n: Int, age: Any, state: String) = JSONObject().put("id", "route-$n")
            .put("required", n == 1).put("state", state).put("ageMs", age)
            .put("label", "private-test-name").put("chain", JSONArray().put("private-test-hop"))
            .put("search", JSONObject().put("state", "VERIFIED").put("target", "private-test-target"))
        val rows = JSONArray().put(row(1, 120_000, "working")).put(row(2, 120_001, "working"))
            .put(row(3, JSONObject.NULL, "off")).put(row(4, 0, "failed"))
        val result = DiagnosticProjection.operatorRoutes(JSONObject().put("routes", rows).put("debug", "private-test"))
        assertEquals(setOf("schemaVersion", "routes"), result.keys().asSequence().toSet())
        val safe = result.getJSONArray("routes")
        assertEquals(4, safe.length())
        val first = safe.getJSONObject(0)
        assertEquals(setOf("position", "state", "required", "ageMs", "search"), first.keys().asSequence().toSet())
        assertTrue(first.getBoolean("required"))
        assertEquals(1, first.getInt("position"))
        assertEquals("working", first.getString("state"))
        assertEquals(120_000L, first.getLong("ageMs"))
        assertEquals("VERIFIED", first.getString("search"))
        assertEquals("unverified", safe.getJSONObject(1).getString("state"))
        assertEquals("SEARCH_INCOMPLETE", safe.getJSONObject(1).getString("search"))
        assertFalse(safe.getJSONObject(1).has("ageMs"))
        assertEquals("off", safe.getJSONObject(2).getString("state"))
        assertFalse(safe.getJSONObject(2).has("ageMs"))
        assertEquals("failed", safe.getJSONObject(3).getString("state"))
        assertEquals(0L, safe.getJSONObject(3).getLong("ageMs"))
        assertFalse(result.toString().contains("private-test"))
    }

    @Test fun stabilityProjectionRequiresExplicitOptInFreshEvidenceAndClosedFields() {
        fun assessment(quality: Any = "DEGRADED", samples: Any = 4) =
            JSONObject().put("quality", quality).put("samples", samples)
        fun snapshot(value: JSONObject, age: Long = 0, search: String = "VERIFIED", state: String = "working") =
            JSONObject().put("routes", JSONArray().put(JSONObject().put("id", "route-1").put("required", true)
                .put("label", "private-test-name").put("state", state).put("ageMs", age)
                .put("search", JSONObject().put("state", search)).put("stability", value)))
        val value = assessment()
        val current = snapshot(value)
        val result = DiagnosticProjection.operatorRoutes(current, includeStability = true)
        val projected = result.getJSONArray("routes").getJSONObject(0).getJSONObject("stability")
        assertEquals(setOf("quality", "samples"), projected.keys().asSequence().toSet())
        assertEquals("DEGRADED", projected.getString("quality"))
        assertFalse(result.toString().contains("private-test"))
        value.put("samples", 5)
        assertEquals(4, projected.getInt("samples"))
        assertFalse(DiagnosticProjection.operatorRoutes(current).toString().contains("stability"))
        val steady = DiagnosticProjection.operatorRoutes(snapshot(assessment("STEADY", 5)), includeStability = true)
        assertEquals("STEADY", steady.getJSONArray("routes").getJSONObject(0).getJSONObject("stability").getString("quality"))
        val invalid = listOf(snapshot(assessment(), age = 120_001), snapshot(assessment(), state = "failed"),
            snapshot(assessment(), search = "SEARCHING"), snapshot(assessment("STEADY", 2)),
            snapshot(assessment("STEADY", 3)), snapshot(assessment("STEADY", 4)),
            snapshot(assessment(samples = 1)), snapshot(assessment(samples = 6)), snapshot(assessment(samples = "4")),
            snapshot(assessment(samples = true)), snapshot(assessment(samples = 4.0)), snapshot(assessment("unknown")),
            snapshot(assessment().put("target", "private-test-target")))
        for (bad in invalid) {
            val filtered = DiagnosticProjection.operatorRoutes(bad, includeStability = true)
            assertFalse(filtered.toString().contains("stability"))
            assertFalse(filtered.toString().contains("private-test"))
        }
        val archive = DiagnosticProjection.project(JSONObject().put("routeHealth", current), null, null, null, "1.0.0", 1, 35)
            .mapNotNull { it.bytes?.toString(Charsets.UTF_8) }.joinToString("\n")
        assertFalse(archive.contains("stability") || archive.contains("private-test"))
    }

    @Test fun grantedRouteProjectionIncludesOnlyFiniteDependencyFieldsAndLeavesOtherExportsClosed() {
        val dependency=JSONObject().put("reason","ingress_tcp_refused").put("retryInMs",30000)
        fun row(value:JSONObject)=JSONObject().put("id","route-1").put("required",true).put("state","unverified")
            .put("ageMs",JSONObject.NULL).put("label","synthetic-private-value").put("profile","synthetic-private-value")
            .put("ingressDependency",value)
        val snapshot=JSONObject().put("routes",JSONArray().put(row(dependency)))
        val exported=DiagnosticProjection.operatorRoutes(snapshot)
        val result=exported.getJSONArray("routes").getJSONObject(0)
        assertEquals(setOf("position","required","state","ingressDependency"),result.keys().asSequence().toSet())
        assertEquals(setOf("reason","retryInMs"),result.getJSONObject("ingressDependency").keys().asSequence().toSet())
        dependency.put("retryInMs",1)
        assertEquals(30000,result.getJSONObject("ingressDependency").getInt("retryInMs"))
        assertFalse(exported.toString().contains("synthetic-private-value"))
        for(value in listOf(JSONObject().put("reason","unknown").put("retryInMs",1),
            JSONObject().put("reason","ingress_tcp_refused").put("retryInMs","1"),
            JSONObject().put("reason","ingress_tcp_refused").put("retryInMs",0),
            JSONObject().put("reason","ingress_tcp_refused").put("retryInMs",30001),
            JSONObject().put("reason","ingress_tcp_refused").put("retryInMs",1).put("nativeScope","synthetic-private-value"))) {
            assertFalse(DiagnosticProjection.operatorRoutes(JSONObject().put("routes",JSONArray().put(row(value))))
                .toString().contains("ingressDependency"))
        }
        assertFalse(DiagnosticProjection.operatorStatus(JSONObject().put("routeHealth",snapshot))
            .toString().contains("ingressDependency"))
        val archive=DiagnosticProjection.project(JSONObject().put("routeHealth",snapshot),null,null,null,"1.0.0",1,35)
            .mapNotNull { it.bytes?.toString(Charsets.UTF_8) }.joinToString("\n")
        assertFalse(archive.contains("ingressDependency") || archive.contains("ingress_tcp_refused"))
    }

    @Test fun monotonicReadWindowEndsAtItsDeadlineAndRejectsAnImpossibleClock() {
        val length = OperatorReadGrant.durationMs
        assertEquals(length, OperatorReadGrant.remaining(100, 100 + length))
        assertEquals(1L, OperatorReadGrant.remaining(99, 100))
        assertEquals(0L, OperatorReadGrant.remaining(100, 100))
        assertEquals(0L, OperatorReadGrant.remaining(101, 100))
        assertEquals(0L, OperatorReadGrant.remaining(99, 100 + length))
        assertEquals(0L, OperatorReadGrant.remaining(-1, 0))
    }
}
