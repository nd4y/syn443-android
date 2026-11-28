package io.syn443.android

import android.os.SystemClock
import io.syn443.android.vpn.FailoverMeasurementBinding
import io.syn443.android.vpn.PhysicalPathToken
import io.syn443.android.vpn.RouteSnapshot
import io.syn443.decision.FailoverAlgorithm
import io.syn443.identity.Identity
import io.syn443.policy.Payload
import io.syn443.policy.Policy
import io.syn443.recovery.RouteActivation
import io.syn443.recovery.RouteScope
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class FailoverMeasurementContinuityTest {
    private fun config(): String = JSONObject(ManagedFailoverTest().config).apply {
        val rows = getJSONArray("route_checks")
        for (index in 0 until rows.length()) {
            rows.getJSONObject(index).getJSONArray("checks").getJSONObject(0)
                .put("method", "https_204").put("target", "https://home.example.invalid/generate_204")
        }
    }.toString()

    private fun scope(fixture: AssignedPolicyContinuityFixture) =
        RouteScope(10, 20, fixture.state.journal.activationGeneration, "synthetic-owner", fixture.policy.contentHash)

    private fun batch(scope: RouteScope, at: Long = SystemClock.elapsedRealtime(), activePassed: Boolean = false,
        reservePassed: Boolean = true, reserveDuration: Long = 40, activationOnly: Boolean = false,
        measurement: FailoverMeasurementBinding? = null): String {
        val command = JSONObject(checkNotNull(RouteSnapshot.request(scope, only = if (activationOnly) "route-3" else null,
            force = true, measurement = measurement)))
        val receipt = command.getString("request")
        fun result(id: String, passed: Boolean, duration: Long, vararg path: String) = JSONObject().put("id", id)
            .put("complete", true).put("ok", passed).put("code", if (passed) "ok" else "http_response_mismatch")
            .put("elapsedMs", duration).put("sampledElapsedMs", at).put("path", JSONArray(path.toList()))
        val routes = command.getJSONArray("routes")
        val requested = (0 until routes.length()).map { routes.getJSONObject(it).getString("id") }.toSet()
        val results = listOf(
            result("route-1", activePassed, 30, "route-1"),
            result("route-2", reservePassed, reserveDuration, "route-2"),
            result("route-3", activePassed, 50, "route-3", "route-1"),
        ).filter { it.getString("id") in requested }
        assertTrue(RouteSnapshot.update(scope, JSONObject().put("request", receipt).put("running", false)
            .put("results", JSONArray(results)).toString()))
        return receipt
    }

    private fun reserve(scope: RouteScope) = RouteSnapshot.read(true, true, scope).getJSONArray("routes").getJSONObject(1)

    private fun activate(fixture: AssignedPolicyContinuityFixture, scope: RouteScope) {
        RouteSnapshot.configure(fixture.policy.let { Policy.utf8(Policy.decode64(it.engineConfigB64)) }, scope.config)
        RouteSnapshot.owner(scope)
        assertNull(fixture.measurementBinding())
        fixture.beginActivation()
        assertNull(fixture.measurementBinding())
        val started = SystemClock.elapsedRealtime()
        assertTrue(RouteSnapshot.prepareActivation(scope, started))
        assertEquals(RouteActivation.WAIT, RouteSnapshot.activation(scope, started))
        batch(scope, activePassed = true, activationOnly = true)
        assertEquals(RouteActivation.READY, RouteSnapshot.activation(scope, started))
        fixture.finishActivation()
        // A current settlement batch can start only after policy commit.
        RouteSnapshot.cancelled(true)
    }

    @Test fun signedThresholdActivationKeepsOnlyMeasuredDurationsAfterAFreshMatchingProbe() {
        verifyThresholdTransition(changeLogin = false)
        verifyThresholdTransition(changeLogin = true)
    }

    private fun verifyThresholdTransition(changeLogin: Boolean) {
        val raw = config()
        AssignedPolicyContinuityFixture(raw, initialConfirmations = 4).use { fixture ->
            val policy = checkNotNull(fixture.measurementBinding())
            val physical = PhysicalPathToken()
            val old = scope(fixture)
            RouteSnapshot.configure(raw, old.config)
            RouteSnapshot.owner(old)
            try {
                var saved: RouteSnapshot.FailoverMeasurements? = null
                repeat(3) {
                    batch(old, at = (SystemClock.elapsedRealtime() - 100).coerceAtLeast(0), reserveDuration = 30, measurement = policy)
                    saved = RouteSnapshot.recordFailoverMeasurements(old, policy, physical, saved, SystemClock.elapsedRealtime())
                    assertNull(RouteSnapshot.failoverAdvice(old, true, FailoverAlgorithm.CONFIRMED,
                        fixture.runtime.allowed(fixture.login, fixture.state.journal.active)?.decisionProgram))
                }
                assertTrue(reserve(old).has("durationDistribution"))
                fixture.stageFailover(5)
                val next = scope(fixture)
                assertEquals(old.activation + 1, next.activation)
                activate(fixture, next)
                val nextBinding = checkNotNull(fixture.measurementBinding())
                assertEquals(policy.authority, nextBinding.authority)
                assertEquals(policy.scope, nextBinding.scope)
                assertEquals(policy.programRevision + 1, nextBinding.programRevision)
                assertEquals(5, nextBinding.confirmations)
                assertFalse(reserve(next).has("durationDistribution"))
                assertNotEquals("working", reserve(next).getString("state"))
                assertNull(RouteSnapshot.failoverAdvice(next, true, FailoverAlgorithm.CONFIRMED))

                val program = checkNotNull(fixture.runtime.allowed(fixture.login, fixture.state.journal.active)?.decisionProgram)
                repeat(5) { index ->
                    val receipt = batch(next, reserveDuration = 50, measurement = nextBinding)
                    saved = RouteSnapshot.recordFailoverMeasurements(next, nextBinding, physical, saved, SystemClock.elapsedRealtime())
                    val command = RouteSnapshot.failoverAdvice(next, true, FailoverAlgorithm.CONFIRMED, program)
                    assertFalse(RouteSnapshot.read(true, true, next).getBoolean("requiredReady"))
                    if (index == 0) {
                        assertEquals("working", reserve(next).getString("state"))
                        with(reserve(next).getJSONObject("durationDistribution")) {
                            assertEquals(4, getInt("samples"))
                            assertEquals(30, getInt("p50Ms"))
                            assertEquals(50, getInt("p95Ms"))
                        }
                    }
                    if (index < 4) assertNull(command) else assertEquals(receipt, checkNotNull(command).receipt)
                }
                assertEquals(8, reserve(next).getJSONObject("durationDistribution").getInt("samples"))
                if (changeLogin) {
                    val previousLogin = fixture.login
                    fixture.replaceLoginReusingPublication()
                    val newLoginBinding = checkNotNull(fixture.measurementBinding())
                    assertEquals(previousLogin.generation + 1, fixture.login.generation)
                    assertEquals(nextBinding.scope, newLoginBinding.scope)
                    assertNotSame(nextBinding.continuity, newLoginBinding.continuity)
                } else {
                    fixture.refetchWithoutMeasurementScope()
                    assertNull(fixture.measurementBinding())
                }
                assertEquals(5, reserve(next).getJSONObject("durationDistribution").getInt("samples"))
                if (changeLogin) {
                    val newOwner = scope(fixture)
                    assertEquals(next.engine, newOwner.engine)
                    assertEquals(next.network, newOwner.network)
                    RouteSnapshot.owner(newOwner)
                    assertFalse(reserve(newOwner).has("durationDistribution"))
                }
            } finally {
                RouteSnapshot.owner(null)
                RouteSnapshot.configure(null, "")
            }
        }
    }

    @Test fun signedThresholdHistoryFencesPolicyPauseSignerPlanPhysicalPathAndIntent() {
        data class Case(val name: String, val confirmations: Int? = 5, val signer: String = "fixture-root",
            val logical: (RouteScope) -> RouteScope = { it }, val physicalChanged: Boolean = false,
            val firstProbeFailed: Boolean = false,
            val programRevision: Long = 8,
            val scope: String? = Policy.hash("synthetic-fixed-measurement-cohort"),
            val refetchWithoutScope: Boolean = false,
            val unstampedProbe: Boolean = false,
            val replaceLogin: ((AssignedPolicyContinuityFixture) -> Unit)? = null,
            val policyChange: (Payload) -> Payload = { it })
        val raw = config()
        val checksChanged = raw.replace("/generate_204", "/new_check")
        val credentialsChanged = JSONObject(raw).apply {
            getJSONArray("outbounds").getJSONObject(1).put("username", "synthetic-alternative-user")
        }.toString()
        fun engineChanged(payload: Payload, engine: String) =
            payload.copy(engineConfigB64 = Identity.encode(engine.toByteArray()), contentHash = Policy.hash(engine))
        val cases = listOf(
            Case("paused decision program", confirmations = null),
            Case("legacy publication has no witness", scope = null),
            Case("prior witness demoted on same envelope refetch", refetchWithoutScope = true),
            Case("new login generation receives the same old witness", replaceLogin = { it.replaceLoginReusingPublication() }),
            Case("another principal receives the same old witness", replaceLogin = { it.replaceLoginReusingPublication(newPrincipal = true) }),
            Case("other signed cohort", scope = Policy.hash("other-synthetic-measurement-cohort")),
            Case("unchanged program revision", programRevision = 7),
            Case("program revision skipped", programRevision = 9),
            Case("other signer", signer = "fixture-reserve"),
            Case("other rollout capability") { it.copy(requiredCapabilities = it.requiredCapabilities + Policy.RESERVE_PROBE_COOLDOWN) },
            Case("other signed gate") { it.copy(activation = it.activation.copy(allowDegraded = true)) },
            Case("other check target") { engineChanged(it, checksChanged) },
            Case("other proxy credential") { engineChanged(it, credentialsChanged) },
            Case("different OS path", physicalChanged = true),
            Case("different network epoch", logical = { it.copy(network = it.network + 1) }),
            Case("different native owner", logical = { it.copy(engine = "other-synthetic-owner") }),
            Case("paused and resumed user intent", logical = { it.copy(intent = it.intent + 1) }),
            Case("failed first current probe", firstProbeFailed = true),
            Case("request without committed witness", unstampedProbe = true),
        )
        for (case in cases) {
            AssignedPolicyContinuityFixture(raw, initialConfirmations = 4).use { fixture ->
                val old = scope(fixture)
                val physical = PhysicalPathToken()
                RouteSnapshot.configure(raw, old.config)
                RouteSnapshot.owner(old)
                try {
                    val original = checkNotNull(fixture.measurementBinding())
                    batch(old, at = (SystemClock.elapsedRealtime() - 100).coerceAtLeast(0), reserveDuration = 30, measurement = original)
                    val previous = checkNotNull(RouteSnapshot.recordFailoverMeasurements(old, original, physical,
                        null, SystemClock.elapsedRealtime()))
                    if (case.refetchWithoutScope) {
                        fixture.refetchWithoutMeasurementScope()
                        assertNull(fixture.measurementBinding())
                    }
                    case.replaceLogin?.let { replace ->
                        replace(fixture)
                        val current = checkNotNull(fixture.measurementBinding())
                        assertEquals(original.scope, current.scope)
                        assertNotSame(original.continuity, current.continuity)
                    }
                    fixture.stageFailover(case.confirmations, case.signer, case.programRevision, case.scope, case.policyChange)
                    if (case.signer != "fixture-root") assertFalse(original.continuity.valid)
                    val next = case.logical(scope(fixture))
                    activate(fixture, next)
                    val binding = fixture.measurementBinding()
                    if (case.confirmations == null || case.scope == null) assertNull(binding) else assertNotNull(binding)
                    val currentPhysical = if (case.physicalChanged) PhysicalPathToken() else physical
                    val history = if (case.firstProbeFailed) {
                        batch(next, reservePassed = false, measurement = binding)
                        val failed = RouteSnapshot.recordFailoverMeasurements(next, binding, currentPhysical,
                            previous, SystemClock.elapsedRealtime())
                        assertEquals("failed", reserve(next).getString("state"))
                        assertFalse(reserve(next).has("durationDistribution"))
                        failed
                    } else previous
                    batch(next, reserveDuration = 50, measurement = binding?.takeUnless { case.unstampedProbe })
                    RouteSnapshot.recordFailoverMeasurements(next, binding, currentPhysical, history, SystemClock.elapsedRealtime())
                    assertFalse(case.name, reserve(next).has("durationDistribution"))
                } finally {
                    RouteSnapshot.owner(null)
                    RouteSnapshot.configure(null, "")
                }
            }
        }
    }
}
