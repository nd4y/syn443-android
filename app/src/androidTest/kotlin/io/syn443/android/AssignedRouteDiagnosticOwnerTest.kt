package io.syn443.android

import android.os.Binder
import android.os.IBinder
import android.os.ParcelFileDescriptor
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.vpn.*
import io.syn443.identity.*
import io.syn443.identity.TrustedTime
import io.syn443.policy.*
import io.syn443.recovery.RouteScope
import kotlinx.serialization.encodeToString
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.*
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/** Real ephemeral POLICY signatures and assignment permits, private fake host
 * capability and foreground pipe. No network, UI admission or native probes. */
class AssignedRouteDiagnosticOwnerTest {
    @After fun clearSnapshot() { RouteSnapshot.owner(null) }

    private class Screen : IBinder by Binder() {
        @Volatile var alive = true
        @Volatile var death: IBinder.DeathRecipient? = null
        override fun isBinderAlive() = alive
        override fun linkToDeath(recipient: IBinder.DeathRecipient, flags: Int) { check(alive); death = recipient }
        override fun unlinkToDeath(recipient: IBinder.DeathRecipient, flags: Int): Boolean {
            if (death !== recipient) return false
            death = null
            return true
        }
        fun die() { alive = false; death?.binderDied() }
    }

    private class Native : IAssignedRouteCheck.Stub() {
        @Volatile var starts = 0
        @Volatile var cancels = 0
        @Volatile var reads = 0
        @Volatile var state = "ready"
        var beforeStart: () -> Unit = {}
        var beforeRead: () -> Unit = {}
        var extra = false
        override fun start(): String { starts++; beforeStart(); state = "running"; return status() }
        override fun cancel() { cancels++; state = "cancelled" }
        override fun status(): String {
            reads++
            val value = JSONObject().put("request", "a".repeat(32)).put("state", state)
            if (state == "completed") value.put("sampledElapsedMs", 1100).put("checkPlan", JSONObject(
                """{"id":"connectivity","revision":7,"outcome":"TRUE","leaves":[{"id":"a","outcome":"TRUE","code":"ok"}]}"""))
            if (extra) value.put("secret", "synthetic-extra-field")
            beforeRead()
            return value.toString()
        }
    }

    private class Fixture : AutoCloseable {
        val utc = 1_800_000_000_000L
        @Volatile var now = 1000L
        @Volatile var identityCurrent = true
        @Volatile var runtimeCurrent = true
        var creates = 0
        var beforeCreate: () -> Unit = {}
        private val key = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val roots = mapOf("fixture-root" to Base64.getEncoder().encodeToString(key.public.encoded))
        val thumb = Identity.thumbprint(key.public as ECPublicKey)
        val bootstrap = Bootstrap("fixture", "https://identity.example.invalid/realms/fixture", "syn443-android",
            "https://api.example.invalid", roots)
        val raw = """{"outbounds":[{"type":"http","tag":"entry","server":"192.0.2.1","server_port":443}],"route":{"final":"entry"},"route_checks":[{"outbound":"entry","required":true,"profile":{"schemaVersion":2,"id":"connectivity","revision":7,"deadlineMs":12000,"leaves":[{"id":"a","check":{"method":"tcp","target":"probe.example.invalid:443"}}],"gates":[],"stages":[{"all":[{"leaf":"a"}]}]}}]}"""
        val time = TrustedTime(1, 1000, utc, utc + 1000)
        private val session = SessionReply(DeviceSession(Identity.random(), Identity.random(), Identity.random(), utc + 590_000,
            utc + 86_400_000, 0, Identity.random()), time, Identity.bootstrapAuthority(bootstrap), thumb)
        var login = LoginIntent(generation = 1, revision = 5, phase = LoginPhase.PROVISIONING,
            authority = Identity.bootstrapAuthority(bootstrap), serviceId = bootstrap.serviceId,
            keyAlias = "syn443-dpop-" + Identity.random(), thumbprint = thumb,
            ownerTag = LoginRecovery.ownerTag(bootstrap, "fixture-user"), protectedHash = Identity.random(),
            maybeRegistered = true, deviceId = session.session.deviceId, sessionGeneration = 0)
        private val payload = LoginPayload(bootstrap, session = session,
            advertisedCapabilities = CapabilityNegotiation.canonical(IdentityOperation.supportedCapabilities))
        val policy = Payload(2, 8, 2, 1, login.deviceId, "syn443-device", utc, utc, utc + 300_000, utc + 3_600_000,
            IdentityOperation.requiredCapabilities + listOf("route.health.v1", Policy.ROUTE_CHECK_PLAN),
            Policy.BASELINE_ALGORITHM, Identity.encode(raw.toByteArray()), Policy.hash(raw),
            Gate(30, false, listOf(Check("internet", "https_204", "https://health.example.invalid/generate_204"))), keyThumbprint = thumb)
        val runtime = AssignedPolicyRuntime({ 1 }, { now })
        var assignment = AssignmentState()
        lateinit var active: Verified
        lateinit var permit: VerifiedAssignedRouteDiagnosticPermit
        lateinit var authority: AssignedRouteDiagnosticAuthority
        lateinit var scope: RouteScope
        val screen = Screen()
        val pipe = ParcelFileDescriptor.createPipe()
        val native = Native()
        lateinit var owner: AssignedRouteDiagnosticOwner

        init {
            val envelope = sign(Policy.json.encodeToString(policy), "syn443-policy+jws")
            val delivery = PolicyReply(envelope, time)
            assignment = Assignments.receive(assignment, login, payload, delivery, 1, now)
            login = LoginRecovery.policyCached(login, login.generation,
                Assignments.receipt(assignment, login, payload, 1, now), login.protectedHash)
            assignment = Assignments.begin(assignment, login, payload, listOf(false), 1, now)
            assignment = Assignments.finish(assignment, login, payload, listOf(true), true, 1, now)
            runtime.publish(runtime.prepare(login, payload, assignment, delivery))
            active = checkNotNull(runtime.allowed(login, assignment.journal.active))
            permit = signedPermit()
            authority = checkNotNull(runtime.assignedRouteDiagnostic(login, permit, 1) { identityCurrent })
            scope = RouteScope(4, 5, assignment.journal.activationGeneration, "synthetic-engine-token", Policy.hash(raw))
            RouteSnapshot.owner(null)
            RouteSnapshot.configure(raw, scope.config)
            RouteSnapshot.owner(scope)
            owner = newOwner()
        }

        private fun sign(raw: String, type: String): String {
            val header = """{"alg":"ES256","kid":"fixture-root","typ":"$type"}"""
            val input = Identity.encode(header.toByteArray()) + "." + Identity.encode(Canonical.encode(Canonical.parse(raw)).toByteArray())
            val der = Signature.getInstance("SHA256withECDSA").run { initSign(key.private); update(input.toByteArray()); sign() }
            return input + "." + Identity.encode(Identity.derToRaw(der))
        }

        fun signedPermit(): VerifiedAssignedRouteDiagnosticPermit {
            val command = JSONObject().put("schemaVersion", 1).put("action", "runtime.diagnostics.route.v1")
                .put("commandId", Identity.random()).put("targetDevice", login.deviceId).put("keyThumbprint", thumb)
                .put("authorizationBinding", Identity.random()).put("securityEpoch", 2).put("revocationFloor", 1)
                .put("requestedAtMs", utc).put("expiresAtMs", utc + 60_000)
                .put("routeRef", JSONObject().put("policyRevision", 8).put("contentHash", Policy.hash(raw))
                    .put("outboundTag", "entry").put("profileId", "connectivity").put("profileRevision", 7))
            val canonical = Canonical.encode(Canonical.parse(command.toString()))
            val claims = JSONObject(command.toString()).apply {
                remove("action"); remove("routeRef")
                put("audience", "syn443-support-route-diagnostic").put("scope", "runtime.diagnostics.route.v1")
                put("requestHash", Identity.encode(java.security.MessageDigest.getInstance("SHA-256").digest(canonical.toByteArray())))
                put("issuedAtMs", utc)
            }
            return VerifiedAssignedRouteDiagnosticPermit.verify(sign(claims.toString(), "syn443-support-route-diagnostic+jws"),
                canonical, roots, login.deviceId, thumb, utc, utc + 1000)
        }

        private fun newOwner(): AssignedRouteDiagnosticOwner {
            val engine = AssignedRouteDiagnosticEngine(scope, { runtimeCurrent }) { binder, deadline ->
                assertSame(screen, binder)
                assertEquals(authority.deadline, deadline)
                creates++; beforeCreate(); native
            }
            return AssignedRouteDiagnosticOwner(authority, engine, screen, pipe[0]) { now }
        }

        fun snapshot() = RouteSnapshot.read(true, true, scope).toString()
        fun republish() = runtime.publish(runtime.prepare(login, payload, assignment))
        fun stageDifferentPolicy() {
            val changed = raw.replace("\"server_port\":443", "\"server_port\":444")
            val next = policy.copy(revision = 9, engineConfigB64 = Identity.encode(changed.toByteArray()), contentHash = Policy.hash(changed))
            val delivery = PolicyReply(sign(Policy.json.encodeToString(next), "syn443-policy+jws"), time)
            assignment = Assignments.receive(assignment, login, payload, delivery, 1, now)
            login = LoginRecovery.policyCached(login, login.generation,
                Assignments.receipt(assignment, login, payload, 1, now), login.protectedHash)
            runtime.publish(runtime.prepare(login, payload, assignment, delivery))
        }
        override fun close() { owner.close(); pipe.forEach { runCatching { it.close() } }; runtime.clear() }
    }

    @Test fun exactPermitNeedsItsOwnStartTokenAndReturnsOnlyAnOwnedCompletedProjection() {
        Fixture().use { f ->
            val before = f.snapshot()
            assertTrue(f.owner.prepare())
            assertFalse(f.authority.claim(f.now))
            assertEquals(0, f.native.starts)
            assertEquals("unavailable", f.owner.start(AssignedRouteDiagnosticOwner.StartToken()).getString("state"))
            assertEquals("running", f.owner.start(f.owner.startToken).getString("state"))
            f.owner.start(f.owner.startToken)
            assertEquals(1, f.native.starts)
            assertFalse(f.owner.status().has("checkPlan"))
            f.now = 1200; f.native.state = "completed"
            val completed = f.owner.status()
            assertEquals("TRUE", completed.getJSONObject("checkPlan").getString("outcome"))
            completed.getJSONObject("checkPlan").put("outcome", "FALSE")
            assertEquals("TRUE", f.owner.status().getJSONObject("checkPlan").getString("outcome"))
            assertEquals(1, f.native.cancels)
            assertEquals(before, f.snapshot())
            f.owner.close()
            assertFalse(f.owner.status().has("checkPlan"))
        }
    }

    @Test fun foregroundAndBinderLossCannotBeReplacedByASignedPermitOrAliveProcess() {
        Fixture().use { f ->
            f.pipe[1].close()
            assertFalse(f.owner.prepare())
            assertEquals(0, f.creates)
        }
        Fixture().use { f ->
            assertTrue(f.owner.prepare())
            f.pipe[1].close()
            assertEquals("cancelled", f.owner.start(f.owner.startToken).getString("state"))
            assertEquals(0, f.native.starts)
        }
        Fixture().use { f ->
            assertTrue(f.owner.prepare())
            f.screen.die()
            assertEquals("cancelled", f.owner.status().getString("state"))
            assertEquals(1, f.native.cancels)
        }
    }

    @Test fun cancellationDuringDelayedPreparationClosesTheLateHandleWithoutStarting() {
        Fixture().use { f ->
            val entered = CountDownLatch(1); val release = CountDownLatch(1)
            val outcome = AtomicReference<Boolean>()
            f.beforeCreate = { entered.countDown(); check(release.await(5, TimeUnit.SECONDS)) }
            val worker = Thread { outcome.set(f.owner.prepare()) }.also { it.start() }
            try {
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                f.owner.close()
                assertTrue(worker.isAlive)
            } finally { release.countDown(); worker.join(5000) }
            assertFalse(worker.isAlive); assertEquals(false, outcome.get())
            assertEquals(0, f.native.starts); assertEquals(1, f.native.cancels)
            assertFalse(f.owner.status().has("checkPlan"))
        }
    }

    @Test fun blockedStartCancellationDoesNotWaitOrPublishTheLateNativeReply() {
        Fixture().use { f ->
            assertTrue(f.owner.prepare())
            val entered = CountDownLatch(1); val release = CountDownLatch(1)
            val outcome = AtomicReference<JSONObject>()
            f.native.beforeStart = { entered.countDown(); check(release.await(5, TimeUnit.SECONDS)) }
            val worker = Thread { outcome.set(f.owner.start(f.owner.startToken)) }.also { it.start() }
            try {
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                f.owner.close()
                assertTrue(worker.isAlive); assertEquals(1, f.native.cancels)
            } finally { release.countDown(); worker.join(5000) }
            assertFalse(worker.isAlive)
            assertEquals("cancelled", outcome.get().getString("state"))
        }
    }

    @Test fun replacedSessionOrPolicyInvalidatesEvenWhenTheRawConfigurationIsIdentical() {
        Fixture().use { f ->
            assertTrue(f.owner.prepare())
            f.identityCurrent = false
            assertEquals("cancelled", f.owner.start(f.owner.startToken).getString("state"))
            assertEquals(0, f.native.starts)
        }
        Fixture().use { f ->
            val originalHash = f.scope.config
            assertTrue(f.owner.prepare())
            f.republish()
            assertEquals(originalHash, f.scope.config)
            assertFalse(f.authority.current(f.now))
            assertEquals("cancelled", f.owner.status().getString("state"))
        }
    }

    @Test fun stopAndNetworkGenerationChangesDiscardResultsBeforeAndAfterReadback() {
        Fixture().use { f ->
            assertTrue(f.owner.prepare())
            f.runtimeCurrent = false
            assertEquals("cancelled", f.owner.start(f.owner.startToken).getString("state"))
            assertEquals(0, f.native.starts)
        }
        Fixture().use { f ->
            assertTrue(f.owner.prepare()); f.owner.start(f.owner.startToken)
            f.now = 1200; f.native.state = "completed"
            f.native.beforeRead = { RouteSnapshot.owner(f.scope.copy(network = f.scope.network + 1)) }
            val value = f.owner.status()
            assertEquals("cancelled", value.getString("state")); assertFalse(value.has("checkPlan"))
        }
    }

    @Test fun stagedAssignmentCannotBorrowThePreviouslyCommittedRuntimePermission() {
        Fixture().use { f ->
            assertTrue(f.owner.prepare())
            f.stageDifferentPolicy()
            assertEquals("prepared", f.assignment.journal.phase)
            assertNull(f.runtime.assignedRouteDiagnostic(f.login, f.permit, 1) { true })
            assertFalse(f.authority.current(f.now))
            assertEquals("cancelled", f.owner.start(f.owner.startToken).getString("state"))
            assertEquals(0, f.native.starts)
        }
    }

    @Test fun conservativeSignedAndManagedDeadlinesRejectEqualityRollbackAndRenewal() {
        Fixture().use { f ->
            assertEquals(31_000L, f.authority.deadline)
            val near = checkNotNull(AssignedRouteDiagnosticAuthority.capture(f.permit, f.active, f.authority.activation,
                f.login.deviceId, f.thumb, 1, f.time, 59_000, 100_000) { true })
            assertTrue(near.deadline < 60_000)
            assertTrue(f.time.window(1, near.deadline).upperMs < f.permit.expiresAtMs)
            assertFalse(near.current(near.deadline)); assertFalse(near.current(58_999))
            val managed = checkNotNull(AssignedRouteDiagnosticAuthority.capture(f.permit, f.active, f.authority.activation,
                f.login.deviceId, f.thumb, 1, f.time, 1000, 1002) { true })
            assertTrue(managed.current(1001)); assertFalse(managed.current(1002))
            assertNull(AssignedRouteDiagnosticAuthority.capture(f.permit, f.active, f.authority.activation,
                f.login.deviceId, f.thumb, 2, f.time, 1000, 2000) { true })
            assertTrue(f.owner.prepare()); f.now = f.authority.deadline
            assertEquals("cancelled", f.owner.start(f.owner.startToken).getString("state"))
            assertEquals(0, f.native.starts)
        }
    }

    @Test fun malformedNativeProjectionRetiresOnlyItsRequestAndNeverUpdatesRouteHealth() {
        Fixture().use { f ->
            val before = f.snapshot()
            assertTrue(f.owner.prepare()); f.native.extra = true
            assertEquals("unavailable", f.owner.start(f.owner.startToken).getString("state"))
            assertEquals(1, f.native.cancels); assertEquals(before, f.snapshot())
            assertFalse(f.owner.prepare())
        }
    }

    @Test fun oldClosureCannotCancelAReplacementOwnerAndMainCannotRunWorkerEffects() {
        Fixture().use { old ->
            assertTrue(old.owner.prepare()); old.owner.close()
            Fixture().use { replacement ->
                assertTrue(replacement.owner.prepare())
                old.owner.close(); old.screen.die()
                assertEquals(0, replacement.native.cancels)
                InstrumentationRegistry.getInstrumentation().runOnMainSync {
                    assertEquals("unavailable", replacement.owner.start(replacement.owner.startToken).getString("state"))
                    assertEquals("unavailable", replacement.owner.status().getString("state"))
                }
                assertEquals(0, replacement.native.starts)
                assertEquals("running", replacement.owner.start(replacement.owner.startToken).getString("state"))
            }
        }
    }

    @Test fun absentReadyServiceDoesNotBindStartOrExposeAnyProductionCommand() {
        Fixture().use { f ->
            assertNull(TunnelService().assignedRouteDiagnosticEngine(f.authority) { false })
            assertFalse(f.authority.toString().contains(f.permit.commandId))
            assertFalse(f.owner.toString().contains(f.permit.permitHash))
            assertEquals(0, f.creates); assertEquals(0, f.native.starts)
        }
    }
}
