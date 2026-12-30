package io.syn443.android

import android.content.Context
import android.os.SystemClock
import android.provider.Settings
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import io.syn443.android.vpn.*
import io.syn443.identity.*
import io.syn443.policy.Canonical
import io.syn443.policy.Journal
import io.syn443.policy.Policy
import io.syn443.recovery.Checkpoint
import kotlinx.serialization.encodeToString
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.Signature
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Locale
import java.util.UUID
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

@RunWith(AndroidJUnit4::class)
class LocalTrialLoginTest {
    private class Fixture : AutoCloseable {
        private val context = ApplicationProvider.getApplicationContext<Context>()
        private val namespace = "test-" + UUID.randomUUID()
        private val alias = DeviceKey.newAlias()
        private val boot = Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT)
        val now = System.currentTimeMillis() / 1000 * 1000
        val elapsed = AtomicLong(1_000)
        val service = TrialService(now, TrialService.API, TrialService.API)
        private val evidence = service.snapshot()
        val trust = BootstrapTrustStore(context, "$namespace-trust", evidence.anchor)
        val store = LoginJournal(context, namespace)
        val attached = AtomicBoolean(true)
        val posts = AtomicInteger()
        val receipt = Identity.random()
        var onRequest: (BoundedHttp.Scope) -> Unit = {}
        private var recovering = true
        private val exchange = IdentityExchange { method, url, _, body, child, _ ->
            // Cold recovery restores the actual RAM owner before its normal read fails offline.
            if (recovering) throw AuthException(AuthFailure.TRANSPORT)
            posts.incrementAndGet()
            check(method == "POST" && url == TrialService.API + "/v1/device/local-trial/witness")
            check(body != null && body.size in 1..1024)
            onRequest(child)
            val date = DateTimeFormatter.ofPattern("EEE, dd MMM uuuu HH:mm:ss 'GMT'", Locale.US)
                .withZone(ZoneOffset.UTC).format(Instant.ofEpochMilli(now))
            Reply(200, mapOf("date" to listOf(date), "content-type" to listOf("application/json"),
                "cache-control" to listOf("no-store")),
                """{"schemaVersion":2,"witnessId":"$receipt","expiresAtMs":${now + 45_000}}""".toByteArray())
        }
        val controller = LoginController.isolatedForTest(context, namespace, exchange, anchor = evidence.anchor,
            reportVpnOn = { false }, monotonicMillis = elapsed::get)
        lateinit var login: LoginIntent
        lateinit var payload: LoginPayload
        lateinit var state: AssignmentState

        fun start() {
            val bootstrap = trust.acceptDefaultDescriptor(evidence.descriptor)
            val empty = store.snapshot()
            val reserved = store.commit(empty, LoginRecovery.reserve(empty, empty.generation, bootstrap, alias))
            val thumb = Identity.thumbprint(DeviceKey.create(alias).publicKey)
            val device = Identity.random()
            val baseline = Policy.verifyBound(service.envelope, bootstrap.roots, "fixture-device", service.thumbprint, now)
                .payload.copy(targetDevice = device, keyThumbprint = thumb)
            val header = """{"alg":"ES256","kid":"fixture","typ":"syn443-policy+jws"}"""
            val canonical = Canonical.encode(Canonical.parse(Policy.json.encodeToString(baseline)))
            val input = Identity.encode(header.toByteArray()) + "." + Identity.encode(canonical.toByteArray())
            val signature = Signature.getInstance("SHA256withECDSA").run {
                initSign(service.signer.private)
                update(input.toByteArray(Charsets.US_ASCII))
                sign()
            }
            val envelope = input + "." + Identity.encode(Identity.derToRaw(signature))
            val verified = Policy.verifyBound(envelope, bootstrap.roots, device, thumb, now)
            val checks = listOf(true, true)
            val journal = Policy.finish(Policy.begin(Policy.stage(Journal(), verified), checks), verified, checks, true)
            val time = TrustedTime(boot, elapsed.get(), now, now + 1_000)
            val bound = reserved.copy(phase = LoginPhase.POLICY_CACHED, revision = reserved.revision + 1,
                thumbprint = thumb, ownerTag = LoginRecovery.ownerTag(bootstrap, "synthetic-owner"),
                maybeRegistered = true, deviceId = device, sessionGeneration = 4,
                policyHash = Identity.hash(envelope.toByteArray()))
            val session = DeviceSession(device, Identity.random(), Identity.random(), now + 90_000,
                now + 180_000, bound.sessionGeneration, Identity.random())
            payload = LoginPayload(bootstrap, session = SessionReply(session, time, bound.authority, thumb))
            login = store.prepare(reserved, payload.encode()).use {
                store.commit(reserved, bound.copy(protectedHash = it.hash), it)
            }
            val identity = AssignmentIdentity(login.authority, login.generation, device, thumb)
            state = Assignments.confirmActive(AssignmentState(identity, journal, time), login, payload,
                login.policyHash, journal.activationGeneration, baseline.contentHash, boot, elapsed.get())
            persist(state)
            controller.recover()
            idle()
            recovering = false
            check(store.snapshot() == login && controller.assignedRuntime.read(login).permit != null)
        }

        fun persist(value: AssignmentState) {
            store.prepareAssignment(login, value).use { store.commitAssignment(login, it) }
        }

        fun publish(value: AssignmentState) {
            val runtime = controller.assignedRuntime
            runtime.publish(runtime.prepare(login, payload, value))
        }

        fun witness(access: LocalTrialLogin): LocalTrialWitness {
            val pin = access.installed
            val installed = LocalTrialWitness.InstalledBootstrap(access.bootstrap.serviceId, pin.floor.revision,
                pin.floor.hash, pin.anchorHash, pin.serviceAuthority)
            return LocalTrialWitness(Identity.random(), login.deviceId, Identity.random(), state.journal.maxRevision,
                login.policyHash, state.journal.activationGeneration, installed)
        }

        fun idle() {
            val end = SystemClock.elapsedRealtime() + 20_000
            while (controller.loginReadStatus().getBoolean("busy")) {
                check(SystemClock.elapsedRealtime() < end)
                Thread.sleep(10)
            }
        }

        fun borrow(allowed: Boolean = true, work: (LocalTrialLogin) -> Unit = {}) {
            val failure = AtomicReference<Throwable?>()
            val access = AtomicReference<LocalTrialLogin?>()
            val completions = AtomicInteger()
            val released = AtomicBoolean()
            check(controller.withLocalTrialLogin(attached::get, finished = {
                released.set(access.get()?.scope?.isCancelled != false)
                completions.incrementAndGet()
            }) {
                try {
                    check(access.compareAndSet(null, it))
                    work(it)
                } catch (e: Throwable) {
                    failure.set(e)
                }
            })
            idle()
            check(completions.get() == 1 && released.get())
            failure.get()?.let { throw it }
            check((access.get() != null) == allowed)
            access.get()?.let { check(it.scope.isCancelled && !it.current() && !it.confirmed(now, now + 1_000)) }
        }

        override fun close() {
            idle()
            controller.shutdownTest()
            DeviceKey.deleteOwned(alias)
            check(File(context.noBackupFilesDir, "login/$namespace").deleteRecursively())
            val owned = Regex(Regex.escape("$namespace-trust") + "(?:-admin-[A-Za-z0-9_-]{43})?\\.bin(?:\\.bak|\\.new)?")
            context.noBackupFilesDir.listFiles().orEmpty().filter { it.isFile && owned.matches(it.name) }
                .forEach { check(it.delete()) }
        }
    }

    private fun fixture(work: Fixture.() -> Unit) = Fixture().use { it.start(); it.work() }

    @Test fun localTrialUsesOnlyCurrentWorkerAndOwnedRequest() = fixture {
        val before = controller.loginReadStatus().toString()
        var escaped: LocalTrialLogin? = null
        borrow { access ->
            escaped = access
            check(Thread.currentThread().name == "syn443-login" && access.current())
            check(access.session == payload.session && access.journal == state.journal &&
                access.installed.descriptor == service.snapshot().descriptor && access.confirmed(now, now + 1_000))
            check(access.onWorker() && access.toString() == "LocalTrialLogin([redacted])")
            val checkpoint = Checkpoint(true, 7)
            val binding = controller.adminContextBinding(login)
            check(controller.adminContextBinding(login.copy(sessionGeneration = login.sessionGeneration + 1)) == binding)
            check(controller.adminContextBinding(login.copy(reauthRevision = login.reauthRevision + 1)) != binding)
            check(LocalTrialDeviceIntent.hash(access, checkpoint) == LocalTrialDeviceIntent.hash(
                binding, state.journal.activationGeneration, access.boot, checkpoint, login.policyHash))
            val other = FutureTask {
                access.current() && !access.onWorker() && !access.confirmed(now, now + 1_000) &&
                    !controller.withLocalTrialLogin({ true }) { error("overlap") }
            }
            Thread(other).start()
            check(other.get(5, TimeUnit.SECONDS))
            val witness = witness(access)
            val foreign = IdentityScope()
            try {
                check(runCatching {
                    access.protocol.witnessLocalTrial(access.session, foreign, witness) { _, _ -> }
                }.exceptionOrNull() is AuthException)
            } finally { foreign.cancel() }
            check(posts.get() == 0)
            var sent: BoundedHttp.Scope? = null
            onRequest = { child ->
                sent = child
                check(access.scope.ownsRequest(child))
                child.cancel() // BoundedHttp.exchangeUri always closes its child in finally.
                check(!access.scope.ownsRequest(child) && access.current())
            }
            val result = access.protocol.witnessLocalTrial(access.session, access.scope, witness) { boot, _ ->
                check(boot == access.boot && access.current())
            }
            check(result.witnessId == receipt && !access.scope.ownsRequest(checkNotNull(sent)))
            check(access.current())
        }
        borrow {
            val old = checkNotNull(escaped)
            check(runCatching {
                old.protocol.witnessLocalTrial(old.session, it.scope, witness(old)) { _, _ -> }
            }.exceptionOrNull() is AuthException)
        }
        val failed = AtomicReference<LocalTrialLogin?>()
        val finished = AtomicInteger()
        check(controller.withLocalTrialLogin(attached::get, finished = { finished.incrementAndGet() }) {
            failed.set(it)
            throw AuthException(AuthFailure.SESSION_EXPIRED)
        })
        idle()
        check(finished.get() == 1)
        check(checkNotNull(failed.get()).let { it.scope.isCancelled && !it.current() })
        check(posts.get() == 1 && store.snapshot() == login && store.readAssignment(login) == state)
        check(controller.loginReadStatus().toString() == before)
    }

    @Test fun localTrialLosesOwnerOnDetachCancellationOrRenewal() = fixture {
        attached.set(false)
        val finished = AtomicBoolean()
        check(!controller.withLocalTrialLogin(attached::get, finished = { finished.set(true) }) { error("detached") })
        check(!finished.get())
        attached.set(true)
        borrow { access ->
            val refused = AtomicBoolean()
            onRequest = { child ->
                attached.set(false)
                refused.set(runCatching { child.admitRequestWrite() }.exceptionOrNull() is AuthException)
            }
            check(runCatching {
                access.protocol.witnessLocalTrial(access.session, access.scope, witness(access)) { _, _ -> }
            }.exceptionOrNull() is AuthException)
            attached.set(true)
            check(posts.get() == 1 && refused.get() && !access.current())
        }
        borrow {
            it.scope.cancel()
            check(!it.current())
        }
        borrow {
            publish(state)
            check(!it.current())
        }
        borrow {
            persist(state)
            check(!it.current())
        }
        borrow {
            store.commit(login, LoginRecovery.cancel(login, login.generation))
            check(!it.current())
        }
        check(posts.get() == 1)
    }

    @Test fun localTrialRequiresExactCommittedReportAndLiveTime() = fixture {
        val missing = state.copy(activationReport = null)
        persist(missing)
        publish(missing)
        borrow(allowed = false)
        val other = state.copy(activationReport = checkNotNull(state.activationReport).copy(
            activationGeneration = state.journal.activationGeneration + 1))
        persist(other)
        publish(other)
        borrow(allowed = false)
        publish(state)
        borrow(allowed = false)
        persist(state)
        borrow {
            trust.acceptDefaultDescriptor(service.otherRevision().body.toString(Charsets.US_ASCII))
            check(!it.confirmed(now, now + 1_000) && !it.current())
        }
        borrow { check(!it.confirmed(now, checkNotNull(payload.session).session.accessUntilMs)) }
        borrow {
            elapsed.addAndGet(89_000)
            check(!it.current())
        }
        borrow(allowed = false)
        check(posts.get() == 0 && store.snapshot() == login && store.readAssignment(login) == state)
    }
}
