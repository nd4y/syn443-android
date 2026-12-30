package io.syn443.android.vpn

import io.syn443.identity.*
import io.syn443.policy.Journal
import io.syn443.policy.Policy
import java.util.Collections
import java.util.concurrent.atomic.AtomicBoolean

/** One borrowed foreground operation. Only current() is a transport-thread check. */
internal class LocalTrialLogin private constructor(
    val session: SessionReply,
    val bootstrap: Bootstrap,
    val scope: IdentityScope,
    val installed: BootstrapTrustStore.TrialBootstrap,
    val journal: Journal,
    val boot: Int,
    val adminContextBinding: String,
    val baselineEnvelopeHash: String,
    key: ProofKey,
    elapsed: () -> Long,
    transport: (LocalTrialLogin) -> IdentityExchange,
    private val live: () -> Boolean,
    private val verify: (Long, Long) -> Boolean,
) {
    private val worker = Thread.currentThread()
    private val retired = AtomicBoolean()

    fun current(): Boolean {
        if (scope.isCancelled || retired.get()) return false
        if (!runCatching(live).getOrDefault(false)) retired.set(true)
        return !scope.isCancelled && !retired.get()
    }

    internal fun onWorker() = Thread.currentThread() === worker && !worker.isInterrupted && current()
    fun confirmed(lowerMs: Long, upperMs: Long): Boolean {
        if (Thread.currentThread() !== worker || !current()) return false
        if (!runCatching { verify(lowerMs, upperMs) }.getOrDefault(false)) retired.set(true)
        return current()
    }

    // Cache the public key on the login worker. AuthProtocol checks the thumbprint
    // again immediately before dispatch, where a Keystore call would block.
    val protocol = AuthProtocol(bootstrap, object : ProofKey {
        override val publicKey = key.publicKey
        override fun sign(input: ByteArray): ByteArray {
            if (Thread.currentThread() !== worker || !current()) throw AuthException(AuthFailure.CANCELLED)
            return key.sign(input)
        }
    }, IdentityExchange { method, url, headers, body, child, maxBody ->
        val base = bootstrap.apiOrigin + "/v1/device/local-trial/"
        if (Thread.currentThread() !== worker || !current() || !scope.ownsRequest(child) ||
            method != "POST" || body == null || body.size !in 1..1024 ||
            headers["Authorization"] != "DPoP " + session.session.accessToken ||
            (url != base + "witness" && url != base + "review" && url != base + "delivery"))
            throw AuthException(AuthFailure.CANCELLED)
        val reply = transport(this).request(method, url, headers, body, child, maxBody)
        // BoundedHttp closes its child before returning even a successful reply.
        // Cancellation of the parent operation still rejects and clears that reply.
        if (!current()) {
            reply.body.fill(0)
            throw AuthException(AuthFailure.CANCELLED)
        }
        reply
    }, {
        // AuthProtocol calls this on both pre-write checks, including the body.
        if (!current()) throw AuthException(AuthFailure.CANCELLED)
        boot
    }, elapsed)

    override fun toString() = "LocalTrialLogin([redacted])"

    companion object {
        fun capture(
            login: LoginIntent, payload: LoginPayload, store: LoginJournal, assigned: AssignedPolicyRuntime,
            trust: BootstrapTrustStore, scope: IdentityScope, readBoot: () -> Int, elapsed: () -> Long,
            adminContextBinding: String,
            present: () -> Boolean, transport: (LocalTrialLogin) -> IdentityExchange,
        ): LocalTrialLogin? {
            if (!present() || scope.isCancelled || login.phase != LoginPhase.POLICY_CACHED) return null
            val fence = store.captureDiagnosticFence(login)
            val session = requireNotNull(payload.requireBound(login).session)
            val bootstrap = payload.bootstrap.copy(roots = Collections.unmodifiableMap(payload.bootstrap.roots.toMap()))
            val view = assigned.read(login)
            val permit = requireNotNull(view.permit)
            val state = view.state
            val clock = requireNotNull(state.time)
            val journal = state.journal
            val active = requireNotNull(journal.active)
            require(!permit.offlineOnly && view.candidate == null && state.applyBoot == -1 &&
                state.applyDeadlineElapsed == 0L && journal.phase == "committed" && journal.candidate == null &&
                journal.desired == active && journal.lastGood == active && journal.activationGeneration > 0)
            val boot = readBoot()
            val started = elapsed()
            val verified = permit.authorized(login, state, boot, started)
            val policy = verified.payload
            require(verified.envelope == active && policy.schemaVersion == 2 && policy.operation == "configure" &&
                policy.algorithmRevision == Policy.BASELINE_ALGORITHM && policy.revision == journal.maxRevision &&
                policy.securityEpoch == journal.epoch && policy.revocationFloor == journal.floor &&
                policy.targetDevice == login.deviceId && policy.keyThumbprint == login.thumbprint)
            val expected = DeviceActivationReport(1, policy.revision, login.policyHash,
                journal.activationGeneration, "committed", policy.revision)
            require(state.activationReport == expected)
            val until = minOf(session.session.accessUntilMs, session.session.refreshUntilMs, policy.offlineUntilMs)
            fun bounds(now: Long): TimeWindow {
                require(now in started until permit.deadlineElapsed)
                val a = clock.window(boot, now)
                val b = session.time.window(boot, now)
                val lower = minOf(a.lowerMs, b.lowerMs)
                val upper = maxOf(a.upperMs, b.upperMs)
                require(lower >= policy.notBeforeMs && upper < until)
                return TimeWindow(lower, upper)
            }
            val initial = bounds(started)
            val installed = trust.localTrialBootstrap(bootstrap, initial.lowerMs, initial.upperMs) ?: return null
            require(installed.serviceAuthority == login.authority)
            val key = DeviceKey.open(login.keyAlias)

            fun live(): Boolean {
                if (!present() || !store.ownsDiagnosticFence(fence) || !assigned.hasDiagnosticPermit(permit)) return false
                bounds(elapsed())
                return true
            }
            fun verify(lower: Long, upper: Long): Boolean {
                require(lower in policy.notBeforeMs..upper && upper < until && readBoot() == boot)
                val stored = LoginPayload.decode(store.readProtected(login), login)
                require(stored.session == session && stored.bootstrap == bootstrap &&
                    Identity.thumbprint(key.publicKey) == login.thumbprint && store.readAssignment(login) == state)
                require(assigned.read(login) === view && Assignments.report(state, login, payload, boot, elapsed()) == expected)
                val now = bounds(elapsed())
                return trust.localTrialBootstrapCurrent(bootstrap, minOf(lower, now.lowerMs),
                    maxOf(upper, now.upperMs), installed)
            }

            val snapshot = journal.copy(failedRevisions = journal.failedRevisions.toList(),
                failedSnapshots = journal.failedSnapshots.toList(), baseline = journal.baseline.toList())
            return LocalTrialLogin(session, bootstrap, scope, installed, snapshot, boot,
                adminContextBinding, login.policyHash, key, elapsed, transport, ::live, ::verify)
                .takeIf { it.confirmed(initial.lowerMs, initial.upperMs) }
        }
    }
}
