package io.syn443.android.vpn

import android.os.Build
import android.os.Looper
import io.syn443.android.BuildConfig
import io.syn443.android.vpn.LocalTrialSession.Frame
import io.syn443.identity.AdminServiceDiscovery
import io.syn443.identity.Bootstrap
import io.syn443.identity.BootstrapTrust
import io.syn443.identity.Identity
import io.syn443.identity.IdentityExchange
import io.syn443.identity.IdentityScope
import io.syn443.identity.Reply
import io.syn443.identity.ServiceFloor
import io.syn443.identity.TrustAnchor
import io.syn443.policy.Journal
import io.syn443.policy.Policy
import io.syn443.policy.VerifiedLocalTrialPermit
import io.syn443.recovery.Checkpoint
import io.syn443.recovery.Recovery
import java.util.Collections

/**
 * One attempt per review. A descriptor proves the identity of the service,
 * never which adapter actually delivered it. Only the captured tunnel owner
 * may attach the response from this exact candidate path.
 */
internal class LocalTrialPreflight(
    private val owner: Any,
    private val permit: VerifiedLocalTrialPermit,
    private val saved: LocalTrialJournal.Binding,
) {
    /** Independent snapshots from the ordinary owner and installed trust store.
     * Never populate these from candidate bytes or from the incoming response.
     * replacementReady observes capacity. The controller still owns both
     * actual restart admissions and the native fence. */
    class Evidence(
        val bootstrap: Bootstrap, val anchor: TrustAnchor, val floor: ServiceFloor, val descriptor: String,
        val assignment: Journal, val checkpoint: Checkpoint, val generation: Long, val wallMs: Long,
        val leaseDeadlineMs: Long, val runningContentHash: String,
    )

    class Request internal constructor(
        val owner: Any, val boot: Int, val networkEpoch: Long, val generation: Long, val activation: Long,
        val baselineHash: String, val leaseDeadlineMs: Long,
        val candidateHash: String, val trialHash: String, val permitHash: String, val intentHash: String,
        val url: String, val startedMs: Long, val deadlineMs: Long, internal val authority: String,
    ) {
        val method = "GET"
        val headers: Map<String, String> = Collections.unmodifiableMap(
            mapOf("Accept" to "application/jose", "Cache-Control" to "no-store"))
        val maxBody = BootstrapTrust.MAX_MANIFEST
        override fun toString() = "LocalTrialPreflight.Request([redacted])"
    }

    /** Never accept a caller-supplied URL, body, selected route or flag as
     * native evidence. The engine path must pin the original dispatch, boot
     * and network through the final byte and account for cleanup before return. */
    class Response private constructor(
        val request: Request, val owner: Any, val networkEpoch: Long, val candidateHash: String,
        val method: String, val url: String, val sentHeaders: Map<String, String>,
        val hasBody: Boolean, val redirects: Int, val reply: Reply,
    ) {
        companion object {
            /** Production accepts only the captured live tunnel service. The
             * native HTTPS reader checks status, headers, framing and EOF. It
             * returns a bounded descriptor, never a route chosen by the caller. */
            internal fun fromEngine(
                request: Request, candidate: ByteArray, service: TunnelService, attached: () -> Boolean,
            ): Response? {
                worker()
                val dispatch = try { service.prepareTrialService(request, attached) }
                    catch (_: Exception) { null } ?: return null
                return exchange(request, candidate, dispatch, attached, android.os.SystemClock::elapsedRealtime) {
                    Thread.sleep(it)
                }
            }

            internal fun exchangeForTest(
                request: Request, candidate: ByteArray, dispatch: TrialServiceDispatch,
                attached: () -> Boolean, elapsed: () -> Long, pause: (Long) -> Unit,
            ): Response? {
                require(BuildConfig.DEBUG && Build.HARDWARE in setOf("ranchu", "goldfish"))
                return exchange(request, candidate, dispatch, attached, elapsed, pause)
            }

            private fun exchange(
                request: Request, candidate: ByteArray, dispatch: TrialServiceDispatch,
                attached: () -> Boolean, elapsed: () -> Long, pause: (Long) -> Unit,
            ): Response? {
                val body = dispatch.exchange(request, candidate, attached, elapsed, pause) ?: return null
                return Response(request, request.owner, request.networkEpoch, request.candidateHash,
                    request.method, request.url, request.headers, false, 0,
                    Reply(200, mapOf("content-type" to listOf("application/jose")), body))
            }

            internal fun running(
                request: Request, dispatch: RunningTrialDispatch, attached: () -> Boolean,
            ): Response? {
                worker()
                val body = dispatch.exchange(request, attached) ?: return null
                return try {
                    Response(request, request.owner, request.networkEpoch, request.candidateHash,
                        request.method, request.url, request.headers, false, 0,
                        Reply(200, mapOf("content-type" to listOf("application/jose")), body))
                } catch (e: Throwable) {
                    body.fill(0)
                    throw e
                }
            }

            internal fun isolatedForTest(
                request: Request, reply: Reply, owner: Any = request.owner, networkEpoch: Long = request.networkEpoch,
                candidateHash: String = request.candidateHash, method: String = request.method, url: String = request.url,
                sentHeaders: Map<String, String> = request.headers, hasBody: Boolean = false, redirects: Int = 0,
            ): Response {
                require(BuildConfig.DEBUG && Build.HARDWARE in setOf("ranchu", "goldfish"))
                return Response(request, owner, networkEpoch, candidateHash, method, url, sentHeaders.toMap(),
                    hasBody, redirects, Reply(reply.status, reply.headers.mapValues { it.value.toList() }, reply.body.copyOf()))
            }
        }
    }

    /** Identity-only. Only this review's recorded successful observation counts. */
    class Proof internal constructor()

    companion object {
        // BoundedHttp.exchange, as used by AdminServiceDiscovery.
        private const val REQUEST_MS = 20_000L
        // TunnelService.HostFence stop/start and PolicyChecks' CheckJob batch.
        // A new owner resets lastProbe. No partial batch or time extension.
        private const val RESTORE_MS = 3_000L + 15_000L + 30_000L

        internal fun worker() {
            if (Looper.myLooper() == Looper.getMainLooper() || Thread.currentThread().name.startsWith("Binder:"))
                throw LocalTrialJournalException(LocalTrialJournalFailure.WRONG_THREAD)
        }
    }

    private var request: Request? = null
    private var answered = false
    private var proof: Proof? = null
    private var consumed = false

    private fun Evidence.authority(raw: String, frame: Frame<*>, expected: Bootstrap): String {
        val first = checkNotNull(BootstrapTrust.adminDiscovery(raw, anchor, floor, expected, frame.lowerMs / 1000))
        val last = checkNotNull(BootstrapTrust.adminDiscovery(raw, anchor, floor, expected, frame.upperMs / 1000))
        require(first.binding == last.binding && first.metadata == last.metadata &&
            first.metadata.apiOrigin == expected.apiOrigin && expected.controlPanelOrigin == expected.apiOrigin)
        return first.binding
    }

    private fun checked(
        frame: Frame<*>, previous: Request?, handoff: Boolean = false, running: Any? = null,
    ): Request? = try {
        val evidence = checkNotNull(frame.evidence)
        val grant = checkNotNull(frame.binding)
        val window = saved.verifiedWindow
        require(frame.desiredOn && (handoff || frame.owner === (running ?: owner)) && frame.boot == window.boot &&
            frame.networkEpoch == window.networkEpoch && frame.elapsedMs in window.observedElapsedMs until window.trialDeadlineMs &&
            permit.current(grant, frame.lowerMs, frame.upperMs))
        require(window.restoreDeadlineMs - window.trialDeadlineMs > RESTORE_MS &&
            evidence.leaseDeadlineMs > window.restoreDeadlineMs &&
            (handoff || evidence.runningContentHash ==
                (if (running == null) permit.baselineContentHash else permit.candidateContentHash)))
        require(Recovery.current(evidence.checkpoint, evidence.generation) &&
            Recovery.replacementReady(evidence.checkpoint, evidence.wallMs, slots = if (running == null) 2 else 1))
        val state = evidence.assignment
        val envelope = checkNotNull(state.active)
        require(state.phase == "committed" && state.candidate == null && state.desired == envelope &&
            state.lastGood == envelope && envelope.length in 1..524_288 &&
            Identity.hash(envelope.toByteArray()) == saved.baselineEnvelopeHash)
        val bootstrap = evidence.bootstrap.copy(roots = evidence.bootstrap.roots.toMap())
        require(bootstrap.tlsCaDer.isEmpty() && bootstrap.apiOrigin == bootstrap.controlPanelOrigin)
        Identity.controlOrigin(bootstrap.apiOrigin)
        val authority = evidence.authority(evidence.descriptor, frame, bootstrap)
        require(Identity.bootstrapAuthority(bootstrap) == grant.serviceAuthority)
        val verified = Policy.verifyBound(envelope, bootstrap.roots, grant.ownDevice, grant.keyThumbprint, frame.lowerMs)
        val policy = verified.payload
        require(policy.operation == "configure" && policy.revision == saved.baselinePolicyRevision &&
            policy.contentHash == saved.baselineContentHash && policy.offlineUntilMs > saved.restoreUntilMs &&
            policy.securityEpoch >= maxOf(state.epoch, grant.securityEpoch) && policy.revision >= state.floor &&
            policy.activation.checks.count { it.required } == window.baselineRequiredCount &&
            Policy.internetChecks(true, verified, saved.baselineContentHash).size == window.baselineRequiredCount)
        if (previous == null) {
            val remaining = permit.trialUntilMs - frame.upperMs
            // TrustedTime can advance its upper bound by an extra millisecond per
            // started five seconds. Reserve that drift before fixing the running
            // deadline so every subsequent projection must still cover it.
            val drift = if (running == null) 0L else (minOf(REQUEST_MS, remaining) + 4_999L) / 5_000L
            Request(running ?: owner, frame.boot, frame.networkEpoch, evidence.generation, state.activationGeneration,
                permit.baselineContentHash, evidence.leaseDeadlineMs,
                permit.candidateContentHash, saved.trialHash, saved.permitHash, saved.intentHash,
                bootstrap.apiOrigin + "/.well-known/syn443/bootstrap/" + bootstrap.serviceId,
                frame.elapsedMs, minOf(window.trialDeadlineMs, frame.elapsedMs + REQUEST_MS,
                    frame.elapsedMs + remaining - drift), authority)
        } else {
            require(frame.elapsedMs in previous.startedMs until previous.deadlineMs &&
                evidence.generation == previous.generation && state.activationGeneration == previous.activation &&
                previous.baselineHash == permit.baselineContentHash &&
                (handoff || evidence.leaseDeadlineMs == previous.leaseDeadlineMs) &&
                (running == null || frame.elapsedMs + (permit.trialUntilMs - frame.upperMs) >= previous.deadlineMs) &&
                authority == previous.authority)
            previous
        }
    } catch (_: Exception) { null }

    fun begin(frame: Frame<*>): Request? {
        worker()
        if (request != null) return null
        return checked(frame, null)?.also { request = it }
    }

    fun verify(response: Response, frame: Frame<*>): Proof? {
        worker()
        val expected = request ?: return null
        if (answered || response.request !== expected) return null
        answered = true
        if (checked(frame, expected) == null || !trusted(expected, response, frame)) return null
        return Proof().also { proof = it }
    }

    /** A preflight proof is never evidence about the running candidate.
     * Use a distinct request, the actual new receipt and the same trust
     * anchor and activation. One replacement slot remains for restoration. */
    fun running(owner: Any, frame: Frame<*>): Request? {
        worker()
        val before = request ?: return null
        if (!consumed || owner === before.owner || frame.owner !== owner) return null
        val live = checked(frame, null, running = owner) ?: return null
        return live.takeIf {
            it.generation == before.generation && it.activation == before.activation &&
                it.startedMs >= before.startedMs && it.leaseDeadlineMs == before.leaseDeadlineMs &&
                it.url == before.url && it.authority == before.authority && it.deadlineMs > it.startedMs
        }
    }

    fun runningCurrent(expected: Request, frame: Frame<*>): Boolean {
        worker()
        if (!consumed || expected === request || frame.owner !== expected.owner ||
            frame.elapsedMs !in expected.startedMs until expected.deadlineMs) return false
        return checked(frame, expected, running = expected.owner) === expected
    }

    fun verifyRunning(expected: Request, response: Response, frame: Frame<*>): Boolean {
        worker()
        return response.request === expected && runningCurrent(expected, frame) &&
            trusted(expected, response, frame)
    }

    private fun trusted(expected: Request, response: Response, frame: Frame<*>): Boolean {
        return try {
            val evidence = checkNotNull(frame.evidence)
            val bootstrap = evidence.bootstrap.copy(roots = evidence.bootstrap.roots.toMap())
            val exchange = IdentityExchange { method, url, headers, body, _, maximum ->
                require(response.owner === expected.owner && response.networkEpoch == expected.networkEpoch &&
                    response.candidateHash == expected.candidateHash && response.redirects == 0 &&
                    response.method == expected.method && response.method == method && response.url == expected.url &&
                    response.url == url && !response.hasBody && body == null && response.sentHeaders == expected.headers &&
                    response.sentHeaders == headers && maximum == expected.maxBody)
                require(response.reply.headers.keys.all { it == it.lowercase() })
                require(response.reply.headers.keys.none {
                    it.equals("location", true) || it.equals("set-cookie", true) || it.equals("www-authenticate", true)
                })
                response.reply
            }
            val received = AdminServiceDiscovery(bootstrap, exchange).fetch(IdentityScope())
            require(evidence.authority(received.raw, frame, bootstrap) == expected.authority)
            true
        } catch (_: Exception) { false }
    }

    fun consume(value: Proof?, frame: Frame<*>): Boolean {
        worker()
        if (value == null || value !== proof || consumed) return false
        proof = null
        consumed = true
        return current(frame)
    }

    /** During the handoff the original owner is already gone. Recheck the
     * same signed service, baseline and restart capacity before reservation.
     * The lifecycle checks the new dispatch owner by reference. */
    fun withinAttempt(frame: Frame<*>): Boolean {
        worker()
        val expected = request ?: return false
        return consumed && checked(frame, expected, handoff = true) != null
    }

    /** Recheck after journal I/O before allowing retirement of the original host. */
    fun current(frame: Frame<*>): Boolean {
        worker()
        val expected = request ?: return false
        return consumed && checked(frame, expected) != null
    }
}
