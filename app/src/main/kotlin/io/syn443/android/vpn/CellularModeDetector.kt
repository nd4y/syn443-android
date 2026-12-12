package io.syn443.android.vpn

import io.syn443.decision.NetworkMode
import io.syn443.policy.CellularDetectionPolicy
import io.syn443.recovery.RouteScope
import java.net.Socket
import java.util.concurrent.CompletableFuture
import java.util.concurrent.Executor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

internal data class CellularModeScope(
    val route: RouteScope,
    val physical: PhysicalPathToken,
    val handle: Long,
    val policyRevision: Long,
    val policyAuthority: String,
    val grantHash: String,
    val boot: Int,
    val lease: Long,
) {
    override fun toString() = "CellularModeScope([redacted])"
}

internal class CellularModeEvidence {
    companion object {
        const val MIN_INTERVAL_MS = 30_000L
        private const val SETTLED_INTERVAL_MS = 120_000L
        private const val PROOF_LIFETIME_MS = 180_000L
    }

    data class Proof(val mode: NetworkMode, val until: Long)
    private data class Vote(val mode: NetworkMode, val at: Long)
    private data class Bound(val scope: CellularModeScope, val proof: Proof)

    private var active: CellularModeScope? = null
    private var vote: Vote? = null
    private var inconclusiveRounds = 0
    @Volatile private var bound: Bound? = null

    fun observe(scope: CellularModeScope?) {
        if (scope == active) return
        active = scope
        vote = null
        bound = null
        inconclusiveRounds = 0
    }

    fun proof(scope: CellularModeScope?, now: Long): Proof? = bound?.takeIf { it.scope == scope && now < it.proof.until }?.proof

    fun interval(scope: CellularModeScope, now: Long): Long {
        val current = proof(scope, now)
        if (current != null && current.mode == vote?.mode) return SETTLED_INTERVAL_MS
        return MIN_INTERVAL_MS shl inconclusiveRounds
    }

    fun complete(scope: CellularModeScope, result: NetworkMode?, now: Long) {
        if (active != scope || now >= scope.lease) return
        val earlier = vote
        if (result != NetworkMode.CELLULAR && result != NetworkMode.CELLULAR_RESTRICTED) {
            vote = null
            inconclusiveRounds = (inconclusiveRounds + 1).coerceAtMost(2)
            return
        }
        inconclusiveRounds = 0
        vote = Vote(result, now)
        if (proof(scope, now)?.mode == result || earlier?.mode == result && now - earlier.at in 20_000L..90_000L) {
            bound = Bound(scope, Proof(result, minOf(scope.lease, now + PROOF_LIFETIME_MS)))
        }
    }
}

/** Handler-owned schedule, with one coordinator slot retained until actual exit. */
internal class CellularModeDetector(
    private val checks: Executor,
    private val admission: AdaptiveStartAdmission,
    private val clock: () -> Long,
    private val post: (() -> Unit) -> Unit,
    private val requiredPending: () -> Boolean,
) {
    private class Attempt(val scope: CellularModeScope) {
        val cancelled = AtomicBoolean()
        val receipt = CompletableFuture<AdaptiveStartAdmission.Result>()
        val round = AtomicReference<CellularProbeRound?>()

        fun cancel() {
            cancelled.set(true)
            receipt.cancel(false)
            round.get()?.cancel()
        }
    }

    private val evidence = CellularModeEvidence()
    private var observed: CellularModeScope? = null
    private var running: Attempt? = null
    private var lastStart = -CellularModeEvidence.MIN_INTERVAL_MS

    fun proof(scope: CellularModeScope?, now: Long) = evidence.proof(scope, now)

    fun observe(scope: CellularModeScope?) {
        if (observed == scope) return
        observed = scope
        running?.cancel()
        evidence.observe(scope)
    }

    /** Handler only. Measure the next interval from the first interruption.
     * The detector intervals are multiples of the health interval. Reusing
     * the old start would repeatedly launch late in the same health window.
     * Repeated cancellation must neither postpone the next attempt nor refund it. */
    fun yieldToRequired() {
        val attempt = running ?: return
        if (!attempt.cancelled.get()) {
            lastStart = maxOf(lastStart, clock())
            attempt.cancel()
        }
    }

    fun schedule(scope: CellularModeScope, grant: CellularDetectionPolicy, bindPhysical: (Socket) -> Boolean,
        current: () -> Boolean, completed: () -> Unit) {
        observe(scope)
        if (requiredPending()) {
            yieldToRequired()
            return
        }
        val now = clock()
        if (running != null || now >= scope.lease || now - lastStart < evidence.interval(scope, now) ||
            !admission.canStart(now, true)) return
        val attempt = Attempt(scope)
        running = attempt
        lastStart = now
        val stillCurrent = { !attempt.cancelled.get() && clock() < scope.lease && current() }
        fun measure(): NetworkMode? {
            if (!stillCurrent()) return null
            if (!admission.request(clock(), true) { attempt.receipt.complete(it) }) return null
            val receipt = attempt.receipt.get(1_500L, TimeUnit.MILLISECONDS)
            if (!receipt.allowed || !stillCurrent() || clock() !in receipt.observedAtMs..receipt.latestStartMs) return null
            val round = CellularProbeRound(grant, bindPhysical, stillCurrent, clock, receipt)
            attempt.round.set(round)
            if (!stillCurrent()) round.cancel()
            return round.run()
        }
        try {
            checks.execute {
                val result = try {
                    measure()
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    attempt.cancel()
                    null
                } catch (_: Exception) {
                    null
                }
                post {
                    if (running === attempt) {
                        running = null
                        // A refused or expired admission provides no evidence.
                        // Preserve the last vote and the inconclusive-round count.
                        if (attempt.round.get() != null && observed == attempt.scope && stillCurrent()) {
                            evidence.complete(scope, result, clock())
                            completed()
                        }
                    }
                }
            }
        } catch (_: java.util.concurrent.RejectedExecutionException) {
            running = null
        }
    }
}
