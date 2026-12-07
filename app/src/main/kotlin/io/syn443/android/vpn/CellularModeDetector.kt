package io.syn443.android.vpn

import android.net.Network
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
    data class Proof(val mode: NetworkMode, val until: Long)
    private data class Vote(val mode: NetworkMode, val at: Long)
    private data class Bound(val scope: CellularModeScope, val proof: Proof)

    private var active: CellularModeScope? = null
    private var vote: Vote? = null
    @Volatile private var bound: Bound? = null

    fun observe(scope: CellularModeScope?) {
        if (scope == active) return
        active = scope
        vote = null
        bound = null
    }

    fun proof(scope: CellularModeScope?, now: Long): Proof? = bound?.takeIf { it.scope == scope && now < it.proof.until }?.proof

    fun complete(scope: CellularModeScope, result: NetworkMode?, now: Long) {
        if (active != scope || now >= scope.lease) return
        val earlier = vote
        if (result != NetworkMode.CELLULAR && result != NetworkMode.CELLULAR_RESTRICTED) {
            vote = null
            return
        }
        vote = Vote(result, now)
        if (proof(scope, now)?.mode == result || earlier?.mode == result && now - earlier.at in 20_000L..90_000L) {
            bound = Bound(scope, Proof(result, minOf(scope.lease, now + 90_000L)))
        }
    }
}

/** Handler-owned schedule, with one coordinator slot retained until actual exit. */
internal class CellularModeDetector(
    private val checks: Executor,
    private val admission: AdaptiveStartAdmission,
    private val clock: () -> Long,
    private val post: (() -> Unit) -> Unit,
    private val protect: (Socket) -> Boolean,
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
    private var lastStart = -30_000L

    fun proof(scope: CellularModeScope?, now: Long) = evidence.proof(scope, now)

    fun observe(scope: CellularModeScope?) {
        if (observed == scope) return
        observed = scope
        running?.cancel()
        evidence.observe(scope)
    }

    fun schedule(scope: CellularModeScope, grant: CellularDetectionPolicy, network: Network,
        current: () -> Boolean, completed: () -> Unit) {
        observe(scope)
        val now = clock()
        if (running != null || now >= scope.lease || now - lastStart < 30_000L || !admission.canStart(now, true)) return
        val attempt = Attempt(scope)
        running = attempt
        lastStart = now
        val stillCurrent = { !attempt.cancelled.get() && clock() < scope.lease && current() }
        fun measure(): NetworkMode? {
            if (!stillCurrent()) return null
            if (!admission.request(clock(), true) { attempt.receipt.complete(it) }) return null
            val receipt = attempt.receipt.get(1_500L, TimeUnit.MILLISECONDS)
            if (!receipt.allowed || !stillCurrent() || clock() !in receipt.observedAtMs..receipt.latestStartMs) return null
            val round = CellularProbeRound(grant, { socket ->
                if (!protect(socket)) false else { network.bindSocket(socket); true }
            }, stillCurrent, clock, receipt)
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
                        if (observed == attempt.scope && stillCurrent()) {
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
