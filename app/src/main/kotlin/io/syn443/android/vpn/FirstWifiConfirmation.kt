package io.syn443.android.vpn

import io.syn443.health.Batch
import io.syn443.health.Failure
import io.syn443.health.Outcome
import io.syn443.health.Stage
import io.syn443.recovery.Checkpoint
import io.syn443.recovery.HandoverRecoveryProbe
import io.syn443.recovery.PhysicalTransport
import io.syn443.recovery.RequiredHealthBackoff

/** Move one ordinary check forward on a live, validated Wi-Fi start. No new timer or route selection. */
internal class FirstWifiConfirmation private constructor(
    private val commands: Commands, private val scope: HandoverRecoveryProbe.Scope,
) {
    // Only the explicit command writer can issue this in-memory opportunity.
    // Consume it on the first dispatch, even if binding fails or the link is ineligible.
    class Commands {
        private var generation = -1L
        private var commandedAt = -1L
        private var lastClaim = -1L

        @Synchronized fun command(previous: Checkpoint, accepted: Checkpoint, elapsed: Long) {
            generation = accepted.generation
            commandedAt = if (!previous.desiredOn && accepted.desiredOn &&
                previous.generation + 1 == generation && previous.attempt == 0 && previous.nextWallMs == 0L
            ) elapsed else -1L
        }

        @Synchronized fun bind(current: Checkpoint, epoch: Long, validatedWifiStart: Boolean, elapsed: Long): FirstWifiConfirmation? {
            if (current.generation != generation) return null
            val at = commandedAt
            commandedAt = -1L
            if (!validatedWifiStart || !current.desiredOn || current.attempt != 0 || current.nextWallMs != 0L || epoch <= 0 ||
                at < 0 || elapsed < at || elapsed - at >= HandoverRecoveryProbe.MIN_INTERVAL_MS) return null
            return FirstWifiConfirmation(this, HandoverRecoveryProbe.Scope(generation, epoch, PhysicalTransport.WIFI))
        }

        @Synchronized fun claim(scope: HandoverRecoveryProbe.Scope, budget: HandoverRecoveryProbe, uptime: Long): Boolean {
            if (generation != scope.generation || uptime < lastClaim ||
                (lastClaim >= 0 && uptime - lastClaim < HandoverRecoveryProbe.MIN_INTERVAL_MS) ||
                !budget.claimInitialWifi(scope, uptime)) return false
            lastClaim = uptime
            return true
        }
    }

    private class Retry(val owner: FinalTcpRecheck.Owner, val proof: String, val start: Long, val elapsed: Long)
    private var retry: Retry? = null
    private var sampled = false
    val pending: Boolean get() = retry != null

    // The caller supplies only the first actual batch. capture() requires an
    // enrolled, committed assignment, valid lease and a matching native owner.
    fun observe(
        before: FinalTcpRecheck.Owner?, after: FinalTcpRecheck.Owner?, proof: String, result: Batch,
        start: Long, elapsed: Long, observed: Long,
    ) {
        if (sampled) return
        sampled = true
        val failure = result.observations.singleOrNull() ?: return
        if (before == null || before != after || before.checks != 1 || before.transport != scope.transport ||
            before.scope.intent != scope.generation || before.scope.network != scope.epoch ||
            before.applied.epoch != scope.epoch || !FinalTcpRecheck.isDigest(proof) ||
            !result.complete || failure.outcome != Outcome.FAIL || failure.failure != Failure.TIMEOUT ||
            (failure.stage != Stage.CONNECT && failure.stage != Stage.TLS && failure.stage != Stage.RESPONSE) ||
            start <= 0 || elapsed < 0 || observed < elapsed || observed - elapsed > 5_000L) return
        retry = Retry(before, proof, start, elapsed)
    }

    fun due(lastStart: Long, now: Long, elapsed: Long, backoff: RequiredHealthBackoff): Boolean {
        val pending = retry ?: return false
        return pending.start == lastStart && now >= lastStart &&
            now - lastStart in RequiredHealthBackoff.MIN_PROBE_GAP_MS until HandoverRecoveryProbe.PERIODIC_MS &&
            elapsed >= pending.elapsed && elapsed - pending.elapsed < HandoverRecoveryProbe.PERIODIC_MS && backoff.ready(now)
    }

    fun consume(
        owner: FinalTcpRecheck.Owner?, proof: String, lastStart: Long, now: Long, elapsed: Long,
        backoff: RequiredHealthBackoff, budget: HandoverRecoveryProbe,
    ): Boolean {
        val pending = retry ?: return false
        val current = due(lastStart, now, elapsed, backoff) && pending.owner == owner && pending.proof == proof
        retry = null
        return current && commands.claim(scope, budget, now)
    }
}
