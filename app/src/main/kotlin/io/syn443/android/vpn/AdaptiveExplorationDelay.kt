package io.syn443.android.vpn

import io.syn443.decision.Decision

/** A local pacing hint only, installed after a successful optional handoff.
 * Numeric epochs, uptime and the existing attempt ordinal carry no device,
 * profile or endpoint identity. Nothing here can authorize or advance work. */
internal object AdaptiveExplorationDelay {
    fun afterHandoff(at: Long, network: Long, activation: Long, engine: Long,
        groupOrdinal: Int, attempt: Long): Long {
        require(at in 0..(Decision.MAX_TIME - 600_000))
        require(network in 0..Decision.MAX_GENERATION && activation in 0..Decision.MAX_GENERATION &&
            engine in 0..Decision.MAX_GENERATION && groupOrdinal in 0..15 && attempt in 1..Decision.MAX_TIME)
        // Reduce before mixing: even the largest accepted counters cannot
        // overflow. Coprime steps rotate the 121 bounded, one-second phases.
        val phase = (at % 121 + (network % 121) * 17 + (activation % 121) * 31 +
            (engine % 121) * 43 + groupOrdinal * 53 + (attempt % 121) * 37) % 121
        return at + 300_000 + phase * 1_000
    }
}
