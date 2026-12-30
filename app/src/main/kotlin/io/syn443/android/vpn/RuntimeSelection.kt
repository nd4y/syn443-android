package io.syn443.android.vpn

import io.syn443.identity.RuntimeObservation
import io.syn443.identity.TimeWindow
import io.syn443.identity.TrustedTime

/** Reproduce the public Outbounds order in Go Payload.ConsoleSettings. The
 * selected member comes from the live check, never from a selector default. */
internal object RuntimeSelection {
    private const val TTL = 60_000L
    /** Only evidence newer than the current grant and clock anchor qualifies.
     * Date the observation conservatively, independently of queue/dispatch time. */
    fun capture(
        sample: RuntimeObservation.Report, engine: String, evidence: RuntimeRouteEvidence,
        grantedAt: Long, clock: TrustedTime, boot: Int, elapsed: Long,
    ): RuntimeObservation.Selection? = runCatching {
        require(sample.version == 1 && sample.phase == "online" && sample.engineKnown &&
            sample.engineActive && sample.policyRevision > 0 && sample.network in setOf("wifi", "cellular"))
        val measured = evidence.sampledElapsedMs
        require(grantedAt >= 0 && measured > grantedAt && measured <= elapsed && elapsed - measured < TTL)
        val stamp = clock.window(boot, measured).lowerMs
        val now = clock.window(boot, elapsed)
        require(sample.sampledAtMs == RuntimeObservation.sampleTime(now))
        RuntimeObservation.selection(engine, evidence.selectorTag, evidence.memberTag, stamp)?.also {
            require(fresh(it, now))
            sample.copy(version = 2, selectedRoute = it).validate()
        }
    }.getOrNull()

    fun fresh(selection: RuntimeObservation.Selection, now: TimeWindow): Boolean =
        selection.observedAtMs > 0 && now.lowerMs >= selection.observedAtMs &&
            now.upperMs >= now.lowerMs && now.upperMs - selection.observedAtMs < TTL
}
