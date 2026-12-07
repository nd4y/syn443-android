package io.syn443.android.vpn

/** Process-local timing only. Callers supply the currently owned path under the intent fence. */
internal class NetworkApplyTiming {
    data class Owner(val session: String, val generation: Long, val epoch: Long)
    data class Sample(
        val generation: Long, val epoch: Long, val sentElapsedMs: Long, val appliedElapsedMs: Long? = null,
    )

    private data class Observation(val owner: Owner, val consent: Any, val sample: Sample)
    private var latest: Observation? = null

    @Synchronized fun sent(owner: Owner, consent: Any, now: Long) {
        latest = Observation(owner, consent, Sample(owner.generation, owner.epoch, now))
    }

    @Synchronized fun applied(reported: Owner, current: Owner?, consent: Any, appliedAt: Long, now: Long) {
        if (reported != current) return
        val sample = read(current, consent, now) ?: return
        if (sample.appliedElapsedMs == null && appliedAt in sample.sentElapsedMs..now) {
            latest = Observation(reported, consent, sample.copy(appliedElapsedMs = appliedAt))
        }
    }

    @Synchronized fun read(current: Owner?, consent: Any, now: Long): Sample? {
        val observation = latest ?: return null
        return observation.sample.takeIf {
            observation.owner == current && observation.consent === consent && now - it.sentElapsedMs in 0L..120_000L
        }
    }

    @Synchronized fun clear() { latest = null }
}
