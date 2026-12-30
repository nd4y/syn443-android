package io.syn443.android

/** A single Connect owns the entire trial. Only its initial network may settle. */
internal class LocalRouteTrafficReadiness(
    off: Status,
    private val configRevision: String,
    startedAtMs: Long,
) {
    data class Status(
        val generation: Long,
        val configRevision: String,
        val desiredOn: Boolean,
        // null represents an explicitly unknown engine, never a missing IPC field.
        val engineActive: Boolean?,
        val networkEpoch: Long?,
    ) {
        override fun toString() = "Status"
    }

    init {
        check(!off.desiredOn && off.engineActive == false && off.generation in 0L until Long.MAX_VALUE)
        check(off.networkEpoch == null || off.networkEpoch >= 0L)
        check(configRevision.isNotEmpty() && off.configRevision == configRevision)
        check(startedAtMs in 0L..(Long.MAX_VALUE - 55_000L))
    }

    private val generation = off.generation + 1L
    private val deadline = startedAtMs + 55_000L
    private var lastTime = startedAtMs
    private var connected = false
    private var epoch: Long? = null
    private var stableSince = 0L
    private var lastSample = 0L
    private var samples = 0
    private var frozen = false

    fun remaining(nowMs: Long): Long {
        check(nowMs >= lastTime && nowMs < deadline)
        lastTime = nowMs
        return deadline - nowMs
    }

    private fun ready(status: Status): Boolean {
        check(status.configRevision == configRevision)
        check(status.networkEpoch == null || status.networkEpoch >= 0L)
        if (!status.desiredOn) {
            check(!connected && status.generation == generation - 1L && status.engineActive != true)
            return false
        }
        check(status.generation == generation)
        connected = true
        if (status.engineActive != true) return false
        checkNotNull(status.networkEpoch)
        return true
    }

    // Bracket local-routes state with two status calls. Time spent in IPC is
    // excluded from both ends of the interval proving stability.
    fun observe(
        fromMs: Long, before: Status, localActive: Boolean, after: Status, untilMs: Long,
    ): Boolean {
        check(!frozen)
        remaining(fromMs)
        remaining(untilMs)
        val entered = ready(before)
        val left = ready(after)
        if (!entered || !left || !localActive || before.networkEpoch != after.networkEpoch) {
            epoch = null
            return false
        }
        if (epoch != after.networkEpoch) {
            epoch = after.networkEpoch
            stableSince = untilMs
            lastSample = untilMs
            samples = 1
            return false
        }
        if (fromMs - lastSample < 250L) return false
        lastSample = untilMs
        samples++
        frozen = samples >= 3 && fromMs - stableSince >= 2_500L
        return frozen
    }

    fun checkCurrent(status: Status) {
        check(frozen && ready(status) && status.networkEpoch == epoch)
    }
}
