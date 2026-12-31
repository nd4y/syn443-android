package io.syn443.android.vpn

import android.os.IBinder

/** A read-only observation of one confirmed attempt. This never authorizes
 * dispatch, changes a cutoff or serves as the device's ordinary online state. */
internal class LocalTrialProgress {
    enum class State(val code: Int, val terminal: Boolean = false) {
        QUEUED(1), CHECKING_ROUTE(2), ROUTE_VERIFIED(3), RESTORING(4),
        CHECKING_BASELINE(5), RESTORED(6, true), UNVERIFIED(7, true);

        companion object {
            fun decode(code: Int): State? = entries.singleOrNull { it.code == code }
        }
    }

    @Volatile var state = State.QUEUED
        private set

    // Only the live service advances the observation. Recovery can start
    // without candidate success, even before an engine was handed off.
    @Synchronized fun advance(next: State): Boolean {
        if (state.terminal) return false
        val valid = when (next) {
            State.QUEUED -> false
            State.CHECKING_ROUTE -> state == State.QUEUED
            State.ROUTE_VERIFIED -> state == State.CHECKING_ROUTE
            State.RESTORING -> state in setOf(State.QUEUED, State.CHECKING_ROUTE, State.ROUTE_VERIFIED)
            State.CHECKING_BASELINE -> state == State.RESTORING
            State.RESTORED -> state == State.CHECKING_BASELINE
            State.UNVERIFIED -> true
        }
        if (valid) state = next
        return valid
    }
}

/** At most one visit. Only a Binder identity and monotonic bounds survive
 * the call, never a document, an account, a trial grant or a route. */
internal class AdminTrialObservation {
    private class Visit(
        val key: IBinder, val generation: Long, var last: Long, val until: Long,
        val progress: LocalTrialProgress,
    )
    private var active: Visit? = null

    @Synchronized fun register(
        key: IBinder, generation: Long, now: Long, until: Long, progress: LocalTrialProgress,
    ): Boolean {
        if (active != null || generation !in 0..9_007_199_254_740_991L || !key.isBinderAlive ||
            now < 0 || until <= now || until - now > 240_000L ||
            progress.state != LocalTrialProgress.State.QUEUED) return false
        active = Visit(key, generation, now, until, progress)
        return true
    }

    @Synchronized fun read(key: IBinder, generation: Long, now: Long): LocalTrialProgress.State? {
        val entry = active ?: return null
        if (entry.key !== key || generation != entry.generation) return null
        if (now !in entry.last until entry.until || !key.isBinderAlive) {
            active = null
            return null
        }
        entry.last = now
        return entry.progress.state
    }

    @Synchronized fun clear(matching: LocalTrialProgress? = null) {
        if (matching == null || active?.progress === matching) active = null
    }

    override fun toString() = "AdminTrialObservation([redacted])"
}

/** Recheck immediately after durable owner recording, before the Binder call.
 * The ordinary policy lease never extends the trial restoration window. */
internal object LocalTrialRestoreDispatch {
    fun allowed(
        observed: Long, until: Long, lease: Long, current: () -> Boolean, elapsed: () -> Long,
    ): Boolean {
        if (observed < 0L || until <= observed || lease <= until || !current()) return false
        val now = elapsed()
        return now >= observed && now < until && now - observed <= 1_000L
    }
}
