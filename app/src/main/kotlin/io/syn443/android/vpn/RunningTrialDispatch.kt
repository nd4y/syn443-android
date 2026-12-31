package io.syn443.android.vpn

import android.os.Build
import android.os.SystemClock
import io.syn443.android.BuildConfig
import io.syn443.recovery.Checkpoint
import io.syn443.recovery.Recovery
import java.util.concurrent.atomic.AtomicBoolean

/** One observation of the engine already started by the platform owner.
 * The caller still has to verify the signed response and clear its bytes. */
internal class RunningTrialDispatch private constructor(
    private val expected: LocalTrialPreflight.Request,
    private val begin: (Long) -> ITrialServiceCheck?,
    private val current: () -> Boolean,
    private val confirmed: () -> Boolean,
    private val elapsed: () -> Long,
    private val pause: (Long) -> Unit,
) {
    private val used = AtomicBoolean()

    /** Borrow only the platform fields pinned by this live engine. Re-read
     * the durable intent on both sides. A mismatch falls back to the full
     * controller observation, which can still report Stop or a lost network. */
    internal fun <O : Any> controllerPoint(
        checkpoint: () -> Checkpoint,
        read: (Checkpoint) -> LocalTrialServiceView.Point<O>?,
    ): LocalTrialServiceView.Point<O>? {
        LocalTrialPreflight.worker()
        fun live() = !used.get() && !Thread.currentThread().isInterrupted && current() &&
            elapsed() in expected.startedMs until expected.deadlineMs
        if (!live()) return null
        val first = checkpoint()
        if (!Recovery.current(first, expected.generation) || !live()) return null
        val point = read(first) ?: return null
        if (point.owner !== expected.owner || point.networkEpoch != expected.networkEpoch ||
            point.generation != expected.generation || !point.desiredOn || point.runningHash != expected.candidateHash ||
            !live() || !Recovery.current(checkpoint(), expected.generation) || !live()) return null
        return point
    }

    fun exchange(request: LocalTrialPreflight.Request, attached: () -> Boolean): ByteArray? {
        LocalTrialPreflight.worker()
        if (!used.compareAndSet(false, true) || request !== expected) return null
        return pollTrialService(request, attached, current, confirmed, elapsed, pause,
            confirmStart = true, begin = begin)
    }

    companion object {
        internal fun fromEngine(
            runtime: IEngineHost, session: String, platform: IPlatform,
            request: LocalTrialPreflight.Request, latestStartMs: Long,
            current: () -> Boolean, confirmed: () -> Boolean,
        ): RunningTrialDispatch {
            val owner = platform.asBinder()
            val engine = runtime.asBinder()
            val created = SystemClock.elapsedRealtime()
            val allowed = session.isNotBlank() && created in request.startedMs until request.deadlineMs &&
                TrialServiceHost.validWindow(created, request.deadlineMs, latestStartMs) &&
                TrialServiceHost.validTarget(request.url, request.candidateHash)
            fun live() = allowed && current() && owner != null && owner.isBinderAlive && platform.asBinder() === owner &&
                engine != null && engine.isBinderAlive && runtime.asBinder() === engine
            return RunningTrialDispatch(request, begin = { now ->
                // The durable confirmation can block. Its completion cannot
                // extend the start grant or the original attempt deadline.
                if (now < created || !TrialServiceHost.validWindow(now, request.deadlineMs, latestStartMs)) null
                else runtime.beginRunningTrialCheck(session, owner, request.url, request.candidateHash,
                    request.deadlineMs, latestStartMs)
            }, current = ::live, confirmed = confirmed, elapsed = SystemClock::elapsedRealtime, pause = { Thread.sleep(it) })
        }

        internal fun isolatedForTest(
            request: LocalTrialPreflight.Request, begin: () -> ITrialServiceCheck?,
            current: () -> Boolean, confirmed: () -> Boolean,
            elapsed: () -> Long, pause: (Long) -> Unit, latestStartMs: Long? = null,
        ): RunningTrialDispatch {
            require(BuildConfig.DEBUG && Build.HARDWARE in setOf("ranchu", "goldfish"))
            return RunningTrialDispatch(request, { now ->
                if (latestStartMs != null && !TrialServiceHost.validWindow(now, request.deadlineMs, latestStartMs)) null
                else begin()
            }, current, confirmed, elapsed, pause)
        }
    }
}
