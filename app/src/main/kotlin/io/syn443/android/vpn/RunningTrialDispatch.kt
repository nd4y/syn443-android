package io.syn443.android.vpn

import android.os.Build
import android.os.SystemClock
import io.syn443.android.BuildConfig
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
            elapsed: () -> Long, pause: (Long) -> Unit,
        ): RunningTrialDispatch {
            require(BuildConfig.DEBUG && Build.HARDWARE in setOf("ranchu", "goldfish"))
            return RunningTrialDispatch(request, { begin() }, current, confirmed, elapsed, pause)
        }
    }
}
