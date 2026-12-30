package io.syn443.android.vpn

import android.os.Binder
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Process
import android.os.SystemClock
import io.syn443.decision.AdaptiveProbeBudget
import io.syn443.decision.Decision
import io.syn443.identity.BootstrapTrust
import io.syn443.identity.Identity
import java.util.concurrent.Executor

internal interface TrialServiceControl {
    fun cancel()
    fun retired(): Boolean
}

internal interface TrialServiceNative : TrialServiceControl {
    fun exchange(candidate: ByteArray): ByteArray?
}

internal interface RunningTrialNative : TrialServiceControl {
    fun exchangeRunning(): ByteArray?
}

/** One anonymous observation. The controller checks the signed descriptor
 * and binds the attempt to the original dispatch, permit and bootstrap. */
internal class TrialServiceHost(
    private val owner: IBinder,
    private val deadline: Long,
    private val latestStartMs: Long,
    private val worker: Executor,
    private val current: () -> Boolean,
    private val retired: (TrialServiceHost) -> Unit,
    private val clock: () -> Long = SystemClock::elapsedRealtime,
    private val sameUid: () -> Boolean = { Binder.getCallingUid() == Process.myUid() },
    private val resultPid: Int? = null,
) : ITrialServiceCheck.Stub(), AutoCloseable {
    private val created = clock()
    private val main = Handler(Looper.getMainLooper())
    private val expiry = Runnable { close() }
    private val death = IBinder.DeathRecipient { close() }
    private val lock = Any()

    // Admission, running work and cancellation each hold a reference until
    // they return. A queued task has no independent copy or native authority.
    private var active = 0
    private var started = false
    private var closed = false
    private var linked = false
    private var uncertain = false
    // A queued running check owns no candidate. Null work means cancelled or taken.
    private class Work(val candidate: ByteArray?)
    private var queued: Work? = null
    private var answer: ByteArray? = null
    private var handle: TrialServiceControl? = null
    private var pendingRetirement: TrialServiceControl? = null

    private fun fresh(start: Boolean = false): Boolean = runCatching {
        owner.isBinderAlive && current() && clock().let {
            it in created until deadline && (!start || it <= latestStartMs)
        }
    }.getOrDefault(false)

    private fun live(start: Boolean = false) = fresh(start) && synchronized(lock) { !closed }

    fun begin(candidate: ByteArray, create: () -> TrialServiceNative?): Boolean =
        enqueue(candidate, create) { native, input -> native.exchange(checkNotNull(input)) }

    fun beginRunning(create: () -> RunningTrialNative?): Boolean =
        enqueue(null, create) { native, _ -> native.exchangeRunning() }

    private fun <N : TrialServiceControl> enqueue(
        candidate: ByteArray?, create: () -> N?, exchange: (N, ByteArray?) -> ByteArray?,
    ): Boolean {
        synchronized(lock) {
            if (started || closed) return false
            started = true
            active++
        }
        var accepted = false
        try {
            if (!sameUid() || (candidate != null && candidate.size !in 1..262_144) ||
                !validWindow(created, deadline, latestStartMs) || !live(start = true)) return false
            owner.linkToDeath(death, 0)
            linked = true
            if (!live(start = true) || !main.postDelayed(expiry, deadline - clock())) return false
            synchronized(lock) {
                if (closed) return false
                queued = Work(candidate?.copyOf())
            }
            val caller = Thread.currentThread()
            worker.execute { runExchange(caller, create, exchange) }
            accepted = live()
            return accepted
        } catch (_: Exception) {
            return false
        } finally {
            if (!accepted) close()
            finished()
        }
    }

    private fun <N : TrialServiceControl> runExchange(
        caller: Thread, create: () -> N?, exchange: (N, ByteArray?) -> ByteArray?,
    ) {
        val input = synchronized(lock) {
            val owned = queued ?: return
            queued = null
            active++
            owned
        }
        var unverified: TrialServiceControl? = null
        var output: ByteArray? = null
        try {
            if (Thread.currentThread() === caller || !nativeWorkerThread() || !live(start = true)) return
            // A null return is a definite refusal. If creation throws, a
            // native reservation may exist without a handle we can retire.
            val native = try { create() } catch (_: Throwable) {
                synchronized(lock) { uncertain = true }
                return
            } ?: return
            unverified = native
            synchronized(lock) { handle = native }
            if (!live(start = true)) return
            val bytes = exchange(native, input.candidate) ?: return
            try {
                if (!live() || bytes.size !in 1..BootstrapTrust.MAX_MANIFEST || !native.retired()) return
                unverified = null
                if (!live()) return
                output = bytes.copyOf()
            } finally {
                bytes.fill(0)
            }
        } catch (_: Throwable) {
            // JNI failures are opaque. Only positive retirement releases the slot.
        } finally {
            input.candidate?.fill(0)
            if (output == null) close()
            synchronized(lock) {
                handle = null
                // Cancellation may own the handle but not yet have entered Go.
                // Only the last participant can verify a failed attempt.
                pendingRetirement = unverified
                if (closed) output?.fill(0) else answer = output
            }
            finished()
        }
    }

    override fun take(): ByteArray? {
        // Synchronous take has a sender PID. An asynchronous cancellation may have none.
        if (!sameUid() || (resultPid != null && resultPid != Binder.getCallingPid())) return byteArrayOf()
        if (!live()) {
            close()
            return byteArrayOf()
        }
        val bytes = synchronized(lock) {
            if (!started || closed) return byteArrayOf()
            val observed = answer ?: return null
            answer = null
            closed = true
            active++
            observed
        }
        return try {
            if (fresh()) bytes.copyOf() else byteArrayOf()
        } finally {
            bytes.fill(0)
            finished()
        }
    }

    override fun cancel() { if (sameUid()) close() }

    override fun close() {
        val stop = synchronized(lock) {
            // A factory already running at cancellation can publish a handle
            // later. Its own finally must cancel that exact handle once.
            if (closed && handle == null) return
            closed = true
            queued?.candidate?.fill(0)
            queued = null
            answer?.fill(0)
            answer = null
            active++
            handle.also { handle = null }
        }
        if (stop == null) {
            finished()
        } else if (Looper.myLooper() == Looper.getMainLooper()) {
            // The one claimed handle bounds this helper. The regular worker
            // may be blocked in the very exchange we must interrupt.
            try {
                Thread({ cancelAndFinish(stop) }, "trial-cancel").apply { isDaemon = true }.start()
            } catch (_: Throwable) {
                synchronized(lock) { uncertain = true }
                finished()
            }
        } else {
            cancelAndFinish(stop)
        }
    }

    private fun cancelAndFinish(stop: TrialServiceControl) {
        try {
            // Only nonblocking cancellation may enter native code on Binder.
            runCatching { stop.cancel() }
        } finally {
            finished()
        }
    }

    private fun nativeWorkerThread() = Looper.myLooper() != Looper.getMainLooper() &&
        !Thread.currentThread().name.startsWith("Binder:")

    private fun finished() {
        val pending = synchronized(lock) {
            active--
            if (!closed || active != 0) return
            pendingRetirement.also { pendingRetirement = null }
        }
        main.removeCallbacks(expiry)
        if (linked) runCatching { owner.unlinkToDeath(death, 0) }
        // Uncertain retirement or a rejected check keeps the slot until exit.
        if (uncertain) return
        if (pending == null) {
            retired(this)
            return
        }
        val confirm = Runnable {
            if (nativeWorkerThread() && runCatching { pending.retired() }.getOrDefault(false)) retired(this)
        }
        if (nativeWorkerThread()) confirm.run() else runCatching { worker.execute(confirm) }
    }

    companion object {
        // Both paths accept only a canonical bootstrap GET and the lower-case content hash.
        // The controller separately binds the endpoint to its installed trust.
        fun validTarget(target: String, candidateHash: String): Boolean {
            if (candidateHash.length != 64 || candidateHash.any { it !in '0'..'9' && it !in 'a'..'f' } ||
                target.length !in 1..2048 || '%' in target) return false
            return try {
                val url = Identity.https(target)
                val origin = Identity.controlOrigin("https://" + url.rawAuthority)
                target == origin.toString() + url.rawPath &&
                    url.rawPath.matches(Regex("/\\.well-known/syn443/bootstrap/[A-Za-z0-9_-]{1,64}"))
            } catch (_: Exception) {
                false
            }
        }

        fun validWindow(now: Long, deadline: Long, latestStartMs: Long): Boolean =
            now >= 0 && deadline in 1L..Decision.MAX_TIME && deadline - now in 1L..20_000L &&
                latestStartMs in now until deadline && latestStartMs - now <= AdaptiveProbeBudget.MAX_HANDOFF_MS
    }
}
