package io.syn443.android.vpn

import android.os.Binder
import android.os.IBinder

/** A single worker owns this dispatch and its polling loop. The engine host
 * has already closed the temporary path before a successful take. */
internal class TrialServiceDispatch(
    val current: () -> Boolean,
    val begin: (IBinder, ByteArray) -> ITrialServiceCheck?,
    val confirmed: () -> Boolean = current,
) {
    /** The caller owns the input copy. Only a successful caller owns the output. */
    fun exchange(
        request: LocalTrialPreflight.Request, candidate: ByteArray, attached: () -> Boolean,
        elapsed: () -> Long, pause: (Long) -> Unit,
    ): ByteArray? {
        LocalTrialPreflight.worker()
        val owner = Binder()
        return try {
            pollTrialService(request, attached, current, confirmed, elapsed, pause) { begin(owner, candidate) }
        } finally {
            java.lang.ref.Reference.reachabilityFence(owner)
        }
    }
}

/** Both callers enforce the worker boundary. A non-null handle is always
 * cancelled exactly once before returning any bytes to the verifier. */
internal fun pollTrialService(
    request: LocalTrialPreflight.Request, attached: () -> Boolean,
    current: () -> Boolean, confirmed: () -> Boolean,
    elapsed: () -> Long, pause: (Long) -> Unit,
    confirmStart: Boolean = false, begin: (Long) -> ITrialServiceCheck?,
): ByteArray? {
    var last = request.startedMs
    var pending: ByteArray? = null
    fun live(): Boolean {
        if (Thread.currentThread().isInterrupted || !attached() || !current()) return false
        val now = elapsed()
        if (Thread.currentThread().isInterrupted || now !in last until request.deadlineMs) return false
        last = now
        return true
    }
    try {
        if (!live() || (confirmStart && (!confirmed() || !live()))) return null
        val check = begin(last) ?: return null
        try {
            for (poll in 1..240) {
                if (!live()) return null
                pending = check.take()
                if (!live()) return null
                val response = pending
                if (response != null) {
                    if (response.size !in 1..request.maxBody) return null
                    break
                }
                if (poll == 240) return null
                pause(minOf(100L, request.deadlineMs - last))
            }
        } catch (_: InterruptedException) {
            // Preserve an interrupted wait even if cancellation also fails.
            Thread.currentThread().interrupt()
            return null
        } finally {
            check.cancel()
        }
        if (!live() || !confirmed() || !live()) return null
        return pending.also { pending = null }
    } catch (_: InterruptedException) {
        Thread.currentThread().interrupt()
        return null
    } catch (_: Exception) {
        return null
    } finally {
        pending?.fill(0)
    }
}
