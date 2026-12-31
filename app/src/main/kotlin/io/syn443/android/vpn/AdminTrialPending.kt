package io.syn443.android.vpn

import android.os.IBinder
import android.os.ParcelFileDescriptor

/** A single offer between visits to the same foreground review. The controller
 * also clears it on expiry or retirement. A take transfers only the value. */
internal class AdminTrialPending<T : AutoCloseable>(private val elapsed: () -> Long) {
    private val lock = Any()
    private var held: Entry<T>? = null

    private class Entry<T : AutoCloseable>(
        val request: AdminTrialRequest, val owner: IBinder, val untilElapsedMs: Long, val value: T,
    ) {
        val deadline = minOf(request.deadline, untilElapsedMs)
        var lastObserved = 0L
        var signal: LocalTrialLaunchSignal? = null
        var taking = false

        fun matches(other: AdminTrialRequest, token: IBinder) = owner === token &&
            request.generation == other.generation && request.document == other.document &&
            request.revision == other.revision && request.review == other.review &&
            request.deadline == other.deadline

        fun release() {
            signal?.close()
            try {
                value.close()
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            } catch (_: Exception) {
                // Already detached. Never relay details or retry a failed close.
            }
        }
    }

    private inline fun detach(matches: (Entry<T>) -> Boolean): Entry<T>? = synchronized(lock) {
        held?.takeIf(matches)?.also { held = null }
    }

    /** Worker only. Own value even on rejection, but borrow input only for capture.
     * Reserve before checking so a concurrent cancellation cannot publish a late result. */
    fun put(
        request: AdminTrialRequest, owner: IBinder, input: ParcelFileDescriptor,
        untilElapsedMs: Long, value: T,
    ): Boolean {
        val entry = Entry(request, owner, untilElapsedMs, value)
        val duplicate: Boolean
        val old = synchronized(lock) {
            val previous = held
            duplicate = previous != null && (previous.matches(request, owner) || previous.value === value)
            held = if (duplicate) null else entry
            previous
        }
        old?.release()
        if (duplicate) {
            if (old?.value !== value) entry.release()
            return false
        }

        var captured: LocalTrialLaunchSignal? = null
        var published = false
        try {
            if (!observe(entry) || !owner.isBinderAlive) return false
            val signal = LocalTrialLaunchSignal.capture(input, entry.deadline) ?: return false
            captured = signal
            if (!current(entry, signal)) return false
            synchronized(lock) {
                if (held !== entry) return false
                entry.signal = signal
                published = true
            }
            return true
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            return false
        } catch (_: Exception) {
            return false
        } finally {
            if (!published) {
                captured?.close()
                detach { it === entry }?.release()
            }
        }
    }

    private fun observe(entry: Entry<T>): Boolean {
        val now = elapsed()
        synchronized(lock) {
            if (held !== entry || now < entry.lastObserved || now >= entry.deadline ||
                entry.untilElapsedMs - now > 120_000L) return false
            entry.lastObserved = now
            return true
        }
    }

    private fun current(entry: Entry<T>, signal: LocalTrialLaunchSignal) =
        observe(entry) && entry.owner.isBinderAlive && observe(entry) && signal.current()

    /** Keep a claimed offer revocable through the last clock, Binder and pipe checks.
     * A competing take cannot obtain the same value. */
    fun take(request: AdminTrialRequest, owner: IBinder): T? {
        val entry: Entry<T>
        val signal: LocalTrialLaunchSignal?
        synchronized(lock) {
            entry = held ?: return null
            signal = entry.signal?.takeIf { entry.matches(request, owner) }
            if (signal == null) held = null
            else if (entry.taking) return null
            else entry.taking = true
        }
        if (signal == null) {
            entry.release()
            return null
        }
        try {
            if (!current(entry, signal) || detach { it === entry } == null) return null
            signal.close()
            return entry.value
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            return null
        } catch (_: Exception) {
            return null
        } finally {
            detach { it === entry }?.release()
        }
    }

    fun discard(request: AdminTrialRequest, owner: IBinder) {
        detach { it.matches(request, owner) }?.release()
    }

    /** A timer has no owner token. A stale callback may observe a replacement,
     * but must never apply a previously sampled time to a different entry. */
    fun discardExpired() {
        val observed = synchronized(lock) { held } ?: return
        val now = try {
            elapsed()
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            return
        } catch (_: Exception) {
            return
        }
        synchronized(lock) {
            if (held !== observed) return
            if (now < observed.deadline) {
                observed.lastObserved = maxOf(observed.lastObserved, now)
                return
            }
            held = null
        }
        observed.release()
    }

    fun clear() {
        detach { true }?.release()
    }

    override fun toString() = "AdminTrialPending([redacted])"
}
