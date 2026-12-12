package io.syn443.android.vpn

import java.util.concurrent.atomic.AtomicReference

/** A request belongs to one displayed VPN intent and physical network.
 * It can spend a routine start, never one of the reserved recovery starts.
 * The host redeems the grant before native admission, even after an IPC delay. */
internal class PeerStartGate(
    private val budget: AdaptiveStartAdmission,
    private val clock: () -> Long,
    private val post: (Runnable) -> Boolean,
) {
    private class Attempt(val started: Long, val current: () -> Boolean) {
        val issued = java.util.concurrent.atomic.AtomicBoolean()
    }
    private class Grant(val attempt: Attempt, val latest: Long)

    private val onHandler = java.util.concurrent.atomic.AtomicBoolean()
    private val pending = AtomicReference<Attempt?>()
    private val grant = AtomicReference<Grant?>()

    companion object {
        const val WINDOW_MS = 2_000L
        fun acceptsOwner(arg: String?, shell: Boolean, generation: Long, epoch: Long): Boolean =
            generation >= 0 && epoch >= 0 && (arg == null && shell || arg == "$generation:$epoch")

        fun liveLease(lease: Long, now: Long): Boolean = now >= 0 && (lease == 0L || lease > now)
    }

    fun invalidate() {
        pending.set(null)
        grant.set(null)
    }

    private fun valid(a: Attempt, now: Long): Boolean =
        pending.get() === a && now >= a.started && now - a.started < WINDOW_MS && a.current()

    private fun release(a: Attempt) {
        grant.get()?.takeIf { it.attempt === a }?.let { grant.compareAndSet(it, null) }
        pending.compareAndSet(a, null)
    }

    fun request(started: Long, current: () -> Boolean, ready: () -> Boolean, send: (Long) -> Unit): Boolean {
        val now = clock()
        if (started < 0 || started > Long.MAX_VALUE - WINDOW_MS || now < started ||
            now - started >= WINDOW_MS || !current()) return false
        val a = Attempt(started, current)
        // Invalidation and elapsed time never free a Runnable stuck on the handler.
        if (!onHandler.compareAndSet(false, true)) return false
        val previous = pending.get()
        if ((previous != null && now - previous.started < WINDOW_MS) || !pending.compareAndSet(previous, a)) {
            onHandler.set(false)
            return false
        }
        val accepted = runCatching { post(Runnable {
            try {
                start(a, ready, send)
            } catch (_: Exception) {
                release(a)
            } finally {
                onHandler.set(false)
            }
        }) }.getOrDefault(false)
        if (!accepted) {
            release(a)
            onHandler.set(false)
        }
        return accepted
    }

    private fun start(a: Attempt, ready: () -> Boolean, send: (Long) -> Unit) {
        val at = clock()
        if (!valid(a, at) || !ready() || !budget.canStart(at, true)) {
            release(a)
            return
        }
        val queued = budget.request(at, true) receive@{ receipt ->
            if (!a.issued.compareAndSet(false, true)) return@receive
            val delivered = clock()
            val end = minOf(receipt.latestStartMs, a.started + WINDOW_MS - 1)
            if (!receipt.allowed || receipt.observedAtMs < at || delivered !in receipt.observedAtMs..end ||
                !valid(a, delivered) || !ready()) {
                release(a)
                return@receive
            }
            val ticket = Grant(a, end)
            grant.set(ticket)
            if (!valid(a, clock())) release(a)
            else runCatching { send(end) }.onFailure { release(a) }
        }
        if (!queued) release(a)
    }

    /** Called from Binder. No storage, handler waits or SDK access. */
    fun claim(latest: Long): Boolean {
        val ticket = grant.get() ?: return false
        if (ticket.latest != latest || !grant.compareAndSet(ticket, null)) return false
        val now = clock()
        return try {
            now <= latest && valid(ticket.attempt, now)
        } finally {
            release(ticket.attempt)
        }
    }
}
