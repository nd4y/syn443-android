package io.syn443.android.vpn

import io.syn443.recovery.LocalTrialLifecycle.Phase
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * One short-lived, verified copy owned by the service, independent of the
 * offer that supplied it. The worker commits the claim before retirement.
 * Nothing here can extend the permit or confirm a host's exit.
 */
internal class LocalTrialCandidate<O : Any> private constructor(
    private val session: LocalTrialSession<O>,
    copy: LocalTrialBytes,
    private val current: () -> Boolean,
) : AutoCloseable {
    private val payload = AtomicReference<LocalTrialBytes?>(copy)
    private val retired = AtomicBoolean()
    private val attempted = AtomicBoolean()

    companion object {
        fun <O : Any> claim(
            session: LocalTrialSession<O>, proof: LocalTrialPreflight.Proof,
            bytes: ByteArray, consent: Boolean, current: () -> Boolean,
        ): LocalTrialCandidate<O>? {
            LocalTrialPreflight.worker()
            if (session.phase != Phase.REVIEW || !consent || !current()) return null
            val copy = session.copyCandidate(bytes) ?: return null
            var committed = false
            var accepted = false
            try {
                if (!current()) return null
                committed = session.confirm(true, proof)
                if (!committed || session.phase != Phase.RETIRING || !current()) return null
                val result = LocalTrialCandidate(session, copy, current)
                accepted = true
                return result
            } finally {
                if (!accepted) {
                    copy.close()
                    // A concurrent claim belongs to someone else. Never close
                    // a record from an unsuccessful compare-and-set.
                    if (committed) check(session.stop())
                }
            }
        }
    }

    private fun live(): Boolean = !retired.get() &&
        runCatching { current() }.getOrDefault(false) && !retired.get()

    /** Called after release of the original engine, before spending either
     * remaining restart slot. Any uncertain dispatch retires this copy. */
    fun prepare(receipt: O): Start<O>? {
        LocalTrialPreflight.worker()
        if (!attempted.compareAndSet(false, true)) return null
        var accepted = false
        try {
            if (session.phase != Phase.CANDIDATE_ARMED || !live()) return null
            val held = payload.getAndSet(null) ?: return null
            try {
                if (held.borrow { bytes ->
                        if (!live() || !session.dispatchCandidate(receipt, bytes)) return@borrow false
                        val next = session.copyCandidate(bytes) ?: return@borrow false
                        val installed = payload.compareAndSet(null, next)
                        if (!installed) next.close()
                        installed
                    } != true) return null
            } finally {
                held.close()
            }
            if (!live() || session.phase != Phase.TESTING) return null
            val start = BoundStart(receipt, this, session.lastObservationMs, session.trialWindow.trialDeadlineMs)
            accepted = true
            return start
        } finally {
            if (!accepted) close()
        }
    }

    /** The sole handoff to Binder. A false result can also mean that an
     * in-flight call threw. Fence and retire that host, never retry a send. */
    sealed interface Start<O : Any> : AutoCloseable {
        val deadlineMs: Long
        fun send(receipt: O, atMs: Long, send: (ByteArray) -> Unit): Boolean
    }

    private class BoundStart<O : Any>(
        private val receipt: O, private val owner: LocalTrialCandidate<O>,
        private val earliestMs: Long, override val deadlineMs: Long,
    ) : Start<O> {
        private val spent = AtomicBoolean()

        override fun send(receipt: O, atMs: Long, send: (ByteArray) -> Unit): Boolean {
            if (!spent.compareAndSet(false, true)) return false
            return try {
                if (receipt !== this.receipt || atMs !in earliestMs until deadlineMs ||
                    atMs - earliestMs > 1_000L || !owner.live() || owner.session.phase != Phase.TESTING) return false
                val bytes = owner.payload.getAndSet(null) ?: return false
                try {
                    bytes.borrow {
                        if (!owner.live() || owner.session.phase != Phase.TESTING) false
                        else {
                            send(it)
                            owner.live() && owner.session.phase == Phase.TESTING
                        }
                    } == true
                } finally {
                    bytes.close()
                }
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                false
            } catch (_: Exception) {
                false
            } finally {
                owner.close()
            }
        }

        override fun close() {
            spent.set(true)
            owner.close()
        }

        override fun toString() = "LocalTrialCandidate.Start([redacted])"
    }

    override fun close() {
        retired.set(true)
        payload.getAndSet(null)?.close()
    }

    override fun toString() = "LocalTrialCandidate([redacted])"
}
