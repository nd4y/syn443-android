package io.syn443.android.vpn

import android.os.CancellationSignal
import android.os.SystemClock
import java.util.concurrent.CancellationException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/** One shared budget across physical networks and service generations. */
internal class PhysicalDnsQueries(
    private val timeoutMillis: Long = 3_000L,
    private val elapsedMillis: () -> Long = SystemClock::elapsedRealtime,
) {
    init { require(timeoutMillis in 1L..3_000L) }

    private class Query(val current: () -> Boolean) {
        val answer = CompletableFuture<ByteArray>()
        @Volatile var retired = false
        @Volatile var draining = false

        fun requireOwner() = check(current() && !retired) { "Physical DNS owner changed" }
    }

    private val gate = ReentrantLock()
    private val changed = gate.newCondition()
    private val active = mutableSetOf<Query>()
    private val waiting = ArrayDeque<Query>()

    private fun remaining(started: Long, budget: Long = timeoutMillis): Long {
        val elapsed = elapsedMillis() - started
        if (elapsed !in 0L until budget) throw TimeoutException("Physical DNS deadline expired")
        return budget - elapsed
    }

    private fun admit(query: Query, started: Long) = gate.withLock {
        if (active.size >= 2 || waiting.isNotEmpty()) {
            // An A/AAAA pair can briefly occupy both slots. Bound Binder waiters too.
            check(waiting.size < 2 && (active.size < 2 || active.any { !it.retired && !it.draining })) {
                "DNS budget exhausted"
            }
            waiting.addLast(query)
            try {
                while (true) {
                    if (query.retired || !query.current()) throw CancellationException("Physical DNS query retired")
                    val left = remaining(started, minOf(120L, timeoutMillis))
                    if (waiting.first() === query && active.size < 2) break
                    changed.await(left, TimeUnit.MILLISECONDS)
                }
            } finally {
                waiting.remove(query)
                changed.signalAll()
            }
        }
        active.add(query)
    }

    /** current reads only the captured owner's volatile fences. start registers a nonblocking platform query. */
    fun exchange(
        current: () -> Boolean,
        start: (CancellationSignal, CompletableFuture<ByteArray>) -> Unit,
    ): ByteArray {
        val started = elapsedMillis()
        val query = Query(current)
        val signal = CancellationSignal()
        admit(query, started)
        val response = try {
            // Publication before registration is caught here. Later invalidations can see the query.
            query.requireOwner()
            remaining(started)
            start(signal, query.answer)
            query.answer.get(remaining(started), TimeUnit.MILLISECONDS)
        } finally {
            // The Binder caller owns platform cleanup. Never block the service handler or free a
            // slot while a slow cancellation listener still owns its platform request.
            query.draining = true
            query.answer.cancel(false)
            try {
                signal.cancel()
            } finally {
                gate.withLock {
                    active.remove(query)
                    changed.signalAll()
                }
            }
        }
        // Both ownership and the absolute deadline can change during platform cleanup.
        query.requireOwner()
        remaining(started)
        return response
    }

    fun cancelStale() = cancel(staleOnly = true)
    fun cancelAll() = cancel(staleOnly = false)

    private fun cancel(staleOnly: Boolean) {
        val cancelled = gate.withLock {
            val targets = (active + waiting).filter { !staleOnly || !it.current() }
            // A completed future cannot be cancelled. Fence it separately before waking waiters.
            for (query in targets) query.retired = true
            changed.signalAll()
            targets
        }
        for (query in cancelled) query.answer.cancel(false)
    }
}
