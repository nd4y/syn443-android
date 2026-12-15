package io.syn443.android.vpn

import android.os.CancellationSignal
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit

/** One shared budget across physical networks and service generations. */
internal class PhysicalDnsQueries(private val timeoutMillis: Long = 3_000L) {
    init { require(timeoutMillis in 1L..3_000L) }

    private class Query(val current: () -> Boolean) {
        val answer = CompletableFuture<ByteArray>()
        @Volatile var retired = false

        fun requireOwner() = check(current() && !retired) { "Physical DNS owner changed" }
    }

    private val active = mutableSetOf<Query>()

    /** current reads only the captured owner's volatile fences. start registers a nonblocking platform query. */
    fun exchange(
        current: () -> Boolean,
        start: (CancellationSignal, CompletableFuture<ByteArray>) -> Unit,
    ): ByteArray {
        val query = Query(current)
        val signal = CancellationSignal()
        synchronized(active) {
            check(active.size < 2) { "DNS budget exhausted" }
            active.add(query)
        }
        val response = try {
            // Publication before registration is caught here. Later invalidations can see the query.
            query.requireOwner()
            start(signal, query.answer)
            query.answer.get(timeoutMillis, TimeUnit.MILLISECONDS)
        } finally {
            // The Binder caller owns platform cleanup. Never block the service handler or free a
            // slot while a slow cancellation listener still owns its platform request.
            query.answer.cancel(false)
            try {
                signal.cancel()
            } finally {
                synchronized(active) { active.remove(query) }
            }
        }
        // The owner may have changed while platform cleanup was in progress.
        query.requireOwner()
        return response
    }

    fun cancelStale() = cancel(staleOnly = true)
    fun cancelAll() = cancel(staleOnly = false)

    private fun cancel(staleOnly: Boolean) {
        val snapshot = synchronized(active) { active.toList() }
        for (query in snapshot) {
            if (!staleOnly || !query.current()) {
                // A completed future cannot be cancelled. Fence it separately before waking waiters.
                query.retired = true
                query.answer.cancel(false)
            }
        }
    }
}
