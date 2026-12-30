package io.syn443.android.vpn

import android.os.SystemClock
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch

/** Short lived, controller-only feedback. Keep only the reviewed document
 * hashes and ordinal. Never retain a subscription, HTTP response or Context. */
internal class LocalManualRefresh(private val elapsedMs: () -> Long = SystemClock::elapsedRealtime) {
    class Request(val slot: Int, val mode: String, val generation: Long, val digest: String, val original: String) {
        init {
            require(slot in 0 until LocalSubscription.MAX_SOURCES)
            require(mode == LocalSubscription.PANEL || mode == LocalSubscription.DIRECT)
        }

        fun matches(slot: Int, mode: String, generation: Long, digest: String, original: String) =
            this.slot == slot && this.mode == mode && this.generation == generation &&
                this.digest == digest && this.original == original

        override fun toString() = "ManualRefresh([redacted])"
    }

    private class Entry(val request: Request, var state: String = "running", var finished: Long = 0L)
    private val slots = arrayOfNulls<Entry>(LocalSubscription.MAX_SOURCES)

    @Synchronized fun status(slot: Int, mode: String, generation: Long, digest: String, original: String): String? {
        val entry = slots.getOrNull(slot) ?: return null
        if (!entry.request.matches(slot, mode, generation, digest, original)) return null
        if (entry.state != "running" && elapsedMs() - entry.finished !in 0L..60_000L) return null
        return entry.state
    }

    private fun finish(entry: Entry, status: String) = synchronized(this) {
        if (slots[entry.request.slot] === entry && entry.state == "running") {
            entry.state = status
            entry.finished = elapsedMs()
        }
    }

    // One submission per slot. Never queue a second download behind a busy
    // worker. A successful coroutine means a result was recorded, possibly
    // a failure or a refusal. Only the encrypted journal describes that result.
    fun start(scope: CoroutineScope, request: Request, retire: () -> Unit,
              perform: suspend (early: () -> Unit) -> Boolean?): Boolean {
        val entry = synchronized(this) {
            val existing = slots[request.slot]
            if (existing?.state == "running") {
                return existing.request.matches(request.slot, request.mode, request.generation,
                    request.digest, request.original)
            }
            Entry(request).also { slots[request.slot] = it }
        }
        scope.launch {
            var early = false
            val result = try {
                when (perform { early = true }) {
                    true -> "recorded"
                    null -> {
                        retire()
                        "recorded"
                    }
                    false -> if (early) "early" else "deferred"
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                "failed"
            }
            finish(entry, result)
        }.invokeOnCompletion { finish(entry, "failed") }
        return true
    }
}
