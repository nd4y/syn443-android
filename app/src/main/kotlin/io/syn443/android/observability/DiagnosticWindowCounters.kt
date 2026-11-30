package io.syn443.android.observability

import android.os.SystemClock
import io.syn443.observability.EngineSignal
import io.syn443.observability.EventChannel
import io.syn443.observability.EventCode
import io.syn443.observability.EventDetail
import io.syn443.observability.EventPhase
import org.json.JSONObject

/** One foreground controller request. The supplied fence uses only process memory. */
internal class DiagnosticWindowCounters(private val elapsed: () -> Long) {
    enum class Category {
        LIFECYCLE, RECOVERY, NETWORK, DNS, TRANSPORT, ENGINE, ENGINE_FAILURE;
        val wire: String get() = name.lowercase()
    }

    class Snapshot internal constructor(
        private val values: IntArray,
        val total: Int,
    ) {
        operator fun get(category: Category): Int = values[category.ordinal]
        val atLimit: Boolean get() = total == MAX_EVENTS

        fun view(): JSONObject = JSONObject().also { output ->
            for (category in Category.entries) output.put(category.wire, get(category))
        }

        companion object {
            fun decode(source: JSONObject): Snapshot {
                require(source.keys().asSequence().toSet() == Category.entries.mapTo(mutableSetOf()) { it.wire })
                val items = Category.entries.map {
                    val count = source.get(it.wire)
                    require(count is Int && count in 0..MAX_EVENTS)
                    count
                }
                val total = items.sum()
                require(total <= MAX_EVENTS)
                return Snapshot(items.toIntArray(), total)
            }
        }
    }

    private class Capture(
        val owner: Any,
        val startedAt: Long,
        val deadline: Long,
        val stillAuthorized: () -> Boolean,
    ) {
        val values = IntArray(Category.entries.size)
        var total = 0
    }

    companion object {
        const val MAX_EVENTS = 4096
        val live = DiagnosticWindowCounters(SystemClock::elapsedRealtime)
    }

    @Volatile private var capture: Capture? = null

    /** Never replace or reset an existing live collection for the same request. */
    @Synchronized
    fun begin(owner: Any, deadline: Long, stillAuthorized: () -> Boolean): Boolean {
        val now = elapsed()
        if (now < 0 || now >= deadline || !stillAuthorized()) return false
        val previous = capture
        if (previous != null && isCurrent(previous, now)) return previous.owner === owner
        capture = Capture(owner, now, deadline, stillAuthorized)
        return true
    }

    @Synchronized
    fun revoke(owner: Any) {
        if (capture?.owner === owner) capture = null
    }

    @Synchronized
    private fun discard(candidate: Capture) {
        if (capture === candidate) capture = null
    }

    private fun isCurrent(candidate: Capture, now: Long): Boolean =
        capture === candidate && now in candidate.startedAt until candidate.deadline && candidate.stillAuthorized()

    fun observe(event: PendingJournalEvent) {
        val candidate = capture ?: return
        val now = elapsed()
        if (!isCurrent(candidate, now)) {
            discard(candidate)
            return
        }
        if (event.elapsedMs <= candidate.startedAt || event.elapsedMs > now) return
        val category = category(event.detail) ?: return
        synchronized(candidate) {
            if (!isCurrent(candidate, elapsed()) || candidate.total == MAX_EVENTS) return
            candidate.values[category.ordinal]++
            candidate.total++
        }
    }

    fun snapshot(owner: Any): Snapshot? {
        val candidate = capture?.takeIf { it.owner === owner } ?: return null
        if (!isCurrent(candidate, elapsed())) {
            discard(candidate)
            return null
        }
        val result = synchronized(candidate) {
            if (!isCurrent(candidate, elapsed())) null
            else Snapshot(candidate.values.copyOf(), candidate.total).takeIf { isCurrent(candidate, elapsed()) }
        }
        if (result == null) discard(candidate)
        return result
    }

    private fun category(detail: EventDetail): Category? = when (detail) {
        is EventDetail.DeviceSessionRefresh -> null
        is EventDetail.Engine -> when (detail.signal) {
            EngineSignal.FAILED, EngineSignal.INVALID -> Category.ENGINE_FAILURE
            EngineSignal.READY, EngineSignal.LEASE_RESTART -> Category.ENGINE
        }
        is EventDetail.Lifecycle -> when {
            detail.code == EventCode.REDACTED -> null
            detail.code.channel == EventChannel.NETWORK -> Category.NETWORK
            detail.code.channel == EventChannel.DNS -> Category.DNS
            detail.code.channel == EventChannel.PROTOCOL -> Category.TRANSPORT
            detail.phase == EventPhase.RECOVERING -> Category.RECOVERY
            else -> Category.LIFECYCLE
        }
    }
}
