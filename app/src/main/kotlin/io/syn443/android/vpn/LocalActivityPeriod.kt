package io.syn443.android.vpn

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import org.json.JSONArray
import org.json.JSONObject

/**
 * One optional mark on the local screen. Keep numeric decisions only. Never
 * retain the response, network identity, reply paths or group member names.
 * The engine can replace its window even if the network epoch stays the same.
 */
internal class LocalActivityPeriod {
    class Delta(val tcp: Long?, val udp: Long?)
    class Change(val total: Delta, val byRule: Map<Int, Delta>)
    enum class Phase { NONE, REQUESTED, COUNTING, RESET, EXPIRED }

    private class Counts(val outbound: Int, val tcp: Int, val udp: Int)
    private class Mark(
        val owner: Any, val window: String, val digest: String, val started: Long,
        var previousAt: Long = started, var first: Map<Int, Counts>? = null,
        var latest: Map<Int, Counts>? = null,
    )

    private var mark: Mark? = null
    val ticket: Any? get() = mark
    var phase by mutableStateOf(Phase.NONE)
        private set
    var change by mutableStateOf<Change?>(null)
        private set
    var deadline by mutableStateOf<Long?>(null)
        private set

    fun start(owner: Any, snapshot: JSONObject, now: Long) {
        val window = windowOf(snapshot)
        val digest = snapshot.opt("digest") as? String
        if (window == null || digest == null || now !in 0L..Long.MAX_VALUE - LIFETIME) {
            finish(Phase.RESET)
            return
        }
        mark = Mark(owner, window, digest, now)
        phase = Phase.REQUESTED
        change = null
        deadline = now + LIFETIME
    }

    fun clear() = finish(Phase.NONE)

    fun pause() {
        // A pending baseline cannot establish a mark while the screen is hidden.
        if (phase == Phase.REQUESTED) finish(Phase.RESET)
        change = null
    }

    fun invalidate() {
        if (mark != null) finish(Phase.RESET)
    }

    fun expire(now: Long) {
        val anchor = mark ?: return
        if (now < anchor.previousAt || now >= anchor.started + LIFETIME) finish(Phase.EXPIRED)
    }

    private fun finish(result: Phase) {
        phase = result
        mark = null
        deadline = null
        change = null
    }

    /** The caller captures the ticket before the read, never after it completes. */
    fun accept(ticket: Any?, owner: Any, snapshot: JSONObject, now: Long) {
        if (ticket !== mark || ticket == null) return
        expire(now)
        val anchor = mark ?: return
        val flows = snapshot.optJSONArray("activity")
        if (anchor.owner !== owner || windowOf(snapshot) != anchor.window ||
            snapshot.opt("digest") != anchor.digest || flows == null) {
            finish(Phase.RESET)
            return
        }
        // Decision counts saturate independently. A missing row is zero
        // only if it has never appeared since the mark.
        val current = linkedMapOf<Int, Counts>()
        for (i in 0 until flows.length()) {
            val row = flows.getJSONObject(i)
            val rule = row.getInt("rule")
            val next = Counts(row.getInt("outbound"), row.getInt("tcp"), row.getInt("udp"))
            val prior = anchor.latest?.get(rule)
            if (current.put(rule, next) != null || next.tcp < 0 || next.udp < 0 ||
                prior != null && (prior.outbound != next.outbound || prior.tcp > next.tcp || prior.udp > next.udp)) {
                finish(Phase.RESET)
                return
            }
        }
        if (anchor.latest?.keys?.any { it !in current } == true) {
            finish(Phase.RESET)
            return
        }
        val base = anchor.first ?: current
        val rows = linkedMapOf<Int, Delta>()
        var tcp: Long? = 0L
        var udp: Long? = 0L
        for ((key, row) in current) {
            val initial = base[key]
            val x = increase(row.tcp, initial?.tcp ?: 0)
            val y = increase(row.udp, initial?.udp ?: 0)
            tcp = if (x != null) tcp?.plus(x) else null
            udp = if (y != null) udp?.plus(y) else null
            if (x != 0L || y != 0L) rows[key] = Delta(x, y)
        }
        anchor.previousAt = now
        anchor.first = base
        anchor.latest = current
        phase = Phase.COUNTING
        change = Change(Delta(tcp, udp), rows)
    }

    private fun increase(next: Int, first: Int): Long? =
        if (next == Int.MAX_VALUE) null else next.toLong() - first

    companion object {
        const val LIFETIME = 300_000L
        private val windowId = Regex("[0-9a-f]{32}")

        fun windowOf(snapshot: JSONObject): String? =
            (snapshot.opt("activityWindow") as? String)?.takeIf(windowId::matches)
    }
}
