package io.syn443.android.vpn

import org.json.JSONArray

/** Leases and network epochs can change on either side of a synchronous group call. */
internal object LocalGroupCommit {
    fun selected(raw: String, index: Int): Int {
        val groups = JSONArray(raw)
        for (i in 0 until groups.length()) {
            val group = groups.getJSONObject(i)
            if (group.optInt("index", -1) == index && group.opt("manual") == true) return group.optInt("selected", -1)
        }
        return -1
    }

    /** The binder may lose a reply even after the engine applied the new member.
     * Restore only while we still own the very same session and route epoch.
     * If persistence started, the durable selector journal decides on restart.
     */
    fun <T : Any> apply(
        before: Int, next: Int, current: () -> Boolean, selected: () -> Int,
        switch: (Int) -> Boolean, persist: () -> T, reload: () -> Unit,
    ): T? {
        if (before < 0 || next < 0 || !current()) return null
        if (runCatching { selected() }.getOrNull() != before) {
            reload()
            return null
        }
        if (!current()) return null
        var attempted = false
        var writing = false
        return try {
            if (next != before) {
                attempted = true
                check(switch(next))
                check(current() && selected() == next && current())
            }
            writing = true
            persist()
        } catch (_: Exception) {
            if (writing || attempted && !runCatching {
                current() && (selected() == before || current() && switch(before) && current() && selected() == before)
            }.getOrDefault(false)) reload()
            null
        }
    }
}
