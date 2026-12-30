package io.syn443.android.vpn

import org.json.JSONArray
import org.json.JSONObject

/** Private to the controller. Matching two independent successful probes is insufficient.
 * A selector must have returned the socket associated with this exact native selection. */
internal class AdaptiveDialCommit private constructor(
    private val group: String,
    private val scope: String,
    private val token: Long,
    val hops: List<String>,
) {
    override fun toString() = "AdaptiveDialCommit([redacted])"

    fun matches(other: AdaptiveDialCommit) =
        group == other.group && scope == other.scope && token == other.token && hops == other.hops

    fun witnessedBy(value: JSONObject?): Boolean {
        if (value == null || value.length() != 5 || value.opt("schemaVersion") != 1 ||
            value.opt("group") != group || value.opt("scope") != scope) return false
        val actual = value.opt("selectionToken")
        if (actual !is Int && actual !is Long || (actual as Number).toLong() != token) return false
        return sameHops(value.optJSONArray("hops"))
    }

    fun sameHops(raw: JSONArray?) =
        raw != null && raw.length() == hops.size && hops.indices.all { raw.opt(it) == hops[it] }

    companion object {
        private val profile = Regex("[a-z0-9][a-z0-9._-]{0,63}")
        private val digest = Regex("[0-9a-f]{64}")

        fun from(group: String, scope: String, token: Long, hops: List<String>): AdaptiveDialCommit? {
            if (token !in 1L..9_007_199_254_740_991L || !digest.matches(scope) || !profile.matches(group) ||
                hops.size !in 1..4 || hops.distinct().size != hops.size || !hops.all(profile::matches)) return null
            return AdaptiveDialCommit(group, scope, token, hops.toList())
        }
    }
}

/** UI-only evidence bound to an existing acknowledged dial. */
internal class AdaptiveTcpReply private constructor(
    private val dial: AdaptiveDialCommit,
    private val answered: Int,
    private val completed: Long,
    private val received: Long,
) {
    override fun toString() = "AdaptiveTcpReply([redacted])"

    fun matches(selected: AdaptiveDialCommit?) = selected != null && dial.matches(selected)

    fun count(path: JSONArray?, measured: Long, now: Long): Int? =
        answered.takeIf { measured <= completed && received <= now && now - completed <= TTL_MS && dial.sameHops(path) }

    companion object {
        private const val TTL_MS = 60_000L

        private fun integer(value: Any?): Long? = when (value) {
            is Int -> value.toLong()
            is Long -> value
            else -> null
        }

        fun read(report: JSONObject, tags: Map<String, String>, selected: Map<String, AdaptiveDialCommit>,
                 now: Long): Map<String, AdaptiveTcpReply> {
            val values = report.optJSONArray("tcpReplies") ?: return emptyMap()
            if (values.length() !in 1..16 || selected.isEmpty()) return emptyMap()
            val seen = HashSet<String>()
            val result = mutableMapOf<String, AdaptiveTcpReply>()
            for (i in 0 until values.length()) {
                val value = values.optJSONObject(i) ?: return emptyMap()
                if (value.length() != 3) return emptyMap()
                val dial = value.optJSONObject("dial") ?: return emptyMap()
                val group = dial.opt("group") as? String ?: return emptyMap()
                val tag = tags[group] ?: return emptyMap()
                if (!seen.add(group)) return emptyMap()
                val answered = integer(value.opt("answered")) ?: return emptyMap()
                val completed = integer(value.opt("completedBootMs")) ?: return emptyMap()
                if (answered !in 1L..Int.MAX_VALUE.toLong()) return emptyMap()
                val current = selected[tag] ?: continue
                if (!current.witnessedBy(dial) || completed !in 1L..now || now - completed > TTL_MS) continue
                // The latest command can be a probe of a reserve. Only a selection
                // acknowledgement for this group also names the active hops.
                if (report.opt("group") == group) {
                    if (report.opt("groupSelected") != true) continue
                    if (report.opt("code") == "selected" &&
                        (integer(report.opt("selectionToken")) != integer(dial.opt("selectionToken")) ||
                            !current.sameHops(report.optJSONArray("hops")))) continue
                }
                result[tag] = AdaptiveTcpReply(current, answered.toInt(), completed, now)
            }
            return result
        }
    }
}
