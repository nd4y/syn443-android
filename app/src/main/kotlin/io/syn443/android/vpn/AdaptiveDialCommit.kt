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
