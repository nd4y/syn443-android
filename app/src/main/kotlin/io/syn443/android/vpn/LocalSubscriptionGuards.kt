package io.syn443.android.vpn

import org.json.JSONObject

/**
 * The full document binding owns addresses and display data. A provider URL
 * owns the direct interval and access limits. The reader owns panel dispatch.
 * A 410 follows the credential which returned it, and blocks both modes until
 * that credential is replaced. Never move a successful reply across bindings.
 * Only the encrypted journal may persist these opaque, local references.
 */
internal object LocalSubscriptionGuards {
    private const val PROVIDER = "providerRef"
    private const val READER = "readerRef"

    private fun JSONObject.reference(field: String, value: String): Boolean {
        if (has(field)) {
            require(getString(field) == value)
            return false
        }
        put(field, value)
        return true
    }

    /** Tag only rows whose exact original document is still available. */
    fun bind(row: JSONObject, source: LocalSubscription): Boolean {
        var changed = row.reference(PROVIDER, source.providerRef)
        if (row.reference(READER, source.readerRef)) changed = true
        for (field in listOf("attempt", "directAttempt", "pendingDirect", "pendingPanel")) {
            if (row.has(field) && !row.has(field + "Minutes")) {
                row.put(field + "Minutes", source.minutes)
                changed = true
            }
        }
        return changed
    }

    // One active row per credential. A retired guard is stored under its own
    // disjoint key, never under an address binding. No request is made here.
    private fun find(state: JSONObject, field: String, ref: String): JSONObject? {
        state.optJSONObject(ref)?.let {
            require(it.getString(field) == ref)
            return it
        }
        for (key in state.keys()) {
            val row = state.optJSONObject(key) ?: continue
            if (row.optString(field) == ref) return row
        }
        return null
    }

    fun provider(state: JSONObject, source: LocalSubscription): JSONObject? =
        state.optJSONObject(source.id) ?: find(state, PROVIDER, source.providerRef)

    private fun JSONObject.copyAttempt(row: JSONObject, key: String, target: String = key) {
        if (!row.has(key)) return
        for (suffix in listOf("", "Clock", "Minutes")) {
            if (row.has(key + suffix)) put(target + suffix, row.get(key + suffix))
        }
    }

    private fun JSONObject.carryProvider(row: JSONObject) {
        copyAttempt(row, "pendingDirect")
        if (row.has("directAttempt")) copyAttempt(row, "directAttempt")
        else if (row.optString("mode") == LocalSubscription.DIRECT) copyAttempt(row, "attempt", "directAttempt")
        for (field in listOf("until", "expiredThrough", "directAt", "panelAt", "restrictionAt")) {
            if (row.optLong(field, 0L) > 0L) put(field, row.getLong(field))
        }
        if (row.optBoolean("quotaBlocked")) put("quotaBlocked", true)
        if (row.optBoolean("providerGone") ||
            row.optString("result") == "denied" && row.optString("mode") == LocalSubscription.DIRECT)
            put("providerGone", true)
    }

    private fun JSONObject.carryReader(row: JSONObject) {
        copyAttempt(row, "pendingPanel")
        if (row.optBoolean("readerGone") ||
            row.optString("result") == "denied" && row.optString("mode") == LocalSubscription.PANEL)
            put("readerGone", true)
    }

    fun entry(state: JSONObject, source: LocalSubscription): JSONObject {
        state.optJSONObject(source.id)?.let { return it }
        return JSONObject().apply {
            find(state, PROVIDER, source.providerRef)?.let { carryProvider(it) }
            find(state, READER, source.readerRef)?.let { carryReader(it) }
            if (optBoolean("providerGone") || optBoolean("readerGone")) put("result", "denied")
        }
    }

    /** Rebuild from a single snapshot. If A is absent while B completes,
     * retain only A's guards so that a later import cannot reset its limits. */
    fun replacement(state: JSONObject, sources: List<LocalSubscription>,
                    compact: (JSONObject) -> Unit): JSONObject {
        val next = JSONObject()
        val active = mutableSetOf<String>()
        for (source in sources) {
            active.add(source.providerRef)
            active.add(source.readerRef)
            val row = entry(state, source)
            bind(row, source)
            next.put(source.id, row)
        }
        for (key in state.keys()) {
            val row = state.optJSONObject(key) ?: continue
            val provider = row.optString(PROVIDER)
            if (provider.isNotEmpty() && provider !in active) {
                val guard = JSONObject().apply { carryProvider(row) }
                compact(guard)
                if (guard.length() > 0) next.put(provider, guard.put(PROVIDER, provider))
            }
            val reader = row.optString(READER)
            if (reader.isNotEmpty() && reader !in active) {
                val guard = JSONObject().apply { carryReader(row) }
                compact(guard)
                if (guard.length() > 0) next.put(reader, guard.put(READER, reader))
            }
        }
        return next
    }
}
