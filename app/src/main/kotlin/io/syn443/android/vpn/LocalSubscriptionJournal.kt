package io.syn443.android.vpn

import android.util.AtomicFile
import java.io.File
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import org.json.JSONArray
import org.json.JSONObject

/** Only this non-identifying part of the journal is needed for scheduling. */
internal data class LocalSubscriptionTiming(
    val slot: Int, val minutes: Long, val delayMs: Long, val firstAttempt: Boolean,
)

internal class LocalSubscriptionPoll(val timing: LocalSubscriptionTiming, val previousSeconds: Long)

/** Called while holding StateStore. This journal cannot change the approved route
 * definition or its revision. Only a new engine can apply a changed address. */
internal class LocalSubscriptionJournal(directory: File, private val key: () -> SecretKey) {
    private val file = AtomicFile(File(directory, "vpn-local-addresses.enc"))
    private val aad = "syn443/approved-addresses/v1".toByteArray()

    private fun read(): JSONObject {
        val encrypted = file.openRouteRecord()?.use {
            require(it.channel.size() in 30L..131072L)
            it.readBytes()
        } ?: return JSONObject()
        val raw = Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, encrypted.copyOf(12)))
            updateAAD(aad)
            doFinal(encrypted, 12, encrypted.size - 12)
        }
        return try { JSONObject(raw.decodeToString(throwOnInvalidSequence = true)) }
        finally { raw.fill(0) }
    }

    private fun write(state: JSONObject) {
        val raw = state.toString().toByteArray()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, key())
            updateAAD(aad)
        }
        val data = try { cipher.doFinal(raw) } finally { raw.fill(0) }
        require(cipher.iv.size == 12 && data.size + 12 <= 131072)
        val out = file.startWrite()
        try {
            out.write(cipher.iv)
            out.write(data)
            file.finishWrite(out)
        } catch (e: Exception) {
            file.failWrite(out)
            throw e
        }
    }

    private fun JSONObject.entry(source: LocalSubscription): JSONObject =
        optJSONObject(source.id) ?: JSONObject()

    // Clock corrections never restore an already retired address set. Keep
    // this separate from restrictionAt: passage of time is not a new
    // provider observation and must not date an inherited deadline.
    private fun JSONObject.retireExpired(nowSeconds: Long): Boolean {
        val until = optLong("until", 0L)
        // The last attempt can be proof of expiry even in a journal from
        // the earlier format, before the clock was moved backwards.
        val seen = maxOf(nowSeconds, optLong("attempt", 0L) / 1000)
        if (optString("result") == "denied" || until <= 0L || until > seen ||
            until <= optLong("expiredThrough", 0L)) return false
        put("expiredThrough", until)
        put("result", "expired")
        remove("addresses")
        return true
    }

    private fun observed(sources: List<LocalSubscription>, nowSeconds: Long): JSONObject {
        val state = read()
        var changed = false
        for (s in sources) {
            if (state.optJSONObject(s.id)?.retireExpired(nowSeconds) == true) changed = true
        }
        // StateStore serializes this one transition with completion of reads.
        // No write on ordinary status polls or subsequent cold opens.
        if (changed) write(state)
        return state
    }

    private fun JSONObject.blocked(nowSeconds: Long): String? {
        val expiry = optLong("until", 0)
        return when {
            optString("result") == "denied" -> "denied"
            expiry > 0 && expiry <= nowSeconds -> "expired"
            optBoolean("quotaBlocked") -> "exhausted"
            optLong("expiredThrough", 0L) > 0L -> "expired"
            else -> null
        }
    }

    fun describe(plan: LocalRoutePlan, nowSeconds: Long = System.currentTimeMillis() / 1000,
                 running: Boolean = false, activePlan: LocalRoutePlan? = null): JSONArray {
        val result = JSONArray()
        if (plan.subscriptions.isEmpty()) return result
        val state = try { observed(plan.subscriptions, nowSeconds) } catch (_: Exception) {
            for (s in plan.subscriptions) {
                val item = s.describe().put("result", "failed")
                if (running) item.put("vpnAddresses", "unknown")
                result.put(item)
            }
            return result
        }
        // Use the very same encrypted snapshot and time as the status rows.
        // The only permitted maintenance is retiring elapsed cached addresses.
        // Never start work, advance a request or expose a server identifier.
        val next = if (running && activePlan != null) {
            try { project(plan, nowSeconds, state) } catch (_: Exception) { null }
        } else null
        for (s in plan.subscriptions) {
            val row = state.entry(s)
            val item = s.describe().put("updatedAt", row.optLong("updatedAt", 0))
            if (running) item.put("vpnAddresses",
                if (next != null && activePlan != null) next.compareServers(s.index, activePlan) else "unknown")
            val sameMode = row.optString("mode") == s.mode
            val last = row.optString("result", "waiting").takeIf { sameMode }
            val blocked = row.blocked(nowSeconds)
            // Preserve a more precise refusal after a clock rollback. It
            // cannot carry a confirmed copy or release the expired projection.
            val status = if (blocked == "expired" && row.optLong("until") > nowSeconds &&
                (last == "panel_stale" || last == "panel_unverified")) last else blocked ?: last
            if (status != null) item.put("result", status)
            if (!sameMode && (blocked == "expired" || blocked == "exhausted")) {
                item.put("pendingRefresh", true)
            }
            if (status == "panel_stale" || status == "panel_unverified") {
                // The time of the last success survives removal of an expired copy.
                item.put("hasConfirmedCopy", row.optJSONObject("addresses") != null)
            }
            result.put(item)
        }
        return result
    }

    // Only an explicit revocation disables renewal. Base each interval on this
    // source's actual attempt, including failures, never on a sibling's wakeup.
    private fun JSONObject.timing(source: LocalSubscription, now: Long): LocalSubscriptionTiming? {
        if (optString("result") == "denied") return null
        val last = optLong("attempt", 0)
        val first = optString("mode") != source.mode || last <= 0L || last > now
        val delay = if (first) 0L else (source.minutes * 60_000L - (now - last)).coerceAtLeast(0L)
        return LocalSubscriptionTiming(source.index, source.minutes.toLong(), delay, first)
    }

    fun schedule(plan: LocalRoutePlan, now: Long): List<LocalSubscriptionTiming> {
        val state = observed(plan.subscriptions, now / 1000)
        return plan.subscriptions.mapNotNull { state.entry(it).timing(it, now) }
    }

    fun poll(source: LocalSubscription, now: Long): LocalSubscriptionPoll? {
        val row = observed(listOf(source), now / 1000).entry(source)
        return LocalSubscriptionPoll(row.timing(source, now) ?: return null, row.optLong("until", 0L))
    }

    // A schedule forecast can ask about a future instant without observing it.
    fun due(source: LocalSubscription, now: Long): Long? {
        val row = read().entry(source)
        return if (row.timing(source, now)?.delayMs == 0L) row.optLong("until", 0L) else null
    }

    fun project(plan: LocalRoutePlan, nowSeconds: Long = System.currentTimeMillis() / 1000): LocalRoutePlan {
        if (plan.subscriptions.isEmpty()) return plan
        return project(plan, nowSeconds, observed(plan.subscriptions, nowSeconds))
    }

    private fun project(plan: LocalRoutePlan, nowSeconds: Long, state: JSONObject): LocalRoutePlan {
        val patches = linkedMapOf<Int, Map<String, String>>()
        for (s in plan.subscriptions) {
            val row = state.entry(s)
            if (row.blocked(nowSeconds) != null) continue
            val body = row.optJSONObject("addresses") ?: continue
            patches[s.index] = body.keys().asSequence().associateWith { body.getString(it) }
        }
        return plan.withAddresses(patches)
    }

    private fun JSONObject.noteRestriction(at: Long) {
        if (at > optLong("restrictionAt", 0)) put("restrictionAt", at)
    }

    fun record(plan: LocalRoutePlan, index: Int, update: LocalSubscriptionRefresh.Observation) =
        record(plan, index, update.result, update.at, update.expiry, update.patch, update.quotaVerified,
            update.evidenceTimeMs, update.bounds, update.reportedExpiry)

    fun record(plan: LocalRoutePlan, index: Int, result: String, now: Long,
               expiry: Long = 0, patch: Map<String, String>? = null, quotaVerified: Boolean = false,
               evidenceTimeMs: Long? = null, bounds: LocalSubscriptionRefresh.Bounds? = null,
               reportedExpiry: Long = 0) {
        val source = plan.subscriptions[index]
        require(result in setOf("ok", "changed", "failed", "denied", "expired", "exhausted"))
        require((patch != null) == (result == "ok") && now > 0 && expiry >= 0)
        if (result == "expired") require(expiry in 1..(now / 1000))
        if (bounds != null) {
            require(source.isPanel && result == "exhausted" && expiry > 0)
            require(bounds.quotaAt in 0L..now && bounds.expiryAt in 0L..now)
            require(evidenceTimeMs == minOf(bounds.quotaAt, bounds.expiryAt))
        }
        val state = read()
        val clean = JSONObject()
        // Discard all previous source scopes on the next commit.
        for (s in plan.subscriptions) {
            val current = state.entry(s)
            current.retireExpired(now / 1000)
            clean.put(s.id, current)
        }
        val row = clean.entry(source)
        require(row.optString("result") != "denied")
        val expiredThrough = row.optLong("expiredThrough", 0L)
        val previous = row.optLong("until", 0)
        val shortens = expiry > 0 && (previous == 0L || expiry < previous)
        // Reconfirming the same limit can invalidate older renewal evidence.
        // Never date an inherited limit using a response that omitted it or
        // offered a different, longer deadline on an unusable body.
        val confirmsLimit = shortens || expiry > 0 && expiry == previous && reportedExpiry == expiry
        // Keep the accepted address projection and any newer restrictions separate.
        // Restrictions can arrive out of order. Neither a spent quota nor an
        // earlier deadline can renew the other or permit an older body.
        val directAt = row.optLong("directAt", 0)
        val projectionAt = maxOf(directAt, row.optLong("panelAt", 0))
        val renewAfter = maxOf(projectionAt, row.optLong("restrictionAt", 0))
        val observed = evidenceTimeMs ?: 0L
        val floor = if (patch != null) renewAfter else projectionAt
        val clockValid = renewAfter <= now && row.optLong("attempt", 0) <= now
        // After handback, an older panel without age metadata can still
        // restrict access, never extend it. Preserve the stronger direct fence.
        val undatedLimit = directAt == 0L && bounds == null && observed == 0L &&
            (result == "exhausted" || result == "expired" || result == "failed")
        if (source.isPanel && floor > 0 && result != "denied" && !undatedLimit &&
            (evidenceTimeMs != null || patch != null || result == "changed") &&
            (!clockValid || observed <= floor || observed > now)) {
            if (bounds != null && clockValid) {
                // Both claims arrived without a body. Independently honor only
                // the demonstrably newer restrictions; never renew from a denial.
                if (bounds.quotaAt > projectionAt) {
                    row.put("quotaBlocked", true)
                    row.remove("addresses")
                    row.noteRestriction(bounds.quotaAt)
                }
                if (bounds.expiryAt > projectionAt && confirmsLimit) {
                    row.put("until", expiry)
                    if (expiry <= now / 1000) row.remove("addresses")
                    row.noteRestriction(bounds.expiryAt)
                }
            }
            val comparable = clockValid && observed in 1L..floor
            row.put("attempt", now).put("mode", source.mode)
                .put("result", if (comparable) "panel_stale" else "panel_unverified")
            row.retireExpired(now / 1000)
            return write(clean)
        }
        // A direct response may also inherit an expired deadline or cap a
        // longer offer. Remove expired addresses below, but only date an
        // actual restriction, exhausted quota or accepted projection.
        if (!source.isPanel && (patch != null || result == "exhausted" || confirmsLimit)) {
            val latest = maxOf(renewAfter, now, observed)
            row.put("directAt", maxOf(latest, row.optLong("attempt", 0), row.optLong("updatedAt", 0)))
            row.remove("panelAt")
            row.remove("restrictionAt")
        }
        if (result == "exhausted") row.put("quotaBlocked", true)
        if (result == "denied" || result == "expired" || result == "exhausted") row.remove("addresses")
        // An omitted expiry or inherited ceiling can look usable again
        // after a backward clock adjustment. Require a later explicit term.
        val renewed = expiredThrough == 0L || expiry > expiredThrough && reportedExpiry == expiry
        val verified = !row.optBoolean("quotaBlocked") || quotaVerified
        if (patch != null && verified && renewed) {
            require(expiry > now / 1000 || expiry == 0L && previous == 0L)
            plan.withAddresses(mapOf(index to patch))
            if (source.isPanel) {
                // Receipt time includes transport delay. Compare cache observations
                // using request start minus age, including after process death.
                row.put("panelAt", observed)
                row.remove("directAt")
                row.remove("restrictionAt")
            }
            row.remove("quotaBlocked")
            row.remove("expiredThrough")
            row.put("addresses", JSONObject(patch)).put("updatedAt", now)
            row.put("until", expiry)
        } else {
            // An unaccepted replacement can shorten, but never extend, the old lease.
            if (shortens) row.put("until", expiry)
            if (source.isPanel) {
                val limitAt = if (observed == 0L && renewAfter > 0L) now else observed
                if (result == "exhausted") row.noteRestriction(bounds?.quotaAt ?: limitAt)
                if (confirmsLimit) row.noteRestriction(bounds?.expiryAt ?: limitAt)
            }
        }
        val status = when {
            patch != null && !verified -> "exhausted"
            patch != null && !renewed -> "expired"
            else -> result
        }
        row.put("attempt", now).put("mode", source.mode).put("result", status)
        row.retireExpired(now / 1000)
        write(clean)
    }
}
