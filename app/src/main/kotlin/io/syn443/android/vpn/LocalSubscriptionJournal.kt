package io.syn443.android.vpn

import android.content.ContentResolver
import android.net.Uri
import android.util.AtomicFile
import androidx.core.net.toUri
import java.io.File
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import org.json.JSONArray
import org.json.JSONObject

// Invalidation only. No slot, source or owner information crosses this URI.
internal val LOCAL_SUBSCRIPTION_CHANGES: Uri = "content://io.syn443.control/local-subscription-state".toUri()

/** Only this non-identifying part of the journal is needed for scheduling. */
internal data class LocalSubscriptionTiming(
    val slot: Int, val minutes: Long, val delayMs: Long, val firstAttempt: Boolean,
)

internal class LocalSubscriptionPoll(val timing: LocalSubscriptionTiming, val previousSeconds: Long)

/** Called while holding StateStore. This journal cannot change the approved route
 * definition or its revision. Only a new engine can apply a changed address. */
internal class LocalSubscriptionJournal(
    directory: File,
    boot: () -> Int = { 0 },
    private val elapsed: () -> Long = android.os.SystemClock::elapsedRealtime,
    private val notifications: ContentResolver? = null,
    private val key: () -> SecretKey,
) {
    // One monotonic clock per boot bounds the lifetime across process death.
    // Unknown boot context hides optional usage, never the address decision.
    private val currentBoot by lazy { runCatching { boot() }.getOrDefault(-1) }
    private fun millis(seconds: Long?) =
        seconds?.let { java.util.concurrent.TimeUnit.SECONDS.toMillis(it) } ?: System.currentTimeMillis()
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
        var raw = state.toString().toByteArray()
        // Optional numbers must never crowd out the lease or dispatch fence.
        if (raw.size > 131072 - 12 - 16) {
            raw.fill(0)
            for (id in state.keys()) state.optJSONObject(id)?.remove("usage")
            raw = state.toString().toByteArray()
        }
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
        try {
            // Flags zero: never ask Android to start a network sync.
            notifications?.notifyChange(LOCAL_SUBSCRIPTION_CHANGES, null, 0)
        } catch (_: RuntimeException) {
            // A missed invalidation cannot turn an already committed write into a retry.
        }
    }

    private fun JSONObject.entry(source: LocalSubscription): JSONObject =
        LocalSubscriptionGuards.entry(this, source)

    fun prepareReplacement(previous: LocalRoutePlan, next: LocalRoutePlan? = null) {
        if (previous.subscriptions.isEmpty() && (next == null || next.subscriptions.isEmpty())) return
        val state = try { read() } catch (failure: Exception) {
            // A profile with no sources cannot dispatch a request. Leave the
            // damaged file untouched. A later source still has to read it.
            if (next != null && next.subscriptions.isEmpty()) return
            throw failure
        }
        val tagged = previous.subscriptions.filter { s ->
            val row = state.optJSONObject(s.id)
            row != null && LocalSubscriptionGuards.bind(row, s)
        }
        if (tagged.isEmpty()) return
        write(state)
        val saved = read()
        for (s in tagged) {
            val row = saved.getJSONObject(s.id)
            check(!LocalSubscriptionGuards.bind(row, s))
            check(row.toString() == state.getJSONObject(s.id).toString())
        }
    }

    private fun JSONObject.replaceUsage(
        evidence: LocalSubscriptionRefresh.Usage?, source: LocalSubscription, now: Long, exhausted: Boolean,
        maintenanceAtMs: Long, maintenanceTick: Long,
    ) {
        remove("usage")
        val sample = evidence ?: return
        val observed = sample.observedAtMs
        val period = source.minutes * 60_000L
        if (sample.bytes.spent != exhausted || optBoolean("quotaBlocked") != exhausted ||
            optLong("expiredThrough", 0L) > 0L || observed !in 1L..(253_402_300_799_999L - period) ||
            now !in observed until (observed + period)) return
        val bound = optLong("until", 0L)
        val valid = if (bound in 1L..253_402_300_799L) minOf(bound * 1000L, observed + period) else observed + period
        if (maintenanceAtMs !in now until valid || currentBoot < 0) return
        // Time waiting for the store and decoder counts against freshness.
        // A slower wall clock must not extend the elapsed lifetime.
        val delay = maintenanceAtMs - now
        if (maintenanceTick < delay) return
        val sampled = sample.receivedElapsedMs ?: maintenanceTick
        if (sampled !in 0L..maintenanceTick) return
        val receivedElapsedMs = minOf(sampled, maintenanceTick - delay)
        if (receivedElapsedMs > Long.MAX_VALUE - period ||
            maintenanceTick - receivedElapsedMs >= valid - now) return
        put("usage", JSONObject().put("used", sample.bytes.used.toString()).put("total", sample.bytes.total.toString())
            .put("boot", currentBoot).put("receivedElapsedMs", receivedElapsedMs)
            .put("observedAtMs", observed).put("receivedAtMs", now).put("validUntilMs", valid))
    }

    // A newer restriction can only shorten both display windows. An earlier
    // wall clock cannot extend the elapsed lifetime or revive retired numbers.
    private fun JSONObject.retireUsage(nowMs: Long): Boolean {
        val sample = optJSONObject("usage") ?: return false
        val received = sample.optLong("receivedAtMs", 0L)
        val prior = sample.optLong("validUntilMs", 0L)
        val bound = optLong("until", 0L)
        val cutoff = if (bound in 1L..253_402_300_799L) minOf(prior, bound * 1000L) else prior
        val origin = sample.optLong("receivedElapsedMs", -1L)
        val tick = elapsed()
        if (optString("result") == "denied" || optLong("expiredThrough", 0L) > 0L ||
            received <= 0L || nowMs !in received until cutoff ||
            currentBoot < 0 || currentBoot != sample.optInt("boot", -1) ||
            origin !in 0L..tick || tick - origin >= cutoff - received) {
            remove("usage")
            return true
        }
        if (cutoff == prior) return false
        sample.put("validUntilMs", cutoff)
        return true
    }

    // Clock corrections never restore an already retired address set. Keep
    // this separate from restrictionAt: passage of time is not a new
    // provider observation and must not date an inherited deadline.
    private fun JSONObject.retireExpired(nowMs: Long): Boolean {
        val nowSeconds = nowMs / 1000
        val until = optLong("until", 0L)
        // The last attempt can be proof of expiry even in a journal from
        // the earlier format, before the clock was moved backwards.
        val seen = maxOf(nowSeconds, optLong("attempt", 0L) / 1000)
        if (until <= 0L || until > seen ||
            until <= optLong("expiredThrough", 0L)) return retireUsage(nowMs)
        remove("usage")
        // A replaced reader may share the same provider. Retire the term
        // independently, without turning a 410 into a renewable failure.
        put("expiredThrough", until)
        if (optString("result") != "denied") put("result", "expired")
        remove("addresses")
        return true
    }

    private fun observed(sources: List<LocalSubscription>, nowMs: Long): JSONObject {
        val state = read()
        var changed = false
        for (s in sources) {
            if (LocalSubscriptionGuards.provider(state, s)?.retireExpired(nowMs) == true) changed = true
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

    fun describe(plan: LocalRoutePlan, nowSeconds: Long? = null,
                 running: Boolean = false, activePlan: LocalRoutePlan? = null): JSONArray =
        describeAt(plan, millis(nowSeconds), running, activePlan)

    internal fun describeAt(plan: LocalRoutePlan, nowMs: Long,
                            running: Boolean = false, activePlan: LocalRoutePlan? = null): JSONArray {
        val nowSeconds = nowMs / 1000
        val result = JSONArray()
        if (plan.subscriptions.isEmpty()) return result
        val state = try { observed(plan.subscriptions, nowMs) } catch (_: Exception) {
            for (s in plan.subscriptions) {
                val item = s.describe().put("result", "failed")
                if (running) item.put("vpnAddresses", "unknown")
                result.put(item)
            }
            return result
        }
        // Use the very same encrypted snapshot and time as the status rows.
        // Maintenance only retires elapsed addresses and stale counters.
        // Never start work, advance a request or expose a server identifier.
        val display = display(plan, activePlan.takeIf { running }, state, nowSeconds)
        for (s in plan.subscriptions) {
            val row = state.entry(s)
            val item = s.describe().put("updatedAt", row.optLong("updatedAt", 0))
            if (running) item.put("vpnAddresses", display.addresses[s.index])
            val sameMode = row.optString("mode") == s.mode
            val last = row.optString("result", "waiting").takeIf { sameMode }
            val blocked = row.blocked(nowSeconds)
            // One source may have a newer failed read than its accepted address
            // set. The attempt belongs to a mode. Quota and time limits also
            // apply after switching modes and must never look like a renewal.
            if (sameMode) row.optLong("attempt", 0L).takeIf { it > 0 }?.let {
                item.put("attemptedAtMs", it)
            }
            if (blocked != "denied") {
                // Display a projected local time for the same delay used by
                // WorkManager and admission. Never shift the actual timestamps.
                val tick = elapsed()
                val period = s.minutes * 60_000L
                val knownClock = sameMode && row.clock("attempt") != null ||
                    row.clock(s.dispatchKey) != null || !s.isPanel && row.clock("directAttempt") != null
                // After a reboot the UI cannot infer an inherited longer
                // reservation from the newly requested interval.
                val inherited = row.interval(s.dispatchKey, period) > period ||
                    !s.isPanel && row.interval("directAttempt", period) > period
                if (knownClock || inherited) {
                    val remaining = row.timing(s, nowMs, tick)?.delayMs ?: 0L
                    if (nowMs in 1L..(253_402_300_799_999L - remaining))
                        item.put("nextAttemptAtMs", if (remaining > 0) nowMs + remaining else 0L)
                }
                // A panel response can replace the last observation without
                // granting a second direct call to the upstream provider.
                if (!sameMode && !s.isPanel) {
                    val direct = row.optLong("directAttempt", 0L)
                    if (inherited || row.clock("directAttempt") != null || row.clock(s.dispatchKey) != null) {
                        val delay = row.timing(s, nowMs, tick)?.delayMs ?: 0L
                        if (delay > 0 && nowMs in 1L..(253_402_300_799_999L - delay))
                            item.put("directAllowedAtMs", nowMs + delay)
                    } else {
                        val span = row.interval("directAttempt", period)
                        if (direct in 1L..(253_402_300_799_999L - span) && (direct + span - 1L) / 1000L >= nowSeconds)
                            item.put("directAllowedAtMs", direct + span)
                    }
                }
                row.optLong(s.dispatchKey, 0L).takeIf { it > 0L }?.let {
                    item.put("unconfirmedAtMs", it)
                }
                row.optLong("until", 0L).takeIf { it > 0 }?.let {
                    item.put("effectiveUntilSeconds", it)
                }
                if (row.optBoolean("quotaBlocked")) item.put("quotaBlocked", true)
                row.optJSONObject("usage")?.let { sample ->
                    val duration = sample.getLong("validUntilMs") - sample.getLong("receivedAtMs")
                    val end = sample.getLong("receivedElapsedMs") + duration
                    item.put("usage", JSONObject().apply {
                        for (name in listOf("used", "total", "observedAtMs", "receivedAtMs", "validUntilMs"))
                            put(name, sample.get(name))
                        put("validUntilElapsedMs", end)
                    })
                }
            }
            // Preserve a more precise refusal after a clock rollback. It
            // cannot carry a confirmed copy or release the expired projection.
            val status = if (blocked == "expired" && row.optLong("until") > nowSeconds &&
                (last == "panel_stale" || last == "panel_unverified")) last else blocked ?: last
            val skipped = s.index in display.skipped
            if (status != null) item.put("result", if (skipped && status == "ok") "failed" else status)
            if (!sameMode && (blocked == "expired" || blocked == "exhausted")) {
                item.put("pendingRefresh", true)
            }
            if (status == "panel_stale" || status == "panel_unverified") {
                // The time of the last success survives removal of an expired copy.
                item.put("hasConfirmedCopy", !skipped && row.optJSONObject("addresses") != null)
            }
            result.put(item)
        }
        return result
    }

    // Each elapsed observation belongs to one boot and its own wall stamp.
    // A previous app version can replace the wall field without updating a
    // companion clock. Never let a leftover clock date the replacement.
    private fun JSONObject.witness(key: String): JSONObject? {
        val stamp = optJSONObject(key + "Clock") ?: return null
        if (stamp.optInt("boot", -1) < 0 || stamp.optLong("tick", -1L) < 0L ||
            stamp.optLong("wall", -1L) != optLong(key, 0L)) return null
        return stamp
    }

    private fun JSONObject.clock(key: String): Long? =
        witness(key)?.takeIf { it.getInt("boot") == currentBoot }?.getLong("tick")

    private fun JSONObject.attempt(key: String, wall: Long, tick: Long?, minutes: Int) {
        put(key, wall)
        put(key + "Minutes", minutes)
        if (tick != null && tick >= 0L && currentBoot >= 0) {
            put(key + "Clock", JSONObject().put("boot", currentBoot).put("wall", wall).put("tick", tick))
        } else remove(key + "Clock")
    }

    // A replacement may lengthen an existing reservation but cannot shorten
    // the interval already promised at dispatch or completion.
    private fun JSONObject.interval(key: String, period: Long): Long {
        val prior = optLong(key + "Minutes", 0L)
        return if (prior in 60L..10080L) maxOf(period, prior * 60_000L) else period
    }

    private fun JSONObject.remaining(key: String, period: Long, wall: Long, tick: Long): Long? {
        val at = optLong(key, 0L).takeIf { it > 0L } ?: return null
        val stamp = clock(key)
        // Rebooted and legacy attempts retain the previous wall-clock policy.
        val age = when {
            stamp != null -> if (tick >= stamp) tick - stamp else 0L
            wall >= at -> wall - at
            else -> 0L
        }
        return (interval(key, period) - age).coerceAtLeast(0L)
    }

    private fun replacement(state: JSONObject, plan: LocalRoutePlan, now: Long): JSONObject =
        LocalSubscriptionGuards.replacement(state, plan.subscriptions) { old ->
            // Inactive credentials need no timing data after the longest
            // supported interval. Keep revocation, spent quota and expiry
            // evidence until explicit renewal, even on a later reimport.
            for (key in listOf("directAttempt", "pendingDirect", "pendingPanel")) {
                if (old.has(key) && old.remaining(key, 10080L * 60_000L, now, elapsed()) == 0L) {
                    old.remove(key)
                    old.remove(key + "Clock")
                    old.remove(key + "Minutes")
                }
            }
            if (!old.optBoolean("quotaBlocked") && !old.has("until") && !old.has("expiredThrough")) {
                // Outdated positive timestamps alone are not restrictions.
                // Keep the entire age range accepted by the panel decoder.
                for (field in listOf("directAt", "panelAt", "restrictionAt")) {
                    if (old.optLong(field, 0L) < now - Int.MAX_VALUE.toLong()) old.remove(field)
                }
            }
        }

    // Only an explicit revocation disables renewal. Base each interval on this
    // source's actual attempt, including failures, never on a sibling's wakeup.
    private fun JSONObject.timing(source: LocalSubscription, now: Long, tick: Long = elapsed()): LocalSubscriptionTiming? {
        if (optString("result") == "denied") return null
        val period = source.minutes * 60_000L
        val pending = remaining(source.dispatchKey, period, now, tick)
        // Admission already satisfied every older fence for this mode, even
        // one written by an older client or on the previous boot. A backward
        // date correction cannot turn that superseded wall date into a new
        // restriction after the process dies awaiting the current reply.
        // The reservation itself still supersedes older attempts after
        // reboot. Only the elapsed measurement requires a matching boot.
        if (pending != null && witness(source.dispatchKey) != null)
            return LocalSubscriptionTiming(source.index, source.minutes.toLong(), pending, false)
        val completed = if (optString("mode") == source.mode) remaining("attempt", period, now, tick) else null
        val direct = if (source.isPanel) null else remaining("directAttempt", period, now, tick)
        val delay = maxOf(completed ?: 0L, pending ?: 0L, direct ?: 0L)
        return LocalSubscriptionTiming(source.index, source.minutes.toLong(), delay,
            completed == null && pending == null && direct == null)
    }

    private val LocalSubscription.dispatchKey get() = if (isPanel) "pendingPanel" else "pendingDirect"

    // Called at the HTTP write boundary under StateStore, after TLS. A stopped
    // process may never record a result. Keep the prior projection and limits,
    // and account for that single attempt even if its mode changes and returns.
    fun admit(plan: LocalRoutePlan, index: Int, now: Long, dispatchElapsedMs: Long? = null): Boolean {
        require(now > 0L && (dispatchElapsedMs == null || dispatchElapsedMs >= 0L))
        val source = plan.subscriptions[index]
        val state = observed(plan.subscriptions, now)
        val clean = replacement(state, plan, now)
        val row = clean.getJSONObject(source.id)
        if (row.timing(source, now, dispatchElapsedMs ?: elapsed())?.delayMs != 0L) return false
        row.attempt(source.dispatchKey, now, dispatchElapsedMs, source.minutes)
        write(clean)
        // The same wall instant can recur. Both pieces of the reservation
        // must survive the AtomicFile replacement before any request is sent.
        val saved = read().entry(source)
        return saved.optLong(source.dispatchKey, 0L) == now &&
            saved.optInt(source.dispatchKey + "Minutes") == source.minutes &&
            saved.clock(source.dispatchKey) == row.clock(source.dispatchKey)
    }

    fun schedule(plan: LocalRoutePlan, now: Long): List<LocalSubscriptionTiming> {
        val state = observed(plan.subscriptions, now)
        return plan.subscriptions.mapNotNull { state.entry(it).timing(it, now) }
    }

    fun poll(source: LocalSubscription, now: Long): LocalSubscriptionPoll? {
        val row = observed(listOf(source), now).entry(source)
        return LocalSubscriptionPoll(row.timing(source, now) ?: return null, row.optLong("until", 0L))
    }

    // A schedule forecast can ask about a future instant without observing it.
    fun due(source: LocalSubscription, now: Long): Long? {
        val row = read().entry(source)
        return if (row.timing(source, now)?.delayMs == 0L) row.optLong("until", 0L) else null
    }

    fun project(plan: LocalRoutePlan, nowSeconds: Long? = null): LocalRoutePlan {
        if (plan.subscriptions.isEmpty()) return plan
        val now = millis(nowSeconds)
        val state = observed(plan.subscriptions, now)
        return project(plan, patches(plan, state, now / 1000)).plan
    }

    private fun patches(plan: LocalRoutePlan, state: JSONObject, nowSeconds: Long): Map<Int, Map<String, String>> {
        val patches = linkedMapOf<Int, Map<String, String>>()
        for (s in plan.subscriptions) {
            val row = state.entry(s)
            if (row.blocked(nowSeconds) != null) continue
            val body = row.optJSONObject("addresses") ?: continue
            patches[s.index] = body.keys().asSequence().associateWith { body.opt(it) as? String ?: "" }
        }
        return patches
    }

    private class Projection(val plan: LocalRoutePlan, val skipped: Set<Int> = emptySet())

    private fun project(plan: LocalRoutePlan, patches: Map<Int, Map<String, String>>): Projection {
        try {
            return Projection(plan.withAddresses(patches))
        } catch (_: IllegalArgumentException) {
            // An older journal or a longer selector default can exceed the document limit.
            // Recover complete, disjoint sources in profile order. Never rewrite on a read.
            val skipped = mutableSetOf<Int>()
            var current = plan
            for ((index, patch) in patches.toSortedMap()) {
                try {
                    current = current.withAddresses(mapOf(index to patch))
                } catch (_: IllegalArgumentException) {
                    skipped.add(index)
                }
            }
            return Projection(current, skipped)
        }
    }

    private fun fits(plan: LocalRoutePlan, selected: LocalRoutePlan?, state: JSONObject,
                     nowSeconds: Long, index: Int, patch: Map<String, String>): Boolean {
        // Preserve the strict single-source contract even when a sibling shortens the file.
        try {
            plan.withAddresses(mapOf(index to patch))
        } catch (invalid: IllegalArgumentException) {
            // A sibling's mode edit can grow the document after this response
            // was validated. Only a valid patch that now exceeds the byte limit
            // may be rejected here while still recording a shorter lease.
            val copy = JSONObject(plan.raw)
            plan.subscriptions[index].apply(copy.getJSONArray("outbounds"), patch)
            if (copy.toString().toByteArray().size <= LocalRouteDocument.LIMIT) throw invalid
            return false
        }
        if (selected == null) return false
        val current = patches(plan, state, nowSeconds)
        val candidate = current + (index to patch)
        fun fitsDocument(base: LocalRoutePlan): Boolean {
            val skipped = project(base, candidate).skipped
            // Never displace a usable sibling or require repair of an unrelated,
            // already incompatible source before accepting this update.
            return skipped.isEmpty() || index !in skipped && project(base, current).skipped.containsAll(skipped)
        }
        return (candidate.size == 1 || fitsDocument(plan)) &&
            (selected.digest == plan.digest || fitsDocument(selected))
    }

    // Only the most recent display verdict is retained, never a document or an address.
    // Always read and retire the journal first. The engine never consumes this memo.
    private class Display(val signature: String, val skipped: Set<Int>, val addresses: List<String>)
    private var lastDisplay: Display? = null

    private fun display(plan: LocalRoutePlan, active: LocalRoutePlan?, state: JSONObject, nowSeconds: Long): Display {
        val signature = LocalRoutePlan.sha256(buildString {
            appendLine(plan.digest)
            appendLine(active?.digest.orEmpty())
            for (s in plan.subscriptions) {
                val row = state.entry(s)
                if (row.blocked(nowSeconds) == null) append(row.optJSONObject("addresses"))
                appendLine()
            }
        })
        lastDisplay?.takeIf { it.signature == signature }?.let { return it }
        val next = project(plan, patches(plan, state, nowSeconds))
        val addresses = plan.subscriptions.map { s ->
            if (active == null) "unknown" else next.plan.compareServers(s.index, active)
        }
        return Display(signature, next.skipped, addresses).also { lastDisplay = it }
    }

    private fun JSONObject.noteRestriction(at: Long) {
        if (at > optLong("restrictionAt", 0)) put("restrictionAt", at)
    }

    fun record(plan: LocalRoutePlan, index: Int, update: LocalSubscriptionRefresh.Observation,
               selected: LocalRoutePlan? = plan, maintenanceAtMs: Long = update.at) =
        record(plan, index, update.result, update.at, update.expiry, update.patch, update.quotaVerified,
            update.evidenceTimeMs, update.bounds, update.reportedExpiry, selected, update.usage, maintenanceAtMs,
            update.attemptElapsedMs)

    fun record(plan: LocalRoutePlan, index: Int, result: String, now: Long,
               expiry: Long = 0, patch: Map<String, String>? = null, quotaVerified: Boolean = false,
               evidenceTimeMs: Long? = null, bounds: LocalSubscriptionRefresh.Bounds? = null,
               reportedExpiry: Long = 0, selected: LocalRoutePlan? = plan,
               usage: LocalSubscriptionRefresh.Usage? = null, maintenanceAtMs: Long = now,
               attemptElapsedMs: Long? = null) {
        require(attemptElapsedMs == null || attemptElapsedMs >= 0L)
        val maintenanceTick = if (usage == null) 0L else elapsed()
        val source = plan.subscriptions[index]
        require(result in setOf("ok", "changed", "failed", "denied", "expired", "exhausted"))
        require((patch != null) == (result == "ok") && now > 0 && expiry >= 0)
        if (result == "expired") require(expiry in 1..(now / 1000))
        if (bounds != null) {
            require(source.isPanel && result == "exhausted" && expiry > 0)
            require(bounds.quotaAt in 0L..now && bounds.expiryAt in 0L..now)
            require(evidenceTimeMs == minOf(bounds.quotaAt, bounds.expiryAt))
        }
        val clean = replacement(read(), plan, maintenanceAtMs)
        for (s in plan.subscriptions) {
            val current = clean.getJSONObject(s.id)
            // Observation time belongs to this slot alone. Siblings may have
            // finished in the opposite order while this writer awaited the lock.
            current.retireExpired(if (s.index == index) now else maintenanceAtMs)
        }
        val row = clean.getJSONObject(source.id)
        require(row.optString("result") != "denied")
        // A reply can release only a reservation for its own mode.
        val dispatched = row.clock(source.dispatchKey)
        val finished = if (attemptElapsedMs != null && dispatched != null)
            attemptElapsedMs >= dispatched else now >= row.optLong(source.dispatchKey, 0L)
        if (finished) {
            row.remove(source.dispatchKey)
            row.remove(source.dispatchKey + "Clock")
            row.remove(source.dispatchKey + "Minutes")
        }
        val priorDirect = if (row.optString("mode") == LocalSubscription.DIRECT) row.optLong("attempt", 0L) else 0L
        val lastDirect = row.optLong("directAttempt", 0L)
        if (!source.isPanel && attemptElapsedMs != null && currentBoot >= 0) {
            // A successful panel read must not erase the provider's cooldown.
            val older = row.clock("directAttempt")
            if (older == null || attemptElapsedMs >= older)
                row.attempt("directAttempt", now, attemptElapsedMs, source.minutes)
        } else if (priorDirect > lastDirect || !source.isPanel && now >= lastDirect) {
            val original = if (source.isPanel) row.clock("attempt") else null
            row.attempt("directAttempt", maxOf(priorDirect, if (source.isPanel) 0L else now), original, source.minutes)
        }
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
                    row.replaceUsage(usage.takeIf { bounds.quotaAt > renewAfter }, source, now, true,
                        maintenanceAtMs, maintenanceTick)
                }
                if (bounds.expiryAt > projectionAt && confirmsLimit) {
                    row.put("until", expiry)
                    if (expiry <= now / 1000) row.remove("addresses")
                    row.noteRestriction(bounds.expiryAt)
                }
            }
            val comparable = clockValid && observed in 1L..floor
            if (!clockValid || !comparable && (bounds == null || bounds.quotaAt <= projectionAt))
                row.remove("usage")
            row.attempt("attempt", now, attemptElapsedMs, source.minutes)
            row.put("mode", source.mode).put("result", if (comparable) "panel_stale" else "panel_unverified")
            row.retireExpired(maintenanceAtMs)
            return write(clean)
        }
        // An omitted expiry or inherited ceiling can look usable again
        // after a backward clock adjustment. Require a later explicit term.
        val renewed = expiredThrough == 0L || expiry > expiredThrough && reportedExpiry == expiry
        val verified = !row.optBoolean("quotaBlocked") || quotaVerified
        val rejected = if (patch != null && verified && renewed) {
            require(expiry > now / 1000 || expiry == 0L && previous == 0L)
            !fits(plan, selected, clean, now / 1000, index, patch)
        } else false
        // A direct response may also inherit an expired deadline or cap a
        // longer offer. Remove expired addresses below, but only date an
        // actual restriction, exhausted quota or accepted projection.
        if (!source.isPanel && (patch != null && !rejected || result == "exhausted" || confirmsLimit)) {
            val latest = maxOf(renewAfter, now, observed)
            row.put("directAt", maxOf(latest, row.optLong("attempt", 0), row.optLong("updatedAt", 0)))
            row.remove("panelAt")
            row.remove("restrictionAt")
        }
        if (result == "exhausted") row.put("quotaBlocked", true)
        if (result == "denied" || result == "expired" || result == "exhausted") row.remove("addresses")
        if (patch != null && verified && renewed && !rejected) {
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
            rejected -> "failed"
            else -> result
        }
        // A late panel read cannot relabel a newer direct sample. Keep
        // counters only for the same accepted projection or confirmed block.
        val measured = when {
            !clockValid -> null
            status == "ok" && quotaVerified -> usage
            result == "exhausted" && (!source.isPanel || (bounds?.quotaAt ?: observed) > renewAfter) -> usage
            else -> null
        }
        row.replaceUsage(measured, source, now, status == "exhausted", maintenanceAtMs, maintenanceTick)
        row.attempt("attempt", now, attemptElapsedMs, source.minutes)
        row.put("mode", source.mode).put("result", status)
        row.retireExpired(maintenanceAtMs)
        write(clean)
    }
}
