package io.syn443.android.vpn

import android.content.Context
import io.syn443.identity.BoundedHttp
import io.syn443.identity.HttpRoute
import io.syn443.identity.IdentityScope
import io.syn443.identity.Reply
import io.syn443.identity.SubscriptionDownload
import io.syn443.identity.SubscriptionLimits
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.net.URI

internal class LocalSubscriptionTarget(val plan: LocalRoutePlan, val generation: Long) {
    override fun toString() = "LocalSubscriptionTarget([redacted])"
}

internal object LocalSubscriptionRefresh {
    private val lock = Mutex()
    // Keep the worker pool bounded even if an old platform DNS call ignores cancellation.
    private val http = BoundedHttp()
    internal class Observation(val result: String, val at: Long, val expiry: Long = 0,
                               val patch: Map<String, String>? = null, val quotaVerified: Boolean = false,
                               val evidenceTimeMs: Long? = null)

    internal fun maxBytes(panel: Boolean) = if (panel) 65_536 else 8 * 1024 * 1024

    /** WorkManager is allowed to deliver replacements concurrently while an old worker retires. */
    suspend fun run(context: Context, slot: Int, early: () -> Unit): Boolean? = lock.withLock {
        val store = StateStore.get(context)
        val target = store.subscriptionTarget() ?: return@withLock null
        val selected = target.plan.subscriptions.getOrNull(slot) ?: return@withLock null
        val job = currentCoroutineContext()
        refreshDue(selected, { store.ownsSubscription(target) },
            { store.subscriptionPoll(target, selected, System.currentTimeMillis()) },
            { source, update ->
                store.storeSubscription(target, source.index, update.result, update.at, update.expiry,
                    update.patch, update.quotaVerified, update.evidenceTimeMs)
            }, early, { LoginController.get(context).localSubscriptionBlockedOrigins() }) { source, previous, blocked ->
            val scope = IdentityScope()
            try {
                val physical = PhysicalIdentityRoute.capture(context)
                val route = object : HttpRoute by physical {
                    override fun check() {
                        job.ensureActive()
                        check(store.ownsSubscription(target))
                        physical.check()
                    }
                }
                val deniedOrigins = if (source.isPanel) emptySet() else blocked + source.panel.url
                val request = source.credential
                if (source.isPanel) {
                    require(URI(request.url).rawPath == "/v1/local/addresses")
                }
                route.check()
                val requestStartedAt = System.currentTimeMillis()
                val response = runInterruptible(Dispatchers.IO) {
                    SubscriptionDownload(http, maxBytes = maxBytes(source.isPanel))
                        .fetch(request, route, scope, deniedOrigins, strictOrigin = true)
                }
                try {
                    route.check()
                    observe(target.plan, source, response, System.currentTimeMillis(), previous, requestStartedAt)
                        .also { route.check() }
                } finally { response.body.fill(0) }
            } finally { scope.cancel() }
        }
    }

    /** A worker can consume only its own slot. A missing grant is a controller
     * failure, never an attempted download with a new provider deadline. */
    internal suspend fun refreshDue(
        source: LocalSubscription, owns: () -> Boolean, poll: () -> LocalSubscriptionPoll?,
        record: (LocalSubscription, Observation) -> Unit, early: () -> Unit,
        blockedOrigins: () -> Set<String>,
        download: suspend (LocalSubscription, Long, Set<String>) -> Observation,
    ): Boolean? {
        val job = currentCoroutineContext()
        job.ensureActive()
        if (!owns()) return false
        val next = poll() ?: return null
        if (next.timing.delayMs > 0L) {
            // Replacement cancels this UUID. If the controller dies before
            // that commit, keep WorkManager's retry instead of losing a period.
            early()
            return false
        }
        val blocked = blockedOrigins()
        val update = try {
            download(source, next.previousSeconds, blocked)
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            Observation("failed", System.currentTimeMillis())
        }
        job.ensureActive()
        if (!owns()) return false
        record(source, update)
        return if (update.result == "denied") null else true
    }

    internal fun observe(plan: LocalRoutePlan, source: LocalSubscription, reply: Reply,
                         at: Long, previousSeconds: Long, requestStartedAt: Long = at): Observation {
        val age = cacheAge(reply, source.isPanel)
        // Use the upper bound for direct evidence and a conservative lower
        // bound for cached data. A clock rollback cannot make a cache newer.
        val evidenceTime = when {
            !source.isPanel -> maxOf(requestStartedAt, at)
            reply.status != 200 && reply.status != 204 && reply.status != 503 -> null
            age == null || requestStartedAt <= age || requestStartedAt > at -> 0L
            else -> requestStartedAt - age
        }
        val access = try {
            inspect(reply, source.isPanel, at / 1000, previousSeconds)
        } catch (e: SubscriptionLimits.Denied) {
            val reason = when {
                e.exhausted -> "exhausted"
                e.deadline > 0 -> "expired"
                else -> "denied"
            }
            return Observation(reason, at, e.deadline, evidenceTimeMs = evidenceTime)
        }
        if (!access.usableBody) {
            return Observation("failed", at, access.deadline, evidenceTimeMs = evidenceTime)
        }
        val patch = try {
            // Validate both network projections and DNS dependencies before committing.
            source.project(reply.body).also { plan.withAddresses(mapOf(source.index to it)) }
        } catch (_: IllegalArgumentException) {
            return Observation("changed", at, access.deadline, evidenceTimeMs = evidenceTime)
        }
        return Observation("ok", at, access.deadline, patch, access.quotaVerified, evidenceTime)
    }

    private const val MAX_DEADLINE = 9_007_199_254_740_991L
    private val feedAccess = Regex(
        "v1;quota=(ok|spent|unknown);expires=(0|[1-9][0-9]{0,15})(?:;ceiling=([1-9][0-9]{0,15}))?"
    )
    private val feedAge = Regex("0|[1-9][0-9]{0,9}")
    private class Access(val deadline: Long, val quotaVerified: Boolean, val usableBody: Boolean = true)

    private fun deadlineOnly(previous: Long, reported: Long): Access =
        Access(if (previous == 0L) reported else minOf(previous, reported), quotaVerified = false, usableBody = false)

    private fun cacheAge(reply: Reply, panel: Boolean): Long? {
        if (reply.status == 410) return null
        val ages = reply.headers.filterKeys { it.equals("SYN443-Feed-Age-Ms", ignoreCase = true) }.values
        if (ages.isEmpty()) return null
        require(panel && (reply.status == 200 || reply.status == 204 || reply.status == 503) &&
            reply.headers.keys.any { it.equals("SYN443-Feed-Access", true) })
        val raw = requireNotNull(ages.singleOrNull()?.singleOrNull())
        require(feedAge.matches(raw))
        return requireNotNull(raw.toIntOrNull()).toLong()
    }

    internal fun validate(reply: Reply, panel: Boolean, nowSeconds: Long, previousSeconds: Long): Long {
        cacheAge(reply, panel)
        return inspect(reply, panel, nowSeconds, previousSeconds).deadline
    }

    private fun inspect(reply: Reply, panel: Boolean, nowSeconds: Long, previousSeconds: Long): Access {
        if (reply.status == 410) throw SubscriptionLimits.Denied()
        val claims = reply.headers.filterKeys { it.equals("SYN443-Feed-Access", ignoreCase = true) }.values
        val providerInfo = reply.headers.filterKeys { it.equals("Subscription-Userinfo", ignoreCase = true) }.values
        val access = if (claims.isEmpty()) {
            val deadline = SubscriptionLimits.expires(reply, nowSeconds, previousSeconds)
            Access(deadline, !providerInfo.singleOrNull()?.singleOrNull().isNullOrEmpty())
        } else {
            // Never mix authorities. Repeated names with different casing are also ambiguous.
            require(panel && providerInfo.isEmpty() && nowSeconds >= 0 && previousSeconds in 0L..MAX_DEADLINE)
            val value = requireNotNull(claims.singleOrNull()?.singleOrNull())
            val match = requireNotNull(feedAccess.matchEntire(value))
            val quota = match.groupValues[1]
            val explicit = match.groupValues[2].toLong()
            require(explicit <= MAX_DEADLINE)
            // A deadline inherited from a previous upstream response can bind a new
            // reader, but is never evidence of renewal for an existing reader.
            val ceiling = match.groups[3]?.value?.toLong()
            if (ceiling != null) require(reply.status == 200 && explicit == 0L && ceiling <= MAX_DEADLINE)
            if (reply.status == 503 || (reply.status == 204 && quota != "spent" && explicit > nowSeconds)) {
                // A failed projection, or a deadline just ahead of the phone's clock,
                // can shorten a lease, never authorize addresses or renew access.
                require(reply.body.isEmpty() && (reply.status == 204 || quota == "unknown") && explicit > 0)
                return deadlineOnly(previousSeconds, explicit)
            }
            val deadline = when {
                explicit > 0L -> explicit
                ceiling == null -> previousSeconds
                previousSeconds == 0L -> ceiling
                else -> minOf(previousSeconds, ceiling)
            }
            val spent = quota == "spent"
            if (reply.status == 204) {
                require(reply.body.isEmpty() && (spent || explicit in 1L..nowSeconds))
            } else require(reply.status == 200 && !spent)
            if (spent || deadline in 1L..nowSeconds) throw SubscriptionLimits.Denied(deadline, spent)
            Access(deadline, quota == "ok")
        }
        require(reply.status == 200 || !panel && reply.status == 204 && reply.body.isEmpty())
        require(reply.body.size <= maxBytes(panel))
        val mime = reply.single("content-type")?.substringBefore(';')?.trim()?.lowercase()
        if (panel) {
            require(reply.body.isNotEmpty() && mime == "application/json")
        } else {
            // Like the panel, keep a checked deadline on a complete but empty
            // response or an error page. Never extract links from such a page.
            val first = reply.body.firstOrNull { it.toInt() !in 9..13 && it.toInt() != 32 }
            if (first == null || first.toInt() == '<'.code || mime == "text/html") {
                require(access.quotaVerified && access.deadline > 0L)
                return deadlineOnly(previousSeconds, access.deadline)
            }
        }
        return access
    }
}
