package io.syn443.android.vpn

import android.content.Context
import io.syn443.identity.BoundedHttp
import io.syn443.identity.DeliveryException
import io.syn443.identity.DeliveryFailure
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
import java.util.concurrent.atomic.AtomicBoolean

internal class LocalSubscriptionTarget(
    val plan: LocalRoutePlan, val generation: Long, val request: LocalSubscriptionReads.Request? = null,
) {
    override fun toString() = "LocalSubscriptionTarget([redacted])"
}

internal object LocalSubscriptionRefresh {
    private val gate = LocalSubscriptionGate()
    // Direct subscriptions can be large. Keep at most one expanded parser
    // working at a time without holding this lock across DNS, TLS or HTTP.
    private val decoding = Mutex()
    // Keep the worker pool bounded even if an old platform DNS call ignores cancellation.
    private val http = BoundedHttp()
    // Zero means that the panel cannot prove a comparable observation time.
    internal class Bounds(val quotaAt: Long, val expiryAt: Long)

    // A provider measurement is independent of permission to replace a route.
    // Keep counters out of public status, work metadata and the route document.
    internal class Usage(val bytes: SubscriptionLimits.Usage, val observedAtMs: Long,
                         val receivedElapsedMs: Long? = null)

    internal class Observation(val result: String, val at: Long, val expiry: Long = 0,
                               val patch: Map<String, String>? = null, val quotaVerified: Boolean = false,
                               val evidenceTimeMs: Long? = null, val bounds: Bounds? = null,
                               val reportedExpiry: Long = 0, val usage: Usage? = null,
                               val attemptElapsedMs: Long? = null)

    internal fun maxBytes(panel: Boolean) = if (panel) 65_536 else 8 * 1024 * 1024

    private class RefreshDeferred : Exception()

    /** The interval belongs to an attempted refresh. Missing physical connectivity
     * is not a request. The HTTP thread can outlive a timeout, so race its first
     * write against retirement before allowing WorkManager to try again. */
    internal suspend fun <T> onPhysicalNetwork(
        select: () -> HttpRoute, request: suspend (HttpRoute, () -> Unit) -> T,
    ): T {
        val route = try { select() } catch (e: DeliveryException) {
            if (e.reason == DeliveryFailure.TRANSPORT) throw RefreshDeferred()
            throw e
        }
        val closed = AtomicBoolean(false)
        try {
            return request(route) { check(closed.compareAndSet(false, true)) }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            if (closed.compareAndSet(false, true)) {
                // A saturated executor did not start a request. WorkManager
                // can retry without consuming an entire source interval.
                if (failure is DeliveryException && failure.reason == DeliveryFailure.CAPACITY) {
                    throw RefreshDeferred()
                }
                // DNS/TLS failure on a stable route is still an attempt.
                try { route.check() } catch (lost: DeliveryException) {
                    if (lost.reason == DeliveryFailure.TRANSPORT) throw RefreshDeferred()
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (_: Exception) {
                    // Unknown route state cannot establish a handover.
                }
            }
            throw failure
        } finally { closed.set(true) }
    }

    /** WorkManager is allowed to deliver replacements concurrently while an old worker retires. */
    suspend fun run(context: Context, slot: Int, early: () -> Unit): Boolean? =
        gate.withSlot(slot) { read(context, slot, null, early) }

    suspend fun manual(context: Context, request: LocalManualRefresh.Request, early: () -> Unit): Boolean? =
        gate.trySlot(request.slot) { read(context, request.slot, request, early) }

    private suspend fun read(context: Context, slot: Int, reviewed: LocalManualRefresh.Request?,
                             early: () -> Unit): Boolean? {
        val store = StateStore.get(context)
        val target = store.subscriptionTarget(slot) ?: return if (reviewed == null) null else false
        try {
            val selected = target.plan.subscriptions[slot]
            if (reviewed != null && (!LifecycleAccess.unlocked(context) ||
                !reviewed.matches(slot, selected.mode, target.generation,
                    store.localRoutePlan(target.plan.raw).digest, target.plan.digest))) return false
            return gate.withSource(selected) { refreshSelected(context, store, target, selected, early) }
        } finally {
            store.finishSubscription(target)
        }
    }

    private suspend fun refreshSelected(
        context: Context, store: StateStore, target: LocalSubscriptionTarget,
        selected: LocalSubscription, early: () -> Unit,
    ): Boolean? {
        val job = currentCoroutineContext()
        return refreshDue(selected, { store.ownsSubscription(target) },
            { store.subscriptionPoll(target, selected) },
            { source, update ->
                store.storeSubscription(target, source.index, update)
            }, early, { LoginController.get(context).localSubscriptionBlockedOrigins() }) { source, previous, blocked ->
            onPhysicalNetwork({ PhysicalIdentityRoute.capture(context) }) { physical, admit ->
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
                val scope = IdentityScope()
                try {
                    val committing = AtomicBoolean(false)
                    try {
                        fetchAndObserve(target.plan, source, previous, requestStartedAt, route) {
                            SubscriptionDownload(http, maxBytes = maxBytes(source.isPanel))
                                .fetch(request, route, scope, deniedOrigins, strictOrigin = true,
                                    requestPanelUsage = source.isPanel, onFirstWrite = {
                                    admit()
                                    committing.set(true)
                                    check(store.admitSubscription(target, source.index))
                                    committing.set(false)
                                })
                        }
                    } catch (cancelled: CancellationException) {
                        throw cancelled
                    } catch (failure: Exception) {
                        // A refused or incomplete reservation did not send a
                        // request. Never overwrite another writer's observation.
                        if (committing.get()) throw RefreshDeferred()
                        throw failure
                    }
                } finally { scope.cancel() }
            }
        }
    }

    internal suspend fun fetchAndObserve(
        plan: LocalRoutePlan, source: LocalSubscription, previous: Long, requestStartedAt: Long, route: HttpRoute,
        decoder: Mutex = decoding, elapsedMs: () -> Long = android.os.SystemClock::elapsedRealtime,
        wallMs: () -> Long = System::currentTimeMillis, fetch: () -> Reply,
    ): Observation {
        // Cancellation can discard the result on the way back from IO.
        // Own the body across that handoff as well as the wait for the decoder.
        var body: ByteArray? = null
        try {
            val (response, receivedElapsed, receivedAt) = runInterruptible(Dispatchers.IO) {
                val reply = fetch()
                body = reply.body
                // Neither the dispatcher queue nor route revalidation can renew a sample.
                Triple(reply, elapsedMs(), wallMs())
            }
            return decoder.withLock {
                currentCoroutineContext().ensureActive()
                route.check()
                observe(plan, source, response, receivedAt, previous, requestStartedAt, receivedElapsed)
                    .also { route.check() }
            }
        } finally { body?.fill(0) }
    }

    /** A worker can consume only its own slot. A missing grant is a controller
     * failure, never an attempted download with a new provider deadline. */
    internal suspend fun refreshDue(
        source: LocalSubscription, owns: () -> Boolean, poll: () -> LocalSubscriptionPoll?,
        record: (LocalSubscription, Observation) -> Unit, early: () -> Unit,
        blockedOrigins: () -> Set<String>,
        failureTimeMs: () -> Long = System::currentTimeMillis,
        failureElapsedMs: () -> Long? = { android.os.SystemClock.elapsedRealtime() },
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
        } catch (_: RefreshDeferred) {
            job.ensureActive()
            return false
        } catch (_: Exception) {
            val elapsed = failureElapsedMs()
            Observation("failed", failureTimeMs(), attemptElapsedMs = elapsed)
        }
        job.ensureActive()
        if (!owns()) return false
        record(source, update)
        return if (update.result == "denied") null else true
    }

    internal fun observe(plan: LocalRoutePlan, source: LocalSubscription, reply: Reply,
                         at: Long, previousSeconds: Long, requestStartedAt: Long = at,
                         receivedElapsedMs: Long? = null): Observation {
        val claim = panelClaim(reply, source.isPanel)
        val age = cacheAge(reply, source.isPanel)
        fun observedAt(ms: Long?): Long =
            if (ms == null || requestStartedAt <= ms || requestStartedAt > at) 0L else requestStartedAt - ms
        val bounds = boundAges(reply, claim, age)?.let { (quota, expiry) ->
            Bounds(observedAt(quota), observedAt(expiry))
        }
        // Use the upper bound for direct evidence and a conservative lower
        // bound for cached data. A clock rollback cannot make a cache newer.
        val evidenceTime = when {
            !source.isPanel -> maxOf(requestStartedAt, at)
            reply.status != 200 && reply.status != 204 && reply.status != 503 -> null
            else -> observedAt(age)
        }
        // Attach usage only when the independent decision and its exact
        // clock agree. Optional metadata can never influence admission.
        fun counters(direct: SubscriptionLimits.Usage?, spent: Boolean): Usage? {
            if (requestStartedAt <= 0L || requestStartedAt > at) return null
            if (!source.isPanel) {
                if (direct == null || direct.spent != spent ||
                    reply.headers.keys.any { it.equals("SYN443-Feed-Usage", true) }) return null
                return Usage(direct, requestStartedAt, receivedElapsedMs)
            }
            if (claim == null || claim.quota != (if (spent) "spent" else "ok")) return null
            val (bytes, ms) = SubscriptionLimits.panelUsage(reply) ?: return null
            val seen = observedAt(ms)
            val confirmed = if (spent && claim.expires > 0) bounds?.quotaAt else evidenceTime
            if (bytes.spent != spent || seen <= 0L || seen != confirmed) return null
            return Usage(bytes, seen, receivedElapsedMs)
        }
        val access = try {
            inspect(reply, source.isPanel, at / 1000, previousSeconds, claim)
        } catch (e: SubscriptionLimits.Denied) {
            val reason = when {
                e.exhausted -> "exhausted"
                e.deadline > 0 -> "expired"
                else -> "denied"
            }
            return Observation(reason, at, e.deadline, evidenceTimeMs = evidenceTime, bounds = bounds,
                reportedExpiry = e.reportedExpiry, usage = if (e.exhausted) counters(e.usage, true) else null,
                attemptElapsedMs = receivedElapsedMs)
        }
        val reported = access.reportedExpiry
        if (!access.usableBody) {
            return Observation("failed", at, access.deadline, evidenceTimeMs = evidenceTime,
                reportedExpiry = reported, attemptElapsedMs = receivedElapsedMs)
        }
        val patch = try {
            // Validate both network projections and DNS dependencies before committing.
            source.project(reply.body).also { plan.withAddresses(mapOf(source.index to it)) }
        } catch (_: IllegalArgumentException) {
            return Observation("changed", at, access.deadline, evidenceTimeMs = evidenceTime,
                reportedExpiry = reported, attemptElapsedMs = receivedElapsedMs)
        }
        return Observation("ok", at, access.deadline, patch, access.quotaVerified, evidenceTime,
            reportedExpiry = reported, usage = if (access.quotaVerified) counters(access.usage, false) else null,
            attemptElapsedMs = receivedElapsedMs)
    }

    private const val MAX_DEADLINE = 9_007_199_254_740_991L
    private val feedAccess = Regex(
        "v1;quota=(ok|spent|unknown);expires=(0|[1-9][0-9]{0,15})(?:;ceiling=([1-9][0-9]{0,15}))?"
    )
    private val feedAge = Regex("0|[1-9][0-9]{0,9}")
    private class Access(val deadline: Long, val quotaVerified: Boolean, val reportedExpiry: Long,
                         val usableBody: Boolean = true, val usage: SubscriptionLimits.Usage? = null)

    private class PanelClaim(val quota: String, val expires: Long, val ceiling: Long?)

    // Decode once. The effective deadline may be inherited, so it alone
    // cannot tell the journal when a limit was explicitly reconfirmed.
    private fun panelClaim(reply: Reply, panel: Boolean): PanelClaim? {
        if (reply.status == 410) return null
        val claims = reply.headers.filterKeys { it.equals("SYN443-Feed-Access", true) }.values
        if (claims.isEmpty()) return null
        require(panel && reply.headers.keys.none { it.equals("Subscription-Userinfo", true) })
        val value = requireNotNull(claims.singleOrNull()?.singleOrNull())
        val match = requireNotNull(feedAccess.matchEntire(value))
        val explicit = match.groupValues[2].toLong()
        require(explicit <= MAX_DEADLINE)
        val ceiling = match.groups[3]?.value?.toLong()
        if (ceiling != null) require(reply.status == 200 && explicit == 0L && ceiling <= MAX_DEADLINE)
        return PanelClaim(match.groupValues[1], explicit, ceiling)
    }

    private fun deadlineOnly(previous: Long, deadline: Long, reported: Long): Access =
        Access(if (previous == 0L) deadline else minOf(previous, deadline),
            quotaVerified = false, reportedExpiry = reported, usableBody = false)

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

    private const val AGE_FIELD = "(unknown|0|[1-9][0-9]{0,8})"
    private val feedBounds = Regex("v1;quota=$AGE_FIELD;expires=$AGE_FIELD")

    // Only the panel can report a combined denial. The two ages must agree
    // with the conservative summary understood by older clients.
    private fun boundAges(reply: Reply, claim: PanelClaim?, age: Long?): Pair<Long?, Long?>? {
        if (reply.status == 410) return null
        val fields = reply.headers.filterKeys { it.equals("SYN443-Feed-Bounds-Ms", true) }.values
        if (fields.isEmpty()) return null
        require(claim != null && reply.status == 204 && reply.body.isEmpty())
        require(claim.quota == "spent" && claim.expires > 0 && claim.ceiling == null)
        val match = requireNotNull(feedBounds.matchEntire(requireNotNull(fields.singleOrNull()?.singleOrNull())))
        fun read(index: Int): Long? = match.groupValues[index].takeUnless { it == "unknown" }?.toLong()?.also {
            require(it <= 7L * 24 * 60 * 60 * 1000)
        }
        val quota = read(1)
        val expiry = read(2)
        val summary = if (quota == null || expiry == null) null else maxOf(quota, expiry)
        require(age == summary)
        return quota to expiry
    }

    internal fun validate(reply: Reply, panel: Boolean, nowSeconds: Long, previousSeconds: Long): Long {
        val claim = panelClaim(reply, panel)
        boundAges(reply, claim, cacheAge(reply, panel))
        return inspect(reply, panel, nowSeconds, previousSeconds, claim).deadline
    }

    private fun inspect(reply: Reply, panel: Boolean, nowSeconds: Long, previousSeconds: Long,
                        claim: PanelClaim?): Access {
        if (reply.status == 410) throw SubscriptionLimits.Denied()
        val access = if (claim == null) {
            val provider = SubscriptionLimits.inspect(reply, nowSeconds, previousSeconds)
            Access(provider.deadline, provider.quotaVerified, provider.reportedExpiry, usage = provider.usage)
        } else {
            require(panel && nowSeconds >= 0 && previousSeconds in 0L..MAX_DEADLINE)
            val quota = claim.quota
            val explicit = claim.expires
            // A ceiling limits a new reader, but is never evidence of renewal.
            val ceiling = claim.ceiling
            if (reply.status == 503 || (reply.status == 204 && quota != "spent" && explicit > nowSeconds)) {
                // A failed projection, or a deadline just ahead of the phone's clock,
                // can shorten a lease, never authorize addresses or renew access.
                require(reply.body.isEmpty() && (reply.status == 204 || quota == "unknown") && explicit > 0)
                return deadlineOnly(previousSeconds, explicit, explicit)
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
            if (spent || deadline in 1L..nowSeconds) throw SubscriptionLimits.Denied(deadline, spent, explicit)
            Access(deadline, quota == "ok", explicit)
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
                return deadlineOnly(previousSeconds, access.deadline, access.reportedExpiry)
            }
        }
        return access
    }
}
