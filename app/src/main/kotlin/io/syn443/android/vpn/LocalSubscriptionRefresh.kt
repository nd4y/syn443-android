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
                               val patch: Map<String, String>? = null, val quotaVerified: Boolean = false)

    internal fun maxBytes(panel: Boolean) = if (panel) 65_536 else 8 * 1024 * 1024

    /** WorkManager is allowed to deliver replacements concurrently while an old worker retires. */
    suspend fun run(context: Context): Boolean? = lock.withLock {
        val store = StateStore.get(context)
        val target = store.subscriptionTarget() ?: return@withLock null
        val blocked = LoginController.get(context).localSubscriptionBlockedOrigins()
        val job = currentCoroutineContext()
        refreshDue(target.plan, { store.ownsSubscription(target) },
            { store.subscriptionDue(target, it, System.currentTimeMillis()) },
            { source, update ->
                store.storeSubscription(target, source.index, update.result, update.at, update.expiry,
                    update.patch, update.quotaVerified)
            },
            {
                val statuses = store.subscriptionStatus(target.plan)
                (0 until statuses.length()).all { statuses.getJSONObject(it).optString("result") == "denied" }
            }) { source, previous ->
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
                val response = runInterruptible(Dispatchers.IO) {
                    SubscriptionDownload(http, maxBytes = maxBytes(source.isPanel))
                        .fetch(request, route, scope, deniedOrigins, strictOrigin = true)
                }
                try {
                    route.check()
                    observe(target.plan, source, response, System.currentTimeMillis(), previous)
                        .also { route.check() }
                } finally { response.body.fill(0) }
            } finally { scope.cancel() }
        }
    }

    /** A provider failure is local to that source. Only controller failures and
     * ownership changes use WorkManager backoff for the entire periodic job. */
    internal suspend fun refreshDue(
        plan: LocalRoutePlan, owns: () -> Boolean, due: (LocalSubscription) -> Long?,
        record: (LocalSubscription, Observation) -> Unit, allRevoked: () -> Boolean,
        download: suspend (LocalSubscription, Long) -> Observation,
    ): Boolean? {
        val job = currentCoroutineContext()
        var mayRetire = true
        for (source in plan.subscriptions) {
            job.ensureActive()
            if (!owns()) return false
            val previous = due(source) ?: continue
            val update = try {
                download(source, previous)
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                Observation("failed", System.currentTimeMillis())
            }
            job.ensureActive()
            if (!owns()) return false
            record(source, update)
            if (update.result != "denied") mayRetire = false
        }
        return if (mayRetire && allRevoked()) null else true
    }

    internal fun observe(plan: LocalRoutePlan, source: LocalSubscription, reply: Reply,
                         at: Long, previousSeconds: Long): Observation {
        val expiry = try {
            validate(reply, source.isPanel, at / 1000, previousSeconds)
        } catch (e: SubscriptionLimits.Denied) {
            val reason = when {
                e.exhausted -> "exhausted"
                e.deadline > 0 -> "expired"
                else -> "denied"
            }
            return Observation(reason, at, e.deadline)
        }
        val patch = try {
            // Validate both network projections and DNS dependencies before committing.
            source.project(reply.body).also { plan.withAddresses(mapOf(source.index to it)) }
        } catch (_: IllegalArgumentException) {
            return Observation("changed", at, expiry)
        }
        return Observation("ok", at, expiry, patch, !reply.single("subscription-userinfo").isNullOrEmpty())
    }

    internal fun validate(reply: Reply, panel: Boolean, nowSeconds: Long, previousSeconds: Long): Long {
        if (reply.status == 410) throw SubscriptionLimits.Denied()
        val deadline = SubscriptionLimits.expires(reply, nowSeconds, previousSeconds)
        require(reply.status == 200 && reply.body.size in 1..maxBytes(panel))
        val mime = reply.single("content-type")?.substringBefore(';')?.trim()?.lowercase()
        if (panel) require(mime == "application/json")
        else require(mime != "text/html")
        return deadline
    }
}
