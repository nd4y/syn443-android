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

    /** WorkManager is allowed to deliver replacements concurrently while an old worker retires. */
    suspend fun run(context: Context): Boolean? = lock.withLock {
        val store = StateStore.get(context)
        val target = store.subscriptionTarget() ?: return@withLock null
        val blocked = LoginController.get(context).localSubscriptionBlockedOrigins()
        val job = currentCoroutineContext()
        var completed = true
        for (source in target.plan.subscriptions) {
            job.ensureActive()
            if (!store.ownsSubscription(target)) return@withLock false
            val previous = store.subscriptionDue(target, source, System.currentTimeMillis()) ?: continue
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
                    BoundedHttp().use { http ->
                        SubscriptionDownload(http).fetch(request, route, scope, deniedOrigins, strictOrigin = true)
                    }
                }
                try {
                    route.check()
                    val at = System.currentTimeMillis()
                    val expiry = validate(response, source.isPanel, at / 1000, previous)
                    val patch = try {
                        source.project(response.body).also {
                            // Validate both network projections and DNS dependencies before committing.
                            target.plan.withAddresses(mapOf(source.index to it))
                        }
                    } catch (_: IllegalArgumentException) {
                        route.check()
                        store.storeSubscription(target, source.index, "changed", at, expiry)
                        continue
                    }
                    route.check()
                    store.storeSubscription(target, source.index, "ok", at, expiry, patch)
                } finally { response.body.fill(0) }
            } catch (e: CancellationException) {
                throw e
            } catch (_: SubscriptionLimits.Denied) {
                job.ensureActive()
                store.storeSubscription(target, source.index, "denied", System.currentTimeMillis())
            } catch (_: Exception) {
                job.ensureActive()
                if (!store.ownsSubscription(target)) return@withLock false
                store.storeSubscription(target, source.index, "failed", System.currentTimeMillis())
                completed = false
            } finally { scope.cancel() }
        }
        completed
    }

    internal fun validate(reply: Reply, panel: Boolean, nowSeconds: Long, previousSeconds: Long): Long {
        if (reply.status in setOf(401, 403, 410) || panel && reply.status == 404) throw SubscriptionLimits.Denied()
        val deadline = SubscriptionLimits.expires(reply, nowSeconds, previousSeconds)
        require(reply.status == 200 && reply.body.isNotEmpty())
        val mime = reply.single("content-type")?.substringBefore(';')?.trim()?.lowercase()
        if (panel) require(mime == "application/json" && reply.body.size <= 65_536)
        else require(mime != "text/html")
        return deadline
    }
}
