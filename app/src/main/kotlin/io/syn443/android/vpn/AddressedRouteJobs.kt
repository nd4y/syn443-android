package io.syn443.android.vpn

import android.os.SystemClock
import io.syn443.recovery.RouteScope
import java.util.UUID
import org.json.JSONObject

/** One process-local diagnostic slot. The public id is never a native request or a UI ticket. */
internal object AddressedRouteJobs {
    internal class Job(val scope: RouteScope, val route: String, val stamp: String, val since: Long) {
        val id = UUID.randomUUID().toString().replace("-", "")
        val ticket = UUID.randomUUID().toString()
        var batch: String? = null
        var state = "queued"
        val active get() = state == "queued" || state == "running" || state == "cancelling"
    }

    // Use the same monitor as the route snapshot. No Binder calls under this lock.
    private var slot: Job? = null
    private val validId = Regex("[0-9a-f]{32}")
    private val validRevision = Regex("[0-9a-f]{64}")
    private fun reply(id: String, state: String, revision: String? = null) =
        JSONObject().put("schemaVersion", 1).put("jobId", id).put("state", state).also {
            if (revision != null && validRevision.matches(revision)) it.put("configRevision", revision)
        }

    private fun refresh(job: Job, generation: Long, now: Long) {
        if (job.scope.intent != generation ||
            RouteSnapshot.resolveManualCheck(job.scope, job.route, job.stamp) == null ||
            job.active && (now - job.since !in 0L until 35_000L ||
                job.batch?.let { !RouteSnapshot.pendingManual(job.scope, it) } == true)) {
            job.state = "stale"
        }
    }

    // post only enqueues onto the controller's handler. Cancellation while queued
    // prevents dispatch, including if the handler was blocked on a network change.
    fun start(route: String, generation: Long, displayed: String, now: Long? = null,
              post: (Job) -> Boolean): JSONObject = synchronized(RouteSnapshot) {
        // Read the clock after acquiring the slot. A caller waiting for this
        // lock must not retire an intervening owner's ticket as a clock reset.
        val at = now ?: SystemClock.elapsedRealtime()
        require(at >= 0)
        require(Regex("route-[1-9][0-9]?").matches(route))
        val scope = requireNotNull(RouteSnapshot.manualOwner(generation))
        val stamp = requireNotNull(RouteSnapshot.captureManualCheck(route, generation, displayed))
        slot?.let {
            require(!it.active || it.scope != scope || it.stamp != stamp || at >= it.since)
            refresh(it, generation, at)
            require(!it.active)
        }
        val job = Job(scope, route, stamp, at)
        slot = job
        if (!post(job)) job.state = "rejected"
        reply(job.id, job.state, job.scope.config)
    }

    fun observe(id: String, generation: Long, now: Long? = null,
                cancel: ((Job) -> Boolean)? = null): JSONObject = synchronized(RouteSnapshot) {
        require(validId.matches(id))
        val job = slot?.takeIf { it.id == id } ?: return@synchronized reply(id, "stale")
        refresh(job, generation, now ?: SystemClock.elapsedRealtime())
        if (cancel != null) when (job.state) {
            "queued" -> job.state = "cancelled"
            "running" -> job.state = if (cancel(job)) "cancelling" else "stale"
        }
        reply(id, job.state, job.scope.config)
    }

    fun begin(job: Job, now: Long? = null): String? = synchronized(RouteSnapshot) {
        if (job !== slot) return@synchronized null
        refresh(job, job.scope.intent, now ?: SystemClock.elapsedRealtime())
        if (job.state != "queued") return@synchronized null
        job.state = "running"
        RouteSnapshot.resolveManualCheck(job.scope, job.route, job.stamp)
    }

    fun staticBatch(job: Job): String? = synchronized(RouteSnapshot) {
        if (job !== slot || job.batch != null) return@synchronized null
        refresh(job, job.scope.intent, SystemClock.elapsedRealtime())
        if (job.state == "cancelling") job.state = "cancelled"
        if (job.state != "running") return@synchronized null
        val wire = RouteSnapshot.request(job.scope, only = job.route, force = true, addressed = true) ?: return@synchronized null
        job.batch = JSONObject(wire).getString("request")
        wire
    }

    fun ownsBatch(scope: RouteScope, key: String, now: Long): Boolean = synchronized(RouteSnapshot) {
        val job = slot ?: return@synchronized false
        if (job.scope != scope || job.batch != key) return@synchronized false
        refresh(job, job.scope.intent, now)
        job.active
    }

    fun completedBatch(scope: RouteScope, key: String, now: Long, empty: Boolean, measured: Boolean) = synchronized(RouteSnapshot) {
        if (ownsBatch(scope, key, now)) checkNotNull(slot).state = when {
            empty -> "rejected"
            !measured -> "stale"
            else -> "finished"
        }
    }

    fun finish(job: Job, outcome: String, now: Long? = null) = synchronized(RouteSnapshot) {
        refresh(job, job.scope.intent, now ?: SystemClock.elapsedRealtime())
        if (job === slot && job.active) job.state = when (outcome) {
            "finished", "cancelled", "rejected" -> outcome
            else -> "stale"
        }
    }

    fun cancelling(job: Job, now: Long? = null): Boolean = synchronized(RouteSnapshot) {
        refresh(job, job.scope.intent, now ?: SystemClock.elapsedRealtime())
        job === slot && job.state == "cancelling"
    }

    fun cancellationRefused(job: Job) = synchronized(RouteSnapshot) {
        // An adaptive commit can already be in flight. Its eventual callback
        // is authoritative, and must not be lost to the cancellation request.
        if (cancelling(job)) job.state = "running"
    }

    fun pendingCancellation(job: Job): String? = synchronized(RouteSnapshot) {
        val key = job.batch ?: return@synchronized null
        if (job !== slot || job.state != "cancelling" ||
            !RouteSnapshot.pendingManual(job.scope, key)) return@synchronized null
        key
    }

    // Only an exact engine acknowledgement withdraws the pending report.
    // If completion wins the race, the regular terminal report still applies.
    fun cancelledBatch(scope: RouteScope, key: String): Boolean = synchronized(RouteSnapshot) {
        val job = slot ?: return@synchronized false
        if (job.scope != scope || !cancelling(job) || pendingCancellation(job) != key) return@synchronized false
        if (!RouteSnapshot.withdrawAddressed(scope, key)) return@synchronized false
        job.state = "cancelled"
        true
    }
}
