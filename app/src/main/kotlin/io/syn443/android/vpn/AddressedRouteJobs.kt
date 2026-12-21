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
    private fun reply(id: String, state: String) =
        JSONObject().put("schemaVersion", 1).put("jobId", id).put("state", state)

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
    fun start(route: String, generation: Long, now: Long = SystemClock.elapsedRealtime(),
              post: (Job) -> Boolean): JSONObject = synchronized(RouteSnapshot) {
        require(Regex("route-[1-9][0-9]?").matches(route))
        val scope = requireNotNull(RouteSnapshot.manualOwner(generation))
        val stamp = requireNotNull(RouteSnapshot.captureManualCheck(route, generation, null))
        slot?.let { refresh(it, generation, now); require(!it.active) }
        val job = Job(scope, route, stamp, now)
        slot = job
        if (!post(job)) job.state = "rejected"
        reply(job.id, job.state)
    }

    fun observe(id: String, generation: Long, now: Long = SystemClock.elapsedRealtime(),
                cancel: ((Job) -> Boolean)? = null): JSONObject = synchronized(RouteSnapshot) {
        require(validId.matches(id))
        val job = slot?.takeIf { it.id == id } ?: return@synchronized reply(id, "stale")
        refresh(job, generation, now)
        if (cancel != null) when (job.state) {
            "queued" -> job.state = "cancelled"
            "running" -> job.state = if (cancel(job)) "cancelling" else "stale"
        }
        reply(id, job.state)
    }

    fun begin(job: Job, now: Long = SystemClock.elapsedRealtime()): String? = synchronized(RouteSnapshot) {
        if (job !== slot) return@synchronized null
        refresh(job, job.scope.intent, now)
        if (job.state != "queued") return@synchronized null
        job.state = "running"
        RouteSnapshot.resolveManualCheck(job.scope, job.route, job.stamp)
    }

    fun staticBatch(job: Job): String? = synchronized(RouteSnapshot) {
        if (job === slot && job.state == "cancelling" && job.batch == null) job.state = "cancelled"
        if (job !== slot || job.state != "running" || job.batch != null ||
            RouteSnapshot.resolveManualCheck(job.scope, job.route, job.stamp) == null) return@synchronized null
        val wire = RouteSnapshot.request(job.scope, only = job.route, force = true) ?: return@synchronized null
        job.batch = JSONObject(wire).getString("request")
        wire
    }

    fun completedBatch(scope: RouteScope, key: String) = synchronized(RouteSnapshot) {
        val job = slot ?: return@synchronized
        refresh(job, job.scope.intent, SystemClock.elapsedRealtime())
        if (job.scope == scope && job.batch == key && job.active) job.state = "finished"
    }

    fun finish(job: Job, outcome: String, now: Long = SystemClock.elapsedRealtime()) = synchronized(RouteSnapshot) {
        refresh(job, job.scope.intent, now)
        if (job === slot && job.active) job.state = when (outcome) {
            "finished", "cancelled", "rejected" -> outcome
            else -> "stale"
        }
    }

    fun cancelling(job: Job, now: Long = SystemClock.elapsedRealtime()): Boolean = synchronized(RouteSnapshot) {
        refresh(job, job.scope.intent, now)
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
        RouteSnapshot.cancelled()
        job.state = "cancelled"
        true
    }
}
