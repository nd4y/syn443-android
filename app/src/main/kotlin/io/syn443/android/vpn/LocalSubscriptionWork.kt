package io.syn443.android.vpn

import android.app.Application
import android.content.BroadcastReceiver
import android.content.Context
import android.os.Handler
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ListenableWorker
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkInfo
import androidx.work.WorkQuery
import androidx.work.WorkerParameters
import androidx.work.multiprocess.RemoteCoroutineWorker
import androidx.work.multiprocess.RemoteListenableWorker
import androidx.work.multiprocess.RemoteWorkerService
import androidx.work.multiprocess.RemoteWorkManager
import androidx.work.workDataOf
import java.util.UUID
import java.util.concurrent.Executor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.asExecutor
import kotlinx.coroutines.withContext

/** Only :controller submits changes. A binder call returning is not a committed
 * WorkManager operation. Wait for its completion before submitting the latest
 * intent so a recovery check cannot race an outstanding cancellation. */
internal class LocalSubscriptionCommands {
    private class Change(val start: (() -> Unit) -> Unit, val completed: () -> Unit = {})
    private var revision = Any()
    private var running: Change? = null
    private var pending: Change? = null

    fun submit(observed: Any? = null, start: (() -> Unit) -> Unit) {
        val change = Change(start)
        synchronized(this) {
            if (observed != null && (observed !== revision || pending != null)) return
            revision = Any()
            if (running != null) {
                pending = change
                return
            }
            running = change
        }
        dispatch(change)
    }

    // Maintenance has lower priority than an explicit change. In particular a
    // tunnel restart cannot replace a queued mode change with a stale KEEP.
    fun reconcile(completed: () -> Unit, start: (() -> Unit) -> Unit) {
        val change = Change(start, completed)
        val accepted = synchronized(this) {
            if (running != null) false else {
                running = change
                true
            }
        }
        if (accepted) dispatch(change) else completed()
    }

    private fun dispatch(change: Change) {
        try {
            change.start { finish(change) }
        } catch (_: Exception) {
            // A synchronous binder rejection must not block a future schedule.
            finish(change)
        }
    }

    private fun finish(change: Change) {
        val next = synchronized(this) {
            if (running !== change) return
            pending.also { running = it; pending = null }
        }
        try { change.completed() } finally { if (next != null) dispatch(next) }
    }

    suspend fun execute(
        controller: Boolean, unlocked: () -> Boolean,
        refresh: suspend () -> Boolean?, retire: (() -> Unit) -> Unit,
    ): ListenableWorker.Result {
        if (!controller) return ListenableWorker.Result.failure()
        val observed = synchronized(this) { revision }
        return try {
            if (!unlocked()) return ListenableWorker.Result.retry()
            when (refresh()) {
                null -> {
                    submit(observed, retire)
                    ListenableWorker.Result.success()
                }
                true -> ListenableWorker.Result.success()
                false -> ListenableWorker.Result.retry()
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            ListenableWorker.Result.retry()
        }
    }
}

internal object LocalSubscriptionWork {
    private const val NAME = "local-subscription-refresh"
    private val commands = LocalSubscriptionCommands()
    private val direct = Executor { it.run() }
    private val io = Dispatchers.IO.asExecutor()

    private fun controller(context: Context) =
        Application.getProcessName() == context.packageName + ":controller"

    // WorkManager persists this data. The source and its credentials stay in
    // the controller's protected store, including across profile replacements.
    internal fun input(context: Context) = workDataOf(
        RemoteListenableWorker.ARGUMENT_PACKAGE_NAME to context.packageName,
        RemoteListenableWorker.ARGUMENT_CLASS_NAME to RemoteWorkerService::class.java.name,
    )

    internal fun intervalMinutes(subscriptions: List<LocalSubscription>): Long =
        subscriptions.minOf { it.minutes }.toLong()

    // An expired or depleted source still allows a renewal check. Its restriction
    // takes priority over "waiting" in the UI when the transport has changed.
    internal fun awaitingAttempt(result: String, due: () -> Boolean): Boolean = when (result) {
        "waiting" -> true
        "expired", "exhausted" -> due()
        else -> false
    }

    internal fun restorePolicy(minutes: Long, waiting: Boolean, existing: List<WorkInfo>, now: Long): ExistingPeriodicWorkPolicy? {
        val live = existing.filterNot { it.state.isFinished }
        if (live.isEmpty()) return ExistingPeriodicWorkPolicy.KEEP
        val current = live.single()
        // A newly selected mode has no attempt yet. A delayed job for the old
        // mode must not defer its first download. Leave an in-flight job, a
        // due job waiting for a network and WorkManager's own backoff intact.
        if (waiting && current.state == WorkInfo.State.ENQUEUED && current.runAttemptCount == 0 &&
            current.nextScheduleTimeMillis > now) return ExistingPeriodicWorkPolicy.CANCEL_AND_REENQUEUE
        // RemoteWorkManager 2.12.0 forwards UPDATE via updateUniquePeriodicWorkRequest.
        // The worker keeps its id, run state, attempt count and last enqueue time.
        if (current.periodicityInfo?.repeatIntervalMillis != TimeUnit.MINUTES.toMillis(minutes))
            return ExistingPeriodicWorkPolicy.UPDATE
        return null
    }

    private fun enqueue(app: Context, minutes: Long, policy: ExistingPeriodicWorkPolicy, done: () -> Unit) {
        val request = PeriodicWorkRequestBuilder<LocalSubscriptionWorker>(minutes, TimeUnit.MINUTES)
            .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 15, TimeUnit.MINUTES)
            .setInputData(input(app))
            .build()
        RemoteWorkManager.getInstance(app).enqueueUniquePeriodicWork(NAME, policy, request)
            .addListener({ done() }, direct)
    }

    fun schedule(context: Context, subscriptions: List<LocalSubscription>, restart: Boolean = false) {
        if (!restart) return reconcile(context)
        val app = context.applicationContext
        if (!controller(app) || !LifecycleAccess.unlocked(app)) return
        val minutes = intervalMinutes(subscriptions)
        commands.submit { done ->
            enqueue(app, minutes, ExistingPeriodicWorkPolicy.CANCEL_AND_REENQUEUE, done)
        }
    }

    // The local document is durable before enqueue. Re-read it after process
    // death, including a restart with VPN off. No source identity enters WorkManager.
    fun reconcile(context: Context, completed: () -> Unit = {}) {
        val app = context.applicationContext
        if (!controller(app) || !LifecycleAccess.unlocked(app)) return completed()
        commands.reconcile(completed) { done ->
            io.execute {
                try {
                    val store = StateStore.get(app)
                    val target = store.subscriptionTarget() ?: return@execute done()
                    val jobs = RemoteWorkManager.getInstance(app).getWorkInfos(WorkQuery.fromUniqueWorkNames(NAME))
                    jobs.addListener({
                        try {
                            val existing = jobs.get()
                            val plan = target.plan
                            val minutes = intervalMinutes(plan.subscriptions)
                            val policy = store.serialized {
                                val live = store.subscriptionTarget() ?: return@serialized null
                                if (live.plan.digest != plan.digest) return@serialized null
                                val now = System.currentTimeMillis()
                                val statuses = store.subscriptionStatus(plan)
                                val results = (0 until statuses.length()).map { statuses.getJSONObject(it).getString("result") }
                                if (results.all { it == "denied" }) return@serialized null
                                val waiting = results.indices.any { index ->
                                    awaitingAttempt(results[index]) {
                                        store.subscriptionDue(live, plan.subscriptions[index], now) != null
                                    }
                                }
                                restorePolicy(minutes, waiting, existing, now)
                            }
                            if (policy != null) enqueue(app, minutes, policy, done) else done()
                        } catch (_: Exception) { done() }
                    }, io)
                } catch (_: Exception) { done() }
            }
        }
    }

    fun afterBoot(context: Context, receipt: BroadcastReceiver.PendingResult?) {
        if (receipt == null) return reconcile(context)
        val handler = Handler(context.mainLooper)
        val released = AtomicBoolean()
        val release = Runnable { if (released.compareAndSet(false, true)) receipt.finish() }
        // Bound the broadcast lifetime independently of the remote database.
        handler.postDelayed(release, 8_000L)
        reconcile(context) { handler.removeCallbacks(release); handler.post(release) }
    }

    fun cancel(context: Context) {
        val app = context.applicationContext
        if (!controller(app) || !LifecycleAccess.unlocked(app)) return
        commands.submit { done ->
            RemoteWorkManager.getInstance(app).cancelUniqueWork(NAME).addListener({ done() }, direct)
        }
    }

    internal suspend fun execute(app: Context, id: UUID) = commands.execute(
        controller(app), { LifecycleAccess.unlocked(app) },
        { withContext(Dispatchers.IO) { LocalSubscriptionRefresh.run(app) } },
    ) { done ->
        // No sources remain eligible. Retire only this instance, never a successor.
        RemoteWorkManager.getInstance(app).cancelWorkById(id).addListener({ done() }, direct)
    }
}

class LocalSubscriptionWorker(context: Context, parameters: WorkerParameters) : RemoteCoroutineWorker(context, parameters) {
    override suspend fun doRemoteWork(): Result = LocalSubscriptionWork.execute(applicationContext, id)
}
