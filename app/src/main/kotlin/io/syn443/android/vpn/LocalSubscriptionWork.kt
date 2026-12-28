package io.syn443.android.vpn

import android.app.Application
import android.content.Context
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ListenableWorker
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkerParameters
import androidx.work.multiprocess.RemoteCoroutineWorker
import androidx.work.multiprocess.RemoteListenableWorker
import androidx.work.multiprocess.RemoteWorkerService
import androidx.work.multiprocess.RemoteWorkManager
import androidx.work.workDataOf
import java.util.UUID
import java.util.concurrent.Executor
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Only :controller submits changes. A binder call returning is not a committed
 * WorkManager operation. Wait for its completion before submitting the latest
 * intent so a KEEP cannot race an outstanding cancellation. */
internal class LocalSubscriptionCommands {
    private class Change(val start: (() -> Unit) -> Unit)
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
        if (next != null) dispatch(next)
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

    fun schedule(context: Context, subscriptions: List<LocalSubscription>, restart: Boolean = false) {
        val app = context.applicationContext
        if (!controller(app) || !LifecycleAccess.unlocked(app)) return
        val minutes = intervalMinutes(subscriptions)
        commands.submit { done ->
            val request = PeriodicWorkRequestBuilder<LocalSubscriptionWorker>(minutes, TimeUnit.MINUTES)
                .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
                .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 15, TimeUnit.MINUTES)
                .setInputData(input(app))
                .build()
            val policy = if (restart) ExistingPeriodicWorkPolicy.CANCEL_AND_REENQUEUE else ExistingPeriodicWorkPolicy.KEEP
            RemoteWorkManager.getInstance(app).enqueueUniquePeriodicWork(NAME, policy, request)
                .addListener({ done() }, direct)
        }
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
