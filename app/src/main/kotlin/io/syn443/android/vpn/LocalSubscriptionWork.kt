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
import io.syn443.android.BuildConfig
import java.util.UUID
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlin.random.Random
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.asExecutor
import kotlinx.coroutines.withContext

/** Only :controller submits changes. A binder call returning is not a committed
 * WorkManager operation. Wait for its completion before submitting the latest
 * intent so a recovery check cannot race an outstanding cancellation. */
internal class LocalSubscriptionCommands {
    class Hints(val edited: Set<Int> = emptySet(), val early: Map<Int, UUID> = emptyMap())
    private val edited = mutableSetOf<Int>()
    private val early = mutableMapOf<Int, UUID>()
    private class Change(val start: (() -> Unit) -> Unit, val completed: () -> Unit = {})
    private var revision = Any()
    private var running: Change? = null
    private var pending: Change? = null

    // Every pass reads the newest document. Coalescing successive passes must
    // also preserve independent edits and early deliveries on other slots.
    fun request(changedSlot: Int? = null, earlyRun: Pair<Int, UUID>? = null,
                start: (Hints, () -> Unit) -> Unit) {
        synchronized(this) {
            if (changedSlot != null) edited.add(changedSlot)
            if (earlyRun != null) early[earlyRun.first] = earlyRun.second
        }
        submit { done ->
            val hints = synchronized(this) {
                Hints(edited.toSet(), early.toMap()).also { edited.clear(); early.clear() }
            }
            start(hints, done)
        }
    }

    fun submit(start: (() -> Unit) -> Unit) {
        enqueue(null, start)
    }

    private fun enqueue(observed: Any?, start: (() -> Unit) -> Unit): Boolean {
        val change = Change(start)
        synchronized(this) {
            // A queued pass will read the journal after this result. A pass
            // already in flight may have read it before a sibling returned 410.
            if (observed != null && pending != null) return true
            if (observed != null && observed !== revision) return false
            // Concurrent retirements belong to the same revision. A second
            // denial may arrive after the first pass has read the journal.
            if (observed == null) revision = Any()
            if (running != null) {
                pending = change
                return true
            }
            running = change
        }
        dispatch(change)
        return true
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
        refresh: suspend () -> Boolean?, refreshCurrent: () -> Unit = {}, retire: (() -> Unit) -> Unit,
    ): ListenableWorker.Result {
        if (!controller) return ListenableWorker.Result.failure()
        val observed = synchronized(this) { revision }
        return try {
            if (!unlocked()) return ListenableWorker.Result.retry()
            when (refresh()) {
                null -> {
                    // Never replay an obsolete retirement. Schedule a new
                    // reconciliation against the installed profile instead.
                    if (!enqueue(observed, retire)) refreshCurrent()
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
    private const val LEGACY = "local-subscription-refresh"
    private const val PREFIX = "$LEGACY-v2-"
    private const val FIRST_JITTER_MS = 60_000L
    private const val COMMIT_TOLERANCE_MS = 30_000L
    private val slots = 0 until LocalSubscription.MAX_SOURCES
    private val commands = LocalSubscriptionCommands()
    // Debug-only same-UID observation. An existing pair of jobs can look
    // correct even while the pass following a change is still queued.
    private val appliedEdits = if (BuildConfig.DEBUG) AtomicLong() else null
    internal fun completedEditPasses(): Long? = appliedEdits?.get()
    private val io = Dispatchers.IO.asExecutor()

    private fun controller(context: Context) =
        Application.getProcessName() == context.packageName + ":controller"

    // WorkManager persists this data. No provider, mode, digest or owner is
    // stored there. The slot is only a position in the current signed-off plan.
    internal fun input(context: Context) = workDataOf(
        RemoteListenableWorker.ARGUMENT_PACKAGE_NAME to context.packageName,
        RemoteListenableWorker.ARGUMENT_CLASS_NAME to RemoteWorkerService::class.java.name,
    )

    internal fun name(slot: Int): String {
        require(slot in slots)
        return PREFIX + slot
    }

    internal fun position(tags: Set<String>): Int? {
        val tag = tags.filter { it.startsWith(PREFIX) }.singleOrNull() ?: return null
        val slot = tag.removePrefix(PREFIX).toIntOrNull() ?: return null
        return slot.takeIf { it in slots && name(it) == tag }
    }

    internal sealed interface Operation
    internal class Install(val timing: LocalSubscriptionTiming, val policy: ExistingPeriodicWorkPolicy) : Operation {
        // Draw once, only for new work before the provider has ever been contacted.
        // UPDATE keeps the existing worker's calendar, including retries.
        val initialDelayMs = if (timing.firstAttempt && timing.delayMs == 0L && policy != ExistingPeriodicWorkPolicy.UPDATE)
            Random.nextLong(1L, FIRST_JITTER_MS + 1L) else timing.delayMs
    }
    internal class Cancel(val id: UUID) : Operation
    internal enum class Outcome { APPLIED, STALE, FAILED }
    internal class Changes(val installs: List<Install>, val retire: List<UUID>, val legacy: List<UUID>)

    private fun waitingForFirstRead(job: WorkInfo, timing: LocalSubscriptionTiming, now: Long): Boolean =
        timing.firstAttempt && timing.delayMs == 0L &&
            job.state == WorkInfo.State.ENQUEUED && job.runAttemptCount == 0 &&
            job.periodicityInfo?.repeatIntervalMillis == TimeUnit.MINUTES.toMillis(timing.minutes) &&
            job.initialDelayMillis in 1L..FIRST_JITTER_MS &&
            job.nextScheduleTimeMillis - now in 1L..(job.initialDelayMillis + COMMIT_TOLERANCE_MS)

    internal fun changes(desired: List<LocalSubscriptionTiming>, existing: List<WorkInfo>, now: Long,
                         hints: LocalSubscriptionCommands.Hints = LocalSubscriptionCommands.Hints()): Changes {
        // WorkInfo does not expose unique names. Query only our 17 names and
        // split the result using the matching ordinal tag. The old job has none.
        val active = existing.filterNot { it.state.isFinished }.groupBy { position(it.tags) }
        val wanted = desired.associateBy { it.slot }
        val installs = mutableListOf<Install>()
        val retire = mutableListOf<UUID>()
        for (slot in slots) {
            val timing = wanted[slot]
            val jobs = active[slot].orEmpty()
            if (timing == null) {
                retire.addAll(jobs.map { it.id })
                continue
            }
            val job = jobs.singleOrNull()
            val policy = when {
                jobs.isEmpty() -> ExistingPeriodicWorkPolicy.KEEP
                job == null -> ExistingPeriodicWorkPolicy.CANCEL_AND_REENQUEUE
                // An early worker is about to finish. Re-arm only that UUID's
                // slot for the remainder instead of losing a full period.
                hints.early[slot] == job.id -> ExistingPeriodicWorkPolicy.CANCEL_AND_REENQUEUE
                // A restart or mode edit must not draw a new delay for an existing first read.
                waitingForFirstRead(job, timing, now) -> continue
                slot in hints.edited -> ExistingPeriodicWorkPolicy.CANCEL_AND_REENQUEUE
                // A crash between saving the mode and scheduling it can leave a
                // delayed job. Preserve running, network-waiting and retry jobs.
                // On re-import two sources can swap slots without changing the
                // period. Honor the actual source's journal even after a crash.
                // Tolerate WorkManager commit latency to avoid continuous rearming.
                job.state == WorkInfo.State.ENQUEUED && job.runAttemptCount == 0 &&
                    job.nextScheduleTimeMillis > now && (timing.firstAttempt ||
                    job.nextScheduleTimeMillis - now > timing.delayMs + COMMIT_TOLERANCE_MS) ->
                    ExistingPeriodicWorkPolicy.CANCEL_AND_REENQUEUE
                job.periodicityInfo?.repeatIntervalMillis != TimeUnit.MINUTES.toMillis(timing.minutes) ->
                    ExistingPeriodicWorkPolicy.UPDATE
                else -> continue
            }
            installs += Install(timing, policy)
        }
        return Changes(installs, retire, active[null].orEmpty().map { it.id })
    }

    private fun enqueue(app: Context, manager: RemoteWorkManager, install: Install) = with(install) {
        val tag = name(timing.slot)
        val request = PeriodicWorkRequestBuilder<LocalSubscriptionWorker>(timing.minutes, TimeUnit.MINUTES)
            .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 15, TimeUnit.MINUTES)
            .setInitialDelay(initialDelayMs, TimeUnit.MILLISECONDS)
            .setInputData(input(app))
            .addTag(tag)
            .build()
        manager.enqueueUniquePeriodicWork(tag, policy, request)
    }

    // One writer waits for the remote database. A failed operation cannot
    // suppress other sources or remove the migration trigger prematurely.
    internal fun applyChanges(changes: Changes, current: () -> Boolean,
                              submit: (Operation, (Boolean) -> Unit) -> Unit, done: (Outcome) -> Unit) {
        val operations: List<Operation> = changes.installs + changes.retire.map(::Cancel)
        fun next(index: Int, succeeded: Boolean) {
            val operation = when {
                index < operations.size -> operations[index]
                !succeeded -> return done(Outcome.FAILED)
                index - operations.size >= changes.legacy.size -> return done(Outcome.APPLIED)
                else -> Cancel(changes.legacy[index - operations.size])
            }
            try {
                if (!current()) return done(Outcome.STALE)
                submit(operation) { ok -> next(index + 1, succeeded && ok) }
            } catch (_: Exception) {
                next(index + 1, false)
            }
        }
        next(0, true)
    }

    // On a fresh install the first passive provider call can coincide with
    // BOOT_COMPLETED. There is no local schedule to restore until a document
    // exists. Explicit cancellations and delivered workers must still query
    // old jobs even if the document has gone missing.
    internal fun needsDatabase(recoveryOnly: Boolean, hasConfig: () -> Boolean): Boolean =
        !recoveryOnly || hasConfig()

    // Cold start, boot, edit and retirement all use the same durable plan.
    // Read it after the asynchronous database query, never from a UI snapshot.
    private fun sync(app: Context, hints: LocalSubscriptionCommands.Hints, done: () -> Unit,
                     recoveryOnly: Boolean = false) {
        io.execute {
            try {
                val store = StateStore.get(app)
                if (!needsDatabase(recoveryOnly, store::hasStoredConfig)) return@execute done()
                val manager = RemoteWorkManager.getInstance(app)
                val names = listOf(LEGACY) + slots.map(::name)
                val jobs = manager.getWorkInfos(WorkQuery.fromUniqueWorkNames(*names.toTypedArray()))
                jobs.addListener({
                    try {
                        val existing = jobs.get()
                        val (target, desired, now) = store.serialized {
                            val live = store.subscriptionTarget()
                            val at = System.currentTimeMillis()
                            val schedule = if (live == null) emptyList() else store.subscriptionSchedule(live, at)
                            Triple(live, schedule, at)
                        }
                        applyChanges(changes(desired, existing, now, hints), {
                            LifecycleAccess.unlocked(app) &&
                                (if (target == null) store.subscriptionTarget() == null else store.ownsSubscription(target))
                        }, { change, complete ->
                            val operation = when (change) {
                                is Install -> enqueue(app, manager, change)
                                is Cancel -> manager.cancelWorkById(change.id)
                            }
                            operation.addListener({ complete(runCatching { operation.get() }.isSuccess) }, io)
                        }) { outcome ->
                            if (outcome == Outcome.APPLIED && hints.edited.isNotEmpty()) {
                                appliedEdits?.incrementAndGet()
                            }
                            done()
                            // A Connect can change the generation while this
                            // pass is pending and its own recovery is coalesced.
                            if (outcome == Outcome.STALE) reconcile(app)
                        }
                    } catch (_: Exception) { done() }
                }, io)
            } catch (_: Exception) { done() }
        }
    }

    fun schedule(context: Context, changedSlot: Int? = null) {
        val app = context.applicationContext
        if (!controller(app) || !LifecycleAccess.unlocked(app)) return
        commands.request(changedSlot) { hints, done -> sync(app, hints, done) }
    }

    fun reconcile(context: Context, completed: () -> Unit = {}) {
        val app = context.applicationContext
        if (!controller(app) || !LifecycleAccess.unlocked(app)) return completed()
        commands.reconcile(completed) { done ->
            sync(app, LocalSubscriptionCommands.Hints(), done, recoveryOnly = true)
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

    // The empty replacement is already committed. A later import takes
    // precedence even when the cancellation was queued behind a binder call.
    fun cancel(context: Context) = schedule(context)

    internal suspend fun execute(app: Context, id: UUID, slot: Int?) = commands.execute(
        controller(app), { LifecycleAccess.unlocked(app) },
        {
            if (slot == null) {
                // A legacy job may be the first entry after an app upgrade.
                // Keep its retry until all per-slot operations are committed.
                schedule(app)
                false
            } else withContext(Dispatchers.IO) {
                LocalSubscriptionRefresh.run(app, slot) {
                    commands.request(earlyRun = slot to id) { hints, done -> sync(app, hints, done) }
                }
            }
        },
        refreshCurrent = { schedule(app) },
    ) { done ->
        // Re-evaluate the journal, including other revocations. Only obsolete
        // jobs are retired by UUID, never a successor with the same slot name.
        sync(app, LocalSubscriptionCommands.Hints(), done)
    }
}

class LocalSubscriptionWorker(context: Context, parameters: WorkerParameters) : RemoteCoroutineWorker(context, parameters) {
    override suspend fun doRemoteWork(): Result =
        LocalSubscriptionWork.execute(applicationContext, id, LocalSubscriptionWork.position(tags))
}
