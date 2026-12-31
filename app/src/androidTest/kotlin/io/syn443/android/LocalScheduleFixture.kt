package io.syn443.android

import android.app.Application
import android.app.job.JobInfo
import android.app.job.JobScheduler
import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.SystemClock
import androidx.work.NetworkType
import androidx.work.WorkInfo
import androidx.work.WorkManager
import io.syn443.android.vpn.BootReceiver
import io.syn443.android.vpn.LocalMeshMaterial
import io.syn443.android.vpn.LocalRoutePlan
import io.syn443.android.vpn.LocalSubscriptionRefresh.Observation
import io.syn443.android.vpn.LocalSubscriptionWork
import io.syn443.android.vpn.LocalSubscriptionWorker
import io.syn443.android.vpn.StateStore
import java.util.Base64
import java.util.UUID
import java.util.concurrent.TimeUnit
import org.json.JSONArray
import org.json.JSONObject

/** Disposable debug install only. Two sources are due far after the test
 * deadline. The third is revoked and rejects delivery mode changes. */
internal class LocalScheduleFixture(private val context: Context) {
    private val periods = listOf(60, 1440)
    private val elapsedMinutes = listOf(20, 120)
    private val bootReceiver = ComponentName(context, BootReceiver::class.java)
    private val work by lazy {
        check(Application.getProcessName() == context.packageName)
        WorkManager.getInstance(context)
    }

    private fun remainingMillis(index: Int) = (periods[index] - elapsedMinutes[index]) * 60_000L

    private fun bootState(expected: Int, next: Int) {
        check(BuildConfig.DEBUG && Build.HARDWARE in setOf("ranchu", "goldfish"))
        val pm = context.packageManager
        check(pm.getComponentEnabledSetting(bootReceiver) == expected)
        pm.setComponentEnabledSetting(bootReceiver, next, PackageManager.DONT_KILL_APP)
        check(pm.getComponentEnabledSetting(bootReceiver) == next)
    }

    /** No reader may schedule an empty slot during the initial journal seed. */
    fun beforeFirstControllerRead(seed: () -> Unit) {
        check(BuildConfig.DEBUG && Build.HARDWARE in setOf("ranchu", "goldfish"))
        bootState(PackageManager.COMPONENT_ENABLED_STATE_DEFAULT, PackageManager.COMPONENT_ENABLED_STATE_DISABLED)
        try { seed() }
        finally { bootState(PackageManager.COMPONENT_ENABLED_STATE_DISABLED, PackageManager.COMPONENT_ENABLED_STATE_DEFAULT) }
    }

    fun beforeColdRead() {
        // Do not credit OS restoration of jobs that predate the cold read.
        check(active().isEmpty())
        bootState(PackageManager.COMPONENT_ENABLED_STATE_DISABLED, PackageManager.COMPONENT_ENABLED_STATE_DEFAULT)
    }

    fun document(base: LocalRoutePlan): LocalRoutePlan {
        val root = JSONObject(base.raw)
        root.getJSONObject("local_routes").put("subscriptions", sources(listOf(2, 3, 0)))
        return LocalRoutePlan.parse(root.toString())
    }

    fun sources(positions: List<Int>): JSONArray {
        val rows = JSONArray()
        positions.forEachIndexed { index, position ->
            val minutes = (periods + 120)[index]
            val proof = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32) { (it + index).toByte() })
            val panel = JSONObject().put("url", "https://panel.example.invalid/v1/local/addresses").put("token", proof)
            val direct = JSONObject().put("url", "https://origin.example.invalid/source/$index")
            val slot = JSONObject().put("index", position).put("key", LocalRoutePlan.sha256("schedule-$index"))
            rows.put(JSONObject().put("minutes", minutes).put("panel", panel).put("direct", direct)
                .put("slots", JSONArray().put(slot)))
        }
        return rows
    }

    /** Reproduce death after durable profile and journal writes, before any
     * scheduling call. The host then kills the entire synthetic installation. */
    fun seed(candidate: LocalRoutePlan) {
        check(BuildConfig.DEBUG && Build.HARDWARE in setOf("ranchu", "goldfish"))
        val store = StateStore.get(context)
        check(!store.hasStoredConfig() && store.localRoutesWritable() && store.checkpoint().generation == 0L)
        // This scenario isolates controller recovery from the boot broadcast
        // Android can deliver when a stopped app is started again. Only the
        // disposable app's own receiver is paused across the forced stop.
        bootState(PackageManager.COMPONENT_ENABLED_STATE_DEFAULT, PackageManager.COMPONENT_ENABLED_STATE_DISABLED)
        check(active().isEmpty())
        val saved = store.saveLocalRoutes(candidate, "none", 0L)
        val schedule = checkNotNull(store.subscriptionTarget())
        val downloading = checkNotNull(store.subscriptionTarget(0))
        check(schedule.plan.digest == saved.digest && store.ownsSubscription(downloading))
        // Inspect the fresh plan without submitting any work. The host must still
        // observe an empty database before recovery and no provider traffic.
        val started = System.currentTimeMillis()
        val fresh = store.subscriptionSchedule(schedule, started)
        val initial = LocalSubscriptionWork.changes(fresh, emptyList(), started).installs
        check(initial.map { it.timing.slot } == listOf(0, 1, 2))
        check(initial.all {
            it.timing.firstAttempt && it.timing.delayMs == 0L && it.initialDelayMs in 1L..60_000L
        })
        // Saving a mode also materializes the user's effective selector choice.
        // Do not mistake that for a different provider or re-import.
        val selected = store.chooseLocalGroup(saved.digest, 0L, 6, 1, null)
        check(selected.digest != saved.digest)
        // Reject a review that promised an existing peer when only a pending
        // setup is available. Even the saved choice and outstanding reads survive.
        val registration = store.previewLocalRegistration(candidate, saved.digest, 0L)
        check(registration.registration == LocalMeshMaterial.Registration.REQUIRED)
        check(runCatching {
            store.saveLocalRoutes(candidate, saved.digest, 0L, reviewed = LocalMeshMaterial.Review(LocalMeshMaterial.Registration.EXISTING, null))
        }.exceptionOrNull() is LocalMeshMaterial.StaleReview)
        check(store.localRouteImportBase() == saved.raw && store.localRoutePlan(saved.raw).raw == selected.raw)
        check(store.ownsSubscription(downloading) && store.subscriptionSchedule(schedule, started) == fresh)
        check(active().isEmpty())
        val switched = selected.subscription(1, "direct")
        check(runCatching {
            store.saveLocalRoutes(switched.subscription(0, "direct"), saved.digest, 0L, changedSlot = 1)
        }.isFailure)
        check(store.originalConfig() == saved.raw && store.ownsSubscription(downloading))
        val next = store.saveLocalRoutes(switched, saved.digest, 0L, changedSlot = 1)
        check(next.raw == switched.raw && !store.ownsSubscription(schedule))
        check(store.ownsSubscription(downloading))
        val now = System.currentTimeMillis()
        store.storeSubscription(downloading, 0, Observation("failed", now - elapsedMinutes[0] * 60_000L))
        // A recent attempt in each mode keeps the editable daily source
        // inside its interval through both changes, without any real traffic.
        val daily = checkNotNull(store.subscriptionTarget())
        check(!daily.plan.subscriptions[1].isPanel)
        store.storeSubscription(daily, 1, Observation("failed", now - elapsedMinutes[1] * 60_000L))
        check(store.subscriptionSchedule(daily, now).single { it.slot == 1 }.delayMs == remainingMillis(1))
        // Restore the exact input expected by the cold phase. The import must
        // retire the request even though the document is back at its first digest.
        check(store.saveLocalRoutes(candidate, next.digest, 0L).raw == saved.raw)
        check(!store.ownsSubscription(downloading))
        val target = checkNotNull(store.subscriptionTarget())
        check(target.plan.digest == saved.digest)
        store.storeSubscription(target, 1, Observation("failed", now - elapsedMinutes[1] * 60_000L))
        store.storeSubscription(target, 2, Observation("denied", now))
        val recorded = store.subscriptionSchedule(target, now)
        check(recorded.map { it.slot } == listOf(0, 1))
        check(recorded.map { it.delayMs } == periods.indices.map(::remainingMillis))
        check(recorded.none { it.firstAttempt })
        check(LocalSubscriptionWork.changes(recorded, emptyList(), now).installs.map { it.initialDelayMs } ==
            recorded.map { it.delayMs })
        check(active().isEmpty())
    }

    private fun active() = work.getWorkInfosByTag(LocalSubscriptionWorker::class.java.name)
        .get(5, TimeUnit.SECONDS).filterNot { it.state.isFinished }

    // WorkManager may acknowledge the database before system scheduling or cancellation finishes.
    private fun scheduled(): List<JobInfo> {
        val scheduler = checkNotNull(context.getSystemService(JobScheduler::class.java))
        val jobs = if (Build.VERSION.SDK_INT >= 34) scheduler.pendingJobsInAllNamespaces.values.flatten()
            else scheduler.allPendingJobs
        return jobs.filter {
            it.service.packageName == context.packageName && it.service.className.endsWith(".SystemJobService")
        }
    }

    private fun JobInfo.owns(id: UUID): Boolean =
        extras.getString("EXTRA_WORK_SPEC_ID") == id.toString()

    fun awaitRestored(): List<UUID> {
        val deadline = SystemClock.elapsedRealtime() + 25_000L
        do {
            val rows = active()
            check(rows.size <= periods.size)
            if (rows.size == periods.size) {
                val jobs = scheduled()
                val ids = periods.mapIndexed { slot, minutes ->
                    val info = rows.single { LocalSubscriptionWork.position(it.tags) == slot }
                    val interval = minutes * 60_000L
                    check(info.periodicityInfo?.repeatIntervalMillis == interval)
                    check(info.constraints.requiredNetworkType == NetworkType.CONNECTED)
                    check(info.state == WorkInfo.State.ENQUEUED && info.runAttemptCount == 0)
                    val remaining = remainingMillis(slot)
                    check(info.initialDelayMillis in (remaining - 600_000L)..remaining)
                    val dueIn = info.nextScheduleTimeMillis - System.currentTimeMillis()
                    check(dueIn in (remaining - 600_000L)..(remaining + 30_000L))
                    val published = jobs.filter { it.owns(info.id) }
                    check(published.size <= 1)
                    published.singleOrNull()?.let { job ->
                        check(job.requiredNetwork != null)
                        check(job.minLatencyMillis in (remaining - 600_000L)..(remaining + 30_000L))
                    }
                    info.id
                }
                check(ids.toSet().size == periods.size)
                if (ids.all { id -> jobs.any { it.owns(id) } }) return ids
            }
            SystemClock.sleep(150)
        } while (SystemClock.elapsedRealtime() < deadline)
        error("schedule unavailable")
    }

    fun awaitRetired(ids: Set<UUID>) {
        val deadline = SystemClock.elapsedRealtime() + 25_000L
        do {
            if (active().isEmpty() && scheduled().none { job -> ids.any { job.owns(it) } }) {
                for (id in ids) {
                    val state = work.getWorkInfoById(id).get(5, TimeUnit.SECONDS)?.state
                    check(state == null || state == WorkInfo.State.CANCELLED)
                }
                return
            }
            SystemClock.sleep(150)
        } while (SystemClock.elapsedRealtime() < deadline)
        error("schedule not retired")
    }
}
