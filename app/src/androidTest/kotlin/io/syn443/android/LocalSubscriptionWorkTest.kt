package io.syn443.android

import android.content.ComponentName
import androidx.test.platform.app.InstrumentationRegistry
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ListenableWorker
import androidx.work.WorkInfo
import androidx.work.multiprocess.RemoteListenableWorker
import androidx.work.multiprocess.RemoteWorkerService
import io.syn443.android.vpn.BootReceiver
import io.syn443.android.vpn.LocalSubscriptionCommands
import io.syn443.android.vpn.LocalSubscriptionWork
import java.util.UUID
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

/** No WorkManager database or subscription is modified by these tests. */
class LocalSubscriptionWorkTest {
    @Suppress("DEPRECATION")
    @Test fun usesPrivateControllerAndOnlyRoutingMetadata() {
        val app = InstrumentationRegistry.getInstrumentation().targetContext
        val service = ComponentName(app, RemoteWorkerService::class.java)
        val info = app.packageManager.getServiceInfo(service, 0)
        assertFalse(info.exported)
        assertFalse(info.directBootAware)
        assertEquals(app.packageName + ":controller", info.processName)
        val receiver = app.packageManager.getReceiverInfo(ComponentName(app, BootReceiver::class.java), 0)
        assertTrue(receiver.enabled)
        assertFalse(receiver.exported)
        assertEquals(info.processName, receiver.processName)
        assertEquals(mapOf(
            RemoteListenableWorker.ARGUMENT_PACKAGE_NAME to app.packageName,
            RemoteListenableWorker.ARGUMENT_CLASS_NAME to service.className,
        ), LocalSubscriptionWork.input(app).keyValueMap)
    }

    @Test fun reconcilesPeriodAndInterruptedModeChanges() {
        val now = 9_000_000L
        fun job(minutes: Long, next: Long = now + 1, state: WorkInfo.State = WorkInfo.State.ENQUEUED,
                attempts: Int = 0): WorkInfo {
            val ms = TimeUnit.MINUTES.toMillis(minutes)
            return WorkInfo(UUID(0L, minutes), state, emptySet(), runAttemptCount = attempts,
                periodicityInfo = WorkInfo.PeriodicityInfo(ms, ms), nextScheduleTimeMillis = next)
        }
        fun policy(job: WorkInfo, waiting: Boolean = false) =
            LocalSubscriptionWork.restorePolicy(60L, waiting, listOf(job), now)
        assertEquals(ExistingPeriodicWorkPolicy.KEEP,
            LocalSubscriptionWork.restorePolicy(60L, true, emptyList(), now))
        val cancelled = job(1440L, state = WorkInfo.State.CANCELLED)
        assertEquals(ExistingPeriodicWorkPolicy.KEEP, policy(cancelled))
        assertNull(LocalSubscriptionWork.restorePolicy(60L, false, listOf(cancelled, job(60L)), now))
        assertEquals(ExistingPeriodicWorkPolicy.UPDATE, policy(job(1440L)))
        assertEquals(ExistingPeriodicWorkPolicy.UPDATE,
            LocalSubscriptionWork.restorePolicy(1440L, false, listOf(job(60L)), now))
        assertEquals(ExistingPeriodicWorkPolicy.CANCEL_AND_REENQUEUE, policy(job(60L), waiting = true))
        assertEquals(ExistingPeriodicWorkPolicy.CANCEL_AND_REENQUEUE, policy(job(1440L), waiting = true))
        assertNull(policy(job(60L, now), waiting = true))
        assertNull(policy(job(60L, attempts = 1), waiting = true))
        assertNull(policy(job(60L, state = WorkInfo.State.RUNNING), waiting = true))
        assertEquals(ExistingPeriodicWorkPolicy.UPDATE, policy(job(1440L, attempts = 1), waiting = true))
        assertEquals(ExistingPeriodicWorkPolicy.UPDATE, policy(job(1440L, state = WorkInfo.State.RUNNING), waiting = true))
        for (result in listOf("denied", "failed", "ok", "changed"))
            assertFalse(LocalSubscriptionWork.awaitingAttempt(result) { error("ordinary schedule") })
        assertTrue(LocalSubscriptionWork.awaitingAttempt("waiting") { error("first attempt") })
        for (result in listOf("expired", "exhausted")) {
            assertTrue(LocalSubscriptionWork.awaitingAttempt(result) { true })
            assertFalse(LocalSubscriptionWork.awaitingAttempt(result) { false })
        }
    }

    @Test fun recoveryCannotSupersedeRestartOrCancellation() {
        val commands = LocalSubscriptionCommands()
        val events = mutableListOf<String>()
        var completions = 0
        lateinit var finish: () -> Unit
        commands.reconcile({ completions++ }) { done -> events += "query"; finish = done }
        commands.submit { done -> events += "restart"; finish = done }
        commands.reconcile({ completions++ }) { error("overwrote a pending restart") }
        assertEquals(1, completions)
        val first = finish
        first()
        first()
        assertEquals(listOf("query", "restart"), events)
        assertEquals(2, completions)
        commands.submit { done -> events += "cancel"; done() }
        commands.reconcile({ completions++ }) { error("overwrote a pending cancellation") }
        finish()
        assertEquals(listOf("query", "restart", "cancel"), events)
        commands.reconcile({ completions++ }) { throw IllegalStateException() }
        commands.reconcile({ completions++ }) { done -> events += "recovered"; done() }
        assertEquals(5, completions)
        assertEquals(listOf("query", "restart", "cancel", "recovered"), events)
    }

    @Test fun mapsControllerUnlockAndRefreshOutcomes() = runBlocking {
        val commands = LocalSubscriptionCommands()
        var refreshes = 0
        var retired = 0
        val retire: (() -> Unit) -> Unit = { done -> retired++; done() }
        suspend fun run(controller: Boolean, unlocked: Boolean, reply: Boolean?) =
            commands.execute(controller, { unlocked }, { refreshes++; reply }, retire)
        assertEquals(ListenableWorker.Result.failure(), run(false, true, true))
        assertEquals(ListenableWorker.Result.retry(), run(true, false, true))
        assertEquals(0, refreshes)
        assertEquals(ListenableWorker.Result.success(), run(true, true, true))
        assertEquals(ListenableWorker.Result.retry(), run(true, true, false))
        assertEquals(ListenableWorker.Result.retry(), commands.execute(true, { true }, { error("offline") }, retire))
        val stopped = runCatching {
            commands.execute(true, { true }, { throw CancellationException() }, retire)
        }.exceptionOrNull()
        assertTrue(stopped is CancellationException)
        assertEquals(0, retired)
        assertEquals(ListenableWorker.Result.success(), run(true, true, null))
        assertEquals(1, retired)
        assertEquals(3, refreshes)
    }

    @Test fun doesNotRetireANewerSchedule() = runBlocking {
        val commands = LocalSubscriptionCommands()
        val resume = CompletableDeferred<Boolean?>()
        val events = mutableListOf<String>()
        val old = async(start = CoroutineStart.UNDISPATCHED) {
            commands.execute(true, { true }, { resume.await() }) { done -> events += "retire"; done() }
        }
        commands.submit { done -> events += "schedule"; done() }
        resume.complete(null)
        assertEquals(ListenableWorker.Result.success(), old.await())
        assertEquals(listOf("schedule"), events)
    }

    @Test fun serializesRemoteCompletionAndKeepsLatestIntent() = runBlocking {
        val commands = LocalSubscriptionCommands()
        val events = mutableListOf<String>()
        lateinit var finish: () -> Unit
        commands.execute(true, { true }, { null }) { done -> events += "retire"; finish = done }
        commands.submit { done -> events += "superseded"; done() }
        commands.submit { done -> events += "schedule"; done() }
        assertEquals(listOf("retire"), events)
        finish()
        assertEquals(listOf("retire", "schedule"), events)
        commands.submit { throw IllegalStateException() }
        commands.submit { done -> events += "cancel"; done() }
        assertEquals(listOf("retire", "schedule", "cancel"), events)
    }
}
