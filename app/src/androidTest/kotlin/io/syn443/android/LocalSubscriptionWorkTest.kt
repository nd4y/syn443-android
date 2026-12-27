package io.syn443.android

import android.content.ComponentName
import androidx.test.platform.app.InstrumentationRegistry
import androidx.work.ListenableWorker
import androidx.work.multiprocess.RemoteListenableWorker
import androidx.work.multiprocess.RemoteWorkerService
import io.syn443.android.vpn.LocalSubscriptionCommands
import io.syn443.android.vpn.LocalSubscriptionWork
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
        assertEquals(mapOf(
            RemoteListenableWorker.ARGUMENT_PACKAGE_NAME to app.packageName,
            RemoteListenableWorker.ARGUMENT_CLASS_NAME to service.className,
        ), LocalSubscriptionWork.input(app).keyValueMap)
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
