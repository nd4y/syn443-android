package io.syn443.android

import android.content.ComponentName
import android.util.AtomicFile
import androidx.test.platform.app.InstrumentationRegistry
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ListenableWorker
import androidx.work.WorkInfo
import androidx.work.multiprocess.RemoteListenableWorker
import androidx.work.multiprocess.RemoteWorkerService
import io.syn443.android.vpn.BootReceiver
import io.syn443.android.vpn.LocalManualRefresh
import io.syn443.android.vpn.LocalSubscription
import io.syn443.android.vpn.LocalSubscriptionCommands
import io.syn443.android.vpn.LocalSubscriptionGate
import io.syn443.android.vpn.LocalSubscriptionTiming
import io.syn443.android.vpn.LocalSubscriptionWork
import io.syn443.android.vpn.hasRouteRecord
import java.io.File
import java.util.UUID
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** No WorkManager database or subscription is modified by these tests. */
class LocalSubscriptionWorkTest {
    @get:Rule val folder = TemporaryFolder()

    @Test fun passiveRecoverySkipsOnlyUncommittedProfilesAndNeverSkipsRetirement() {
        val root = folder.newFolder()
        val base = File(root, "profile")
        val backup = File(root, "profile.bak")
        val pending = File(root, "profile.new")
        val config = AtomicFile(base)
        fun recover() = LocalSubscriptionWork.needsDatabase(true, config::hasRouteRecord)
        assertFalse(recover())
        pending.writeText("interrupted")
        assertFalse(recover())
        assertTrue(LocalSubscriptionWork.needsDatabase(false) { error("must retire obsolete work") })
        backup.writeText("previous")
        assertTrue(recover())
        // A presence check cannot itself consume a backup, decrypt the
        // profile, or complete an interrupted write.
        assertFalse(base.exists())
        assertTrue(pending.exists())
        assertTrue(backup.renameTo(base))
        assertTrue(recover())
    }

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

    private val now = 9_000_000L

    private fun job(minutes: Long, next: Long = now + 1, state: WorkInfo.State = WorkInfo.State.ENQUEUED,
                    attempts: Int = 0, slot: Int? = 0, initialDelay: Long = 0L): WorkInfo {
        val ms = TimeUnit.MINUTES.toMillis(minutes)
        val tags = if (slot == null) emptySet() else setOf(LocalSubscriptionWork.name(slot))
        return WorkInfo(UUID(slot?.toLong() ?: -1L, minutes), state, tags, runAttemptCount = attempts,
            periodicityInfo = WorkInfo.PeriodicityInfo(ms, ms), initialDelayMillis = initialDelay,
            nextScheduleTimeMillis = next)
    }

    @Test fun reconcilesPeriodAndInterruptedModeChanges() {
        fun policy(vararg existing: WorkInfo, waiting: Boolean = false, minutes: Long = 60L) =
            LocalSubscriptionWork.changes(listOf(LocalSubscriptionTiming(0, minutes, 0, waiting)),
                existing.toList(), now).installs.singleOrNull()?.policy
        assertEquals(ExistingPeriodicWorkPolicy.KEEP, policy(waiting = true))
        val cancelled = job(1440L, state = WorkInfo.State.CANCELLED)
        assertEquals(ExistingPeriodicWorkPolicy.KEEP, policy(cancelled))
        assertNull(policy(cancelled, job(60L)))
        assertEquals(ExistingPeriodicWorkPolicy.UPDATE, policy(job(1440L)))
        assertEquals(ExistingPeriodicWorkPolicy.UPDATE, policy(job(60L), minutes = 1440L))
        assertEquals(ExistingPeriodicWorkPolicy.CANCEL_AND_REENQUEUE, policy(job(60L), waiting = true))
        assertEquals(ExistingPeriodicWorkPolicy.CANCEL_AND_REENQUEUE, policy(job(1440L), waiting = true))
        assertNull(policy(job(60L, now), waiting = true))
        assertNull(policy(job(60L, attempts = 1), waiting = true))
        assertNull(policy(job(60L, state = WorkInfo.State.RUNNING), waiting = true))
        assertEquals(ExistingPeriodicWorkPolicy.UPDATE, policy(job(1440L, attempts = 1), waiting = true))
        assertEquals(ExistingPeriodicWorkPolicy.UPDATE, policy(job(1440L, state = WorkInfo.State.RUNNING), waiting = true))

        val work = LocalSubscriptionWork
        val edited = LocalSubscriptionCommands.Hints(edited = setOf(0))
        for (minutes in listOf(60L, 1440L)) {
            val first = listOf(LocalSubscriptionTiming(0, minutes, 0, true))
            val install = work.changes(first, emptyList(), now).installs.single()
            assertEquals(ExistingPeriodicWorkPolicy.KEEP, install.policy)
            assertTrue(install.initialDelayMs in 1L..60_000L)
            val pending = job(minutes, now + install.initialDelayMs, initialDelay = install.initialDelayMs)
            assertTrue(work.changes(first, listOf(pending), now).installs.isEmpty())
            assertTrue(work.changes(first, listOf(pending), now, edited).installs.isEmpty())
            for (delay in listOf(1L, 60_000L)) {
                val latest = now + delay + 30_000L
                assertNull(policy(job(minutes, latest, initialDelay = delay), waiting = true, minutes = minutes))
                val late = job(minutes, latest + 1, initialDelay = delay)
                val replacement = work.changes(first, listOf(late), now).installs.single()
                assertEquals(ExistingPeriodicWorkPolicy.CANCEL_AND_REENQUEUE, replacement.policy)
                assertTrue(replacement.initialDelayMs in 1L..60_000L)
            }
        }
        assertEquals(ExistingPeriodicWorkPolicy.CANCEL_AND_REENQUEUE,
            policy(job(60L, initialDelay = 60_001L), waiting = true))
        assertEquals(ExistingPeriodicWorkPolicy.CANCEL_AND_REENQUEUE,
            policy(job(1440L, initialDelay = 1L), waiting = true))
        val first = listOf(LocalSubscriptionTiming(0, 60, 0, true))
        for (active in listOf(job(60L, attempts = 1, initialDelay = 1L),
            job(60L, state = WorkInfo.State.RUNNING, initialDelay = 1L))) {
            assertTrue(work.changes(first, listOf(active), now).installs.isEmpty())
            assertEquals(ExistingPeriodicWorkPolicy.CANCEL_AND_REENQUEUE,
                work.changes(first, listOf(active), now, edited).installs.single().policy)
        }
        val retry = job(1440L, attempts = 1, initialDelay = 1L)
        assertEquals(0L, work.changes(first, listOf(retry), now).installs.single().initialDelayMs)
        // A manual read may have recorded the provider attempt before the first worker ran.
        val pending = job(60L, now + 60_000L, initialDelay = 60_000L)
        for (remaining in listOf(0L, 1L, 59 * 60_000L)) {
            val recorded = listOf(LocalSubscriptionTiming(0, 60, remaining, false))
            val rearmed = work.changes(recorded, listOf(pending), now, edited).installs.single()
            assertEquals(remaining, rearmed.initialDelayMs)
        }
        assertEquals(ExistingPeriodicWorkPolicy.CANCEL_AND_REENQUEUE, policy(pending))
    }

    @Test fun slotTagsAndMigrationContainOnlyOrdinals() {
        val work = LocalSubscriptionWork
        val names = (0..15).map { work.name(it) }
        assertEquals((0..15).map { "local-subscription-refresh-v2-" + it }, names)
        names.forEachIndexed { index, name ->
            assertEquals(index, work.position(setOf("worker", name)))
        }
        for (invalid in listOf(-1, 16)) assertThrows(IllegalArgumentException::class.java) { work.name(invalid) }
        assertNull(work.position(emptySet()))
        assertNull(work.position(names.toSet()))
        for (suffix in listOf("-1", "16", "01", "+2", "x")) {
            assertNull(work.position(setOf("local-subscription-refresh-v2-" + suffix)))
        }
        val legacy = job(60L, slot = null)
        val leftover = job(60L, slot = 15)
        val first = LocalSubscriptionTiming(0, 60, 60_000, false)
        val second = LocalSubscriptionTiming(1, 90, 31 * 60_000L, false)
        val desired = listOf(first, second)
        val old = listOf(legacy, leftover, job(1440L, slot = 3, state = WorkInfo.State.CANCELLED))
        val changes = work.changes(desired, old, now)
        assertEquals(desired, changes.installs.map { it.timing })
        assertTrue(changes.installs.all { it.policy == ExistingPeriodicWorkPolicy.KEEP })
        assertEquals(listOf(legacy.id), changes.legacy)
        assertEquals(listOf(leftover.id), changes.retire)
        val partial = work.changes(desired, old + job(60L), now)
        assertEquals(second, partial.installs.single().timing)
        val current = listOf(job(60L), job(90L, slot = 1))
        assertTrue(work.changes(desired, current, now).installs.isEmpty())
        assertEquals(listOf(current.last().id), work.changes(listOf(first), current, now).retire)
        val empty = work.changes(emptyList(), current + legacy, now)
        assertTrue(empty.installs.isEmpty())
        assertEquals(current.map { it.id }, empty.retire)
        assertEquals(listOf(legacy.id), empty.legacy)

        fun apply(failFirst: Boolean, changeOwner: Boolean): List<LocalSubscriptionWork.Operation> {
            val sent = mutableListOf<LocalSubscriptionWork.Operation>()
            var observed: LocalSubscriptionWork.Outcome? = null
            work.applyChanges(changes, { !changeOwner || sent.isEmpty() }, { operation, complete ->
                sent += operation
                complete(!failFirst || sent.size > 1)
            }) { observed = it }
            val expected = when {
                changeOwner -> LocalSubscriptionWork.Outcome.STALE
                failFirst -> LocalSubscriptionWork.Outcome.FAILED
                else -> LocalSubscriptionWork.Outcome.APPLIED
            }
            assertEquals(expected, observed)
            return sent
        }
        val success = apply(failFirst = false, changeOwner = false)
        assertEquals(desired, success.filterIsInstance<LocalSubscriptionWork.Install>().map { it.timing })
        assertEquals(listOf(leftover.id, legacy.id), success.filterIsInstance<LocalSubscriptionWork.Cancel>().map { it.id })
        assertEquals(legacy.id, (success.last() as LocalSubscriptionWork.Cancel).id)
        val failed = apply(failFirst = true, changeOwner = false)
        assertEquals(desired, failed.filterIsInstance<LocalSubscriptionWork.Install>().map { it.timing })
        assertEquals(listOf(leftover.id), failed.filterIsInstance<LocalSubscriptionWork.Cancel>().map { it.id })
        assertEquals(1, apply(failFirst = false, changeOwner = true).size)
    }

    @Test fun reorderedSourcesUseJournalTimeEvenWhenTheirPeriodsMatch() {
        val work = LocalSubscriptionWork
        val immediate = LocalSubscriptionTiming(0, 60, 0, false)
        val later = LocalSubscriptionTiming(1, 60, 59 * 60_000L, false)
        val desired = listOf(immediate, later)
        val stale = job(60L, now + later.delayMs)
        val waiting = job(60L, now, slot = 1)
        val due = work.changes(desired, listOf(stale, waiting), now)
        assertEquals(immediate, due.installs.single().timing)
        assertEquals(ExistingPeriodicWorkPolicy.CANCEL_AND_REENQUEUE, due.installs.single().policy)
        val aligned = job(60L, now + later.delayMs + 500L, slot = 1)
        assertTrue(work.changes(desired, listOf(job(60L, now + 250L), aligned), now).installs.isEmpty())
        val retry = job(60L, now + later.delayMs, attempts = 1)
        assertTrue(work.changes(desired, listOf(retry, aligned), now).installs.isEmpty())
    }

    @Test fun reconcilesOnlyChangedSlotsAndPreservesConcurrentEdits() {
        val work = LocalSubscriptionWork
        val first = LocalSubscriptionTiming(0, 60, 60_000, false)
        val second = LocalSubscriptionTiming(1, 90, 0, true)
        val desired = listOf(first, second)
        val current = listOf(job(60L, now + 60_000), job(90L, now + 31 * 60_000, slot = 1))
        val change = work.changes(desired, current, now)
        assertEquals(second, change.installs.single().timing)
        assertEquals(ExistingPeriodicWorkPolicy.CANCEL_AND_REENQUEUE, change.installs.single().policy)
        assertTrue(change.retire.isEmpty())
        val running = listOf(job(60L, state = WorkInfo.State.RUNNING),
            job(90L, state = WorkInfo.State.RUNNING, slot = 1))
        val edited = LocalSubscriptionCommands.Hints(edited = setOf(1))
        assertEquals(second, work.changes(desired, running, now, edited).installs.single().timing)
        val stale = LocalSubscriptionCommands.Hints(early = mapOf(0 to UUID(1, 1)))
        assertTrue(work.changes(desired, running, now, stale).installs.isEmpty())
        val early = LocalSubscriptionCommands.Hints(early = mapOf(0 to running.first().id))
        assertEquals(first, work.changes(desired, running, now, early).installs.single().timing)
        val commands = LocalSubscriptionCommands()
        lateinit var finish: () -> Unit
        commands.reconcile({}) { done -> finish = done }
        commands.request(0) { _, _ -> error("superseded pass") }
        commands.request(1) { _, _ -> error("superseded pass") }
        var seen: LocalSubscriptionCommands.Hints? = null
        commands.request(earlyRun = 0 to running.first().id) { hints, done -> seen = hints; done() }
        finish()
        assertEquals(setOf(0, 1), seen?.edited)
        assertEquals(early.early, seen?.early)
        commands.request { hints, done ->
            assertTrue(hints.edited.isEmpty() && hints.early.isEmpty())
            done()
        }
    }

    @Test fun delayedSourceCannotBlockItsSiblingOrExceedTwoActiveSlots(): Unit = runBlocking {
        withTimeout(5_000L) {
            val gate = LocalSubscriptionGate()
            for (slot in listOf(-1, 16)) {
                val error = runCatching { gate.withSlot(slot) { fail("invalid slot entered") } }.exceptionOrNull()
                assertTrue(error is IllegalArgumentException)
            }
            val active = mutableSetOf<Int>()
            val order = mutableListOf<Int>()
            val release = CompletableDeferred<Unit>()
            fun hold(slot: Int, entered: CompletableDeferred<Unit>) = async(start = CoroutineStart.UNDISPATCHED) {
                gate.withSlot(slot) {
                    assertTrue(active.add(slot))
                    assertTrue(active.size <= 2)
                    order += slot
                    entered.complete(Unit)
                    try {
                        release.await()
                        slot
                    } finally {
                        active.remove(slot)
                    }
                }
            }

            val firstEntered = CompletableDeferred<Unit>()
            val first = hold(0, firstEntered)
            firstEntered.await()
            // Both duplicate reads are parked before the independent source arrives.
            val cancelledDuplicate = hold(0, CompletableDeferred())
            val duplicateEntered = CompletableDeferred<Unit>()
            val duplicate = hold(0, duplicateEntered)
            val siblingEntered = CompletableDeferred<Unit>()
            val sibling = hold(15, siblingEntered)
            siblingEntered.await()
            val cancelledWaiter = hold(8, CompletableDeferred())
            val nextEntered = CompletableDeferred<Unit>()
            val next = hold(7, nextEntered)
            assertEquals(listOf(0, 15), order)
            assertFalse(duplicateEntered.isCompleted)
            assertFalse(nextEntered.isCompleted)

            // Cancellation at each of the two queues must leave both gates usable.
            cancelledDuplicate.cancelAndJoin()
            cancelledWaiter.cancelAndJoin()
            sibling.cancelAndJoin()
            nextEntered.await()
            assertEquals(setOf(0, 7), active)
            assertFalse(duplicateEntered.isCompleted)
            first.cancelAndJoin()
            duplicateEntered.await()
            assertEquals(listOf(0, 15, 7, 0), order)
            assertEquals(setOf(0, 7), active)

            // Keep slot 7 occupied, so even one leaked permit prevents the next read.
            duplicate.cancelAndJoin()
            val failure = IllegalStateException("fixture")
            assertSame(failure, runCatching { gate.withSlot<Unit>(0) { throw failure } }.exceptionOrNull())
            for (slot in listOf(0, 8, 15)) assertEquals(slot, gate.withSlot(slot) { slot })
            assertEquals(setOf(7), active)
            release.complete(Unit)
            assertEquals(7, next.await())
            assertTrue(active.isEmpty())
            for (slot in 0..15) assertEquals(slot, gate.withSlot(slot) { slot })
        }
    }

    @Test fun manualReadNeverQueuesBehindPeriodicWorkOrChangesAnotherSlot(): Unit = runBlocking {
        withTimeout(5_000L) {
            val gate = LocalSubscriptionGate()
            val release = CompletableDeferred<Unit>()
            fun periodic(slot: Int) = async(start = CoroutineStart.UNDISPATCHED) {
                gate.withSlot(slot) { release.await() }
            }
            suspend fun refusedImmediately(slot: Int) {
                val attempt = async(start = CoroutineStart.UNDISPATCHED) {
                    gate.trySlot(slot) { error("busy slot entered") }
                }
                assertTrue(attempt.isCompleted)
                assertEquals(false, attempt.await())
            }
            val periodicA = periodic(0)
            refusedImmediately(0) // The other permit is still free.
            val periodicB = periodic(1)
            refusedImmediately(2) // Both permits are occupied, but slot 2 is free.
            periodicA.cancelAndJoin()
            assertEquals(true, gate.trySlot(2) { true })
            periodicB.cancelAndJoin()

            var elapsed = 1_000L
            val manual = LocalManualRefresh { elapsed }
            fun request(slot: Int = 0, mode: String = LocalSubscription.PANEL, generation: Long = 7L,
                        digest: String = "a".repeat(64), original: String = "b".repeat(64)) =
                LocalManualRefresh.Request(slot, mode, generation, digest, original)
            fun status(r: LocalManualRefresh.Request) =
                manual.status(r.slot, r.mode, r.generation, r.digest, r.original)
            val a = request()
            val b = request(1, LocalSubscription.DIRECT)
            val calls = mutableListOf<Int>()
            val retired = mutableListOf<Int>()
            fun hold(r: LocalManualRefresh.Request, entered: CompletableDeferred<Unit>) = launch {
                assertTrue(manual.start(this, r, { retired += r.slot }) {
                    calls += r.slot
                    gate.trySlot(r.slot) {
                        entered.complete(Unit)
                        release.await()
                        true
                    }
                })
            }
            val enteredA = CompletableDeferred<Unit>()
            val first = hold(a, enteredA)
            enteredA.await()
            assertTrue(manual.start(this, request(), { retired += 0 }) { calls += 0; true })
            for (foreign in listOf(request(generation = 8L), request(digest = "c".repeat(64)),
                    request(original = "d".repeat(64)), request(mode = LocalSubscription.DIRECT))) {
                assertNull(status(foreign))
                assertFalse(manual.start(this, foreign, { retired += 0 }) { calls += 0; true })
            }
            val enteredB = CompletableDeferred<Unit>()
            val second = hold(b, enteredB)
            enteredB.await()
            assertEquals(listOf(0, 1), calls)
            elapsed += 60_001L
            assertEquals("running", status(a))
            assertEquals("running", status(b))
            refusedImmediately(2)
            first.cancelAndJoin()
            assertEquals("failed", status(a))
            assertEquals("running", status(b))

            suspend fun complete(expected: String, result: suspend (() -> Unit) -> Boolean?) {
                coroutineScope {
                    assertTrue(manual.start(this, a, { retired += a.slot }) { early ->
                        gate.trySlot(a.slot) { result(early) }
                    })
                }
                assertEquals(expected, status(a))
                assertEquals("running", status(b))
            }
            complete("early") { early -> early(); false }
            complete("deferred") { false }
            complete("recorded") { true }
            complete("failed") { error("synthetic read failure") }
            assertTrue(retired.isEmpty())
            complete("recorded") { null }
            assertEquals(listOf(0), retired)
            elapsed += 60_000L
            assertEquals("recorded", status(a))
            elapsed++
            assertNull(status(a))
            assertEquals("running", status(b))
            release.complete(Unit)
            second.join()
            assertEquals("recorded", status(b))
            assertNull(status(a))
            assertEquals(listOf(0), retired)
            assertEquals(listOf(0, 1), calls)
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
            commands.execute(controller, { unlocked }, { refreshes++; reply }, retire = retire)
        assertEquals(ListenableWorker.Result.failure(), run(false, true, true))
        assertEquals(ListenableWorker.Result.retry(), run(true, false, true))
        assertEquals(0, refreshes)
        assertEquals(ListenableWorker.Result.success(), run(true, true, true))
        assertEquals(ListenableWorker.Result.retry(), run(true, true, false))
        assertEquals(ListenableWorker.Result.retry(), commands.execute(true, { true }, { error("offline") }, retire = retire))
        val stopped = runCatching {
            commands.execute(true, { true }, { throw CancellationException() }, retire = retire)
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

        val denied = CompletableDeferred<Boolean?>()
        val sibling = async(start = CoroutineStart.UNDISPATCHED) {
            commands.execute(true, { true }, { denied.await() }) { done -> events += "second"; done() }
        }
        lateinit var finish: () -> Unit
        commands.execute(true, { true }, { null }) { done -> events += "first"; finish = done }
        denied.complete(null)
        assertEquals(ListenableWorker.Result.success(), sibling.await())
        assertEquals(listOf("schedule", "first"), events)
        finish()
        assertEquals(listOf("schedule", "first", "second"), events)

        // The schedule already read the device journal and waits on Binder.
        // A later refusal must be observed without using the stale callback.
        events.clear()
        val late = CompletableDeferred<Boolean?>()
        val refusal = async(start = CoroutineStart.UNDISPATCHED) {
            commands.execute(true, { true }, { late.await() }, refreshCurrent = {
                commands.request { hints, done ->
                    assertTrue(hints.edited.isEmpty())
                    events += "reread"
                    done()
                }
            }) { error("obsolete retirement") }
        }
        commands.request(changedSlot = 1) { hints, done ->
            assertEquals(setOf(1), hints.edited)
            events += "binder"
            finish = done
        }
        late.complete(null)
        assertEquals(ListenableWorker.Result.success(), refusal.await())
        assertEquals(listOf("binder"), events)
        finish()
        assertEquals(listOf("binder", "reread"), events)

        // A pending edit will do that fresh read itself. Keep both hints.
        val another = CompletableDeferred<Boolean?>()
        val pending = async(start = CoroutineStart.UNDISPATCHED) {
            commands.execute(true, { true }, { another.await() }, refreshCurrent = {
                error("unnecessary second reconciliation")
            }) { error("queued schedule must win") }
        }
        commands.submit { done -> finish = done }
        commands.request(changedSlot = 0) { _, _ -> error("superseded pass") }
        commands.request(changedSlot = 1) { hints, done ->
            assertEquals(setOf(0, 1), hints.edited)
            events += "both"
            done()
        }
        another.complete(null)
        assertEquals(ListenableWorker.Result.success(), pending.await())
        finish()
        assertEquals(listOf("binder", "reread", "both"), events)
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
