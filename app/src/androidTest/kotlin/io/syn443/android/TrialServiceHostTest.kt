package io.syn443.android

import android.os.Binder
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import io.syn443.android.vpn.ITrialServiceCheck
import io.syn443.android.vpn.RunningTrialNative
import io.syn443.android.vpn.TrialServiceHost
import io.syn443.android.vpn.TrialServiceNative
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.FutureTask
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.*
import org.junit.Test

/** Only private host scheduling and custody. No runtime, credentials, TUN or network. */
class TrialServiceHostTest {
    private class Owner : IBinder by Binder() {
        @Volatile var alive = true
        @Volatile var listener: IBinder.DeathRecipient? = null
        var reject = false
        override fun isBinderAlive() = alive
        override fun linkToDeath(recipient: IBinder.DeathRecipient, flags: Int) {
            check(alive && !reject && listener == null)
            listener = recipient
        }
        override fun unlinkToDeath(recipient: IBinder.DeathRecipient, flags: Int): Boolean {
            if (listener !== recipient) return false
            listener = null
            return true
        }
        fun die() {
            alive = false
            listener?.binderDied()
        }
    }

    private class Native : TrialServiceNative, RunningTrialNative {
        val calls = AtomicInteger()
        val running = AtomicInteger()
        val cancels = AtomicInteger()
        val proofs = AtomicInteger()
        @Volatile var received: ByteArray? = null
        var bytes = byteArrayOf(7, 8)
        var respond: () -> ByteArray? = { bytes }
        var stop: () -> Unit = {}
        var proof: () -> Boolean = { true }
        override fun exchange(candidate: ByteArray): ByteArray? {
            calls.incrementAndGet()
            received = candidate
            return respond()
        }
        override fun exchangeRunning(): ByteArray? {
            running.incrementAndGet()
            return respond()
        }
        override fun cancel() {
            cancels.incrementAndGet()
            stop()
        }
        override fun retired(): Boolean {
            proofs.incrementAndGet()
            return proof()
        }
    }

    private class Fixture(deadline: Long = 21_000L, latest: Long = 2_000L, resultPid: Int? = null) : AutoCloseable {
        val owner = Owner()
        val native = Native()
        val queue = ConcurrentLinkedQueue<Runnable>()
        val releases = AtomicInteger()
        val released = CountDownLatch(1)
        @Volatile var now = 1_000L
        @Volatile var current = true
        @Volatile var sameUid = true
        var execute: (Runnable) -> Unit = { queue.add(it) }
        var beforeCurrent: () -> Unit = {}
        val host = TrialServiceHost(owner, deadline, latest, Executor { execute(it) }, { beforeCurrent(); current }, {
            releases.incrementAndGet()
            released.countDown()
        }, { now }, { sameUid }, resultPid)
        val remote: ITrialServiceCheck = ITrialServiceCheck.Stub.asInterface(host.asBinder())

        fun begin(input: ByteArray = byteArrayOf(1), create: () -> TrialServiceNative? = { native }) =
            host.begin(input, create)

        fun running(create: () -> RunningTrialNative? = { native }) = host.beginRunning(create)

        fun startNext(name: String = "trial-fixture"): FutureTask<Unit> {
            val task = FutureTask<Unit>(queue.remove(), Unit)
            Thread(task, name).start()
            return task
        }

        fun next() = startNext().get(5, TimeUnit.SECONDS)

        fun denied() {
            assertArrayEquals(byteArrayOf(), remote.take())
        }

        fun terminal(expected: Int = 1) {
            denied()
            remote.cancel()
            host.close()
            assertEquals(expected, releases.get())
            assertNull(owner.listener)
        }

        override fun close() {
            host.close()
            while (queue.isNotEmpty()) next()
        }
    }

    @Test fun validatesBoundedWindowAndCandidateBeforeEnqueue() {
        assertTrue(TrialServiceHost.validWindow(1_000, 21_000, 2_000))
        assertTrue(TrialServiceHost.validWindow(1_000, 1_001, 1_000))
        assertFalse(TrialServiceHost.validWindow(-1, 1, 0))
        assertFalse(TrialServiceHost.validWindow(Long.MAX_VALUE - 1, Long.MAX_VALUE, Long.MAX_VALUE - 1))
        for ((deadline, latest) in listOf(1_000L to 1_000L, 21_001L to 2_000L, 2_000L to 999L,
            2_000L to 2_000L, 3_000L to 2_001L)) {
            Fixture(deadline, latest).use { f ->
                assertFalse(f.begin())
                assertTrue(f.queue.isEmpty())
                f.terminal()
            }
        }
        for (size in listOf(0, 262_145)) Fixture().use { f ->
            assertFalse(f.begin(ByteArray(size)))
            assertTrue(f.queue.isEmpty())
            f.terminal()
        }
    }

    @Test fun workerOwnsBytesAndOneTakeConsumesReply() {
        for ((size, length) in listOf(1 to 1, 262_144 to 6_144)) Fixture().use { f ->
            val input = ByteArray(size) { 5 }
            val expected = ByteArray(length) { 9 }
            f.native.bytes = expected.copyOf()
            var observed = false
            val caller = Thread.currentThread()
            f.native.respond = {
                observed = Thread.currentThread() !== caller && f.native.received !== input &&
                    requireNotNull(f.native.received).contentEquals(ByteArray(size) { 5 })
                f.now = 20_999L // Latest start limits dispatch, not completion.
                f.native.bytes
            }
            assertTrue(f.begin(input))
            assertFalse(f.begin())
            assertNull(f.remote.take())
            assertEquals(0, f.native.calls.get())
            input.fill(3)
            f.now = 2_000L
            f.next()
            assertTrue(observed)
            assertArrayEquals(ByteArray(size), f.native.received)
            assertArrayEquals(ByteArray(length), f.native.bytes)
            assertArrayEquals(ByteArray(size) { 3 }, input)
            assertEquals(1, f.native.calls.get())
            assertEquals(1, f.native.proofs.get())
            assertEquals(0, f.releases.get())
            val start = CountDownLatch(1)
            val consumers = List(3) {
                FutureTask<ByteArray?> {
                    check(start.await(5, TimeUnit.SECONDS))
                    f.remote.take()
                }.also { Thread(it).start() }
            }
            start.countDown()
            val replies = consumers.map { requireNotNull(it.get(5, TimeUnit.SECONDS)) }
            assertEquals(2, replies.count { it.isEmpty() })
            assertArrayEquals(expected, replies.single { it.isNotEmpty() })
            f.terminal()
            assertEquals(1, f.native.proofs.get())
            assertEquals(0, f.native.cancels.get())
        }
    }

    @Test fun foreignUidCannotStartReadOrCancel() {
        Fixture().use { f ->
            f.sameUid = false
            assertFalse(f.begin())
            assertTrue(f.queue.isEmpty())
            f.terminal()
        }
        Fixture().use { f ->
            assertTrue(f.begin())
            f.next()
            f.sameUid = false
            f.denied()
            f.remote.cancel()
            assertEquals(0, f.releases.get())
            f.sameUid = true
            assertArrayEquals(byteArrayOf(7, 8), f.remote.take())
            f.terminal()
        }
    }

    @Test fun rejectionInlineExecutorAndFailedDeathLinkAreTerminal() {
        for (mode in listOf("link", "dead", "reject", "queue-throw", "inline", "binder")) Fixture().use { f ->
            var factories = 0
            when (mode) {
                "link" -> f.owner.reject = true
                "dead" -> f.owner.alive = false
                "reject" -> f.execute = { throw RejectedExecutionException() }
                "queue-throw" -> f.execute = { f.queue.add(it); throw RejectedExecutionException() }
                "inline" -> f.execute = { it.run() }
            }
            assertEquals(mode == "binder", f.begin { factories++; f.native })
            if (mode == "binder") f.startNext("Binder:fixture").get(5, TimeUnit.SECONDS)
            if (mode == "queue-throw") f.next()
            assertEquals(0, factories)
            assertTrue(f.queue.isEmpty())
            f.terminal()
        }
    }

    @Test fun cancellationBeforeWorkerDiscardsQueuedFactory() {
        for (death in listOf(false, true)) Fixture().use { f ->
            var factories = 0
            assertTrue(f.begin { factories++; f.native })
            if (death) f.owner.die() else f.remote.cancel()
            f.terminal()
            f.next()
            assertEquals(0, factories)
            assertFalse(f.begin())
            f.terminal()
        }
    }

    @Test fun latestStartAndDeadlineAreRecheckedAcrossFactory() {
        for (now in listOf(999L, 2_001L, 21_000L)) {
            Fixture().use { f ->
                var called = false
                assertTrue(f.begin { called = true; f.native })
                f.now = now
                f.next()
                assertFalse(called)
                f.terminal()
            }
            Fixture().use { f ->
                assertTrue(f.begin { f.now = now; f.native })
                f.next()
                assertEquals(0, f.native.calls.get())
                assertEquals(1, f.native.cancels.get())
                assertEquals(1, f.native.proofs.get())
                f.terminal()
            }
        }
        Fixture().use { f ->
            assertTrue(f.begin { f.current = false; f.native })
            f.next()
            assertEquals(0, f.native.calls.get())
            assertEquals(1, f.native.cancels.get())
            f.terminal()
        }
    }

    @Test fun staleExchangeOrObservationCannotDeliverBytes() {
        for (whenLost in listOf("exchange", "retirement", "take")) {
            for (cause in listOf("epoch", "owner", "deadline", "backwards")) Fixture().use { f ->
                fun invalidate() {
                    when (cause) {
                        "epoch" -> f.current = false
                        "owner" -> f.owner.die()
                        "deadline" -> f.now = 21_000
                        "backwards" -> f.now = 999
                    }
                }
                f.native.respond = {
                    if (whenLost == "exchange") invalidate()
                    f.native.bytes
                }
                f.native.proof = {
                    if (whenLost == "retirement") invalidate()
                    true
                }
                assertTrue(f.begin())
                f.next()
                if (whenLost == "take") invalidate()
                f.denied()
                assertEquals(1, f.native.calls.get())
                assertArrayEquals(byteArrayOf(0), f.native.received)
                assertArrayEquals(byteArrayOf(0, 0), f.native.bytes)
                f.current = true
                f.now = 1_000L
                f.terminal()
            }
        }
    }

    @Test fun invalidNativeResultsAreClearedAndRefused() {
        Fixture().use { f ->
            assertTrue(f.begin { null })
            f.next()
            assertEquals(0, f.native.calls.get())
            f.terminal()
        }
        for (mode in listOf("null", "empty", "large", "failure", "jni")) Fixture().use { f ->
            f.native.bytes = if (mode == "large") ByteArray(6_145) { 2 } else byteArrayOf()
            f.native.respond = {
                when (mode) {
                    "null" -> null
                    "failure" -> error("synthetic refusal")
                    "jni" -> throw UnsatisfiedLinkError()
                    else -> f.native.bytes
                }
            }
            assertTrue(f.begin())
            f.next()
            assertArrayEquals(byteArrayOf(0), f.native.received)
            assertArrayEquals(ByteArray(f.native.bytes.size), f.native.bytes)
            assertEquals(1, f.native.cancels.get())
            assertEquals(1, f.native.proofs.get())
            f.terminal()
        }
    }

    @Test fun unknownNativeRetirementNeverReleasesSlot() {
        for (mode in listOf("factory", "unretired", "proof", "cancel", "exchange")) Fixture().use { f ->
            f.native.proof = {
                if (mode == "proof") throw UnsatisfiedLinkError()
                false
            }
            if (mode == "cancel") f.native.stop = { throw UnsatisfiedLinkError() }
            if (mode == "exchange") f.native.respond = { throw UnsatisfiedLinkError() }
            assertTrue(f.begin {
                if (mode == "factory") throw UnsatisfiedLinkError()
                if (mode == "cancel") f.current = false
                f.native
            })
            f.next()
            assertEquals(if (mode == "factory") 0 else 1, f.native.cancels.get())
            if (mode == "unretired" || mode == "proof") assertArrayEquals(byteArrayOf(0, 0), f.native.bytes)
            f.terminal(expected = 0)
            assertFalse(f.begin())
            assertTrue(f.queue.isEmpty())
        }
    }

    @Test fun ownerDeathDuringFactoryRetainsSlotUntilLateHandleRetires() {
        for (confirmed in listOf(true, false)) Fixture().use { f ->
            val entered = CountDownLatch(1)
            val exit = CountDownLatch(1)
            f.native.proof = { confirmed }
            assertTrue(f.begin {
                entered.countDown()
                check(exit.await(10, TimeUnit.SECONDS))
                f.native
            })
            val task = f.startNext()
            try {
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                f.owner.die()
                f.denied()
                assertEquals(0, f.native.cancels.get())
                assertEquals(0, f.releases.get())
            } finally {
                exit.countDown()
                task.get(5, TimeUnit.SECONDS)
            }
            assertEquals(0, f.native.calls.get())
            assertEquals(1, f.native.cancels.get())
            assertEquals(1, f.native.proofs.get())
            f.terminal(if (confirmed) 1 else 0)
        }
    }

    @Test fun cancellationBeforeExchangeWaitsForFinalRetirement() {
        for (mode in listOf("main", "binder", "unknown", "rejected")) Fixture().use { f ->
            val published = CountDownLatch(1)
            val exitWorker = CountDownLatch(1)
            val cancelling = CountDownLatch(1)
            val exitCancel = CountDownLatch(1)
            val cancelled = CountDownLatch(1)
            f.native.stop = {
                check(Looper.myLooper() != Looper.getMainLooper())
                cancelling.countDown()
                check(exitCancel.await(10, TimeUnit.SECONDS))
                cancelled.countDown()
            }
            f.native.proof = {
                cancelled.count == 0L && mode != "unknown" &&
                    Looper.myLooper() != Looper.getMainLooper() && !Thread.currentThread().name.startsWith("Binder:")
            }
            assertTrue(f.begin {
                // The next liveness check follows publication of the native handle.
                f.beforeCurrent = {
                    published.countDown()
                    check(exitWorker.await(10, TimeUnit.SECONDS))
                }
                f.native
            })
            val worker = f.startNext()
            val cancel = FutureTask<Unit> { f.owner.die() }
            val binder = mode == "binder" || mode == "rejected"
            try {
                assertTrue(published.await(5, TimeUnit.SECONDS))
                if (mode == "rejected") f.execute = { throw RejectedExecutionException() }
                if (mode == "main") {
                    assertTrue(Handler(Looper.getMainLooper()).post(cancel))
                } else {
                    Thread(cancel, if (binder) "Binder:trial" else "trial-owner").start()
                }
                assertTrue(cancelling.await(5, TimeUnit.SECONDS))
                exitWorker.countDown()
                worker.get(5, TimeUnit.SECONDS)
                assertEquals(0, f.native.calls.get())
                assertEquals(0, f.native.proofs.get())
                assertEquals(0, f.releases.get())
            } finally {
                exitWorker.countDown()
                exitCancel.countDown()
            }
            cancel.get(5, TimeUnit.SECONDS)
            if (mode == "binder") f.next()
            val confirmed = mode == "main" || mode == "binder"
            if (confirmed) assertTrue(f.released.await(5, TimeUnit.SECONDS))
            f.terminal(expected = if (confirmed) 1 else 0)
            assertEquals(1, f.native.cancels.get())
            assertEquals(if (mode == "rejected") 0 else 1, f.native.proofs.get())
            assertTrue(f.queue.isEmpty())
        }
    }

    @Test fun cancellationDuringExchangeRetainsSlotUntilWorkerExits() {
        for (death in listOf(false, true)) Fixture().use { f ->
            val entered = CountDownLatch(1)
            val exit = CountDownLatch(1)
            f.native.respond = {
                entered.countDown()
                check(exit.await(10, TimeUnit.SECONDS))
                f.native.bytes
            }
            assertTrue(f.begin())
            val task = f.startNext()
            try {
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                assertNull(f.remote.take())
                if (death) f.owner.die() else f.remote.cancel()
                f.remote.cancel()
                f.denied()
                assertEquals(1, f.native.cancels.get())
                assertEquals(0, f.releases.get())
                assertArrayEquals(byteArrayOf(1), f.native.received)
            } finally {
                exit.countDown()
                task.get(5, TimeUnit.SECONDS)
            }
            assertArrayEquals(byteArrayOf(0), f.native.received)
            assertArrayEquals(byteArrayOf(0, 0), f.native.bytes)
            assertEquals(1, f.native.cancels.get())
            assertEquals(1, f.native.proofs.get())
            f.terminal()
        }
    }

    @Test fun runningAndPreflightRequireTheSameCanonicalTarget() {
        val origin = "https://api.example.invalid"
        val path = "/.well-known/syn443/bootstrap/"
        val target = origin + path + "fixture-0_A"
        val hash = "ab09".repeat(16)
        assertTrue(TrialServiceHost.validTarget(target, hash))
        assertTrue(TrialServiceHost.validTarget(origin + ":8443" + path + "z".repeat(64), hash))
        for (invalid in listOf(
            "", target.replace("https:", "http:"), target.replace("api.", "user@api."),
            target.replace("api.", "API."), origin + ":443" + path + "fixture",
            origin + path, origin + path + "z".repeat(65), origin + path + "%61",
            origin + "/x/.." + path + "fixture", target + "/", target + "?query", target + "#",
        )) assertFalse(TrialServiceHost.validTarget(invalid, hash))
        for (invalid in listOf("", hash.drop(1), hash + "0", hash.uppercase(), "g".repeat(64)))
            assertFalse(TrialServiceHost.validTarget(target, invalid))
    }

    @Test fun runningCheckExchangesWithoutCandidateAndSharesTheOneUseSlot() {
        Fixture(resultPid = android.os.Process.myPid()).use { f ->
            val caller = Thread.currentThread()
            f.native.respond = {
                check(Thread.currentThread() !== caller && f.native.received == null)
                f.now = 20_999L
                f.native.bytes
            }
            assertTrue(f.running())
            assertFalse(f.begin())
            assertFalse(f.running())
            assertNull(f.remote.take())
            f.now = 2_000L
            f.next()
            assertEquals(1, f.native.running.get())
            assertEquals(0, f.native.calls.get())
            assertNull(f.native.received)
            assertArrayEquals(byteArrayOf(0, 0), f.native.bytes)
            assertEquals(0, f.releases.get())
            f.sameUid = false
            f.denied()
            f.remote.cancel()
            f.sameUid = true
            assertArrayEquals(byteArrayOf(7, 8), f.remote.take())
            assertEquals(1, f.native.proofs.get())
            assertEquals(0, f.native.cancels.get())
            f.terminal()
        }
        Fixture().use { f ->
            assertTrue(f.begin())
            assertFalse(f.running())
            f.next()
            assertArrayEquals(byteArrayOf(7, 8), f.remote.take())
            assertEquals(0, f.native.running.get())
            f.terminal()
        }
    }

    @Test fun runningCheckRejectsStaleWindowsOwnersAndLateAnswers() {
        Fixture(resultPid = android.os.Process.myPid() + 1).use { f ->
            assertTrue(f.running())
            f.next()
            f.denied()
            assertEquals(0, f.releases.get())
            f.terminal()
        }
        Fixture(deadline = 21_001L).use { f ->
            assertFalse(f.running())
            assertTrue(f.queue.isEmpty())
            f.terminal()
        }
        Fixture().use { f ->
            f.sameUid = false
            assertFalse(f.running())
            assertTrue(f.queue.isEmpty())
            f.terminal()
        }
        for (mode in listOf("death", "cancel", "late", "stale", "factory", "deadline", "take")) Fixture().use { f ->
            var factories = 0
            assertTrue(f.running {
                factories++
                if (mode == "factory") f.current = false
                f.native
            })
            when (mode) {
                "death" -> f.owner.die()
                "cancel" -> f.remote.cancel()
                "late" -> f.now = 2_001L
                "stale" -> f.current = false
                "deadline" -> f.native.respond = { f.now = 21_000L; f.native.bytes }
            }
            f.next()
            if (mode == "take") f.current = false
            val exchanged = mode == "deadline" || mode == "take"
            assertEquals(if (exchanged || mode == "factory") 1 else 0, factories)
            assertEquals(if (exchanged) 1 else 0, f.native.running.get())
            assertEquals(0, f.native.calls.get())
            if (exchanged) assertArrayEquals(byteArrayOf(0, 0), f.native.bytes)
            f.terminal()
        }
    }

    @Test fun runningCheckCancellationWaitsForNativeRetirement() {
        for (confirmed in listOf(true, false)) Fixture().use { f ->
            val entered = CountDownLatch(1)
            val exit = CountDownLatch(1)
            f.native.proof = { confirmed }
            f.native.respond = {
                entered.countDown()
                check(exit.await(10, TimeUnit.SECONDS))
                f.native.bytes
            }
            assertTrue(f.running())
            val task = f.startNext()
            try {
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                if (confirmed) f.owner.die() else f.remote.cancel()
                assertEquals(1, f.native.cancels.get())
                assertEquals(0, f.releases.get())
                f.denied()
                assertFalse(f.begin())
            } finally {
                exit.countDown()
                task.get(5, TimeUnit.SECONDS)
            }
            assertEquals(1, f.native.running.get())
            assertEquals(1, f.native.proofs.get())
            assertEquals(1, f.native.cancels.get())
            assertArrayEquals(byteArrayOf(0, 0), f.native.bytes)
            f.terminal(expected = if (confirmed) 1 else 0)
        }
    }

    @Test fun abandonedResultExpiresWithoutPolling() {
        Fixture(deadline = 3_000L).use { f ->
            assertTrue(f.begin())
            f.next()
            assertEquals(1, f.native.proofs.get())
            assertTrue(f.released.await(8, TimeUnit.SECONDS))
            f.terminal()
        }
    }
}
