package io.syn443.android

import android.content.Intent
import android.os.Binder
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import io.syn443.android.vpn.EngineHostService
import io.syn443.android.vpn.IEngineHost
import io.syn443.android.vpn.IRestrictedManagementCheck
import io.syn443.android.vpn.RestrictedManagementHost
import io.syn443.android.vpn.RestrictedManagementNative
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.*
import org.junit.Test

/** Private Binder ownership and scheduling only. No SDK, TUN or provider. */
class RestrictedManagementHostTest {
    private val namespace = "managed-netbird/" + "A".repeat(43)
    private val scope = "a".repeat(64)

    private class Owner : IBinder by Binder() {
        @Volatile var alive = true
        @Volatile var listener: IBinder.DeathRecipient? = null
        override fun isBinderAlive() = alive
        override fun linkToDeath(recipient: IBinder.DeathRecipient, flags: Int) {
            check(alive && listener == null)
            listener = recipient
        }
        override fun unlinkToDeath(recipient: IBinder.DeathRecipient, flags: Int): Boolean {
            if (listener !== recipient) return false
            listener = null
            return true
        }
        fun die() { alive = false; listener?.binderDied() }
    }

    private class Native : RestrictedManagementNative {
        val probes = AtomicInteger()
        val consumes = AtomicInteger()
        val cancels = AtomicInteger()
        var observe: () -> Boolean = { true }
        var verify: () -> Boolean = { true }
        override fun probe(): Boolean { probes.incrementAndGet(); return observe() }
        override fun consume(): Boolean { consumes.incrementAndGet(); return verify() }
        override fun cancel() { cancels.incrementAndGet() }
    }

    private class Fixture(deadline: Long = 31_000) : AutoCloseable {
        @Volatile var now = 1_000L
        @Volatile var current = true
        @Volatile var sameUid = true
        var reject = false
        val owner = Owner()
        val native = Native()
        val released = CountDownLatch(1)
        val retirements = AtomicInteger()
        val queue = ConcurrentLinkedQueue<Runnable>()
        private val worker = Executor {
            if (reject) throw RejectedExecutionException()
            queue.add(it)
        }
        val host = RestrictedManagementHost(owner, deadline, 2_000, worker, { current },
            { retirements.incrementAndGet(); released.countDown() }, { now }, { sameUid })
        val check: IRestrictedManagementCheck = IRestrictedManagementCheck.Stub.asInterface(host.asBinder())
        fun begin(factory: () -> RestrictedManagementNative? = { native }) = host.begin(factory)
        fun next() = requireNotNull(queue.poll()).run()
        fun observed() { assertTrue(begin()); next() }
        fun passed() { observed(); assertEquals(0, check.take()); next() }
        override fun close() {
            host.close()
            while (queue.isNotEmpty()) next()
        }
    }

    @Test fun actualPrivateHostRejectsRequestsWithoutReadySession() {
        val service = EngineHostService()
        val host = IEngineHost.Stub.asInterface(service.onBind(Intent()))
        val now = SystemClock.elapsedRealtime()
        assertNull(host.beginRestrictedManagement("synthetic-session", Binder(), "Mesh", namespace,
            "Entry", 1L, scope, now + 5_000L, now + 1_000L))
    }

    @Test fun directHostRejectsAndClosesDescriptorsBeforeAnyWorker() {
        val host = IEngineHost.Stub.asInterface(EngineHostService().onBind(Intent()))
        for (case in listOf("inactive", "invalid", "expired", "missing", "closed")) {
            val (input, output) = ParcelFileDescriptor.createPipe()
            output.use {
                val incoming = input.fileDescriptor
                if (case == "closed") input.close()
                val now = SystemClock.elapsedRealtime()
                assertNull(host.beginDirectReturn("synthetic-session", if (case == "missing") null else Binder(),
                    "Mesh", namespace, "https://mesh.example", if (case == "invalid") "localhost" else "8.8.8.8",
                    1L, scope, if (case == "expired") now else now + 5_000L, now + 1_000L, input))
                assertFalse(incoming.valid())
                assertTrue(output.fileDescriptor.valid())
            }
        }
    }

    @Test fun directHostRequiresCanonicalGrantAndCurrentIdentity() {
        fun valid(tag: String = "Mesh", ns: String = namespace, origin: String = "https://mesh.example",
                  ip: String = "8.8.8.8", epoch: Long = 1L, hash: String = scope) =
            RestrictedManagementHost.validDirectRequest(tag, ns, origin, ip, epoch, hash)
        assertTrue(valid())
        assertFalse(valid(tag = "direct"))
        assertFalse(valid(ns = namespace + "="))
        assertFalse(valid(epoch = 0))
        assertFalse(valid(hash = scope.uppercase()))
        for (origin in listOf("https://mesh.example:443", "https://MESH.example", "https://mesh.example/",
            "https://user@mesh.example", "https://mesh.example#fragment", "https://8.8.8.8", "http://mesh.example",
            "https://mesh.localhost", "https://[", "x".repeat(2049))) assertFalse(valid(origin = origin))
        for (ip in listOf("localhost", "8.8.08.8", "8.8.8.8:443", "::1", "0.0.0.0")) assertFalse(valid(ip = ip))
    }

    @Test fun borrowedDescriptorSurvivesCancellationUntilWorkerRetires() {
        val (input, output) = ParcelFileDescriptor.createPipe()
        input.use {
            output.use {
                val retained = ParcelFileDescriptor.dup(input.fileDescriptor)
                val fd = retained.fileDescriptor
                val queue = ConcurrentLinkedQueue<Runnable>()
                val owner = Owner()
                val host = RestrictedManagementHost(owner, 5_000, 2_000, Executor { queue.add(it) },
                    { true }, { retained.close() }, { 1_000 })
                val native = Native()
                var during = false
                native.observe = {
                    owner.die()
                    during = fd.valid() && native.cancels.get() == 1
                    true
                }
                host.use {
                    assertTrue(host.begin { native })
                    input.close()
                    requireNotNull(queue.poll()).run()
                    assertTrue(during)
                    assertFalse(fd.valid())
                    assertEquals(-1, host.take())
                    assertEquals(0, native.consumes.get())
                    assertTrue(queue.isEmpty())
                }
            }
        }
    }

    @Test fun validatesCanonicalTargetAndBoundedStartWindow() {
        fun valid(tag: String = "Mesh", ns: String = namespace, detour: String = "Entry", epoch: Long = 1L,
                  hash: String = scope) = RestrictedManagementHost.validRequest(tag, ns, detour, epoch, hash)
        assertTrue(valid())
        assertTrue(valid(tag = "M".repeat(64), epoch = 9_007_199_254_740_991L))
        for (bad in listOf("", "direct", "syn443_private", "A/B", "M".repeat(65))) {
            assertFalse(valid(tag = bad))
            assertFalse(valid(detour = bad))
        }
        assertFalse(valid(detour = "Mesh"))
        assertFalse(valid(ns = namespace.dropLast(1) + "B"))
        assertFalse(valid(ns = namespace + "="))
        assertFalse(valid(ns = namespace.replace("managed", "foreign")))
        assertFalse(valid(epoch = 0L))
        assertFalse(valid(epoch = Long.MAX_VALUE))
        assertFalse(valid(hash = scope.uppercase()))
        assertFalse(valid(hash = scope.dropLast(1)))
        assertTrue(RestrictedManagementHost.validWindow(1000, 31_000, 2000))
        assertTrue(RestrictedManagementHost.validWindow(1000, 1001, 1000))
        for ((deadline, latest) in listOf(1000L to 1000L, 31001L to 1000L, 2000L to 999L,
            3000L to 2001L, Long.MAX_VALUE to 1001L)) {
            assertFalse(RestrictedManagementHost.validWindow(1000, deadline, latest))
        }
        assertFalse(RestrictedManagementHost.validWindow(-1, 1000, 0))
    }

    @Test fun probeAndConsumeRunOffBinderAndOnlyOneTakeSucceeds() {
        Fixture().use { f ->
            var created = false
            assertTrue(f.begin { created = true; f.native })
            assertFalse(f.begin())
            assertEquals(0, f.check.take())
            assertFalse(created)
            f.now = 2000
            f.next()
            assertTrue(created)
            assertEquals(1, f.native.probes.get())
            f.now = 3000
            repeat(3) { assertEquals(0, f.check.take()) }
            assertEquals(0, f.native.consumes.get())
            assertEquals(1, f.queue.size)
            f.next()
            assertEquals(1, f.check.take())
            assertEquals(-1, f.check.take())
            f.check.cancel()
            assertEquals(1, f.native.consumes.get())
            assertEquals(1, f.native.cancels.get())
            assertEquals(1, f.retirements.get())
            assertNull(f.owner.listener)
        }
    }

    @Test fun foreignUidCannotStartReadOrCancel() {
        Fixture().use { f ->
            f.sameUid = false
            assertFalse(f.begin())
            assertTrue(f.queue.isEmpty())
        }
        Fixture().use { f ->
            f.observed()
            f.sameUid = false
            assertEquals(-1, f.check.take())
            f.check.cancel()
            assertEquals(0, f.native.cancels.get())
            assertTrue(f.queue.isEmpty())
            f.sameUid = true
            assertEquals(0, f.check.take())
            f.next()
            assertEquals(1, f.check.take())
        }
    }

    @Test fun queuedOrLateNativeCreationCannotOpenAProbe() {
        for (now in listOf(999L, 2001L, 31_000L)) Fixture().use { f ->
            var created = false
            assertTrue(f.begin { created = true; f.native })
            f.now = now
            f.next()
            assertFalse(created)
            assertEquals(-1, f.check.take())
        }
        for (died in listOf(false, true)) Fixture().use { f ->
            assertTrue(f.begin {
                if (died) f.owner.die() else f.now = 2001
                f.native
            })
            f.next()
            assertEquals(0, f.native.probes.get())
            assertEquals(1, f.native.cancels.get())
            assertEquals(1, f.retirements.get())
        }
    }

    @Test fun ownerLossAndLeaseChangesRevokeObservedOrPendingResult() {
        for (stage in 0..3) for (cause in 0..2) Fixture().use { f ->
            assertTrue(f.begin())
            if (stage >= 1) f.next()
            if (stage >= 2) assertEquals(0, f.check.take())
            if (stage >= 3) f.next()
            when (cause) {
                0 -> f.owner.die()
                1 -> f.current = false
                else -> f.now = 31_000L
            }
            assertEquals(-1, f.check.take())
            if (f.queue.isNotEmpty()) f.next()
            f.current = true
            assertEquals(-1, f.check.take())
            assertEquals(if (stage == 3) 1 else 0, f.native.consumes.get())
            assertEquals(1, f.retirements.get())
        }
    }

    @Test fun expiryRetiresAbandonedCheckWithoutPolling() {
        Fixture(deadline = 1_500L).use { f ->
            f.observed()
            assertTrue(f.released.await(5, TimeUnit.SECONDS))
            assertEquals(1, f.native.cancels.get())
            assertEquals(0, f.native.consumes.get())
            assertNull(f.owner.listener)
            assertEquals(-1, f.check.take())
        }
    }

    @Test fun factoryProbeAndConsumeFailuresAreTerminal() {
        for (failure in listOf("missing", "link", "probe", "consume", "queue", "second_queue")) Fixture().use { f ->
            f.reject = failure == "queue"
            f.native.observe = { failure != "probe" }
            f.native.verify = { failure != "consume" }
            val admitted = f.begin {
                when (failure) {
                    "missing" -> null
                    "link" -> throw UnsatisfiedLinkError()
                    else -> f.native
                }
            }
            assertEquals(failure != "queue", admitted)
            if (admitted) f.next()
            if (failure == "second_queue") f.reject = true
            if (failure == "consume") { assertEquals(0, f.check.take()); f.next() }
            assertEquals(-1, f.check.take())
            assertEquals(1, f.retirements.get())
            assertNull(f.owner.listener)
        }
    }

    @Test fun cancellationRetainsSlotUntilBlockedWorkExits() {
        for (duringProbe in listOf(true, false)) Fixture().use { f ->
            val entered = CountDownLatch(1)
            val allowExit = CountDownLatch(1)
            val wait = { entered.countDown(); allowExit.await(5, TimeUnit.SECONDS) }
            if (duringProbe) {
                f.native.observe = wait
                assertTrue(f.begin())
            } else {
                f.observed()
                f.native.verify = wait
                assertEquals(0, f.check.take())
            }
            val thread = Thread { f.next() }.apply { start() }
            try {
                assertTrue(entered.await(3, TimeUnit.SECONDS))
                f.check.cancel()
                assertEquals(-1, f.check.take())
                assertEquals(1, f.native.cancels.get())
                assertEquals(0, f.retirements.get())
            } finally {
                allowExit.countDown()
                thread.join(3000)
            }
            assertFalse(thread.isAlive)
            assertEquals(1, f.retirements.get())
            assertEquals(-1, f.check.take())
        }
    }

    @Test fun competingTakesCanOnlyDeliverOneSuccess() {
        Fixture().use { f ->
            f.passed()
            val gate = CountDownLatch(1)
            val results = ConcurrentLinkedQueue<Int>()
            val threads = List(4) { Thread { gate.await(); results.add(f.check.take()) }.apply { start() } }
            gate.countDown()
            threads.forEach { it.join(3000); assertFalse(it.isAlive) }
            assertEquals(listOf(-1, -1, -1, 1), results.sorted())
            assertEquals(1, f.native.consumes.get())
            assertEquals(1, f.retirements.get())
        }
    }
}
