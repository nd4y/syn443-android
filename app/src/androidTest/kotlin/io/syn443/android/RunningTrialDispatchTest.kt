package io.syn443.android

import android.os.Binder
import android.os.RemoteException
import android.os.SystemClock
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.vpn.IEngineHost
import io.syn443.android.vpn.IPlatform
import io.syn443.android.vpn.ITrialServiceCheck
import io.syn443.android.vpn.LocalTrialJournalException
import io.syn443.android.vpn.LocalTrialJournalFailure
import io.syn443.android.vpn.LocalTrialPreflight.Request
import io.syn443.android.vpn.RunningTrialDispatch
import io.syn443.android.vpn.TrialServiceHost
import org.junit.Assert.*
import org.junit.Test
import java.lang.reflect.Proxy
import java.util.UUID

class RunningTrialDispatchTest {
    private companion object {
        const val TARGET = "https://api.example.invalid/.well-known/syn443/bootstrap/fixture"

        fun request(
            owner: Any = Any(), start: Long = 1_000L, deadline: Long = start + 20_000L,
            target: String = TARGET, hash: String = "a".repeat(64),
        ) = Request(owner, 1, 2, 3, 4, "b".repeat(64), deadline + 60_000L,
            hash, "c".repeat(64), "d".repeat(64), "e".repeat(64), target, start, deadline, "fixture")
    }

    /** The local Stub allows assertions on the exact returned byte array. */
    private class Check : ITrialServiceCheck.Stub() {
        val expected = request()
        var now = expected.startedMs
        var live = true
        var attached = true
        var starts = 0
        var takes = 0
        var cancels = 0
        var confirmations = 0
        val pauses = mutableListOf<Long>()
        var start: () -> ITrialServiceCheck? = { this }
        var receive: (Int) -> ByteArray? = { byteArrayOf(1) }
        var afterCancel: () -> Unit = {}
        var onPause: (Long) -> Unit = {}
        var confirm: (Int) -> Boolean = { true }
        private var reply: ByteArray? = null
        private val dispatch = RunningTrialDispatch.isolatedForTest(expected,
            begin = { starts++; start() }, current = { live }, confirmed = { confirm(++confirmations) },
            elapsed = { now }, pause = { pauses.add(it); onPause(it) })

        override fun take(): ByteArray? = receive(++takes).also { reply = it }

        override fun cancel() {
            cancels++
            afterCancel()
        }

        fun exchange(value: Request = expected) = dispatch.exchange(value) { attached }

        fun calls(expectedTakes: Int, expectedStarts: Int = 1, expectedCancels: Int = expectedStarts) {
            assertEquals(expectedStarts, starts)
            assertEquals(expectedTakes, takes)
            assertEquals(expectedCancels, cancels)
            assertTrue(pauses.all { it in 1L..100L })
        }

        fun reject(takes: Int = 1, starts: Int = 1, cancels: Int = starts) {
            assertNull(exchange())
            assertNull(exchange())
            calls(takes, starts, cancels)
            reply?.let { assertTrue(it.all { b -> b == 0.toByte() }) }
        }
    }

    @Test fun runningCheckReturnsOnlyTheExactRequestOnce() {
        val other = Check()
        assertNull(other.exchange(request(owner = other.expected.owner)))
        other.reject(0, 0)
        val check = Check()
        val body = ByteArray(check.expected.maxBody) { 7 }
        check.receive = { if (it == 1) null else body }
        check.onPause = { check.now += it }
        check.confirm = { if (it == 1) check.starts == 0 else check.cancels == 1 }
        val returned = checkNotNull(check.exchange())
        try {
            assertSame(body, returned)
            assertTrue(returned.all { it == 7.toByte() })
            assertNull(check.exchange())
            check.calls(2)
            assertEquals(2, check.confirmations)
            assertEquals(listOf(100L), check.pauses)
        } finally {
            returned.fill(0)
        }
    }

    @Test fun runningCheckRechecksOwnerBeforeStartAndAfterCancellation() {
        Check().apply { attached = false }.reject(0, 0)
        Check().apply { live = false }.reject(0, 0)
        Check().apply { confirm = { false } }.reject(0, 0)
        Check().apply { confirm = { live = false; true } }.reject(0, 0)
        Check().apply { confirm = { attached = false; true } }.reject(0, 0)
        Check().apply { confirm = { now = expected.deadlineMs; true } }.reject(0, 0)
        Check().apply { start = { live = false; this } }.reject(0)
        Check().apply { afterCancel = { attached = false } }.reject()
        Check().apply { afterCancel = { live = false } }.reject()
        Check().apply { confirm = { it == 1 } }.reject()
        Check().apply { confirm = { if (it == 2) live = false; true } }.reject()
        Check().apply { confirm = { if (it == 2) now = expected.deadlineMs; true } }.reject()
    }

    @Test fun runningCheckWipesRepliesOnOwnerLossOrTransportFailure() {
        Check().apply { start = { null } }.reject(0, 1, 0)
        Check().apply { start = { throw RemoteException() } }.reject(0, 1, 0)
        Check().apply { receive = { throw RemoteException() } }.reject()
        Check().apply { receive = { byteArrayOf() } }.reject()
        Check().apply { receive = { ByteArray(expected.maxBody + 1) { 7 } } }.reject()
        Check().apply { receive = { live = false; byteArrayOf(3) } }.reject()
        Check().apply { receive = { attached = false; byteArrayOf(3) } }.reject()
        Check().apply { afterCancel = { throw RemoteException() } }.reject()
        Check().apply { confirm = { if (it == 2) throw IllegalStateException(); true } }.reject()
        Check().apply { receive = { null }; onPause = { live = false } }.reject()
    }

    @Test fun runningCheckBoundsPollingAndMonotonicTime() {
        Check().apply { now-- }.reject(0, 0)
        Check().apply { now = expected.deadlineMs }.reject(0, 0)
        Check().apply { receive = { now--; byteArrayOf(3) } }.reject()
        Check().apply { receive = { now = expected.deadlineMs; byteArrayOf(3) } }.reject()
        val short = Check().apply {
            now = expected.deadlineMs - 1
            receive = { null }
            onPause = { now += it }
        }
        short.reject()
        assertEquals(listOf(1L), short.pauses)
        val pending = Check().apply { receive = { null } }
        pending.reject(240)
        assertEquals(239, pending.pauses.size)
        val last = Check().apply { receive = { if (it == 240) byteArrayOf(1) else null } }
        checkNotNull(last.exchange()).fill(0)
        last.calls(240)
        assertEquals(239, last.pauses.size)
    }

    @Test fun runningCheckPreservesInterruptionAndWorkerBoundary() {
        val check = Check()
        fun rejectThread() {
            val failure = assertThrows(LocalTrialJournalException::class.java) { check.exchange() }
            assertEquals(LocalTrialJournalFailure.WRONG_THREAD, failure.reason)
        }
        InstrumentationRegistry.getInstrumentation().runOnMainSync { rejectThread() }
        val thread = Thread.currentThread()
        val original = thread.name
        try {
            thread.name = "Binder:running-trial-test"
            rejectThread()
        } finally {
            thread.name = original
        }
        check.calls(0, 0)
        try {
            Check().apply {
                receive = { null }
                onPause = { throw InterruptedException() }
                afterCancel = { throw RemoteException() }
            }.reject()
            assertTrue(thread.isInterrupted)
        } finally {
            Thread.interrupted()
        }
        try {
            Check().apply { receive = { thread.interrupt(); byteArrayOf(7) } }.reject()
            assertTrue(thread.isInterrupted)
        } finally {
            Thread.interrupted()
        }
    }

    /** No transport is bound. Any attempt to submit candidate bytes, start an
     * engine or call a method other than the running check fails the test. */
    private class Engine {
        val session = UUID.randomUUID().toString()
        var owner = Binder()
        var host = Binder()
        val check = Check()
        var starts = 0
        var sent = emptyList<Any?>()
        private val platform = Proxy.newProxyInstance(IPlatform::class.java.classLoader,
            arrayOf(IPlatform::class.java)) { _, method, _ ->
            if (method.name != "asBinder") throw AssertionError("unexpected platform call")
            owner
        } as IPlatform
        private val runtime = Proxy.newProxyInstance(IEngineHost::class.java.classLoader,
            arrayOf(IEngineHost::class.java)) { _, method, args ->
            when (method.name) {
                "asBinder" -> host
                "beginRunningTrialCheck" -> {
                    starts++
                    sent = checkNotNull(args).toList()
                    check
                }
                else -> throw AssertionError("unexpected engine call")
            }
        } as IEngineHost

        fun dispatch(expected: Request, latest: Long, confirmed: () -> Boolean = { true }) =
            RunningTrialDispatch.fromEngine(runtime, session, platform, expected, latest, { true }, confirmed)
    }

    @Test fun runningEngineUsesOnlyOriginalPlatformAndRequest() {
        val engine = Engine()
        val body = byteArrayOf(9)
        engine.check.receive = { body }
        assertTrue(TrialServiceHost.validTarget(TARGET, "a".repeat(64)))
        val now = SystemClock.elapsedRealtime()
        val expected = request(start = now)
        val latest = now + 1_000L
        val dispatch = engine.dispatch(expected, latest)
        val result = checkNotNull(dispatch.exchange(expected) { true })
        try {
            assertSame(body, result)
            assertNull(dispatch.exchange(expected) { true })
            assertEquals(1, engine.starts)
            assertEquals(6, engine.sent.size)
            assertTrue(engine.sent[0] == engine.session && engine.sent[1] === engine.owner &&
                engine.sent[2] == expected.url && engine.sent[3] == expected.candidateHash &&
                engine.sent[4] == expected.deadlineMs && engine.sent[5] == latest)
            engine.check.calls(1, 0, 1)
        } finally {
            result.fill(0)
        }

        val late = byteArrayOf(5)
        engine.check.receive = { engine.host = Binder(); late }
        val fresh = request(start = SystemClock.elapsedRealtime())
        val next = engine.dispatch(fresh, fresh.startedMs + 1_000L)
        assertNull(next.exchange(fresh) { true })
        assertEquals(2, engine.starts)
        engine.check.calls(2, 0, 2)
        assertEquals(0, late[0].toInt())
    }

    @Test fun runningEngineRejectsInvalidTargetOrHandoffBeforeBinder() {
        val engine = Engine()
        val now = SystemClock.elapsedRealtime()
        fun deny(expected: Request, latest: Long = now + 1_000L) {
            assertNull(engine.dispatch(expected, latest).exchange(expected) { true })
            assertEquals(0, engine.starts)
        }
        deny(request(start = now, target = TARGET + "?other=1"))
        deny(request(start = now, hash = "A".repeat(64)))
        deny(request(start = now), now - 1L)
        deny(request(start = now), now + 10_000L)
        deny(request(start = now, deadline = now + 1_000L), now + 1_000L)
        deny(request(start = now, deadline = now + 40_000L))
        val fresh = request(start = SystemClock.elapsedRealtime())
        var confirmed = false
        val changed = engine.dispatch(fresh, fresh.startedMs + 1_000L) {
            confirmed = true
            engine.owner = Binder()
            true
        }
        assertNull(changed.exchange(fresh) { true })
        assertTrue(confirmed)
        assertEquals(0, engine.starts)
        engine.check.calls(0, 0)
    }
}
