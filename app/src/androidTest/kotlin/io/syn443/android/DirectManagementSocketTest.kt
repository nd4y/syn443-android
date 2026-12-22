package io.syn443.android

import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.vpn.AdaptiveStartAdmission
import io.syn443.android.vpn.DirectManagementSocket
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.SocketAddress
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.junit.Assert.*
import org.junit.Test

/** No platform socket connect, DNS lookup, peer or device configuration. */
class DirectManagementSocketTest {
    private val plan = OverlayHandoffTest.Fixture(false).plan
    private val path = listOf("open", "protect", "bind", "connect", "handoff")

    private class SyntheticSocket(private val effect: (String) -> Unit) : Socket(Proxy.NO_PROXY) {
        var peer: InetAddress? = null
        var peerPort = 0
        var timeoutMs = 0
        val closed = CountDownLatch(1)
        var closingThread: Thread? = null

        override fun connect(endpoint: SocketAddress, timeout: Int) {
            val address = endpoint as InetSocketAddress
            assertFalse(address.isUnresolved)
            assertArrayEquals(byteArrayOf(8, 8, 4, 4), address.address.address)
            assertEquals(443, address.port)
            assertTrue(timeout in 1..1_000)
            peer = address.address
            peerPort = address.port
            timeoutMs = timeout
            effect("connect")
        }

        override fun isConnected() = peer != null
        override fun getInetAddress(): InetAddress? = peer
        override fun getPort() = peerPort
        override fun getInputStream(): java.io.InputStream = throw AssertionError("unexpected read")
        override fun getOutputStream(): java.io.OutputStream = throw AssertionError("unexpected write")
        override fun shutdownInput() { throw AssertionError("unexpected shutdown") }
        override fun shutdownOutput() { throw AssertionError("unexpected shutdown") }
        override fun close() {
            closingThread = Thread.currentThread()
            super.close()
            effect("close")
            closed.countDown()
        }
    }

    private inner class Trial {
        var signed = plan
        var handle = 73L
        var now = 1_200L
        var deadline = 5_000L
        var grant: AdaptiveStartAdmission.Result? = AdaptiveStartAdmission.Result(true, 1_000, 2_000)
        var live = true
        var protectAllowed = true
        var accepted = true
        val effects = CopyOnWriteArrayList<String>()
        var during: (String) -> Unit = {}
        private fun event(step: String) {
            effects.add(step)
            during(step)
        }
        val socket by lazy { SyntheticSocket(::event) }
        val dial = DirectManagementSocket(73L, {
            assertSame(socket, it)
            event("protect")
            protectAllowed
        }, {
            assertSame(socket, it)
            event("bind")
        }, { now }, { event("open"); socket })
        var owner: () -> Boolean = { live }
        fun run() = dial.connect(signed, handle, grant, deadline, owner) {
            assertSame(socket, it)
            assertTrue(it.isConnected)
            assertFalse(it.isClosed)
            event("handoff")
            assertFalse(it.isClosed)
            accepted
        }
    }

    @Test fun onlySignedLiteralUsesProtectedBoundSocketOnce() {
        for (limit in listOf(1_480L, 5_000L)) {
            with(Trial()) {
                deadline = limit
                during = { if (it == "bind") now += 50 }
                assertTrue(run())
                assertEquals((minOf(2_000L, limit) - 1_250L).toInt(), socket.timeoutMs)
                assertTrue(socket.isClosed)
                assertFalse(run())
                dial.cancel()
                assertEquals(path + "close", effects)
                assertEquals("DirectManagementSocket([redacted])", dial.toString())
            }
        }
    }

    @Test fun absentGrantForeignNetworkAndUnsafeThreadsHaveNoEffects() {
        for (kind in listOf("target", "missing", "denied", "future", "negative", "long", "late",
            "empty", "deadline", "unbounded", "foreign", "invalid", "cancel", "stale")) {
            with(Trial()) {
                when (kind) {
                    "target" -> signed = OverlayHandoffTest.Fixture().plan
                    "missing" -> grant = null
                    "denied" -> grant = grant!!.copy(allowed = false)
                    "future" -> grant = grant!!.copy(observedAtMs = now + 1)
                    "negative" -> grant = grant!!.copy(observedAtMs = -1)
                    "long" -> grant = grant!!.copy(latestStartMs = 2_001)
                    "late" -> now = 2_001
                    "empty" -> now = 2_000
                    "deadline" -> deadline = now
                    "unbounded" -> deadline = now + 30_001
                    "foreign" -> handle++
                    "invalid" -> handle = 0
                    "cancel" -> dial.cancel()
                    "stale" -> live = false
                }
                assertFalse(kind, run())
                assertTrue(kind, effects.isEmpty())
            }
        }
        val main = Trial()
        var result = true
        InstrumentationRegistry.getInstrumentation().runOnMainSync { result = main.run() }
        assertFalse(result)
        assertTrue(main.effects.isEmpty())
        val binder = Trial()
        val executor = Executors.newSingleThreadExecutor { task -> Thread(task, "Binder:synthetic") }
        try {
            assertFalse(executor.submit<Boolean> { binder.run() }.get(5, TimeUnit.SECONDS))
            assertTrue(binder.effects.isEmpty())
        } finally {
            executor.shutdownNow()
        }
    }

    @Test fun delayedOrRewoundClockNeverReachesTheNextEffect() {
        for (time in listOf(1_199L, 2_001L)) {
            for ((index, stage) in path.withIndex()) {
                with(Trial()) {
                    during = { if (it == stage) now = time }
                    assertFalse(stage, run())
                    assertEquals(stage, path.take(index + 1) + "close", effects)
                }
            }
        }
        // Reading controller state itself may take the last millisecond.
        for (previous in listOf("bind", "connect")) {
            with(Trial()) {
                owner = { if (effects.lastOrNull() == previous) now = deadline; true }
                assertFalse(run())
                assertEquals(path.take(path.indexOf(previous) + 1) + "close", effects)
            }
        }
    }

    @Test fun cancellationAndRevocationFenceEveryEffect() {
        for (cancel in listOf(true, false)) {
            for ((index, stage) in path.withIndex()) {
                with(Trial()) {
                    during = {
                        if (it == stage) {
                            if (cancel) dial.cancel() else live = false
                        }
                    }
                    assertFalse(stage, run())
                    assertTrue(socket.closed.await(5, TimeUnit.SECONDS))
                    live = true
                    assertFalse(run())
                    assertEquals(stage, path.take(index + 1) + "close", effects)
                }
            }
        }
    }

    @Test fun substitutedPeerOrFailedOperationClosesWithoutRetry() {
        for (kind in listOf("protect", "bind", "connect", "preconnected", "other", "port", "missing", "rejected", "binder")) {
            with(Trial()) {
                protectAllowed = kind != "protect"
                accepted = kind != "rejected"
                val other = InetAddress.getByAddress(byteArrayOf(1, 1, 1, 1))
                during = {
                    if (it == "bind" && kind == "preconnected") socket.peer = other
                    if (it == "connect") when (kind) {
                        "other" -> socket.peer = other
                        "port" -> socket.peerPort = 444
                        "missing" -> socket.peer = null
                    }
                    if (it == "bind" && kind == "bind" || it == "connect" && kind == "connect" ||
                        it == "handoff" && kind == "binder") throw IOException()
                }
                assertFalse(kind, run())
                assertFalse(run())
                val count = when (kind) {
                    "protect" -> 2
                    "bind", "preconnected" -> 3
                    "rejected", "binder" -> 5
                    else -> 4
                }
                assertEquals(kind, path.take(count) + "close", effects)
            }
        }
    }

    @Test fun cancellationClosesBlockedConnectOffCallerThread() {
        val trial = Trial()
        val entered = CountDownLatch(1)
        val worker = Executors.newSingleThreadExecutor()
        trial.during = {
            if (it == "connect") {
                entered.countDown()
                assertTrue(trial.socket.closed.await(5, TimeUnit.SECONDS))
                throw IOException()
            }
        }
        try {
            val result = worker.submit<Boolean> { trial.run() }
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            trial.dial.cancel()
            trial.dial.cancel()
            assertFalse(result.get(6, TimeUnit.SECONDS))
            assertNotSame(Thread.currentThread(), trial.socket.closingThread)
            assertEquals(path.take(4) + "close", trial.effects)
        } finally {
            trial.dial.cancel()
            worker.shutdownNow()
        }
    }
}
