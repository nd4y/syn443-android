package io.syn443.android

import android.content.Intent
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.system.Os
import io.syn443.android.vpn.*
import io.syn443.decision.NetworkMode
import java.io.Closeable
import java.io.FileDescriptor
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketAddress
import java.util.ArrayDeque
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

/** Only a loopback TCP listener is used. The fake host sees a real Android
 * descriptor, but it never starts the SDK or opens a second connection. */
class DirectReturnAdmissionTest {
    private class Trial(restricted: Boolean, allowReturn: Boolean) : Closeable {
        val f = OverlayHandoffTest.Fixture(restricted = restricted, allowReturn = allowReturn)
        private val listener = lazy { ServerSocket(0, 1, InetAddress.getLoopbackAddress()) }
        private val workers = ArrayDeque<Runnable>()
        private val replies = ArrayDeque<() -> Unit>()
        val grant = AdaptiveStartAdmission.Result(true, f.clock, f.clock + 1_000L)
        lateinit var charge: (AdaptiveStartAdmission.Result) -> Unit
        var charges = 0
        var socket: Socket? = null
        var received: FileDescriptor? = null
        var viaVless = true
        var epoch = 5L
        var nativeScope = "c".repeat(64)
        var permit: OverlayHandoff.Permit? = null
        var polls = 0
        var cancelled = 0
        var answer = 1
        var refuse = false
        var onBegin: () -> Unit = {}
        var onTake: () -> Unit = {}
        var onBind: () -> Unit = {}
        val calls = mutableListOf<String>()

        private val budget = object : AdaptiveStartAdmission {
            override fun request(nowMs: Long, routine: Boolean, callback: (AdaptiveStartAdmission.Result) -> Unit): Boolean {
                check(routine)
                charges++
                charge = callback
                return true
            }
            override fun canStart(nowMs: Long, routine: Boolean) = routine
            override fun currentTimeMs() = f.clock
            override fun invalidated() = false
            override fun routineCadence(groupCount: Int) = 5_000L
        }

        val scheduler = RestrictedManagementScheduler(budget, java.util.concurrent.Executor { workers.add(it) },
            { delay, task -> delay == 30_000L || replies.add(task) }, { f.clock }, { false })

        private val remote = object : IRestrictedManagementCheck.Stub() {
            override fun take(): Int {
                polls++
                onTake()
                return answer
            }
            override fun cancel() { cancelled++ }
        }
        private val stub = IEngineHost.Stub.asInterface(EngineHostService().onBind(Intent()))
        private val host = object : IEngineHost by stub {
            override fun beginRestrictedManagement(token: String, owner: IBinder, tag: String, namespace: String,
                                                    detour: String, nativeEpoch: Long, scope: String, deadline: Long,
                                                    latestStartMs: Long): IRestrictedManagementCheck? =
                throw AssertionError("unexpected VLESS check")

            override fun beginDirectReturn(token: String, owner: IBinder, tag: String, namespace: String,
                                           origin: String, address: String, nativeEpoch: Long, scope: String,
                                           deadline: Long, latestStartMs: Long,
                                           connected: ParcelFileDescriptor): IRestrictedManagementCheck? {
                assertEquals(f.route.engine, token)
                assertTrue(owner.isBinderAlive)
                assertEquals("Mesh", tag)
                assertEquals(f.material.namespace, namespace)
                assertEquals(f.origin, origin)
                assertEquals("8.8.4.4", address)
                assertEquals(epoch, nativeEpoch)
                assertEquals(nativeScope, scope)
                assertEquals(f.clock + 30_000L, deadline)
                assertEquals(grant.latestStartMs, latestStartMs)
                assertNull(received)
                val fd = connected.fileDescriptor
                received = fd
                val peer = Os.getpeername(fd) as InetSocketAddress
                assertEquals(listener.value.localPort, peer.port)
                calls.add("binder")
                onBegin()
                assertTrue(fd.valid())
                return if (refuse) null else remote
            }
        }

        private fun open(): Socket = object : Socket(Proxy.NO_PROXY) {
            private var signedPeer: InetSocketAddress? = null
            override fun connect(endpoint: SocketAddress, timeout: Int) {
                val target = endpoint as InetSocketAddress
                assertArrayEquals(byteArrayOf(8, 8, 4, 4), target.address.address)
                assertEquals(443, target.port)
                assertTrue(timeout in 1..1_000)
                calls.add("connect")
                super.connect(listener.value.localSocketAddress, timeout)
                signedPeer = target
            }
            override fun getInetAddress(): InetAddress? = signedPeer?.address ?: super.getInetAddress()
            override fun getPort() = signedPeer?.port ?: super.getPort()
        }.also { check(socket == null); socket = it }

        fun dial(handle: Long = f.scope.handle) = DirectManagementSocket(handle, {
            // The underlying fd must already exist before VpnService.protect.
            checkNotNull(ParcelFileDescriptor.fromSocket(it)).use { descriptor ->
                assertTrue(descriptor.fileDescriptor.valid())
            }
            calls.add("protect")
            true
        }, {
            calls.add("bind")
            onBind()
        }, { f.clock }, ::open)

        fun schedule(direct: DirectManagementSocket? = dial(), handoff: OverlayHandoff = f.owner) =
            scheduler.schedule(f.policy, f.material, f.detector, handoff, {
                f.live?.let { RestrictedManagementAdmission.Owner(host, it, epoch, nativeScope, viaVless) }
            }, direct) { check(permit == null); permit = it }

        fun fresh() = OverlayHandoff({ f.clock }, { f.live }, OverlayHandoff.Owner(
            f.lease, f.dispatch, f.receipt, f.supervisor, f.host, checkNotNull(f.ticket), { f.ticket }))

        fun step() = workers.removeFirst().run()
        fun observe() = replies.removeFirst().invoke()
        fun drain() {
            repeat(12) {
                if (workers.isNotEmpty()) step() else if (replies.isNotEmpty()) observe() else return
            }
            fail("probe did not finish")
        }
        override fun close() {
            scheduler.cancel()
            socket?.close()
            if (listener.isInitialized()) listener.value.close()
        }
    }

    private fun trial(restricted: Boolean = false, allowReturn: Boolean = true, block: Trial.() -> Unit) {
        Trial(restricted, allowReturn).use { it.block() }
    }

    @Test fun pairedReturnUsesOneBoundDescriptorAndConfirmedExit() = trial {
        assertTrue(schedule())
        assertFalse(schedule())
        charge(grant)
        charge(grant)
        assertNull(socket)
        step()
        assertEquals(listOf("protect", "bind", "connect", "binder"), calls)
        assertTrue(checkNotNull(socket).isClosed)
        assertFalse(checkNotNull(received).valid())
        answer = 0
        observe()
        step()
        assertNull(permit)
        answer = 1
        f.clock += 2_000L // Polling has its own deadline after the admitted start.
        drain()
        assertEquals(2, polls)
        assertEquals(1, charges)
        assertEquals(1, cancelled)
        val approved = checkNotNull(permit)
        assertTrue(f.stop(approved))
        val rendered = f.render(approved)
        assertFalse(rendered.contains("direct_return_ipv4"))
        val nodes = JSONObject(rendered).getJSONArray("outbounds")
        val peer = (0 until nodes.length()).map(nodes::getJSONObject).single { it.getString("type") == "netbird" }
        assertEquals("direct", peer.getString("connection_mode"))
        assertFalse(peer.has("detour"))
        assertEquals(f.material.namespace, peer.getString("managed_namespace"))
    }

    @Test fun missingTargetSocketOrPairedObservationCannotSpendBudget() {
        for (kind in listOf("target", "socket", "already", "restricted", "unknown", "single", "disagree",
            "manual", "expired", "lost", "ticket", "lease")) {
            trial(restricted = kind == "restricted", allowReturn = kind != "target") {
                when (kind) {
                    "already" -> viaVless = false
                    "unknown" -> f.detector.complete(f.scope, null, f.clock)
                    "single" -> {
                        f.detector.observe(null)
                        f.detector.observe(f.scope)
                        f.detector.complete(f.scope, NetworkMode.CELLULAR, f.clock)
                    }
                    "disagree" -> f.detector.complete(f.scope, NetworkMode.CELLULAR_RESTRICTED, f.clock)
                    "manual" -> f.live = f.live!!.copy(choice = f.choice.copy(source = "manual"))
                    "expired" -> f.clock = f.proof.detection.until
                    "lost" -> f.live = null
                    "ticket" -> f.ticket = null
                    "lease" -> f.admitted = false
                }
                assertFalse(kind, schedule(if (kind == "socket") null else dial()))
                assertEquals(0, charges)
                assertNull(socket)
                assertNull(permit)
            }
        }
    }

    @Test fun staleGrantAndChangedOwnerCannotOpenDirectSocket() {
        for (kind in listOf("denied", "stale", "late", "network", "native", "ticket", "renewed", "cancel", "epoch")) {
            trial {
                if (kind == "native") nativeScope = "bad"
                assertTrue(schedule(dial(if (kind == "network") f.scope.handle + 1 else f.scope.handle)))
                if (kind == "stale") f.clock += 1_001
                charge(grant.copy(allowed = kind != "denied"))
                when (kind) {
                    "late" -> f.clock += 1_001
                    "ticket" -> f.ticket = null
                    "renewed" -> f.detector.complete(f.scope, f.mode, f.clock)
                    "cancel" -> scheduler.cancel()
                    "epoch" -> { epoch++; scheduler.refresh() }
                }
                drain()
                assertNull(kind, socket)
                assertTrue(kind, calls.isEmpty())
                assertNull(permit)
            }
        }
    }

    @Test fun failedHandoffCancelsReturnedHandleWithoutAnotherCharge() {
        for (kind in listOf("bind", "rejected", "exception", "late", "cancel", "revoked")) {
            trial {
                if (kind == "bind") onBind = { f.leaseCurrent = false }
                refuse = kind == "rejected"
                onBegin = {
                    when (kind) {
                        "exception" -> throw IOException()
                        "late" -> f.clock += 1_001
                        "cancel" -> scheduler.cancel()
                        "revoked" -> f.leaseCurrent = false
                        else -> Unit
                    }
                }
                assertTrue(schedule())
                charge(grant)
                drain()
                assertTrue(checkNotNull(socket).isClosed)
                if (kind == "bind") assertNull(received) else assertFalse(checkNotNull(received).valid())
                assertEquals(kind, if (kind in listOf("late", "cancel", "revoked")) 1 else 0, cancelled)
                assertEquals(0, polls)
                assertNull(permit)
                f.leaseCurrent = true
                assertFalse(schedule(handoff = fresh()))
                assertEquals(1, charges)
            }
        }
    }

    @Test fun onlyCurrentSuccessfulConsumptionCanPublishDirectPermit() {
        for (kind in listOf("negative", "malformed", "cancel", "clock", "vote", "dispatch", "lateEpoch", "lateLease")) {
            trial {
                assertTrue(schedule())
                charge(grant)
                step()
                observe()
                onTake = {
                    when (kind) {
                        "negative" -> answer = -1
                        "malformed" -> answer = 2
                        "cancel" -> scheduler.cancel()
                        "clock" -> f.clock += 30_000
                        "vote" -> f.detector.observe(null)
                        "dispatch" -> check(f.dispatch.revoke(f.receipt))
                        else -> Unit
                    }
                }
                step()
                if (kind == "lateEpoch") epoch++
                if (kind == "lateLease") f.leaseCurrent = false
                drain()
                assertEquals(1, polls)
                assertEquals(1, cancelled)
                assertNull(kind, permit)
            }
        }
    }

    @Test fun cancellationDuringBinderWaitDoesNotBlockController() = trial {
        val entered = CountDownLatch(1)
        val resume = CountDownLatch(1)
        val worker = Executors.newSingleThreadExecutor()
        onBegin = {
            entered.countDown()
            assertTrue(resume.await(5, TimeUnit.SECONDS))
        }
        try {
            assertTrue(schedule())
            charge(grant)
            val pending = worker.submit { step() }
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            scheduler.cancel()
            assertFalse(pending.isDone)
            assertTrue(checkNotNull(received).valid())
            assertEquals(0, cancelled)
            resume.countDown()
            pending.get(5, TimeUnit.SECONDS)
            drain()
            assertFalse(checkNotNull(received).valid())
            assertTrue(checkNotNull(socket).isClosed)
            assertEquals(1, cancelled)
            assertNull(permit)
        } finally {
            resume.countDown()
            worker.shutdownNow()
        }
    }
}
