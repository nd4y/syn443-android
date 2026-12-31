package io.syn443.android

import android.app.ActivityManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Binder
import android.os.Build
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.os.Process
import android.os.SystemClock
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import androidx.test.core.app.ApplicationProvider
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.vpn.EngineConfig
import io.syn443.android.vpn.EngineHostService
import io.syn443.android.vpn.IEngineHost
import io.syn443.android.vpn.IPlatform
import io.syn443.android.vpn.LocalTrialCandidate
import io.syn443.android.vpn.LocalTrialExit
import io.syn443.android.vpn.LocalTrialSession
import io.syn443.android.vpn.NativeRetirement
import io.syn443.android.vpn.SlowEngineStop
import io.syn443.host.NativeBindGuard
import io.syn443.recovery.LocalTrialLifecycle.Phase
import io.syn443.recovery.LocalTrialLifecycle.Record
import io.syn443.recovery.LocalTrialLifecycle.Report
import io.syn443.recovery.LocalTrialRestoreCheck.Result
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.net.NetworkInterface
import java.util.UUID
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit.MILLISECONDS
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/** Disposable emulator only. Three descriptor cases use socket pairs.
 * The fourth drives one debug VPN through two loopback proxy listeners. */
class TrialEngineHostTest {
    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val engineName = "${context.packageName}:engine"

    @Suppress("DEPRECATION")
    private fun requireDisposableHost() {
        val args = InstrumentationRegistry.getArguments()
        check(BuildConfig.DEBUG && Build.HARDWARE in setOf("ranchu", "goldfish") &&
            args.getString("syn443CiFixtureWifi") == "api29-open" &&
            args.getString("syn443CiTrialHost") == "disposable")
        check(context.packageName == "io.syn443.android" && context.applicationInfo.uid == Process.myUid())
        val connectivity = context.getSystemService(ConnectivityManager::class.java)
        check(connectivity.allNetworks.none {
            connectivity.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        })
        check(NativeRetirement.released(context))
    }

    private fun requireRemoteOwner(pid: Int) {
        check(pid > 0 && pid != Process.myPid())
        val processes = checkNotNull(context.getSystemService(ActivityManager::class.java).runningAppProcesses)
        check(processes.single { it.uid == Process.myUid() && it.processName == engineName }.pid == pid)
    }

    private fun requireEngineLock() {
        File(context.noBackupFilesDir, "engine-owner.lock").inputStream().use { file ->
            file.channel.tryLock(0L, Long.MAX_VALUE, true)?.use {
                fail("Trial host released its identity while still bound")
            }
        }
    }

    private class Remote(val service: IEngineHost, val pid: Int, val captured: Long, val signedUntil: Long) {
        val binder: IBinder = service.asBinder()
        val died = CountDownLatch(1)
        val exitMs = AtomicLong(-1)
        val death = IBinder.DeathRecipient {
            exitMs.compareAndSet(-1, SystemClock.elapsedRealtime())
            died.countDown()
        }
    }

    private fun isolated(work: (Remote, LocalTrialSessionTest.Fixture) -> Unit) =
        isolatedWithExit(work) { _, _ -> }

    private fun <T> isolatedWithExit(
        work: (Remote, LocalTrialSessionTest.Fixture) -> T,
        afterExit: (T, LocalTrialSessionTest.Fixture) -> Unit,
    ) {
        requireDisposableHost()
        LocalTrialSessionTest.Fixture().use { fixture ->
            val captured = SystemClock.elapsedRealtime()
            val frame = fixture.fresh()
            check(fixture.permit.current(fixture.evidence, frame.lowerMs, frame.upperMs))
            check(fixture.permit.matchesCandidate(fixture.candidate))
            // Bind and IPC time consume the original synthetic signed window.
            val signedUntil = captured + (fixture.permit.trialUntilMs - frame.upperMs)
            val result = try {
                withEngine(captured, signedUntil) { work(it, fixture) }
            } finally {
                fixture.candidate.fill(0)
            }
            afterExit(result, fixture)
        }
    }

    /** Observe process death and release of the native identity before a new bind. */
    private fun <T> withEngine(captured: Long, signedUntil: Long, work: (Remote) -> T): T {
        check(NativeRetirement.released(context))
        val component = ComponentName(context, EngineHostService::class.java)
        val attached = ArrayBlockingQueue<IBinder>(1)
        val connection = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName, service: IBinder) {
                if (name == component) attached.offer(service)
            }
            override fun onServiceDisconnected(name: ComponentName) = Unit
        }
        check(context.bindService(Intent().setComponent(component), connection, Context.BIND_AUTO_CREATE))
        val (remote, result) = try {
            val binder = checkNotNull(attached.poll(10_000, MILLISECONDS))
            check(binder !is Binder && binder.isBinderAlive)
            val service = checkNotNull(IEngineHost.Stub.asInterface(binder))
            val host = Remote(service, service.pid(), captured, signedUntil)
            requireRemoteOwner(host.pid)
            binder.linkToDeath(host.death, 0)
            host to work(host)
        } finally {
            context.unbindService(connection)
        }
        // An unclaimed bind exits on unbind. Every committed exchange must
        // also confirm death while still bound, before this cleanup runs.
        assertTrue(remote.died.await(10_000, MILLISECONDS))
        assertFalse(remote.binder.isBinderAlive)
        val until = SystemClock.elapsedRealtime() + 10_000
        while (File("/proc/${remote.pid}").exists() || !NativeRetirement.released(context)) {
            if (SystemClock.elapsedRealtime() >= until) fail("Previous trial process or identity is still held")
            SystemClock.sleep(50)
        }
        return result
    }

    /** Socket-pair cases reject every socket. Only the exact TUN owner can protect one. */
    private class Platform(private val tun: TrialFixtureTun? = null, private val pid: Int = -1) : IPlatform.Stub() {
        val token = UUID.randomUUID().toString()
        private val events = ArrayBlockingQueue<Int>(1)
        private val unexpected = AtomicBoolean()

        private val stopping = AtomicBoolean()
        private val stopSample = AtomicBoolean()

        fun stop(service: IEngineHost) {
            assertQuiet()
            assertTrue(stopping.compareAndSet(false, true))
            service.stop(token)
        }

        override fun event(session: String, kind: Int) {
            if (Binder.getCallingUid() != Process.myUid() || session != token) return deny()
            if (stopping.get()) {
                // A slow but timely shutdown may report one bounded stage.
                if (!SlowEngineStop.isSignal(kind) || !stopSample.compareAndSet(false, true)) deny()
            } else if (!events.offer(kind)) deny()
        }

        fun outcome(): Int = checkNotNull(events.poll(8_000, MILLISECONDS)).also { assertQuiet() }

        fun assertQuiet() {
            assertFalse(unexpected.get())
            assertTrue(events.isEmpty())
        }

        private fun deny() = unexpected.set(true)
        override fun protect(fd: ParcelFileDescriptor, session: String): Boolean = fd.use {
            val current = tun
            val accepted = current != null && Binder.getCallingUid() == Process.myUid() &&
                Binder.getCallingPid() == pid && session == token && !stopping.get() && current.protect(it.fd)
            if (!accepted) deny()
            accepted
        }
        override fun exchangeDNS(query: ByteArray, session: String): ByteArray { deny(); return byteArrayOf() }
        override fun physicalInterfaces(session: String): String { deny(); return "" }
        override fun claimPeerStart(session: String, latestStartMs: Long): Boolean { deny(); return false }
        override fun routeNetworkHandle(session: String, name: String, index: Int): Long { deny(); return 0L }
        override fun connectionOwnerUid(session: String, protocol: Int, source: String, sourcePort: Int,
                                        destination: String, destinationPort: Int): Int { deny(); return -1 }
        override fun overlayState(session: String, state: String) = deny()
        override fun overlayIdentity(session: String, proof: String) = deny()
        override fun routeState(session: String, state: String) = deny()
        override fun routeSelected(session: String, receipt: String, selected: Boolean) = deny()
        override fun networkApplied(session: String, generation: Long, epoch: Long, appliedAt: Long) = deny()
        override fun reserveAdmission(session: String, generation: Long, epoch: Long, issuedAt: Long, admitted: Boolean) = deny()
        override fun finalTcpObservation(session: String, generation: Long, epoch: Long, observedAt: Long, serial: Long) = deny()
    }

    private fun dispatch(
        remote: Remote, fixture: LocalTrialSessionTest.Fixture, deadline: Long,
        digest: String = fixture.permit.candidateContentHash,
        start: LocalTrialCandidate.Start<LocalTrialSessionTest.Owner>? = null,
        observe: (Platform, ParcelFileDescriptor) -> Unit,
    ) {
        val loopback = checkNotNull(NetworkInterface.getByName("lo"))
        check(loopback.isLoopback && loopback.index > 0)
        val callback = Platform()
        val (send, peer) = ParcelFileDescriptor.createSocketPair()
        peer.use {
            send.use {
                fun handoff(bytes: ByteArray) {
                    remote.service.startTrial(send, bytes, digest, callback.token, loopback.name,
                        loopback.index, deadline, fixture.testing.generation, fixture.epoch, callback)
                }
                if (start == null) handoff(fixture.candidate) else {
                    assertEquals(start.deadlineMs, deadline)
                    var transferred: ByteArray? = null
                    assertTrue(start.send(fixture.testing, SystemClock.elapsedRealtime()) { bytes ->
                        assertArrayEquals(fixture.candidate, bytes)
                        transferred = bytes
                        handoff(bytes)
                    })
                    assertTrue(checkNotNull(transferred).all { it == 0.toByte() })
                    assertFalse(start.send(fixture.testing, SystemClock.elapsedRealtime()) {
                        fail("The candidate was sent twice")
                    })
                }
            }
            observe(callback, peer)
            callback.assertQuiet()
        }
    }

    private fun closed(peer: ParcelFileDescriptor) {
        val poll = StructPollfd().apply { fd = peer.fileDescriptor; events = OsConstants.POLLIN.toShort() }
        assertEquals(1, Os.poll(arrayOf(poll), 2_000))
        assertTrue(poll.revents.toInt() and OsConstants.POLLHUP != 0)
        assertEquals(0, Os.read(peer.fileDescriptor, ByteArray(1), 0, 1))
    }

    private fun reject(remote: Remote, fixture: LocalTrialSessionTest.Fixture, deadline: Long,
                       digest: String = fixture.permit.candidateContentHash, expected: Int = EngineHostService.INVALID) {
        dispatch(remote, fixture, deadline, digest) { callback, peer ->
            assertEquals(expected, callback.outcome())
            closed(peer)
            assertTrue(remote.binder.isBinderAlive)
            requireRemoteOwner(remote.pid)
        }
    }

    @Test fun invalidTrialTransactionsCloseEveryDescriptorWithoutClaimingTheHost() = isolated { remote, fixture ->
        val hash = fixture.permit.candidateContentHash
        val wrong = hash.replaceRange(0, 1, if (hash.first() == '0') "1" else "0")
        reject(remote, fixture, SystemClock.elapsedRealtime() + 12_000, wrong)
        reject(remote, fixture, SystemClock.elapsedRealtime() + 180_000)
        reject(remote, fixture, SystemClock.elapsedRealtime())
        assertEquals(-1L, remote.exitMs.get())
    }

    private fun confirmedCandidate(
        remote: Remote, f: LocalTrialSessionTest.Fixture,
    ): LocalTrialSession<LocalTrialSessionTest.Owner> {
        // Translate both synthetic elapsed deadlines to this boot. The signed UTC
        // window starts at capture, so binding and journal I/O spend that window.
        f.clockOffset = f.elapsed - remote.captured
        f.service.leaseDeadline -= f.clockOffset
        val session = checkNotNull(LocalTrialSession.review(f.journal(), f.permit, f.candidate) {
            f.elapsed = SystemClock.elapsedRealtime()
            f.fresh()
        })
        assertEquals(remote.signedUntil, session.trialWindow.trialDeadlineMs)
        val candidate = checkNotNull(LocalTrialCandidate.claim(session, f.proof(session), f.candidate, true) {
            f.desired && remote.binder.isBinderAlive && SystemClock.elapsedRealtime() < remote.signedUntil
        })
        candidate.use {
            assertEquals(Record.CANDIDATE_CLAIMED, f.journal().read()?.record)
            // Only the ordinary owner and its preflight response are simulated.
            f.owner = null
            assertEquals(LocalTrialExit.Next.CANDIDATE, LocalTrialExit.after(session, f.original,
                original = true, dispatched = false, fenced = true, exited = true, released = true))
            f.owner = f.testing
            checkNotNull(candidate.prepare(f.testing)).use { start ->
                assertEquals(remote.signedUntil, start.deadlineMs)
                dispatch(remote, f, start.deadlineMs, start = start) { callback, peer ->
                    val event = callback.outcome()
                    assertTrue(event in setOf(EngineHostService.INVALID, EngineHostService.FAILED, EngineHostService.READY))
                    requireRemoteOwner(remote.pid)
                    requireEngineLock()
                    assertFalse(NativeRetirement.released(context))
                    // A socket pair may fail at SDK startup. READY alone cannot
                    // prove the management route, so model its loss in that case.
                    val report = if (event == EngineHostService.READY) Report.MANAGEMENT_LOST else Report.CANDIDATE_FAILED
                    assertTrue(session.report(f.testing, report))
                    f.owner = null
                    f.binding = null
                    assertEquals(LocalTrialExit.Next.BLOCK, LocalTrialExit.after(session, f.testing,
                        original = false, dispatched = true, fenced = true, exited = false, released = false))
                    assertFalse(session.claimRestore())
                    assertEquals(Phase.RETIRING, session.phase)
                    assertEquals(Record.CANDIDATE_CLAIMED, f.journal().read()?.record)
                    callback.stop(remote.service)
                    assertTrue(remote.died.await(NativeBindGuard.STOP_GRACE_MS, MILLISECONDS))
                    assertFalse(remote.binder.isBinderAlive)
                    assertTrue(remote.exitMs.get() in remote.captured until start.deadlineMs)
                    closed(peer)
                }
            }
        }
        return session
    }

    @Test fun confirmedSessionRestoresOnlyAfterRemoteCandidateExit() = isolatedWithExit(::confirmedCandidate) { session, f ->
        // The helper has now observed death, EOF, PID disappearance and identity release.
        assertEquals(LocalTrialExit.Next.RESTORE, LocalTrialExit.after(session, f.testing,
            original = false, dispatched = true, fenced = true, exited = true, released = true))
        assertEquals(Phase.RESTORE_PENDING, session.phase)
        val stale = checkNotNull(f.resume())
        assertTrue(stale.released(null, true, true, true))
        assertTrue(session.claimRestore())
        val spent = checkNotNull(f.journal().read())
        assertEquals(session.journalBinding, spent.binding)
        assertEquals(Record.RESTORE_CLAIMED, spent.record)
        // A second snapshot opened before the claim cannot consume or close it.
        assertFalse(stale.claimRestore())
        assertFalse(session.claimRestore())
        assertNull(f.resume())
        assertEquals(spent, f.journal().read())

        // Synthetic baseline observations exercise only the controller state machine.
        f.owner = f.restored
        assertTrue(session.dispatchBaseline(f.restored))
        assertNull(session.ready(f.testing))
        val batch = checkNotNull(session.ready(f.restored))
        assertEquals(Result.PASSED, session.complete(batch, booleanArrayOf(true, true)))
        assertEquals(Phase.RESTORED, session.phase)
        f.assertClosed()
    }

    /** Every step has a new remote owner. The VPN and the reference descriptor
     * stay live throughout. No synthetic engine outcome can substitute for READY. */
    private fun routedHop(
        remote: Remote, f: LocalTrialSessionTest.Fixture, endpoints: TrialFixtureProxies,
        tun: TrialFixtureTun, candidate: LocalTrialCandidate<LocalTrialSessionTest.Owner>?,
        verified: () -> Unit,
    ) {
        val loopback = checkNotNull(NetworkInterface.getByName("lo"))
        check(loopback.isLoopback && loopback.index > 0 && tun.current())
        val callback = Platform(tun, remote.pid)
        val deadline = if (candidate == null) f.service.leaseDeadline else remote.signedUntil
        check(SystemClock.elapsedRealtime() < deadline)
        ParcelFileDescriptor.dup(tun.descriptor.fileDescriptor).use { send ->
            if (candidate == null) {
                val config = EngineConfig.render(f.service.engine, context.noBackupFilesDir)
                remote.service.start(send, config, "", callback.token, loopback.name, loopback.index,
                    deadline, f.original.generation, f.epoch, false, callback)
            } else {
                checkNotNull(candidate.prepare(f.testing)).use { start ->
                    assertEquals(deadline, start.deadlineMs)
                    var delivered: ByteArray? = null
                    check(start.send(f.testing, SystemClock.elapsedRealtime()) { bytes ->
                        assertArrayEquals(f.candidate, bytes)
                        delivered = bytes
                        remote.service.startTrial(send, bytes, f.permit.candidateContentHash, callback.token,
                            loopback.name, loopback.index, deadline, f.testing.generation, f.epoch, callback)
                    })
                    check(checkNotNull(delivered).all { it == 0.toByte() })
                    assertFalse(start.send(f.testing, SystemClock.elapsedRealtime()) { fail("Repeated TUN delivery") })
                }
            }
        }
        assertEquals(EngineHostService.READY, callback.outcome())
        requireRemoteOwner(remote.pid)
        requireEngineLock()
        check(!NativeRetirement.released(context) && tun.current())
        endpoints.verify(tun.network, candidate = candidate != null)
        check(remote.binder.isBinderAlive && tun.current() && SystemClock.elapsedRealtime() < deadline)
        callback.assertQuiet()
        verified()
        callback.stop(remote.service)
        assertTrue(remote.died.await(NativeBindGuard.STOP_GRACE_MS, MILLISECONDS))
        assertFalse(remote.binder.isBinderAlive)
        assertTrue(remote.exitMs.get() in remote.captured until deadline)
        callback.assertQuiet()
        check(tun.current())
    }

    private fun roundTrip(
        tun: TrialFixtureTun, endpoints: TrialFixtureProxies, f: LocalTrialSessionTest.Fixture,
        health: RestoredTrialProbe,
    ) {
        val captured = SystemClock.elapsedRealtime()
        val signedUntil = captured + (f.permit.trialUntilMs - f.fresh().upperMs)
        f.clockOffset = f.elapsed - captured
        f.service.leaseDeadline -= f.clockOffset
        val pids = mutableSetOf<Int>()
        fun hop(candidate: LocalTrialCandidate<LocalTrialSessionTest.Owner>? = null, verified: (Remote) -> Unit) {
            check(tun.current())
            withEngine(captured, signedUntil) { remote ->
                check(pids.add(remote.pid))
                routedHop(remote, f, endpoints, tun, candidate) { verified(remote) }
            }
            check(tun.current() && NativeRetirement.released(context))
            f.owner = null
        }
        lateinit var session: LocalTrialSession<LocalTrialSessionTest.Owner>
        var handoff: LocalTrialCandidate<LocalTrialSessionTest.Owner>? = null
        try {
            hop {
                // Review and the synthetic signed preflight happen with A still
                // holding the live TUN. Binding and initial traffic spend time.
                session = checkNotNull(LocalTrialSession.review(f.journal(), f.permit, f.candidate) {
                    f.elapsed = SystemClock.elapsedRealtime()
                    f.fresh()
                })
                assertEquals(signedUntil, session.trialWindow.trialDeadlineMs)
                handoff = checkNotNull(LocalTrialCandidate.claim(session, f.proof(session), f.candidate, true) {
                    f.desired && tun.current() && SystemClock.elapsedRealtime() < signedUntil
                })
                assertEquals(Record.CANDIDATE_CLAIMED, f.journal().read()?.record)
                assertFalse(session.claimRestore())
            }
            assertEquals(LocalTrialExit.Next.CANDIDATE, LocalTrialExit.after(session, f.original,
                original = true, dispatched = false, fenced = true, exited = true, released = true))
            f.owner = f.testing
            hop(checkNotNull(handoff)) {
                // A TCP round trip through B is not a management proof.
                assertFalse(session.report(f.testing, Report.MANAGEMENT_REACHABLE))
                assertTrue(session.report(f.testing, Report.MANAGEMENT_LOST))
                f.binding = null
                assertEquals(LocalTrialExit.Next.BLOCK, LocalTrialExit.after(session, f.testing,
                    original = false, dispatched = true, fenced = true, exited = false, released = false))
                assertFalse(session.claimRestore())
            }
            assertEquals(LocalTrialExit.Next.RESTORE, LocalTrialExit.after(session, f.testing,
                original = false, dispatched = true, fenced = true, exited = true, released = true))
            assertTrue(session.claimRestore())
            assertFalse(session.claimRestore())
            assertEquals(Record.RESTORE_CLAIMED, f.journal().read()?.record)
            f.owner = f.restored
            assertTrue(session.dispatchBaseline(f.restored))
            hop { remote ->
                assertNull(session.ready(f.testing))
                val batch = checkNotNull(session.ready(f.restored))
                assertNull(session.ready(f.restored))
                val values = health.verify(f, session, tun, endpoints) {
                    remote.binder.isBinderAlive && remote.died.count == 1L && session.phase == Phase.VERIFYING
                }
                requireRemoteOwner(remote.pid)
                requireEngineLock()
                check(remote.binder.isBinderAlive && tun.current() && f.owner === f.restored)
                assertEquals(Result.PASSED, session.complete(batch, values))
                assertEquals(Phase.RESTORED, session.phase)
                assertEquals(Result.STALE, session.complete(batch, values))
                assertEquals(Phase.RESTORED, session.phase)
                f.assertClosed()
            }
            endpoints.requireComplete()
            assertEquals(3, pids.size)
        } finally {
            handoff?.close()
            f.candidate.fill(0)
        }
    }

    @Test fun oneTunCarriesSignedBaselineCandidateAndRestoredBaseline() {
        requireDisposableHost()
        // Exercise the no-evidence terminal path on a separate journal. A failed
        // or missing batch must never be resubmitted to the positive session.
        LocalTrialSessionTest.Fixture().use { f ->
            val session = f.pendingRestore()
            assertTrue(session.claimRestore())
            f.owner = f.restored
            assertTrue(session.dispatchBaseline(f.restored))
            val batch = checkNotNull(session.ready(f.restored))
            assertEquals(Result.UNVERIFIED, session.complete(batch, null))
            assertEquals(Phase.UNVERIFIED, session.phase)
            f.assertClosed()
        }
        val health = RestoredTrialProbe()
        TrialFixtureProxies().use { endpoints ->
            TrialFixtureTun.open(context).use { tun ->
                LocalTrialSessionTest.Fixture(baselinePort = endpoints.baselinePort,
                    candidatePort = endpoints.candidatePort).use { f -> roundTrip(tun, endpoints, f, health) }
            }
        }
        requireDisposableHost()
    }

    @Test fun signedTrialHostCannotOutliveItsOriginalBootDeadline() = isolated { remote, fixture ->
        reject(remote, fixture, SystemClock.elapsedRealtime())
        val deadline = SystemClock.elapsedRealtime() + 12_000L
        check(deadline < remote.signedUntil)
        dispatch(remote, fixture, deadline) { callback, peer ->
            val result = callback.outcome()
            // A non-TUN may fail SDK construction/start. No callback alone
            // proves timer admission: the bound process must exit at the cutoff.
            assertTrue(result in setOf(EngineHostService.INVALID, EngineHostService.FAILED, EngineHostService.READY))
            requireEngineLock()
            remote.service.leaseDeadline(callback.token, deadline + 60_000L)
            remote.service.leaseDeadline(callback.token, 0L)
            reject(remote, fixture, remote.signedUntil, expected = EngineHostService.FAILED)
            val before = deadline - SystemClock.elapsedRealtime() - 1_500L
            check(before > 0)
            assertFalse(remote.died.await(before, MILLISECONDS))
            assertTrue(remote.binder.isBinderAlive)
            requireRemoteOwner(remote.pid)
            requireEngineLock()
            if (result == EngineHostService.READY) {
                val poll = StructPollfd().apply { fd = peer.fileDescriptor; events = OsConstants.POLLIN.toShort() }
                assertEquals(0, Os.poll(arrayOf(poll), 0))
            }
            // Keep the binding and peer open. Do not send Stop or unbind as
            // the mechanism of expiry. Receipt time bounds callback latency.
            assertTrue(remote.died.await(5_000, MILLISECONDS))
            assertTrue(remote.exitMs.get() in deadline..deadline + 3_000L)
            assertFalse(remote.binder.isBinderAlive)
            closed(peer)
        }
    }
}
