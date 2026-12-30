package io.syn443.android.vpn

import android.app.Service
import android.content.Intent
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.os.Process
import android.os.SystemClock
import bridge.Bridge
import bridge.Runtime
import bridge.Protector
import bridge.RoutingPlatform
import io.syn443.host.NativeLaunchGuard
import io.syn443.host.RouteReportWindow
import java.io.File
import java.io.RandomAccessFile
import java.nio.channels.FileLock
import java.security.MessageDigest
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

/** No TUN creation or durable user intent here. All Go code lives in this process. */
class EngineHostService : Service() {
    private val workerThread = HandlerThread("native-engine")
    private lateinit var worker: Handler
    private val stopSampleArmed = java.util.concurrent.atomic.AtomicBoolean()

    // The worker itself may be blocked in Go. Neither this timer nor sampling
    // runs on it. The controller never waits for this optional one-way event.
    private fun armStopSample(session: String) {
        if (!stopSampleArmed.compareAndSet(false, true)) return
        runCatching {
            Handler(mainLooper).postDelayed({
                if (token == session) runCatching {
                    Thread({
                        val stage = runCatching { engine?.retirementStack() ?: 0 }.getOrDefault(0)
                        if (session == token) runCatching { callback?.event(session, SlowEngineStop.signal(stage)) }
                    }, "native-stop-sample").apply { isDaemon = true; start() }
                }
            }, SlowEngineStop.SAMPLE_MS)
        }
    }

    @Volatile private var engine: Runtime? = null
    private var routingPlatform: AndroidRoutingPlatform? = null // native worker only
    private var localGroupsEnabled = false // controlLock only
    @Volatile private var token: String? = null
    private val controlLock = Any()
    private var peerBoundary = Any() // controlLock only
    private val peerStartQueued = java.util.concurrent.atomic.AtomicBoolean()
    private val assignedEpoch = java.util.concurrent.atomic.AtomicLong()
    @Volatile private var assignedReady = false
    @Volatile private var assignedNetworkPending = false
    private var assignedOwner: AutoCloseable? = null // controlLock only
    // One worker, with room for the consume request while the probe returns.
    // A blocked lookup cannot occupy the engine worker or queue more probes.
    private val managementWorker = ThreadPoolExecutor(0, 1, 10, TimeUnit.SECONDS, ArrayBlockingQueue<Runnable>(1),
        { task -> Thread(task, "netbird-control-check").apply { isDaemon = true } }, ThreadPoolExecutor.AbortPolicy())

    private fun invalidateAssignedOwner(session: String? = null, notReady: Boolean = false, update: NetworkUpdate? = null) {
        val previous = synchronized(controlLock) {
            if (session != null && session != token) return
            if (notReady) {
                assignedReady = false
                runningTrial = null
            }
            if (update != null) {
                latestNetwork = update
                assignedNetworkPending = true
            }
            assignedEpoch.incrementAndGet()
            // Only the exact owner's retirement callback releases the slot.
            assignedOwner
        }
        // Native cancellation is outside the lifecycle lock and never waits
        // for the possibly blocked SDK worker or invokes a platform callback.
        previous?.close()
    }
    private var ordinaryProbeEpoch = 0L
    private var mixedProbeStarted = false

    // Called under controlLock at the same point as the adaptive owner fence.
    private fun invalidateMixedProbes() {
        ordinaryProbeEpoch++
        if (mixedProbeStarted) {
            engine?.cancelRouteChecks()
            mixedProbeStarted = false
        }
    }
    @Volatile private var desiredLease = 0L
    private var tun: ParcelFileDescriptor? = null
    private var lockFile: RandomAccessFile? = null
    private var lock: FileLock? = null
    // Debug emulator only. Neither service teardown nor a Binder return releases
    // the first delivery. Process exit must release both the channel and TUN.
    private object FrozenTunFixture {
        @Volatile var owner: Pair<FileLock, ParcelFileDescriptor>? = null
    }
    private data class NetworkUpdate(
        val session: String, val name: String, val index: Int, val generation: Long, val epoch: Long, val measure: Boolean,
    )
    @Volatile private var latestNetwork: NetworkUpdate? = null
    @Volatile private var adaptiveInvalidated=false
    private val proofRunning=java.util.concurrent.atomic.AtomicBoolean()
    private val overlayViews = OverlayViewDelivery()
    private var identityProofEnabled = false
    private var localProofSession = false
    private var routePoll:RoutePollTask<Runtime>?=null // native worker only
    private var adaptivePoll:Runnable?=null
    private var adaptivePollUntil=0L
    private fun publishAdaptive(session:String,runtime:Runtime,refusedStart:org.json.JSONObject?=null) {
        if(token!=session || engine!==runtime)return
        val raw=runCatching {runtime.adaptiveStatus()}.getOrNull() ?: return
        if(raw=="{}" || raw.length>32768)return
        val state=runCatching {org.json.JSONObject(raw)}.getOrNull() ?: return
        refusedStart?.let {AdaptiveHandoff.nativeRefusal(it,state)}?.let {rejected->
            runCatching {callback?.routeState(session,rejected)}
        }
        runCatching {callback?.routeState(session,org.json.JSONObject().put("adaptive",state).toString())}
        if(state.optBoolean("running") && adaptivePoll==null && SystemClock.elapsedRealtime()<adaptivePollUntil) {
            val task=object:Runnable {
                override fun run() {
                    if(adaptivePoll!==this)return
                    adaptivePoll=null
                    if(SystemClock.elapsedRealtime()<adaptivePollUntil)publishAdaptive(session,runtime)
                }
            }
            adaptivePoll=task
            worker.postDelayed(task,250)
        }
    }
    private fun stopRoutePoll() {
        routePoll?.let(worker::removeCallbacks)
        routePoll=null
    }
    private fun startRoutePoll(session:String,request:String,runtime:Runtime,staticEpoch:Long?) {
        stopRoutePoll()
        val task=object:RoutePollTask<Runtime>(runtime,session,staticEpoch,request,SystemClock.elapsedRealtime()) {
            override fun run() {
                if(routePoll!==this)return
                if(token!=session || engine!==runtime) {stopRoutePoll();return}
                val report=runCatching {runtime.routeCheckStatus()}.getOrNull()
                val parsed=report?.let {runCatching {org.json.JSONObject(it)}.getOrNull()}
                val decision=parsed?.let {observe(it,SystemClock.elapsedRealtime())}
                    ?:RouteReportWindow.Decision.DISCARD
                if(report!=null && decision!=RouteReportWindow.Decision.DISCARD)
                    runCatching {callback?.routeState(session,report)}
                if(decision==RouteReportWindow.Decision.PUBLISH_AND_POLL)worker.postDelayed(this,RouteReportWindow.INTERVAL_MS)
                else stopRoutePoll()
            }
        }
        routePoll=task
        task.run()
    }
    private fun sampleIdentity(session:String) {
        if (!identityProofEnabled) return
        val runtime=engine ?: return
        if(!proofRunning.compareAndSet(false,true))return
        // SDK snapshot code can block. One disposable worker per isolated host
        // keeps it off the lease/Stop/control loop; host retirement bounds it.
        Thread({try {
            val proof=runtime.netBirdIdentityProof()
            if(proof.length in 3..512 && token==session && engine===runtime)callback?.overlayIdentity(session,proof)
        }catch(_:Exception){}finally{proofRunning.set(false)}},"native-overlay-proof").apply{isDaemon=true;start()}
    }
    private val finalCheckQueued = java.util.concurrent.atomic.AtomicBoolean()
    private val finalArmQueued = java.util.concurrent.atomic.AtomicBoolean()
    private val networkWork = Any()

    /** Debug samples use the existing engine worker and never ask for a probe
     * or a route change. No outbound tag, position or digest crosses Binder. */
    private fun sampleFinalTcp(session: String, runtime: Runtime, update: NetworkUpdate, owner: Long) {
        fun current(now: Long) = session == token && engine === runtime && latestNetwork === update &&
            update.session == session && update.generation > 0 && update.epoch > 0 &&
            assignedReady && !assignedNetworkPending && owner == assignedEpoch.get() &&
            desiredLease > 1 && PeerStartGate.liveLease(desiredLease, now)
        runCatching {
            val observedAt = SystemClock.elapsedRealtime()
            if (!current(observedAt)) return
            val serial = runtime.finalTcpObservation(update.epoch)
            if (serial >= 0L && current(SystemClock.elapsedRealtime())) {
                callback?.finalTcpObservation(session, update.generation, update.epoch, observedAt, serial)
            }
        }
    }

    private fun applyNetwork(update: NetworkUpdate) {
        if (update.session != token || latestNetwork !== update) return
        val runtime = engine ?: return
        stopRoutePoll()
        try {
            runtime.updateNetwork(update.name, update.index)
        } catch (_: Exception) {
            val observer = synchronized(controlLock) {
                if (engine === runtime && token == update.session && latestNetwork === update) callback else null
            }
            if (observer != null) runCatching { observer.event(update.session, FAILED) }
            return
        }
        // Completion is a lifecycle signal. Only the optional timestamp needs consent.
        val appliedAt = if (update.measure) SystemClock.elapsedRealtime() else 0L
        val observer = synchronized(controlLock) {
            if (engine === runtime && token == update.session && latestNetwork === update) {
                assignedNetworkPending = false
                callback
            } else null
        }
        // An obsolete worker must never acknowledge its replacement's network.
        if (observer != null) runCatching { observer.networkApplied(update.session, update.generation, update.epoch, appliedAt) }
    }

    private lateinit var launch: NativeLaunchGuard
    private var attachedToLaunch = false
    private var retirementRequested = false
    private fun retireUnstarted() {
        if (launch.expireBeforeStart(this)) Process.killProcess(Process.myPid())
    }

    override fun onCreate() {
        super.onCreate()
        launch = checkNotNull((application as TelemetryWorkApplication).engineLaunch)
        attachedToLaunch = launch.attach(this)
        if (attachedToLaunch) {
            // The controller allows a 15 s startup and a 3 s stop window.
            // Never rely solely on its callback to reap an abandoned bind.
            Handler(mainLooper).postDelayed({ retireUnstarted() }, 18_000L)
        }
        workerThread.start()
        worker = Handler(workerThread.looper)
    }
    private fun <T> localGroupOperation(session: String, denied: T, perform: (Runtime) -> T): T =
        synchronized(controlLock) {
            val current = engine
            if (android.os.Binder.getCallingUid() != Process.myUid() || session != token || !localGroupsEnabled ||
                desiredLease != 0L || !assignedReady || assignedNetworkPending || current == null) denied
            else runCatching { perform(current) }.getOrDefault(denied)
        }

    // A temporary engine receives a single verified candidate, never a
    // rendered engine config or a controller-selected lease extension.
    @Volatile private var temporary = false
    private class TemporaryStart(
        val network: NetworkUpdate, val hash: String, val deadline: Long, val acceptedAt: Long,
        val version: Long, val platform: IPlatform,
    )
    @Volatile private var runningTrial: TemporaryStart? = null

    private fun protector(platform: IPlatform, session: String) = object : Protector {
        override fun protect(socket: Int) {
            ParcelFileDescriptor.fromFd(socket).use {
                if (!platform.protect(it, session)) error("socket protection rejected")
            }
        }
        override fun exchangeDNS(query: ByteArray): ByteArray = platform.exchangeDNS(query, session)
        override fun physicalInterfaces(): String = platform.physicalInterfaces(session)
    }

    private fun trialWindow(now: Long, deadline: Long): Boolean =
        now > 0 && deadline in 2L..9_007_199_254_740_991L && deadline - now in 1L..120_000L

    private fun temporaryCurrent(start: TemporaryStart): Boolean {
        val now = SystemClock.elapsedRealtime()
        return temporary && start.network.session == token && callback === start.platform &&
            !assignedReady && !assignedNetworkPending && assignedEpoch.get() == start.version &&
            desiredLease == start.deadline && now >= start.acceptedAt && trialWindow(now, start.deadline) &&
            start.platform.asBinder().isBinderAlive
    }

    private fun runTemporary(fd: ParcelFileDescriptor, bytes: ByteArray, start: TemporaryStart) {
        val network = start.network
        val session = network.session
        val platform = start.platform
        fun current() = temporaryCurrent(start)
        var owned = false
        var event = INVALID
        try {
            check(current() && EngineCompatibility.verify { Bridge.engineCompatibility() })
            lockFile = RandomAccessFile(File(noBackupFilesDir, "engine-owner.lock"), "rw")
            lock = checkNotNull(lockFile!!.channel.tryLock())
            check(current())
            tun = fd
            owned = true
            val created = try {
                Bridge.newTrialRuntime(bytes, start.hash, fd.fd, protector(platform, session), network.name,
                    network.index, start.deadline)
            } finally {
                bytes.fill(0)
            }
            event = FAILED
            synchronized(controlLock) {
                engine = created
                // A stop or network invalidation while constructing must precede Start.
                if (!current()) {
                    created.setLeaseDeadline(1L)
                    return
                }
            }
            created.start()
            synchronized(controlLock) {
                // A temporary engine never grants ordinary assigned management authority.
                if (engine === created && current() && latestNetwork == null) {
                    latestNetwork = network
                    runningTrial = start
                    event = READY
                }
            }
        } catch (_: Exception) {
            // No second attempt. Only the controller may claim a baseline restore.
        } finally {
            bytes.fill(0)
            if (!owned) runCatching { fd.close() }
            if (event != READY || !current()) {
                synchronized(controlLock) { if (runningTrial === start) runningTrial = null }
                runCatching { engine?.setLeaseDeadline(1L) }
                if (event == READY) event = FAILED
            }
            runCatching { platform.event(session, event) }
        }
    }

    private val binder = object : IEngineHost.Stub() {
        override fun localGroups(session: String): String =
            localGroupOperation(session, "[]") { it.localGroups() }

        override fun localActivity(session: String): String =
            localGroupOperation(session, "") { it.localActivity() }

        override fun selectLocalGroup(session: String, index: Int, member: Int): Boolean =
            localGroupOperation(session, false) { it.selectLocalGroup(index, member) }

        override fun pid() = Process.myPid()
        override fun invalidateAdaptiveContext(session:String):Long {
            if(session!=token || android.os.Binder.getCallingUid()!=Process.myUid())return -1L
            if (temporary) {
                leaseDeadline(session, 1L)
                return -1L
            }
            invalidateAssignedOwner(session)
            return synchronized(controlLock) {
                if(session!=token || android.os.Binder.getCallingUid()!=Process.myUid())return@synchronized -1L
                invalidateMixedProbes()
                adaptiveInvalidated=true
                runCatching {
                    val runtime = engine ?: return@synchronized 0L
                    runtime.invalidateAdaptiveContext()
                    // A pre-start host or ordinary engine can acknowledge revocation
                    // without an adaptive epoch. A live managed owner must return one.
                    val status = org.json.JSONObject(runtime.adaptiveStatus())
                    if (!status.has("nativeEpoch")) return@synchronized 0L
                    check(status.opt("ready") == false)
                    status.getLong("nativeEpoch").also { require(it > 0) }
                }.getOrDefault(-1L)
            }
        }
        override fun startTrial(
            fd: ParcelFileDescriptor?, candidate: ByteArray?, candidateHash: String?, session: String?, name: String?,
            index: Int, deadline: Long, initialGeneration: Long, initialEpoch: Long, platform: IPlatform?,
        ) {
            val caller = android.os.Binder.getCallingUid() == Process.myUid()
            // Binder supplies a private array for a remote transaction. A local
            // invocation could share an array with its caller, so copy it first.
            var received = if (android.os.Binder.getCallingPid() != Process.myPid()) candidate else null
            var posted = false
            var failure = INVALID
            try {
                val now = SystemClock.elapsedRealtime()
                if (!caller || fd == null || !fd.fileDescriptor.valid() || platform == null ||
                    !platform.asBinder().isBinderAlive || candidate == null || candidate.size !in 1..262_144 ||
                    candidateHash == null || candidateHash.length != 64 || session == null ||
                    !session.matches(Regex("[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")) ||
                    name == null || !name.matches(Regex("[a-zA-Z0-9_.-]{1,15}")) || name == "." || name == ".." ||
                    index <= 0 || initialGeneration <= 0 || initialEpoch <= 0 || !trialWindow(now, deadline)) return
                val bytes = received ?: candidate.copyOf().also { received = it }
                if (!matchesCandidate(bytes, candidateHash)) return
                failure = FAILED
                val start = synchronized(controlLock) {
                    if (token != null || !launch.acceptStart(this@EngineHostService)) return
                    temporary = true
                    desiredLease = deadline
                    callback = platform
                    token = session
                    TemporaryStart(NetworkUpdate(session, name, index, initialGeneration, initialEpoch, false),
                        candidateHash, deadline, now, assignedEpoch.get(), platform)
                }
                try {
                    platform.asBinder().linkToDeath({ stop(session) }, 0)
                } catch (_: android.os.RemoteException) {
                    stop(session)
                    return
                }
                posted = worker.post {
                    runTemporary(fd, bytes, start)
                }
            } finally {
                if (!posted) {
                    received?.fill(0)
                    runCatching { fd?.close() }
                    if (caller && session != null && session.length == 36 && platform != null) {
                        runCatching { platform.event(session, failure) }
                    }
                }
            }
        }

        override fun start(fd: ParcelFileDescriptor, config: String, routeSelection: String, session: String, name: String, index: Int, leaseDeadline: Long, initialGeneration: Long, initialEpoch: Long, localRouteSession: Boolean, platform: IPlatform) {
            synchronized(controlLock) {
                if (token != null || !launch.acceptStart(this@EngineHostService)) {
                    fd.close()
                    platform.event(session, FAILED)
                    return
                }
                token = session; callback = platform; desiredLease = leaseDeadline
            }
            if (io.syn443.android.BuildConfig.DEBUG && android.os.Binder.getCallingUid() == Process.myUid() &&
                android.os.Build.HARDWARE in setOf("ranchu", "goldfish")) {
                // Emulator only. The stopped process holds this independent lock while it
                // has the Binder TUN duplicate but has not attempted engine-owner.lock.
                val probe = File(cacheDir, "test-prelock-tun-$initialGeneration")
                if (probe.isFile) {
                    val marker = java.nio.channels.FileChannel.open(probe.toPath(),
                        java.nio.file.StandardOpenOption.READ, java.nio.file.StandardOpenOption.WRITE)
                    try {
                        val guard = marker.tryLock()
                        val stage = when {
                            guard == null || !fd.fileDescriptor.valid() -> 3 // overlap or invalid FD
                            marker.size() == 0L -> 1 // first delivery
                            marker.size() == 1L -> 2 // replacement after release
                            else -> 3
                        }
                        // Extend only. No retry can erase the failed third state.
                        check(marker.write(java.nio.ByteBuffer.wrap(byteArrayOf(1)), stage - 1L) == 1)
                        if (stage == 1) {
                            // SIGSTOP is process-directed. This Binder thread can return before
                            // all threads stop, so pin both resources before sending the signal.
                            check(FrozenTunFixture.owner == null)
                            FrozenTunFixture.owner = checkNotNull(guard) to fd
                            Process.sendSignal(Process.myPid(), 19)
                            return
                        }
                    } finally {
                        if (FrozenTunFixture.owner?.first?.channel() !== marker) marker.close()
                    }
                }
            }
            worker.post {
                try {
                    if (!EngineCompatibility.verify { Bridge.engineCompatibility() }) {
                        fd.close()
                        platform.event(session, INVALID)
                        return@post
                    }
                    val outbounds=org.json.JSONObject(config).getJSONArray("outbounds")
                    val local = localRouteSession && leaseDeadline == 0L && routeSelection.isEmpty() &&
                        (0 until outbounds.length()).none { outbounds.getJSONObject(it).has("managed_namespace") }
                    localProofSession = local
                    identityProofEnabled = (0 until outbounds.length()).any {
                        val outbound=outbounds.getJSONObject(it)
                        if (local) outbound.optString("type") == "netbird" &&
                            outbound.optString("local_namespace").isNotEmpty()
                        else outbound.optString("managed_namespace").isNotEmpty() &&
                            (outbound.optString("setup_key").isNotEmpty() || outbound.optBoolean("recover_existing",false))
                    }
                    lockFile = RandomAccessFile(File(noBackupFilesDir, "engine-owner.lock"), "rw")
                    lock = lockFile!!.channel.tryLock() ?: error("identity already owned")
                    tun = fd
                    val routing = AndroidRoutingPlatform(applicationContext, platform, session) { observed ->
                        worker.post {
                            if (token == session && routingPlatform === observed && !assignedNetworkPending) {
                                engine?.refreshRouteIdentity()
                            }
                        }
                    }
                    routingPlatform = routing
                    val created = Bridge.newRoutedRuntime(config, routeSelection, fd.fd, protector(platform, session), object : RoutingPlatform {
                        override fun ownerUid(protocol: Int, source: String, sourcePort: Int, destination: String, destinationPort: Int) =
                            routing.ownerUid(protocol, source, sourcePort, destination, destinationPort)
                        override fun networkState(name: String, index: Int, includeWifi: Boolean) =
                            routing.networkState(name, index, includeWifi)
                    }, name, index, desiredLease, local)
                    synchronized(controlLock) {
                        engine = created
                        // Revocation received during construction must precede the first packet.
                        created.setLeaseDeadline(desiredLease)
                        if(adaptiveInvalidated || latestNetwork?.session==session)created.invalidateAdaptiveContext()
                    }
                    created.start()
                    synchronized(controlLock) {
                        if (engine === created && token == session) {
                            // Start completed on this exact interface. A concurrent
                            // handover already owns its own acknowledgement.
                            if (latestNetwork == null && !assignedNetworkPending &&
                                initialGeneration > 0 && initialEpoch > 0) {
                                latestNetwork = NetworkUpdate(session, name, index, initialGeneration, initialEpoch, false)
                            }
                            assignedReady = true
                            localGroupsEnabled = local && desiredLease == 0L
                        }
                    }
                    platform.event(session, READY)
                    publishAdaptive(session,created)
                } catch (_: Exception) {
                    routingPlatform?.close()
                    routingPlatform = null
                    platform.event(session, if (engine == null) INVALID else FAILED)
                }
            }
        }
        override fun leaseDeadline(session: String, deadline: Long) {
            val previous = synchronized(controlLock) {
                if (session != token) return
                // No network migration or mutable lease in a temporary process.
                if (temporary) {
                    if (deadline != 1L) return
                    runningTrial = null
                }
                // Native trial ownership changes on every lease update, even
                // when a replacement has the same numerical deadline.
                val previous = if (desiredLease != deadline || assignedOwner is TrialServiceHost) {
                    assignedEpoch.incrementAndGet()
                    assignedOwner
                } else null
                desiredLease = deadline
                if (deadline != 0L) localGroupsEnabled = false
                // Buffer even before Go exists. This setter never enters the SDK worker.
                runCatching { engine?.setLeaseDeadline(deadline) }.onFailure {
                    if (deadline != 1L) callback?.event(session, LEASE_RESTART)
                }
                previous
            }
            previous?.close()
        }
        override fun stop(session: String) {
            if (session != token) return
            armStopSample(session)
            invalidateAssignedOwner(session, notReady = true)
            leaseDeadline(session, 1L)
            worker.post { stopRoutePoll();adaptivePoll?.let(worker::removeCallbacks);adaptivePoll=null;runCatching { engine?.cancel(); engine?.close() }; finishHost() }
        }
        override fun pulse(session: String, localIdentityConfirmed: Boolean) {
            if (session != token) return
            worker.post { if (session == token && engine?.pulse() == 1L) {
                callback?.event(session, PULSE)
                if (temporary) return@post
                // Permission and location-service changes do not always
                // deliver a network callback. Recheck only SSID-aware rules.
                if (!assignedNetworkPending) engine?.refreshRouteIdentity()
                if (io.syn443.android.BuildConfig.DEBUG) {
                    val owner = assignedEpoch.get()
                    val runtime = engine
                    val update = latestNetwork
                    if (runtime != null && update != null) sampleFinalTcp(session, runtime, update, owner)
                }
                if (!assignedNetworkPending) engine?.netBirdStatus()?.let { callback?.overlayState(session, it) }
                if(routePoll==null)engine?.routeCheckStatus()?.let { callback?.routeState(session, it) }
                // Only the controller can confirm the durable local handoff for this session.
                // Keep the managed proof path independent from this acknowledgement.
                if (!localProofSession || !localIdentityConfirmed) sampleIdentity(session)
                engine?.let {publishAdaptive(session,it)}
            } }
        }
        override fun recheckFinalTcp(session: String, generation: Long, epoch: Long, issuedAt: Long, targetHash: String, armOnly: Boolean) {
            if (android.os.Binder.getCallingUid() != Process.myUid()) return
            if ((armOnly || targetHash.isNotEmpty()) && !FinalTcpRecheck.isDigest(targetHash)) return
            val update = latestNetwork ?: return
            if (update.session != session || update.generation != generation || update.epoch != epoch) return
            val runtime = engine ?: return
            val owner = assignedEpoch.get()
            fun current(): Boolean {
                val now = SystemClock.elapsedRealtime()
                return FinalTcpRecheck.freshResponse(issuedAt, now) &&
                    token == session && engine === runtime && latestNetwork === update &&
                    assignedReady && !assignedNetworkPending && owner == assignedEpoch.get() &&
                    PeerStartGate.liveLease(desiredLease, now)
            }
            // A passive arm request must not occupy the failure-hint slot.
            val queued = if (armOnly) finalArmQueued else finalCheckQueued
            if (!current() || !queued.compareAndSet(false, true)) return
            // Never block a Binder thread on the engine. A newer network, lease or
            // session retires the request even if the worker has already queued it.
            val posted = worker.post {
                try {
                    if (current()) runCatching {
                        if (armOnly) runtime.armFinalTcp(targetHash)
                        else if (targetHash.isEmpty()) runtime.recheckFinalTcp()
                        else {
                            if (io.syn443.android.BuildConfig.DEBUG) {
                                sampleFinalTcp(session, runtime, update, owner)
                                if (!current()) return@runCatching
                            }
                            val admitted = runtime.recheckFinalTcpReserve(targetHash)
                            if (current()) callback?.reserveAdmission(session, generation, epoch, issuedAt, admitted)
                        }
                    }
                } finally {
                    queued.set(false)
                }
            }
            if (!posted) queued.set(false)
        }
        override fun networkChanged(session: String, name: String, index: Int, generation: Long, epoch: Long, measure: Boolean) {
            if (session != token) return
            if (temporary) {
                // A trial cannot move to an unreviewed physical network.
                leaseDeadline(session, 1L)
                runCatching { callback?.event(session, FAILED) }
                return
            }
            val update = NetworkUpdate(session, name, index, generation, epoch, measure)
            invalidateAssignedOwner(session, update = update)
            // Revoke path authority before a possibly blocked SDK worker runs.
            synchronized(controlLock) { invalidateMixedProbes(); runCatching {engine?.invalidateAdaptiveContext()} }
            // Capture this exact update. A runnable leaving the queue concurrently
            // must not pick up a newer interface and reset its sockets twice.
            worker.removeCallbacksAndMessages(networkWork)
            worker.postAtTime({ applyNetwork(update) }, networkWork, SystemClock.uptimeMillis())
        }
        override fun debugFatal(session: String, kind: String) {
            if (!io.syn443.android.BuildConfig.DEBUG || android.os.Binder.getCallingUid() != Process.myUid() ||
                session != token || kind !in setOf("java", "native")) return
            worker.post {
                if (session == token && engine != null) {
                    if (kind == "native") engine?.debugFatal()
                    else throw IllegalStateException("SYN443 synthetic Java failure")
                }
            }
        }
        override fun fencePeerStarts(session: String): Boolean = synchronized(controlLock) {
            if (android.os.Binder.getCallingUid() != Process.myUid() || session != token) false
            else { peerBoundary = Any(); true }
        }

        override fun diagnoseNetBird(session: String, latestStartMs: Long) {
            if (android.os.Binder.getCallingUid() != Process.myUid() || session != token ||
                !assignedReady || assignedNetworkPending || SystemClock.elapsedRealtime() > latestStartMs) return
            val runtime = engine ?: return
            val owner = assignedEpoch.get()
            val boundary = synchronized(controlLock) { peerBoundary }
            val controller = callback ?: return
            if (!peerStartQueued.compareAndSet(false, true)) return
            fun current(): Boolean {
                val now = SystemClock.elapsedRealtime()
                return session == token && runtime === engine && controller === callback && assignedReady &&
                    !assignedNetworkPending && assignedEpoch.get() == owner && now <= latestStartMs &&
                    PeerStartGate.liveLease(desiredLease, now)
            }
            // A blocked SDK worker may delay dispatch. Claim the one-use
            // grant from the original controller only when ready to run.
            // Never wait for the controller under the host control lock.
            val posted = worker.post {
                try {
                    if (current() && runCatching { controller.claimPeerStart(session, latestStartMs) }.getOrDefault(false)) {
                        synchronized(controlLock) {
                            if (peerBoundary === boundary && current()) runCatching { runtime.diagnoseNetBird() }
                        }
                    }
                } finally {
                    peerStartQueued.set(false)
                }
            }
            if (!posted) peerStartQueued.set(false)
        }
        override fun cancelNetBirdDiagnostic(session: String, jobId: String) {
            if (android.os.Binder.getCallingUid() != Process.myUid() || session != token ||
                !NetBirdPresentation.validDiagnosticId(jobId)) return
            // Cancellation only signals a local context and never waits for the SDK.
            engine?.cancelNetBirdDiagnostic(jobId)
        }
        override fun beginRestrictedManagement(session: String?, owner: IBinder?, tag: String?, namespace: String?,
                                               detour: String?, nativeEpoch: Long, scope: String?, deadline: Long,
                                               latestStartMs: Long): IRestrictedManagementCheck? {
            if (android.os.Binder.getCallingUid() != Process.myUid() || session.isNullOrBlank() || owner == null ||
                tag == null || namespace == null || detour == null || scope == null ||
                !RestrictedManagementHost.validRequest(tag, namespace, detour, nativeEpoch, scope) ||
                !RestrictedManagementHost.validWindow(SystemClock.elapsedRealtime(), deadline, latestStartMs)) return null
            return beginManagementCheck(session, owner, deadline, latestStartMs) { runtime ->
                val handle = runtime.newRestrictedManagementCheck(tag, namespace, detour, nativeEpoch, scope, deadline)
                    ?: return@beginManagementCheck null
                object : RestrictedManagementNative {
                    override fun probe() = handle.probe()
                    override fun consume() = handle.consume()
                    override fun cancel() = handle.cancel()
                }
            }
        }
        override fun beginDirectReturn(session: String?, owner: IBinder?, tag: String?, namespace: String?,
                                       origin: String?, address: String?, nativeEpoch: Long, scope: String?,
                                       deadline: Long, latestStartMs: Long,
                                       connected: ParcelFileDescriptor?): IRestrictedManagementCheck? {
            if (connected == null) return null
            try {
                if (android.os.Binder.getCallingUid() != Process.myUid() || session.isNullOrBlank() || owner == null ||
                    tag == null || namespace == null || origin == null || address == null || scope == null ||
                    !RestrictedManagementHost.validDirectRequest(tag, namespace, origin, address, nativeEpoch, scope) ||
                    !RestrictedManagementHost.validWindow(SystemClock.elapsedRealtime(), deadline, latestStartMs)) return null
                val retained = try {
                    ParcelFileDescriptor.dup(connected.fileDescriptor)
                } catch (_: Exception) {
                    return null
                }
                return beginManagementCheck(session, owner, deadline, latestStartMs, retained) { runtime ->
                    val handle = runtime.newDirectReturnCheck(tag, namespace, origin, address, nativeEpoch, scope, deadline)
                        ?: return@beginManagementCheck null
                    object : RestrictedManagementNative {
                        override fun probe() = handle.probe(retained.fd)
                        override fun consume() = handle.consume()
                        override fun cancel() = handle.cancel()
                    }
                }
            } finally {
                runCatching { connected.close() }
            }
        }

        // Both directions compete with assigned checks for one slot. No native
        // work under controlLock. Keep a borrowed fd valid until even a late
        // worker has left JNI, including cancellation before factory return.
        private fun beginManagementCheck(session: String, owner: IBinder, deadline: Long, latestStartMs: Long,
                                         retained: ParcelFileDescriptor? = null,
                                         create: (Runtime) -> RestrictedManagementNative?): IRestrictedManagementCheck? {
            var transferred = false
            try {
                val (runtime, owned) = synchronized(controlLock) {
                    val runtime = engine ?: return null
                    if (session != token || !assignedReady || assignedNetworkPending || desiredLease < deadline ||
                        assignedOwner != null) return null
                    val epoch = assignedEpoch.get()
                    val owned = RestrictedManagementHost(owner, deadline, latestStartMs, managementWorker,
                        current = { engine === runtime && token == session && assignedReady && !assignedNetworkPending &&
                            assignedEpoch.get() == epoch && desiredLease >= deadline },
                        retired = { previous ->
                            runCatching { retained?.close() }
                            synchronized(controlLock) { if (assignedOwner === previous) assignedOwner = null }
                        })
                    assignedOwner = owned
                    transferred = true
                    runtime to owned
                }
                return owned.takeIf { owned.begin { create(runtime) } }
            } finally {
                if (!transferred) runCatching { retained?.close() }
            }
        }
        private fun matchesCandidate(bytes: ByteArray, hash: String): Boolean =
            MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") {
                (it.toInt() and 255).toString(16).padStart(2, '0')
            } == hash

        override fun beginTrialServiceCheck(session: String?, owner: IBinder?, target: String?, candidateHash: String?,
                                            deadline: Long, latestStartMs: Long, candidate: ByteArray?): ITrialServiceCheck? {
            // A remote in-array belongs to this Stub. A local Binder call can
            // alias its caller's buffer, so take a private copy before hashing.
            var received = if (android.os.Binder.getCallingPid() != Process.myPid()) candidate else null
            try {
                if (android.os.Binder.getCallingUid() != Process.myUid() || session.isNullOrBlank() || session != token ||
                    owner == null || target == null || candidateHash == null || candidate == null ||
                    candidate.size !in 1..262_144 ||
                    !TrialServiceHost.validWindow(SystemClock.elapsedRealtime(), deadline, latestStartMs)) return null
                val epoch = assignedEpoch.get()
                if (!assignedReady || assignedNetworkPending) return null
                val bytes = received ?: candidate.copyOf().also { received = it }
                if (!TrialServiceHost.validTarget(target, candidateHash) || !matchesCandidate(bytes, candidateHash)) return null
                val (runtime, owned) = synchronized(controlLock) {
                    val runtime = engine ?: return null
                    val update = latestNetwork ?: return null
                    val lease = desiredLease
                    if (session != token || epoch != assignedEpoch.get() || !assignedReady || assignedNetworkPending || assignedOwner != null ||
                        update.session != session || update.generation <= 0 || update.epoch <= 0 ||
                        lease <= 1L || lease < deadline ||
                        !TrialServiceHost.validWindow(SystemClock.elapsedRealtime(), deadline, latestStartMs)) return null
                    val owned = TrialServiceHost(owner, deadline, latestStartMs, managementWorker,
                        current = { engine === runtime && token == session && assignedReady && !assignedNetworkPending &&
                            latestNetwork === update && assignedEpoch.get() == epoch && desiredLease == lease },
                        retired = { previous -> synchronized(controlLock) { if (assignedOwner === previous) assignedOwner = null } })
                    assignedOwner = owned
                    runtime to owned
                }
                // begin copies the bytes synchronously. Both factory and
                // exchange run on the bounded worker outside the lifecycle lock.
                return owned.takeIf {
                    owned.begin(bytes) {
                        val handle = runtime.newTrialServiceCheck(target, candidateHash, deadline) ?: return@begin null
                        object : TrialServiceNative {
                            override fun exchange(candidate: ByteArray): ByteArray? = handle.exchange(candidate)
                            override fun cancel() = handle.cancel()
                            override fun retired() = handle.retired()
                        }
                    }
                }
            } finally {
                received?.fill(0)
            }
        }

        override fun beginRunningTrialCheck(session: String?, owner: IBinder?, target: String?, candidateHash: String?,
                                            deadline: Long, latestStartMs: Long): ITrialServiceCheck? {
            val caller = android.os.Binder.getCallingPid()
            if (android.os.Binder.getCallingUid() != Process.myUid() || caller <= 0 ||
                session == null || session != token || owner == null || target == null || candidateHash == null ||
                !TrialServiceHost.validTarget(target, candidateHash)) return null
            val (runtime, owned) = synchronized(controlLock) {
                val start = runningTrial ?: return null
                val runtime = engine ?: return null
                val network = start.network
                // startTrial is oneway and its sender PID can be zero. The same
                // platform Binder ties this attempt to the original live controller.
                if (owner !== start.platform.asBinder() || assignedOwner != null || network.session != session ||
                    network.generation <= 0 || network.epoch <= 0 || latestNetwork !== network ||
                    candidateHash != start.hash || deadline > start.deadline || !temporaryCurrent(start) ||
                    !TrialServiceHost.validWindow(SystemClock.elapsedRealtime(), deadline, latestStartMs)) return null
                val owned = TrialServiceHost(owner, deadline, latestStartMs, managementWorker,
                    current = { runningTrial === start && engine === runtime && latestNetwork === network &&
                        temporaryCurrent(start) },
                    retired = { previous -> synchronized(controlLock) { if (assignedOwner === previous) assignedOwner = null } },
                    resultPid = caller)
                assignedOwner = owned
                runtime to owned
            }
            return owned.takeIf {
                owned.beginRunning {
                    val handle = runtime.newRunningTrialCheck(target, candidateHash, deadline) ?: return@beginRunning null
                    object : RunningTrialNative {
                        override fun exchangeRunning(): ByteArray? = handle.exchangeRunning()
                        override fun cancel() = handle.cancel()
                        override fun retired() = handle.retired()
                    }
                }
            }
        }

        override fun prepareAssignedRouteCheck(session: String?, owner: IBinder?, outbound: String?, profileId: String?,
                                               profileRevision: Long, deadline: Long): IAssignedRouteCheck? {
            if (android.os.Binder.getCallingUid() != Process.myUid() || session == null || owner == null ||
                outbound == null || profileId == null || !AssignedRouteHostOwner.validReference(outbound, 1) ||
                !AssignedRouteHostOwner.validReference(profileId, profileRevision) ||
                !AssignedRouteHostOwner.boundedDeadline(SystemClock.elapsedRealtime(), deadline)) return null
            val captured = synchronized(controlLock) {
                val runtime = engine ?: return null
                if (session != token || !assignedReady || assignedNetworkPending || desiredLease < deadline || assignedOwner != null) return null
                runtime to assignedEpoch.get()
            }
            val (runtime, epoch) = captured
            val owned = AssignedRouteHostOwner(owner, profileId, profileRevision, deadline,
                current = { engine === runtime && token == session && assignedReady && !assignedNetworkPending &&
                    assignedEpoch.get() == epoch && desiredLease >= deadline },
                retired = { previous -> synchronized(controlLock) { if (assignedOwner === previous) assignedOwner = null } })
            val admitted = synchronized(controlLock) {
                if (engine !== runtime || token != session || !assignedReady || assignedNetworkPending ||
                    assignedEpoch.get() != epoch || desiredLease < deadline || assignedOwner != null) false
                else { assignedOwner = owned; true }
            }
            if (!admitted) { owned.close(); return null }
            val prepared = owned.prepare {
                val handle = runtime.newAssignedRouteCheck(outbound, profileId, profileRevision, deadline) ?: return@prepare null
                object : AssignedRouteNativeHandle {
                    override fun start() = handle.start()
                    override fun status() = handle.status()
                    override fun cancel() = handle.cancel()
                }
            }
            return owned.takeIf { prepared }
        }
        override fun netBirdView(session: String, request: String) {
            val runtime = engine ?: return
            if (session != token || android.os.Binder.getCallingUid() != Process.myUid()) return
            if (temporary) return
            val view = OverlayViewRequest.parse(request) ?: return
            val network = latestNetwork
            overlayViews.enqueue(view,
                owns = { session == token && engine === runtime && latestNetwork === network },
                ready = { !assignedNetworkPending },
                select = { runtime.netBirdView(request) },
                read = { runtime.netBirdStatus() },
                publish = { raw -> callback?.overlayState(session, raw) },
                remove = { task -> worker.removeCallbacks(task) },
                post = { task, delay -> worker.postDelayed(task, delay) })
        }
        override fun checkRoutes(session:String,request:String) {
            if(session!=token || android.os.Binder.getCallingUid()!=Process.myUid() ||
                temporary || request.length>AddressedStaticHandoff.MAX_FRAME)return
            val receivedAt = SystemClock.elapsedRealtime()
            val ordinaryEpoch: Long
            val authorityEpoch: Long
            val submittedOwner: Runtime?
            synchronized(controlLock) {
                ordinaryEpoch = ordinaryProbeEpoch
                authorityEpoch = assignedEpoch.get()
                submittedOwner = engine.takeIf { session == token && assignedReady && !assignedNetworkPending }
            }
            worker.post {if(session==token) {
                val frame=runCatching {org.json.JSONObject(request)}.getOrNull()
                val addressed = frame?.opt("kind") == AddressedStaticHandoff.KIND
                if(!addressed && request.length>AddressedStaticHandoff.MAX_BODY)return@post
                if(!addressed && frame?.has(RoutePollTask.CANCEL)==true) {
                    val poll=routePoll ?: return@post
                    val runtime=engine ?: return@post
                    if(poll.canCancel(request,runtime,session,ordinaryEpoch,runtime::routeCheckStatus,SystemClock::elapsedRealtime)) {
                        val key = frame.getString(RoutePollTask.CANCEL)
                        val stopped = synchronized(controlLock) {
                            poll === routePoll && runtime === engine && session == token &&
                                ordinaryEpoch == ordinaryProbeEpoch && runtime.cancelStaticRouteRequest(key)
                        }
                        if (stopped) {
                            stopRoutePoll()
                            val ack = org.json.JSONObject().put(RoutePollTask.CANCELLED, key)
                            runCatching { callback?.routeState(session, ack.toString()) }
                        }
                    }
                    return@post
                }
                if(frame?.optString("kind")=="adaptive") {
                    val runtime=engine ?: return@post
                    val command=frame.optString("commandJson")
                    if(command.length !in 1..4096)return@post
                    val parsed=runCatching {org.json.JSONObject(command)}.getOrNull() ?: return@post
                    val start=parsed.opt("command") as? String=="start"
                    if(start && !AdaptiveHandoff.allowed(frame,SystemClock.elapsedRealtime())) {
                        AdaptiveHandoff.rejection(parsed)?.let {rejected->runCatching {callback?.routeState(session,rejected)}}
                        return@post
                    }
                    val accepted=runCatching {runtime.adaptiveCommand(command)}.getOrNull()
                    if(accepted==true && start)adaptivePollUntil=SystemClock.elapsedRealtime()+31_000
                    publishAdaptive(session,runtime,parsed.takeIf { accepted==false && start })
                    return@post
                }
                val mixed = frame?.opt("kind") == "mixed-static"
                val body = if (mixed || addressed) frame?.optJSONObject("check") ?: return@post else frame ?: return@post
                val key = body.opt("request") as? String
                val runtime = engine
                if(key!=null && key.length in 1..80) {
                    val accepted = runtime != null && runCatching {
                        if (addressed) {
                            val envelope = checkNotNull(frame)
                            val wire = AddressedStaticHandoff.payload(request, envelope, receivedAt)
                                ?: return@runCatching false
                            // Serialize the last ownership check and native admission with
                            // network invalidation, lease replacement and Stop.
                            synchronized(controlLock) {
                                session == token && runtime === submittedOwner && runtime === engine &&
                                    ordinaryEpoch == ordinaryProbeEpoch && authorityEpoch == assignedEpoch.get() &&
                                    assignedReady && !assignedNetworkPending &&
                                    AddressedStaticHandoff.allowed(envelope, receivedAt, SystemClock.elapsedRealtime(), desiredLease) &&
                                    runtime.startRouteChecks(wire)
                            }
                        } else if (!mixed) runtime.startRouteChecks(request)
                        else synchronized(controlLock) {
                            session == token && engine === runtime && ordinaryEpoch == ordinaryProbeEpoch &&
                                frame!!.keys().asSequence().toSet() == setOf("kind", "check", AdaptiveHandoff.DEADLINE) &&
                                body.optJSONArray("routes")?.length() == 1 && AdaptiveHandoff.withinDeadline(frame, SystemClock.elapsedRealtime()) &&
                                runtime.startRouteChecks(body.toString()).also { if (it) mixedProbeStarted = true }
                        }
                    }.getOrDefault(false)
                    if (accepted && runtime != null) startRoutePoll(session,key,runtime,ordinaryEpoch.takeUnless { mixed })
                    else callback?.routeState(session,org.json.JSONObject().put("request",key)
                        .put("running",false).put("results",org.json.JSONArray()).toString())
                }
            }}
        }
        override fun cancelRouteChecks(session:String) {
            if(session!=token || android.os.Binder.getCallingUid()!=Process.myUid())return
            worker.post {if(session==token){stopRoutePoll();engine?.cancelRouteChecks()}}
        }
        override fun selectVerifiedRoute(session:String,receipt:String,checkId:String,group:String,previous:String,candidate:String) {
            if(session!=token || android.os.Binder.getCallingUid()!=Process.myUid() ||
                temporary || listOf(receipt,checkId,group,previous,candidate).any {it.length !in 1..64})return
            worker.post {if(session==token) {
                // Only an explicit native false proves rejection. An IPC loss or
                // exception leaves the controller's switch interval in force.
                val selected = runCatching {
                    engine?.selectVerifiedRoute(receipt, checkId, group, previous, candidate)
                }.getOrNull() ?: return@post
                runCatching {callback?.routeSelected(session,receipt,selected)}
            }}
        }
    }
    @Volatile private var callback: IPlatform? = null
    override fun onBind(intent: Intent): IBinder = object : IEngineHost.Stub() {
        override fun pid() = binder.pid()
        override fun invalidateAdaptiveContext(token:String)=binder.invalidateAdaptiveContext(token)
        override fun start(fd: ParcelFileDescriptor, config: String, routeSelection: String, token: String, name: String, index: Int, leaseDeadline: Long, initialGeneration: Long, initialEpoch: Long, localRouteSession: Boolean, platform: IPlatform) {
            binder.start(fd, config, routeSelection, token, name, index, leaseDeadline, initialGeneration, initialEpoch, localRouteSession, platform)
        }
        override fun startTrial(
            fd: ParcelFileDescriptor?, candidate: ByteArray?, candidateHash: String?, token: String?, name: String?,
            index: Int, deadline: Long, initialGeneration: Long, initialEpoch: Long, platform: IPlatform?,
        ) = binder.startTrial(fd, candidate, candidateHash, token, name, index, deadline, initialGeneration, initialEpoch, platform)
        override fun localGroups(session: String) = binder.localGroups(session)
        override fun localActivity(session: String) = binder.localActivity(session)
        override fun selectLocalGroup(session: String, index: Int, member: Int) = binder.selectLocalGroup(session, index, member)
        override fun leaseDeadline(token: String, deadline: Long) = binder.leaseDeadline(token, deadline)
        override fun stop(token: String) = binder.stop(token)
        override fun pulse(token: String, localIdentityConfirmed: Boolean) = binder.pulse(token, localIdentityConfirmed)
        override fun fencePeerStarts(token: String) = binder.fencePeerStarts(token)
        override fun diagnoseNetBird(token: String, latestStartMs: Long) = binder.diagnoseNetBird(token, latestStartMs)
        override fun netBirdView(token: String, request: String) = binder.netBirdView(token, request)
        override fun cancelNetBirdDiagnostic(token: String, jobId: String) = binder.cancelNetBirdDiagnostic(token, jobId)
        override fun beginRestrictedManagement(token: String?, owner: IBinder?, tag: String?, namespace: String?,
                                               detour: String?, nativeEpoch: Long, scope: String?, deadline: Long,
                                               latestStartMs: Long) =
            binder.beginRestrictedManagement(token, owner, tag, namespace, detour, nativeEpoch, scope, deadline, latestStartMs)
        override fun beginDirectReturn(token: String?, owner: IBinder?, tag: String?, namespace: String?,
                                       origin: String?, address: String?, nativeEpoch: Long, scope: String?,
                                       deadline: Long, latestStartMs: Long, connected: ParcelFileDescriptor?) =
            binder.beginDirectReturn(token, owner, tag, namespace, origin, address, nativeEpoch, scope,
                deadline, latestStartMs, connected)
        override fun prepareAssignedRouteCheck(token: String?, owner: IBinder?, outbound: String?, profileId: String?,
                                               profileRevision: Long, deadline: Long) =
            binder.prepareAssignedRouteCheck(token, owner, outbound, profileId, profileRevision, deadline)
        override fun checkRoutes(token:String,request:String)=binder.checkRoutes(token,request)
        override fun cancelRouteChecks(token:String)=binder.cancelRouteChecks(token)
        override fun selectVerifiedRoute(token:String,receipt:String,checkId:String,group:String,previous:String,candidate:String)=
            binder.selectVerifiedRoute(token,receipt,checkId,group,previous,candidate)
        override fun debugFatal(token: String, kind: String) = binder.debugFatal(token, kind)
        override fun recheckFinalTcp(token: String, generation: Long, epoch: Long, issuedAt: Long, targetHash: String, armOnly: Boolean) =
            binder.recheckFinalTcp(token, generation, epoch, issuedAt, targetHash, armOnly)
        override fun networkChanged(token: String, name: String, index: Int, generation: Long, epoch: Long, measure: Boolean) =
            binder.networkChanged(token, name, index, generation, epoch, measure)
        override fun beginTrialServiceCheck(token: String?, owner: IBinder?, target: String?, candidateHash: String?,
                                            deadline: Long, latestStartMs: Long, candidate: ByteArray?) =
            binder.beginTrialServiceCheck(token, owner, target, candidateHash, deadline, latestStartMs, candidate)
        override fun beginRunningTrialCheck(token: String?, owner: IBinder?, target: String?, candidateHash: String?,
                                            deadline: Long, latestStartMs: Long) =
            binder.beginRunningTrialCheck(token, owner, target, candidateHash, deadline, latestStartMs)
    }
    private fun finishHost() {
        routingPlatform?.close()
        routingPlatform = null
        invalidateAssignedOwner(notReady = true)
        runCatching { tun?.close() }; runCatching { lock?.release() }; runCatching { lockFile?.close() }
        Process.killProcess(Process.myPid())
    }
    private fun retireDetachedHost() {
        if (!attachedToLaunch || retirementRequested) return
        retirementRequested = true
        retireUnstarted()
        // A Binder start can win its claim immediately before it publishes
        // the session token. Bound teardown even in that narrow interval.
        Handler(mainLooper).postDelayed({ finishHost() }, 3_000L)
        token?.let { binder.stop(it) }
    }
    override fun onUnbind(intent: Intent): Boolean {
        retireDetachedHost()
        return false
    }
    override fun onDestroy() {
        retireDetachedHost()
        super.onDestroy()
    }
    companion object { const val READY = 1; const val FAILED = 2; const val PULSE = 3; const val INVALID = 4; const val LEASE_RESTART = 5 }
}
