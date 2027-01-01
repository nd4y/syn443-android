package io.syn443.android.vpn

import org.json.JSONObject

import io.syn443.android.support.EffectiveConfig
import io.syn443.android.support.ReadyConfig

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Handler
import android.os.Binder
import android.os.IBinder
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.Process
import android.os.SystemClock
import io.syn443.android.MainActivity
import io.syn443.android.R
import io.syn443.recovery.HandoverRecoveryProbe
import io.syn443.recovery.PhysicalCandidate
import io.syn443.recovery.PhysicalNetworkSelection
import io.syn443.recovery.PhysicalProbeContext
import io.syn443.recovery.PhysicalTransport
import io.syn443.recovery.Recovery
import io.syn443.recovery.RequiredHealthBackoff
import io.syn443.host.HostFence
import io.syn443.host.NativeDispatchOwner.DispatchReceipt
import io.syn443.recovery.LocalTrialLifecycle.Phase as TrialPhase
import io.syn443.recovery.LocalTrialRestoreCheck
import io.syn443.host.NativeBindGuard
import io.syn443.host.NativeRevocationFence
import java.io.File
import java.io.RandomAccessFile
import java.net.NetworkInterface
import java.net.URL
import java.net.HttpURLConnection
import java.util.UUID
import java.util.concurrent.Executors
import javax.net.ssl.HttpsURLConnection
import io.syn443.decision.FailoverAlgorithm
import io.syn443.decision.NetworkMode
import io.syn443.policy.MeasuredBaseline
import io.syn443.policy.Payload
import io.syn443.policy.Policy
import io.syn443.recovery.RouteScope
import io.syn443.policy.Preparation

internal fun admitDeferredFirstTunnel(
    isolationRequired: Boolean, engineHash: String?, activePermit: (String?) -> Boolean,
): Boolean = (engineHash == null && isolationRequired) || activePermit(engineHash)

internal fun allowOptionalRouteProbe(idle: Boolean, powerSave: Boolean, battery: Int): Boolean =
    !idle && !powerSave && battery in 25..100

/** Sole TUN owner, durable intent reconciler and native-process watchdog. Never loads Go. */
class TunnelService : VpnService() {
    private val handler = Handler(Looper.getMainLooper())
    private val checks = Executors.newSingleThreadExecutor()
    private val revocationWorker = Executors.newSingleThreadExecutor()
    private val revocations = NativeRevocationFence(revocationWorker, SystemClock::elapsedRealtime)
    private var refreshAfterRetirement = false
    private val policyWorker = Executors.newSingleThreadExecutor()
    private lateinit var policies: RuntimePolicies
    private lateinit var routeFailureReporter: (AssignedPolicyRuntime.Ticket, String, Long) -> Unit
    private var stopPolicyObservation:(()->Unit)?=null
    private var policyJob: PolicyChecks? = null
    private var measuredBaseline: MeasuredBaseline? = null
    private var policyFetchRunning = false
    private var forcePolicyFetch = false
    private var lastPolicyCheck = -10_000L
    private var nextFastPolicyAdmission = 0L
    private var firstPolicyWakeAt = 0L
    @Volatile private var localRouteSession = false
    private var localMeshConfirmed: String? = null
    private var localTun: LocalTun? = null
    private val localRoutes: LocalRouteRuntime = LocalRouteRuntime(this, handler) {
        if (!destroyed && !retiring && localRouteSession && dispatchReceipt != null &&
            runCatching { localRoutesChanged() }.getOrDefault(true)) {
            retire(false)
        }
    }

    private fun localRoutesChanged() = localRoutes.needsReplacement(recheckPackages = true)
    @Volatile private var runningConfigHash = ""
    private var runningHasSetup=false
    private var runningOverlayMode=""
    @Volatile private var destroyed = false
    private val dnsCallbacks = Executors.newFixedThreadPool(2)
    private val physicalDns = PhysicalDnsQueries()
    private lateinit var store: StateStore
    private lateinit var connectivity: ConnectivityManager
    @Volatile private var network: Network? = null
    @Volatile private var epoch = 0L
    @Volatile private var host: IEngineHost? = null
    private var binding = false
    private var awaitingBindIdentity = false
    @Volatile private var token: String? = null
    private var hostPid = 0
    private var pidIdentity: Long? = null
    private val nativeOwnerFile by lazy { NativeOwnerFile(this) }
    private val probeDnsHistory = ProbeDnsHistory()
    private var tun: ParcelFileDescriptor? = null
        set(value) {
            if (field !== value) probeDnsHistory.clear()
            field = value
        }
    @Volatile private var ready = false
    private var lastPulse = 0L
    private var startAt = 0L
    private var stableSince = 0L
    private var successes = 0
    private var healthJob: PolicyChecks? = null
    private val requiredHealthBackoff = RequiredHealthBackoff()
    private val lateWifiValidation = LateWifiValidation()
    private val handoverRecoveryProbe = HandoverRecoveryProbe()
    private var firstWifi: FirstWifiConfirmation? = null
    private val finalTcpRecheck = FinalTcpRecheck()
    private var reserveWake: FinalTcpRecheck.ReserveWake? = null
    private var wifiConfirmation: WifiReserveConfirmation? = null
    private val networkApplyTiming = NetworkApplyTiming()
    private val finalTcpSamples = FinalTcpObservation()
    private val networkApplyBarrier = NetworkApplyBarrier()
    private var retryHeavy = false
    @Volatile private var retiring = false
    @Volatile private var boundGeneration = -1L
    private var lastProbe = 0L
    private val trialHealth = LocalTrialHealth()
    private val trialController = java.util.concurrent.atomic.AtomicReference<LocalTrialServiceRun.Controller?>()

    /** Bound to the service, not to an engine. The same worker must survive
     * the deliberate gap between native owners for rollback to be possible. */
    internal fun trialControllerAttached(controller: LocalTrialServiceRun.Controller) =
        trialController.get() === controller && controller.service === this && !destroyed &&
            LifecycleAccess.controllerAttached(this)

    internal fun reserveTrialController(
        generation: Long, progress: LocalTrialProgress? = null,
    ): LocalTrialServiceRun.Controller? {
        if (!trialWorker() || generation < 0L || destroyed || !LifecycleAccess.controllerAttached(this) ||
            !Recovery.current(store.checkpoint(), generation)) return null
        val owner = LocalTrialServiceRun.Controller(this, generation, progress)
        if (!trialController.compareAndSet(null, owner)) return null
        if (trialControllerAttached(owner)) return owner
        releaseTrialController(owner)
        return null
    }

    internal fun releaseTrialController(controller: LocalTrialServiceRun.Controller): Boolean {
        if (!trialController.compareAndSet(controller, null)) return false
        // Closing without positive baseline evidence cannot report success.
        controller.progress?.advance(LocalTrialProgress.State.UNVERIFIED)
        return true
    }

    internal fun localTrialPoint(
        controller: LocalTrialServiceRun.Controller, deadlineMs: Long, prepaid: RunningTrialDispatch? = null,
    ): LocalTrialServiceView.Point<io.syn443.host.NativeDispatchOwner.DispatchReceipt>? {
        if (!trialWorker() || !controller.attached()) return null
        // Only a prepaid running check holds the exact handler-issued path
        // and host fence. Use its live veto around volatile observations so
        // two main-queue waits cannot consume the one-second start grant.
        prepaid?.controllerPoint({ store.checkpoint() }) { state ->
            val owner = dispatchReceipt
            if (owner == null || localRouteSession || owner.generation != controller.generation ||
                !dispatchOwner.current(owner, controller.generation) || !controller.attached()) null
            else LocalTrialServiceView.Point(state.generation, epoch, state.desiredOn, owner, runningConfigHash)
        }?.let { return it }
        val checkpoint = store.checkpoint()
        val point = LocalTrialControllerCall.sample(handler, deadlineMs, controller::attached) {
            val receipt = dispatchReceipt
            if (localRouteSession || receipt != null && receipt.generation != controller.generation ||
                receipt == null && (token != null || host != null || retiring || binding)) null
            else LocalTrialServiceView.Point(checkpoint.generation, epoch, checkpoint.desiredOn,
                receipt?.takeIf { dispatchOwner.current(it, controller.generation) }, runningConfigHash)
        } ?: return null
        // Never authorize an effect from a snapshot across Stop or Connect.
        val latest = store.checkpoint()
        return point.takeIf { latest.generation == checkpoint.generation &&
            latest.desiredOn == checkpoint.desiredOn && controller.attached() }
    }
    private var internetHealthy = false
    private var telemetryProbeScope: RouteScope? = null
    private val localWifiReview = PhysicalNetworkSelection.WifiReview()
    private var networkWaitReason = "network_unavailable"
    private data class PendingFailover(val scope: RouteScope, val receipt: String, val decision: RouteDecisionStamp)
    private var pendingFailover: PendingFailover? = null
    private var failoverMeasurements: RouteSnapshot.FailoverMeasurements? = null
    private var adaptiveRoutes:ManagedAdaptiveRoutes?=null
    private data class MixedContext(val scope: RouteScope, val mode: NetworkMode, val overrideUntil: Long, val activationStart: Long?)
    private var mixedContext: MixedContext? = null
    private class MixedReservation(val requestedAt: Long)
    private var mixedAdmission: MixedReservation? = null
    private var mixedManual: Pair<RouteScope, String>? = null
    private var mixedLastStart = -10_000L
    private fun adaptivePolicy():AdaptivePolicyBinding? {
        val state=policies.read()
        if(!state.enrolled)return null
        val envelope=if(state.journal.phase=="applying")state.journal.candidate else state.journal.active
        return policies.adaptiveBinding(envelope,state)?.takeIf {it.contentHash==runningConfigHash}
    }
    private val homeWiFi = HomeWiFiMonitor(SystemClock::elapsedRealtime)
    private val homeWorker = lazy { HomeWiFiWorker { fn -> handler.post { fn() } } }
    private val cellularMode = lazy {
        CellularModeDetector(checks, ControllerProbeBudget.get(this), SystemClock::elapsedRealtime,
            { task -> handler.post { task() } }, ::requiredProbePending)
    }
    private var lastHomeDeadline = 0L
    private val modeChoices = ManagedNetworkMode()
    @Volatile private var modeReport: ManagedNetworkMode.View? = null
    private var appliedMode: NetworkMode? = null
    private var appliedManualExpiry = 0L
    private var manualNativeDeadline = 0L
    private var appliedDetectorExpiry = 0L
    private data class HomeReport(val generation:Long,val epoch:Long,val engine:String,val until:Long)
    @Volatile private var homeReport:HomeReport? = null

    private fun homeScope(binding: AdaptivePolicyBinding?): HomeProofScope? {
        val path = routeScope() ?: return null
        val link = probeContext?.network ?: return null
        if (binding?.homeProof == null || !ready || retiring || !link.validated ||
            link.captive || link.transport != PhysicalTransport.WIFI || network?.networkHandle != link.handle) return null
        return HomeProofScope(path,link.handle,binding.revision,binding.semanticAuthority,binding.boot)
    }

    private fun cellularScope(policy: AdaptivePolicyBinding): CellularModeScope? {
        val grant = policy.cellularDetection ?: return null
        val path = routeScope() ?: return null
        val selected = probeContext?.network ?: return null
        val physical = physicalPathContinuity.currentToken ?: return null
        if (destroyed || retiring || !ownsReadyEngine(path.intent) || pendingReadyNetwork != null ||
            selected.captive || selected.transport != PhysicalTransport.CELLULAR || network?.networkHandle != selected.handle ||
            !Recovery.current(store.checkpoint(), path.intent)) return null
        val families = selectedLinkReport?.takeIf { it.epoch == path.network && it.transport == selected.transport }?.families ?: return null
        if ((listOf(grant.control) + grant.comparisons).any {
                if (it.addressBytes().size == 4) !families.ipv4Address || !families.ipv4Default
                else !families.ipv6Address || !families.ipv6Default
            }) return null
        return CellularModeScope(path, physical, selected.handle, policy.revision, policy.semanticAuthority,
            grant.contentHash, policy.boot, policy.leaseDeadlineElapsed,
            requireHandoffConfirmation = policy.restrictedNetBird != null)
    }

    private val wifiReturn = WifiReturnEvidence()

    private fun CellularModeScope.homeKey() =
        HomeProofScope(route, handle, policyRevision, policyAuthority, boot)

    /** The ready path on either side of an intentional stop. Never infer home
     * from the Wi-Fi name or from a successful public HTTPS response. */
    private fun wifiReturnScope(policy: AdaptivePolicyBinding, previous: CellularModeScope? = null): CellularModeScope? {
        if (policy.restrictedNetBird?.directReturnIPv4 == null ||
            (previous == null && (!peerLaunch.canCheckDirect || replacement != null)) ||
            runningHasSetup || runningOverlayMode != "keyless" || destroyed || retiring) return null
        val grant = policy.cellularDetection ?: return null
        val path = routeScope() ?: return null
        val physical = physicalPathContinuity.currentToken ?: return null
        val selected = network ?: return null
        if (!ownsReadyEngine(path.intent) || !Recovery.current(store.checkpoint(), path.intent) ||
            !WifiReturnBatch.usable(probeContext?.network, liveUnderlayCandidate(selected),
                selectedLinkReport, path.network, selected.networkHandle)) return null
        val until = previous?.homeUntil ?: minOf(homeWiFi.deadline(homeScope(policy)), policy.leaseDeadlineElapsed)
        val result = CellularModeScope(path, physical, selected.networkHandle, policy.revision, policy.semanticAuthority,
            grant.contentHash, policy.boot, policy.leaseDeadlineElapsed, requireHandoffConfirmation = true,
            transport = PhysicalTransport.WIFI, homeUntil = until)
        if (until != 0L && (policy.homeProof == null ||
            !homeWiFi.pinnedForReturn((previous ?: result).homeKey(), until, result.lease))) return null
        if (previous == null && until == 0L && policy.homeProof != null &&
            !homeWiFi.ordinaryForReturn(result.homeKey())) return null
        return result
    }

    private fun wifiBatch(state: RuntimePolicies.Snapshot): WifiReturnBatch? {
        if (!peerLaunch.canCheckDirect || probeContext?.network?.transport != PhysicalTransport.WIFI ||
            !state.enrolled || !state.managed || state.journal.phase != "committed" ||
            state.journal.candidate != null || policyJob != null || !ready || host == null ||
            (startNetworkEpoch != epoch && deliveredReadyNetworkEpoch != epoch)) return null
        val ticket = state.ticket ?: return null
        val policy = policies.adaptiveBinding(state.journal.active, state) ?: return null
        val choice = modeReport ?: return null
        val scope = wifiReturnScope(policy) ?: return null
        val expected = if (scope.homeUntil > 0L) NetworkMode.HOME_WIFI else NetworkMode.WIFI
        if (choice.effective != expected || choice.source != "automatic" || choice.until != 0L ||
            !choice.validAt(SystemClock.elapsedRealtime()) || choice.validUntil != scope.lease ||
            scope.route.activation != ticket.activation || scope.route.config != policy.contentHash ||
            choice.scope != ManagedNetworkMode.Scope(scope.route.intent, scope.route.network, scope.route.engine,
                policy.contentHash, policy.semanticAuthority, policy.boot)) return null
        return WifiReturnBatch(OverlayHandoff.Fence(scope, choice), ticket)
    }

    private fun resumeOverlay(swap: RestrictedReplacement): Boolean {
        val policy = adaptivePolicy() ?: return false
        val before = swap.sourceScope
        if (before.transport != PhysicalTransport.WIFI) return cellularScope(policy)?.let(swap::ready) == true
        val next = wifiReturnScope(policy, before) ?: return false
        if (!swap.ready(next)) return false
        return before.homeUntil == 0L || homeWiFi.resumeAfterReturn(
            before.homeKey(), next.homeKey(), before.homeUntil, before.lease)
    }

    private fun detectedMode(policy: AdaptivePolicyBinding): NetworkMode? {
        val transport = probeContext?.network?.transport ?: return null
        if (transport == PhysicalTransport.WIFI && homeWiFi.deadline(homeScope(policy)) > 0)
            return NetworkMode.HOME_WIFI
        if (transport == PhysicalTransport.CELLULAR && cellularMode.isInitialized())
            cellularMode.value.proof(cellularScope(policy), SystemClock.elapsedRealtime())?.let { return it.mode }
        return transport.adaptiveNetworkMode()
    }

    private fun modeView(policy: AdaptivePolicyBinding, starting:Boolean=false): ManagedNetworkMode.View? {
        val path = routeScope() ?: return null
        val detected = (if (starting) replacement?.targetMode else null) ?: detectedMode(policy) ?: return null
        if ((!starting && !ownsReadyEngine(path.intent)) || destroyed || retiring || !Recovery.current(store.checkpoint(), path.intent)) return null
        val scope = ManagedNetworkMode.Scope(path.intent, path.network, path.engine, policy.contentHash, policy.semanticAuthority, policy.boot)
        return modeChoices.observe(scope, policy.modeSelection, detected, SystemClock.elapsedRealtime(), policy.leaseDeadlineElapsed)
    }

    internal fun requestNetworkMode(stamp: String, mode: String, minutes: Int): Boolean {
        if (stamp != modeReport?.stamp) return false
        return handler.post {
            val policy = adaptivePolicy() ?: return@post
            val view = modeView(policy) ?: return@post
            if (modeChoices.choose(view, stamp, mode, minutes, SystemClock.elapsedRealtime())) adaptiveTick()
        }
    }

    private fun adaptiveMode() = adaptivePolicy()?.let { modeView(it)?.effective }

    private val restrictedWorker = lazy { Executors.newSingleThreadExecutor() }
    private val restrictedChecks = lazy {
        RestrictedManagementScheduler(ControllerProbeBudget.get(this), restrictedWorker.value,
            { delay, task -> handler.postDelayed({ task() }, delay) }, SystemClock::elapsedRealtime,
            ::requiredProbePending)
    }
    private var replacement: RestrictedReplacement? = null
    private var peerLaunch = ManagedPeerLaunch.ORDINARY

    private fun cancelRestrictedCheck() {
        if (restrictedChecks.isInitialized()) restrictedChecks.value.cancel()
    }

    private fun discardReplacement() {
        replacement?.cancel()
        replacement = null
    }

    // Unlike optional exploration, the signed check can run on metered LTE.
    // It cannot compete with an outstanding required health check, control
    // operation, queued network update or an active route measurement.
    private fun tryRestrictedCheck(policy: AdaptivePolicyBinding, routes: ManagedAdaptiveRoutes) {
        val plan = policy.restrictedNetBird ?: return
        val source = peerLaunch
        val choice = modeReport ?: return
        val targetPath = source.candidate(choice, plan.directReturnIPv4 != null) ?: return
        val returning = targetPath == ManagedPeerLaunch.Target.DIRECT
        if (replacement != null ||
            runningHasSetup || runningOverlayMode != "keyless" || requiredProbePending() ||
            (deliveredReadyNetworkEpoch != epoch && startNetworkEpoch != epoch)) return
        val wifi = probeContext?.network?.transport == PhysicalTransport.WIFI
        if (wifi && !returning || !wifi && !cellularMode.isInitialized()) return
        val detector: CellularHandoffEvidence = if (wifi) wifiReturn else cellularMode.value
        fun observedScope() = if (wifi) wifiReturnScope(policy) else cellularScope(policy)
        val scope = observedScope() ?: return
        val address = OverlayHandoff.Fence(scope, choice)
        val now = SystemClock.elapsedRealtime()
        val target = when {
            wifi && scope.homeUntil > 0L -> NetworkMode.HOME_WIFI
            wifi -> NetworkMode.WIFI
            returning -> NetworkMode.CELLULAR
            else -> NetworkMode.CELLULAR_RESTRICTED
        }
        if (detector.handoffProof(scope, now)?.mode != target ||
            routes.restrictedProbeOwner(address, now, returning) == null) return
        val dispatch = dispatchReceipt ?: return
        val owned = hostToken ?: return
        val original = scope.route
        val ticket = policies.read().ticket ?: return
        val lease = LoginController.get(this).captureOverlayLease(original.engine, original.config) ?: return
        val selected = network ?: return
        // A cellular detector may itself have used only IPv6. The separately
        // granted management check requires an actual IPv4 path on this link.
        fun hasReturnPath(): Boolean {
            val link = selectedLinkReport ?: return false
            if (wifi) return WifiReturnBatch.usable(probeContext?.network, liveUnderlayCandidate(selected),
                link, original.network, scope.handle)
            return link.epoch == original.network && link.transport == PhysicalTransport.CELLULAR &&
                link.families.ipv4Address && link.families.ipv4Default &&
                liveUnderlayCandidate(selected)?.transport == PhysicalTransport.CELLULAR
        }
        if (returning && !hasReturnPath()) return
        // This check survives a deliberate stop, when routeScope() no longer
        // has a running token. Never infer continuity from the transport alone.
        fun currentPath(): Boolean {
            if (destroyed || epoch != original.network || physicalPathContinuity.currentToken !== scope.physical ||
                network != selected || selected.networkHandle != scope.handle || !eligibleLiveUnderlay(selected) ||
                (returning && !hasReturnPath()) ||
                (wifi && scope.homeUntil > 0L && !homeWiFi.pinnedForReturn(scope.homeKey(), scope.homeUntil, scope.lease)) ||
                !Recovery.current(store.checkpoint(), original.intent) || !lease.material.available()) return false
            val state = policies.read()
            if (!state.enrolled || !state.managed || state.ticket != ticket || state.journal.phase != "committed" ||
                state.journal.candidate != null || state.journal.activationGeneration != original.activation) return false
            val actual = policies.adaptiveBinding(state.journal.active, state) ?: return false
            return actual.contentHash == original.config && actual.revision == scope.policyRevision &&
                actual.semanticAuthority == scope.policyAuthority && actual.boot == scope.boot &&
                actual.leaseDeadlineElapsed == scope.lease && actual.cellularDetection?.contentHash == scope.grantHash &&
                actual.restrictedNetBird != null
        }
        fun liveOwner(): RestrictedManagementAdmission.Owner? {
            if (peerLaunch != source || replacement != null || adaptiveRoutes !== routes ||
                !Recovery.replacementReady(store.checkpoint(), System.currentTimeMillis()) ||
                !currentPath() || !lease.current() || dispatchReceipt !== dispatch || hostToken !== owned ||
                scope != observedScope() || modeReport != choice || (deliveredReadyNetworkEpoch != epoch && startNetworkEpoch != epoch)) return null
            val native = routes.restrictedProbeOwner(address, SystemClock.elapsedRealtime(), returning) ?: return null
            return RestrictedManagementAdmission.Owner(host ?: return null, address, native.nativeEpoch, native.nativeScope, returning)
        }
        val handoff = OverlayHandoff(SystemClock::elapsedRealtime, { address }, OverlayHandoff.Owner(
            lease, dispatchOwner, dispatch, fence, owned, ticket, { policies.read().ticket }))
        // The handler owns the live route, decision and consent checks. Only
        // immutable captures and volatile snapshots are read by this worker.
        val directSocket = if (!returning) null else DirectManagementSocket(selected, { socket ->
            !destroyed && ready && !retiring && network == selected && epoch == original.network &&
                boundGeneration == original.intent && token == original.engine && runningConfigHash == original.config &&
                hasReturnPath() && protect(socket)
        })
        restrictedChecks.value.schedule(policy, lease.material, detector, handoff, ::liveOwner, directSocket) { permit ->
            val swap = RestrictedReplacement(handoff, permit, lease.material, ::currentPath, SystemClock::elapsedRealtime)
            // Keep a rollback slot, and charge the new engine as a heavy start.
            if (Recovery.replacementReady(store.checkpoint(), System.currentTimeMillis()) && swap.beginStop())
                retire(true, swap)
            else swap.cancel()
        }
    }

    private fun requiredProbePending(): Boolean =
        healthJob != null || policyJob != null ||
            handler.hasCallbacks(earlyProbe) || handler.hasCallbacks(earlyHandoverProbe)

    private fun clearCellularMode() {
        cancelRestrictedCheck()
        if (cellularMode.isInitialized()) cellularMode.value.observe(null)
        wifiReturn.observe(null)
    }

    private fun updateCellularMode(policy: AdaptivePolicyBinding, view: ManagedNetworkMode.View, now: Long,
        detectorTick: Boolean): Long {
        if (probeContext?.network?.transport == PhysicalTransport.WIFI && peerLaunch.canCheckDirect) {
            if (cellularMode.isInitialized()) cellularMode.value.observe(null)
            val wifi = if (view.source == "automatic") wifiReturnScope(policy) else null
            wifiReturn.observe(wifi)
            if (wifi == null) cancelRestrictedCheck()
            return 0L
        }
        val scope = if (view.source == "automatic") cellularScope(policy) else null
        val selected = network
        if (scope == null || selected == null || selected.networkHandle != scope.handle || !eligibleLiveUnderlay(selected)) {
            clearCellularMode()
            return 0L
        }
        val detector = cellularMode.value
        detector.observe(scope)
        // Observe changes immediately, but only start optional work on the
        // heartbeat after policyTick and probe. On ready/handover checkRoutes
        // runs before probe and must not queue a detector ahead of recovery.
        if (detectorTick) detector.schedule(scope, requireNotNull(policy.cellularDetection), bindPhysical = { socket ->
            if (!protect(socket)) false else { selected.bindSocket(socket); true }
        }, current = {
            runCatching {
                adaptivePolicy()?.let(::cellularScope) == scope && network == selected
            }.getOrDefault(false)
        }, completed = { adaptiveTick() })
        return detector.proof(scope, now)?.takeIf { it.mode == NetworkMode.CELLULAR_RESTRICTED }?.until ?: 0L
    }

    private fun updateHomeProof(policy: AdaptivePolicyBinding): Long {
        val scope = homeScope(policy)
        homeWiFi.observe(scope)
        if (scope == null) {homeReport=null;return 0}
        val attempt = homeWiFi.begin(scope)
        if (attempt != null) {
            homeWorker.value.check(attempt,checkNotNull(policy.homeProof),checkNotNull(network)) { verified, observedAt ->
                if (destroyed) return@check
                homeWiFi.observe(homeScope(adaptivePolicy()))
                homeWiFi.finish(attempt,verified,observedAt)
                if (ready && !retiring) adaptiveTick()
            }
        }
        val until=minOf(homeWiFi.deadline(scope),policy.leaseDeadlineElapsed)
        homeReport=HomeReport(scope.path.intent,scope.path.network,scope.path.engine,until)
        return until
    }
    private fun invalidateNativeMode(session: String): Long {
        val runtime = host ?: return -1L
        return revocations.revoke(null) { runtime.invalidateAdaptiveContext(session) }
    }
    private fun adaptiveTick(force:Boolean=false, detectorTick:Boolean=false) {
        if (destroyed || retiring || !ready) return
        val routes=adaptiveRoutes ?: return
        val scope=routeScope() ?: return
        val session=token ?: return
        val policy=adaptivePolicy() ?: run {
            homeWiFi.observe(null);homeReport=null;modeReport=null
            clearCellularMode()
            if (mixedContext != null) {
                mixedContext = null; mixedAdmission = null; mixedManual = null
                RouteSnapshot.clearMixedChecks()
            }
            modeChoices.clear()
            if(lastHomeDeadline>0 || appliedManualExpiry>0 || appliedDetectorExpiry>0) {
                lastHomeDeadline=0L;appliedMode=null;appliedManualExpiry=0L;manualNativeDeadline=0L;appliedDetectorExpiry=0L
                if (invalidateNativeMode(session) < 0) retire(true)
            }
            return
        }
        val deadline=updateHomeProof(policy)
        val initialMode = modeView(policy) ?: run { modeReport = null; clearCellularMode(); return }
        val now=SystemClock.elapsedRealtime()
        val detectorDeadline = updateCellularMode(policy, initialMode, now, detectorTick)
        val view = if (initialMode.source == "automatic" && initialMode.effective == NetworkMode.CELLULAR_RESTRICTED && detectorDeadline <= now)
            modeView(policy) ?: run { modeReport = null; return } else initialMode
        val mode = view.effective
        if (view.source == "automatic" && mode == NetworkMode.CELLULAR_RESTRICTED && detectorDeadline <= now) {
            retire(true)
            return
        }
        val homeWasActive=lastHomeDeadline>0
        if (appliedMode!=null && (appliedMode!=mode || appliedManualExpiry!=view.until) ||
            homeWasActive != (mode == NetworkMode.HOME_WIFI) ||
            homeWasActive && now>=lastHomeDeadline || appliedDetectorExpiry>0 && now>=appliedDetectorExpiry) {
            val epoch = invalidateNativeMode(session)
            if (!Recovery.current(store.checkpoint(), boundGeneration)) { retire(false); return }
            if (!routes.awaitInvalidatedOwner(epoch, SystemClock.elapsedRealtime())) { retire(true);return }
        }
        if (appliedManualExpiry!=view.until || manualNativeDeadline-now<60_000L) {
            manualNativeDeadline=if(view.until>now) minOf(view.until,now+180_000L) else 0L
        }
        appliedMode=mode;appliedManualExpiry=view.until
        lastHomeDeadline=if(mode==NetworkMode.HOME_WIFI)deadline else 0L
        appliedDetectorExpiry = detectorDeadline.takeIf { mode == NetworkMode.CELLULAR_RESTRICTED } ?: 0L
        routes.homeProofUntil=if(mode==NetworkMode.HOME_WIFI && view.until>0) minOf(deadline,view.until) else deadline
        routes.modeOverrideUntil=if(mode!=NetworkMode.HOME_WIFI)maxOf(manualNativeDeadline, minOf(appliedDetectorExpiry, now+180_000L)) else 0L
        modeReport=view.withAutomaticCellularDeadline(appliedDetectorExpiry)
        routes.bind(scope,mode,policy,SystemClock.elapsedRealtime(),physicalPathContinuity.currentToken,view.stamp)
        if(force)routes.force()
        // Missing or stale battery information must not disable mandatory recovery.
        fun canExplore(): Boolean = runCatching {
            if (probeContext?.network?.metered != false) return@runCatching false
            val power = getSystemService(android.os.PowerManager::class.java)
            val battery = getSystemService(android.os.BatteryManager::class.java)
                .getIntProperty(android.os.BatteryManager.BATTERY_PROPERTY_CAPACITY)
            allowOptionalRouteProbe(power.isDeviceIdleMode, power.isPowerSaveMode, battery)
        }.getOrDefault(false)
        val current={
            runCatching {
                !destroyed && !retiring && ready && adaptiveRoutes===routes && token==session &&
                    routeScope()==scope && adaptiveMode()==mode && Recovery.current(store.checkpoint(),scope.intent) &&
                    (adaptivePolicy()?.let {fresh->fresh.boot==policy.boot && fresh.contentHash==policy.contentHash &&
                        fresh.semanticAuthority==policy.semanticAuthority && fresh.revision>=policy.revision}==true)
            }.getOrDefault(false)
        }
        val mixed = MixedContext(scope, mode, view.until, RouteSnapshot.activationStart(scope))
        if (mixedContext != mixed) {
            mixedAdmission = null
            if (mixedContext?.scope == scope && (mixedContext?.mode != mode || mixedContext?.overrideUntil != view.until)) {
                RouteSnapshot.clearMixedChecks()
            }
            mixedContext = mixed
            mixedManual = mixedManual?.takeIf { it.first == scope }
        }
        val tickAt = SystemClock.elapsedRealtime()
        routes.tickBudgeted(tickAt,probeContext?.network?.metered==false,
            canExplore(),current,::canExplore,dueMixedTurn(mixed, tickAt, current)) {command,latest->
            // Storage admission can finish after this callback's service,
            // policy, network or native owner has been replaced. Never borrow
            // a later token to dispatch an old coordinator's command.
            val runtime=host
            if(current() && SystemClock.elapsedRealtime() in 0L..latest && runtime!=null)
                runCatching {runtime.checkRoutes(session,command)}.isSuccess else false
        }
        if(routes.requiresRetirement()) { retire(true); return }
        if (restrictedChecks.isInitialized()) restrictedChecks.value.refresh()
        if (detectorTick && policy.restrictedNetBird != null) tryRestrictedCheck(policy, routes)
    }
    private fun dueMixedTurn(context: MixedContext, now: Long, current: () -> Boolean): ManagedAdaptiveRoutes.MixedTurn? {
        // At least one shared five-second start slot between ordinary starts is
        // available to adaptive recovery, including on policies with many rows.
        mixedAdmission?.let { reservation ->
            if (now - reservation.requestedAt <= 12_000L) return null
            mixedAdmission = null
        }
        if (now - mixedLastStart < 10_000L) return null
        val manual = mixedManual?.second
        val candidate = RouteSnapshot.nextMixedCheck(context.scope, manual, now) ?: return null
        return ManagedAdaptiveRoutes.MixedTurn(candidate, manual) {
            startDueMixedCheck(context, now, current, candidate, manual)
        }
    }
    private fun startDueMixedCheck(context: MixedContext, now: Long, current: () -> Boolean,
                                   candidate: RouteSnapshot.MixedCandidate, manual: String?): Boolean {
        val owner = ControllerProbeBudget.get(this)
        if (!owner.canStart(now, candidate.routine) || !current()) return false
        val admission = MixedReservation(now)
        mixedAdmission = admission
        val queued = owner.request(now, candidate.routine) { outcome ->
            if (mixedAdmission !== admission) return@request
            mixedAdmission = null
            val at = SystemClock.elapsedRealtime()
            if (!outcome.allowed || at !in outcome.observedAtMs..outcome.latestStartMs ||
                mixedContext != context || !current() || RouteSnapshot.activationStart(context.scope) != context.activationStart) return@request
            val session = token ?: return@request
            val runtime = host ?: return@request
            val command = RouteSnapshot.startMixedCheck(context.scope, candidate, at) ?: return@request
            if (manual == candidate.id) mixedManual = null
            mixedLastStart = at
            val frame = JSONObject().put("kind", "mixed-static").put("check", JSONObject(command))
                .put(AdaptiveHandoff.DEADLINE, outcome.latestStartMs)
            runCatching { runtime.checkRoutes(session, frame.toString()) }
        }
        if (!queued && mixedAdmission === admission) mixedAdmission = null
        return queued
    }

    // Native READY can be followed immediately by an adaptive snapshot, before
    // the outstanding underlay update completes. Late reports and queued checks
    // must not borrow a scope for that path until the native receipt arrives.
    private fun routeScope(state: RuntimePolicies.Snapshot? = null) =
        token?.takeIf { pendingReadyNetwork == null }?.let {
            RouteScope(boundGeneration,epoch,(state ?: policies.read()).journal.activationGeneration,it,runningConfigHash)
        }
    private fun failoverWifi(): Boolean = probeContext?.network?.let {
        it.transport == PhysicalTransport.WIFI && it.validated
    } == true
    private fun managedFailoverPolicy(state: RuntimePolicies.Snapshot? = null):io.syn443.policy.Verified? {
        if(!failoverWifi())return null
        val current = state ?: policies.read()
        if(!current.enrolled || current.journal.phase !in setOf("committed","degraded","rolled_back"))return null
        return policies.allowed(current.journal.active,current)?.takeIf {
            it.payload.contentHash==runningConfigHash && "route.failover.v1" in it.payload.requiredCapabilities
        }
    }
    private fun checkRoutes(force:Boolean=false,only:String?=null,activation:Boolean=false,manual:Boolean=false,stamp:String?=null,
        detectorTick:Boolean=false) {
        if(!ready || network==null || pendingReadyNetwork!=null || retiring || !Recovery.current(store.checkpoint(),boundGeneration))return
        val policyState=policies.read()
        val scope=routeScope(policyState) ?: return
        RouteSnapshot.owner(scope)
        if(only!=null) {
            val tag=RouteSnapshot.resolveManualCheck(scope,only,stamp) ?: return
            adaptiveRoutes?.let { routes ->
                // The ordinary heartbeat handles this group under the same fairness and energy budget.
                if (!routes.requestGroupCheck(scope,tag,manual=manual) && RouteSnapshot.isMixedRoute(scope, only)) mixedManual = scope to only
                adaptiveTick()
                return
            }
        }
        if(adaptiveRoutes!=null) {adaptiveTick(force, detectorTick);return}
        val confirmation=RouteSnapshot.confirmingFailover(scope) && failoverWifi()
        val awaitingValidated=only==null && !activation && RouteSnapshot.awaitingValidatedBatch(scope)
        val validatedPolicy=if(awaitingValidated)managedFailoverPolicy(policyState) else null
        if(!force && validatedPolicy==null && !RouteSnapshot.due(if(activation||confirmation)10_000 else 60_000))return
        val activePolicy=when {
            manual || activation -> null
            awaitingValidated -> validatedPolicy
            else -> managedFailoverPolicy(policyState)
        }
        val deferCoolingReserves=activePolicy?.payload?.requiredCapabilities?.contains(Policy.RESERVE_PROBE_COOLDOWN)==true
        val meteredMaintenance = activePolicy != null && probeContext?.network?.metered != false
        val measurement = activePolicy?.let { policies.failoverMeasurementBinding(it.envelope, policyState) }
        RouteSnapshot.request(scope,only,force || activation || confirmation,deferCoolingReserves,
            validatedManagedWifi=validatedPolicy!=null,meteredMaintenance=meteredMaintenance,measurement=measurement,
            assignment=policyState.ticket?.takeIf {
                policyState.enrolled && !localRouteSession && pendingFailover?.scope != scope &&
                    policyState.journal.active != null && policyState.journal.candidate == null &&
                    policyState.journal.phase in setOf("committed", "degraded", "rolled_back")
            })
            ?.let {request->runCatching {host?.checkRoutes(checkNotNull(token),request)}}
    }
    // Handler only. A worker can claim a dispatched start just before a
    // network change. Fence even a capability-only change before epoch++.
    private var peerStartDispatched = false
    internal fun invalidatePeerStarts() {
        // This is also the controller's synchronous intent-change fence.
        trialHealth.clear()
        yieldPeerStarts()
    }

    private fun yieldPeerStarts() {
        if (peerStarts.isInitialized()) peerStarts.value.invalidate()
    }
    private val peerStarts = lazy {
        PeerStartGate(ControllerProbeBudget.get(this), SystemClock::elapsedRealtime, handler::post)
    }

    internal fun requestPeerStart(generation: Long, expectedEpoch: Long, requestedAt: Long,
                                  attached: () -> Boolean): Boolean {
        val runtime = host ?: return false
        val session = token ?: return false
        val physical = network ?: return false
        val config = runningConfigHash
        val lease = appliedLeaseDeadline
        // The host calls current() over Binder. Keep this part free of disk
        // access and Binder calls. Recheck the durable intent on the handler.
        val owner = overlayOwner(session) ?: return false
        fun current() = attached() && overlayOwner(session) === owner && owner.generation == generation &&
            runtime === host && epoch == expectedEpoch && physical == network &&
            pendingReadyNetwork == null && config == runningConfigHash &&
            lease == appliedLeaseDeadline && PeerStartGate.liveLease(lease, SystemClock.elapsedRealtime())
        if (!current()) return false
        return peerStarts.value.request(requestedAt, ::current, ready = {
            !requiredProbePending() && Recovery.current(store.checkpoint(), generation) &&
                OverlaySnapshot.acceptsPeerStart(generation, expectedEpoch)
        }) { latest ->
            peerStartDispatched = true
            runtime.diagnoseNetBird(session, latest)
        }
    }

    internal fun cancelNetBirdDiagnostic(generation: Long, jobId: String): Boolean {
        if (!ownsReadyEngine(generation)) return false
        val session = token ?: return false
        return handler.post {
            if (ownsReadyEngine(generation) && session == token)
                runCatching { host?.cancelNetBirdDiagnostic(session, jobId) }
        }
    }
    internal fun postRouteJob(job: AddressedRouteJobs.Job, cancel: Boolean, attached: () -> Boolean): Boolean {
        val generation = job.scope.intent
        if (!ownsReadyEngine(generation) || token != job.scope.engine) return false
        return handler.post {
            val jobs = AddressedRouteJobs
            val session = job.scope.engine
            runCatching {
                val engine = host
                if (engine == null || !attached() || !ownsReadyEngine(generation) || network == null ||
                    !Recovery.current(store.checkpoint(), generation) || routeScope() != job.scope) {
                    jobs.finish(job, "stale")
                    return@post
                }
                val adaptive = adaptiveRoutes
                if (cancel) {
                    if (!jobs.cancelling(job)) return@post
                    if (adaptive != null) {
                        val accepted = adaptive.cancelManual(job.scope, job.ticket, SystemClock.elapsedRealtime()) {
                            engine.checkRoutes(session, it)
                        }
                        if (!accepted) jobs.cancellationRefused(job)
                    } else {
                        val key = jobs.pendingCancellation(job) ?: return@post jobs.finish(job, "stale")
                        engine.checkRoutes(session, JSONObject().put(RoutePollTask.CANCEL, key).toString())
                    }
                } else {
                    val tag = jobs.begin(job) ?: return@post
                    val now = SystemClock.elapsedRealtime()
                    if (now - job.since !in 0L..5_000L) return@post jobs.finish(job, "stale")
                    if (adaptive != null) {
                        val accepted = adaptive.requestAddressedManual(job.scope, tag, job.ticket,
                            now, job.since) { result -> jobs.finish(job, result) }
                        if (accepted) adaptiveTick() else jobs.finish(job, "rejected")
                    } else {
                        val request = jobs.staticBatch(job) ?: return@post jobs.finish(job, "rejected")
                        val latestStart = minOf(job.since + 5_000L,
                            now + io.syn443.decision.AdaptiveProbeBudget.MAX_HANDOFF_MS)
                        val frame = JSONObject().put("kind", AddressedStaticHandoff.KIND)
                            .put("check", JSONObject(request)).put(AdaptiveHandoff.DEADLINE, latestStart)
                        engine.checkRoutes(session, frame.toString())
                    }
                }
            }.onFailure { jobs.finish(job, "stale") }
        }
    }

    internal fun cancelManualAdaptiveCheck(generation:Long,ticket:String):Boolean {
        if(!ownsReadyEngine(generation) || !RouteSnapshot.canCancelAdaptiveManual(generation,ticket))return false
        val session=token ?: return false
        return handler.post {
            if(ownsReadyEngine(generation) && session==token && Recovery.current(store.checkpoint(),generation))
                routeScope()?.let { scope ->
                    adaptiveRoutes?.cancelManual(scope,ticket,SystemClock.elapsedRealtime()) { command ->
                        runCatching {host?.checkRoutes(session,command)}
                    }
                }
        }
    }
    internal fun ownsReadyEngine(generation: Long): Boolean =
        ready && !retiring && !destroyed && token != null && boundGeneration == generation

    private fun <T> withLocalRouteHost(denied: T, request: (IEngineHost, String, () -> Boolean) -> T): T {
        val session = token ?: return denied
        val owner = host ?: return denied
        val generation = boundGeneration
        val observedEpoch = epoch
        fun current() = localRouteSession && ownsReadyEngine(generation) && session == token && owner === host &&
            observedEpoch == epoch && network != null && pendingReadyNetwork == null && appliedLeaseDeadline == 0L &&
            Recovery.current(store.checkpoint(), generation) && !policies.managed()
        return runCatching {
            if (!current()) return denied
            val result = request(owner, session, ::current)
            if (current()) result else denied
        }.getOrDefault(denied)
    }

    internal fun localRouteStatus(plan: LocalRoutePlan): LocalRouteReadback? =
        withLocalRouteHost<LocalRouteReadback?>(null) { owner, session, _ ->
            val groups = org.json.JSONArray(owner.localGroups(session) ?: "[]")
            localRoutes.readback(plan, groups, owner.localActivity(session).orEmpty()) { launched ->
                store.subscriptionStatus(plan, running = true, active = launched)
            }
        }

    internal fun commitLocalGroup(generation: Long, digest: String, index: Int, before: Int, member: Int): LocalRoutePlan? =
        withLocalRouteHost<LocalRoutePlan?>(null) { owner, session, current ->
            if (index < 0 || generation != boundGeneration) return@withLocalRouteHost null
            LocalGroupCommit.apply(before, member, current,
                selected = { LocalGroupCommit.selected(owner.localGroups(session) ?: "[]", index) },
                switch = { choice -> owner.selectLocalGroup(session, index, choice) },
                persist = { store.chooseLocalGroup(digest, generation, index, member, this, current) },
                reload = {
                    handler.post {
                        if (session == token && owner === host && ownsReadyEngine(generation) && localRouteSession &&
                            Recovery.current(store.checkpoint(), generation) && !policies.managed()) {
                            refreshAfterRetirement = true
                            retire(false)
                        }
                    }
                })
        }

    private fun networkApplyOwner(now: Long, includeStarted: Boolean = false): NetworkApplyTiming.Owner? {
        val session = token ?: return null
        val generation = boundGeneration
        val currentEpoch = epoch
        val leaseDeadline = appliedLeaseDeadline
        if (!ownsReadyEngine(generation) || host == null || network == null ||
            (currentEpoch != deliveredReadyNetworkEpoch && !(includeStarted && currentEpoch == startNetworkEpoch)) ||
            (leaseDeadline > 0 && now >= leaseDeadline) || !Recovery.current(store.checkpoint(), generation)) return null
        return NetworkApplyTiming.Owner(session, generation, currentEpoch)
    }

    internal fun nativeNetworkApplyTiming(consent: Any): NetworkApplyTiming.Sample? {
        if (!ownsReadyEngine(boundGeneration)) return null
        return store.serialized {
            val now = SystemClock.elapsedRealtime()
            networkApplyTiming.read(networkApplyOwner(now), consent, now)
        }
    }

    // Initial READY owns the start network without a networkChanged delivery.
    // Never use that exception for network-apply acknowledgements or timing.
    private fun tcpSampleOwner(now: Long): NetworkApplyTiming.Owner? =
        if (pendingReadyNetwork == null) networkApplyOwner(now, includeStarted = true) else null

    internal fun finalTcpObservation(generation: Long, networkEpoch: Long): JSONObject? {
        if (!io.syn443.android.BuildConfig.DEBUG || !ownsReadyEngine(generation)) return null
        return store.serialized {
            val now = SystemClock.elapsedRealtime()
            finalTcpSamples.read(tcpSampleOwner(now), generation, networkEpoch, now)
        }
    }

    private fun trialWorker() = Looper.myLooper() != Looper.getMainLooper() &&
        !Thread.currentThread().name.startsWith("Binder:") && Binder.getCallingPid() == Process.myPid() &&
        !Thread.currentThread().isInterrupted

    private fun <T> awaitTrial(reply: java.util.concurrent.CompletableFuture<T>, deadline: Long): T? = try {
        val remaining = minOf(1_000L, deadline - SystemClock.elapsedRealtime())
        if (remaining <= 0L) null else reply.get(remaining, java.util.concurrent.TimeUnit.MILLISECONDS)
    } catch (_: InterruptedException) {
        Thread.currentThread().interrupt()
        null
    } catch (_: Exception) { null }

    /** Read handler-confined identities only here. CompletableFuture publishes the
     * immutable references. The HTTP thread observes revocation via the volatile
     * applied owner and the native and host fences, never via dispatchReceipt. */
    private inner class TrialPath(
        val receipt: io.syn443.host.NativeDispatchOwner.DispatchReceipt,
        val runtime: IEngineHost, val owned: HostFence.Token, val applied: NetworkApplyTiming.Owner,
        val physical: Network, val path: PhysicalPathToken, val context: PhysicalProbeContext,
        val hash: String, val lease: Long,
    ) {
        fun current() = host === runtime && overlayOwner(applied.session) === applied && !localRouteSession &&
            network == physical && probeContext === context && physicalPathContinuity.currentToken === path &&
            runningConfigHash == hash && appliedLeaseDeadline == lease && dispatchOwner.running(receipt, owned) &&
            fence.snapshot().let { it.phase == HostFence.Phase.RUNNING && it.token === owned }

        fun sameUnderlay() = liveUnderlayCandidate(physical) == context.network
    }

    private fun trialPath(): TrialPath? {
        val receipt = staticManagedReceipt ?: return null
        if (dispatchReceipt !== receipt || localRouteSession || pendingReadyNetwork != null) return null
        val applied = overlayOwner(token ?: return null) ?: return null
        val physical = network ?: return null
        val context = probeContext ?: return null
        if (applied.generation != receipt.generation || !context.network.validated ||
            context.network.captive || context.network.handle != physical.networkHandle) return null
        return TrialPath(receipt, host ?: return null, hostToken ?: return null, applied, physical,
            physicalPathContinuity.currentToken ?: return null, context, runningConfigHash, appliedLeaseDeadline)
    }

    private fun captureTrialPath(deadline: Long): TrialPath? {
        val snapshot = java.util.concurrent.CompletableFuture<TrialPath?>()
        if (!handler.post { snapshot.complete(trialPath()) }) return null
        return awaitTrial(snapshot, deadline)
    }

    /** Observe the existing tunnel only. No probe, budget reservation or native work. */
    internal fun captureLocalTrialRuntime(attached: () -> Boolean): LocalTrialRuntime? {
        if (!trialWorker() || !attached()) return null
        val captured = captureTrialPath(SystemClock.elapsedRealtime() + 1_000L) ?: return null
        fun live() = trialWorker() && attached() && LifecycleAccess.localRouteOwner(captured.applied.generation) === this &&
            captured.current()
        if (!live()) return null
        val login = LoginController.get(this)
        return LocalTrialRuntime.capture(captured.receipt, captured.applied, captured.hash, captured.lease,
            trialHealth, login.assignedRuntime, login::loginIntent, { store.checkpoint() },
            SystemClock::elapsedRealtime, System::currentTimeMillis, ::live, captured::sameUnderlay)
    }
    private class TrialCheckGrant(
        val latestStartMs: Long, val current: () -> Boolean, val confirmed: () -> Boolean,
    )

    /** Only the baseline check can spend a launch on the candidate. A running
     * candidate must still leave a launch available for restoring service. */
    private fun authorizeTrialService(
        request: LocalTrialPreflight.Request, attached: () -> Boolean, slots: Int,
        sameOwner: () -> Boolean, sameUnderlay: () -> Boolean,
    ): TrialCheckGrant? {
        val deadline = request.deadlineMs
        val budget = ControllerProbeBudget.get(this)
        val login = LoginController.get(this)
        val assigned = login.assignedRuntime
        val view = runCatching { assigned.read(login.loginIntent()) }.getOrNull() ?: return null
        val permit = view.permit ?: return null
        val journal = view.state.journal
        val active = journal.active ?: return null
        if (permit.offlineOnly || permit.deadlineElapsed != request.leaseDeadlineMs || view.state.time?.boot != request.boot ||
            journal.phase != "committed" || journal.candidate != null || journal.desired != active ||
            journal.lastGood != active || journal.activationGeneration != request.activation) return null

        // No disk or system-service lookup on the polling path. The applied
        // network receipt changes even when a handle is reused after handover.
        fun current(): Boolean = trialWorker() && attached() && !budget.invalidated() &&
            SystemClock.elapsedRealtime() in request.startedMs until deadline &&
            assigned.hasDiagnosticPermit(permit) && sameOwner()
        // The immutable permit checks the current boot in allowed(). File
        // reads and the live network veto run only at effect boundaries.
        fun confirmed(): Boolean = runCatching {
            if (!current()) return@runCatching false
            val checkpoint = store.checkpoint()
            if (!Recovery.current(checkpoint, request.generation) ||
                !Recovery.replacementReady(checkpoint, System.currentTimeMillis(), slots = slots)) return@runCatching false
            val intent = login.loginIntent()
            if (assigned.read(intent) !== view) return@runCatching false
            val payload = assigned.allowed(intent, active)?.payload ?: return@runCatching false
            payload.operation == "configure" && payload.contentHash == request.baselineHash &&
                payload.algorithmRevision != Policy.ADAPTIVE_ALGORITHM &&
                sameUnderlay() && current()
        }.getOrDefault(false)

        if (!current() || !budget.awaitInitial(minOf(1_000L, deadline - SystemClock.elapsedRealtime())) ||
            !confirmed()) return null
        val latestStartMs = LocalTrialProbeAdmission.reserve(
            budget, request.startedMs, deadline, ::current, ::confirmed, ::awaitTrial,
        ) ?: return null

        return TrialCheckGrant(latestStartMs, ::current, ::confirmed)
    }

    private fun validTrialRequest(request: LocalTrialPreflight.Request, attached: () -> Boolean): Boolean {
        val deadline = request.deadlineMs
        if (!trialWorker() || !attached() || request.startedMs < 0 || deadline !in 1L..io.syn443.decision.Decision.MAX_TIME ||
            deadline - request.startedMs !in 1L..20_000L || SystemClock.elapsedRealtime() !in request.startedMs until deadline ||
            request.leaseDeadlineMs < deadline || request.baselineHash.isEmpty() || request.boot < 0) return false
        return true
    }

    /** Capture on the controller, wait and dispatch only on the caller's worker.
     * Budget completion never sends a request, even if the caller has gone away. */
    internal fun prepareTrialService(
        request: LocalTrialPreflight.Request, attached: () -> Boolean,
    ): TrialServiceDispatch? {
        if (!validTrialRequest(request, attached)) return null
        val deadline = request.deadlineMs
        val receipt = request.owner as? io.syn443.host.NativeDispatchOwner.DispatchReceipt ?: return null
        val captured = captureTrialPath(deadline) ?: return null
        if (captured.receipt !== receipt || receipt.generation != request.generation ||
            captured.applied.epoch != request.networkEpoch || captured.hash != request.baselineHash ||
            captured.lease != request.leaseDeadlineMs) return null
        val grant = authorizeTrialService(request, attached, 2, captured::current, captured::sameUnderlay) ?: return null
        val latestStartMs = grant.latestStartMs
        val session = captured.applied.session
        val used = java.util.concurrent.atomic.AtomicBoolean()
        return TrialServiceDispatch(current = grant.current, begin = { owner, candidate ->
            if (!used.compareAndSet(false, true) || candidate.size !in 1..262_144 || !grant.confirmed() ||
                !TrialServiceHost.validWindow(SystemClock.elapsedRealtime(), deadline, latestStartMs)) null
            else captured.runtime.beginTrialServiceCheck(session, owner, request.url, request.candidateHash,
                deadline, latestStartMs, candidate)
        }, confirmed = grant.confirmed)
    }

    /** A temporary host never becomes the ready managed host. The private
     * transaction also checks the platform Binder and running candidate hash. */
    private inner class RunningTrialPath(
        val runtime: IEngineHost, val owned: HostFence.Token, val session: String,
        val receipt: io.syn443.host.NativeDispatchOwner.DispatchReceipt, val physical: Network,
        val path: PhysicalPathToken, val context: PhysicalProbeContext,
        val request: LocalTrialPreflight.Request, val trialDeadline: Long,
    ) {
        fun current() = !ready && !retiring && !destroyed && !localRouteSession &&
            pendingReadyNetwork == null && token == session && host === runtime &&
            boundGeneration == request.generation && epoch == request.networkEpoch &&
            network == physical && probeContext === context && physicalPathContinuity.currentToken === path &&
            runningConfigHash == request.candidateHash && appliedLeaseDeadline == trialDeadline &&
            dispatchOwner.running(receipt, owned) &&
            fence.snapshot().let { it.phase == HostFence.Phase.RUNNING && it.token === owned }

        fun sameUnderlay() = liveUnderlayCandidate(physical) == context.network
    }

    private fun runningTrialPath(request: LocalTrialPreflight.Request, trialDeadline: Long): RunningTrialPath? {
        val receipt = dispatchReceipt ?: return null
        val physical = network ?: return null
        val context = probeContext ?: return null
        if (staticManagedReceipt != null || receipt !== request.owner || receipt.generation != request.generation ||
            !context.network.validated || context.network.captive || context.network.handle != physical.networkHandle ||
            SystemClock.elapsedRealtime() !in request.startedMs until request.deadlineMs) return null
        return RunningTrialPath(host ?: return null, hostToken ?: return null, token ?: return null, receipt,
            physical, physicalPathContinuity.currentToken ?: return null, context, request, trialDeadline)
            .takeIf { it.current() }
    }

    internal fun prepareRunningTrialService(
        request: LocalTrialPreflight.Request, trialDeadline: Long, attached: () -> Boolean,
    ): RunningTrialDispatch? {
        if (!validTrialRequest(request, attached) || request.candidateHash == request.baselineHash ||
            request.deadlineMs > trialDeadline || trialDeadline >= request.leaseDeadlineMs) return null
        val snapshot = java.util.concurrent.CompletableFuture<RunningTrialPath?>()
        if (!handler.post { snapshot.complete(runningTrialPath(request, trialDeadline)) }) return null
        val captured = awaitTrial(snapshot, request.deadlineMs) ?: return null
        val grant = authorizeTrialService(request, attached, 1, captured::current, captured::sameUnderlay) ?: return null
        return RunningTrialDispatch.fromEngine(captured.runtime, captured.session, platform, request,
            grant.latestStartMs, grant.current, grant.confirmed)
    }

    /** Read-only worker capture of an existing ready runtime. No Binder/native
     * call occurs on main, under StateStore, or under a lifecycle lock. */
    internal fun assignedRouteDiagnosticEngine(
        authority: AssignedRouteDiagnosticAuthority, attached: () -> Boolean,
    ): AssignedRouteDiagnosticEngine? {
        require(Looper.myLooper() != Looper.getMainLooper() && !Thread.currentThread().name.startsWith("Binder:") &&
            Binder.getCallingPid() == Process.myPid())
        data class Captured(val runtime: IEngineHost, val scope: RouteScope, val network: Network)
        val result = java.util.concurrent.CompletableFuture<Captured?>()
        if (!handler.post {
            val runtime = host
            val session = token
            val physical = network
            val scope = session?.let { RouteScope(boundGeneration, epoch, authority.activation, it, runningConfigHash) }
            result.complete(if (runtime != null && scope != null && physical != null && attached() &&
                ownsReadyEngine(scope.intent) && pendingReadyNetwork == null && authority.resolve(scope, SystemClock.elapsedRealtime()))
                Captured(runtime, scope, physical) else null)
        }) return null
        val captured = runCatching { result.get(1, java.util.concurrent.TimeUnit.SECONDS) }.getOrNull() ?: return null
        fun current(): Boolean = attached() && host === captured.runtime && token == captured.scope.engine &&
            ownsReadyEngine(captured.scope.intent) && epoch == captured.scope.network && network == captured.network &&
            pendingReadyNetwork == null && runningConfigHash == captured.scope.config &&
            Recovery.current(store.checkpoint(), captured.scope.intent)
        if (!current() || !authority.resolve(captured.scope, SystemClock.elapsedRealtime())) return null
        return AssignedRouteDiagnosticEngine(captured.scope, ::current) { owner, deadline ->
            if (!current() || !authority.resolve(captured.scope, SystemClock.elapsedRealtime())) null
            else captured.runtime.prepareAssignedRouteCheck(captured.scope.engine, owner, authority.permit.route.outboundTag,
                authority.permit.route.profileId, authority.permit.route.profileRevision, deadline)
        }
    }

    /** Explicit preview only, under the live intent and committed assignment. */
    internal fun advisoryTargets(result: (List<RouteAdvisoryTarget>) -> Unit): Boolean = handler.post {
        var targets = emptyList<RouteAdvisoryTarget>()
        withAdvisoryAssignment { routes, scope, assignment, now ->
            targets = routes.advisoryCandidates(scope, assignment.revision, now).map { RouteAdvisoryTarget(it, assignment) }
        }
        result(targets)
    }

    /** Rechecks the exact owner immediately before consuming authorization and resetting one advisory score. */
    internal fun applyAdvisoryReset(
        target: RouteAdvisoryTarget,
        authorize: (() -> Boolean) -> Boolean,
        result: (Boolean) -> Unit,
    ): Boolean = handler.post {
        var applied = false
        withAdvisoryAssignment { routes, scope, assignment, now ->
            if (scope == target.route.scope && target.matches(assignment)) {
                applied = routes.resetAdvisory(target.route, now, authorize)
            }
        }
        result(applied)
    }

    private fun withAdvisoryAssignment(
        action: (ManagedAdaptiveRoutes, RouteScope, AdvisoryAssignment, Long) -> Unit,
    ) {
        if (!ownsReadyEngine(boundGeneration) || network == null || pendingReadyNetwork != null) return
        val routes = adaptiveRoutes ?: return
        val login = LoginController.get(this)
        store.effectCurrent(boundGeneration) {
            login.assignedRead { intent ->
                val assignment = login.assignedRuntime.advisoryAssignment(intent, runningConfigHash) ?: return@assignedRead
                val session = token ?: return@assignedRead
                val scope = RouteScope(boundGeneration, epoch, assignment.activation, session, runningConfigHash)
                action(routes, scope, assignment, SystemClock.elapsedRealtime())
            }
        }
    }

    /** A selector result belongs to the applied network, not merely to a
     * Network handle that Android can retain across a handover. This path
     * only reads the enrolled authority and already completed measurements. */
    internal fun runtimeRouteSelection(
        generation: Long, networkEpoch: Long, physicalHandle: Long, envelope: String,
    ): RuntimeRouteEvidence? {
        val session = token ?: return null
        val owner = overlayOwner(session) ?: return null
        val runtime = host ?: return null
        val hash = runningConfigHash
        fun current() = !localRouteSession && owner.generation == generation && owner.epoch == networkEpoch &&
            host === runtime && overlayOwner(session) === owner && network?.networkHandle == physicalHandle &&
            runningConfigHash == hash
        if (!current() || physicalHandle <= 0 || envelope.isEmpty() || hash.isEmpty()) return null
        val login = LoginController.get(this)
        return login.assignedRead { intent ->
            if (intent.phase != io.syn443.identity.LoginPhase.POLICY_CACHED) return@assignedRead null
            val assigned = login.assignedRuntime
            val view = assigned.read(intent)
            val journal = view.state.journal
            if (journal.active != envelope || journal.candidate != null ||
                journal.phase !in setOf("committed", "degraded", "rolled_back")) return@assignedRead null
            val active = assigned.allowed(intent, envelope) ?: return@assignedRead null
            if (active.envelope != envelope || active.payload.operation != "configure" ||
                active.payload.contentHash != hash || !current()) return@assignedRead null
            val scope = RouteScope(generation, networkEpoch, journal.activationGeneration, session, hash)
            RouteSnapshot.runtimeRouteSelection(scope, assigned.ticket(intent))?.takeIf {
                assigned.read(intent) === view && current()
            }
        }
    }

    internal fun routeCooldownRows(generation: Long, networkEpoch: Long): org.json.JSONArray? {
        if (!ownsReadyEngine(generation) || epoch != networkEpoch) return null
        val before = policies.read()
        val scope = routeScope(before) ?: return null
        val policy = managedFailoverPolicy(before) ?: return null
        if (scope.intent != generation || scope.network != networkEpoch ||
            Policy.RESERVE_PROBE_COOLDOWN !in policy.payload.requiredCapabilities) return null
        val rows = RouteSnapshot.cooldownRows(scope) ?: return null
        val after = policies.read()
        return rows.takeIf {
            ownsReadyEngine(generation) && routeScope(after) == scope && before.ticket == after.ticket &&
                managedFailoverPolicy(after)?.envelope == policy.envelope
        }
    }

    internal fun readyConfigurationHash(generation: Long): String? =
        runningConfigHash.takeIf { it.isNotEmpty() && ownsReadyEngine(generation) && it == runningConfigHash }

    @Volatile private var selectedLinkReport: PhysicalLinkReport? = null
    private fun reviewOverlayLink() {
        val observation = network?.let { networkObservations[it] }
        val path = probeContext
        val link = if (path != null && path.network.handle == network?.networkHandle) {
            observation?.families?.let { PhysicalLinkReport(epoch, path.network, it) }
        } else null
        selectedLinkReport = wifiNotice.refresh(link, observation?.localPrefixes)
    }

    private fun clearOverlayRoutes() {
        wifiNotice.clear()
        selectedLinkReport = selectedLinkReport?.withOverlay(null, null)
    }

    internal fun warnsAboutWifiOverlap(status: JSONObject): Boolean =
        wifiNotice.visible(status) { owner, configuration, link ->
            !destroyed && !retiring && dispatchReceipt === owner && selectedLinkReport === link &&
                epoch == link.epoch && runningConfigHash == configuration &&
                probeContext?.network?.transport == PhysicalTransport.WIFI && network != null &&
                Recovery.current(store.checkpoint(), owner.generation)
        }

    private fun finalTcpOwner(policy: RuntimePolicies.Snapshot, count: Int, synthetic: Boolean): FinalTcpRecheck.Owner? {
        val path = probeContext?.network ?: return null
        val scope = routeScope(policy) ?: return null
        val link = selectedLinkReport ?: return null
        if (!ownsReadyEngine(scope.intent) || host == null || network?.networkHandle != path.handle ||
            link.epoch != scope.network || link.transport != path.transport ||
            !PeerStartGate.liveLease(appliedLeaseDeadline, SystemClock.elapsedRealtime())) return null
        return finalTcpRecheck.capture(scope, policy, path, count,
            synthetic = synthetic, activating = policyJob != null)
    }

    // The same physical Wi-Fi may have carried unsuccessful probes for several
    // cycles before Android validates it. Only refresh a live managed owner.
    private fun lateWifiOwner(policy: RuntimePolicies.Snapshot, now: Long): NetworkApplyTiming.Owner? {
        val scope = routeScope(policy) ?: return null
        val ticket = policy.ticket ?: return null
        val path = probeContext?.network ?: return null
        if (path.validated || path.captive || path.transport != PhysicalTransport.WIFI ||
            path.handle != network?.networkHandle || scope.engine.isEmpty() || scope.config.isEmpty() ||
            !ownsReadyEngine(scope.intent) || !Recovery.current(store.checkpoint(), scope.intent) ||
            host == null || policyJob != null || runningHasSetup || runningOverlayMode.isNotEmpty() ||
            !policy.managed || !policy.enrolled || policy.journal.phase != "committed" ||
            policy.journal.active.isNullOrEmpty() || policy.journal.candidate != null ||
            ticket.activation != scope.activation || !PeerStartGate.liveLease(appliedLeaseDeadline, now)) return null
        return NetworkApplyTiming.Owner(scope.engine, scope.intent, scope.network)
    }

    private fun refreshLateWifi(next: PhysicalProbeContext?, pathChanged: Boolean): Boolean {
        val now = SystemClock.elapsedRealtime()
        if (pathChanged) {
            lateWifiValidation.pathChanged(next, now)
            return false
        }
        if (probeContext?.network?.transport != PhysicalTransport.WIFI ||
            probeContext?.network?.validated != false || next?.network?.validated != true) return false
        val policy = policies.read()
        val owner = if (internetHealthy || store.read().optString("phase") != "Recovering" ||
            !runCatching { policies.internetChecks(runningConfigHash).singleOrNull()?.let {
                it.required && it.type == "https_204"
            } == true }.getOrDefault(false)) null else lateWifiOwner(policy, now)
        return lateWifiValidation.validated(probeContext, next, owner, policy.journal.activationGeneration, now)
    }

    private fun handoverRecoveryScope(): HandoverRecoveryProbe.Scope? {
        val transport = selectedLinkReport?.transport ?: return null
        if (transport != PhysicalTransport.WIFI && transport != PhysicalTransport.CELLULAR) return null
        return HandoverRecoveryProbe.Scope(boundGeneration, epoch, transport)
    }

    internal fun physicalLinkReport(generation: Long, networkEpoch: Long) =
        if (ownsReadyEngine(generation)) selectedLinkReport?.forStatus(networkEpoch)?.also { link ->
            val now = SystemClock.elapsedRealtime()
            val proof=homeReport
            if (proof != null && proof.generation==generation && proof.epoch==networkEpoch && proof.engine==token)
                link.put("homeProof",if(now<proof.until)"verified" else "unconfirmed")
            modeReport?.takeIf { it.scope.generation==generation && it.scope.epoch==networkEpoch && it.scope.engine==token &&
                it.validAt(now) && (it.effective!=NetworkMode.HOME_WIFI || proof!=null && now<proof.until) }
                ?.let { link.put("modeSelection",it.json()) }
        } else null

    private var registered = false
    private var bestPhysicalRegistered = false
    private var bestPhysical: Network? = null
    private var foreground = false
    private var notificationText = ""
    private var bindingAt = 0L
    private val fence = HostFence(UUID.randomUUID().toString().replace("-", ""), startTimeoutMs = 15_000,
        stopTimeoutMs = NativeBindGuard.STOP_GRACE_MS)
    private val dispatchOwner = io.syn443.host.NativeDispatchOwner()
    private val wifiNotice = NetBirdWifiNotice(dispatchOwner)
    @Volatile private var dispatchReceipt: io.syn443.host.NativeDispatchOwner.DispatchReceipt? = null
    private var staticManagedReceipt: io.syn443.host.NativeDispatchOwner.DispatchReceipt? = null
    private var hostToken: HostFence.Token? = null
    private var connection: ServiceConnection? = null
    private var retirementAt = 0L
    private var stopWindow: SlowEngineStop.Window? = null
    private var retirementUnbound = false
    private var latestStartId = 0
    private var startNetworkEpoch = -1L
    private class NetworkObservation(val initialWifiProbe: InitialWifiProbeDelay) {
        var candidate: PhysicalCandidate? = null
        var interfaceName: String? = null
        var linkSignature: String? = null
        var families: PhysicalLinkFamilies? = null
        var localPrefixes: NetBirdWifiRoutes? = null
    }
    private val networkObservations = linkedMapOf<Network, NetworkObservation>()
    @Volatile private var probeContext: PhysicalProbeContext? = null // RAM only. Never log link properties.
    private class UnderlayWait(
        val network: Network, val epoch: Long, val generation: Long, val fixture: Boolean
    ) {
        var waiting = true
        var nextDelayMs = 1_000L
    }
    private var underlayWait: UnderlayWait? = null
    private class ReadyNetworkUpdate(
        val network: Network, val epoch: Long, val generation: Long, val session: String, val fixture: Boolean
    ) {
        var nextDelayMs = 1_000L
        var fixtureLookupFailed = false
        var sentByTimer = false
    }
    @Volatile private var pendingReadyNetwork: ReadyNetworkUpdate? = null
    // Written only by the controller handler. A receipt belongs to one
    // applied path, including when a later session reuses the same numbers.
    @Volatile private var overlayNetwork: NetworkApplyTiming.Owner? = null

    private fun openOverlayReads() {
        val session = token ?: return
        if (ownsReadyEngine(boundGeneration) && network != null && pendingReadyNetwork == null)
            overlayNetwork = NetworkApplyTiming.Owner(session, boundGeneration, epoch)
    }

    private fun overlayOwner(session: String): NetworkApplyTiming.Owner? = overlayNetwork?.takeIf {
        it.session == session && session == token && ownsReadyEngine(it.generation) &&
            it.epoch == epoch && network != null && pendingReadyNetwork == null &&
            PeerStartGate.liveLease(appliedLeaseDeadline, SystemClock.elapsedRealtime())
    }

    internal fun ownsOverlayNetwork(generation: Long, expectedEpoch: Long): Boolean {
        val current = overlayOwner(token ?: return false) ?: return false
        return current.generation == generation && current.epoch == expectedEpoch
    }

    private var deliveredReadyNetworkEpoch = -1L
    private val physicalPathContinuity=PhysicalPathContinuity()

    // This passive observer may report a winner before its link and capabilities
    // arrive. Selection only considers complete observations from networkCallback.
    private val bestPhysicalCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            if (destroyed || !bestPhysicalRegistered || bestPhysical == network) return
            bestPhysical = network
            refreshNetwork()
        }

        override fun onLost(network: Network) {
            if (destroyed || !bestPhysicalRegistered || bestPhysical != network) return
            bestPhysical = null
            refreshNetwork()
        }
    }

    // Use the ordered callback values. A synchronous snapshot can skip a
    // validation loss and reuse pre-loss evidence after validation returns.
    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            if (networkObservations.size < 2 * PhysicalNetworkSelection.MAX_CANDIDATES) {
                // Registration owns the deadline. Later capability and link callbacks cannot extend it.
                val delay = InitialWifiProbeDelay(SystemClock.elapsedRealtime(), ownsReadyEngine(boundGeneration) && host != null)
                networkObservations.putIfAbsent(network, NetworkObservation(delay))
            }
        }
        override fun onLost(network: Network) {
            physicalPathContinuity.lost(network.networkHandle)
            if (networkObservations.remove(network) != null) refreshNetwork()
        }
        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            val observation = networkObservations[network] ?: return
            observation.candidate = physicalCandidate(network, caps)
            observation.initialWifiProbe.observe(observation.candidate)
            refreshNetwork()
        }
        override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) {
            val observation = networkObservations[network] ?: return
            observation.interfaceName = properties.interfaceName
            observation.linkSignature = properties.interfaceName?.let { properties.toString() }
            observation.families = PhysicalLinkFamilies.observe(properties)
            observation.localPrefixes = NetBirdWifiRoutes.observe(properties)
            refreshNetwork(linkEvent = network)
        }
    }

    private fun physicalCandidate(network: Network, caps: NetworkCapabilities): PhysicalCandidate? {
        if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) ||
            !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) return null
        val transport = when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> PhysicalTransport.WIFI
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> PhysicalTransport.CELLULAR
            else -> PhysicalTransport.OTHER
        }
        return PhysicalCandidate(network.networkHandle, transport,
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL),
            !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED))
    }
    override fun onCreate() {
        super.onCreate()
        LifecycleAccess.attach(this)
        // Satisfy every pending startForegroundService request even when a newer
        // Stop arrives before onStartCommand, or a network callback arrives first.
        notifyForeground(vpnPhaseLabel("Starting"))
        foreground = true
        store = StateStore.get(this)
        policies = RuntimePolicies(this)
        val login = LoginController.get(this)
        routeFailureReporter = login::recordConfirmedRouteFailure
        stopPolicyObservation=login.observePolicy {
            handler.post {if(!destroyed) {handler.removeCallbacks(tick);handler.post(tick)}}
        }
        runCatching { policies.recover() }
        connectivity = getSystemService(ConnectivityManager::class.java)
        epoch = store.read().optLong("networkEpoch")
        retryHeavy = store.read().optBoolean("engineActive") || store.checkpoint().attempt > 0
        val physicalRequest = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build()
        connectivity.registerNetworkCallback(physicalRequest, networkCallback, handler)
        registered = true
        if (android.os.Build.VERSION.SDK_INT >= 31) {
            // A missing hint (including exhausted callback quota) retains the stable tie-break.
            bestPhysicalRegistered = try {
                connectivity.registerBestMatchingNetworkCallback(physicalRequest, bestPhysicalCallback, handler)
                true
            } catch (_: RuntimeException) {
                false
            }
        }
    }
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        latestStartId = startId
        if (intent?.action == STOP) trialHealth.clear()
        store.update { it.put("alwaysOn", isAlwaysOn).put("lockdown", isLockdownEnabled) }
        // A later foreground start may be queued on the same instance after a
        // previous Stop removed its notification. Re-promote before inspecting intent.
        if (!foreground) { notifyForeground(vpnPhaseLabel("Starting")); foreground = true }
        if (intent?.action == STOP) store.update { store.put(it, Recovery.command(store.checkpoint(it), false)); OsIntentGate.command(this, it, false) }
        if (intent?.action == "fault-revoke" && io.syn443.android.BuildConfig.DEBUG &&
            android.os.Build.HARDWARE in setOf("ranchu", "goldfish")) {
            checks.execute { onRevoke() }; return START_NOT_STICKY
        }
        val startIntent = store.checkpoint()
        if (!startIntent.desiredOn) {
            trialMove?.stop()
            clearUnderlayWait()
            invalidatePeerStarts()
            LoginController.get(this).cancelOptionalNetworkWork()
            retire(false)
            return START_NOT_STICKY
        }
        if (!OsIntentGate.allowed(this, store)) {
            if (store.requireResumeIfCurrent(startIntent.generation)) {
                phase("NeedsAction", "explicit_resume_required", startIntent.generation)
                retire(false)
            }
            return START_NOT_STICKY
        }
        if (intent?.action in setOf("fault-java", "fault-native") && io.syn443.android.BuildConfig.DEBUG && ready && verifiedPid()) {
            token?.let { host?.debugFatal(it, if (intent?.action == "fault-native") "native" else "java") }
        }
        if (intent?.action == "fault-crash" && io.syn443.android.BuildConfig.DEBUG) terminateOwned()
        if (intent?.action == "fault-owner" && io.syn443.android.BuildConfig.DEBUG) retire(true)
        if (intent?.action == "fault-hang" && io.syn443.android.BuildConfig.DEBUG && verifiedPid()) Process.sendSignal(hostPid, 19)
        if (intent?.action == "netbird-view" &&
            ownsOverlayNetwork(intent.getLongExtra("viewGeneration", -1L), intent.getLongExtra("viewEpoch", -1L)) &&
            Recovery.current(startIntent, boundGeneration)) {
            val request = intent.getStringExtra("viewRequest")
            if (OverlayViewRequest.parse(request) != null) token?.let { session ->
                // A page request racing host death must not crash the controller
                // or classify a proxy as failed. Its unmatched echo expires in UI.
                runCatching { host?.netBirdView(session, request) }
            }
        }
        if(intent?.action=="routes-check")checkRoutes(true,intent.getStringExtra("routeId"),manual=true,stamp=intent.getStringExtra("checkContext"))
        if(intent?.action=="routes-cancel") {RouteSnapshot.cancelled();token?.let {host?.cancelRouteChecks(it)}}
        if (intent?.action == "policy-refresh") forcePolicyFetch = true
        refreshNetwork()
        reconcile()
        handler.removeCallbacks(tick)
        handler.post(tick)
        return START_STICKY
    }
    private fun phase(
        name: String, reason: String, generation: Long? = null, decision: RouteDecisionStamp? = null,
        measurement: ProbeMeasurement? = null,
    ) {
        val policyPhase = runCatching { policies.read().journal.phase }.getOrDefault("blocked")
        if (name == "Online" && policyPhase == "applying") { phase("Connecting", "policy_gate_pending", generation); return }
        if (name == "Online" && policyPhase == "degraded") { phase("Degraded", "policy_baseline_degraded", generation); return }
        if(name=="Online" && !RouteSnapshot.view(store.read()).optBoolean("requiredReady",true)) {phase("Degraded","required_route_unverified_or_failed",generation);return}
        val previous = store.read()
        if (generation != null && !Recovery.current(store.checkpoint(previous), generation)) return
        if (!previous.optBoolean("desiredOn") && name != "Off") return
        if (name == "BlockedByPolicy" || name == "NeedsPermission" || name == "NeedsAction") {
            clearUnderlayWait()
            clearReadyNetworkUpdate()
        }
        if (decision != null || previous.optString("phase") != name || previous.optString("reason") != reason) {
            if (!store.event(name, reason, epoch, generation ?: previous.optLong("generation"), decision, measurement = measurement)) return
        }
        val text = vpnPhaseLabel(name, reason)
        if (foreground && notificationText != text) notifyForeground(text)
    }
    private fun notifyForeground(text: String) {
        notificationText = text
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(NotificationChannel("vpn", "VPN", NotificationManager.IMPORTANCE_LOW))
        val open = PendingIntent.getActivity(this, 1, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getService(this, 2, Intent(this, TunnelService::class.java).setAction(STOP), PendingIntent.FLAG_IMMUTABLE)
        val notification = android.app.Notification.Builder(this, "vpn").setSmallIcon(R.drawable.ic_vpn_status)
            .setContentTitle("SYN443").setContentText(text).setContentIntent(open).setOngoing(true)
            .addAction(android.app.Notification.Action.Builder(null, "Отключить", stop).build()).build()
        startForeground(443, notification)
    }
    private fun refreshNetwork(linkEvent: Network? = null, localWifiProofLost: Boolean = false) {
        if (destroyed) return
        if (retiring) {
            // Network callbacks still update the candidate map. Do not enter
            // the retiring host or attempt to replay an obsolete selection.
            discardReplacement()
            clearCellularMode()
            refreshAfterRetirement = true
            return
        }
        val incumbent = network
        val ordered = sequenceOf(incumbent).filterNotNull() + networkObservations.keys.asSequence().filter { it != incumbent }
        val candidates = ordered.mapNotNull { candidateNetwork ->
            val observation = networkObservations[candidateNetwork] ?: return@mapNotNull null
            val candidate = observation.candidate ?: return@mapNotNull null
            val signature = observation.linkSignature ?: return@mapNotNull null
            candidateNetwork to PhysicalProbeContext(candidate, signature)
        }.take(PhysicalNetworkSelection.MAX_CANDIDATES).toList()
        val observed = candidates.map { it.second.network }
        val handle = if (localWifiProofLost) {
            PhysicalNetworkSelection.afterWifiProofLoss(observed, incumbent?.networkHandle, bestPhysical?.networkHandle)
                ?: return
        } else PhysicalNetworkSelection.choose(observed, incumbent?.networkHandle, internetHealthy, bestPhysical?.networkHandle)
        val (selected, context) = candidates.firstOrNull { it.second.network.handle == handle } ?: (null to null)
        physicalPathContinuity.observe(context)
        val waiting = if (selected == null && candidates.any { it.second.network.captive }) "captive_portal" else "network_unavailable"
        if (context == probeContext) {
            // LinkProperties may supply a new mask without a different handle.
            if (selected != null && selected == linkEvent) reviewOverlayLink()
            if(selected==null && networkWaitReason!=waiting) {
                networkWaitReason=waiting
                if(store.checkpoint().desiredOn)phase("NoNetwork",waiting)
            }
            if (selected != null && selected == linkEvent && underlayWait != null) {
                val wasWaiting = underlayWait?.waiting == true
                clearUnderlayWait()
                if (wasWaiting) {
                    handler.removeCallbacks(tick)
                    handler.post(tick)
                }
            }
            return
        }
        cancelRestrictedCheck()
        if (replacement != null) {
            discardReplacement()
            clearCellularMode()
            if (dispatchReceipt != null) {
                refreshAfterRetirement = true
                retire(false)
                return
            }
        }
        // Keep the existing serialized epoch boundary on the private
        // controller. Neither a frozen Binder nor a stale reply may authorize
        // publishing a new path. Only immutable owner references cross threads.
        val hadOverlayPath = overlayNetwork != null
        overlayNetwork = null
        invalidatePeerStarts()
        val fencePeer = peerStartDispatched
        val invalidate = adaptiveRoutes != null
        val runtime = host
        val session = token
        if (fencePeer || (invalidate && runtime != null)) {
            if (runtime == null || session == null || revocations.revoke(
                    if (fencePeer) ({ runtime.fencePeerStarts(session) }) else null,
                    if (invalidate) ({ runtime.invalidateAdaptiveContext(session) }) else null,
                ) < 0L) {
                refreshAfterRetirement = true
                retire(true)
                return
            }
            if (!Recovery.current(store.checkpoint(), boundGeneration)) {
                refreshAfterRetirement = true
                retire(false)
                return
            }
            peerStartDispatched = false
        }
        val previousContext = probeContext
        val pathChanged = PhysicalProbeContext.pathChanged(previousContext, context)
        if (pathChanged && localRouteSession && dispatchReceipt != null) {
            // The overlay selected at launch must never dial directly on a new cellular path.
            // Fence the *old* Network first. Re-sample after its engine drains, retaining the TUN.
            refreshAfterRetirement = true
            retire(false)
            localRoutes.reset()
            return
        }
        var cellularWakeAt: Long? = null
        var steadyCellularWakeAt: Long? = null
        val refreshValidated = refreshLateWifi(context, pathChanged)
        // Only replace a wake already requested on this same physical Wi-Fi.
        // A new link, lost validation or a different owner cannot inherit it.
        val replaceWifiWake = !pathChanged && handoverRecoveryScope()?.let { old ->
            old.transport == PhysicalTransport.WIFI &&
                (handoverRecoveryProbe.isPending(old) || handler.hasCallbacks(earlyProbe))
        } == true
        val inFlight = pendingReadyNetwork
        val keepInFlight = !pathChanged && inFlight != null && selected == inFlight.network &&
            networkApplyBarrier.advanceCapabilities(networkApplyOwner(SystemClock.elapsedRealtime()), epoch + 1)
        val acknowledgeWifi = peerLaunch.canCheckDirect && !pathChanged && context?.network?.validated == true &&
            WifiReturnBatch.needsUpdate(previousContext, context, peerLaunch.canCheckDirect,
                !runningHasSetup && runningOverlayMode == "keyless", adaptivePolicy()?.restrictedNetBird?.directReturnIPv4 != null)
        val updateReadyNetwork = !keepInFlight && (pathChanged || refreshValidated || acknowledgeWifi || inFlight != null)
        if (!keepInFlight) clearReadyNetworkUpdate()
        homeWiFi.observe(null);homeReport=null;lastHomeDeadline=0L
        modeChoices.clear();modeReport=null;appliedMode=null;appliedManualExpiry=0L;manualNativeDeadline=0L
        clearCellularMode();appliedDetectorExpiry=0L
        LoginController.get(this).cancelOptionalNetworkWork()
        // Use the same outer lock as the final enrolled activation commit. A queued
        // encrypted write cannot confirm proof after a newer network epoch publishes.
        store.serialized {
            probeContext = context
            networkWaitReason=waiting
            network = selected
            epoch++
            localWifiReview.changed(previousContext, context, internetHealthy)
            firstWifi = null
            measuredBaseline = null
            if (keepInFlight && pendingReadyNetwork != null) {
                deliveredReadyNetworkEpoch = epoch
                // Timing belongs only to the original epoch. No sample may cross it.
                networkApplyTiming.clear()
            }
            clearUnderlayWait()
            OverlaySnapshot.clear()
            reviewOverlayLink()
            internetHealthy=false
            telemetryProbeScope = null
            pendingFailover = null
            failoverMeasurements = null
            RouteSnapshot.cancelled(true)
            token?.let {runCatching {host?.cancelRouteChecks(it)}}
            policyJob?.cancel()
            healthJob?.cancel(); healthJob = null
            val replacingPendingWake = !updateReadyNetwork && !keepInFlight && handler.hasCallbacks(earlyHandoverProbe)
            if (!updateReadyNetwork && !keepInFlight && !replacingPendingWake && handler.hasCallbacks(earlyProbe)) {
                steadyCellularWakeAt = requiredHealthBackoff.cellularReserveWakeAt(
                    previousContext, context, lastProbe, SystemClock.uptimeMillis(),
                )
            }
            handler.removeCallbacks(earlyProbe)
            handler.removeCallbacks(earlyHandoverProbe)
            reserveWake = null
            wifiConfirmation = null
            if (pathChanged || refreshValidated) {
                finalTcpRecheck.pathChanged()
                requiredHealthBackoff.reset()
            } else finalTcpRecheck.resetSeries()
            val retryScope = if (ready && !retiring) handoverRecoveryScope() else null
            when {
                pathChanged -> handoverRecoveryProbe.pathChanged(retryScope)
                retryScope != null && retryScope.transport == PhysicalTransport.WIFI -> handoverRecoveryProbe.advanceEpoch(retryScope)
                retryScope != null && replacingPendingWake -> {
                    cellularWakeAt = handoverRecoveryProbe.resumeCellularAt(
                        retryScope, previousContext, context, requiredHealthBackoff, lastProbe, SystemClock.uptimeMillis(),
                    )
                    if (cellularWakeAt == null) handoverRecoveryProbe.pathChanged(null)
                }
                else -> handoverRecoveryProbe.pathChanged(null)
            }
            stableSince = 0; successes = 0
            store.update { value ->
                value.put("networkEpoch", epoch)
                if (pathChanged) store.put(value, Recovery.networkOpportunity(store.checkpoint(value), System.currentTimeMillis()))
            }
        }
        physicalDns.cancelStale()
        if (pathChanged && selected != null) setUnderlyingNetworks(arrayOf(selected))
        trialMove?.let {
            if (selected == null) {
                RouteSnapshot.owner(null)
                phase("NoNetwork", networkWaitReason, it.generation)
            }
            it.networkUpdated()
            return
        }
        if (selected == null) { RouteSnapshot.owner(null);phase("NoNetwork", networkWaitReason); return }
        if (ready) {
            phase("Recovering", when {
                pathChanged -> "network_changed"
                refreshValidated -> "wifi_validation_refresh"
                else -> "network_capabilities_changed"
            })
            if (updateReadyNetwork) queueReadyNetworkUpdate() else {
                // A capabilities-only change can keep an already applied
                // path. An in-flight reset still needs its acknowledgement.
                if (hadOverlayPath && !keepInFlight) openOverlayReads()
                checkRoutes()
                val wake = cellularWakeAt
                val steadyWake = steadyCellularWakeAt
                if (wake != null) handler.postAtTime(earlyHandoverProbe, wake)
                else if (steadyWake != null) handler.postAtTime(earlyProbe, steadyWake)
                else probe(replaceWifiWake = replaceWifiWake)
            }
        }
        reconcile()
        handler.removeCallbacks(tick)
        handler.post(tick)
    }
    private fun firstWifiDue(now: Long) = !internetHealthy && policyJob == null && healthJob == null &&
        firstWifi?.due(lastProbe, now, SystemClock.elapsedRealtime(), requiredHealthBackoff) == true

    private fun cellularTickDue(now: Long) = policyJob == null && finalTcpRecheck.cellularPending &&
        internetHealthy == finalTcpRecheck.recoveredFirstTls &&
        requiredHealthBackoff.cellularConfirmationDue(lastProbe, now) &&
        finalTcpRecheck.cellularDue(SystemClock.elapsedRealtime())

    private fun wifiReserveDue(now: Long) = !internetHealthy && policyJob == null &&
        wifiConfirmation?.due(lastProbe, now, SystemClock.elapsedRealtime(), requiredHealthBackoff) == true

    private fun periodicProbeDue(now: Long) = ready && network != null &&
        (now - lastProbe >= HandoverRecoveryProbe.PERIODIC_MS || firstWifiDue(now) || cellularTickDue(now) ||
            wifiReserveDue(now))

    private val tick = object : Runnable {
        override fun run() {
            if (!store.adjustCheckpoint { Recovery.normalizeClock(it, System.currentTimeMillis()) }.desiredOn) {
                trialMove?.stop()
                clearUnderlayWait()
                retire(false)
                return
            }
            // Handler delays use uptime. A local TLS lease uses elapsed time
            // and can expire in deep sleep before the scheduled renewal runs.
            if (!retiring && localRouteSession && dispatchReceipt != null && localRoutes.expired()) {
                retire(false)
                return
            }
            trialMove?.let { it.pump(); return }
            if (inspectingTrial) return
            policyTick()
            if (retiring) return
            val now = SystemClock.uptimeMillis()
            fence.tick(now).effects.forEach { if (it is HostFence.Effect.TerminateOwned) terminateOwned() }
            if (binding && host == null && now - bindingAt > 15_000 && !retiring) failed("native_binding_timeout")
            if (retiring) return // The bounded drain loop owns retirement progress.
            if (host != null) {
                if ((!ready && now - startAt > 15_000) || (ready && now - lastPulse > 35_000)) failed("native_progress_timeout")
                else if (now - lastPulse > 8_000) runCatching {
                    val session = checkNotNull(token)
                    host?.pulse(session, localRouteSession && localMeshConfirmed == session)
                }.onFailure { failed("native_ipc_failed") }
                if (periodicProbeDue(now)) probe(fromTick = true)
                if(ready && network!=null)checkRoutes(detectorTick=true)
            } else reconcile()
            if (host == null && (network == null || underlayWaiting(store.checkpoint().generation) ||
                store.read().optString("phase") in setOf("NeedsAction", "NeedsPermission"))) return
            val delay = when {
                host == null && store.read().optString("phase") == "BlockedByPolicy" -> 60_000L
                host == null -> (maxOf(store.checkpoint().nextWallMs, firstPolicyWakeAt) -
                    System.currentTimeMillis()).coerceIn(1_000, 60_000)
                network == null -> 10_000L
                ready && !retiring && pendingReadyNetwork == null && healthJob == null &&
                    (policyJob == null || !internetHealthy) && requiredHealthBackoff.ready(now) ->
                    handoverRecoveryProbe.nextTickDelay(
                        handoverRecoveryScope(), lastProbe, now, SystemClock.uptimeMillis(),
                        SystemClock.elapsedRealtime(), 1_000L,
                    )
                else -> 1_000L
            }
            handler.postDelayed(this, delay)
        }
    }
    private fun reportTransportWait(generation: Long): Boolean {
        if (network == null) {
            phase("NoNetwork", networkWaitReason, generation)
            return true
        }
        if (prepare(this) != null) {
            phase("NeedsPermission", "vpn_permission_required", generation)
            return true
        }
        if (underlayWaiting(generation)) {
            phase("NoNetwork", "network_unavailable", generation)
            return true
        }
        return false
    }
    private data class NativeUnderlay(val name: String, val index: Int)
    private fun nativeUnderlayFixture(): String =
        if (io.syn443.android.BuildConfig.DEBUG && android.os.Build.HARDWARE in setOf("ranchu", "goldfish"))
            store.read().optString("testNativeStart") else ""

    private fun underlayScope(generation: Long): UnderlayWait? =
        underlayWait?.takeIf { it.generation == generation && it.epoch == epoch && it.network == network }

    private fun underlayWaiting(generation: Long): Boolean = underlayScope(generation)?.waiting == true

    private fun clearUnderlayWait() {
        if (underlayWait == null) return
        underlayWait = null
        handler.removeCallbacks(underlayRecheck)
    }

    private fun scheduleUnderlayRecheck(wait: UnderlayWait) {
        handler.removeCallbacks(underlayRecheck)
        handler.postDelayed(underlayRecheck, wait.nextDelayMs)
        wait.nextDelayMs = (2 * wait.nextDelayMs).coerceAtMost(60_000L)
    }

    // The synchronous platform view can veto a start. Only ordered callbacks may
    // select a path or publish a new network epoch.
    private fun liveUnderlayCandidate(selected: Network): PhysicalCandidate? =
        runCatching { connectivity.getNetworkCapabilities(selected) }.getOrNull()
            ?.let { physicalCandidate(selected, it) }?.takeIf { !it.captive }

    private fun readNativeUnderlay(
        selected: Network, mockMissing: Boolean = false, mockLookupError: Boolean = false
    ): NativeUnderlay? = runCatching {
        if (mockMissing) return@runCatching null
        if (mockLookupError) throw java.net.SocketException("synthetic interface lookup failure")
        val name = connectivity.getLinkProperties(selected)?.interfaceName
            ?.takeIf { it == networkObservations[selected]?.interfaceName } ?: return@runCatching null
        val index = NetworkInterface.getByName(name)?.index ?: return@runCatching null
        index.takeIf { it > 0 }?.let { NativeUnderlay(name, it) }
    }.getOrNull()

    private fun eligibleLiveUnderlay(selected: Network): Boolean =
        PhysicalNetworkSelection.permitsLiveRead(
            selected.networkHandle, probeContext?.network, liveUnderlayCandidate(selected),
        )

    private fun clearReadyNetworkUpdate() {
        if (pendingReadyNetwork == null) return
        pendingReadyNetwork = null
        networkApplyBarrier.cancel()
        handler.removeCallbacks(networkApplyTimeout)
        handler.removeCallbacks(retryReadyNetworkUpdate)
    }

    private val networkApplyTimeout = Runnable {
        val update = pendingReadyNetwork ?: return@Runnable
        val owner = networkApplyOwner(SystemClock.elapsedRealtime())
        if (networkApplyBarrier.expired(owner, SystemClock.uptimeMillis())) {
            clearReadyNetworkUpdate()
            failed("network_update_failed", update.generation)
        }
    }

    private val retryReadyNetworkUpdate = Runnable {
        pendingReadyNetwork?.let { deliverReadyNetwork(it, fromRetry = true) }
    }

    private fun queueReadyNetworkUpdate() {
        val selected = network ?: return
        val session = token ?: return
        if (retiring || !ready || deliveredReadyNetworkEpoch == epoch || pendingReadyNetwork != null) return
        val fixture = nativeUnderlayFixture()
        val update = ReadyNetworkUpdate(selected, epoch, boundGeneration, session, fixture.startsWith("ready-"))
        pendingReadyNetwork = update
        deliverReadyNetwork(update, fromRetry = false)
    }

    private fun deliverReadyNetwork(update: ReadyNetworkUpdate, fromRetry: Boolean) {
        if (pendingReadyNetwork !== update) return
        if (destroyed || !ready || retiring || epoch != update.epoch || network != update.network ||
            token != update.session || boundGeneration != update.generation ||
            !Recovery.current(store.checkpoint(), update.generation) ||
            appliedLeaseDeadline > 0 && SystemClock.elapsedRealtime() >= appliedLeaseDeadline) {
            clearReadyNetworkUpdate()
            return
        }
        val currentHost = host ?: run { clearReadyNetworkUpdate(); return }
        if (prepare(this) != null) {
            phase("NeedsPermission", "vpn_permission_required", update.generation)
            return
        }
        val fixture = if (update.fixture) nativeUnderlayFixture() else ""
        val releaseEpoch = if (update.fixture) store.read().optLong("testReadyNetworkReleaseEpoch", -1) else -1L
        // A test release only allows the scheduled read for the exact failed
        // update. A later Android callback cannot borrow it for another epoch.
        val fixtureHeld = fixture.isNotEmpty() &&
            !(fromRetry && update.fixtureLookupFailed && releaseEpoch == update.epoch)
        val lookupAllowed = eligibleLiveUnderlay(update.network)
        val underlay = if (lookupAllowed) readNativeUnderlay(update.network,
            mockMissing = fixtureHeld && fixture == "ready-missing",
            mockLookupError = fixtureHeld && fixture == "ready-lookup-error") else null
        if (underlay == null) {
            if (lookupAllowed && fixtureHeld) {
                update.fixtureLookupFailed = true
                store.updateCurrent(update.generation) {
                    it.put("testReadyNetworkBlockedEpoch", update.epoch)
                    if (fromRetry) {
                        it.put("testReadyNetworkFailedRetryEpoch", update.epoch)
                        if (releaseEpoch >= 1 && releaseEpoch != update.epoch)
                            it.put("testReadyNetworkRejectedReleaseEpoch", releaseEpoch)
                    }
                }
            }
            // Only the newest ordered network can have a wake pending. A local
            // lookup may recover while that network remains unchanged.
            handler.postDelayed(retryReadyNetworkUpdate, update.nextDelayMs)
            update.nextDelayMs = (2 * update.nextDelayMs).coerceAtMost(60_000L)
            return
        }
        val timingConsent = OperatorReadGrant.activeTimingScope()
        val delivered = try {
            store.effectCurrent(update.generation) {
                if (timingConsent != null) {
                    networkApplyTiming.sent(NetworkApplyTiming.Owner(update.session, update.generation, update.epoch),
                        timingConsent, SystemClock.elapsedRealtime())
                }
                currentHost.networkChanged(update.session, underlay.name, underlay.index, update.generation, update.epoch,
                    timingConsent != null)
                deliveredReadyNetworkEpoch = update.epoch
            }
        } catch (_: Exception) {
            networkApplyTiming.clear()
            clearReadyNetworkUpdate()
            failed("network_update_failed", update.generation)
            return
        }
        if (!delivered) {
            clearReadyNetworkUpdate()
            return
        }
        // Both the sender and the acknowledgement run on this handler. Keep
        // health, policy and route checks fenced until native ResetNetwork returns.
        update.sentByTimer = fromRetry
        networkApplyBarrier.sent(NetworkApplyTiming.Owner(update.session, update.generation, update.epoch),
            SystemClock.uptimeMillis())
        handler.postDelayed(networkApplyTimeout, NetworkApplyBarrier.TIMEOUT_MS)
    }

    private fun nativeNetworkApplied(reported: NetworkApplyTiming.Owner, recordTiming: () -> Unit) {
        val update = pendingReadyNetwork ?: return
        if (network != update.network || update.session != reported.session || update.epoch != reported.epoch ||
            update.generation != reported.generation) return
        if (!networkApplyBarrier.accept(reported, networkApplyOwner(SystemClock.elapsedRealtime()),
                SystemClock.uptimeMillis())) return
        clearReadyNetworkUpdate()
        OverlaySnapshot.clear()
        openOverlayReads()
        finalTcpRecheck.pathApplied(reported)
        runCatching { recordTiming() }
        if (update.fixture) store.updateCurrent(update.generation) {
            val count = if (it.optLong("testReadyNetworkDeliveredEpoch") == update.epoch)
                it.optInt("testReadyNetworkDeliveryCount") + 1 else 1
            it.put("testReadyNetworkDeliveredEpoch", update.epoch)
            it.put("testReadyNetworkDeliveryCount", count)
            it.put("testReadyNetworkDeliveredByTimer", update.sentByTimer)
        }
        checkRoutes()
        probe()
    }

    private val underlayRecheck = Runnable {
        val current = store.checkpoint()
        val wait = underlayScope(current.generation)?.takeIf { it.waiting } ?: return@Runnable
        if (destroyed || !current.desiredOn) {
            clearUnderlayWait()
            return@Runnable
        }
        if (prepare(this) != null) {
            phase("NeedsPermission", "vpn_permission_required", wait.generation)
            return@Runnable
        }
        if (!OsIntentGate.allowed(this, store) || store.read().optBoolean("resumeRequired")) {
            phase("NeedsAction", "explicit_resume_required", wait.generation)
            return@Runnable
        }
        val fixture = if (wait.fixture) nativeUnderlayFixture() else ""
        val policyEligible = runCatching {
            fixture != "expired-policy" &&
                (!policies.managed() || policies.awaitingInitialPermit() || runCatching { policies.config { null } }.isSuccess)
        }.getOrDefault(false)
        if (!policyEligible) {
            phase("BlockedByPolicy", "policy_lease_time_or_scope_invalid", wait.generation)
            // Interface polling no longer owns the wake. Restart the normal
            // policy supervisor so it can pick up a replacement lease.
            handler.removeCallbacks(tick)
            handler.post(tick)
            return@Runnable
        }
        if (!eligibleLiveUnderlay(wait.network)) {
            // A snapshot can be temporarily missing too. Keep the path
            // fenced until its ordered loss/capability event or a valid read.
            scheduleUnderlayRecheck(wait)
            return@Runnable
        }
        val mockMissing = fixture == "missing-underlay"
        if (wait.fixture) store.updateCurrent(wait.generation) {
            it.put("testNativeUnderlayChecks", it.optInt("testNativeUnderlayChecks") + 1)
        }
        if (readNativeUnderlay(wait.network, mockMissing) == null) {
            scheduleUnderlayRecheck(wait)
            return@Runnable
        }
        wait.waiting = false
        if (wait.fixture) store.updateCurrent(wait.generation) { it.put("testNativeUnderlayRechecked", true) }
        handler.removeCallbacks(tick)
        handler.post(tick)
    }

    private fun currentNativeUnderlay(generation: Long): NativeUnderlay? {
        val selected = network ?: return null
        val mockMissing = nativeUnderlayFixture() == "missing-underlay"
        if (eligibleLiveUnderlay(selected)) {
            readNativeUnderlay(selected, mockMissing)?.let { return it }
        }
        // Keep the ordered observations intact. Android may already have lost
        // the link even though the corresponding callback is still queued.
        val wait = underlayScope(generation) ?: UnderlayWait(selected, epoch, generation, mockMissing)
        underlayWait = wait
        wait.waiting = true
        // The initial selection also permits an unvalidated physical link.
        // Its interface index may appear without another capabilities callback.
        scheduleUnderlayRecheck(wait)
        if (mockMissing) store.updateCurrent(generation) { it.put("testMissingNativeUnderlayObserved", true) }
        phase("NoNetwork", "network_unavailable", generation)
        return null
    }
    private val trialWorkerOwner = lazy { LocalTrialWorker(handler) }
    private val trialWorkerQueue get() = trialWorkerOwner.value
    private class TrialInspection(
        val journal: LocalTrialJournal,
        val entry: LocalTrialJournal.Entry?,
        val result: LocalTrialRestart.Result<DispatchReceipt>,
    )
    private var trialMove: TrialMove? = null // handler only
    private var trialInspected = false
    private var inspectingTrial = false
    private val admittedTrial = java.util.concurrent.atomic.AtomicReference<LocalTrialServiceRun?>()

    private fun wakeTrial() {
        if (destroyed || retiring) return
        handler.removeCallbacks(tick)
        handler.post(tick)
    }

    /** Called on the admin worker, after explicit confirmation and a fresh
     * delivery. A queued handoff is not a successful connection. */
    internal fun acceptLocalTrial(
        generation: Long, admin: AdminTrialAccess, prepared: LocalTrialPrepared,
        input: ParcelFileDescriptor, confirmed: Boolean, progress: LocalTrialProgress,
    ): Boolean {
        if (!confirmed || !trialWorker() || LifecycleAccess.localRouteOwner(generation) !== this) return false
        val owner = reserveTrialController(generation, progress) ?: return false
        var live: LocalTrialServiceRun? = null
        var posted = false
        try {
            val current = LocalTrialServiceRun.begin(owner, admin, prepared, input, true) ?: return false
            live = current
            if (!current.live() || !admin.current() || !admittedTrial.compareAndSet(null, current)) return false
            posted = handler.post { adoptTrial(current) }
            return posted
        } catch (_: Exception) {
            return false
        } finally {
            if (!posted) {
                live?.let {
                    admittedTrial.compareAndSet(it, null)
                    it.close()
                    runCatching { it.session.stop() }
                }
                releaseTrialController(owner)
            }
        }
    }

    private fun adoptTrial(run: LocalTrialServiceRun) {
        if (!admittedTrial.compareAndSet(run, null)) return
        val generation = run.controller.generation
        if (trialMove != null || !run.live() || !trialInspected || !ownsReadyEngine(generation) ||
            !Recovery.current(store.checkpoint(), generation) || localRouteSession || replacement != null ||
            dispatchReceipt !== run.original || staticManagedReceipt !== run.original ||
            epoch != run.session.trialWindow.networkEpoch || runningConfigHash != run.session.journalBinding.baselineContentHash) {
            run.close()
            releaseTrialController(run.controller)
            if (!destroyed) trialWorkerQueue.submit({ run.session.stop() }, {}, {})
            return
        }
        trialMove = TrialMove(run.controller, run.session, run)
        phase("Recovering", "awaiting_identity_release", generation)
        retire(false)
    }

    /** Called only after the previous engine's release has been verified.
     * A pending record cannot become an ordinary automatic start. */
    private fun inspectTrial(generation: Long): Boolean {
        if (trialInspected) return true
        if (inspectingTrial || destroyed || trialMove != null || dispatchReceipt != null) return false
        val owner = LocalTrialServiceRun.Controller(this, generation)
        if (!trialController.compareAndSet(null, owner)) return false
        inspectingTrial = true
        if (!trialWorkerQueue.submit({
                LocalTrialJournal.open(this)?.let { journal ->
                    val entry = journal.read()
                    val state = owner.inspect(journal)
                    check(entry == journal.read())
                    TrialInspection(journal, entry, state)
                }
            }, {}, { result ->
                inspectingTrial = false
                if (!owner.attached() || !Recovery.current(store.checkpoint(), generation)) {
                    releaseTrialController(owner)
                    wakeTrial()
                } else when (val state = result?.result) {
                    LocalTrialRestart.Empty -> {
                        trialInspected = true
                        releaseTrialController(owner)
                        wakeTrial()
                    }
                    is LocalTrialRestart.Pending -> {
                        trialInspected = true
                        val move = TrialMove(owner, state.session, null)
                        trialMove = move
                        move.exited(null)
                    }
                    else -> {
                        if (requireTrialResume(generation) && result != null &&
                            result.result == LocalTrialRestart.Blocked && result.entry != null) {
                            inspectingTrial = true
                            if (!trialWorkerQueue.submit({
                                    LocalTrialResume.closeBlocked(result.journal, result.entry) {
                                        owner.attached() && store.read().let { persisted ->
                                            Recovery.current(store.checkpoint(persisted), generation) &&
                                                persisted.optBoolean("resumeRequired")
                                        } && owner.attached()
                                    }
                                }, {}, {
                                    inspectingTrial = false
                                    releaseTrialController(owner)
                                    wakeTrial()
                                })) {
                                inspectingTrial = false
                                releaseTrialController(owner)
                            }
                        } else releaseTrialController(owner)
                    }
                }
            })) {
            inspectingTrial = false
            releaseTrialController(owner)
            requireTrialResume(generation)
        }
        return false
    }

    private fun requireTrialResume(generation: Long): Boolean {
        if (!store.requireResumeIfCurrent(generation)) return false
        phase("NeedsAction", "explicit_resume_required", generation)
        return true
    }

    private enum class TrialStep {
        ORIGINAL, TEMPORARY, WAIT_RESTORE, RESTORING, CHECKING, ENDED
    }

    /** Native callbacks run on main. The session, claims and disk checks
     * run on a serial worker. Release is the only bridge between two hosts. */
    private inner class TrialMove(
        val owner: LocalTrialServiceRun.Controller,
        val session: LocalTrialSession<DispatchReceipt>,
        val temporary: LocalTrialServiceRun?,
    ) {
        val generation = owner.generation
        val window = session.trialWindow
        val baseline = session.journalBinding.baselineContentHash
        var step = TrialStep.ORIGINAL
            private set
        private var busy = false
        private var waitingExit = false
        private var exitReceipt: DispatchReceipt? = null
        private var expected: DispatchReceipt? = temporary?.original
        private var dispatchEpoch = -1L
        private var pulseAt = 0L
        private var hostReady = false
        private var sent = false
        private var nextObservation = 0L
        private val restorePath = LocalTrialRestorePath()

        private fun attached() = trialMove === this && owner.attached()
        private fun intended() = attached() && Recovery.current(store.checkpoint(), generation)
        private fun livePath() = intended() && !retiring && expected != null && expected === dispatchReceipt &&
            epoch == dispatchEpoch && network != null && pendingReadyNetwork == null &&
            boundGeneration == generation && host != null && verifiedPid()
        private fun currentTime() = SystemClock.elapsedRealtime()

        private fun <T : Any> launch(
            operation: () -> T?, discard: (T) -> Unit = {}, deliver: (T) -> Unit,
        ) {
            if (busy || !attached()) return
            busy = true
            val accepted = trialWorkerQueue.submit(operation, discard) { result ->
                busy = false
                when {
                    !attached() -> result?.let(discard)
                    !intended() -> {
                        result?.let(discard)
                        abort()
                    }
                    waitingExit -> {
                        result?.let(discard)
                        consumeExit()
                    }
                    retiring -> result?.let(discard)
                    result == null -> abort()
                    else -> try { deliver(result) } catch (_: Exception) { abort() }
                }
            }
            if (!accepted) {
                busy = false
                abort()
            }
        }

        /** No native release is inferred here. Only completeRetirement or
         * a cold start past releasePreviousOwner can enter this method. */
        fun exited(receipt: DispatchReceipt?) {
            if (!attached()) return
            if (!intended()) { stop(); return }
            if (waitingExit || receipt !== expected || step == TrialStep.ORIGINAL && temporary != null && receipt == null ||
                step !in setOf(TrialStep.ORIGINAL, TrialStep.TEMPORARY)) {
                abort()
                return
            }
            waitingExit = true
            exitReceipt = receipt
            if (!busy) consumeExit()
        }

        private fun consumeExit() {
            if (!waitingExit || busy) return
            val original = step == TrialStep.ORIGINAL
            val receipt = exitReceipt
            expected = null
            waitingExit = false
            exitReceipt = null
            launch({
                LocalTrialExit.after(session, receipt, original, session.wasTrialDispatched,
                    fenced = true, exited = true, released = true)
            }) { next ->
                when (next) {
                    LocalTrialExit.Next.CANDIDATE -> {
                        if (temporary == null || !temporary.live() || epoch != window.networkEpoch || network == null)
                            cancelBeforeBind()
                        else bindCandidate()
                    }
                    LocalTrialExit.Next.RESTORE -> waitForRestore()
                    LocalTrialExit.Next.BLOCK -> abort()
                }
            }
        }

        private fun cancelBeforeBind() {
            temporary?.close()
            launch({
                session.cancel()
                session.takeRestoreTransition()
            }) { if (it) waitForRestore() else abort() }
        }

        private fun waitForRestore() {
            temporary?.close()
            owner.progress?.advance(LocalTrialProgress.State.RESTORING)
            step = TrialStep.WAIT_RESTORE
            expected = null
            sent = false
            hostReady = false
            wakeTrial()
        }

        private fun pathReady(): Boolean {
            val physical = network
            val observation = probeContext?.network
            return restorePath.ready(physical?.networkHandle, observation, physical?.let { liveUnderlayCandidate(it) },
                epoch, currentTime(), window.restoreDeadlineMs)
        }

        fun awaitRestorePath(): Boolean {
            if (reportTransportWait(generation)) return false
            if (pathReady()) return true
            phase("Recovering", "network_changed", generation)
            return false
        }

        private fun canRestore(): Boolean {
            val cp = store.checkpoint()
            if (!Recovery.current(cp, generation) || !awaitRestorePath()) return false
            val now = System.currentTimeMillis()
            return now >= cp.nextWallMs && Recovery.replacementReady(cp, now, slots = 1) &&
                OsIntentGate.allowed(this@TunnelService, store) && !store.read().optBoolean("resumeRequired") &&
                !policies.awaitingInitialPermit() && currentNativeUnderlay(generation) != null
        }

        private fun bindCandidate() {
            val run = temporary
            if (run == null || !run.live() || !intended() || currentTime() >= window.trialDeadlineMs ||
                !Recovery.replacementReady(store.checkpoint(), System.currentTimeMillis()) ||
                tun == null || localTun != null || ready || retiring || binding || host != null ||
                epoch != window.networkEpoch || currentNativeUnderlay(generation) == null) {
                cancelBeforeBind()
                return
            }
            val receipt = dispatchOwner.reserve(generation, epoch)
            if (receipt == null) {
                cancelBeforeBind()
                return
            }
            step = TrialStep.TEMPORARY
            dispatchEpoch = epoch
            expected = receipt
            dispatchReceipt = receipt
            startNetworkEpoch = epoch
            runningConfigHash = run.hash
            appliedLeaseDeadline = window.trialDeadlineMs
            staticManagedReceipt = null
            runningHasSetup = false
            runningOverlayMode = ""
            token = UUID.randomUUID().toString()
            boundGeneration = generation
            try {
                bindReservedHost(generation, receipt)
                wakeTrial()
            } catch (_: Exception) {
                retire(false)
            }
        }

        fun permitsBaselineStart(receipt: DispatchReceipt, lease: Long): Boolean =
            LocalTrialRestoreDispatch.allowed(session.lastObservationMs, window.restoreDeadlineMs, lease, {
                step == TrialStep.RESTORING && sent && !busy && !hostReady &&
                    expected === receipt && runningConfigHash == baseline && livePath() && pathReady() &&
                    !store.read().optBoolean("resumeRequired") && OsIntentGate.allowed(this@TunnelService, store)
            }, ::currentTime)

        fun permitsBaselineBind() = step == TrialStep.RESTORING && expected == null && !busy &&
            currentTime() < window.restoreDeadlineMs && intended()

        fun baselineReserved(receipt: DispatchReceipt) {
            check(permitsBaselineBind() && runningConfigHash == baseline && receipt.generation == generation)
            expected = receipt
            dispatchEpoch = epoch
        }

        fun connected(id: String, receipt: DispatchReceipt) {
            if (!livePath() || sent || busy || token != id || receipt !== expected) {
                retire(false)
                return
            }
            when (step) {
                TrialStep.TEMPORARY -> launch(
                    { temporary?.candidate?.prepare(receipt) },
                    { it.close() },
                ) { start -> start.use { sendCandidate(id, receipt, it) } }
                TrialStep.RESTORING -> launch({ session.dispatchBaseline(receipt) }) { accepted ->
                    if (!accepted || !livePath() || runningConfigHash != baseline ||
                        currentTime() >= window.restoreDeadlineMs ||
                        currentTime() - session.lastObservationMs !in 0L..1_000L ||
                        pendingConfig?.routeSelection != "" || pendingConfig?.overlayStamp != null) {
                        abort()
                    } else {
                        sent = true
                        startOrdinaryConnectedEngine(id, generation, receipt)
                    }
                }
                else -> abort()
            }
        }

        private fun sendCandidate(id: String, receipt: DispatchReceipt, start: LocalTrialCandidate.Start<DispatchReceipt>) {
            val run = checkNotNull(temporary)
            var accepted = false
            store.effectCurrent(generation) {
                if (!livePath() || !run.live() || token != id || epoch != window.networkEpoch ||
                    !OsIntentGate.allowed(this@TunnelService, store) || store.read().optBoolean("resumeRequired") ||
                    currentTime() >= start.deadlineMs || start.deadlineMs != window.trialDeadlineMs ||
                    policies.leaseDeadline(baseline) <= window.restoreDeadlineMs) return@effectCurrent
                val underlay = currentNativeUnderlay(generation) ?: return@effectCurrent
                val now = System.currentTimeMillis()
                var charged = false
                store.adjustCheckpoint { cp ->
                    if (!Recovery.current(cp, generation) || !Recovery.replacementReady(cp, now))
                        cp
                    else Recovery.heavyAdmission(cp, now).let { (next, ok) -> charged = ok; next }
                }
                if (!charged || !livePath() || !run.live() ||
                    !dispatchOwner.dispatch(receipt, checkNotNull(hostToken), generation, startNetworkEpoch, epoch))
                    return@effectCurrent
                nativeOwnerFile.record(hostPid, checkNotNull(pidIdentity), generation)
                if (!livePath() || !run.live()) return@effectCurrent
                sent = true
                accepted = start.send(receipt, currentTime()) { bytes ->
                    checkNotNull(host).startTrial(checkNotNull(tun), bytes, run.hash, id,
                        underlay.name, underlay.index, start.deadlineMs, generation, startNetworkEpoch, platform)
                }
                clearUnderlayWait()
            }
            if (!accepted) retire(false)
        }

        /** An actual READY never promotes the temporary host to ordinary
         * readiness. Its only allowed probe is the signed management check. */
        fun event(signal: Int) {
            if (!attached() || retiring || step == TrialStep.ORIGINAL) return
            if (signal == EngineHostService.PULSE) {
                lastPulse = SystemClock.uptimeMillis()
                return
            }
            if (signal != EngineHostService.READY) {
                if (signal == EngineHostService.FAILED || signal == EngineHostService.LEASE_RESTART ||
                    signal == EngineHostService.INVALID) retire(false)
                return
            }
            if (!sent || busy || hostReady || !livePath() ||
                fence.started(checkNotNull(hostToken), SystemClock.uptimeMillis()).snapshot.phase != HostFence.Phase.RUNNING) {
                retire(false)
                return
            }
            hostReady = true
            lastPulse = SystemClock.uptimeMillis()
            val receipt = checkNotNull(expected)
            when (step) {
                TrialStep.TEMPORARY -> {
                    val run = checkNotNull(temporary)
                    owner.progress?.advance(LocalTrialProgress.State.CHECKING_ROUTE)
                    if (run.session !== session || run.controller !== owner) { abort(); return }
                    launch({ LocalTrialSession.checkRunning(receipt, run) }) { passed ->
                        if (!passed || !run.live() || !livePath()) retire(false)
                        else {
                            owner.progress?.advance(LocalTrialProgress.State.ROUTE_VERIFIED)
                            nextObservation = currentTime() + 1_000L
                        }
                    }
                }
                TrialStep.RESTORING -> launch({ session.ready(receipt) }) { proof ->
                    if (!livePath() || receipt !== staticManagedReceipt || runningConfigHash != baseline) abort()
                    else verifyRestored(receipt, proof)
                }
                else -> abort()
            }
        }

        private fun verifyRestored(receipt: DispatchReceipt, proof: LocalTrialRestoreCheck.BatchReceipt) {
            val owned = checkNotNull(hostToken)
            val path = checkNotNull(physicalPathContinuity.currentToken)
            val context = checkNotNull(probeContext)
            val physical = checkNotNull(network)
            val current = policies.read()
            val ticket = checkNotNull(current.ticket)
            val deadline = appliedLeaseDeadline
            val targets = policies.internetChecks(baseline, false).toList()
            val startedAfter = currentTime()
            val evidence = LocalTrialRestoreEvidence(targets, startedAfter, window.restoreDeadlineMs)
            fun samePath(): Boolean {
                if (!livePath() || receipt !== staticManagedReceipt || !dispatchOwner.running(receipt, owned) ||
                    !fence.snapshot().let { it.phase == HostFence.Phase.RUNNING && it.token === owned } ||
                    probeContext !== context || network != physical || physicalPathContinuity.currentToken !== path ||
                    liveUnderlayCandidate(physical) != context.network || runningConfigHash != baseline ||
                    ticket.receipt != session.journalBinding.baselineEnvelopeHash ||
                    deadline <= window.restoreDeadlineMs || appliedLeaseDeadline != deadline ||
                    currentTime() >= window.restoreDeadlineMs || targets.size != window.baselineRequiredCount ||
                    !OsIntentGate.allowed(this@TunnelService, store) || store.read().optBoolean("resumeRequired"))
                    return false
                val latest = policies.read()
                return latest.enrolled && latest.ticket == ticket && latest.journal.phase == "committed" &&
                    latest.journal.candidate == null && policies.leaseDeadline(baseline) == deadline &&
                    policies.internetChecks(baseline, false) == targets
            }
            check(healthJob == null && step == TrialStep.RESTORING && samePath())
            step = TrialStep.CHECKING
            owner.progress?.advance(LocalTrialProgress.State.CHECKING_BASELINE)
            val job = PolicyChecks.forPolicyDecision(synthetic = false, retryClosedHandshake = true)
            healthJob = job
            val accepted = RequiredProbeDispatch.submit(LoginController.get(this@TunnelService).admission, checks) {
                val began = SystemClock.elapsedRealtime()
                val batch = try { job.run(targets) } catch (_: Exception) { null }
                val ended = SystemClock.elapsedRealtime()
                handler.post {
                    if (healthJob !== job || !attached() || retiring) return@post
                    healthJob = null
                    try {
                        val verdict = evidence.complete(targets, batch, false, samePath(), began, ended, currentTime())
                        launch({ session.complete(proof, verdict) }) { result ->
                            if (result != LocalTrialRestoreCheck.Result.PASSED || verdict == null ||
                                !verdict.all { it } || !samePath()) abort()
                            else restored()
                        }
                    } catch (_: Exception) { abort() }
                }
            }
            if (!accepted) {
                job.cancel()
                if (healthJob === job) healthJob = null
                abort()
            }
        }

        private fun restored() {
            val id = checkNotNull(token)
            owner.progress?.advance(LocalTrialProgress.State.RESTORED)
            finish()
            // Only a new ordinary probe may publish a healthy connection.
            ready = true
            retryHeavy = false
            lastPulse = SystemClock.uptimeMillis()
            store.observedEngine(io.syn443.observability.EngineSignal.READY, epoch, generation)
            ReadyConfig.publish(startingConfig)
            openOverlayReads()
            finalTcpRecheck.started(id, generation, startNetworkEpoch, epoch, network != null)
            checkRoutes()
            probe()
            wakeTrial()
        }

        private fun finish() {
            if (trialMove !== this) return
            step = TrialStep.ENDED
            temporary?.close()
            trialMove = null
            releaseTrialController(owner)
        }

        fun stop() {
            if (trialMove !== this) return
            finish()
            if (!destroyed) trialWorkerQueue.submit({ session.stop() }, {}, {})
        }

        private fun abort() {
            if (trialMove !== this) return
            val wanted = intended()
            val active = dispatchReceipt != null
            if (wanted && step == TrialStep.TEMPORARY && active &&
                currentTime() < window.restoreDeadlineMs) {
                temporary?.close()
                if (!retiring) retire(false)
                return
            }
            if (wanted) requireTrialResume(generation)
            stop()
            if (active && !retiring) retire(false)
        }

        fun networkUpdated() {
            if (retiring) return
            if (expected != null && step != TrialStep.ORIGINAL &&
                (epoch != dispatchEpoch || network == null)) {
                abort()
            } else wakeTrial()
        }

        fun pump() {
            if (retiring || trialMove !== this) return
            try {
                advance()
            } catch (_: Exception) {
                abort()
            }
            if (trialMove !== this || retiring || destroyed) return
            val deadline = if (step == TrialStep.TEMPORARY && expected != null)
                window.trialDeadlineMs else window.restoreDeadlineMs
            handler.removeCallbacks(tick)
            handler.postDelayed(tick, (deadline - currentTime()).coerceIn(1L, 500L))
        }

        private fun advance() {
            val at = currentTime()
            if (!intended() || at >= window.restoreDeadlineMs ||
                !OsIntentGate.allowed(this@TunnelService, store) || store.read().optBoolean("resumeRequired")) {
                abort()
                return
            }
            if (waitingExit || step == TrialStep.ORIGINAL) return
            if (step == TrialStep.WAIT_RESTORE) {
                if (!busy && canRestore()) {
                    val physical = network ?: return
                    val context = probeContext ?: return
                    val path = physicalPathContinuity.currentToken ?: return
                    val selectedEpoch = epoch
                    launch({
                        session.claimRestoreWhen { observed ->
                            observed == selectedEpoch && liveUnderlayCandidate(physical) == context.network &&
                                LocalTrialControllerCall.sample(handler, window.restoreDeadlineMs, owner::attached) {
                                    attached() && step == TrialStep.WAIT_RESTORE && !retiring && !waitingExit &&
                                        expected == null && dispatchReceipt == null && epoch == selectedEpoch &&
                                        network == physical && probeContext === context &&
                                        physicalPathContinuity.currentToken === path
                                } == true && liveUnderlayCandidate(physical) == context.network
                        }
                    }) { decision ->
                        when (decision) {
                            LocalTrialSession.RestoreDecision.WAIT -> Unit
                            LocalTrialSession.RestoreDecision.BLOCKED -> abort()
                            LocalTrialSession.RestoreDecision.CLAIMED -> {
                                step = TrialStep.RESTORING
                                retryHeavy = true
                                wakeTrial()
                            }
                        }
                    }
                }
                return
            }
            if (expected == null) {
                if (permitsBaselineBind() && canRestore()) reconcile()
                return
            }
            if (dispatchReceipt !== expected || epoch != dispatchEpoch || network == null ||
                step == TrialStep.TEMPORARY && (temporary?.live() != true || at >= window.trialDeadlineMs)) {
                abort()
                return
            }
            val now = SystemClock.uptimeMillis()
            if (fence.tick(now).effects.any { it is HostFence.Effect.TerminateOwned }) {
                terminateOwned()
                abort()
                return
            }
            if (!hostReady && now - startAt > 15_000L || hostReady && now - lastPulse > 35_000L) {
                abort()
                return
            }
            if (!hostReady) return
            if (!livePath()) {
                abort()
                return
            }
            if (now - lastPulse > 8_000L && now - pulseAt > 1_000L) {
                pulseAt = now
                checkNotNull(host).pulse(checkNotNull(token), false)
            }
            if (step == TrialStep.TEMPORARY && !busy && nextObservation > 0L && at >= nextObservation) {
                nextObservation = at + 2_000L
                launch({ session.tick() }) { phase ->
                    if (phase != TrialPhase.TESTING || temporary?.live() != true || !livePath()) abort()
                }
            }
        }
    }

    private fun reconcile() {
        firstPolicyWakeAt = 0L
        // A persisted Connect can race a final callback on the service that
        // just called stopSelf. Only the instance that accepted a foreground
        // start can initiate a bind. Its replacement will resample the path.
        if (destroyed || latestStartId == 0 || !foreground) return
        if (inspectingTrial || trialMove?.permitsBaselineBind() == false) return
        val now = System.currentTimeMillis()
        val cp = store.adjustCheckpoint { Recovery.normalizeClock(it, now) }
        if (!cp.desiredOn) return
        if (retireSupersededBind(cp.generation)) return
        if (!OsIntentGate.allowed(this, store)) {
            if (store.requireResumeIfCurrent(cp.generation)) {
                phase("NeedsAction", "explicit_resume_required", cp.generation)
            }
            return
        }
        if (store.read().optBoolean("resumeRequired")) {
            phase("NeedsAction", "explicit_resume_required", cp.generation)
            return
        }
        if (!store.serialized { allowsDeferredFirstTunnel(cp.generation) }) return
        if (host != null && boundGeneration != cp.generation) { retire(false); return }
        if (host != null || binding || retiring) return
        if (reportTransportWait(cp.generation)) return
        if (store.read().optString("phase") == "NeedsAction") return
        if (!nativeOwnerFile.releasePreviousOwner(cp.generation, ::processIdentity)) {
            phase("Recovering", "awaiting_identity_release"); return
        }
        try {
            // The worker has validated a first assignment but has not published
            // its activation permit yet. Keep traffic blocked without treating
            // this bounded preparation as an invalid lease.
            if (policies.awaitingInitialPermit()) {
                val retryAt = Recovery.replacementReadyAt(cp, now)
                if (blackhole(cp.generation)) {
                    if (retryAt > now) {
                        firstPolicyWakeAt = retryAt
                        phase("Recovering", "policy_waiting_restart_budget", cp.generation)
                    } else phase("Connecting", "policy_gate_pending", cp.generation)
                }
                return
            }
            if (!inspectTrial(cp.generation)) return
            val raw = try {
                check(nativeUnderlayFixture() != "expired-policy")
                store.config()
            } catch (_: Exception) {
                if (blackhole(cp.generation)) phase("BlockedByPolicy", "policy_lease_time_or_scope_invalid", cp.generation)
                return
            }
            if (currentNativeUnderlay(cp.generation) == null) return
            var summary: EffectiveConfig? = null
            var launchRoutes: NetBirdWifiRoutes? = null
            var launchStamp: OverlayRuntimeMaterial.Stamp? = null
            val transition = replacement
            var held = false
            val local = if (LocalRoutePlan.isLocal(raw)) {
                require(transition == null && !policies.managed())
                store.localEnginePlan(checkNotNull(raw))
            } else null
            val rendered = if (local != null) {
                val projected = localRoutes.render(local, checkNotNull(network),
                    checkNotNull(probeContext).network.transport, cp.generation, epoch)
                if (local.overlayTags.isNotEmpty()) store.attachLocalMesh(checkNotNull(raw), projected)
                launchRoutes = NetBirdWifiRoutes.configured(projected, local.overlayTags)
                summary = EffectiveConfig.fromRendered(projected)
                projected.toString()
            } else if (transition == null) {
                localRoutes.reset()
                policies.render(raw, noBackupFilesDir, { launchRoutes = it }, { launchStamp = it },
                    held = { held = true }) { summary = it }
            } else {
                if (!Recovery.replacementReady(cp, System.currentTimeMillis())) {
                    discardReplacement()
                    clearCellularMode()
                    phase("Recovering", "retry_scheduled")
                    return
                }
                transition.render(checkNotNull(raw), noBackupFilesDir, { launchRoutes = it },
                    { launchStamp = it }) { summary = it }
            }
            peerLaunch = ManagedPeerLaunch.rendered(held, transition?.targetVless)
            runningConfigHash = raw?.let { Policy.hash(it) }.orEmpty()
            runningHasSetup=policies.overlayHasSetup(runningConfigHash)
            runningOverlayMode=policies.overlayLaunchMode(runningConfigHash)
            RouteSnapshot.configure(raw,runningConfigHash)
            pendingLeaseDeadline = policies.leaseDeadline(runningConfigHash)
            // An expired/invalid config cannot spend the budget while waiting for a replacement.
            val now = System.currentTimeMillis()
            if (now < cp.nextWallMs) { phase("Recovering", "retry_scheduled"); return }
            trialMove?.let { move ->
                // Reconciliation can also be entered directly from a network callback.
                if (!move.awaitRestorePath()) return
                check(move.permitsBaselineBind() && local == null && transition == null &&
                    !held && launchStamp == null && runningConfigHash == move.baseline &&
                    pendingLeaseDeadline > move.window.restoreDeadlineMs)
            }
            // Reserve pending work before charging or binding. The receipt is
            // retained until this dispatcher is fenced and any bound host exits.
            val dispatch = dispatchOwner.reserve(cp.generation, epoch) ?: return
            dispatchReceipt = dispatch
            trialMove?.baselineReserved(dispatch)
            firstWifi = store.wifiStarts.bind(cp, epoch, !retryHeavy && transition == null && failoverWifi() &&
                probeContext?.network?.captive == false, SystemClock.elapsedRealtime())
            if (retryHeavy) {
                var allowed = false
                store.adjustCheckpoint { current ->
                    if (!Recovery.current(current, cp.generation)) current
                    else Recovery.heavyAdmission(current, now).let { (admitted, accepted) -> allowed = accepted; admitted }
                }
                if (!allowed) { abandonUnboundDispatch(dispatch); phase("Recovering", "native_restart_budget"); return }
            }
            val admitted = blackhole(cp.generation, runningConfigHash, local?.tun) {
                // Both projections are now complete. Do not expose a partial
                // render, or wait for the TUN or native READY to flag overlap.
                wifiNotice.arm(dispatch, runningConfigHash, launchRoutes)
                reviewOverlayLink()
            }
            if (!admitted) { abandonUnboundDispatch(dispatch); return }
            if (local != null) require(pendingLeaseDeadline == 0L && !policies.managed())
            localRouteSession = local != null
            appliedLeaseDeadline = pendingLeaseDeadline
            token = UUID.randomUUID().toString()
            stableSince = 0; successes = 0; lastProbe = 0
            requiredHealthBackoff.reset()
            boundGeneration = cp.generation
            LoginController.get(this).overlayStarting(checkNotNull(token),runningConfigHash,launchStamp)
            adaptiveRoutes=ManagedAdaptiveRoutes.read(raw) {ControllerProbeBudget.get(this)}
            val routeSelection = adaptiveRoutes?.let {routes->
                val policy=checkNotNull(adaptivePolicy())
                val view = checkNotNull(modeView(policy, starting = true))
                routes.bind(checkNotNull(routeScope()), view.effective, policy, SystemClock.elapsedRealtime(),
                    physicalPathContinuity.currentToken, view.stamp)
                routes.controlFrame()
            } ?: if (pendingLeaseDeadline > 0) RouteSnapshot.nativeSelectionPlan(runningConfigHash) else ""
            startingConfig = summary?.let { ReadyConfig(cp.generation, it) }
            pendingConfig = PendingConfig(rendered, routeSelection, launchStamp)
            bindReservedHost(cp.generation, dispatch)
        } catch (_: OverlayLaunchPending) {
            if (replacement != null) {
                discardReplacement()
                clearCellularMode()
            }
            if (dispatchReceipt != null) retire(false)
            phase("Recovering","overlay_credentials_pending",cp.generation)
        }
        catch (_: IllegalArgumentException) {
            if (dispatchReceipt != null) retire(false)
            phase("NeedsAction", "configuration_invalid", cp.generation)
        }
        catch (_: Exception) { failed("start_failed", cp.generation) }
    }

    private fun bindReservedHost(generation: Long, dispatch: DispatchReceipt) {
        startAt = SystemClock.uptimeMillis(); lastPulse = startAt
        val reservation = fence.reserveStart(startAt)
        check(reservation.rejection == null)
        hostToken = reservation.snapshot.token
        check(dispatchOwner.bind(dispatch, checkNotNull(hostToken)))
        val newConnection = connectionFor(checkNotNull(token), generation, dispatch)
        connection = newConnection
        retirementUnbound = false
        if (!store.updateCurrent(generation) { it.put("engineActive", true) }) { retire(false); return }
        binding = bindService(Intent(this, EngineHostService::class.java), newConnection, Context.BIND_AUTO_CREATE)
        awaitingBindIdentity = binding
        bindingAt = SystemClock.uptimeMillis()
        if (!binding) failed("native_bind_failed") else phase("Connecting", "native_start", generation)
    }

    private class PendingConfig(val engine: String, val routeSelection: String,
                                val overlayStamp: OverlayRuntimeMaterial.Stamp?)
    private fun abandonUnboundDispatch(receipt: io.syn443.host.NativeDispatchOwner.DispatchReceipt) {
        dispatchOwner.revoke(receipt)
        // No bind or callback was created on this synchronous early-return path.
        check(dispatchOwner.dispatcherAborted(receipt) && dispatchOwner.release(receipt))
        if (dispatchReceipt === receipt) {
            clearOverlayRoutes()
            dispatchReceipt = null
        }
        if (replacement != null) {
            discardReplacement()
            clearCellularMode()
        }
    }
    private var pendingConfig: PendingConfig? = null
    private var startingConfig: ReadyConfig? = null
    private var pendingLeaseDeadline = 0L
    @Volatile private var appliedLeaseDeadline = -1L
    private val platform = object : IPlatform.Stub() {
        private fun currentRouteSession(session: String): Boolean =
            Binder.getCallingUid() == Process.myUid() && !destroyed && !retiring && session == token

        override fun routeNetworkHandle(session: String, interfaceName: String, interfaceIndex: Int): Long {
            check(currentRouteSession(session))
            val selected = checkNotNull(network)
            val observedEpoch = epoch
            check(connectivity.getLinkProperties(selected)?.interfaceName == interfaceName &&
                NetworkInterface.getByName(interfaceName)?.index == interfaceIndex)
            check(currentRouteSession(session) && network == selected && epoch == observedEpoch)
            return selected.networkHandle
        }

        override fun connectionOwnerUid(
            session: String, protocol: Int, source: String, sourcePort: Int, destination: String, destinationPort: Int,
        ): Int {
            if (!currentRouteSession(session)) return -1
            val observedEpoch = epoch
            val uid = RouteOwnerLookup.find(protocol, source, sourcePort, destination, destinationPort) { ip, local, remote ->
                connectivity.getConnectionOwnerUid(ip, local, remote)
            }
            return if (currentRouteSession(session) && observedEpoch == epoch) uid else -1
        }

        override fun claimPeerStart(session: String, latestStartMs: Long): Boolean =
            Binder.getCallingUid() == Process.myUid() && session == token && peerStarts.isInitialized() &&
                peerStarts.value.claim(latestStartMs)

        override fun physicalInterfaces(session: String): String {
            check(Binder.getCallingUid() == Process.myUid() && !destroyed && !retiring && session == token && Recovery.current(store.checkpoint(), boundGeneration))
            val selected = checkNotNull(network)
            val selectedEpoch = epoch
            val properties = checkNotNull(connectivity.getLinkProperties(selected))
            val name = checkNotNull(properties.interfaceName)
            val iface = checkNotNull(NetworkInterface.getByName(name))
            val addresses = properties.linkAddresses.filter { it.address is java.net.Inet4Address && !it.address.isLoopbackAddress && !it.address.isLinkLocalAddress }
                .joinToString(" ") { "${it.address.hostAddress}/${it.prefixLength}" }
            check(Binder.getCallingUid() == Process.myUid() && !destroyed && !retiring && selected == network && selectedEpoch == epoch && session == token && Recovery.current(store.checkpoint(), boundGeneration))
            if (addresses.isEmpty()) return ""
            return "$name ${iface.index} ${iface.mtu} ${iface.isUp} true false ${iface.isPointToPoint} ${iface.supportsMulticast()}|$addresses"
        }
        override fun overlayState(session: String, raw: String) {
            // An old SDK can still answer heartbeats during link loss and
            // interface lookup retries. A callback received in that gap
            // cannot be promoted just because its handler ran after the ACK.
            if (Binder.getCallingUid() != Process.myUid()) return
            val owner = overlayOwner(session) ?: return
            handler.post {
                if (owner !== overlayOwner(session) || !Recovery.current(store.checkpoint(), owner.generation)) return@post
                runCatching {
                    OverlaySnapshot.update(raw, owner.generation, owner.epoch)
                    if (!peerStarts.isInitialized() && OverlaySnapshot.acceptsPeerStart(owner.generation, owner.epoch)) {
                        peerStarts.value // Warm the durable budget before the first user request.
                    }
                }
            }
        }
        override fun overlayIdentity(session:String,raw:String) {
            if(raw.length !in 3..512)return
            handler.post {
            if(session!=token || !ready || retiring || destroyed || !Recovery.current(store.checkpoint(),boundGeneration))return@post
            val generation=boundGeneration;val hash=runningConfigHash
            if (localRouteSession) {
                if (session != localMeshConfirmed && pendingReadyNetwork == null && !policies.managed() &&
                    runCatching { store.confirmLocalMesh(generation, hash, raw) }.getOrDefault(false)) {
                    localMeshConfirmed = session
                }
                return@post
            }
            LoginController.get(this@TunnelService).overlayIdentity(session,hash,raw) {
                session==token && generation==boundGeneration && hash==runningConfigHash && ready && !retiring && !destroyed
            }
        }}
        override fun routeState(session:String,raw:String) {handler.post {
            if(session!=token || retiring || !ready || !Recovery.current(store.checkpoint(),boundGeneration))return@post
            val state=policies.read()
            val scope=routeScope(state) ?: return@post
            val parsed=runCatching {org.json.JSONObject(raw)}.getOrNull()
            if (parsed?.has(RoutePollTask.CANCELLED) == true) {
                val key = parsed.opt(RoutePollTask.CANCELLED)
                if (parsed.length() == 1 && key is String) AddressedRouteJobs.cancelledBatch(scope, key)
                return@post
            }
            val rejected=parsed?.let {AdaptiveHandoff.parseRejection(it)}
            if(rejected!=null) {
                val policy=adaptivePolicy() ?: return@post
                val view=modeView(policy) ?: return@post
                val mode=view.effective
                if(appliedMode!=mode || appliedManualExpiry!=view.until) {adaptiveTick();return@post}
                RouteSnapshot.owner(scope)
                adaptiveRoutes?.let {routes->
                    routes.bind(scope,mode,policy,SystemClock.elapsedRealtime(),physicalPathContinuity.currentToken,view.stamp)
                    routes.rejectAdmission(rejected,SystemClock.elapsedRealtime())
                    adaptiveTick()
                }
                return@post
            }
            val adaptive=parsed?.optJSONObject("adaptive")
            if(adaptive!=null) {
                val policy=adaptivePolicy() ?: return@post
                val view=modeView(policy) ?: return@post
                val mode=view.effective
                if(appliedMode!=mode || appliedManualExpiry!=view.until) {adaptiveTick();return@post}
                RouteSnapshot.owner(scope)
                adaptiveRoutes?.let {routes->
                    routes.bind(scope,mode,policy,SystemClock.elapsedRealtime(),physicalPathContinuity.currentToken,view.stamp)
                    routes.report(adaptive, SystemClock.elapsedRealtime(), { command ->
                        runCatching { host?.checkRoutes(session, command) }
                    }, onConfirmedFailure = { sampledAt ->
                        state.ticket?.let { routeFailureReporter(it, scope.config, sampledAt) }
                    }) { revision, selectedMode ->
                        // A diagnostic write cannot change the acknowledged native selection.
                        runCatching { store.adaptiveReselected(scope.intent, scope.network, revision, selectedMode) }
                    }
                    adaptiveTick()
                }
                return@post
            }
            if(!runCatching {RouteSnapshot.update(scope,raw)}.getOrDefault(false))return@post
            if(internetHealthy)phase("Online","required_https_ok",boundGeneration)
            if(!RouteSnapshot.hasManagedFailover(scope))return@post
            val policy = managedFailoverPolicy(state)
            // Activation probes can establish the candidate's own gate but
            // cannot import history. Keep the previous history detached here.
            if (state.journal.phase !in setOf("prepared", "applying")) {
                failoverMeasurements = RouteSnapshot.recordFailoverMeasurements(scope,
                    policy?.let { policies.failoverMeasurementBinding(it.envelope, state) },
                    physicalPathContinuity.currentToken, failoverMeasurements, SystemClock.elapsedRealtime())
            }
            if (policy == null) return@post
            val algorithm=FailoverAlgorithm.fromRevision(policy.payload.algorithmRevision) ?: return@post
            val trackReserves=Policy.RESERVE_PROBE_COOLDOWN in policy.payload.requiredCapabilities
            runCatching {RouteSnapshot.failoverAdvice(scope,trackReserves,algorithm,policy.decisionProgram)}.getOrNull()?.let {command->
                pendingFailover=PendingFailover(scope,command.receipt,RouteDecisionStamp(policy.payload.revision,algorithm))
                runCatching {host?.selectVerifiedRoute(session,command.receipt,command.checkId,command.group,command.previous,command.candidate)}
            }
        }}
        override fun routeSelected(session:String,receipt:String,selected:Boolean) {handler.post {
            val scope=routeScope() ?: return@post
            val pending=pendingFailover ?: return@post
            if(session!=token || pending.scope!=scope || pending.receipt!=receipt ||
                !Recovery.current(store.checkpoint(),boundGeneration))return@post
            pendingFailover=null
            if(!ready || retiring)return@post
            val policy=managedFailoverPolicy() ?: return@post
            if(policy.payload.revision!=pending.decision.policyRevision || policy.payload.algorithmRevision!=pending.decision.algorithm.revision)return@post
            RouteSnapshot.failoverSelectionResult(scope, pending.decision.algorithm, receipt, selected)
            // A rejected choice must be re-qualified on the ordinary confirmation
            // schedule. Only a completed switch warrants an immediate recheck.
            if (!selected) return@post
            RouteSnapshot.cancelled(true)
            phase("Degraded","managed_route_recheck",boundGeneration,pending.decision)
            checkRoutes(force=true)
        }}
        override fun exchangeDNS(query: ByteArray, session: String): ByteArray {
            val selectedGeneration = boundGeneration
            val selected = checkNotNull(network)
            val selectedEpoch = epoch
            // A timely renewal may keep the route, but cannot extend a DNS
            // exchange that already entered under the previous deadline.
            val localDeadline = if (localRouteSession) localRoutes.captureDeadline() else null
            fun current() = !destroyed && !retiring && boundGeneration == selectedGeneration &&
                session == token && selected == network && selectedEpoch == epoch &&
                (localDeadline == null || localRoutes.allowsNewSocket(localDeadline))
            check(query.size in 12..4096 && current() && Recovery.current(store.checkpoint(), selectedGeneration))
            val response = physicalDns.exchange(current = ::current) { cancellation, answer ->
                android.net.DnsResolver.getInstance().rawQuery(selected, query, android.net.DnsResolver.FLAG_NO_RETRY,
                    dnsCallbacks, cancellation, object : android.net.DnsResolver.Callback<ByteArray> {
                        override fun onAnswer(response: ByteArray, rcode: Int) { answer.complete(response) }
                        override fun onError(error: android.net.DnsResolver.DnsException) { answer.completeExceptionally(error) }
                    })
            }
            check(response.size <= 65535 && Recovery.current(store.checkpoint(), selectedGeneration) && current())
            return response
        }
        override fun protect(fd: ParcelFileDescriptor, session: String): Boolean = fd.use {
            val generation = boundGeneration
            val selectedEpoch = epoch
            val n = network ?: return false
            fun current() = !destroyed && !retiring && session == token && generation == boundGeneration &&
                selectedEpoch == epoch && n == network && (!localRouteSession || localRoutes.allowsNewSocket())
            if (!current() || !store.checkpoint().let { it.desiredOn && it.generation == generation }) return false
            return try {
                if (!current() || !protect(it.fd)) return false
                n.bindSocket(it.fileDescriptor)
                current()
            } catch (_: Exception) { false }
        }
        override fun reserveAdmission(session: String, generation: Long, reportedEpoch: Long, issuedAt: Long, admitted: Boolean) {
            if (Binder.getCallingUid() != Process.myUid()) return
            handler.post {
                if (!ownsReadyEngine(generation) || token != session || pendingReadyNetwork != null) return@post
                val accepted = PolicyChecks.reserveAdmission(
                    NetworkApplyTiming.Owner(session, generation, reportedEpoch), issuedAt, admitted,
                ) ?: return@post
                val waiting = reserveWake
                if (waiting == null) {
                    val retry = wifiConfirmation ?: return@post
                    if (healthJob != null || internetHealthy || handler.hasCallbacks(earlyProbe) ||
                        handler.hasCallbacks(earlyHandoverProbe)) return@post
                    val live = runCatching { finalTcpOwner(policies.read(), 1, synthetic = false) }.getOrNull()
                    retry.acknowledge(accepted, live, lastProbe, SystemClock.uptimeMillis(),
                        SystemClock.elapsedRealtime(), requiredHealthBackoff)
                    return@post
                }
                reserveWake = null
                val callback = if (waiting.isHandover) earlyHandoverProbe else earlyProbe
                if (healthJob != null || internetHealthy || handler.hasCallbacks(callback) == waiting.tickOnly) return@post
                val pending = handoverRecoveryScope() ?: return@post
                val current = runCatching { finalTcpOwner(policies.read(), 1, synthetic = false) }.getOrNull()
                val earlier = waiting.earlier(accepted, current, pending, lastProbe, SystemClock.elapsedRealtime(),
                    SystemClock.uptimeMillis(), requiredHealthBackoff, handoverRecoveryProbe.isPending(pending),
                    finalTcpRecheck) ?: return@post
                if (waiting.tickOnly) return@post // The regular controller tick owns this check.
                handler.removeCallbacks(callback)
                handler.postAtTime(callback, earlier)
            }
        }
        override fun networkApplied(session: String, generation: Long, reportedEpoch: Long, appliedAt: Long) {
            if (Binder.getCallingUid() != Process.myUid()) return
            val timingConsent = if (appliedAt > 0) OperatorReadGrant.activeTimingScope() else null
            handler.post {
                val reported = NetworkApplyTiming.Owner(session, generation, reportedEpoch)
                nativeNetworkApplied(reported) {
                    if (timingConsent != null && OperatorReadGrant.activeTimingScope() === timingConsent) {
                        store.serialized {
                            val now = SystemClock.elapsedRealtime()
                            networkApplyTiming.applied(reported, networkApplyOwner(now), timingConsent, appliedAt, now)
                        }
                    }
                }
            }
        }
        override fun finalTcpObservation(session: String, generation: Long, epoch: Long, observedAt: Long, serial: Long) {
            if (!io.syn443.android.BuildConfig.DEBUG || Binder.getCallingUid() != Process.myUid()) return
            handler.post {
                if (!ownsReadyEngine(generation) || session != token) return@post
                val reported = NetworkApplyTiming.Owner(session, generation, epoch)
                runCatching {
                    store.serialized {
                        val now = SystemClock.elapsedRealtime()
                        finalTcpSamples.observe(reported, tcpSampleOwner(now), observedAt, serial, now)
                    }
                }
            }
        }
        override fun event(session: String, kind: Int) { handler.post {
            if (SlowEngineStop.isSignal(kind)) {
                // A user Stop already changed intent. This observation belongs
                // only to the retiring session and can never change VPN state.
                stopWindow?.accept(retiring && session == token, kind, SystemClock.uptimeMillis())
                return@post
            }
            if (session != token || !Recovery.current(store.checkpoint(), boundGeneration)) return@post
            if (kind == EngineHostService.READY) {
                val dispatch = dispatchReceipt ?: return@post
                val ownedHost = hostToken ?: return@post
                if (!dispatchOwner.ready(dispatch, ownedHost)) return@post
            }
            trialMove?.let { it.event(kind); return@post }
            val observed = when (kind) {
                EngineHostService.READY -> io.syn443.observability.EngineSignal.READY
                EngineHostService.FAILED -> io.syn443.observability.EngineSignal.FAILED
                EngineHostService.INVALID -> io.syn443.observability.EngineSignal.INVALID
                EngineHostService.LEASE_RESTART -> io.syn443.observability.EngineSignal.LEASE_RESTART
                else -> null // Never persist periodic PULSE or an unknown signal.
            }
            observed?.let { store.observedEngine(it, epoch, boundGeneration) }
            when (kind) {
                EngineHostService.READY -> {
                    val transition = fence.started(checkNotNull(hostToken), SystemClock.uptimeMillis())
                    if (transition.snapshot.phase == HostFence.Phase.RUNNING) {
                        ready = true; lastPulse = SystemClock.uptimeMillis()
                        val swap = replacement
                        if (swap != null) {
                            if (!resumeOverlay(swap)) { retire(false); return@post }
                            replacement = null
                        }
                        ReadyConfig.publish(startingConfig)
                        if (epoch != startNetworkEpoch && network != null) queueReadyNetworkUpdate() else {
                            openOverlayReads()
                            finalTcpRecheck.started(session, boundGeneration, startNetworkEpoch, epoch, network != null)
                            checkRoutes()
                            probe()
                        }
                    }
                    else { terminateOwned(); failed("native_late_start") }
                }
                EngineHostService.PULSE -> lastPulse = SystemClock.uptimeMillis()
                EngineHostService.LEASE_RESTART -> retire(true)
                EngineHostService.FAILED -> failed("native_start_failed")
                EngineHostService.INVALID -> {
                    if (policies.read().journal.phase == "applying") { policies.rollback("native_configuration_rejected"); phase("Recovering", "policy_rollback", boundGeneration) }
                    else phase("NeedsAction", "configuration_or_capability_invalid", boundGeneration)
                    retire(false)
                }
            }
        } }
    }
    // Handler only. A second Connect can supersede a reservation during route
    // preparation, before a ServiceConnection exists. Retire that reservation
    // even if a stale failure cannot update the new intent.
    private fun retireSupersededBind(currentGeneration: Long): Boolean {
        if (destroyed || retiring || host != null ||
            !NativeBindGuard.superseded(dispatchReceipt, currentGeneration)) return false
        retire(false)
        return true
    }
    private fun observeBoundProcess(binder: IBinder, generation: Long): Boolean {
        val process = getSystemService(android.app.ActivityManager::class.java).runningAppProcesses
            ?.singleOrNull { it.uid == Process.myUid() && it.processName == "$packageName:engine" } ?: return false
        if (nativeUnderlayFixture() == "identity-unavailable") {
            store.updateCurrent(generation) { it.put("testNativeIdentityUnavailable", true) }
            return false
        }
        // isBinderAlive is a local observation. Never ask a frozen process
        // for its PID on the same looper responsible for the stop deadline.
        val ticks = NativeBindGuard.confirmedStartTicks(
            process.pid, Process.myPid(), { binder.isBinderAlive }, ::processIdentity,
        ) ?: return false
        hostPid = process.pid
        pidIdentity = ticks
        return true
    }
    private fun connectionFor(session: String, generation: Long,
                              dispatch: io.syn443.host.NativeDispatchOwner.DispatchReceipt) = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName, binder: IBinder) {
            if (destroyed || session != token || !NativeBindGuard.acceptsCallback(
                    connection, dispatchReceipt, this, dispatch, awaitingBindIdentity,
                )) {
                if (this !== connection) runCatching { unbindService(this) }
                return
            }
            awaitingBindIdentity = false
            // This exact registration may identify a frozen process after a
            // newer intent has already revoked permission to deliver the TUN.
            val identified = try { observeBoundProcess(binder, generation) } catch (_: Exception) { false }
            if (retiring) {
                completeRetirement()
                return
            }
            if (!Recovery.current(store.checkpoint(), generation) || !dispatchOwner.current(dispatch, generation)) {
                retire(false)
                return
            }
            if (!identified) {
                failed("native_handshake_failed", generation)
                return
            }
            host = IEngineHost.Stub.asInterface(binder)
            try {
                check(verifiedPid())
                binder.linkToDeath({ handler.post { bindingLost("native_died") } }, 0)
                if (nativeUnderlayFixture() == "hold") {
                    // A PID can appear before this callback. Only this verified binding
                    // can acknowledge the emulator fixture and consume its release.
                    var armed = false
                    store.updateCurrent(generation) { value ->
                        if (value.optString("testNativeStart") == "hold" && !value.has("testNativeHoldGeneration")) {
                            value.put("testNativeHoldGeneration", generation).put("testNativeHoldState", "held")
                            armed = true
                        }
                    }
                    if (!armed) {
                        retire(false)
                        return
                    }
                    val holdUntil = SystemClock.uptimeMillis() + 8_000
                    handler.post(object : Runnable {
                        override fun run() {
                            if (destroyed || session != token || retiring) return
                            if (nativeUnderlayFixture() == "hold" && SystemClock.uptimeMillis() < holdUntil) {
                                handler.postDelayed(this, 100)
                                return
                            }
                            var released = false
                            store.updateCurrent(generation) { value ->
                                if (value.optLong("testNativeHoldGeneration", -1L) != generation) return@updateCurrent
                                released = value.optString("testNativeHoldState") == "requested" &&
                                    SystemClock.uptimeMillis() < holdUntil
                                value.put("testNativeHoldState", if (released) "released" else "expired")
                            }
                            if (released) startConnectedEngine(session, generation, dispatch) else retire(false)
                        }
                    })
                } else {
                    startConnectedEngine(session, generation, dispatch)
                }
            } catch (_: Exception) { failed("native_handshake_failed") }
        }
        private fun bindingLost(code: String) {
            if (destroyed || session != token || this !== connection || dispatch !== dispatchReceipt) return
            // A reconnect delivered by Android after a broken binding cannot
            // supply a replacement PID for this registration's stop deadline.
            awaitingBindIdentity = false
            if (retiring) return
            if (!Recovery.current(store.checkpoint(), generation)) retire(false) else failed(code, generation)
        }
        override fun onServiceDisconnected(name: ComponentName) = bindingLost("native_disconnected")
        override fun onBindingDied(name: ComponentName) = bindingLost("native_binding_died")
        override fun onNullBinding(name: ComponentName) = bindingLost("native_null_binding")
    }
    private fun startConnectedEngine(session: String, generation: Long,
                                     dispatch: io.syn443.host.NativeDispatchOwner.DispatchReceipt) {
        if (destroyed || session != token || retiring || !dispatchOwner.current(dispatch, generation)) return
        trialMove?.let { it.connected(session, dispatch); return }
        startOrdinaryConnectedEngine(session, generation, dispatch)
    }

    private fun startOrdinaryConnectedEngine(session: String, generation: Long, dispatch: DispatchReceipt) {
        if (destroyed || session != token || retiring || !dispatchOwner.current(dispatch, generation)) return
        try {
            var authorized = false
            store.effectCurrent(generation) {
                // A bind can finish after a loss/portal callback or after
                // consent changed. Waiting does not consume a restart.
                if (reportTransportWait(generation)) return@effectCurrent
                val deadline = runCatching { policies.leaseDeadline(runningConfigHash) }.getOrNull()
                if (deadline == null) {
                    phase("BlockedByPolicy", "policy_lease_time_or_scope_invalid", generation)
                    return@effectCurrent
                }
                val underlay = currentNativeUnderlay(generation) ?: return@effectCurrent
                startNetworkEpoch = epoch
                appliedLeaseDeadline = deadline
                val config = checkNotNull(pendingConfig)
                if (config.overlayStamp != null && !LoginController.get(this@TunnelService)
                        .overlayLaunchCurrent(session, runningConfigHash, config.overlayStamp)) return@effectCurrent
                if (replacement?.dispatch() == false) return@effectCurrent
                if (!dispatchOwner.dispatch(dispatch, checkNotNull(hostToken), generation, startNetworkEpoch, epoch)) return@effectCurrent
                check(verifiedPid())
                nativeOwnerFile.record(hostPid, checkNotNull(pidIdentity), generation)
                check(verifiedPid())
                // Owner persistence and the final identity check can block the handler.
                if (trialMove?.permitsBaselineStart(dispatch, deadline) == false) return@effectCurrent
                checkNotNull(host).start(checkNotNull(tun), config.engine, config.routeSelection,
                    session, underlay.name, underlay.index, deadline, generation, startNetworkEpoch,
                    localRouteSession && deadline == 0L && !policies.managed(), platform)
                // Remember only the identity, never the serialized start data.
                staticManagedReceipt = dispatch.takeIf { deadline > 0L && !localRouteSession && config.routeSelection.isEmpty() }
                clearUnderlayWait()
                pendingConfig = null // The controller never retains a serialized setup-key copy after dispatch.
                authorized = true
            }
            if (!authorized) retire(false)
        } catch (_: Exception) { failed("native_handshake_failed", generation) }
    }
    private fun processIdentity(pid: Int): Long? = runCatching {
        val cmd = File("/proc/$pid/cmdline").readText().trimEnd('\u0000')
        if (cmd != "$packageName:engine") return null
        val stat = File("/proc/$pid/stat").readText().substringAfterLast(") ").split(' ')
        stat[19].toLong().takeIf { it > 0 }
    }.getOrNull()
    private fun verifiedPid() = hostPid > 0 && hostPid != Process.myPid() && pidIdentity != null && processIdentity(hostPid) == pidIdentity
    private fun terminateOwned() {
        if (verifiedPid()) Process.killProcess(hostPid)
        // An unverified bind never receives a descriptor. Let onUnbind
        // retire it instead of terminating an arbitrary process by name.
    }
    private fun ownerReleased(): Boolean = runCatching {
        RandomAccessFile(File(noBackupFilesDir, "engine-owner.lock"), "rw").use { file ->
            file.channel.tryLock()?.use { true } ?: false
        }
    }.getOrDefault(false)
    private fun retire(heavy: Boolean, swap: RestrictedReplacement? = null) {
        overlayNetwork = null
        cancelRestrictedCheck()
        discardReplacement()
        replacement = swap
        invalidatePeerStarts()
        peerStartDispatched = false
        dispatchReceipt?.let(dispatchOwner::revoke)
        clearReadyNetworkUpdate()
        networkApplyTiming.clear()
        finalTcpSamples.clear()
        deliveredReadyNetworkEpoch = -1L
        lateWifiValidation.pathChanged(null, SystemClock.elapsedRealtime())
        networkObservations.values.forEach { it.initialWifiProbe.cancel() }
        finalTcpRecheck.pathChanged()
        if (swap?.targetMode != NetworkMode.HOME_WIFI) homeWiFi.observe(null)
        homeReport=null;lastHomeDeadline=0L
        modeChoices.clear();modeReport=null;appliedMode=null;appliedManualExpiry=0L;manualNativeDeadline=0L
        if (swap == null) clearCellularMode()
        appliedDetectorExpiry=0L
        startingConfig = null
        clearOverlayRoutes()
        ReadyConfig.publish(null)
        PolicyChecks.invalidate()
        policyJob?.cancel()
        healthJob?.cancel(); healthJob = null
        handler.removeCallbacks(earlyProbe)
        handler.removeCallbacks(earlyHandoverProbe)
        reserveWake = null
        wifiConfirmation = null
        handoverRecoveryProbe.pathChanged(null)
        firstWifi = null
        OverlaySnapshot.clear()
        localWifiReview.reset()
        RouteSnapshot.cancelled();RouteSnapshot.owner(null);internetHealthy=false
        telemetryProbeScope = null
        if (retiring) return
        token?.let { runCatching { host?.leaseDeadline(it, 1L) } }
        ready = false; retiring = true; retryHeavy = heavy || retryHeavy || store.checkpoint().attempt > 0
        physicalDns.cancelAll()
        retirementAt = SystemClock.uptimeMillis()
        stopWindow = if (token != null && hostPid > 0) SlowEngineStop.Window(retirementAt) else null
        fence.requestStop(retirementAt)
        token?.let { runCatching { host?.stop(it) } }
        completeRetirement()
        if (retiring) handler.postDelayed(drain, 250)
    }
    private val drain = object : Runnable {
        override fun run() {
            if (!retiring) return
            if (SystemClock.uptimeMillis() - retirementAt >= NativeBindGuard.STOP_GRACE_MS) terminateOwned()
            completeRetirement()
            if (retiring) handler.postDelayed(this, 250)
        }
    }
    private fun completeRetirement() {
        // Dispatch is already revoked. Keep only a pending registration until
        // its first callback can identify the owner or the stop window ends.
        val elapsed = SystemClock.uptimeMillis() - retirementAt
        if (NativeBindGuard.awaitingIdentity(awaitingBindIdentity, elapsed)) return
        awaitingBindIdentity = false
        // If identity was unavailable the host must exit via onUnbind. Never
        // signal a PID obtained only by looking up the engine process name.
        if (!unbindRetiringConnection()) return
        if (binding && hostPid == 0 && elapsed < NativeBindGuard.STOP_GRACE_MS) return
        if (verifiedPid()) return
        if (dispatchReceipt == null) {
            // A restarted controller may receive only Stop. The former engine
            // can own a TUN even before taking its SDK lock. Apply the same
            // persisted ownership proof as on Connect, without needing a network.
            if (!nativeOwnerFile.releasePreviousOwner(store.checkpoint().generation, ::processIdentity)) return
        } else {
            // Never terminate an unverified bind. Require both the established
            // process-exit proof and identity lock release before dropping it.
            if (!ownerReleased() || !NativeRetirement.released(this)) return
        }
        token?.let{LoginController.get(this).overlayStopped(it)}
        val exitedReceipt = dispatchReceipt
        dispatchReceipt?.let { dispatch ->
            // All dispatch entry points run on this handler and recheck this
            // revoked receipt. Late connection/hold callbacks cannot start.
            check(dispatchOwner.dispatcherAborted(dispatch))
            hostToken?.let { check(dispatchOwner.confirmedExit(dispatch, it, true)) }
            check(dispatchOwner.release(dispatch))
        }
        staticManagedReceipt = null
        dispatchReceipt = null
        hostToken?.let { fence.confirmedExit(it, true, SystemClock.uptimeMillis()) }
        if (replacement?.stopped() == false) {
            discardReplacement()
            clearCellularMode()
        }
        runCatching {
            stopWindow?.release(SystemClock.uptimeMillis(), SystemClock.elapsedRealtime())?.let(SlowEngineStop::remember)
        }
        stopWindow = null
        hostToken = null
        connection = null
        localRouteSession = false
        localMeshConfirmed = null
        binding = false; host = null; token = null; hostPid = 0; pidIdentity = null; retiring = false; boundGeneration = -1
        pendingConfig = null
        handler.removeCallbacks(drain)
        handler.removeCallbacks(tick)
        store.update { it.put("engineActive", false) }
        val stopped = store.checkpoint()
        val refresh = refreshAfterRetirement
        refreshAfterRetirement = false
        trialMove?.exited(exitedReceipt)
        if (!stopped.desiredOn) {
            localRoutes.reset()
            localTun = null
            tun?.close(); tun = null
            store.event("Off", "user_stop", epoch, stopped.generation)
            stopForeground(STOP_FOREGROUND_REMOVE); foreground = false
            stopSelf(latestStartId)
        } else {
            if (refresh) handler.post { refreshNetwork() }
            handler.post(tick)
        }
    }
    private fun unbindRetiringConnection(): Boolean {
        if (!binding || retirementUnbound) return true
        val retiringConnection = connection ?: return false
        retirementUnbound = try {
            unbindService(retiringConnection)
            true
        } catch (_: IllegalArgumentException) {
            // This exact connection is already unregistered; a late callback
            // still checks the permanently revoked DispatchReceipt.
            true
        } catch (_: Exception) { false }
        return retirementUnbound
    }
    private fun failed(code: String, expectedGeneration: Long? = null) {
        val cp = store.checkpoint()
        if (!cp.desiredOn || retiring || retireSupersededBind(cp.generation)) return
        if (trialMove != null) { retire(false); return }
        if (policies.read().journal.phase == "applying") {
            policies.rollback("native_activation_failed"); phase("Recovering", "policy_rollback"); retire(true); return
        }
        val generation = expectedGeneration ?: boundGeneration.takeIf { it >= 0 } ?: store.checkpoint().generation
        if (!store.updateCurrent(generation) { store.put(it, Recovery.failed(store.checkpoint(it), System.currentTimeMillis(), Math.random())) }) return
        stableSince = 0; successes = 0
        phase("Recovering", code, generation)
        retire(true)
    }
    private fun probe(earlyHandover: Boolean = false, replaceWifiWake: Boolean = false, fromTick: Boolean = false) {
        if (policyJob != null && internetHealthy) return
        if (healthJob != null || !ready || pendingReadyNetwork != null) return
        val selected = network ?: return
        val checkpoint = store.checkpoint()
        if (!Recovery.current(checkpoint, boundGeneration)) return
        val retryScope = handoverRecoveryScope()
        if (earlyHandover && (retryScope == null || !handoverRecoveryProbe.isPending(retryScope))) return
        val nowMs = SystemClock.uptimeMillis()
        val firstWifiRetry = firstWifi?.pending == true && nowMs - lastProbe < HandoverRecoveryProbe.PERIODIC_MS
        if (firstWifiRetry && (earlyHandover || !firstWifiDue(nowMs))) return
        val ownedCellularTick = fromTick && cellularTickDue(nowMs)
        val wifiTick = fromTick && nowMs - lastProbe < HandoverRecoveryProbe.PERIODIC_MS &&
            !firstWifiRetry && !ownedCellularTick
        if (wifiTick && !wifiReserveDue(nowMs)) return
        val recoveredFirstTls = ownedCellularTick && finalTcpRecheck.recoveredFirstTls
        if (!earlyHandover && !ownedCellularTick && !requiredHealthBackoff.ready(nowMs)) {
            if (replaceWifiWake) requiredHealthBackoff.capabilityWakeAt(
                retryScope, probeContext?.network?.validated == true, lastProbe, nowMs,
            )?.let { handler.postAtTime(earlyProbe, it) }
            return
        }
        yieldPeerStarts()
        // The detector and live checks share the serial coordinator. Cancel
        // its receipt wait or active sockets even if this check needs a gap.
        cancelRestrictedCheck()
        if (cellularMode.isInitialized()) cellularMode.value.yieldToRequired()
        val gap = if (lastProbe > 0) healthProbeGap() else 0L
        val remaining = networkObservations[selected]?.initialWifiProbe?.remaining(SystemClock.elapsedRealtime(), gap) ?: gap
        if (remaining > 0) {
            if (firstWifiRetry) return // Only an existing tick may dispatch this check.
            val retry = if (earlyHandover) earlyHandoverProbe else earlyProbe
            handler.removeCallbacks(retry)
            handler.postDelayed(retry, remaining)
            return
        }
        handler.removeCallbacks(earlyProbe)
        val currentToken = token; val currentEpoch = epoch; val generation = boundGeneration
        val initialPolicy = policies.read()
        val activation = initialPolicy.journal.activationGeneration
        val reportHash = runningConfigHash
        val synthetic = io.syn443.android.BuildConfig.DEBUG && android.os.Build.HARDWARE in setOf("ranchu", "goldfish") && store.read().optBoolean("testHealth")
        val reportTicket = if(synthetic)null else policies.pendingActivationReport(reportHash)
        val targets=runCatching {policies.internetChecks(runningConfigHash,synthetic)}.getOrElse {
            firstWifi = null
            wifiReturn.observe(null)
            finalTcpRecheck.resetSeries()
            trialHealth.clear()
            internetHealthy=false
            localWifiReview.reset()
            phase("BlockedByPolicy","health_policy_not_authorized",generation)
            return
        }
        val recheckOwner = runCatching { finalTcpOwner(initialPolicy, targets.size, synthetic) }.getOrNull()
        val firstBatch = if (lastProbe == 0L) firstWifi else null
        if (firstWifiRetry && firstWifi?.consume(recheckOwner, FinalTcpRecheck.reserveProof(targets),
                lastProbe, SystemClock.uptimeMillis(), SystemClock.elapsedRealtime(), requiredHealthBackoff,
                handoverRecoveryProbe) != true) return
        if (lastProbe != 0L) firstWifi = null
        handler.removeCallbacks(earlyHandoverProbe)
        reserveWake = null
        val startedAt = SystemClock.uptimeMillis()
        if (earlyHandover) {
            if (!handoverRecoveryProbe.dispatched(checkNotNull(retryScope), startedAt, SystemClock.elapsedRealtime())) return
        } else handoverRecoveryProbe.clearPending()
        // Detach before dispatch, even if admission later fails. No other check
        // can inherit a timeout, an accepted comparison or a consumed slot.
        val wifiTicket = wifiConfirmation
        wifiConfirmation = null
        if (wifiTick && wifiTicket?.consume(recheckOwner, FinalTcpRecheck.reserveProof(targets), lastProbe,
                startedAt, SystemClock.elapsedRealtime(), requiredHealthBackoff) != true) return
        val timeoutRetry = wifiTicket?.takeIf {
            earlyHandover && it.retry(recheckOwner, FinalTcpRecheck.reserveProof(targets), lastProbe,
                startedAt, SystemClock.elapsedRealtime())
        }
        // Limited to the live tunnel. Activation, enrollment and detector
        // checks retain their original single-handshake behavior.
        val currentHost = host
        val firstResponseProof = if (!internetHealthy && recheckOwner?.transport == PhysicalTransport.CELLULAR &&
            retryScope != null && handoverRecoveryProbe.canConfirmFirstCellularResponse(retryScope, startedAt))
            FinalTcpRecheck.reserveProof(targets) else ""
        if (ownedCellularTick || finalTcpRecheck.cellularPending && startedAt - lastProbe < HandoverRecoveryProbe.PERIODIC_MS) {
            // The ordinary tick keeps spacing and backoff even when the first
            // response timeout also needs the unused path allowance.
            if (earlyHandover || internetHealthy != recoveredFirstTls ||
                recoveredFirstTls != finalTcpRecheck.recoveredFirstTls) return
            val confirmed = requiredHealthBackoff.consumeCellularConfirmation(lastProbe, startedAt) {
                val elapsed = SystemClock.elapsedRealtime()
                finalTcpRecheck.consumeCellular(recheckOwner, FinalTcpRecheck.reserveProof(targets), elapsed) {
                    retryScope != null && handoverRecoveryProbe.claimFirstCellularResponse(
                        retryScope, startedAt, elapsed, recoveredFirstTls)
                }
            }
            if (!confirmed) return
        }
        // Only an existing real mandatory HTTPS batch may enable an
        // additional management observation. Never launch a new health probe
        // just to obtain a Wi-Fi vote, or reuse a result from a prior tick.
        // Keep only an identity and a count. Never keep destinations, or run a
        // new probe for a trial. A normal successful recheck preserves ownership.
        val observedPath = if (!synthetic && initialPolicy.enrolled && initialPolicy.journal.phase == "committed" &&
            initialPolicy.journal.candidate == null) trialPath() else null
        val trialCheck = if (observedPath != null && initialPolicy.ticket != null)
            trialHealth.begin(observedPath.receipt, observedPath.applied, initialPolicy.ticket, targets.size) else null
        if (trialCheck == null) trialHealth.clear()
        val wifiStart = if (synthetic) null else wifiBatch(initialPolicy)
        wifiReturn.observe(wifiStart?.fence?.scope)
        val dnsBatch = probeDnsHistory.prepare(
            physicalPathContinuity.currentToken, generation, activation, reportHash,
            supervised = !synthetic && tun != null,
        )
        val job = PolicyChecks(synthetic, retryClosedHandshake = !synthetic, freshDns = dnsBatch?.refresh == true)
        healthJob = job
        lastProbe = startedAt
        val accepted = RequiredProbeDispatch.submit(LoginController.get(this).admission, checks) {
            val batchStarted = SystemClock.elapsedRealtime()
            val result = job.run(targets)
            val batchCompleted = SystemClock.elapsedRealtime()
            val batchDuration = batchCompleted - batchStarted
            val ok = result.complete && result.values().all {it}
            val code = when (job.failure) {
                io.syn443.health.Failure.DNS -> "dns_resolution_failed"
                io.syn443.health.Failure.TLS -> "tls_failed"
                io.syn443.health.Failure.EOF -> "transport_eof"
                io.syn443.health.Failure.TIMEOUT -> when (job.failureStage) {
                    io.syn443.health.Stage.RESOLVE -> "dns_timeout"
                    io.syn443.health.Stage.CONNECT -> "tcp_timeout"
                    io.syn443.health.Stage.TLS -> "tls_timeout"
                    io.syn443.health.Stage.REQUEST -> "request_timeout"
                    io.syn443.health.Stage.RESPONSE -> "response_timeout"
                    else -> "network_timeout"
                }
                null -> "required_https_failed"
                else -> "transport_failed"
            }
            handler.post {
                if (healthJob !== job) return@post
                healthJob = null
                val currentPolicy = if (destroyed || retiring || !ready || currentToken != token || currentEpoch != epoch)
                    null else policies.read()
                if (currentPolicy == null || activation != currentPolicy.journal.activationGeneration ||
                    !Recovery.current(store.checkpoint(), generation)) {
                    trialHealth.clear()
                    wifiReturn.observe(null)
                    finalTcpRecheck.resetSeries()
                    return@post
                }
                if(runCatching {policies.internetChecks(runningConfigHash,synthetic)==targets}.getOrDefault(false).not()) {
                    trialHealth.clear()
                    wifiReturn.observe(null)
                    finalTcpRecheck.resetSeries()
                    internetHealthy=false
                    localWifiReview.reset()
                    phase("BlockedByPolicy","health_policy_not_authorized",generation)
                    return@post
                }
                probeDnsHistory.completed(dnsBatch, result)
                if (trialCheck != null && observedPath != null) {
                    trialHealth.complete(trialCheck, result, synthetic, observedPath.current() &&
                        currentPolicy.ticket == trialCheck.ticket && currentPolicy.journal.phase == "committed" &&
                        currentPolicy.journal.candidate == null, batchStarted, batchCompleted, SystemClock.elapsedRealtime())
                }
                if (probeContext?.network?.let { it.transport == PhysicalTransport.WIFI && !it.validated } == true) {
                    val owner = if (synthetic || host !== currentHost || targets.singleOrNull()?.let {
                            it.required && it.type == "https_204"
                        } != true) null else lateWifiOwner(initialPolicy, batchCompleted)
                    if (owner == null || policies.read().ticket != initialPolicy.ticket) {
                        lateWifiValidation.pathChanged(null, SystemClock.elapsedRealtime())
                    } else {
                        lateWifiValidation.observed(owner, activation, result, batchCompleted)
                    }
                }
                // Request a native comparison. Only a separate mandatory
                // check can confirm that the route has recovered.
                // A timed-out confirmation on the same owner must still reach
                // the ordinary incomplete-result path and retire Online.
                val after = if (recheckOwner != null && host === currentHost && (result.complete || recoveredFirstTls))
                    runCatching { finalTcpOwner(policies.read(), targets.size, synthetic) }.getOrNull() else null
                if ((firstWifiRetry || recoveredFirstTls) && (recheckOwner == null || recheckOwner != after)) {
                    wifiReturn.observe(null)
                    finalTcpRecheck.resetSeries()
                    return@post
                }
                val issuedAt = SystemClock.elapsedRealtime()
                // IPC freshness includes suspend. The handler and native comparison
                // use uptime, sampled no earlier than the IPC timestamp.
                val issuedUptime = SystemClock.uptimeMillis()
                val proof = if (after != null) FinalTcpRecheck.reserveProof(targets) else ""
                val fresh = FinalTcpRecheck.freshResponse(batchCompleted, issuedAt)
                val firstProof = if (fresh && !internetHealthy && retryScope != null &&
                    handoverRecoveryProbe.canConfirmFirstCellularResponse(retryScope, issuedUptime)) firstResponseProof else ""
                val admitted = finalTcpRecheck.admit(
                    recheckOwner, after, batchStarted, result, issuedAt, proof,
                    initialWifiRetry = firstWifiRetry,
                    previouslyHealthy = internetHealthy && fresh,
                    firstResponseProof = firstProof,
                )
                val comparisonSent = admitted?.let { owner ->
                    currentHost != null && runCatching {
                        currentHost.recheckFinalTcp(owner.session, owner.generation, owner.epoch, issuedAt,
                            proof, false)
                    }.isSuccess
                } == true
                if (fresh && admitted == null && !internetHealthy) {
                    firstBatch?.observe(recheckOwner, after, proof, result, startedAt, batchStarted, issuedAt)
                }
                // An IPC write does not prove a switch. A failed Binder return on
                // cellular is also an uncertain delivery. Only a previously healthy
                // route earns an ordinary confirmation. A first Wi-Fi failure must
                // still qualify for the existing handover allowance below.
                val pairedReserve = (comparisonSent || admitted != null && after?.transport == PhysicalTransport.CELLULAR) &&
                    FinalTcpRecheck.isDigest(proof) && result.observations.singleOrNull()?.repeatedTlsEof == true
                val confirmReserve = pairedReserve && internetHealthy
                val wifiReserve = pairedReserve && after?.transport == PhysicalTransport.WIFI
                if (ok && after != null && FinalTcpRecheck.freshResponse(batchCompleted, issuedAt)) {
                    finalTcpRecheck.arm(recheckOwner, after, result, proof, batchCompleted,
                        firstProof, batchStarted, issuedAt)?.let { owner ->
                        runCatching {
                            currentHost?.recheckFinalTcp(owner.session, owner.generation, owner.epoch,
                                batchCompleted, proof, true)
                        }
                    }
                }
                // A one-way dispatch alone cannot attest that native admitted a comparison.
                // Both the sample and any reply are processed on this handler.
                val request = if (admitted != null && FinalTcpRecheck.isDigest(proof) &&
                    result.observations.singleOrNull()?.repeatedTlsEof == true)
                    PolicyCheckSnapshot.ReserveRequest(admitted, issuedAt) else null
                PolicyChecks.recordInternet(result, generation, currentEpoch, activation, request)
                if (wifiStart != null) {
                    val live = if (host === currentHost && runningConfigHash == reportHash && network == selected)
                        wifiBatch(policies.read()) else null
                    val verified = ok && batchCompleted >= batchStarted && batchCompleted <= SystemClock.elapsedRealtime() &&
                        wifiStart.confirms(live, synthetic, targets, result)
                    wifiReturn.record(wifiStart.fence.scope, wifiStart.fence.choice.effective, batchStarted,
                        SystemClock.elapsedRealtime(), verified)
                }
                if (!result.complete) {
                    handoverRecoveryProbe.discardAfterSuccess()
                    internetHealthy=false
                    localWifiReview.reset()
                    phase("Recovering", "health_check_" + checkNotNull(result.incompleteOutcome).name.lowercase(java.util.Locale.ROOT), generation)
                    return@post
                }
                // A failed DNS/TLS check also completes startup for reporting.
                // This scope cannot establish connectivity or authorize traffic.
                if (currentPolicy.enrolled && host === currentHost && runningConfigHash == reportHash && network == selected) {
                    telemetryProbeScope = routeScope(currentPolicy)
                }
                // Only a completed, current, real mandatory batch can annotate an
                // existing state transition. Transport alone never proves home or restricted LTE.
                val measurement = if (synthetic) null else probeContext?.network?.transport
                    ?.adaptiveNetworkMode()?.takeUnless { it == NetworkMode.UNKNOWN }
                    ?.let { ProbeMeasurement(batchDuration, it) }
                // A synthetic success can set internetHealthy. Only a fresh, real
                // mandatory result on this exact local session may move the tunnel.
                val localWifiCheck = localRouteSession && !synthetic && !initialPolicy.managed && !currentPolicy.managed &&
                    host === currentHost && currentHost != null && ownsReadyEngine(generation) &&
                    runningConfigHash == reportHash && network == selected && pendingReadyNetwork == null &&
                    dispatchReceipt != null && appliedLeaseDeadline == 0L &&
                    probeContext?.network?.let { it.transport == PhysicalTransport.WIFI && !it.captive } == true &&
                    targets.singleOrNull()?.let { it.required && it.type == "https_204" } == true &&
                    result.observations.size == 1 && batchCompleted >= batchStarted &&
                    FinalTcpRecheck.freshResponse(batchCompleted, SystemClock.elapsedRealtime())
                val lostProof = localWifiReview.completed(localWifiCheck, ok, internetHealthy)
                if (ok) {
                    handoverRecoveryProbe.succeeded(retryScope, probeContext?.network?.validated == true,
                        SystemClock.elapsedRealtime(), finalTcpRecheck.recoveredFirstTls)
                    internetHealthy=true
                    val now = SystemClock.uptimeMillis()
                    if (stableSince == 0L) stableSince = now
                    successes++
                    requiredHealthBackoff.stable(now - stableSince, successes)
                    val current = store.adjustCheckpoint {
                        if (Recovery.current(it, generation)) Recovery.stable(it, now - stableSince, successes) else it
                    }
                    if (!Recovery.current(current, generation)) return@post
                    phase("Online", "required_https_ok", generation, measurement = measurement)
                    // Observe this exact renewed receipt only after a fresh owned request.
                    // No new probe, transport, activation generation or native restart.
                    reportTicket?.let { ticket ->
                        policies.confirmActive(ticket,reportHash) {
                            !destroyed && !retiring && ready && currentToken!=null && token==currentToken &&
                                epoch==currentEpoch && boundGeneration==generation && runningConfigHash==reportHash &&
                                Recovery.current(store.checkpoint(),generation)
                        }
                    }
                } else {
                    internetHealthy=false
                    stableSince = 0; successes = 0
                    if (!Recovery.current(store.checkpoint(), generation)) return@post
                    requiredHealthBackoff.failed(SystemClock.uptimeMillis(), Math.random())
                    val routes=RouteSnapshot.view(store.read()).getJSONArray("routes")
                    val partial=(0 until routes.length()).any {routes.getJSONObject(it).optString("state")=="working"}
                    phase(if(partial)"Degraded" else "Recovering", code, generation, measurement = measurement)
                    if (lostProof && probeContext?.network?.validated == false) {
                        if (!Recovery.current(store.checkpoint(), generation) ||
                            !FinalTcpRecheck.freshResponse(batchCompleted, SystemClock.elapsedRealtime())) return@post
                        // The alternate network may have arrived before this failure.
                        // Reuse the normal retirement fence and never schedule old-path retries.
                        refreshNetwork(localWifiProofLost = true)
                        if (retiring || !ready || token != currentToken || epoch != currentEpoch) return@post
                    }
                    // A remaining Wi-Fi handover allowance must not race a
                    // reserve comparison or bypass its ordinary health backoff.
                    val handoverRequested = !confirmReserve && retryScope != null && PolicyChecks.isHandoverRecoveryEligible(result,
                            retryScope.transport, probeContext?.network?.validated == true,
                            realTargets = if (synthetic) emptyList() else targets) &&
                        handoverRecoveryProbe.request(retryScope, SystemClock.uptimeMillis(),
                            PolicyChecks.onlyClosedHandshakes(result), SystemClock.elapsedRealtime())
                    if (!handoverRequested) handoverRecoveryProbe.discardAfterSuccess()
                    if (handoverRequested && !wifiReserve) {
                        // The live engine stays owned. Only the mandatory confirmation may run before normal backoff.
                        if (handler.postDelayed(earlyHandoverProbe, healthProbeGap().coerceAtLeast(0L)) && fresh) {
                            wifiConfirmation = WifiReserveConfirmation.afterTimeout(
                                recheckOwner, after, proof, result, startedAt, batchStarted,
                            )
                        }
                    } else if (wifiReserve && !confirmReserve && fresh && request != null && timeoutRetry != null) {
                        if (timeoutRetry.compare(after, proof, request, issuedUptime)) wifiConfirmation = timeoutRetry
                    } else if (handoverRequested || confirmReserve) {
                        val now = SystemClock.uptimeMillis()
                        val transport = if (wifiReserve) PhysicalTransport.WIFI else PhysicalTransport.CELLULAR
                        val wake = requiredHealthBackoff.scheduleReserve(startedAt, now, issuedUptime, transport)
                        val callback = if (handoverRequested) earlyHandoverProbe else earlyProbe
                        if (wake == null && handoverRequested) handoverRecoveryProbe.clearPending()
                        val waiting = if (wake == null) {
                            confirmReserve && fresh && transport == PhysicalTransport.CELLULAR && !handler.hasCallbacks(callback)
                        } else (handoverRequested || !handler.hasCallbacks(callback)) && handler.postAtTime(callback, wake)
                        if (waiting && request != null && after != null && retryScope != null) {
                            reserveWake = FinalTcpRecheck.ReserveWake(
                                request, after, retryScope, startedAt, issuedUptime, wake, isHandover = handoverRequested,
                            )
                        }
                    }
                    // A target/network failure is not evidence that the native process must restart.
                }
            }
        }
        if (accepted && healthJob === job) probeDnsHistory.admitted(dnsBatch)
        if (!accepted && healthJob === job) {
            trialHealth.clear()
            wifiReturn.observe(null)
            finalTcpRecheck.resetSeries()
            healthJob = null
            job.cancel()
        }
    }
    private fun healthProbeGap(): Long = RequiredHealthBackoff.MIN_PROBE_GAP_MS - (SystemClock.uptimeMillis() - lastProbe)
    private val earlyProbe = Runnable { probe() }
    private val earlyHandoverProbe = Runnable { probe(earlyHandover = true) }
    private fun allowsDeferredFirstTunnel(generation: Long, engineHash: String? = null): Boolean {
        val state = store.read()
        if (!Recovery.current(store.checkpoint(state), generation)) return false
        if (!state.optBoolean("permitOnlyConnect")) return true
        val isolation = tun != null || isAlwaysOn || isLockdownEnabled
        if (admitDeferredFirstTunnel(isolation, engineHash, LoginController.get(this)::hasRenewedConnectPermit))
            return true
        if (!isolation && !state.optBoolean("resumeRequired"))
            store.event("NeedsAction", "explicit_resume_required", epoch, generation, requireExplicitResume = true)
        return false
    }
    private fun blackhole(generation: Long = store.checkpoint().generation, engineHash: String? = null,
                          profile: LocalTun? = null, beforeActivation: (() -> Unit)? = null): Boolean = store.serialized {
        if (!allowsDeferredFirstTunnel(generation, engineHash)) return@serialized false
        beforeActivation?.invoke()
        val changed = if (profile == null) localTun != null else !profile.sameAs(localTun)
        if (tun == null || engineHash != null && changed) {
            val builder = Builder().setSession("SYN443")
            if (profile == null) {
                builder.setMtu(1400).addAddress("192.0.2.1", 30).addAddress("fd00:443::1", 126)
                    .addRoute("0.0.0.0", 0).addRoute("::", 0).addDnsServer("192.0.2.2")
            } else {
                // No IPv6 address, route or allowFamily: Android blocks the unused family.
                builder.setMtu(profile.mtu).addAddress(profile.address, 30)
                    .addRoute("0.0.0.0", 0).addDnsServer(profile.dns).setMetered(profile.metered)
                network?.let { builder.setUnderlyingNetworks(arrayOf(it)) }
            }
            val replacementTun = builder.setBlocking(false).establish() ?: error("VPN unavailable")
            val previousTun = tun
            tun = replacementTun
            localTun = profile
            runCatching { previousTun?.close() }
        }
        if (engineHash != null && store.read().optBoolean("permitOnlyConnect"))
            store.update { it.remove("permitOnlyConnect") }
        true
    }
    private fun policyTick() = store.serialized {
        if (!allowsDeferredFirstTunnel(store.checkpoint().generation)) return@serialized
        policyStep()
        if (nativeUnderlayFixture() == "expired-policy" && store.read().optString("phase") == "BlockedByPolicy") {
            store.update { it.put("testNativeUnderlayPolicyTick", true) }
        }
        if (host != null && ready && !retiring) {
            val deadline = runCatching { policies.leaseDeadline(runningConfigHash) }.getOrDefault(1L)
            if (deadline == 1L) {
                terminateOwned(); retire(false); phase("BlockedByPolicy", "policy_lease_time_or_scope_invalid")
            } else if(policies.read().journal.phase!="applying" &&
                (runningHasSetup && policies.overlayNeedsRotation(runningConfigHash) ||
                    runningOverlayMode=="waiting" && policies.overlayLaunchMode(runningConfigHash) in setOf("enrolling","reconciling","keyless") ||
                    runningOverlayMode=="reconciling" && policies.overlayLaunchMode(runningConfigHash)=="keyless")) {
                // Registration is durable and the local grant is erased. Wait
                // for activation commit, then retire SDK/Go String copies once
                // and restart from the same owned keys without a setup key.
                runningHasSetup=false;runningOverlayMode="";retire(false);phase("Recovering","overlay_material_changed")
            } else if (appliedLeaseDeadline > 0 && SystemClock.elapsedRealtime() >= appliedLeaseDeadline) {
                // A TUN whose native reader expired is never resurrected by a lease renewal.
                retire(true)
            } else if (deadline != appliedLeaseDeadline) {
                runCatching { host?.leaseDeadline(checkNotNull(token), deadline); appliedLeaseDeadline = deadline }
                    .onFailure { failed("native_lease_update_failed") }
            }
        }
    }
    private fun policyStep() {
        val current = store.checkpoint()
        if (!current.desiredOn) { measuredBaseline = null; policyJob?.cancel(); return }
        val d = runCatching { policies.read() }.getOrElse {
            if (host != null) retire(false)
            phase("BlockedByPolicy", "policy_store_unavailable"); return
        }
        if (!d.managed) { measuredBaseline = null; return }
        val physical = network?.takeUnless { underlayWaiting(current.generation) }
        if (d.enrolled && physical != null) {
            val now = SystemClock.uptimeMillis()
            val upcoming = host != null && !retiring && periodicProbeDue(now) && pendingReadyNetwork == null &&
                healthJob == null && (policyJob == null || !internetHealthy) &&
                (requiredHealthBackoff.ready(now) || cellularTickDue(now)) && Recovery.current(current, boundGeneration)
            val initialTelemetryReady = host != null && ownsReadyEngine(current.generation) &&
                healthJob == null && policyJob == null && telemetryProbeScope != null &&
                telemetryProbeScope == routeScope(d) && d.journal.active != null && d.journal.candidate == null &&
                d.journal.phase in setOf("committed", "degraded", "rolled_back")
            val refreshed = LoginController.get(this).admission.beforePeriodicProbe(lastProbe.takeIf { upcoming }) {
                policies.refreshAssigned(forcePolicyFetch, physical.networkHandle, current.generation,
                    initialTelemetryReady = initialTelemetryReady)
            }
            if (refreshed) forcePolicyFetch = false
        }
        if (!d.enrolled && physical != null && !policyFetchRunning && policies.admitFetch(forcePolicyFetch)) {
            val delivery = checkNotNull(d.binding)
            policyFetchRunning = true; forcePolicyFetch = false
            val generation = store.checkpoint().generation; val currentEpoch = epoch
            val activation = d.journal.activationGeneration
            policyWorker.execute {
                val response = runCatching {
                    val c = policies.deliveryConnection(physical, delivery)
                    try {
                        c.connectTimeout = 5_000; c.readTimeout = 5_000; c.instanceFollowRedirects = false
                        val cancel = Runnable { c.disconnect() }; handler.postDelayed(cancel, 12_000)
                        c.setRequestProperty("Authorization", "Bearer " + delivery.bearer)
                        c.setRequestProperty("X-SYN443-Device", delivery.device)
                        require(c.responseCode == 200 && c.date > 0)
                        val bytes = try { c.inputStream.use { input ->
                            val result = java.io.ByteArrayOutputStream(); val chunk = ByteArray(8192)
                            while (true) { val n = input.read(chunk); if (n < 0) break; require(n > 0 && result.size() + n <= 524_288); result.write(chunk, 0, n) }
                            result.toByteArray()
                        } } finally { handler.removeCallbacks(cancel) }
                        Policy.utf8(bytes).trim() to c.date
                    } finally { c.disconnect() }
                }
                handler.post {
                    policyFetchRunning = false
                    if (destroyed || !Recovery.current(store.checkpoint(), generation) || currentEpoch != epoch || policies.read().binding != delivery || policies.read().journal.activationGeneration != activation) return@post
                    response.onSuccess { (raw, time) -> runCatching { store.effectCurrent(generation) {
                        if (policies.read().journal.activationGeneration == activation && policies.read().binding == delivery) policies.received(raw, time, store.originalConfig())
                    } }
                        .onFailure { store.event(store.read().optString("phase"), "policy_response_rejected", epoch, generation) } }
                    reconcile()
                    handler.removeCallbacks(tick); handler.post(tick)
                }
            }
        }
        if (d.journal.phase == "applying" && android.os.SystemClock.elapsedRealtime() >= d.applyDeadlineElapsed) {
            policies.rollback("activation_deadline"); retire(false); phase("Recovering", "policy_rollback"); return
        }
        if (d.journal.phase !in setOf("prepared", "applying")) {
            measuredBaseline = null
            if (runCatching { policies.config {null} }.isFailure) {
                if (host != null) { terminateOwned(); retire(false) }
                if (prepare(this) == null && !runCatching { blackhole() }.getOrDefault(true)) return
                phase("BlockedByPolicy", "policy_lease_time_or_scope_invalid")
            }
            return
        }
        val candidate = runCatching { policies.allowed(d.journal.candidate, d) }.getOrNull()
        if (candidate == null) {
            if (runCatching { policies.now(d) }.isSuccess) {
                if (d.journal.phase == "applying") policies.rollback("candidate_expired_or_revoked") else policies.discardPrepared("candidate_expired_or_revoked")
            }
            if (runCatching { policies.allowed(d.journal.active, d) }.getOrNull() == null) {
                if (host != null) { terminateOwned(); retire(false) }
                if (prepare(this) == null && !runCatching { blackhole() }.getOrDefault(true)) return
                phase("BlockedByPolicy", "policy_lease_time_or_scope_invalid")
            }
            return
        }
        if (d.journal.phase == "prepared") {
            val activeAuthorized = runCatching { policies.allowed(d.journal.active, d) }.getOrNull() != null
            when (Policy.preparation(store.checkpoint().desiredOn, d.journal.active != null, activeAuthorized,
                host != null || binding || retiring, ready && !retiring, runningConfigHash != candidate.payload.contentHash,
                Recovery.replacementReady(store.checkpoint(), System.currentTimeMillis()), unsignedBaselineAllowed = !d.enrolled)) {
                Preparation.REVOKE_OWNER -> { terminateOwned(); retire(true); return }
                Preparation.BEGIN_WITHOUT_BASELINE -> {
                    measuredBaseline = null
                    policies.begin(emptyList())
                    return
                }
                Preparation.WAIT -> {
                    if (d.journal.active != null && !activeAuthorized) {
                        if (prepare(this) == null && !runCatching { blackhole() }.getOrDefault(true)) return
                        phase("BlockedByPolicy", "policy_waiting_restart_budget")
                    }
                    return
                }
                Preparation.CHECK_BASELINE -> Unit
            }
        }
        if (!ready || retiring || policyJob != null || network == null || pendingReadyNetwork != null) return
        if (d.journal.phase == "applying" && runningConfigHash != candidate.payload.contentHash) { retire(true); return }
        if (d.journal.phase == "applying") {
            // Same-config renewal may retain its native owner and staged generation.
            // The durable apply start still requires an independent new request receipt.
            val scope=routeScope() ?: return
            RouteSnapshot.owner(scope)
            val started=d.applyDeadlineElapsed-candidate.payload.activation.timeoutSeconds*1000L
            val newAttempt=RouteSnapshot.prepareActivation(scope,started) { tag ->
                adaptiveRoutes?.requestGroupCheck(scope,tag,started)
            }
            if(newAttempt)token?.let {runCatching {host?.cancelRouteChecks(it)}}
            checkRoutes(activation=true)
            if (!ready || retiring || routeScope() != scope) return
            when (RouteSnapshot.activation(scope,started)) {
                io.syn443.recovery.RouteActivation.WAIT -> return
                io.syn443.recovery.RouteActivation.FAILED -> {
                    if (policies.rollback("required_route_failed")) { retire(false); phase("Recovering", "policy_rollback") }
                    return
                }
                io.syn443.recovery.RouteActivation.READY -> Unit
            }
        }
        if (android.os.SystemClock.elapsedRealtime() - lastPolicyCheck < 10_000) return
        lastPolicyCheck = android.os.SystemClock.elapsedRealtime()
        invalidatePeerStarts()
        // Activation uses the same bounded process-wide probe pool.
        cancelRestrictedCheck()
        if (cellularMode.isInitialized()) cellularMode.value.yieldToRequired()
        finalTcpRecheck.resetSeries()
        if (internetHealthy) { healthJob?.cancel(); healthJob = null }
        val job = PolicyChecks.forPolicyDecision(
            synthetic = io.syn443.android.BuildConfig.DEBUG &&
                android.os.Build.HARDWARE in setOf("ranchu", "goldfish") && store.read().optBoolean("testHealth"),
        )
        policyJob = job
        val generation = store.checkpoint().generation; val activation = d.journal.activationGeneration
        val currentEpoch = epoch; val session = token
        val accepted = RequiredProbeDispatch.submit(LoginController.get(this).admission, policyWorker) {
            val batch = job.run(candidate.payload.activation.checks)
            handler.post {
                if (policyJob === job) policyJob = null
                if (!ownsReadyEngine(generation) || !Recovery.current(store.checkpoint(), generation) ||
                    currentEpoch != epoch || session != token) return@post
                // An async durable begin can complete while an older baseline job is still pending.
                // Never count that job as a candidate result.
                if (policies.read().journal != d.journal) return@post
                PolicyChecks.record(batch,generation,currentEpoch,activation)
                if (!batch.complete) {
                    store.event(store.read().optString("phase"), "policy_checks_" + checkNotNull(batch.incompleteOutcome).name.lowercase(java.util.Locale.ROOT), epoch, generation)
                    val now = android.os.SystemClock.elapsedRealtime()
                    if (now >= nextFastPolicyAdmission && batch.observations.any {
                        it.failure == io.syn443.health.Failure.WORKER_REJECTED || it.failure == io.syn443.health.Failure.WORKER_START_TIMEOUT
                    }) {
                        // One earlier admission attempt per normal interval. The
                        // candidate still needs all checks before its original deadline.
                        nextFastPolicyAdmission = now + 10_000
                        lastPolicyCheck = minOf(lastPolicyCheck, now - 8_000)
                    }
                    return@post
                }
                val results = batch.values()
                if (d.journal.phase == "prepared") {
                    var began = false
                    store.effectCurrent(generation) {
                        if (policies.read().journal == d.journal &&
                            (runningConfigHash == candidate.payload.contentHash || Recovery.replacementReady(store.checkpoint(), System.currentTimeMillis()))) {
                            val previous = runCatching { policies.allowed(d.journal.active, d) }.getOrNull()
                            val measured = MeasuredBaseline.capture(d.journal, previous, runningConfigHash,
                                candidate, generation, currentEpoch, results)
                            began = policies.begin(measured?.values.orEmpty())
                            if (began) measuredBaseline = measured
                        }
                    }
                    // Enrolled begin is asynchronous: keep the baseline owner until the durable
                    // applying view wakes policyTick, which then retires it before replacement.
                    if (began && !d.enrolled && runningConfigHash != candidate.payload.contentHash) retire(true)
                } else if (d.journal.phase == "applying") {
                    // Global HTTPS is a separate gate, never proof for an individual outbound.
                    val routeStarted=d.applyDeadlineElapsed-candidate.payload.activation.timeoutSeconds*1000L
                    when (RouteSnapshot.activation(routeScope() ?: return@post,routeStarted)) {
                        io.syn443.recovery.RouteActivation.WAIT -> return@post
                        io.syn443.recovery.RouteActivation.FAILED -> {
                            if (policies.rollback("required_route_failed")) { retire(false); phase("Recovering", "policy_rollback") }
                            return@post
                        }
                        io.syn443.recovery.RouteActivation.READY -> Unit
                    }
                    val passed = candidate.payload.activation.checks.indices.all { !candidate.payload.activation.checks[it].required || results[it] }
                    val degraded = measuredBaseline?.matches(d.journal, generation, currentEpoch) == true &&
                        Policy.allowsDegraded(d.journal, candidate, results)
                    // A missing comparison can still be followed by a complete healthy batch.
                    // Otherwise policyStep rolls back once at the original activation deadline.
                    if ((passed || degraded) && android.os.SystemClock.elapsedRealtime() < d.applyDeadlineElapsed) {
                        var finished = false
                        val proofScope=routeScope() ?: return@post
                        store.effectCurrent(generation) { if (policies.read().journal == d.journal) {
                            finished = policies.finish(results, true) {
                                !destroyed && token==session && epoch==currentEpoch && Recovery.current(store.checkpoint(),generation) &&
                                    RouteSnapshot.activation(proofScope,routeStarted)==io.syn443.recovery.RouteActivation.READY
                            }
                        } }
                        if (!finished) return@post
                        if (policies.read().journal.phase == "rolled_back") { retire(false); phase("Recovering", "policy_rollback") }
                        else { store.config(); probe() }
                    }
                }
            }
        }
        if (!accepted && policyJob === job) {
            policyJob = null
            job.cancel()
        }
    }
    override fun onRevoke() {
        trialHealth.clear()
        // Framework callbacks may arrive on a Binder thread. Persist the revoked
        // intent first; confine ownership changes and the bounded drain to main.
        val generation = store.serialized {
            val revoked = io.syn443.observability.EventCode.VPN_PERMISSION_REVOKED.wire
            val stopped = store.update {
                store.put(it, Recovery.command(store.checkpoint(it), false))
                OsIntentGate.command(this, it, false)
                // Persist the cause with the intent, before journaling or draining.
                it.put("phase", "Off").put("reason", revoked)
            }
            val current = store.checkpoint(stopped).generation
            store.event("Off", revoked, stopped.optLong("networkEpoch"), current)
            current
        }
        handler.post {
            // Retire an older owner even if a newer Connect now needs permission.
            // A replacement already owned by that newer intent must be preserved.
            if (destroyed || boundGeneration > generation) return@post
            clearUnderlayWait()
            invalidatePeerStarts()
            LoginController.get(this).cancelOptionalNetworkWork()
            // The default onRevoke calls stopSelf and cancels this drain in
            // onDestroy. completeRetirement stops only after the owner exits.
            retire(false)
        }
    }
    override fun onDestroy() {
        overlayNetwork = null
        OverlaySnapshot.clear()
        localRoutes.close()
        discardReplacement()
        cancelRestrictedCheck()
        if (restrictedWorker.isInitialized()) restrictedWorker.value.shutdown()
        dispatchReceipt?.let(dispatchOwner::revoke)
        homeWiFi.observe(null); if(homeWorker.isInitialized())homeWorker.value.close()
        clearCellularMode()
        startingConfig = null
        clearOverlayRoutes()
        ReadyConfig.publish(null)
        LifecycleAccess.detach(this)
        invalidatePeerStarts()
        LoginController.get(this).cancelOptionalNetworkWork()
        finalTcpRecheck.pathChanged()
        destroyed = true; token = null; ready = false
        trialController.getAndSet(null)?.progress?.advance(LocalTrialProgress.State.UNVERIFIED)
        admittedTrial.getAndSet(null)?.close()
        trialMove?.temporary?.close()
        trialMove = null
        if (trialWorkerOwner.isInitialized()) trialWorkerQueue.close()
        physicalDns.cancelAll()
        stopPolicyObservation?.invoke();stopPolicyObservation=null
        handler.removeCallbacksAndMessages(null)
        if (bestPhysicalRegistered) {
            bestPhysicalRegistered = false
            bestPhysical = null
            runCatching { connectivity.unregisterNetworkCallback(bestPhysicalCallback) }
        }
        if (registered) connectivity.unregisterNetworkCallback(networkCallback)
        terminateOwned()
        if (binding) connection?.let { runCatching { unbindService(it) } }
        tun?.close(); tun = null
        RequiredProbeDispatch.releaseUnstarted(checks.shutdownNow())
        policyJob?.cancel()
        RequiredProbeDispatch.releaseUnstarted(policyWorker.shutdownNow())
        healthJob?.cancel(); healthJob = null
        revocationWorker.shutdown()
        dnsCallbacks.shutdownNow()
        super.onDestroy()
    }
    companion object {
        const val RECONCILE = "io.syn443.RECONCILE"
        const val STOP = "io.syn443.STOP"
    }
}

/** Handler-only. A timeout may already have spent the sole handover retry.
 * Move the next regular check forward only if that exact retry led to an
 * acknowledged native comparison. This ticket never selects or verifies a route. */
internal class WifiReserveConfirmation private constructor(
    private val owner: FinalTcpRecheck.Owner, private val proof: String,
    private val firstStart: Long, private val firstElapsed: Long,
) {
    companion object {
        // Called only when the existing handover budget scheduled a retry.
        fun afterTimeout(before: FinalTcpRecheck.Owner?, after: FinalTcpRecheck.Owner?, proof: String,
                         result: io.syn443.health.Batch, started: Long, elapsed: Long): WifiReserveConfirmation? {
            val row = result.observations.singleOrNull() ?: return null
            if (before == null || before != after || before.transport != PhysicalTransport.WIFI || before.checks != 1 ||
                !FinalTcpRecheck.isDigest(proof) || !result.complete || row.outcome != io.syn443.health.Outcome.FAIL ||
                row.failure != io.syn443.health.Failure.TIMEOUT || row.stage != io.syn443.health.Stage.TLS ||
                started <= 0L || elapsed < 0L) return null
            return WifiReserveConfirmation(before, proof, started, elapsed)
        }
    }

    private var start = -1L
    private var sampled = -1L
    private var request: PolicyCheckSnapshot.ReserveRequest? = null
    private var issued = -1L
    private var tick = -1L

    fun retry(live: FinalTcpRecheck.Owner?, target: String, previous: Long, now: Long, elapsed: Long): Boolean {
        if (start >= 0L || live != owner || target != proof || previous != firstStart ||
            now - previous !in RequiredHealthBackoff.MIN_PROBE_GAP_MS until HandoverRecoveryProbe.PERIODIC_MS ||
            elapsed - firstElapsed !in 0L until HandoverRecoveryProbe.PERIODIC_MS) return false
        start = now
        sampled = elapsed
        return true
    }

    // Only the paired EOF path supplies a request, never a Binder dispatch alone.
    fun compare(live: FinalTcpRecheck.Owner?, target: String, receipt: PolicyCheckSnapshot.ReserveRequest,
                uptime: Long): Boolean {
        if (start < 0L || issued >= 0L || live != owner || target != proof || receipt.owner != owner.applied ||
            uptime < start || receipt.issuedAt - sampled !in 0L until HandoverRecoveryProbe.PERIODIC_MS) return false
        request = receipt
        issued = uptime
        return true
    }

    fun acknowledge(accepted: PolicyCheckSnapshot.ReserveRequest, live: FinalTcpRecheck.Owner?, previous: Long,
                    now: Long, elapsed: Long, backoff: RequiredHealthBackoff) {
        if (accepted !== request) return
        request = null
        if (live != owner || previous != start || !FinalTcpRecheck.freshResponse(accepted.issuedAt, elapsed)) return
        tick = backoff.confirmedWifiTickAt(start, issued, now) ?: return
    }

    fun due(previous: Long, now: Long, elapsed: Long, backoff: RequiredHealthBackoff): Boolean =
        tick >= 0L && previous == start && now >= tick && now - start < HandoverRecoveryProbe.PERIODIC_MS &&
            elapsed - sampled in 0L until HandoverRecoveryProbe.PERIODIC_MS && backoff.ready(now)

    fun consume(live: FinalTcpRecheck.Owner?, target: String, previous: Long, now: Long, elapsed: Long,
                backoff: RequiredHealthBackoff): Boolean {
        val allowed = live == owner && target == proof && due(previous, now, elapsed, backoff)
        tick = -1L
        return allowed
    }
}
