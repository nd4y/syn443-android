package io.syn443.android.vpn

import kotlinx.coroutines.suspendCancellableCoroutine
import io.syn443.android.chat.ChatIpc
import kotlin.coroutines.resume

import io.syn443.android.support.EffectiveConfig
import io.syn443.android.support.DiagnosticWindowSendFence
import io.syn443.android.observability.DiagnosticWindowCounters
import io.syn443.android.observability.LocalDiagnosticJournal
import io.syn443.observability.EventDetail.DeviceSessionRefresh
import io.syn443.observability.EventDetail.DeviceSessionRefresh.Outcome

import android.content.Context
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.os.RemoteException
import android.os.SystemClock
import android.provider.Settings
import android.util.AtomicFile
import androidx.core.net.toUri
import io.syn443.identity.*
import io.syn443.policy.Canonical
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.decodeFromJsonElement
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.json.JSONObject
import java.io.File
import java.net.URI
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.util.Base64
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory

/** Controller-process pilot. One bounded worker; intent writes never wait for Keystore/network. */
class LoginController private constructor(private val context:android.app.Application,
    private val namespace:String="device-login-v1",private val testExchange:IdentityExchange?=null,
    private val testBeforeQueue:(()->Unit)?=null,private val testTrustAnchor:TrustAnchor?=null,
    private val testReportVpnOn:(()->Boolean)?=null,private val testVpnStopped:(()->Boolean)?=null,
    testBeforeOfflineReauthWrite:((LoginPhase)->Unit)?=null,
    private val monotonicMillis:()->Long=SystemClock::elapsedRealtime,
    private val testBeforeRefreshWrite:(()->Unit)?=null) {
    companion object {
        @Volatile private var instance:LoginController?=null
        @Synchronized fun get(context:Context):LoginController = instance ?: LoginController(context.applicationContext as android.app.Application).also {instance=it}
        internal fun operatorLoginStatus(): JSONObject = instance?.loginReadStatus()
            ?: JSONObject().put("schemaVersion", 1).put("phase", "unknown").put("reason", "unknown")

        // An empty journal after logout still records a generation. It is not a never-bound phone.
        internal fun canChangeRealm(login:LoginIntent,setup:Boolean,managed:Boolean,hasKey:Boolean,vpnOff:Boolean)=
            login==LoginIntent() && !setup && !managed && !hasKey && vpnOff

        internal fun physicalRequestLimit(method:String,path:String):Int = when {
            method=="POST" && path==SupportArchiveDelivery.UPLOAD_PATH -> SupportArchiveDelivery.MAX_UPLOAD_BYTES
            method=="POST" && SupportArchiveDelivery.path(path) -> 2
            path==DiagnosticCounterDelivery.PATH -> DiagnosticCounterDelivery.MAX_BYTES
            path=="/v1/chat/uploads/part" -> 360_448
            path.startsWith("/v1/chat/") -> 32_768
            method=="POST" -> DeviceSubscription.resultLimit(path) ?: 8192
            else -> 8192
        }

        internal fun isolatedForTest(context:Context,namespace:String,exchange:IdentityExchange,beforeQueue:(()->Unit)?=null,
            anchor:TrustAnchor?=null,reportVpnOn:(()->Boolean)?=null,monotonicMillis:()->Long=SystemClock::elapsedRealtime,
            beforeOfflineReauthWrite:((LoginPhase)->Unit)?=null,
            beforeRefreshWrite:(()->Unit)?=null):LoginController {
            require(io.syn443.android.BuildConfig.DEBUG && android.os.Build.HARDWARE in setOf("ranchu","goldfish") && namespace.matches(Regex("test-[a-z0-9-]{1,40}")))
            return LoginController(context.applicationContext as android.app.Application,namespace,exchange,beforeQueue,anchor,reportVpnOn,
                monotonicMillis=monotonicMillis,testBeforeRefreshWrite=beforeRefreshWrite,
                testBeforeOfflineReauthWrite=beforeOfflineReauthWrite,testVpnStopped={
                    val status=context.contentResolver.call("content://io.syn443.control".toUri(),"status",null,null)
                        ?.getString("json")?.let(::JSONObject)
                    status!=null && status.optString("phase")=="Off" && !status.optBoolean("desiredOn") &&
                        status.optBoolean("engineStateKnown") && !status.getBoolean("engineActive")
                })
        }
    }
    private val journal=testBeforeOfflineReauthWrite?.let {
        LoginJournal.isolatedWithOfflineWriteFault(context,namespace,it)
    } ?: LoginJournal(context,namespace)
    private val routeFailureHistory = RouteFailureHistory.open(context, namespace)
    private val bootstrapTrust=BootstrapTrustStore(context,if(namespace=="device-login-v1")"installation-trust-v1" else "$namespace-trust",testTrustAnchor)
    private class InvitePreview(val id:String,val raw:String,val until:Long,var result:JSONObject?=null) {
        var realm:BootstrapTrustStore.RealmChange?=null
        // A preview temporarily holds the full URI, including the invitation code.
        override fun toString() = "InvitePreview([redacted])"
    }
    private var invitePreview:InvitePreview?=null
    /** One atomic presentation. Neither the comparing code nor the key's
     * thumbprint belongs in a public or ADB status response. */
    private class InvitePresentation(val generation: Long, val key: String, reply: InvitationReply) {
        val state = reply.state.state
        val code = if (state == "pending_approval" && reply.state.error.isEmpty()) reply.state.pairCode else ""
        val expiry = reply.state.expires
        val time = reply.time

        fun untilElapsedMs(boot: Int, now: Long): Long {
            val upper = time.window(boot, now).upperMs
            val remaining = Math.subtractExact(Math.multiplyExact(expiry, 1_000L), upper)
            if (remaining <= 0L) return 0L
            // The same upper drift bound as TrustedTime, even if the next
            // controller status read stalls while the code is on screen.
            val delta = minOf(remaining, 600_000L)
            return Math.addExact(now, delta - (delta + 4_999L) / 5_000L)
        }

        override fun toString() = "InvitePresentation([redacted])"
    }
    @Volatile private var invitePresentation: InvitePresentation? = null
    internal val assignedRuntime=AssignedPolicyRuntime(::boot,::elapsed,{bootstrapTrust.adaptiveAuthorityFingerprint()}){overlayMaterials[it]}
    private val commands=Any()
    @Volatile private var commandEpoch=0L
    @Volatile private var workerEpoch= -1L
    @Volatile private var workingAlias=""
    @Volatile private var cancelledGeneration= -1L
    // Only the live controller witnessed these replies. An empty tombstone
    // list after recovery cannot prove that a device revoke succeeded.
    private enum class UnlinkResult { UNKNOWN, LOCAL_ONLY, REVOKED, CLEANUP_ACKNOWLEDGED }
    private data class UnlinkObservation(val generation:Long, val result:UnlinkResult, val pendingCleanup:Boolean=false)
    @Volatile private var unlinkObservation:UnlinkObservation?=null
    private var activeScope:IdentityScope?=null
    private val http=BoundedHttp()
    private val worker=ThreadPoolExecutor(1,1,30,TimeUnit.SECONDS,ArrayBlockingQueue(1),
        {r->Thread(r,"syn443-login").apply {isDaemon=true}},ThreadPoolExecutor.AbortPolicy()).apply {allowCoreThreadTimeOut(true)}
    // Trust anchors are public material. This private, no-backup file never contains credentials.
    private val loginBase=context.noBackupFilesDir
    private val setup=AtomicFile(File(loginBase,if(namespace=="device-login-v1")"identity-bootstrap.json" else "$namespace-bootstrap.json"))
    private var observedStaleRefresh:Pair<Long,Long>?=null // Login worker only.
    @Volatile private var configured=false
    private class ServiceEntry(d:ServiceDescriptor,val ticket:String) {
        val panel=d.controlPanelOrigin.isNotEmpty()
        val expires=d.expires
        val admin=d.takeIf {panel && it.adminBootstrap!=null}?.copy(roots=d.roots.toMap())
        // Deliberately distinct from the profile receipt. On cold start that
        // receipt is empty, while old administrative launches must be stale.
        val selection=admin?.let {java.util.UUID.randomUUID().toString().replace("-","")}
        override fun toString()="ServiceEntry([redacted])"
    }
    @Volatile private var selectedEntry:ServiceEntry?=null
    private class Portal(val ticket:String,val generation:Long,val until:Long,val origin:String)
    private var portal:Portal?=null
    @Volatile private var error=""
    // Chat and background telemetry handle their own errors. Their refresh is
    // still shared, so its retry must not depend on the last command's result.
    // Process-local scheduling hint only. Never select a route or authorize a
    // session from this observation. The exchange captures its own physical route.
    private class RefreshPath(val handle: Long, val generation: Long)
    private class InterruptedRefresh(
        val login: LoginIntent, val epoch: Long, val fence: Any, val startedMs: Long,
        val reason: AuthFailure, val failedBeforeWrite: RefreshPath? = null,
    )
    @Volatile private var interruptedRefresh: InterruptedRefresh? = null
    private fun interruptedRefreshFor(s: LoginIntent) = interruptedRefresh?.takeIf {
        it.login == s && it.epoch == commandEpoch && cancelledGeneration != s.generation && journal.ownsDiagnosticFence(it.fence)
    }
    private fun loginFailure(s: LoginIntent): String =
        interruptedRefreshFor(s)?.reason?.name ?: error
    @Volatile private var browser:Pair<Long,String>?=null
    @Volatile private var cached:Pair<LoginIntent,LoginPayload>?=null
    private data class OverlayAuthority(val epoch:Long,val generation:Long,val time:TrustedTime,
        val bindings:Map<String,OverlayCredentialBinding>)
    @Volatile private var overlayAuthority:OverlayAuthority?=null
    @Volatile private var overlayMaterials:Map<String,OverlayRuntimeMaterial> = emptyMap()
    // Every start replaces even a stopped owner. The exit marker has no
    // back-reference to a host, a session or a credential.
    private sealed interface OverlayOwnership
    private class OverlayExit : OverlayOwnership
    private class ExpiredOverlayProbe(val stopped:OverlayOwnership?,val stamps:Set<OverlayRuntimeMaterial.Stamp>)
    private class OverlayOwner(val session:String,val hash:String,val epoch:Long,
        val keyless:OverlayRuntimeMaterial?) : OverlayOwnership {
        val exit=OverlayExit()
        override fun toString()="OverlayOwner([redacted])"
    }
    private val overlayOwnership=AtomicReference<OverlayOwnership?>()
    private val overlayOwner get()=overlayOwnership.get() as? OverlayOwner
    internal fun overlayStamp(hash:String) = overlayMaterials[hash]?.stamp

    internal fun overlayStarting(session:String,hash:String,stamp:OverlayRuntimeMaterial.Stamp?) {
        require(session.length in 16..128)
        val epoch=commandEpoch
        val material=overlayMaterials[hash]
        if(material?.stamp !== stamp || material?.available()==false) throw OverlayLaunchPending()
        overlayOwnership.set(if(session.isNotBlank() && material?.authorized()==true)
            OverlayOwner(session,hash,epoch,material.takeIf{it.launchMode=="keyless"}) else null)
    }
    internal fun overlayLaunchCurrent(session:String,hash:String,stamp:OverlayRuntimeMaterial.Stamp):Boolean {
        val owner=overlayOwner ?: return false
        val material=overlayMaterials[hash] ?: return false
        return owner.session==session && owner.hash==hash && owner.epoch==commandEpoch &&
            material.stamp===stamp && material.available() && overlayMaterials[hash]===material && overlayOwner===owner
    }

    internal fun overlayStopped(session:String) {
        val owner=overlayOwner ?: return
        if(owner.session==session)overlayOwnership.compareAndSet(owner,owner.exit)
    }
    /** An enrolling host cannot acquire its replacement's keyless lease
     * after registration. Only a new launch can claim that material. */
    internal fun captureOverlayLease(session:String,hash:String):OverlayOwnerLease? {
        val owner=overlayOwner ?: return null
        if(owner.session!=session || owner.hash!=hash)return null
        val material=owner.keyless ?: return null
        return OverlayOwnerLease(owner.session,material) { released ->
            val expected=if(released)owner.exit else owner
            overlayOwnership.get()===expected && material.available() &&
                overlayMaterials[hash]===material && overlayAuthority?.generation==material.loginGeneration &&
                commandEpoch==owner.epoch && overlayOwnership.get()===expected
        }.takeIf{it.current()}
    }
    @Volatile private var lastAssignmentFetch= -300_000L
    private var provisioningRetry=ProvisioningRetry()
    @Volatile private var lastOverlayFetch=0L
    private var overlayRetry=ProvisioningRetry()
    // At most one outstanding operation per active/candidate namespace. A fetch
    // conflict is only a hint to read signed policy, never a grant or an ACK.
    private class OverlayConflict(val operation:OverlayOperation,val generation:Long,var pending:Boolean=true)
    private val overlayConflicts=mutableMapOf<String,OverlayConflict>()
    // RAM-only hints rebuilt from the vault on the identity worker. The
    // supervisor never reads the ledger or keeps a credential to retry an ACK.
    private class OverlayAck(val operation:OverlayOperation,val generation:Long,var lastAttempt:Long,
        var retry:ProvisioningRetry=ProvisioningRetry(),var throttled:Boolean=false)
    private val overlayAcks=mutableMapOf<String,OverlayAck>() // guarded by commands
    private data class ActivationDelivery(val generation:Long,val hash:String,val retryAt:Long,val done:Boolean)
    private var activationDelivery:ActivationDelivery?=null
    private data class PanelHint(val intent:LoginIntent,val untilElapsed:Long)
    private var panelHint:PanelHint?=null
    private var panelPoll:Pair<Long,Long>?=null
    private var deviceSourcePollAfter=0L
    private data class DeviceSourceAuthority(val generation:Long,val session:Long,val conditional:Boolean)
    private var deviceSourceAuthority:DeviceSourceAuthority?=null
    private data class TelemetryAuthority(
        val generation: Long, val sessionGeneration: Long, val scope: String,
        val selectionPolicy: String,
    ) {
        override fun toString() = "TelemetryAuthority([redacted])"
    }
    private class SelectionGrant(val authority: TelemetryAuthority, val consentSession: String, val sinceElapsed: Long)
    @Volatile private var selectionGrant: SelectionGrant? = null
    private val selectionTransport = AtomicReference<IdentityScope?>()
    @Volatile private var telemetryAuthority:TelemetryAuthority?=null
    private val telemetryCapture by lazy {
        if(namespace=="device-login-v1")TelemetryCapture(context) else TelemetryCapture(context,"$namespace-consent")
    }
    private val telemetryDisk by lazy {
        if(namespace=="device-login-v1")TechnicalTelemetryDisk(context) else TechnicalTelemetryDisk(context,"$namespace-telemetry")
    }
    internal val admission = ControllerAdmission()
    private val stoppedTelemetryTransport = AtomicReference<IdentityScope?>()
    private val runtimeDisk by lazy {RuntimeObservationDisk(context,
        if(namespace=="device-login-v1")"runtime-observation-v1" else "$namespace-runtime")}
    private var nextRuntimeElapsed=0L
    private val telemetryPurge=java.util.concurrent.atomic.AtomicBoolean()
    @Volatile private var pendingTelemetrySession: String? = null
    private var nextTelemetryPressureElapsed=0L
    private var nextTelemetryElapsed=0L
    private val deviceSourceScope=java.util.concurrent.atomic.AtomicReference<IdentityScope?>()
    private data class ChatTicket(val id:String,val generation:Long,val expires:Long,var state:String="pending",var body:String="",var reason:String="")
    private var chatTicket:ChatTicket?=null
    private inner class DiagnosticRequest(val id:String,val owner:IBinder,val login:LoginIntent,val boot:Int,val readUntil:Long) {
        val ownerLive=java.util.concurrent.atomic.AtomicBoolean(true)
        val deathRecipient=IBinder.DeathRecipient {
            ownerLive.set(false)
            synchronized(commands) { closeDiagnosticRequest(this) }
        }
        var transport:IdentityScope?=null
        var permit:AssignmentPermit?=null
        var reply:DiagnosticWindowReply?=null
        var counterPreview:DiagnosticWindowCounters.Snapshot?=null
        var authorizedUntil=0L
        var state="pending"
        var deadline=readUntil
        var recipient=""
    }
    private var diagnosticRequest:DiagnosticRequest?=null
    private val diagnosticCounters = if(namespace=="device-login-v1") DiagnosticWindowCounters.live
        else DiagnosticWindowCounters(::elapsed)

    private fun diagnosticUnlocked():Boolean =
        LifecycleAccess.unlocked(context) &&
            context.getSystemService(android.app.KeyguardManager::class.java)?.isDeviceLocked==false

    private fun diagnosticPolicy(login:LoginIntent):Pair<io.syn443.policy.Verified,AssignmentPermit> {
        val view=assignedRuntime.read(login)
        val permit=checkNotNull(view.permit)
        require(!permit.offlineOnly)
        val verified=permit.authorized(login,view.state,boot(),elapsed())
        require(verified.envelope==view.state.journal.active && verified.payload.operation=="configure")
        return verified to permit
    }

    // Controller callers hold commands. A late death or revoke may only close
    // the exact request that registered the listener.
    private fun closeDiagnosticRequest(request:DiagnosticRequest) {
        if(diagnosticRequest!==request)return
        diagnosticRequest=null
        request.ownerLive.set(false)
        diagnosticCounters.revoke(request)
        request.counterPreview=null
        runCatching { request.owner.unlinkToDeath(request.deathRecipient,0) }
        request.transport?.cancel()
        request.transport=null
    }

    private fun diagnosticCurrent(request:DiagnosticRequest,now:Long):Boolean = runCatching {
        require(request.ownerLive.get() && request.owner.isBinderAlive && diagnosticUnlocked() &&
            boot()==request.boot && cancelledGeneration!=request.login.generation && journal.isCurrent(request.login))
        when(request.state) {
            "pending" -> now<request.readUntil
            "offer", "accepted", "preview", "sending" -> {
                val offer=checkNotNull(request.reply)
                val time=offer.time.window(request.boot,now)
                now<request.deadline && diagnosticPolicy(request.login).second===request.permit &&
                    time.upperMs<request.authorizedUntil && offer.window.current(time.lowerMs,time.upperMs)
            }
            else -> false
        }
    }.getOrDefault(false)

    private fun beginDiagnosticCounters(request:DiagnosticRequest,now:Long):Boolean {
        val offer=checkNotNull(request.reply)
        val permit=checkNotNull(request.permit)
        val loginFence=journal.captureDiagnosticFence(request.login)
        val latest=offer.time.window(request.boot,now)
        val remaining=minOf(request.authorizedUntil,offer.window.expiresAtMs)-latest.upperMs
        if(remaining<=1)return false
        // TrustedTime admits up to 200 ppm drift. Keep event admission within
        // the lease without observing boot settings or trust on every event.
        val budget=remaining-(remaining+4_999)/5_000-1
        val deadline=minOf(request.deadline,Math.addExact(now,budget))
        val accepted=diagnosticCounters.begin(request,deadline) {
            request.ownerLive.get() && journal.ownsDiagnosticFence(loginFence) && assignedRuntime.hasDiagnosticPermit(permit)
        }
        if(accepted)request.deadline=deadline
        return accepted
    }

    private fun admitDiagnosticRequest(id:String,owner:IBinder):DiagnosticRequest? {
        val login=journal.snapshot()
        if(!diagnosticUnlocked() || login.phase!=LoginPhase.POLICY_CACHED ||
            cancelledGeneration==login.generation || diagnosticRequest!=null)return null
        val request=DiagnosticRequest(id,owner,login,boot(),Math.addExact(elapsed(),45_000))
        try { owner.linkToDeath(request.deathRecipient,0) } catch(_:RemoteException) { return null }
        if(request.ownerLive.get() && owner.isBinderAlive)return request
        runCatching { owner.unlinkToDeath(request.deathRecipient,0) }
        return null
    }

    internal fun startDiagnosticWindow(id:String,owner:IBinder):Boolean {
        require(id.matches(Regex("[0-9a-f]{32}")))
        synchronized(commands) {
            diagnosticRequest?.takeUnless { diagnosticCurrent(it,elapsed()) }?.let(::closeDiagnosticRequest)
        }
        var admitted:DiagnosticRequest?=null
        return try {
            submitIfIdle(quiet=true,admit={
                admitted=admitDiagnosticRequest(id,owner)
                admitted!=null
            },onAdmission={diagnosticRequest=admitted}) {
                runDiagnosticWindow(checkNotNull(admitted))
            }
        } catch(failure:Exception) {
            synchronized(commands) { admitted?.let(::closeDiagnosticRequest) }
            throw failure
        }
    }

    private fun runDiagnosticWindow(request:DiagnosticRequest) {
        try {
            val login=request.login
            synchronized(commands) {
                current(login)
                require(diagnosticRequest===request && diagnosticCurrent(request,elapsed()))
            }
            val (policy,permit)=diagnosticPolicy(login)
            val data=payload(login)
            val session=checkNotNull(data.session)
            val authorizedUntil=minOf(session.session.accessUntilMs,policy.payload.offlineUntilMs)
            val network=PhysicalIdentityRoute.capture(context,wifiOnly=true)
            val route=object:HttpRoute {
                override fun resolve(host:String)=network.resolve(host)
                override fun bind(socket:java.net.Socket)=network.bind(socket)
                override fun check() {
                    synchronized(commands) {
                        current(login)
                        require(diagnosticRequest===request && request.state=="pending" && diagnosticCurrent(request,elapsed()))
                        require(diagnosticPolicy(login).second===permit)
                    }
                    network.check()
                }
            }
            withProtocol(login,data.bootstrap,route,passiveOnly=true) {protocol,scope->
                synchronized(commands) {
                    require(diagnosticRequest===request && diagnosticCurrent(request,elapsed()))
                    request.transport=scope
                }
                route.check()
                val offer=protocol.diagnosticWindow(session,policy,scope,cellularPolicyRead(login,data))
                route.check()
                val now=elapsed()
                val deadline=offer?.let {
                    val bound=it.time.window(request.boot,now)
                    require(it.window.current(bound.lowerMs,bound.upperMs))
                    minOf(permit.deadlineElapsed,Math.addExact(now,minOf(it.window.expiresAtMs,authorizedUntil)-bound.upperMs))
                } ?: now
                synchronized(commands) {
                    current(login)
                    if(diagnosticRequest===request) {
                        require(diagnosticPolicy(login).second===permit && diagnosticCurrent(request,elapsed()))
                        request.permit=permit
                        request.reply=offer
                        request.authorizedUntil=authorizedUntil
                        request.deadline=deadline
                        request.recipient=data.bootstrap.apiOrigin
                        request.state=if(offer!=null && deadline>elapsed())"offer" else "unavailable"
                        request.transport=null
                    }
                }
            }
        } catch(_:Exception) {
            synchronized(commands) {
                if(diagnosticRequest===request) {
                    request.state="unavailable"
                    request.transport=null
                }
            }
        }
    }

    internal fun diagnosticWindow(id:String,owner:IBinder,accept:Boolean=false,prepareSend:Boolean=false):JSONObject=synchronized(commands) {
        require(id.matches(Regex("[0-9a-f]{32}")))
        val request=diagnosticRequest?.takeIf {it.id==id && it.owner===owner}
        val now=elapsed()
        if(request==null || !diagnosticCurrent(request,now)) {
            request?.let(::closeDiagnosticRequest)
            return@synchronized JSONObject().put("state","unavailable")
        }
        if(accept && request.state=="offer") {
            if(!runCatching { beginDiagnosticCounters(request,now) }.getOrDefault(false)) {
                closeDiagnosticRequest(request)
                return@synchronized JSONObject().put("state","unavailable")
            }
            request.state="accepted"
        }
        val counts=if(request.state=="accepted")diagnosticCounters.snapshot(request) else null
        if(request.state=="accepted" && counts==null) {
            closeDiagnosticRequest(request)
            return@synchronized JSONObject().put("state","unavailable")
        }
        if(prepareSend && counts!=null) {
            request.counterPreview=counts
            request.state="preview"
            diagnosticCounters.revoke(request)
        }
        JSONObject().put("state",request.state).apply {
            if(request.state in setOf("offer","accepted","preview")) {
                put("remainingMs",request.deadline-now)
                put("recipient",request.recipient)
            }
            (request.counterPreview?:counts)?.let { put("counters",it.view()) }
        }
    }

    // Only the private provider's Binder thread waits; DNS, TLS and identity
    // work still use the existing bounded worker. One result, with no polling.
    internal fun sendDiagnosticCounters(id:String,owner:IBinder,input:ParcelFileDescriptor):JSONObject {
        fun result(state:String)=JSONObject().put("state",state)
        return DiagnosticWindowSendFence(input).use { fence ->
            val receipt=CompletableFuture<Boolean>()
            var sending:DiagnosticRequest?=null
            try {
                val admitted=submitIfIdle(quiet=true,admit={
                    sending=diagnosticRequest?.takeIf { request ->
                        request.id==id && request.owner===owner && request.state=="preview" &&
                            diagnosticCurrent(request,elapsed()) && fence.open()
                    }
                    sending!=null
                },onAdmission={
                    val request=checkNotNull(sending)
                    request.state="sending"
                    fence.watch {
                        synchronized(commands) { closeDiagnosticRequest(request) }
                        receipt.complete(false)
                    }
                }) {
                    val request=checkNotNull(sending)
                    val confirmed=runCatching { uploadDiagnosticCounters(request,fence) }.getOrDefault(false)
                    synchronized(commands) {
                        val stillCurrent=diagnosticRequest===request && diagnosticCurrent(request,elapsed()) && fence.open()
                        closeDiagnosticRequest(request)
                        receipt.complete(confirmed && stillCurrent)
                    }
                }
                if(!admitted)return@use result("send_unavailable")
                val timeout=minOf(11_000L,checkNotNull(sending).deadline-elapsed())
                val confirmed=timeout>0 && receipt.get(timeout,TimeUnit.MILLISECONDS)
                result(if(confirmed)"sent" else "delivery_unknown")
            } catch(_:Exception) {
                result("delivery_unknown")
            } finally {
                synchronized(commands) { sending?.let(::closeDiagnosticRequest) }
            }
        }
    }

    private fun uploadDiagnosticCounters(request:DiagnosticRequest,fence:DiagnosticWindowSendFence):Boolean {
        fun guard() {
            require(diagnosticRequest===request && request.state=="sending" &&
                fence.open() && diagnosticCurrent(request,elapsed()))
        }
        val (offer,counts)=synchronized(commands) {
            guard()
            checkNotNull(request.reply) to checkNotNull(request.counterPreview)
        }
        val login=request.login
        val data=payload(login)
        val session=checkNotNull(data.session)
        val (policy,permit)=diagnosticPolicy(login)
        require(data.bootstrap.apiOrigin==request.recipient && offer.window.matches(policy))
        val network=PhysicalIdentityRoute.capture(context,wifiOnly=true,unmeteredOnly=true)
        val route=object:HttpRoute {
            override fun resolve(host:String)=network.resolve(host)
            override fun bind(socket:java.net.Socket)=network.bind(socket)
            override fun check() {
                synchronized(commands) {
                    guard()
                    require(request.permit===permit)
                }
                network.check()
            }
        }
        return withProtocol(login,data.bootstrap,route,passiveOnly=true) {protocol,scope->
            synchronized(commands) {
                guard()
                request.transport=scope
            }
            route.check()
            protocol.uploadDiagnosticCounters(offer,policy,
                DiagnosticWindowCounters.Category.entries.associate { it.wire to counts[it] },session,scope).also {
                route.check()
            }
        }
    }

    internal fun revokeDiagnosticWindow(id:String,owner:IBinder) {
        synchronized(commands) {
            diagnosticRequest?.takeIf {it.id==id && it.owner===owner}?.let(::closeDiagnosticRequest)
        }
    }

    private var supportStatus: SupportStatusForeground? = null

    private fun supportStatusVpnIntent(): SupportStatusVpnIntent {
        val snapshot = state().read()
        return SupportStatusVpnIntent(checkNotNull(snapshot.vpnIntentGeneration()),
            checkNotNull(snapshot.opt("desiredOn") as? Boolean))
    }

    // Only mutable workflow ownership holds commands. StateStore and network
    // observations are collected outside it, including during a dispatch.
    private fun closeSupportStatus(request: SupportStatusForeground) {
        if (supportStatus !== request) return
        supportStatus = null
        request.close()
    }

    private fun supportStatusCurrent(request: SupportStatusForeground, now: Long,
                                     currentBoot: Int, vpn: SupportStatusVpnIntent): Boolean =
        supportStatus === request && now < request.retainUntil && request.ownsIntent(currentBoot, vpn) &&
            diagnosticUnlocked() && request.open() &&
            cancelledGeneration != request.login.generation && journal.isCurrent(request.login) &&
            (request.stage != SupportStatusStage.PENDING || now < request.readUntil)

    private fun supportStatusRemaining(request: SupportStatusForeground, now: Long, boot: Int): Long {
        val cutoff = checkNotNull(request.offerExpiryMs())
        val time = when (request.kind) {
            ForegroundSupportKind.ARCHIVE -> {
                val review = checkNotNull(request.archive)
                require(assignedRuntime.hasDiagnosticPermit(review.policy))
                val window = review.offer.time.window(boot, now)
                require(review.offer.permit.current(window.lowerMs, window.upperMs))
                val remaining = minOf(cutoff - window.upperMs, review.session.session.accessUntilMs - window.upperMs,
                    review.session.session.refreshUntilMs - window.upperMs, request.retainUntil - now,
                    review.policy.deadlineElapsed - now)
                // confirm() consumes the preview. Active operations enforce their own clock
                // at each write, including while the preview object is being constructed.
                return if (request.stage == SupportStatusStage.OFFER || request.stage == SupportStatusStage.PREVIEW)
                    minOf(remaining, review.offer.remainingMs()) else remaining
            }
            ForegroundSupportKind.STATUS -> checkNotNull(request.offer).let {
                it.time.window(boot, now).also { window -> require(it.permit.current(window.lowerMs, window.upperMs)) }
            }
            ForegroundSupportKind.RECONNECT -> checkNotNull(request.reconnectOffer).let {
                it.time.window(boot, now).also { window -> require(it.permit.current(window.lowerMs, window.upperMs)) }
            }
        }
        return minOf(cutoff - time.upperMs, request.sessionUntil - time.upperMs,
            request.retainUntil - now)
    }

    internal fun startSupportStatus(id: String, owner: IBinder, input: ParcelFileDescriptor,
                                    kind: ForegroundSupportKind = ForegroundSupportKind.STATUS): JSONObject {
        var request: SupportStatusForeground? = null
        val started = try {
            val vpn = supportStatusVpnIntent()
            val currentBoot = boot()
            require(currentBoot >= 0)
            submitIfIdle(quiet = true, admit = {
                val now = elapsed()
                val login = journal.snapshot()
                if (supportStatus != null || !diagnosticUnlocked() || !supportStatusRegistered(login) ||
                    cancelledGeneration == login.generation) false
                else {
                    request = SupportStatusForeground(id, owner, input, login, vpn, currentBoot,
                        Math.addExact(now, 45_000), Math.addExact(now, 120_000), kind) { stale ->
                        synchronized(commands) { closeSupportStatus(stale) }
                    }
                    checkNotNull(request).attach()
                    checkNotNull(request).expireIn(45_000)
                    true
                }
            }, onAdmission = { supportStatus = request }) {
                runSupportStatusOffer(checkNotNull(request))
            }
        } catch (_: Exception) {
            false
        }
        if (!started) synchronized(commands) {
            val retiring = request
            if (retiring == null) runCatching { input.close() }
            else if (supportStatus === retiring) closeSupportStatus(retiring)
            else retiring.close()
        }
        return supportStatusState(if (started) SupportStatusStage.PENDING else SupportStatusStage.UNAVAILABLE)
    }

    private fun checkSupportStatus(request: SupportStatusForeground, stage: SupportStatusStage,
                                   physical: PhysicalIdentityRoute? = null) {
        val vpn = supportStatusVpnIntent()
        val currentBoot = boot()
        synchronized(commands) {
            current(request.login)
            val now = elapsed()
            require(request.stage == stage && supportStatusCurrent(request, now, currentBoot, vpn))
            if (stage != SupportStatusStage.PENDING) require(supportStatusRemaining(request, now, currentBoot) > 0)
        }
        request.requireDispatch(currentBoot, ::supportStatusVpnIntent, { journal.isCurrent(request.login) }) {
            physical?.check()
        }
    }

    private fun supportStatusPayload(request: SupportStatusForeground): LoginPayload = payload(request.login).also { data ->
        val session = checkNotNull(data.session)
        require(session.session.deviceId == request.login.deviceId && session.keyThumbprint == request.login.thumbprint &&
            session.session.generation == request.login.sessionGeneration)
        require(session.time.window(request.boot, elapsed()).upperMs <
            minOf(session.session.accessUntilMs, session.session.refreshUntilMs))
    }

    private fun <T> withSupportStatusProtocol(request: SupportStatusForeground, stage: SupportStatusStage,
                                              data: LoginPayload, physical: PhysicalIdentityRoute,
                                              work: (AuthProtocol, IdentityScope, (Int, Long) -> Unit) -> T): T {
        val route = object : HttpRoute {
            override fun resolve(host: String) = physical.resolve(host)
            override fun bind(socket: java.net.Socket) = physical.bind(socket)
            override fun check() {
                request.requireDispatch(request.boot, ::supportStatusVpnIntent,
                    { journal.isCurrent(request.login) }, physical::check)
            }
        }
        return withProtocol(request.login, data.bootstrap, route, foregroundSupport = request.kind) { protocol, scope ->
            synchronized(commands) {
                require(supportStatus === request && request.stage == stage && request.open())
                request.transport = scope
            }
            try {
                work(protocol, scope) { currentBoot, _ ->
                    require(currentBoot == request.boot)
                    checkSupportStatus(request, stage, physical)
                }
            } finally {
                synchronized(commands) { if (request.transport === scope) request.transport = null }
            }
        }
    }

    private fun failSupportStatus(request: SupportStatusForeground) = synchronized(commands) {
        if (supportStatus === request) {
            request.clearPayload()
            request.stage = SupportStatusStage.UNAVAILABLE
        }
    }

    // The session is kept only while the foreground owner is alive. The controller worker
    // may serve other commands during review. Each subsequent use revalidates the lease.
    private fun runArchiveOffer(request: SupportStatusForeground, data: LoginPayload, session: SessionReply) {
        val physical = PhysicalIdentityRoute.capture(context, wifiOnly = true, unmeteredOnly = true)
        val permit = diagnosticPolicy(request.login).second
        val scope = IdentityScope()
        var retained = false
        fun guard() {
            val stage = synchronized(commands) { request.stage }
            require(stage == SupportStatusStage.PENDING || stage == SupportStatusStage.PREPARING ||
                stage == SupportStatusStage.SENDING)
            require(diagnosticPolicy(request.login).second === permit)
            checkSupportStatus(request, stage, physical)
            require(assignedRuntime.hasDiagnosticPermit(permit))
        }
        val route = object : HttpRoute {
            override fun resolve(host: String) = physical.resolve(host)
            override fun bind(socket: java.net.Socket) = physical.bind(socket)
            override fun check() {
                request.requireDispatch(request.boot, ::supportStatusVpnIntent, {
                    journal.isCurrent(request.login) && assignedRuntime.hasDiagnosticPermit(permit) && diagnosticUnlocked()
                }, physical::check)
            }
        }
        try {
            synchronized(commands) {
                current(request.login)
                require(supportStatus === request && request.open() && activeScope == null)
                request.transport = scope
                activeScope = scope
            }
            val client = AuthProtocol(data.bootstrap, DeviceKey.open(request.login.keyAlias),
                exchange(request.login.generation, data.bootstrap, false, route,
                    foregroundSupport = ForegroundSupportKind.ARCHIVE), ::boot, ::elapsed)
            val offer = client.supportArchiveOffer(session, scope) { currentBoot, _ ->
                require(currentBoot == request.boot)
                guard()
            }
            guard()
            synchronized(commands) {
                require(supportStatus === request && request.open() && request.stage == SupportStatusStage.PENDING)
                if (offer == null) {
                    request.stage = SupportStatusStage.NO_OFFER
                } else {
                    request.physical = physical
                    request.archive = SupportArchiveReview(client, session, offer, permit)
                    request.stage = SupportStatusStage.OFFER
                    request.expireIn(supportStatusRemaining(request, elapsed(), request.boot))
                    retained = true
                }
            }
        } finally {
            synchronized(commands) {
                if (activeScope === scope) activeScope = null
                if (!retained && request.transport === scope) request.transport = null
            }
            if (!retained) scope.cancel()
        }
    }

    private fun runArchiveAction(request: SupportStatusForeground, send: Boolean) {
        val stage = if (send) SupportStatusStage.SENDING else SupportStatusStage.PREPARING
        val (physical, review, scope) = synchronized(commands) {
            Triple(checkNotNull(request.physical), checkNotNull(request.archive), checkNotNull(request.transport))
        }
        checkSupportStatus(request, stage, physical)
        require(review.session == supportStatusPayload(request).session)
        synchronized(commands) {
            current(request.login)
            require(supportStatus === request && request.open() && activeScope == null)
            activeScope = scope
        }
        try {
            if (!send) {
                lateinit var fields: JSONObject
                val preview = review.offer.preview {
                    fields = SupportArchiveReview.fields(LifecycleAccess.engineStatus(context, state().read()))
                    SupportArchiveReview.pack(fields)
                }
                checkSupportStatus(request, stage, physical)
                synchronized(commands) {
                    require(supportStatus === request && request.open() && request.stage == stage)
                    review.publish(preview, fields)
                    request.stage = SupportStatusStage.PREVIEW
                    request.expireIn(supportStatusRemaining(request, elapsed(), request.boot))
                }
            } else {
                val preview = synchronized(commands) { review.preview() }
                val submission = review.offer.confirm(preview)
                val accepted = review.client.supportArchiveUpload(review.session, submission)
                checkSupportStatus(request, stage, physical)
                synchronized(commands) {
                    require(supportStatus === request && request.open() && request.stage == stage)
                    request.acceptedAt = accepted.acceptedAtMs
                    request.clearPayload()
                    request.stage = SupportStatusStage.COMPLETED
                }
            }
        } finally {
            synchronized(commands) { if (activeScope === scope) activeScope = null }
        }
    }

    private fun runSupportStatusOffer(request: SupportStatusForeground) {
        try {
            checkSupportStatus(request, SupportStatusStage.PENDING)
            val data = supportStatusPayload(request)
            val session = checkNotNull(data.session)
            if (request.kind == ForegroundSupportKind.ARCHIVE) return runArchiveOffer(request, data, session)
            val physical = PhysicalIdentityRoute.capture(context)
            val (statusOffer, reconnectOffer) = withSupportStatusProtocol(
                request, SupportStatusStage.PENDING, data, physical
            ) { protocol, scope, guard ->
                when (request.kind) {
                    ForegroundSupportKind.ARCHIVE -> error("separate_archive_session")
                    ForegroundSupportKind.STATUS -> protocol.supportStatusOffer(session, scope, guard) to null
                    ForegroundSupportKind.RECONNECT -> null to protocol.supportReconnectOffer(session, scope, guard)
                }
            }
            checkSupportStatus(request, SupportStatusStage.PENDING, physical)
            synchronized(commands) {
                require(supportStatus === request && request.open())
                request.physical = physical
                request.offer = statusOffer
                request.reconnectOffer = reconnectOffer
                request.sessionUntil = minOf(session.session.accessUntilMs, session.session.refreshUntilMs)
                if (request.offerExpiryMs() == null) request.stage = SupportStatusStage.NO_OFFER
                else {
                    val remaining = supportStatusRemaining(request, elapsed(), request.boot)
                    request.expireIn(remaining)
                    request.stage = SupportStatusStage.OFFER
                }
            }
        } catch (_: Exception) {
            failSupportStatus(request)
        }
    }

    internal fun supportStatusView(id: String, owner: IBinder,
                                   kind: ForegroundSupportKind = ForegroundSupportKind.STATUS): JSONObject {
        val owned = synchronized(commands) {
            supportStatus?.takeIf { it.matches(id, owner, kind) }?.let { it to it.physical }
        } ?: return supportStatusState(SupportStatusStage.UNAVAILABLE)
        val (request, physical) = owned
        return try {
            val vpn = supportStatusVpnIntent()
            val currentBoot = boot()
            physical?.check()
            synchronized(commands) {
                val now = elapsed()
                require(supportStatusCurrent(request, now, currentBoot, vpn))
                val remaining = if (request.offerExpiryMs() != null)
                    supportStatusRemaining(request, now, currentBoot).also { require(it > 0) } else 0
                request.view(remaining)
            }
        } catch (_: Exception) {
            synchronized(commands) { closeSupportStatus(request) }
            supportStatusState(SupportStatusStage.UNAVAILABLE)
        }
    }

    internal fun supportStatusAction(id: String, owner: IBinder, send: Boolean,
                                     disposition: SupportReconnectDisposition? = null, archive: Boolean = false): JSONObject {
        require(disposition == null || send && !archive)
        val kind = when {
            archive -> ForegroundSupportKind.ARCHIVE
            disposition != null -> ForegroundSupportKind.RECONNECT
            else -> ForegroundSupportKind.STATUS
        }
        val expected = if (send && disposition == null) SupportStatusStage.PREVIEW else SupportStatusStage.OFFER
        val started = if (send) SupportStatusStage.SENDING else SupportStatusStage.PREPARING
        var request: SupportStatusForeground? = null
        try {
            val vpn = supportStatusVpnIntent()
            val currentBoot = boot()
            submitIfIdle(quiet = true, admit = {
                val owned = supportStatus?.takeIf { it.matches(id, owner, kind) && it.stage == expected }
                val now = elapsed()
                if (owned == null || !supportStatusCurrent(owned, now, currentBoot, vpn) ||
                    supportStatusRemaining(owned, now, currentBoot) <= 0) false
                else { request = owned; true }
            }, onAdmission = { checkNotNull(request).stage = started }) {
                val current = checkNotNull(request)
                try {
                    if (archive) runArchiveAction(current, send)
                    else if (send) runSupportStatusSubmit(current, disposition) else runSupportStatusPreview(current)
                } catch (_: Exception) {
                    failSupportStatus(current)
                }
            }
        } catch (_: Exception) {
            request?.let(::failSupportStatus)
        }
        return supportStatusView(id, owner, kind)
    }

    private fun runSupportStatusPreview(request: SupportStatusForeground) {
        val stage = SupportStatusStage.PREPARING
        val (physical, offer) = synchronized(commands) { checkNotNull(request.physical) to checkNotNull(request.offer) }
        checkSupportStatus(request, stage, physical)
        val before = offer.time.window(request.boot, elapsed()).lowerMs
        val activeHash = LifecycleAccess.readyConfigurationHash(request.vpn.generation)
        val status = LifecycleAccess.engineStatus(context, state().read())
        val revision = if (activeHash != null && status.optBoolean("engineActive")) {
            assignedRuntime.read(request.login).state.journal.active?.let {
                assignedRuntime.allowed(request.login, it)?.payload?.takeIf { policy ->
                    policy.contentHash == activeHash && LifecycleAccess.readyConfigurationHash(request.vpn.generation) == activeHash
                }?.revision
            } ?: 0L
        } else 0L
        val snapshot = RuntimeObservationCapture.supportSnapshot(status, revision, physical.networkKind,
            io.syn443.android.BuildConfig.VERSION_CODE)
        val time = TimeWindow(before, offer.time.window(request.boot, elapsed()).upperMs)
        val result = SupportStatusResult.capture(offer, snapshot, time)
        checkSupportStatus(request, stage, physical)
        synchronized(commands) {
            require(supportStatus === request && request.stage == stage && request.open())
            request.snapshot = snapshot
            request.captured = time
            request.result = result
            request.stage = SupportStatusStage.PREVIEW
        }
    }

    private fun runSupportStatusSubmit(request: SupportStatusForeground, disposition: SupportReconnectDisposition?) {
        val stage = SupportStatusStage.SENDING
        val physical = synchronized(commands) { checkNotNull(request.physical) }
        checkSupportStatus(request, stage, physical)
        val data = supportStatusPayload(request)
        val session = checkNotNull(data.session)
        val acceptedAt = withSupportStatusProtocol(request, stage, data, physical) { protocol, scope, guard ->
            if (disposition == null) {
                val result = synchronized(commands) { checkNotNull(request.result) }
                protocol.supportStatusResult(result, session, scope, guard).acceptedAtMs
            } else {
                val offer = synchronized(commands) { checkNotNull(request.reconnectOffer) }
                val submission = SupportReconnectSubmission.prepare(offer, disposition)
                protocol.supportReconnectResult(submission, session, scope, guard).acceptedAtMs
            }
        }
        checkSupportStatus(request, stage, physical)
        synchronized(commands) {
            require(supportStatus === request && request.stage == stage && request.open())
            request.acceptedAt = acceptedAt
            request.clearPayload()
            request.stage = SupportStatusStage.COMPLETED
        }
    }

    internal fun cancelSupportStatus(id: String, owner: IBinder,
                                     kind: ForegroundSupportKind = ForegroundSupportKind.STATUS) {
        synchronized(commands) { supportStatus?.takeIf { it.matches(id, owner, kind) }?.let(::closeSupportStatus) }
    }

    internal fun cancelSupportStatusOnIntentChange() {
        val observed = synchronized(commands) { supportStatus } ?: return
        val vpn = runCatching { supportStatusVpnIntent() }.getOrNull()
        if (observed.vpn != vpn) synchronized(commands) { closeSupportStatus(observed) }
    }

    /** Private UI mailbox: at most one bounded operation; no content enters public status. */
    fun chatStart(id:String,generation:Long,action:String,body:String):Boolean {
        require(id.matches(Regex("[0-9a-f]{32}")) && action.length in 1..32 &&
            body.toByteArray(Charsets.UTF_8).size in 1..ChatIpc.requestLimit(action))
        return submitIfIdle(onAdmission={chatTicket=ChatTicket(id,generation,elapsed()+60_000)},admit={
            val s=journal.snapshot()
            s.generation==generation && s.phase in setOf(LoginPhase.PROVISIONING,LoginPhase.POLICY_CACHED,LoginPhase.REFRESHING) &&
                !refreshReplayExpired(s) &&
                (chatTicket==null || chatTicket!!.expires<elapsed() || chatTicket!!.state!="pending")
        }) {
            var result="";var failure=""
            try {
                val initial=journal.snapshot();current(initial);require(initial.generation==generation)
                val original=payload(initial)
                if(initial.phase==LoginPhase.REFRESHING &&
                    LoginRecovery.resume(initial,true,true,boot(),elapsed(),anchorBoot=original.session?.time?.boot?: -1)!=LoginResume.RETRY_REFRESH) {
                    if(refreshReplayExpired(initial))throw AuthException(AuthFailure.REFRESH_REPLAY_EXPIRED)
                    reauthenticate(initial);throw AuthException(AuthFailure.REAUTHENTICATE)
                }
                withProtocol(initial,original.bootstrap) {protocol,scope->
                    val ticket = synchronized(commands) {
                        checkNotNull(chatTicket?.takeIf { it.id == id && it.state == "pending" })
                    }
                    resumeSession(initial,original,protocol,scope,false) { chatTicket === ticket && ticket.state == "pending" }
                    val now=journal.snapshot();current(now);require(now.generation==generation)
                    val session=checkNotNull(payload(now).session)
                    result=protocol.chat(action,body,session,scope)
                    current(journal.snapshot())
                }
            } catch(e:AuthException) {failure=e.reason.name
                if(e.reason in setOf(AuthFailure.REAUTHENTICATE,AuthFailure.SESSION_EXPIRED))
                    runCatching {handleSessionFailure(e.reason)}
            } catch(_:Exception) {failure="UNAVAILABLE"}
            synchronized(commands) {
                val ticket=chatTicket
                if(ticket?.id==id && ticket.generation==generation && ticket.state=="pending" && workerEpoch==commandEpoch && journal.snapshot().generation==generation) {
                    ticket.body=result;ticket.reason=failure;ticket.state=if(failure.isEmpty())"done" else "failed"
                }
            }
        }
    }
    fun chatResult(id:String,generation:Long):JSONObject=synchronized(commands) {
        val t=chatTicket
        if(t==null || t.id!=id || t.generation!=generation || journal.snapshot().generation!=generation || t.expires<elapsed())
            JSONObject().put("state","gone")
        else JSONObject().put("state",t.state).put("body",t.body).put("reason",t.reason)
    }
    fun chatCancel(id:String) {synchronized(commands) {
        if(chatTicket?.id==id) {
            if(chatTicket?.state=="pending")activeScope?.cancel()
            chatTicket=null
        }
    }}
    @Volatile private var policyListener:(()->Unit)?=null
    internal fun observePolicy(listener:()->Unit):()->Unit {
        synchronized(commands) {policyListener=listener}
        return {synchronized(commands) {if(policyListener===listener)policyListener=null}}
    }
    private fun policyChanged() {runCatching {policyListener?.invoke()}}
    private fun boot()=Settings.Global.getInt(context.contentResolver,Settings.Global.BOOT_COUNT,-1).also {require(it>=0)}
    private fun elapsed()=monotonicMillis()
    private fun refreshReplayExpired(login:LoginIntent):Boolean =
        login.phase==LoginPhase.REFRESHING && LoginRecovery.refreshReplayExpired(login,boot(),elapsed())

    private val pendingCommands=java.util.concurrent.atomic.AtomicInteger()
    private inner class Command(private val admitted:Long,private val block:()->Unit,private val quiet:Boolean=false):Runnable {
        private val completed=java.util.concurrent.atomic.AtomicBoolean()
        fun obsolete()=admitted!=commandEpoch
        fun complete() {if(completed.compareAndSet(false,true))check(pendingCommands.decrementAndGet()>=0)}
        override fun run() {try {
            val reason=try {
                if(synchronized(commands) {if(admitted!=commandEpoch)true else {workerEpoch=admitted;false}})return
                block();""
            } catch(e:AuthException) {
                if(!quiet && e.reason in setOf(AuthFailure.ACCESS_DENIED,AuthFailure.REAUTHENTICATE,AuthFailure.SESSION_EXPIRED))
                    runCatching {handleSessionFailure(e.reason)}
                e.reason.name
            }
            catch(e:LoginStorageException) {if(e.reason==LoginStorageFailure.STALE)"" else e.reason.name}
            catch(_:Exception) {"LOGIN_UNAVAILABLE"}
            if (!quiet) {
                val recordDenial = synchronized(commands) {
                    if (admitted != commandEpoch) false else {
                        val newlyDenied = reason == AuthFailure.ACCESS_DENIED.name && error != reason
                        error = reason
                        newlyDenied
                    }
                }
                if (recordDenial && testExchange == null) {
                    try { state().observedLoginDenial() } catch (_: Exception) { /* Diagnostics cannot change the login outcome. */ }
                }
            }
        } finally {
            complete()
            if(telemetryPurge.getAndSet(false))runCatching {telemetryDisk.erase()}
                .also {runCatching {runtimeDisk.clearPending()}}
        }}
    }
    private fun submit(block:()->Unit) {
        val task=synchronized(commands) {pendingCommands.incrementAndGet();Command(commandEpoch,block)}
        enqueue(task)
    }
    private fun enqueue(task:Command) {
        try {
            testBeforeQueue?.invoke()
            synchronized(commands) {
                // Logout may have admitted retirement while this older ticket was not queued.
                // A cancelled ticket must not compete with that work for the bounded queue.
                if(task.obsolete())task.complete() else worker.execute(task)
            }
        } catch(e:Exception) {task.complete();throw e}
    }
    private fun submitIfIdle(onAdmission:()->Unit={},admit:()->Boolean={true},quiet:Boolean=false,block:()->Unit):Boolean {
        val task=synchronized(commands) {
            if(pendingCommands.get()!=0 || !admit())return false
            onAdmission()
            pendingCommands.incrementAndGet();Command(commandEpoch,block,quiet)
        }
        enqueue(task);return true
    }
    private fun discardQueued() {
        val dropped=arrayListOf<Runnable>();worker.queue.drainTo(dropped)
        dropped.forEach {(it as Command).complete()}
    }
    private fun hasExplicitSetup():Boolean {
        val path=setup.baseFile
        return path.exists() || File(path.path+".bak").exists() || File(path.path+".new").exists()
    }
    internal fun localSubscriptionBlockedOrigins(): Set<String> = synchronized(commands) {
        require(journal.snapshot().phase == LoginPhase.SIGNED_OUT)
        if (!hasExplicitSetup() && runCatching { bootstrapTrust.defaultBootstrap() }.isFailure) return@synchronized emptySet()
        val p = bootstrap()
        setOf(p.apiOrigin, p.issuer, p.controlPanelOrigin).filter(String::isNotEmpty).toSet()
    }

    private fun bootstrap():Bootstrap {
        if(!hasExplicitSetup())return bootstrapTrust.defaultBootstrap()
        val raw=setup.openRead().use {stream->
            val buffer=ByteArray(16_385);var n=0
            while(n<buffer.size) {val count=stream.read(buffer,n,buffer.size-n);if(count<0)break;check(count>0);n+=count}
            require(n in 1..16_384);io.syn443.policy.Policy.utf8(buffer.copyOf(n))
        }
        return Canonical.json.decodeFromJsonElement<Bootstrap>(Identity.objectJSON(raw)).also {it.validate()}
    }
    private fun current(s:LoginIntent) {
        if(workerEpoch!=commandEpoch || cancelledGeneration==s.generation || !journal.isCurrent(s))throw LoginStorageException(LoginStorageFailure.STALE)
    }
    private fun commit(s:LoginIntent,next:LoginIntent):LoginIntent=synchronized(commands) {
        current(s)
        journal.commit(s,next).also {
            if (it.phase == LoginPhase.NEEDS_REAUTH || it.reauthRevision != s.reauthRevision) clearRouteFailureHistory()
        }
    }
    private fun state()=StateStore.get(context)
    private fun noVpn() {
        // The disposable fixture runs outside the controller process. Reading
        // its AtomicFile directly would bypass the controller's writer lock.
        val stopped=testVpnStopped?.invoke() ?: (!state().checkpoint().desiredOn && !state().read().optBoolean("engineActive"))
        require(stopped)
    }
    internal fun loginIntent()=journal.snapshot()
    private fun adminContextWorker() {
        check(android.os.Looper.myLooper()!=android.os.Looper.getMainLooper() &&
            !Thread.currentThread().name.startsWith("Binder:"))
    }
    private fun activeAdminContext(s:LoginIntent)=s.phase in setOf(LoginPhase.POLICY_CACHED,LoginPhase.REFRESHING) &&
        s.maybeRegistered && s.deviceId.isNotEmpty() && cancelledGeneration!=s.generation
    internal fun adminContextBinding(s:LoginIntent)=Identity.hash(Canonical.encode(buildJsonObject {
        put("domain","syn443.admin-device-context.v1");put("generation",s.generation);put("reauthRevision",s.reauthRevision)
        put("authority",s.authority);put("device",s.deviceId);put("owner",s.ownerTag)
        put("keyAlias",s.keyAlias);put("thumbprint",s.thumbprint)
    }).toByteArray(Charsets.UTF_8))
    private fun currentAdminContext(binding:String):Boolean=synchronized(commands) {
        val state=journal.snapshot();val owned=cached
        activeAdminContext(state) && adminContextBinding(state)==binding && owned!=null &&
            adminContextBinding(owned.first)==binding
    }
    private fun serviceAdminAvailable(s:LoginIntent,entry:ServiceEntry)=
        s.phase==LoginPhase.SIGNED_OUT && !s.maybeRegistered && s.deviceId.isEmpty() &&
        s.keyAlias.isEmpty() && s.thumbprint.isEmpty() && s.ownerTag.isEmpty() &&
        cancelledGeneration!=s.generation && cached==null && workingAlias.isEmpty() &&
        configured && selectedEntry===entry && entry.selection!=null &&
        entry.expires>System.currentTimeMillis()/1000

    /** This alternative source has no device session, bootstrap refresh,
     * registration or VPN side effect. Never hold the intent lock while
     * verifying trust, decrypting storage, or reading managed configuration. */
    internal fun adminServiceContext(service:AdminServiceEntry):AdminDeviceContext? {
        adminContextWorker()
        return try {
            fun matches(entry:ServiceEntry):Boolean {
                val s=journal.snapshot()
                return s.generation==service.generation && entry.selection==service.selection &&
                    serviceAdminAvailable(s,entry)
            }
            val (entry,epoch)=synchronized(commands) {
                val current=selectedEntry ?:return null
                if(!matches(current))return null
                current to commandEpoch
            }
            if(hasExplicitSetup() || ManagedPolicyStore.get(context).managed())return null
            val discovery=bootstrapTrust.selectedAdminDiscovery(entry.admin ?:return null) ?:return null
            val binding=Identity.hash(Canonical.encode(buildJsonObject {
                put("domain","syn443.admin-selected-service.v1")
                put("generation",service.generation);put("epoch",epoch)
                put("selection",service.selection);put("discovery",discovery.binding)
            }).toByteArray(Charsets.UTF_8))
            if(hasExplicitSetup())return null
            synchronized(commands) {
                if(epoch==commandEpoch && matches(entry))AdminDeviceContext(binding,discovery) else null
            }
        } catch(_:Exception){null}
    }
    /** Worker-only ordinary context. Validation/KeyFactory happens outside the
     * command lock; only public intent fields and copied roots are captured there. */
    internal fun adminBootstrapContext():AdminBootstrapContext? {
        adminContextWorker()
        return try {
            val captured=synchronized(commands) {
                val state=journal.snapshot();val owned=cached
                if(!activeAdminContext(state) || owned==null ||
                    adminContextBinding(owned.first)!=adminContextBinding(state))return@synchronized null
                val bootstrap=owned.second.bootstrap.copy(roots=owned.second.bootstrap.roots.toMap())
                Triple(adminContextBinding(state),state.authority,bootstrap)
            } ?: return null
            if(Identity.bootstrapAuthority(captured.third)!=captured.second || !currentAdminContext(captured.first))return null
            AdminBootstrapContext(captured.first,captured.third)
        }catch(_:Exception){null}
    }
    /** Read-only worker adapter. It borrows no VPN/device session credential and
     * never starts, refreshes, cancels or retires ordinary device authentication. */
    internal fun adminDiscoveryContext():AdminDeviceContext? {
        adminContextWorker()
        return try {
            val ordinary=adminBootstrapContext() ?:return null
            val discovery=bootstrapTrust.adminDiscovery(ordinary.bootstrap) ?:return null
            if(currentAdminContext(ordinary.binding))AdminDeviceContext(ordinary.binding,discovery) else null
        }catch(_:Exception){null}
    }
    /** Explicit signed public-metadata update, not device provisioning. A
     * service-global floor can advance during an owner race, but its ticket
     * must never be published into a different ordinary authentication context. */
    internal fun applyAdminDescriptor(expectedBinding:String,raw:String):AdminDeviceContext? {
        adminContextWorker()
        return try {
            val ordinary=adminBootstrapContext() ?:return null
            if(ordinary.binding!=expectedBinding)return null
            if(!bootstrapTrust.refreshAdminDescriptor(raw,ordinary.bootstrap))return null
            adminDiscoveryContext()?.takeIf {it.binding==expectedBinding}
        }catch(_:Exception){null}
    }
    /** Memory/public-intent reads only. Never call StateStore, Keystore or network in this block. */
    internal fun <T> assignedRead(block:(LoginIntent)->T):T=synchronized(commands) {block(journal.snapshot())}

    /** Read one ordinary rollback authorization off the service handler.
     * A live editor or old dispatch receipt is deliberately unnecessary.
     * The caller still owns the controller and native dispatch fences. */
    internal fun captureLocalTrialBaseline(
        saved: LocalTrialJournal.Binding,
        generation: Long,
        observed: TrustedTime?,
        current: () -> Boolean,
    ): LocalTrialBaselineReader.Snapshot? = runCatching {
        LocalTrialPreflight.worker()
        require(android.os.Binder.getCallingPid() == android.os.Process.myPid() && current())
        val epoch = commandEpoch
        val owner = journal.snapshot()
        val fence = journal.captureDiagnosticFence(owner)
        val store = state()
        fun live() = commandEpoch == epoch && cancelledGeneration != owner.generation &&
            journal.ownsDiagnosticFence(fence) && current()
        fun allowed() = OsIntentGate.allowed(context, store) && android.net.VpnService.prepare(context) == null
        LocalTrialBaselineReader.read(
            saved, assignedRuntime, { owner.takeIf { live() } }, ::adminContextBinding,
            durable = { expected ->
                val data = requireNotNull(journal.readAssignmentWithExpiry(expected))
                require(data.subscriptionUntilMs == assignedRuntime.read(expected).subscriptionUntilMs)
                data.state
            },
            checkpoint = {
                LocalTrialDeviceIntent.observe(saved.verifiedWindow.boot, generation, ::live, ::allowed,
                    store::read, store::checkpoint)
            },
            boot = ::boot, elapsed = ::elapsed, observed = observed,
        )?.takeIf { live() }
    }.getOrNull()

    /** Pin the already checked device while the reviewed handoff is live.
     * The service gets only an opaque fence and equality hashes. */
    internal fun pinLocalTrial(
        prepared: LocalTrialPrepared, admin: AdminTrialAccess, running: LocalTrialRuntime,
        foreground: LocalTrialLaunchSignal,
    ): LocalTrialServiceGrant? = runCatching {
        LocalTrialPreflight.worker()
        require(android.os.Binder.getCallingPid() == android.os.Process.myPid() &&
            prepared.available(admin) && running.current() && foreground.current())
        val epoch = commandEpoch
        val owner = journal.snapshot()
        val fence = journal.captureDiagnosticFence(owner)
        val ticket = assignedRuntime.ticket(owner)
        require(owner.phase == LoginPhase.POLICY_CACHED && cancelledGeneration != owner.generation &&
            owner.deviceId == prepared.binding.ownDevice && owner.thumbprint == prepared.binding.keyThumbprint &&
            owner.authority == prepared.binding.serviceAuthority && ticket.activation == running.activation &&
            assignedRuntime.read(owner).state.journal == running.journal &&
            commandEpoch == epoch && journal.ownsDiagnosticFence(fence) && prepared.available(admin) &&
            running.current() && foreground.current())
        LocalTrialServiceGrant(prepared.original, prepared.permit, prepared.binding, prepared.observed,
            prepared.stamp, ticket, epoch, fence, foreground)
    }.getOrNull()

    /** Called only by the service worker. It never uses the retiring
     * engine to authorize a restart. No RPC, token refresh or login command
     * is initiated during a read. */
    internal fun <O : Any> localTrialFrame(
        saved: LocalTrialJournal.Binding,
        generation: Long,
        grant: LocalTrialServiceGrant?,
        point: () -> LocalTrialServiceView.Point<O>?,
        attached: () -> Boolean,
    ): LocalTrialSession.Frame<O> {
        LocalTrialPreflight.worker()
        val window = saved.verifiedWindow
        fun rejected() = LocalTrialSession.Frame<O>(window.boot, window.networkEpoch, window.observedElapsedMs,
            true, null, null, null, 0L, 0L)
        if (android.os.Binder.getCallingPid() != android.os.Process.myPid()) return rejected()
        return try {
            val epoch = commandEpoch
            val owner = journal.snapshot()
            val fence = journal.captureDiagnosticFence(owner)
            val view = assignedRuntime.read(owner)
            val permit = requireNotNull(view.permit)
            val clock = requireNotNull(view.state.time)
            fun ordinary() = epoch == commandEpoch && owner.generation != cancelledGeneration &&
                journal.ownsDiagnosticFence(fence) && assignedRuntime.hasDiagnosticPermit(permit) && attached()
            fun active() = grant != null && grant.covers(saved) && grant.loginEpoch == epoch &&
                grant.loginFence === fence && grant.current(elapsed()) && ordinary()

            LocalTrialServiceView.read(saved, generation, clock, grant?.observed, point,
                trial = {
                    val token = requireNotNull(grant)
                    require(active() && assignedRuntime.ticket(owner) == token.ticket)
                    val value = readLocalTrialWitness(owner, token, clock)
                    require(active() && assignedRuntime.read(owner) === view)
                    value
                },
                recheck = { witness ->
                    val token = requireNotNull(grant)
                    val at = elapsed()
                    val time = requireNotNull(LocalTrialBaselineTime.project(saved, clock, token.observed, window.boot, at))
                    val user = witness.time.window(window.boot, at)
                    active() && bootstrapTrust.localTrialBootstrapCurrent(witness.bootstrap,
                        minOf(time.lowerMs, user.lowerMs), maxOf(time.upperMs, user.upperMs), witness.installed)
                },
                baseline = { captureLocalTrialBaseline(saved, generation, grant?.observed, ::ordinary) },
                ordinaryCurrent = ::ordinary, trialCurrent = ::active, boot = ::boot, elapsed = ::elapsed,
                wall = System::currentTimeMillis)
        } catch (_: Exception) {
            rejected()
        }
    }

    private fun readLocalTrialWitness(
        owner: LoginIntent, grant: LocalTrialServiceGrant, clock: TrustedTime,
    ): LocalTrialServiceView.Witness {
        val binding = grant.binding
        require(owner.phase == LoginPhase.POLICY_CACHED && owner.maybeRegistered &&
            owner.deviceId == binding.ownDevice && owner.thumbprint == binding.keyThumbprint &&
            owner.authority == binding.serviceAuthority && owner.policyHash == binding.baselineEnvelopeHash)
        val data = LoginPayload.decode(journal.readProtected(owner), owner).requireBound(owner)
        val session = requireNotNull(data.session)
        val device = data.bootstrap.copy(roots = data.bootstrap.roots.toMap())
        val state = assignedRuntime.read(owner).state
        val boot = boot()
        val now = elapsed()
        val verified = requireNotNull(assignedRuntime.allowed(owner, requireNotNull(state.journal.active)))
        val policy = verified.payload
        require(session.session.deviceId == owner.deviceId && session.keyThumbprint == owner.thumbprint &&
            session.authority == owner.authority && policy.notBeforeMs == binding.baselineNotBeforeMs &&
            policy.offlineUntilMs == binding.baselineOfflineUntilMs && policy.securityEpoch == binding.securityEpoch &&
            policy.revocationFloor == binding.revocationFloor && policy.contentHash == binding.baselineContentHash &&
            state.activationReport != null && Assignments.report(state, owner, data, boot, now) == state.activationReport)
        val until = minOf(session.session.accessUntilMs, session.session.refreshUntilMs, policy.offlineUntilMs)
        fun bounds(at: Long): TimeWindow {
            val time = requireNotNull(LocalTrialBaselineTime.project(grant.original, clock, grant.observed, boot, at))
            val user = session.time.window(boot, at)
            require(maxOf(time.lowerMs, user.lowerMs) <= minOf(time.upperMs, user.upperMs))
            val union = TimeWindow(minOf(time.lowerMs, user.lowerMs), maxOf(time.upperMs, user.upperMs))
            require(union.upperMs < until && union.lowerMs >= policy.notBeforeMs &&
                grant.permit.current(binding, time.lowerMs, union.upperMs))
            return union
        }
        val start = bounds(now)
        val installed = requireNotNull(bootstrapTrust.localTrialBootstrap(device, start.lowerMs, start.upperMs))
        require(grant.stamp.matches(session, installed) && grant.current(elapsed()))
        val key = DeviceKey.open(owner.keyAlias)
        require(Identity.thumbprint(key.publicKey) == owner.thumbprint)
        val end = bounds(elapsed())
        require(bootstrapTrust.localTrialBootstrapCurrent(device, start.lowerMs, end.upperMs, installed))
        return LocalTrialServiceView.Witness(binding, device, installed, state.journal, session.time, until)
    }

    /** Private worker seam only. No provider admission, policy fetch, refresh,
     * key access or engine start. Journal I/O stays off main and Binder. */
    internal fun captureAssignedRouteDiagnostic(
        permit: io.syn443.policy.VerifiedAssignedRouteDiagnosticPermit,
    ): AssignedRouteDiagnosticAuthority? {
        require(android.os.Looper.myLooper() != android.os.Looper.getMainLooper() &&
            !Thread.currentThread().name.startsWith("Binder:") &&
            android.os.Binder.getCallingPid() == android.os.Process.myPid())
        return synchronized(commands) {
            runCatching {
                require(diagnosticUnlocked())
                val login = journal.snapshot()
                require(login.phase == LoginPhase.POLICY_CACHED && cancelledGeneration != login.generation)
                val fence = journal.captureDiagnosticFence(login)
                val epoch = commandEpoch
                assignedRuntime.assignedRouteDiagnostic(login, permit, boot()) {
                    commandEpoch == epoch && cancelledGeneration != login.generation && journal.ownsDiagnosticFence(fence)
                }
            }.getOrNull()
        }
    }

    /** Only called under the enclosing status read fence. No history file IO on Binder. */
    internal fun historicalRouteFailures(login: LoginIntent, retry: Boolean): Int? {
        val now = elapsed()
        val admission = assignedRuntime.historyPermit(login, now) ?: return null
        return routeFailureHistory.count(admission.scope, now, admission.windowAt(now), retry)
    }

    internal fun recordConfirmedRouteFailure(ticket: AssignedPolicyRuntime.Ticket, contentHash: String, sampledAt: Long) {
        val now = elapsed()
        val admission = assignedRuntime.historyAdmission(ticket, contentHash, now) ?: return
        routeFailureHistory.append(admission.scope, now, sampledAt, admission.windowAt(now),
            admission.windowAt(sampledAt)) { admission.current(elapsed()) }
    }

    private fun clearRouteFailureHistory() {
        assignedRuntime.revokeHistoryAdmission()
        routeFailureHistory.clear()
    }
    /** Same-UID UI projection. Only facts from the live registered session and committed policy leave the controller. */
    internal fun releaseContext():android.os.Bundle {
        val root = BootstrapTrust.installationProfile(io.syn443.android.BuildConfig.INSTALLATION_PROFILE).releaseAuthority
            ?: error("Release channel unavailable")
        val currentBoot = boot()
        return assignedRead { login ->
            val owned = checkNotNull(cached)
            require(activeAdminContext(login) && adminContextBinding(login) == adminContextBinding(owned.first))
            val session = checkNotNull(owned.second.session)
            require(session.session.deviceId == login.deviceId && session.keyThumbprint == login.thumbprint &&
                session.authority == login.authority && root.appliesTo(owned.second.bootstrap))
            val view = assignedRuntime.read(login)
            require(view.state.journal.phase in setOf("committed", "rolled_back", "degraded"))
            val now = elapsed()
            val time = session.time.window(currentBoot, now)
            require(time.upperMs < session.session.accessUntilMs)
            val policy = checkNotNull(view.permit).authorized(login, view.state, currentBoot, now).payload
            android.os.Bundle().apply {
                putBoolean("ok", true)
                putString("device", login.deviceId)
                putString("binding", adminContextBinding(login))
                putString("policy", policy.contentHash)
                putString("evaluator", policy.algorithmRevision)
                putString("schema", "policy-v" + policy.schemaVersion)
                putStringArrayList("capabilities", ArrayList(policy.requiredCapabilities))
                putLong("lowerMs", time.lowerMs)
                putLong("upperMs", time.upperMs)
            }
        }
    }
    internal fun ownsPolicy()=runCatching {journal.snapshot().phase!=LoginPhase.SIGNED_OUT}.getOrDefault(true)
    fun allowsConnect():Boolean = runCatching {
        val s=journal.snapshot()
        s.phase==LoginPhase.SIGNED_OUT || assignedRuntime.status(s).let {
            it.optBoolean("runtimeAuthorized") || !refreshReplayExpired(s) && it.optBoolean("candidateValidated")
        }
    }.getOrDefault(false)

    internal class PolicyConnect(val id: String, val ready: Boolean) {
        override fun toString() = "PolicyConnect([redacted])"
    }
    private class WaitingConnect(val id: String, val vpnGeneration: Long, val login: LoginIntent, val started: Long)
    private var waitingConnect: WaitingConnect? = null

    private fun canRenewForConnect(login: LoginIntent): Boolean {
        if (!login.hasCachedPolicyPhase() || login.generation == cancelledGeneration || refreshReplayExpired(login)) return false
        val assignment = assignedRuntime.status(login)
        return assignment.optString("phase") == "committed" && needsForegroundRenewal(login.phase.name, error, assignment)
    }

    internal fun canRenewForConnect(): Boolean = synchronized(commands) { canRenewForConnect(journal.snapshot()) }

    internal fun hasRenewedConnectPermit(expectedHash: String? = null): Boolean = synchronized(commands) {
        runCatching {
            val login = journal.snapshot()
            login.phase == LoginPhase.POLICY_CACHED && login.generation != cancelledGeneration &&
                isRenewedConnectPermit(assignedRuntime.status(login)) &&
                (expectedHash == null || assignedRuntime.leaseDeadline(login, expectedHash) > elapsed())
        }.getOrDefault(false)
    }

    private fun isRenewedConnectPermit(assignment: JSONObject): Boolean =
        assignment.optString("phase") == "committed" && assignment.opt("candidateValidated") == false &&
            assignment.opt("runtimeAuthorized") == true

    internal fun connectOrDefer(vpnGeneration: Long, canDefer: () -> Boolean, writeIntent: () -> Unit): PolicyConnect? =
        synchronized(commands) {
            if (allowsConnect()) {
                waitingConnect = null
                writeIntent()
                null
            } else {
                check(canDefer())
                checkNotNull(requestPolicyConnect(vpnGeneration))
            }
        }

    /** This holds an explicit tap. Only the ordinary active permit can turn
     * it into a VPN command, even if the policy worker has a valid candidate. */
    internal fun requestPolicyConnect(vpnGeneration: Long): PolicyConnect? = synchronized(commands) {
        val login = journal.snapshot()
        pendingPolicyConnect(vpnGeneration)?.let { return@synchronized it }
        if (!canRenewForConnect(login)) return@synchronized null
        val pending = WaitingConnect(Identity.random(), vpnGeneration, login, elapsed())
        waitingConnect = pending
        PolicyConnect(pending.id, false)
    }

    internal fun pendingPolicyConnect(vpnGeneration: Long): PolicyConnect? = synchronized(commands) {
        val pending = waitingConnect ?: return@synchronized null
        if (pending.vpnGeneration != vpnGeneration) return@synchronized null
        val old = pending.login
        val login = journal.snapshot()
        val same = login.generation == old.generation && login.generation != cancelledGeneration &&
            login.reauthRevision == old.reauthRevision && login.deviceId == old.deviceId &&
            login.ownerTag == old.ownerTag && login.keyAlias == old.keyAlias && login.thumbprint == old.thumbprint &&
            login.authority == old.authority
        if (elapsed() - pending.started in 0L until 120_000L &&
            same && login.hasCachedPolicyPhase() && !refreshReplayExpired(login) && policyRenewalRetryable(error)) {
            val assignment = assignedRuntime.status(login)
            if (assignment.optString("phase") == "committed" && assignment.opt("candidateValidated") == false) {
                return@synchronized PolicyConnect(pending.id,
                    login.phase == LoginPhase.POLICY_CACHED && isRenewedConnectPermit(assignment))
            }
        }
        waitingConnect = null
        null
    }

    internal fun completePolicyConnect(vpnGeneration: Long, id: String, writeIntent: () -> Unit): Boolean = synchronized(commands) {
        val pending = pendingPolicyConnect(vpnGeneration)
        if (pending == null || pending.id != id || !pending.ready) return@synchronized false
        writeIntent()
        waitingConnect = null
        true
    }

    internal fun cancelPolicyConnect() = synchronized(commands) { waitingConnect = null }

    // null includes a command which has not yet published its browser URL.
    private fun browserCurrent(s:LoginIntent):Boolean? {
        if (s.phase!=LoginPhase.BROWSER || browser?.first!=s.generation) return null
        val active=cached?.takeIf { it.first==s } ?: return null
        return active.second.pending?.current(s.generation,boot(),elapsed())
    }

    internal fun loginReadStatus(): JSONObject = synchronized(commands) {
        val result = JSONObject().put("schemaVersion", 1)
        try {
            val login = journal.snapshot()
            val busy = pendingCommands.get() > 0
            val stale = refreshReplayExpired(login)
            val failure = loginFailure(login)
            val reason = when {
                stale -> AuthFailure.REFRESH_REPLAY_EXPIRED.name
                busy || failure.isEmpty() -> ""
                AuthFailure.entries.any { it.name == failure } || LoginStorageFailure.entries.any { it.name == failure } -> failure
                failure == "LOGIN_UNAVAILABLE" -> failure
                else -> "unknown"
            }
            result.put("phase", if(stale) LoginPhase.NEEDS_REAUTH.name else login.phase.name).put("reason", reason)
                .put("canReauthenticate", LoginRecovery.canReauthenticate(login) || stale && login.method=="oidc").put("busy", busy)
        } catch (_: LoginStorageException) {
            result.put("phase", "BLOCKED").put("reason", "LOGIN_STORE_UNAVAILABLE")
        }
    }

    fun status():JSONObject = status(privateAccount=false)
    internal fun accountStatus():JSONObject = status(privateAccount=true)
    private fun status(privateAccount:Boolean):JSONObject = runCatching {
        val s=journal.snapshot()
        val observation=unlinkObservation?.takeIf { it.generation==s.generation }
        val unlink=when {
            observation?.result==UnlinkResult.CLEANUP_ACKNOWLEDGED -> observation.result.takeIf {
                s.phase in setOf(LoginPhase.PROVISIONING,LoginPhase.POLICY_CACHED,LoginPhase.REFRESHING) && s.ownerTag.isNotEmpty()
            }
            s.phase==LoginPhase.SIGNED_OUT -> observation?.result
            else -> null
        }
        val pending=when {
            s.ownerTag.isNotEmpty() && s.phase!=LoginPhase.INVITING -> s.tombstones.count { it.ownerTag==s.ownerTag }
            unlink==UnlinkResult.LOCAL_ONLY && observation?.pendingCleanup==true -> 1
            else -> 0
        }
        val stale=refreshReplayExpired(s)
        val linkCurrent=browserCurrent(s)
        val telemetry=telemetryFor(s)
        val consent = currentTelemetryConsent(s, telemetry)
        val selected=selectedEntry
        val available=selected?.takeIf {it.expires>System.currentTimeMillis()/1000}
        JSONObject().put("phase",if(stale)LoginPhase.NEEDS_REAUTH.name else s.phase.name).put("method",s.method).put("generation",s.generation)
            .put("configured",configured && (selected==null || available!=null))
            .also {
                if(privateAccount && available!=null && s.phase==LoginPhase.SIGNED_OUT) {
                    it.put("profileReady",true).put("profileTicket",available.ticket).put("profilePanel",available.panel)
                    if(serviceAdminAvailable(s,available))it.put("serviceAdminSelection",available.selection)
                }
            }
            .put("busy",pendingCommands.get()>0).put("reason",if(stale)AuthFailure.REFRESH_REPLAY_EXPIRED.name else loginFailure(s))
            .put("intentRevision",s.revision).put("canReauthenticate",LoginRecovery.canReauthenticate(s) || stale && s.method=="oidc")
            .put("registrationMayExist",s.maybeRegistered)
            .put("browserReady",linkCurrent==true).put("browserExpired",linkCurrent==false)
            .put("controlPanelConfigured",panelOrigin(s)!=null)
            .put("controlPanelAvailable",adminPanelUrl(s.generation)!=null)
            .put("telemetryAvailable",telemetry!=null)
            .put("telemetryEnabled", consent != null)
            .put("telemetryRouteAvailable", consent != null && telemetry != null &&
                telemetry.selectionPolicy.isNotEmpty() && telemetry.selectionPolicy == s.policyHash)
            .put("telemetryRouteEnabled", consent?.routeSelection == true)
            .also { if (privateAccount && consent != null) it.put("telemetryRouteTicket", selectionTicket(s, consent)) }
            .also { result ->
                val claim = invitePresentation?.takeIf {
                    s.phase == LoginPhase.INVITING && it.generation == s.generation && it.key == s.thumbprint
                }
                result.put("inviteState", claim?.state.orEmpty())
                if (privateAccount && claim != null && claim.code.isNotEmpty()) {
                    val now = elapsed()
                    val deadline = runCatching { claim.untilElapsedMs(boot(), now) }.getOrDefault(0L)
                    if (now in 0L until deadline && journal.isCurrent(s) && invitePresentation === claim) {
                        result.put("pairCode", claim.code)
                        result.put("inviteThumbprint", claim.key)
                        result.put("inviteUntilElapsedMs", deadline)
                    }
                }
            }
            .put("assignedPolicy",assignedRuntime.status(s))
            .also { result ->
                val current=(pending>0 || privateAccount && unlink!=null) && journal.isCurrent(s) && observation===unlinkObservation
                result.put("cleanupPending",if(current)pending else 0)
                if(current && privateAccount && unlink!=null)result.put("unlinkResult",unlink.name)
                if(privateAccount && !stale && s.generation!=cancelledGeneration &&
                    policyRenewalRetryable(result.optString("reason")) &&
                    result.optJSONObject("assignedPolicy")?.opt("runtimeAuthorized")==false &&
                    assignedRuntime.subscriptionExpired(s) && journal.isCurrent(s)) {
                    result.put("subscriptionExpired",true)
                }
            }
    }.getOrElse {JSONObject().put("phase","BLOCKED").put("reason","LOGIN_STORE_UNAVAILABLE")
        .put("busy",pendingCommands.get()>0)}
    fun previewInvitation(id:String,raw:String):Boolean {
        require(id.matches(Regex("[0-9a-f]{32}")) && raw.length<=BootstrapTrust.MAX_LINK)
        return submitIfIdle(onAdmission={invitePreview=InvitePreview(id,raw,elapsed()+120_000)},admit={journal.snapshot().phase==LoginPhase.SIGNED_OUT}) {
            val profile=raw.startsWith(BootstrapTrust.SERVICE_PREFIX)
            var realm:BootstrapTrustStore.RealmChange?=null
            val d=if(profile) {
                require(!hasExplicitSetup())
                val manifest=BootstrapTrust.serviceManifest(raw)
                try { bootstrapTrust.previewService(manifest) }
                catch(_:IllegalArgumentException) {
                    // Both signed profiles, including the current pin and floor, are verified again.
                    val change=bootstrapTrust.previewRealmChange(manifest)
                    requireNoDeviceKey()
                    state().serialized {synchronized(commands){requireUnboundPhone()}}
                    realm=change
                    change.next
                }
            } else bootstrapTrust.preview(raw).descriptor
            val result=JSONObject().put("serviceId",d.serviceId).put("origin",d.apiOrigin)
                .put("issuer",d.issuer).put("revision",d.revision)
            if(profile)result.put("profile",true).put("panelOrigin",d.controlPanelOrigin)
            realm?.let {result.put("previousIssuer",it.previous.issuer).put("realmConfirmation",Identity.random())}
            synchronized(commands) {
                val entry=invitePreview
                if(entry?.id==id && workerEpoch==commandEpoch) {
                    entry.realm=realm
                    entry.result=result
                }
            }
        }
    }
    fun invitationPreview(id:String):JSONObject=synchronized(commands) {
        val preview=invitePreview
        if(preview?.id!=id || preview.until<elapsed())JSONObject().put("state","gone")
        else preview.result?.let {JSONObject(it.toString()).put("state","verified")}?:JSONObject().put("state",if(pendingCommands.get()>0)"pending" else "rejected")
    }
    /** Re-check on the controller worker at each opening. This authorizes only
     * navigation to the signed portal, never an API operation or a device claim. */
    internal fun requestPortal(ticket:String,generation:Long):Boolean {
        require(ticket.matches(Regex("[0-9a-f]{32}")))
        val deadline=elapsed()+15_000
        return submitIfIdle(onAdmission={portal=null},admit={
            val s=journal.snapshot()
            s.phase==LoginPhase.SIGNED_OUT && s.generation==generation && selectedEntry?.panel==true
        }) {
            require(!hasExplicitSetup())
            val origin=bootstrapTrust.selectedService().controlPanelOrigin
            AdminPanelBrowser.serviceTarget(origin)
            synchronized(commands) {
                if(workerEpoch==commandEpoch)portal=Portal(ticket,generation,deadline,origin)
            }
        }
    }
    internal fun consumePortal(ticket:String):String?=synchronized(commands) {
        val entry=portal?:return@synchronized null
        if(entry.ticket!=ticket || pendingCommands.get()!=0)return@synchronized null
        portal=null
        val s=journal.snapshot()
        entry.origin.takeIf {s.phase==LoginPhase.SIGNED_OUT && s.generation==entry.generation &&
            elapsed()<entry.until && pendingCommands.get()==0 && selectedEntry?.let { it.panel &&
                it.expires>System.currentTimeMillis()/1000 }==true}
    }
    private fun selectEntry(d:ServiceDescriptor,id:String) {
        selectedEntry=ServiceEntry(d,id)
        configured=true
    }
    private fun requireNoDeviceKey() {
        // Device enrollment has one writer. No new key can be created while its worker owns this command.
        check(workingAlias.isEmpty() && (testExchange!=null || !DeviceKey.hasDeviceKey()))
    }
    private fun requireUnboundPhone() {
        val stopped=testVpnStopped?.invoke() ?: state().read().let {
            it.opt("desiredOn")==false && (!it.has("engineActive") || it.opt("engineActive")==false) &&
                (!it.has("phase") || it.opt("phase")=="Off")
        }
        check(canChangeRealm(journal.snapshot(),hasExplicitSetup(),ManagedPolicyStore.get(context).managed(),
            workingAlias.isNotEmpty(),stopped))
    }
    internal fun confirmRealmChange(id:String,confirmation:String):Boolean {
        lateinit var reviewed:InvitePreview
        return submitIfIdle(admit={
            val entry=invitePreview
            if(entry==null || entry.id!=id || entry.realm==null || entry.until<=elapsed() ||
                entry.result?.opt("realmConfirmation")!=confirmation || journal.snapshot()!=LoginIntent())false
            else {reviewed=entry;true}
        },onAdmission={
            commandEpoch++;portal=null;invitePreview=null;unlinkObservation=null
        }) {
            requireNoDeviceKey()
            val manifest=BootstrapTrust.serviceManifest(reviewed.raw)
            val descriptor=bootstrapTrust.confirmRealmChange(manifest,checkNotNull(reviewed.realm)) {publish->
                state().serialized {synchronized(commands) {
                    requireUnboundPhone()
                    check(workerEpoch==commandEpoch && elapsed()<reviewed.until && pendingCommands.get()==1)
                    publish()
                }}
            }
            synchronized(commands) {
                check(workerEpoch==commandEpoch)
                selectEntry(descriptor,id)
            }
        }
    }
    fun startInvitation(id:String,manual:Boolean=true,saveProfile:Boolean=false) {
        val entry=synchronized(commands) {
            val preview=checkNotNull(invitePreview);require(preview.id==id && preview.until>=elapsed() && preview.result!=null)
            require(journal.snapshot().phase==LoginPhase.SIGNED_OUT && pendingCommands.get()==0)
            require(preview.realm==null)
            val profile=preview.raw.startsWith(BootstrapTrust.SERVICE_PREFIX)
            require(!saveProfile || profile)
            require(!profile || !manual)
            commandEpoch++;portal=null;unlinkObservation=null;invitePreview=null;preview
        }
        submit {
            if(entry.raw.startsWith(BootstrapTrust.SERVICE_PREFIX)) {
                val raw=BootstrapTrust.serviceManifest(entry.raw)
                state().serialized {synchronized(commands) {
                    check(workerEpoch==commandEpoch && elapsed()<=entry.until)
                    noVpn()
                    val s=journal.snapshot()
                    require(s.phase==LoginPhase.SIGNED_OUT && !s.maybeRegistered && !hasExplicitSetup())
                    require(!ManagedPolicyStore.get(context).managed())
                }}
                // Only the worker writes trust or setup. Never hold the intent
                // lock across a Keystore operation. Cancellation fences login.
                val descriptor=bootstrapTrust.selectService(raw)
                synchronized(commands) {
                    check(workerEpoch==commandEpoch)
                    selectEntry(descriptor,id)
                }
                if(!saveProfile)beginBrowser(journal.snapshot().generation,workerEpoch)
                return@submit
            }
            val verified=bootstrapTrust.accept(entry.raw);val standard=verified.bootstrap()
            // Only an explicit operator-installed debug loopback CA can supplement
            // a matching signed service. An incoming link never supplies TLS roots.
            val b=if(io.syn443.android.BuildConfig.DEBUG && URI(standard.apiOrigin).host=="127.0.0.1") {
                val existing=runCatching {bootstrap()}.getOrNull()
                if(existing!=null && existing.copy(tlsCaDer="")==standard)standard.copy(tlsCaDer=existing.tlsCaDer)else standard
            }else standard
            val alias=DeviceKey.newAlias()
            val reserved=state().serialized {synchronized(commands){
                check(workerEpoch==commandEpoch);noVpn();require(!ManagedPolicyStore.get(context).managed())
                val before=journal.snapshot();require(before.phase==LoginPhase.SIGNED_OUT)
                writeBootstrap(b);commit(before,LoginRecovery.reserve(before,before.generation,b,alias,if(manual)"invite" else "oidc"))
            }}
            if(!manual){prepareBrowser(reserved,b);return@submit}
            workingAlias=alias
            val key=checkNotNull(DeviceKey.createIfCurrent(alias){workerEpoch==commandEpoch && cancelledGeneration!=reserved.generation && journal.isCurrent(reserved)})
            val pending=InvitationPending(InvitationOperation.claim(verified.code,key.publicKey))
            val payload=LoginPayload(b,invitation=pending)
            val prepared=protect(reserved,payload){hash->LoginRecovery.invitationPrepared(reserved,reserved.generation,Identity.thumbprint(key.publicKey),hash)}
            resumeInvitation(prepared,payload)
        }
    }
    fun rotateBootstrap(raw:String) {require(raw.length<=16_384);submit {bootstrapTrust.rotate(raw)}}
    private fun writeBootstrap(b:Bootstrap) {
        val bytes=Canonical.encode(Canonical.parse(Canonical.json.encodeToString(b))).toByteArray(Charsets.UTF_8)
        val output=setup.startWrite()
        try {output.write(bytes);setup.finishWrite(output)}catch(e:Exception){setup.failWrite(output);throw e}
        require(Identity.bootstrapAuthority(bootstrap())==Identity.bootstrapAuthority(b));selectedEntry=null;configured=true
    }
    fun configure(raw:String) {
        require(io.syn443.android.BuildConfig.DEBUG && raw.toByteArray(Charsets.UTF_8).size<=16_384)
        submit {
            val b=Canonical.json.decodeFromJsonElement<Bootstrap>(Identity.objectJSON(raw));b.validate()
            val bytes=Canonical.encode(Canonical.parse(Canonical.json.encodeToString(b))).toByteArray(Charsets.UTF_8)
            state().serialized {synchronized(commands) {
                check(workerEpoch==commandEpoch);noVpn();require(journal.snapshot().phase==LoginPhase.SIGNED_OUT)
                val out=setup.startWrite()
                try {out.write(bytes);setup.finishWrite(out)} catch(e:Exception) {setup.failWrite(out);throw e}
                require(Identity.bootstrapAuthority(bootstrap())==Identity.bootstrapAuthority(b));selectedEntry=null;configured=true
                unlinkObservation=null
            }}
        }
    }
    // Only the first restore of the process can race an uninitialized
    // assignment cache. Signal before remote work, or at a terminal failure.
    private val initialAssignment = LocalTrialRestart.Startup { recover() }
    internal fun recoverOnStartup() = initialAssignment.begin()
    internal fun awaitTrialAssignment(
        entry: LocalTrialJournal.Entry, generation: Long, attached: () -> Boolean,
    ): Boolean {
        val epoch = commandEpoch
        val store = state()
        return LocalTrialRestart.awaitAssignment(entry, {
            attached() && commandEpoch == epoch && LifecycleAccess.unlocked(context) &&
                io.syn443.recovery.Recovery.current(store.checkpoint(), generation)
        }, ::boot, ::elapsed, initialAssignment::await)
    }

    fun recover() { submit {
        try {
            recoverLogin()
        } finally {
            initialAssignment.settled()
        }
    } }

    /** A validated startup record only defers a remote refresh. It grants
     * no policy authority. The ordinary assignment must still be verified
     * locally, and the trial worker independently reopens both journals. */
    private fun recoveringLocalTrial(s: LoginIntent): Boolean {
        if (namespace != "device-login-v1" || s.phase != LoginPhase.POLICY_CACHED || !s.maybeRegistered)
            return false
        return runCatching {
            val entry = LocalTrialJournal.open(context)?.read() ?: return@runCatching false
            val window = entry.binding.verifiedWindow
            entry.record == io.syn443.recovery.LocalTrialLifecycle.Record.CANDIDATE_CLAIMED &&
                s.policyHash == entry.binding.baselineEnvelopeHash && window.boot == boot() &&
                elapsed() in entry.lastElapsedMs until window.restoreDeadlineMs &&
                state().checkpoint().desiredOn
        }.getOrDefault(false)
    }

    private fun recoverLogin() {
        selectedEntry=null
        configured=runCatching {
            bootstrap()
            if(!hasExplicitSetup())runCatching {selectEntry(bootstrapTrust.selectedService(),"")}
            true
        }.getOrDefault(false)
        val s=journal.snapshot()
        if(namespace=="device-login-v1" && transferFile.exists() && hasExplicitSetup() &&
            context.applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE != 0 &&
            s.phase==LoginPhase.POLICY_CACHED && s.method=="oidc") {
            val existing=payload(s)
            if(s.reauthRevision>0)runCatching { completeRealmProfile(s,existing) }
            // Only a signed request for this exact registration can offer
            // an early sign-in. Invalid files have no effect on a working VPN.
            val pending=LoginRecovery.needsReauthentication(s,s.generation)
            val requested=runCatching {
                val policy=checkNotNull(journal.readAssignment(s)).journal
                policy.phase!="applying" && Identity.hash(checkNotNull(policy.desired).toByteArray(Charsets.UTF_8))==s.policyHash &&
                    handoff(pending,existing.bootstrap)!=null
            }.getOrDefault(false)
            if(requested && state().serialized {
                    synchronized(commands) {
                        current(s)
                        if(runCatching { noVpn() }.isFailure)false
                        else { reauthenticate(s);true }
                    }
                })return
        }
        if(s.generation>0 && s.phase==LoginPhase.RETIRING)synchronized(commands) {
            current(s)
            if(unlinkObservation==null)unlinkObservation=UnlinkObservation(s.generation,UnlinkResult.UNKNOWN)
        }
        when(s.phase) {
            LoginPhase.SIGNED_OUT->Unit
            LoginPhase.RETIRING->retire(s)
            LoginPhase.RESERVED->if(s.method=="invite"){val retired=commit(s,LoginRecovery.cancel(s,s.generation));retire(retired)}else prepareBrowser(s,bootstrap())
            else->resumeWorker(s, restoringTrial = recoveringLocalTrial(s))
        }
    }
    fun start(expectedGeneration:Long) {
        val epoch=synchronized(commands) {
            val s=journal.snapshot()
            require(s.phase==LoginPhase.SIGNED_OUT && s.generation==expectedGeneration && pendingCommands.get()==0)
            unlinkObservation=null
            ++commandEpoch
        }
        submit {beginBrowser(expectedGeneration,epoch)}
    }
    private fun beginBrowser(expectedGeneration:Long,epoch:Long) {
        val b=bootstrap();val alias=DeviceKey.newAlias()
        val s=state().serialized {synchronized(commands) {
            check(epoch==commandEpoch);noVpn();require(!ManagedPolicyStore.get(context).managed())
            val old=journal.snapshot();require(old.generation==expectedGeneration)
            commit(old,LoginRecovery.reserve(old,expectedGeneration,b,alias))
        }}
        prepareBrowser(s,b)
    }
    // Only the local, operator-provisioned pilot accepts a signed handoff.
    // The exported URI handler and the store build have no such entry point.
    private val transferFile get() = File(loginBase, "registered-realm.jws")
    private fun handoff(s:LoginIntent, old:Bootstrap):RegisteredRealm? {
        if (namespace != "device-login-v1" || !hasExplicitSetup() || !transferFile.exists() ||
            context.applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE == 0) return null
        require(transferFile.length() in 1L..8192L)
        val (anchor, now) = bootstrapTrust.registeredRealmTrust()
        val raw = transferFile.readText(Charsets.US_ASCII)
        if (RegisteredRealm.alreadyCommitted(raw,anchor,s,old)) return null
        return RegisteredRealm.verify(raw,anchor,old,s,now)
    }
    private fun browserProfile(s:LoginIntent, p:LoginPayload) =
        if (p.registration == null) p.bootstrap else handoff(s,p.bootstrap)?.target(p.bootstrap) ?: p.bootstrap

    private fun completeRealmProfile(committed:LoginIntent,persisted:LoginPayload) {
        if (namespace != "device-login-v1" || !hasExplicitSetup() || !transferFile.exists() ||
            context.applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE == 0) return
        val (anchor,_) = bootstrapTrust.registeredRealmTrust()
        if (transferFile.length() !in 1L..8192L || !RegisteredRealm.alreadyCommitted(
                transferFile.readText(Charsets.US_ASCII),anchor,committed,persisted.bootstrap)) return
        // The authenticated journal is authoritative even if projecting the
        // new public bootstrap for a future, unbound login is interrupted.
        val profile = Canonical.encode(Canonical.parse(Canonical.json.encodeToString(persisted.bootstrap)))
        synchronized(commands) {
            current(committed)
            val out = setup.startWrite()
            try { out.write(profile.toByteArray(Charsets.UTF_8));setup.finishWrite(out) }
            catch (e:Exception) { setup.failWrite(out);throw e }
            require(Identity.bootstrapAuthority(bootstrap()) == committed.authority)
            check(!transferFile.exists() || transferFile.delete())
        }
    }
    private fun acceptRealm(s:LoginIntent, old:Bootstrap, ticket:RegisteredRealm, user:UserCredential,
                            protocol:AuthProtocol, scope:IdentityScope) {
        fun now() = System.currentTimeMillis()/1000
        fun stillCurrent() {
            current(s)
            checkNotNull(handoff(s,old)).checkUser(old,s,user,now())
            ticket.checkUser(old,s,user,now())
        }
        noVpn()
        stillCurrent()
        val previous = checkNotNull(journal.readRealmAssignment(s))
        require(previous.journal.phase != "applying" && previous.identity ==
            AssignmentIdentity(s.authority,s.generation,s.deviceId,s.thumbprint))
        val declaration = protocol.existingEnrollmentDeclaration(user,scope)
        val key = DeviceKey.open(s.keyAlias).publicKey
        require(Identity.thumbprint(key) == s.thumbprint)
        stillCurrent()
        val session = protocol.enroll(IdentityOperation.enroll(key,declaration),user,scope)
        val provision = ticket.provision(old,s,user,session,now())
        val inventory = protocol.approvedInventory(session,scope,::stillCurrent)
        require(!CapabilityNegotiation.hasRestrictedAvailability(inventory.capabilities))
        val next = LoginPayload(ticket.target(old),session=session,registration=RegisteredLogin.from(provision),
            advertisedCapabilities=inventory.capabilities).requireBound(provision)
        val approval = CellularPolicyReadApproval.forCurrentSession(provision,next) {
            runCatching { stillCurrent() }.isSuccess
        }
        val response = protocol.policy(session,scope,acceptMeasurementScope=true,cellularApproval=approval)
        val bound = previous.copy(identity=AssignmentIdentity(provision.authority,s.generation,s.deviceId,s.thumbprint))
        val accepted = Assignments.receive(bound,provision,next,response,boot(),elapsed())
        val receipt = Assignments.receipt(accepted,provision,next,boot(),elapsed()) {
            require(it.restrictedNetBird == null)
        }
        require(accepted.journal.desired == response.envelope)
        val target = LoginRecovery.policyCached(provision,s.generation,receipt,s.protectedHash)
        val committed = state().serialized {
            synchronized(commands) {
                stillCurrent()
                noVpn()
                journal.commitRealm(s,target,next,accepted,response.subscriptionUntilMs).also {
                    cached = null
                    panelHint = null
                    panelPoll = null
                    clearOverlays()
                }
            }
        }
        val persisted = payload(committed)
        completeRealmProfile(committed,persisted)
        val selected = checkNotNull(journal.readAssignmentWithExpiry(committed))
        val result = assignedRuntime.prepare(committed,persisted,selected.state,response,selected.subscriptionUntilMs)
        state().serialized { synchronized(commands) {
            current(committed)
            noVpn()
            assignedRuntime.publish(result)
        }}
        policyChanged()
        prepareOverlays(committed,persisted,accepted,protocol,scope)
    }
    fun startReauthentication(generation:Long,revision:Long):Boolean {
        lateinit var expected:LoginIntent
        // The ordinary browser cannot reach Keycloak through the blocked
        // data tunnel. Only a confirmed explicit VPN Stop can open sign-in.
        noVpn()
        return submitIfIdle(admit={
            val s=journal.snapshot()
            val canRenewFirst = !s.maybeRegistered && s.method=="oidc" && browserCurrent(s)==false
            if(s.generation!=generation || s.revision!=revision ||
                !(LoginRecovery.canReauthenticate(s,boot(),elapsed()) || canRenewFirst))false
            else {expected=s;true}
        },onAdmission={
            commandEpoch++;browser=null;chatTicket=null;activationDelivery=null;panelHint=null;panelPoll=null
            deviceSourcePollAfter=0;deviceSourceAuthority=null;telemetryAuthority=null;selectionGrant=null;nextTelemetryElapsed=0;nextRuntimeElapsed=0
        }) {
            noVpn()
            val old=payload(expected)
            val currentBoot=boot();val now=elapsed()
            val registered=LoginRecovery.canReauthenticate(expected,currentBoot,now)
            val next=if (registered) LoginRecovery.beginReauthentication(expected,generation,currentBoot,now)
                else LoginRecovery.renewFirstBrowser(expected,generation)
            val pending=Identity.newPending(generation,expected.thumbprint,boot(),elapsed())
            val protected=LoginPayload(old.bootstrap,pending=pending,registration=RegisteredLogin.from(next))
            val loginProfile=browserProfile(next,protected)
            fun beginBrowser(stage: (LoginIntent) -> Unit) =
                protect(expected,protected,beforeStoppedCommit=stage) {hash->next.copy(protectedHash=hash)}
            val ready=try {
                beginBrowser { target ->
                    val continuation = runCatching {
                        val previous = assignedRuntime.read(expected)
                        OfflineReauthContinuation.arm(expected, previous.state, checkNotNull(previous.permit), target,
                            pending, boot(), elapsed())
                    }.getOrNull()
                    if (continuation != null) stageOfflineReauth(expected, target, continuation)
                }
            } catch (_: OfflineReauthStagingUnavailable) {
                // Fresh ciphertext cannot match a sidecar from a partially completed write.
                beginBrowser { }
            }
            synchronized(commands) {
                current(ready)
                assignedRuntime.clear()
                if (ready.reauthRevision != expected.reauthRevision) clearRouteFailureHistory()
                browser=generation to Identity.authorization(loginProfile,pending,registered)
            }
            policyChanged()
        }
    }

    private fun prepareBrowser(s:LoginIntent,b:Bootstrap) {
        current(s);workingAlias=s.keyAlias;require(Identity.bootstrapAuthority(b)==s.authority)
        val key=runCatching {DeviceKey.open(s.keyAlias)}.getOrElse {
            checkNotNull(DeviceKey.createIfCurrent(s.keyAlias) {workerEpoch==commandEpoch && cancelledGeneration!=s.generation && journal.isCurrent(s)})
        }
        val thumb=Identity.thumbprint(key.publicKey)
        val pending=Identity.newPending(s.generation,thumb,boot(),elapsed())
        val payload=LoginPayload(b,pending=pending)
        val next=protect(s,payload) {hash->LoginRecovery.prepared(s,s.generation,thumb,hash)}
        synchronized(commands) {current(next);browser=next.generation to Identity.authorization(b,pending)}
    }
    private fun protect(s:LoginIntent,payload:LoginPayload,beforeStoppedCommit:((LoginIntent)->Unit)?=null,
        next:(String)->LoginIntent):LoginIntent {
        val xmux=io.syn443.policy.Policy.ROUTE_XHTTP_XMUX
        val bodyProof=io.syn443.policy.Policy.ROUTE_HTTPS_BODY
        val detector=CapabilityNegotiation.CELLULAR_DETECTION
        val capabilities=payload.advertisedCapabilities
        val extended=CapabilityNegotiation.hasRestrictedAvailability(capabilities)
        val durable=if(extended)IdentityOperation.supportedCapabilities else capabilities
        val projected=payload.copy(advertisedCapabilities=durable?.filterNot {it==xmux || it==detector || it==bodyProof}?.sorted())
        return journal.prepare(s,projected.encode()).use {prepared->
            fun commitPrepared() = synchronized(commands) {
                current(s)
                val target=next(prepared.hash);payload.requireBound(target)
                beforeStoppedCommit?.invoke(target)
                journal.commit(s,target,prepared).also {
                    val xmuxConfirmed=xmux in capabilities.orEmpty() && journal.retainAdaptiveXMux(it)
                    val detectorConfirmed=detector in capabilities.orEmpty() && journal.retainCellularDetection(it)
                    val bodyConfirmed=bodyProof in capabilities.orEmpty() && journal.retainHTTPSBody(it)
                    // A session rotation needs a new authenticated observation.
                    val restricted=extended && it.sessionGeneration==s.sessionGeneration &&
                        xmuxConfirmed && detectorConfirmed && bodyConfirmed && journal.retainRestrictedNetBird(it)
                    cached=it to projected.withCapabilityApprovals(xmuxConfirmed,detectorConfirmed,bodyConfirmed,restricted)
                }
            }
            if(beforeStoppedCommit==null)commitPrepared() else state().serialized {
                noVpn();commitPrepared()
            }
        }
    }
    private fun committedPayload(s:LoginIntent):LoginPayload =
        checkNotNull(cached?.takeIf {it.first==s}).second

    private fun LoginPayload.withCapabilityApprovals(xmux:Boolean,detector:Boolean,bodyProof:Boolean,
                                                     restricted:Boolean):LoginPayload {
        val available=advertisedCapabilities ?: return this
        val confirmed=buildList {
            addAll(available)
            val xmuxName=io.syn443.policy.Policy.ROUTE_XHTTP_XMUX
            if(xmux && xmuxName !in available)add(xmuxName)
            val bodyName=io.syn443.policy.Policy.ROUTE_HTTPS_BODY
            if(bodyProof && bodyName !in available)add(bodyName)
            if(detector)add(CapabilityNegotiation.CELLULAR_DETECTION)
        }
        if (restricted && detector && xmux && bodyProof &&
            confirmed.sorted()==(IdentityOperation.supportedCapabilities+CapabilityNegotiation.CELLULAR_DETECTION).sorted())
            return copy(advertisedCapabilities=CapabilityNegotiation.restrictedInventory)
        return if(confirmed==available)this
            else copy(advertisedCapabilities=CapabilityNegotiation.canonical(confirmed))
    }

    private fun payload(s:LoginIntent):LoginPayload {
        val stored=LoginPayload.decode(journal.readProtected(s),s)
        require(Identity.thumbprint(DeviceKey.open(s.keyAlias).publicKey)==s.thumbprint)
        val restored=if(stored.advertisedCapabilities==null)stored else stored.withCapabilityApprovals(
            journal.hasAdaptiveXMux(s),journal.hasCellularDetection(s),journal.hasHTTPSBody(s),
            journal.hasRestrictedNetBird(s)).requireBound(s)
        synchronized(commands) {current(s);cached=s to restored}
        return restored
    }

    private fun cellularPolicyRead(s:LoginIntent,payload:LoginPayload):CellularPolicyReadApproval? =
        if (CapabilityNegotiation.hasRestrictedAvailability(payload.advertisedCapabilities))
            checkNotNull(CellularPolicyReadApproval.forRestrictedSession(s,payload) {
                synchronized(commands) {
                    runCatching { current(s); journal.hasRestrictedNetBird(s) }.getOrDefault(false)
                }
            })
        else CellularPolicyReadApproval.forCurrentSession(s,payload) { cellularPolicyReadApproved(s) }

    private fun cellularPolicyReadApproved(s: LoginIntent): Boolean = synchronized(commands) {
        runCatching {
            current(s)
            journal.hasCellularDetection(s)
        }.getOrDefault(false)
    }
    /** Exact URL is returned only to this app's UI, not placed in the public status/log feed. */
    fun browserUrl(expectedGeneration:Long):String=synchronized(commands) {
        val s=journal.snapshot();require(s.generation==expectedGeneration && s.phase==LoginPhase.BROWSER)
        require(browserCurrent(s)==true)
        requireNotNull(browser).second
    }
    /** Navigation metadata only; the browser obtains its own control-audience
     * session and fresh MFA. No device/user credential enters the URL. */
    private fun panelOrigin(s:LoginIntent):String? {
        val active=cached?:return null
        if(s.phase !in setOf(LoginPhase.PROVISIONING,LoginPhase.POLICY_CACHED,LoginPhase.REFRESHING) ||
            active.first.generation!=s.generation || active.first.ownerTag!=s.ownerTag || active.first.deviceId!=s.deviceId)return null
        return active.second.bootstrap.controlPanelOrigin.takeIf {it.isNotEmpty()}?.also {Identity.controlOrigin(it)}
    }
    fun adminPanelUrl(expectedGeneration:Long):String?=synchronized(commands) {
        val s=journal.snapshot()
        if(s.generation!=expectedGeneration)return@synchronized null
        val hint=panelHint?:return@synchronized null
        if(hint.intent.generation!=s.generation || hint.intent.sessionGeneration!=s.sessionGeneration ||
            hint.intent.ownerTag!=s.ownerTag || hint.intent.deviceId!=s.deviceId || elapsed()>=hint.untilElapsed)return@synchronized null
        val origin=panelOrigin(s) ?: return@synchronized null
        if(s.deviceId.isEmpty())return@synchronized null
        // Origin and device come from the same current authenticated intent,
        // never from a later UI/status read or a deep-link-supplied target.
        runCatching {AdminPanelBrowser.target(origin,s.deviceId)}.getOrNull()
    }
    fun pollAdminPanel(expectedGeneration:Long):Boolean {
        lateinit var expected:LoginIntent
        return submitIfIdle(quiet=true,admit={
            val s=journal.snapshot()
            if(s.generation!=expectedGeneration || s.phase !in setOf(LoginPhase.PROVISIONING,LoginPhase.POLICY_CACHED) ||
                panelOrigin(s)==null ||
                panelPoll?.let {it.first==s.generation && elapsed()<it.second}==true)false
            else {expected=s;true}
        },onAdmission={panelPoll=expected.generation to (elapsed()+60_000)}) {
            current(expected)
            val p=payload(expected)
            withProtocol(expected,p.bootstrap) {protocol,scope->
                val until=try {protocol.controlPanelUntilElapsed(checkNotNull(p.session),scope)}catch(error:AuthException) {
                    if(error.reason !in setOf(AuthFailure.ACCESS_DENIED,AuthFailure.REAUTHENTICATE))throw error
                    0L
                }
                synchronized(commands) {current(expected);panelHint=PanelHint(expected,until)}
            }
        }
    }
    fun callback(raw:String) {
        require(raw.length<=8192)
        val expected=journal.snapshot();require(expected.phase==LoginPhase.BROWSER)
        submit {
            val payload=payload(expected);val pending=checkNotNull(payload.pending)
            val migration=if(payload.registration==null)null else handoff(expected,payload.bootstrap)
            val loginProfile=migration?.target(payload.bootstrap) ?: payload.bootstrap
            val callback=Identity.callback(raw,loginProfile,pending,expected.generation,boot(),elapsed())
            val consumed=synchronized(commands) {
                commit(expected,LoginRecovery.consumeCallback(expected,expected.generation)).also {
                    browser=null
                    runCatching { journal.clearOfflineReauth(it) }
                }
            }
            if(callback.error!=null) {reauthenticate(consumed);return@submit}
            withProtocol(consumed,loginProfile) {protocol,scope->
                val issuer=protocol.discover(scope)
                val user=protocol.exchangeCode(checkNotNull(callback.code),pending,issuer,scope)
                if(migration!=null) {
                    try {
                        acceptRealm(consumed,payload.bootstrap,migration,user,protocol,scope)
                    } catch (e:Exception) {
                        if(journal.isCurrent(consumed))reauthenticate(consumed)
                        throw e
                    }
                    return@withProtocol
                }
                if(payload.registration!=null && LoginRecovery.ownerTag(payload.bootstrap,user.subject)!=consumed.ownerTag) {
                    reauthenticate(consumed)
                    throw AuthException(AuthFailure.ACCESS_DENIED)
                }
                val signedIn=LoginPayload(payload.bootstrap,user=user,registration=payload.registration)
                val auth=protect(consumed,signedIn) {hash->
                    LoginRecovery.authenticated(consumed,consumed.generation,payload.bootstrap,user,hash)
                }
                provision(auth,signedIn,protocol,scope)
            }
        }
    }
    private fun tls(b:Bootstrap,uri:URI):SSLSocketFactory {
        if(b.tlsCaDer.isEmpty() || uri.host!="127.0.0.1")return SSLSocketFactory.getDefault() as SSLSocketFactory
        require(uri.rawAuthority==URI(b.apiOrigin).rawAuthority)
        val cert=CertificateFactory.getInstance("X.509").generateCertificate(Base64.getDecoder().decode(b.tlsCaDer).inputStream())
        val store=KeyStore.getInstance(KeyStore.getDefaultType()).apply {load(null);setCertificateEntry("operator",cert)}
        val managers=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {init(store)}
        return SSLContext.getInstance("TLS").apply {init(null,managers.trustManagers,null)}.socketFactory
    }
    private fun <T> withProtocol(s:LoginIntent,b:Bootstrap,physical:HttpRoute?=null,passiveOnly:Boolean=false,
                                 foregroundSupport:ForegroundSupportKind?=null,block:(AuthProtocol,IdentityScope)->T):T {
        val scope=IdentityScope()
        synchronized(commands) {current(s);check(activeScope==null);activeScope=scope}
        try {
            return block(AuthProtocol(b,DeviceKey.open(s.keyAlias),
                exchange(s.generation,b,false,physical,passiveOnly,foregroundSupport),::boot,::elapsed),scope)
        } finally {scope.cancel();synchronized(commands) {if(activeScope===scope)activeScope=null}}
    }
    /** Borrow the running managed session for one foreground action. The queue is
     * only an admission gate. Neither recovery nor credential renewal belongs here.
     * finished runs after releasing the scope for a started block, even on failed capture.
     * Rejected or discarded commands never enter the block. */
    internal fun withLocalTrialLogin(
        attached: () -> Boolean,
        finished: () -> Unit = {},
        work: (LocalTrialLogin) -> Unit,
    ): Boolean {
        val owner = cached ?: return false
        val login = owner.first
        if (login.phase != LoginPhase.POLICY_CACHED || !activeAdminContext(login) || !attached()) return false
        return submitIfIdle(quiet = true, admit = { cached === owner && activeScope == null }) {
            val epoch = workerEpoch
            fun present() = commandEpoch == epoch && cancelledGeneration != login.generation &&
                cached === owner && pendingCommands.get() == 1
            val scope = IdentityScope()
            try {
                synchronized(commands) {
                    if (!present() || activeScope != null) return@submitIfIdle
                    activeScope = scope
                }
                val trial = LocalTrialLogin.capture(login, owner.second, journal, assignedRuntime,
                    bootstrapTrust, scope, ::boot, ::elapsed, adminContextBinding(login), { present() && attached() }) {
                    exchange(login.generation, owner.second.bootstrap, false, trial = it)
                } ?: return@submitIfIdle
                work(trial)
            } finally {
                try {
                    scope.cancel()
                } finally {
                    synchronized(commands) { if (activeScope === scope) activeScope = null }
                    finished()
                }
            }
        }
    }
    private fun exchange(generation:Long,b:Bootstrap,retiring:Boolean,fixedPhysical:HttpRoute?=null,passiveOnly:Boolean=false,
                         foregroundSupport:ForegroundSupportKind?=null,trial:LocalTrialLogin?=null)=IdentityExchange {method,url,headers,body,child,maxBody->
        val uri=Identity.https(url)
        val supportPath = when {
            uri.path == SupportStatusDelivery.OFFER_PATH || uri.path == SupportStatusDelivery.RESULT_PATH ->
                ForegroundSupportKind.STATUS
            SupportReconnectDelivery.path(uri.path) -> ForegroundSupportKind.RECONNECT
            SupportArchiveDelivery.path(uri.path) -> ForegroundSupportKind.ARCHIVE
            else -> null
        }
        require(supportPath == foregroundSupport)
        require(uri.path.startsWith("/v1/device/local-trial/") == (trial != null))
        fun admitted() {
            if (trial != null) {
                if (!trial.current() || !trial.scope.ownsRequest(child)) throw AuthException(AuthFailure.CANCELLED)
                return
            }
            val current=journal.snapshot()
            require(workerEpoch==commandEpoch && current.generation==generation && (current.phase==LoginPhase.RETIRING)==retiring && cancelledGeneration!=generation)
            if(foregroundSupport!=null)require(supportStatusRegistered(current) && method=="POST" && fixedPhysical!=null)
            else if(passiveOnly)require(current.phase==LoginPhase.POLICY_CACHED)
            else if(current.phase !in setOf(LoginPhase.POLICY_CACHED,LoginPhase.REFRESHING))noVpn()
        }
        // Established account requests use a physical Network even while its TUN is running.
        admitted()
        if(testExchange!=null) {
            // The injected transport takes ownership of a refresh as soon as
            // request() is called. Its own exceptions can represent a lost reply.
            if(method=="POST" && uri.path=="/v1/device/session/refresh") {
                testBeforeRefreshWrite?.invoke()
                child.admitRequestWrite()
            }
            return@IdentityExchange testExchange.request(method,url,headers,body,child,maxBody)
        }
        val physical=fixedPhysical?:PhysicalIdentityRoute.capture(context)
        val route=object:HttpRoute {
            override fun resolve(host:String)=physical.resolve(host)
            override fun bind(socket:java.net.Socket)=physical.bind(socket)
            override fun check() {admitted();physical.check()}
        }
        val counterUpload=uri.path==DiagnosticCounterDelivery.PATH
        val requestLimit=when (supportPath) {
            ForegroundSupportKind.STATUS -> SupportStatusDelivery.MAX_DOCUMENT_BYTES
            ForegroundSupportKind.RECONNECT -> SupportReconnectDelivery.MAX_DOCUMENT_BYTES
            ForegroundSupportKind.ARCHIVE, null -> physicalRequestLimit(method,uri.path)
        }
        val timeout: Long = when {
            counterUpload -> 4_500
            supportPath == ForegroundSupportKind.ARCHIVE -> 10_000
            else -> 20_000
        }
        http.exchange(method,url,headers,body,child,timeoutMs=timeout,
            maxBody=maxBody,factory=tls(b,uri),route=route,maxRequestBody=requestLimit)
    }
    private fun resumeInvitation(initial:LoginIntent,original:LoginPayload) {
        var state=initial;var pending=checkNotNull(original.invitation)
        lastAssignmentFetch=elapsed()
        val scope=IdentityScope();var registered:Pair<LoginIntent,LoginPayload>?=null
        synchronized(commands){current(state);check(activeScope==null);activeScope=scope}
        try {
            val protocol=InvitationProtocol(original.bootstrap,DeviceKey.open(state.keyAlias),exchange(state.generation,original.bootstrap,false),::boot,::elapsed)
            fun save(next:InvitationPending) {
                val before=state;val value=LoginPayload(original.bootstrap,invitation=next)
                state=protect(before,value){hash->LoginRecovery.invitationProgress(before,before.generation,next.reply?.state?.ownerTag?:"",next.completion!=null,hash)}
                pending=next
            }
            var time=pending.time
            if(time==null || runCatching {time.window(boot(),elapsed())}.isFailure) {
                time=protocol.time(scope,time);save(pending.copy(time=time))
            }
            val now=checkNotNull(time)
            if(pending.reply==null) {
                val claimed=protocol.claim(pending.claim,now,scope);save(pending.copy(reply=claimed,time=claimed.time))
            } else if(pending.completion==null) {
                val previous=checkNotNull(pending.reply)
                val observed=protocol.status(InvitationOperation.mutation("status",previous.state.id),previous,now,scope)
                save(pending.copy(reply=observed,time=observed.time))
            }
            val reply=checkNotNull(pending.reply)
            synchronized(commands) {
                current(state)
                invitePresentation = InvitePresentation(state.generation, state.thumbprint, reply)
            }
            if(reply.state.error in setOf("authorization_changed","reauthentication_required"))throw AuthException(AuthFailure.REAUTHENTICATE)
            if(reply.state.error=="unsupported_capabilities")throw AuthException(AuthFailure.ACCESS_DENIED)
            if(reply.state.state in setOf("expired","revoked"))throw AuthException(AuthFailure.ACCESS_DENIED)
            if(reply.state.state !in setOf("ready","completed"))throw AuthException(AuthFailure.PENDING)
            if(pending.completion==null)save(pending.copy(completion=InvitationOperation.mutation("complete",reply.state.id)))
            val completed=protocol.complete(checkNotNull(pending.completion),reply,checkNotNull(pending.time),scope)
            val declared=Identity.objectJSON(pending.claim.body).getValue("capabilities").jsonArray.map {it.jsonPrimitive.content}
            val session=LoginPayload(original.bootstrap,session=completed.session,advertisedCapabilities=CapabilityNegotiation.canonical(declared));val before=state
            val next=protect(before,session){hash->LoginRecovery.invited(before,before.generation,completed,hash)}
            synchronized(commands){current(next);invitePresentation=null}
            registered=next to committedPayload(next)
        } finally {scope.cancel();synchronized(commands){if(activeScope===scope)activeScope=null}}
        registered.let {(next,payload)->withProtocol(next,payload.bootstrap){protocol,child->fetchAssignment(next,payload,protocol,child)}}
    }
    private fun provision(initial:LoginIntent,p:LoginPayload,protocol:AuthProtocol,scope:IdentityScope) {
        var s=initial;val user=checkNotNull(p.user)
        repeat(2) {
            if(s.reauthRevision==0L && (s.phase==LoginPhase.CLEANUP || s.tombstones.any {it.ownerTag==s.ownerTag})) {
                val next=LoginRecovery.beginCleanup(s,s.generation,boot(),elapsed())
                if(next!=s)s=commit(s,next)
                val op=checkNotNull(s.operation);protocol.cleanup(op,user,scope)
                synchronized(commands) {
                    s=commit(s,LoginRecovery.cleanupAcknowledged(s,s.generation,op.body))
                    if(s.tombstones.none { it.ownerTag==s.ownerTag })
                        unlinkObservation=UnlinkObservation(s.generation,UnlinkResult.CLEANUP_ACKNOWLEDGED)
                }
            }
        }
        val public=DeviceKey.open(s.keyAlias).publicKey
        val legacy=IdentityOperation.legacyEnrollmentCapabilities
        val declaration=if(s.phase!=LoginPhase.ENROLLING && p.registration!=null)
            protocol.existingEnrollmentDeclaration(user,scope) else legacy
        val next=LoginRecovery.beginEnrollment(s,s.generation,public,boot(),elapsed(),declaration)
        if(next!=s)s=commit(s,next)
        var operation=checkNotNull(s.operation)
        var reply=protocol.enroll(operation,user,scope)
        val acknowledged=operation.enrollmentCapabilities()
        if(acknowledged.size<legacy.size && legacy.containsAll(acknowledged)) {
            // This call returned its ACK. A new persisted operation can safely
            // declare the compatible set without rewriting an unknown old request.
            s=commit(s,LoginRecovery.renewEnrollmentAfterAck(s,s.generation,operation.body,reply,public,boot(),elapsed()))
            operation=checkNotNull(s.operation)
            reply=protocol.enroll(operation,user,scope)
        }
        if(p.registration!=null && reply.session.deviceId!=s.deviceId) {
            reauthenticate(s)
            throw AuthException(AuthFailure.ACCESS_DENIED)
        }
        // An exact same-key enrollment replay can include the existing detector approval.
        // Only the new device session can confirm it for a policy read.
        val sessionPayload=LoginPayload(p.bootstrap,session=reply,registration=p.registration,
            advertisedCapabilities=CapabilityNegotiation.canonical(operation.enrollmentCapabilities()-CapabilityNegotiation.CELLULAR_DETECTION))
        val registered=protect(s,sessionPayload) {hash->LoginRecovery.enrolled(s,s.generation,reply,hash)}
        val (ready,payload)=observeDeviceCapabilities(registered,committedPayload(registered),protocol,scope)
        fetchAssignment(ready,payload,protocol,scope)
    }
    private fun fetchAssignment(s:LoginIntent,initial:LoginPayload,protocol:AuthProtocol,scope:IdentityScope) {
        synchronized(commands) {
            current(s)
            lastAssignmentFetch=elapsed()
            // A regular or explicit read also spends the hint. An unchanged
            // assignment must not make repeated conflicts poll policy faster.
            overlayConflicts.values.forEach{it.pending=false}
        }
        var p = initial
        val approval = cellularPolicyRead(s, p)
        val recovery = if (approval != null) null else CellularPolicyReadRecovery.forCurrentSession(s, p,
            stillCurrent = { synchronized(commands) { runCatching { current(s) }.isSuccess } },
            retain = { approved -> synchronized(commands) {
                current(s)
                if (!journal.hasAdaptiveXMux(s) ||
                    (io.syn443.policy.Policy.ROUTE_HTTPS_BODY in approved && !journal.hasHTTPSBody(s) &&
                        !journal.retainHTTPSBody(s)) || !journal.retainCellularDetection(s) || !journal.hasCellularDetection(s)) false
                else {
                    p = p.copy(advertisedCapabilities = approved).requireBound(s)
                    cached = s to p
                    true
                }
            } },
            stillApproved = { cellularPolicyReadApproved(s) })
        val response=protocol.policy(checkNotNull(p.session),scope,acceptMeasurementScope=true,
            cellularApproval=approval,cellularRecovery=recovery)
        var previous=journal.readAssignment(s)?:AssignmentState()
        if(s.phase==LoginPhase.PROVISIONING && s.reauthRevision>0 && previous.journal.phase=="applying")
            previous=Assignments.abort(previous,s,p,"interrupted_activation")
        val next=Assignments.receive(previous,s,p,response,boot(),elapsed())
        val receipt=Assignments.receipt(next,s,p,boot(),elapsed()) { desired ->
            // Reject before changing the durable head or claiming another namespace.
            if (desired.restrictedNetBird!=null) requireRegisteredOverlay(desired,p,s)
        }
        val target=if(s.phase==LoginPhase.POLICY_CACHED && s.policyHash==receipt)s
            else LoginRecovery.policyCached(s,s.generation,receipt,s.protectedHash)
        val accepted=persistAssignment(s,p,next,target,delivery=response)
        synchronized(commands) {
            current(accepted)
            deviceSourceAuthority=if(response.deviceSourceFetch)DeviceSourceAuthority(accepted.generation,accepted.sessionGeneration,
                response.deviceSourceValidators) else null
            telemetryAuthority=if(response.technicalTelemetry) {
                val session=checkNotNull(p.session)
                val policy = if (response.runtimeSelection && response.envelope == next.journal.desired) receipt else ""
                TelemetryAuthority(accepted.generation, accepted.sessionGeneration, telemetryKey(session), policy)
            } else null
            reconcileSelection(accepted)
        }
        reconcileTelemetrySchedule(response.technicalTelemetry)
        prepareOverlays(accepted,p,next,protocol,scope)
    }
    private fun persistAssignment(s:LoginIntent,p:LoginPayload,next:AssignmentState,target:LoginIntent=s,
        delivery:PolicyReply?=null,canCommit:()->Boolean={true}):LoginIntent {
        val confirmed = delivery?.takeIf { it.envelope == next.journal.desired }?.subscriptionUntilMs
        var accepted=target
        journal.prepareAssignment(s,next,target,confirmed,carrySubscriptionExpiry=delivery==null).use { prepared ->
            val runtime=assignedRuntime.prepare(target,p,next,delivery,prepared.subscriptionUntilMs)
            state().serialized {synchronized(commands) {
                current(s);if(!canCommit())throw LoginStorageException(LoginStorageFailure.STALE)
                journal.commitAssignment(s,prepared)
                accepted=if(target==s)s else commit(s,target)
                cached=accepted to p;assignedRuntime.publish(runtime)
            }}
        }
        policyChanged()
        return accepted
    }
    private fun clearOverlays() {
        synchronized(commands) { inventoryOffer=null;inventoryObservation=null;overlayConflicts.clear();overlayAcks.clear() }
        lastOverlayFetch=0L;overlayRetry=ProvisioningRetry()
        overlayAuthority=null
        overlayOwnership.set(null)
        val previous=overlayMaterials;overlayMaterials=emptyMap()
        previous.values.forEach{it.close()}
    }
    private fun overlayAdmitted(binding:OverlayCredentialBinding,hash:String,generation:Long):Boolean {
        val authority=overlayAuthority ?: return false
        return authority.epoch==commandEpoch && authority.generation==generation &&
            cancelledGeneration!=generation && authority.bindings[hash]==binding
    }
    private fun overlayWindow(hash:String,generation:Long):TimeWindow {
        val authority=checkNotNull(overlayAuthority)
        check(authority.epoch==commandEpoch && authority.generation==generation && hash in authority.bindings)
        // A process cannot survive reboot. The worker admitted this anchor using
        // actual BOOT_COUNT; native/Binder reads need only its immutable boot.
        return authority.time.window(authority.time.boot,elapsed())
    }
    private fun overlaySdkStorage()=ManagedOverlayStorage(context,if(namespace=="device-login-v1")"" else namespace)
    private fun overlayVault(binding:OverlayCredentialBinding,hash:String,generation:Long)=OverlayVault(context,
        ManagedOverlay.namespace(binding.address),{record->overlayAdmitted(binding,hash,generation) &&
            runCatching{OverlayEnrollments.requireIdentity(record,binding,generation)}.isSuccess},
        {overlayWindow(hash,generation).upperMs},if(namespace=="device-login-v1")"managed-overlay-v1" else namespace)
    private fun trackOverlayAck(s:LoginIntent,namespace:String,record:OverlayEnrollment?,restored:Boolean=false) {
        synchronized(commands) {
            val previous=overlayAcks[namespace]
            if(previous==null && record?.phase!=OverlayPhase.ERASED)return
            current(s)
            if(record?.phase!=OverlayPhase.ERASED || record.loginGeneration!=s.generation)overlayAcks.remove(namespace)
            else if(previous?.operation!=record.operation || previous.generation!=s.generation)
                // ERASED survives process death, but the last HTTP status does not.
                // Wait the full throttle interval on recovery, even when a fresh
                // policy arrives immediately. A newly observed erasure can send now.
                overlayAcks[namespace]=OverlayAck(record.operation,s.generation,elapsed(),throttled=restored)
        }
    }
    private fun overlayProvisioner(s:LoginIntent,p:LoginPayload,binding:OverlayCredentialBinding,hash:String,
        protocol:AuthProtocol?=null,scope:IdentityScope?=null,network:Boolean=true,ackOnly:OverlayAck?=null):ManagedOverlayProvisioner {
        fun delivery(operation:OverlayOperation,consume:Boolean):OverlayDeliveryReply {
            if(!network)throw AuthException(AuthFailure.TRANSPORT)
            current(s)
            if(ackOnly!=null)require(consume)
            val ack=if(!consume) {lastOverlayFetch=elapsed();null} else synchronized(commands) {
                val pending=overlayAcks[operation.namespace]?.takeIf{it.operation==operation && it.generation==s.generation}
                if(ackOnly!=null)require(pending===ackOnly)
                if(pending!=null) {
                    val now=elapsed()
                    // A policy read may still proceed while a 429 forbids the
                    // same acknowledgement, even under a newer grant.
                    if(ackOnly==null && pending.throttled &&
                        pending.retry.admit(s.generation,now,pending.lastAttempt,true)==null)
                        throw AuthException(AuthFailure.THROTTLED)
                    pending.lastAttempt=now
                }
                pending
            }
            fun request(api:AuthProtocol,child:IdentityScope)=try {
                api.overlay(operation,consume,binding,checkNotNull(p.session),child)
            } catch(e:AuthException) {
                if(ack!=null)synchronized(commands) {
                    ack.throttled=e.reason==AuthFailure.THROTTLED
                    if(ack.throttled)ack.lastAttempt=elapsed()
                }
                if(!consume && e.reason==AuthFailure.CONFLICT)synchronized(commands) {
                    current(s)
                    val prior=overlayConflicts[operation.namespace]
                    if(overlayAdmitted(binding,hash,s.generation) &&
                        (prior==null || prior.operation!=operation || prior.generation!=s.generation))
                        overlayConflicts[operation.namespace]=OverlayConflict(operation,s.generation)
                }
                throw e
            }
            val delivered=if(protocol!=null)request(protocol,checkNotNull(scope))
                else withProtocol(s,p.bootstrap){api,child->request(api,child)}
            // The standalone retry only settles the vault. It cannot refresh
            // the session or re-anchor the policy's offline permit.
            if(ackOnly==null)adoptOverlayTime(s,p,binding,hash,delivered.time)
            return delivered
        }
        return ManagedOverlayProvisioner(overlayVault(binding,hash,s.generation),overlaySdkStorage(),binding,s.generation,p.bootstrap.roots,
            {overlayAdmitted(binding,hash,s.generation)},{overlayWindow(hash,s.generation)},
            {checkNotNull(delivery(it,false).envelope)},{delivery(it,true);Unit})
    }
    private fun consumeOverlay(provisioner:ManagedOverlayProvisioner) {
        runCatching{provisioner.acknowledge()}.onSuccess {record->
            synchronized(commands) {
                val pending=overlayAcks[record.operation.namespace]
                if(pending?.operation==record.operation && pending.generation==record.loginGeneration)
                    overlayAcks.remove(record.operation.namespace)
            }
        }.exceptionOrNull()?.let {e->
            if(e is AuthException && e.reason in setOf(AuthFailure.ACCESS_DENIED,AuthFailure.REAUTHENTICATE))throw e
            if(e is LoginStorageException && e.reason==LoginStorageFailure.STALE)throw e
        }
    }
    /** The addressed API reply already passed proof/signature checks. Persist
     * its trusted Date before the vault verifies a newly issued not-before time;
     * otherwise an older policy anchor can reject a valid fresh credential.
     * Neither signed lease nor identity/activation generation changes here. */
    private fun adoptOverlayTime(s:LoginIntent,p:LoginPayload,binding:OverlayCredentialBinding,hash:String,time:TrustedTime) {
        current(s);require(overlayAdmitted(binding,hash,s.generation))
        val before=checkNotNull(journal.readAssignment(s));val at=elapsed();val currentBoot=boot()
        val previous=checkNotNull(before.time).window(currentBoot,at);val observed=time.window(currentBoot,at)
        require(observed.upperMs>=previous.lowerMs && observed.lowerMs<=Math.addExact(previous.upperMs,30_000))
        val next=before.copy(time=time)
        require(listOf(true,false).any{candidate->runCatching {
            Assignments.authorized(next,s,p,currentBoot,at,candidate).payload.contentHash==hash
        }.getOrDefault(false)})
        persistAssignment(s,p,next)
        synchronized(commands) {
            current(s);require(overlayAdmitted(binding,hash,s.generation))
            overlayAuthority=checkNotNull(overlayAuthority).copy(time=time)
        }
    }
    private fun requireRegisteredOverlay(verified:io.syn443.policy.Verified,p:LoginPayload,s:LoginIntent) {
        val binding=requireNotNull(OverlayAssignments.resolve(verified,p.bootstrap.serviceId,s.ownerTag,s.deviceId,s.thumbprint))
        require(ManagedOverlay.namespace(binding.address) in s.overlayNamespaces)
        val record=requireNotNull(overlayVault(binding,verified.payload.contentHash,s.generation).snapshot())
        OverlayEnrollments.requireAuthorized(record,binding,s.generation)
        require(record.phase in setOf(OverlayPhase.REGISTERED,OverlayPhase.ERASING,OverlayPhase.ERASED,
            OverlayPhase.ACKNOWLEDGED) && record.identityEvidence.isNotEmpty())
    }

    /** Persist namespace ownership before any grant/SDK effect. Preparation can
     * recover a cached/keyless identity offline; a missing grant does not invent
     * authority or displace an independently usable active configuration. */
    private fun prepareOverlays(initial:LoginIntent,p:LoginPayload,assignment:AssignmentState,
        protocol:AuthProtocol?=null,scope:IdentityScope?=null,network:Boolean=true,probe:ExpiredOverlayProbe?=null) {
        current(initial)
        if(probe!=null && (network || overlayOwnership.get()!==probe.stopped))return
        val versions=listOfNotNull(
            runCatching{Assignments.authorized(assignment,initial,p,boot(),elapsed(),true)}.getOrNull(),
            runCatching{Assignments.authorized(assignment,initial,p,boot(),elapsed())}.getOrNull()).distinctBy{it.payload.contentHash}
        for (version in versions) if(version.restrictedNetBird!=null) requireRegisteredOverlay(version,p,initial)
        val bindings=versions.mapNotNull {v->OverlayAssignments.resolve(v,p.bootstrap.serviceId,initial.ownerTag,initial.deviceId,initial.thumbprint)?.let{v.payload.contentHash to it}}.toMap()
        var s=initial
        val recovery=mutableSetOf<String>()
        val invalid=mutableSetOf<String>()
        val namespaces=bindings.values.map{ManagedOverlay.namespace(it.address)}.distinct()
        for(owned in namespaces) {
            if(owned !in s.overlayNamespaces) {
                if(probe!=null)return
                val next=LoginRecovery.claimOverlay(s,s.generation,owned)
                s=commit(s,next);synchronized(commands){current(s);cached=s to p}
            }
            // Inspect outside commands. A possible dispatch invalidates cached
            // setup material even if Start has not returned or sent a proof.
            try {
                if(overlaySdkStorage().recoveryEvidence(owned)!=null)recovery+=owned
            } catch(e:LoginStorageException) {
                if(e.reason!=LoginStorageFailure.CORRUPT)throw e
                invalid+=owned
            }
        }
        val preparing=synchronized(commands) {
            current(s)
            // A stopped engine's attempt is evidence for its own namespace
            // only. Never let a sibling with no marker select or block it.
            val targets=if(probe==null)null else {
                if(overlayOwnership.get()!==probe.stopped)return
                overlayMaterials.values.filter{it.stamp in probe.stamps && it.namespace in recovery &&
                    bindings[it.configHash]==it.binding && it.authorized()}.map{it.namespace}.toSet()
                    .also{if(it.isEmpty())return}
            }
            overlayAuthority=OverlayAuthority(commandEpoch,s.generation,checkNotNull(assignment.time),bindings.toMap())
            overlayConflicts.keys.retainAll(namespaces)
            overlayAcks.keys.retainAll(namespaces)
            val keep=overlayMaterials.filter{(hash,material)->bindings[hash]==material.binding && material.authorized() &&
                (targets!=null && material.namespace !in targets ||
                    material.namespace !in invalid && (material.launchMode!="enrolling" || material.namespace !in recovery) &&
                    (material.available() || overlayOwner?.hash==hash))}
            val removed=overlayMaterials.filterKeys{it !in keep};overlayMaterials=keep
            removed.values.forEach{it.close()}
            if(targets==null)bindings else bindings.filterValues{ManagedOverlay.namespace(it.address) in targets}
        }
        // An active and a candidate config can name the same SDK identity with
        // different grants. Never alternately discard each other's pending key.
        // Let its current native owner finish registration; otherwise prepare
        // the candidate (versions are ordered candidate, active). Once confirmed,
        // both configs can independently prepare the same keyless SDK identity.
        val confirmed=mutableMapOf<String,String>()
        val selected=preparing.entries.groupBy{ManagedOverlay.namespace(it.value.address)}.flatMap{(owned,group)->
            val first=group.first();val record=overlayVault(first.value,first.key,s.generation).snapshot()
            trackOverlayAck(s,owned,record,restored=true)
            // A candidate and its active predecessor can both probe the same
            // sealed identity without replacing or consuming its pending operation.
            val canProbe=record!=null && record.operation.namespace in recovery && record.phase in setOf(
                OverlayPhase.CACHED,OverlayPhase.ENROLLING,OverlayPhase.RECONCILING_ERASING,OverlayPhase.RECONCILING)
            val registered=record!=null && record.phase in setOf(OverlayPhase.REGISTERED,OverlayPhase.ERASING,
                OverlayPhase.ERASED,OverlayPhase.ACKNOWLEDGED)
            if(registered && record!=null)confirmed[record.operation.namespace]=record.identityEvidence
            if(canProbe || registered)group.map{it.key}
            else {
                val preferred=group.firstOrNull{it.key==overlayOwner?.hash && overlayMaterials[it.key]?.launchMode=="enrolling"} ?: first
                group.filter{it.value.reference==preferred.value.reference && it.value.version==preferred.value.version &&
                    it.value.securityEpoch==preferred.value.securityEpoch}.map{it.key}
            }
        }.toSet()
        // The proof belongs to the identity, not just the configuration which
        // delivered it. A sibling policy may still hold an unexpired probe or
        // cached grant. Drop those before the fast path, including recovery
        // after the proof was persisted but publication was interrupted.
        // Each signed binding must independently pass prepare() below.
        if(confirmed.isNotEmpty())synchronized(commands) {
            current(s)
            val obsolete=overlayMaterials.filterValues{material->
                val evidence=confirmed[material.namespace]
                evidence!=null && !material.waiting && material.identityEvidence!=evidence
            }
            if(obsolete.isNotEmpty()) {
                overlayMaterials=overlayMaterials-obsolete.keys
                obsolete.values.forEach{it.close()}
            }
        }
        val attempted=mutableSetOf<String>()
        for((hash,binding) in bindings) {
            if(hash !in selected)continue
            if(overlayMaterials[hash]?.let{!it.waiting && (it.available() || it.authorized() && overlayOwner?.hash==hash)}==true) {
                if(network && attempted.add(ManagedOverlay.namespace(binding.address)) &&
                    overlayVault(binding,hash,s.generation).snapshot()?.phase==OverlayPhase.ERASED)
                    consumeOverlay(overlayProvisioner(s,p,binding,hash,protocol,scope))
                continue
            }
            var secret:OverlaySetupSecret?=null
            try {
                secret=overlayProvisioner(s,p,binding,hash,protocol,scope,network).prepare()
                val record=checkNotNull(overlayVault(binding,hash,s.generation).snapshot())
                val material=OverlayRuntimeMaterial(binding,hash,s.generation,if(secret==null)record.identityEvidence else "",secret,
                    {overlayAdmitted(binding,hash,s.generation)},{overlayWindow(hash,s.generation)},reconciling=record.phase==OverlayPhase.RECONCILING)
                try {synchronized(commands) {
                    current(s);material.requireCurrent()
                    val old=overlayMaterials[hash];overlayMaterials=(overlayMaterials+(hash to material)).toMap();old?.close();secret=null
                }}catch(e:Exception){material.close();throw e}
                // prepare() can complete interrupted erasure locally.
                trackOverlayAck(s,material.namespace,record)
                if(network && record.phase==OverlayPhase.ERASED && attempted.add(material.namespace))
                    consumeOverlay(overlayProvisioner(s,p,binding,hash,protocol,scope))
            } catch(e:AuthException) {
                if(e.reason !in setOf(AuthFailure.TRANSPORT,AuthFailure.THROTTLED,AuthFailure.UNAVAILABLE,
                    AuthFailure.INVALID_REPLY,AuthFailure.PENDING,AuthFailure.CONFLICT))throw e
            } catch(e:LoginStorageException) {if(e.reason==LoginStorageFailure.STALE)throw e
            } catch(_:IllegalArgumentException) { // Invalid/missing material remains unavailable, never an operator fallback.
            } finally {secret?.close()}
            // A missing optional setup grant must not remove a valid base
            // policy. Native receives a local-only closed overlay placeholder:
            // no SDK constructor, filesystem work or private-route fallback.
            if(overlayMaterials[hash]?.let{!it.waiting && it.available()}!=true) {
                val waiting=OverlayRuntimeMaterial(binding,hash,s.generation,"",null,
                    {overlayAdmitted(binding,hash,s.generation)},{overlayWindow(hash,s.generation)},waiting=true)
                try {synchronized(commands) {
                    current(s);waiting.requireCurrent()
                    val old=overlayMaterials[hash];overlayMaterials=(overlayMaterials+(hash to waiting)).toMap();old?.close()
                }}catch(e:Exception){waiting.close();throw e}
            }
        }
        // A delivery may have durably advanced the trusted time. Do not publish
        // the older argument over that freshly anchored worker view.
        val latestAssignment=checkNotNull(journal.readAssignmentWithExpiry(s))
        val prepared=assignedRuntime.prepare(s,p,latestAssignment.state,subscriptionUntilMs=latestAssignment.subscriptionUntilMs)
        synchronized(commands){current(s);assignedRuntime.publish(prepared)}
        policyChanged()
    }
    internal fun renderAssigned(raw:String,stateRoot:File, routes: ((NetBirdWifiRoutes?) -> Unit)? = null,
        observe: ((EffectiveConfig) -> Unit)? = null,
        launched: ((OverlayRuntimeMaterial.Stamp) -> Unit)? = null,
        heldPlan: io.syn443.policy.RestrictedNetBirdPolicy? = null):String {
        val material=overlayMaterials[io.syn443.policy.Policy.hash(raw)]
        if(material==null) {
            if (heldPlan != null) throw OverlayLaunchPending()
            val outbounds=JSONObject(raw).getJSONArray("outbounds")
            if((0 until outbounds.length()).any{outbounds.getJSONObject(it).optString("type")=="netbird"})throw OverlayLaunchPending()
            return EngineConfig.renderObserved(raw,stateRoot,routes,observe)
        }
        if(!material.available())throw OverlayLaunchPending()
        return try {
            val result = if (heldPlan == null) EngineConfig.renderManaged(raw,stateRoot,material,routes,observe)
                else EngineConfig.renderHeld(raw, stateRoot, material, heldPlan, routes, observe)
            result.also {
                if(overlayMaterials[material.configHash]!==material || !material.available())throw OverlayLaunchPending()
                launched?.invoke(material.stamp)
            }
        }catch(_:IllegalStateException){throw OverlayLaunchPending()}
    }
    internal fun overlayHasSetup(hash:String)=overlayMaterials[hash]?.launchMode=="enrolling"
    internal fun overlayLaunchMode(hash:String)=overlayMaterials[hash]?.takeIf{it.available()}?.launchMode.orEmpty()
    internal fun overlayNeedsRotation(hash:String)=overlayMaterials[hash]?.let{it.identityEvidence.isNotEmpty() && it.available()}==true
    /** Private Binder input only. The service supplies a RAM-only host/config/
     * recovery fence; it is checked before and after durable registration. */
    internal fun overlayIdentity(session:String,hash:String,raw:String,stillCurrent:()->Boolean):Boolean {
        if(raw.length !in 1..512)return false
        val expected=overlayOwner ?: return false
        if(expected.session!=session || expected.hash!=hash)return false
        fun owned()=stillCurrent() && overlayOwner===expected && expected.epoch==commandEpoch
        return submitIfIdle(admit={owned() && overlayMaterials[hash]?.authorized()==true}) {
            val s=journal.snapshot();current(s);val p=payload(s)
            val binding=checkNotNull(overlayAuthority?.bindings?.get(hash))
            require(overlayAdmitted(binding,hash,s.generation) && owned())
            val proof=Identity.objectJSON(raw);require(proof.keys==setOf("namespace","identityEvidence"))
            fun text(key:String)=proof.getValue(key).let{require(it is kotlinx.serialization.json.JsonPrimitive && it.isString);it.content}
            val provisioner=overlayProvisioner(s,p,binding,hash)
            val registered=provisioner.registered(text("namespace"),text("identityEvidence"),::owned)
            trackOverlayAck(s,registered.operation.namespace,registered)
            val material=OverlayRuntimeMaterial(binding,hash,s.generation,registered.identityEvidence,null,
                {overlayAdmitted(binding,hash,s.generation)},{overlayWindow(hash,s.generation)})
            synchronized(commands) {
                current(s);require(owned());material.requireCurrent()
                val old=overlayMaterials[hash];overlayMaterials=(overlayMaterials+(hash to material)).toMap();old?.close()
            }
            prepareOverlays(s,p,checkNotNull(journal.readAssignment(s)),network=false)
            // No network error can recreate erased setup material. The durable
            // ERASED operation retries independently on later preparation.
            consumeOverlay(provisioner)
        }
    }
    internal fun assignmentTicket():AssignedPolicyRuntime.Ticket = assignedRead {assignedRuntime.ticket(it)}
    /** Commands persist on the identity worker. The native caller observes the resulting view;
     * acceptance is not a completed transition, and a lost/stale command grants no new permit. */
    private fun transitionAssignment(ticket:AssignedPolicyRuntime.Ticket,invalidate:Boolean=false,canCommit:()->Boolean={true},
        quiet:Boolean=false,refreshOverlays:Boolean=true,
        change:(AssignmentState,LoginIntent,LoginPayload)->AssignmentState):Boolean = submitIfIdle(quiet=quiet,onAdmission={
        if(invalidate && runCatching {assignmentTicket()==ticket}.getOrDefault(false)) {assignedRuntime.clear();policyChanged()}
    }) {
        val s=journal.snapshot();current(s)
        require(s.phase==LoginPhase.POLICY_CACHED && s.generation==ticket.loginGeneration &&
            s.reauthRevision==ticket.reauthRevision && s.policyHash==ticket.receipt)
        val p=payload(s);val before=checkNotNull(journal.readAssignment(s))
        require(before.journal.activationGeneration==ticket.activation)
        if(!canCommit())throw LoginStorageException(LoginStorageFailure.STALE)
        val after=change(before,s,p)
        val accepted=persistAssignment(s,p,after,canCommit=canCommit)
        // Activation consumes already prepared local authority. Credential
        // network retries belong to synchronization/explicit retry, not each
        // begin/commit transition on its bounded activation deadline.
        if(refreshOverlays)prepareOverlays(accepted,p,after,network=false)
    }
    /** Only the already owned native health path may supply this observation. A stale
     * or duplicate result is quiet and cannot change ordinary login/recovery behavior. */
    internal fun pendingActivationReport(hash:String):AssignedPolicyRuntime.Ticket? = runCatching {
        if(!ownsPolicy())return@runCatching null
        assignedRead {s->assignedRuntime.pendingActivationReport(s,hash)}
    }.getOrNull()
    internal fun confirmActiveAssignment(ticket:AssignedPolicyRuntime.Ticket,hash:String,canCommit:()->Boolean):Boolean =
        transitionAssignment(ticket,canCommit={pendingActivationReport(hash)==ticket && canCommit() &&
            pendingActivationReport(hash)==ticket},quiet=true,refreshOverlays=false) {before,s,p->
            Assignments.confirmActive(before,s,p,ticket.receipt,ticket.activation,hash,boot(),elapsed())
        }
    internal fun beginAssignment(ticket:AssignedPolicyRuntime.Ticket,baseline:List<Boolean>):Boolean {
        val values=baseline.toList();require(values.size <= 8) // Empty means no measured baseline.
        return transitionAssignment(ticket) {before,s,p->
            require(assignedRuntime.prepare(s,p,before).candidate!=null)
            Assignments.begin(before,s,p,values,boot(),elapsed())
        }
    }
    internal fun finishAssignment(ticket:AssignedPolicyRuntime.Ticket,actual:List<Boolean>,started:Boolean,canCommit:()->Boolean={true}):Boolean {
        val values=actual.toList();require(values.size in 1..8)
        return transitionAssignment(ticket,canCommit=canCommit) {before,s,p->Assignments.finish(before,s,p,values,started,boot(),elapsed())}
    }
    internal fun abortAssignment(ticket:AssignedPolicyRuntime.Ticket,reason:String):Boolean {
        require(reason in setOf("activation_deadline","interrupted_activation","native_activation_failed","candidate_expired_or_revoked","required_route_failed"))
        // Invalidate the old view before waiting for encrypted persistence. A stale ticket cannot
        // erase the current account's permit; the worker independently checks the journal again.
        return transitionAssignment(ticket,true) {before,s,p->Assignments.abort(before,s,p,reason)}
    }
    /** Visible UI asks; controller owns rate/queue/generation fences. Hidden UI has no timer. */
    fun pollProvisioning(expectedGeneration:Long):Boolean {
        val expected=journal.snapshot()
        if(expected.generation!=expectedGeneration || refreshReplayExpired(expected))return false
        val assignment=if(expected.hasCachedPolicyPhase())assignedRuntime.status(expected) else null
        var next:ProvisioningRetry?=null
        return submitIfIdle(admit={
            val s=journal.snapshot()
            val provisioning=s.phase in setOf(LoginPhase.PROVISIONING,LoginPhase.INVITING,LoginPhase.ENROLLING) &&
                error in setOf("PENDING","TRANSPORT","THROTTLED","UNAVAILABLE")
            val cachedRenewal=s.generation!=cancelledGeneration && needsForegroundRenewal(s.phase.name,error,assignment)
            if(s!=expected || !(provisioning || cachedRenewal))false
            else {
                next=provisioningRetry.admit(s.generation,elapsed(),lastAssignmentFetch.coerceAtLeast(0),error=="THROTTLED")
                next!=null
            }
        },onAdmission={provisioningRetry=checkNotNull(next)}) {
            current(expected);resumeWorker(expected)
        }
    }
    internal fun refreshAssignment(
        force: Boolean, visibleGeneration: Long? = null, networkHandle: Long? = null, vpnGeneration: Long? = null,
        initialTelemetryReady: Boolean = true,
    ): Boolean {
        val s=journal.snapshot()
        if(s.phase !in setOf(LoginPhase.POLICY_CACHED,LoginPhase.REFRESHING) || refreshReplayExpired(s))return false
        if(visibleGeneration!=null && (s.generation!=visibleGeneration || reportVpnOn()))return false
        val remaining=if(force)null else runCatching {
            val view=assignedRuntime.read(s);val raw=view.state.journal.active ?: view.state.journal.candidate
            val policy=checkNotNull(assignedRuntime.allowed(s,raw))
            policy.payload.refreshAfterMs-checkNotNull(view.state.time).window(boot(),elapsed()).upperMs
        }.getOrNull()
        val previous=lastAssignmentFetch
        val now=elapsed()
        // A session refresh has its own shorter replay window. Waiting for the
        // policy interval can lose the only safe chance to replay a lost reply.
        // Never accelerate a rejected, throttled or initial enrollment request.
        val interrupted = interruptedRefreshFor(s)?.takeIf {
            !force && s.operationBoot>=0 && s.operationBoot==boot() && s.operationElapsedMs>=0 &&
                s.operationElapsedMs<=now && pollUsablePolicy(s.phase.name,it.reason.name,assignedRuntime.status(s))
        }
        val path = if (interrupted != null && visibleGeneration == null && networkHandle != null &&
            networkHandle > 0 && vpnGeneration != null && vpnGeneration > 0) RefreshPath(networkHandle, vpnGeneration) else null
        var nextHint = path
        if (interrupted != null) {
            val last = maxOf(s.operationElapsedMs, interrupted.startedMs, previous)
            if (now < last) return false
            if (now - last < 30_000L) {
                // If the regular retry will be too late, allow one attempt on
                // a different physical network after a failed pre-write dial.
                val prior = interrupted.failedBeforeWrite ?: return false
                if (path == null || prior.generation != path.generation || prior.handle == path.handle ||
                    last > Long.MAX_VALUE - 30_000L ||
                    !LoginRecovery.refreshReplayExpired(s, s.operationBoot, last + 30_000L)) return false
                nextHint = null // A failed final attempt cannot arm another one.
            }
        }
        if(interrupted==null && !assignmentRefreshDue(now-previous,remaining,force))return !force && visibleGeneration==null &&
            (refreshOverlayCredential() || retryOverlayAck(s) || reportActivation() || syncDeviceSubscription() ||
                syncTechnicalTelemetry(initialTelemetryReady) || syncRuntimeObservation())
        if(runCatching {assignedRuntime.read(s).state.journal.phase=="applying"}.getOrDefault(false))return false
        return submitIfIdle(admit={journal.isCurrent(s) && lastAssignmentFetch==previous &&
            (interrupted==null || interruptedRefreshFor(s)===interrupted && !refreshReplayExpired(s))},
            onAdmission={lastAssignmentFetch=elapsed()}) {
            current(s);resumeWorker(s, nextHint, observeOverlay=visibleGeneration!=null)
        }
    }
    /** Piggyback on the existing supervisor tick and physical account transport. */
    private fun reportVpnOn():Boolean = testReportVpnOn?.invoke() ?: state().checkpoint().desiredOn
    internal fun cancelDeviceSubscription() {deviceSourceScope.getAndSet(null)?.cancel()}
    internal fun cancelTechnicalTelemetry() {
        admission.cancelReports()
        stoppedTelemetryTransport.getAndSet(null)?.cancel()
    }
    private inline fun withActiveReport(owner: ControllerAdmission.Ticket, scope: IdentityScope, block: () -> Unit) {
        if (!admission.startReport(owner, scope::cancel)) return
        try {
            if (admission.current(owner)) block()
        } finally {
            admission.finishReport(owner)
        }
    }
    internal fun cancelOptionalNetworkWork() {cancelDeviceSubscription();cancelTechnicalTelemetry();cancelSupportStatusOnIntentChange()}
    private fun purgeTechnicalTelemetryWhenIdle() {
        telemetryPurge.set(true)
        // A running/queued command already drains this flag. Do not consume the retirement slot.
        runCatching {submitIfIdle(quiet=true) {}}
    }
    private fun disableTelemetryCapture() {
        selectionGrant = null
        val session = telemetryCapture.activeConsent()?.session
        telemetryCapture.disable()
        if (session != null && namespace == "device-login-v1") runCatching { TelemetryWork.cancel(context, session) }
    }
    private fun reconcileTelemetrySchedule(enabled: Boolean) {
        if (namespace != "device-login-v1") return
        val consent = telemetryCapture.activeConsent() ?: return
        runCatching {
            if (enabled) TelemetryWork.schedule(context, consent.session) else TelemetryWork.cancel(context, consent.session)
        }
    }
    private fun eraseTechnicalTelemetryOnRetirement() {
        runCatching {disableTelemetryCapture()}
        runCatching {telemetryDisk.erase()}
        runCatching {runtimeDisk.erase()}
    }
    private fun telemetryFor(s:LoginIntent)=telemetryAuthority?.takeIf {
        s.phase==LoginPhase.POLICY_CACHED && it.generation==s.generation && it.sessionGeneration==s.sessionGeneration
    }
    private fun telemetryKey(session:SessionReply)=Identity.hash(
        ("syn443/telemetry/"+session.session.deviceId+"/"+session.keyThumbprint).toByteArray(Charsets.US_ASCII))
    private fun currentTelemetryConsent(s: LoginIntent, authority: TelemetryAuthority?): TelemetryCapture.Consent? {
        val scope = authority?.scope ?: cached?.takeIf { it.first.generation == s.generation &&
            it.first.sessionGeneration == s.sessionGeneration }?.second?.session?.let(::telemetryKey) ?: return null
        return runCatching { telemetryCapture.consent(scope) }.getOrNull()
    }

    /** Called under commands. An older sample cannot be released by a later grant,
     * a new signed publication, a new login session or a restarted controller. */
    private fun reconcileSelection(s: LoginIntent) {
        val authority = telemetryFor(s)
        val consent = currentTelemetryConsent(s, authority)
        val old = selectionGrant
        selectionGrant = when {
            authority == null || authority.selectionPolicy.isEmpty() || authority.selectionPolicy != s.policyHash ||
                consent?.routeSelection != true -> null
            old != null && old.authority == authority && old.consentSession == consent.session -> old
            else -> SelectionGrant(authority, consent.session, elapsed())
        }
    }

    // Only the same-UID account screen receives this opaque binding. A dialog
    // left open across consent or policy replacement must not grant access.
    private fun selectionTicket(s: LoginIntent, consent: TelemetryCapture.Consent) = Identity.hash(
        ("syn443/selection-choice/v1/" + s.generation + "/" + s.sessionGeneration + "/" + s.policyHash +
            "/" + consent.scope + "/" + consent.session + "/" + consent.routeSelection).toByteArray(Charsets.US_ASCII))
    internal fun chooseRuntimeSelection(generation: Long, enabled: Boolean, ticket: String): Boolean = state().serialized {
        synchronized(commands) {
            val s = journal.snapshot()
            if (s.generation != generation) return@synchronized false
            val authority = telemetryFor(s)
            val consent = currentTelemetryConsent(s, authority) ?: return@synchronized false
            if (ticket != selectionTicket(s, consent)) return@synchronized false
            if (enabled && (authority == null || authority.selectionPolicy.isEmpty() ||
                    authority.selectionPolicy != s.policyHash)) return@synchronized false
            if (!enabled) {
                selectionGrant = null
                selectionTransport.getAndSet(null)?.cancel()
            }
            if (!telemetryCapture.chooseRouteSelection(consent, enabled)) return@synchronized false
            if (enabled) reconcileSelection(s)
            !enabled || selectionGrant != null
        }
    }

    internal fun chooseTechnicalTelemetry(generation:Long,enabled:Boolean):Boolean=state().serialized {
        synchronized(commands) {
            val s=journal.snapshot()
            if(s.generation!=generation)return@synchronized false
            if(enabled) {
                val authority=telemetryFor(s) ?: return@synchronized false
                telemetryCapture.enable(authority.scope,state().read().optLong("eventSequence"))
                nextTelemetryElapsed=0
                nextRuntimeElapsed=0
            } else {
                cancelTechnicalTelemetry()
                disableTelemetryCapture()
                purgeTechnicalTelemetryWhenIdle()
            }
            true
        }
    }.also { changed -> if (changed && enabled) reconcileTelemetrySchedule(true) }
    internal fun syncTechnicalTelemetry(initialTelemetryReady: Boolean = true): Boolean {
        val owner = admission.reportTicket() ?: return false
        val snapshot = state().read()
        if (!(testReportVpnOn?.invoke() ?: snapshot.optBoolean("desiredOn"))) return false
        lateinit var expected:LoginIntent
        lateinit var authority:TelemetryAuthority
        lateinit var consent:TelemetryCapture.Consent
        return submitIfIdle(quiet=true,admit={
            val state=journal.snapshot()
            val active=telemetryFor(state)
            val preference=active?.let {runCatching {telemetryCapture.consent(it.scope)}.getOrNull()}
            if (!admission.current(owner) || active == null || preference == null) return@submitIfIdle false
            // The first mandatory probe can cancel a queued report before any bytes
            // leave. Preserve both deadlines and let persisted retries run as usual.
            if (!initialTelemetryReady && preference.attemptedAt == 0L) return@submitIfIdle false
            val now = elapsed()
            if (now < nextTelemetryElapsed) {
                if (now < nextTelemetryPressureElapsed) return@submitIfIdle false
                nextTelemetryPressureElapsed = now + TelemetryCapture.URGENT_MS
                if (!TelemetryCapture.needsEarlyCollection(snapshot, preference, pendingTelemetrySession)) return@submitIfIdle false
            }
            expected=state;authority=active;consent=preference;true
        },onAdmission={
            val now = elapsed()
            if (now >= nextTelemetryElapsed) nextTelemetryElapsed = now + TelemetryCapture.ROUTINE_MS
            nextTelemetryPressureElapsed = now + TelemetryCapture.URGENT_MS
        }) {
            if (!admission.current(owner) || !reportVpnOn()) return@submitIfIdle
            fun currentConsent() {
                check(admission.current(owner))
                current(expected)
                require(telemetryFor(expected)==authority && telemetryCapture.consent(authority.scope)?.session==consent.session)
            }
            currentConsent()
            val p=payload(expected)
            val session=checkNotNull(p.session)
            val window=session.time.window(boot(),elapsed())
            val now=window.upperMs
            val queueKey=Identity.hash(("syn443/telemetry-queue/"+authority.scope+"/"+consent.session).toByteArray(Charsets.US_ASCII))
            val old=telemetryDisk.read(queueKey)
            val capture = consent.copy(through = maxOf(consent.through, old.capturedThrough))
            val (new, through, gap) = telemetryCapture.sample(state().read(), capture, io.syn443.android.BuildConfig.VERSION_CODE)
            val queue = old.capture(queueKey, new, through, now, gap)
            currentConsent()
            if(queue!=old)telemetryDisk.write(queueKey,queue)
            val batch = queue.peek(queueKey)
            val urgent = TelemetryCapture.isUrgent(queue)
            pendingTelemetrySession = consent.session.takeIf { urgent || (batch != null && consent.attemptedAt == 0L) }
            if (!urgent && !telemetryCapture.recorded(consent,through)) return@submitIfIdle
            if (batch == null || !reportVpnOn()) return@submitIfIdle
            val vpnGeneration=state().checkpoint().generation
            val wait = telemetryCapture.retryDelay(consent, window.lowerMs)
            if (wait > 0) {
                // The queue is durable. Keep collecting new events at the ordinary
                // interval while the server's lower time bound blocks transmission.
                if (urgent) telemetryCapture.recorded(consent, through)
                synchronized(commands) { nextTelemetryElapsed = elapsed() + minOf(wait, TelemetryCapture.ROUTINE_MS) }
                return@submitIfIdle
            }
            if (!admission.current(owner)) return@submitIfIdle
            val physical=PhysicalIdentityRoute.capture(context,wifiOnly=true,unmeteredOnly=true)
            physical.check()
            if (!admission.current(owner)) return@submitIfIdle
            val route=object:HttpRoute {
                override fun resolve(host:String)=physical.resolve(host)
                override fun bind(socket:java.net.Socket)=physical.bind(socket)
                override fun check() {
                    currentConsent();require(state().checkpoint().let {it.desiredOn && it.generation==vpnGeneration})
                    physical.check()
                    check(admission.current(owner))
                }
            }
            withProtocol(expected,p.bootstrap,route) {protocol,scope->
                withActiveReport(owner, scope) {
                    route.check()
                    val admitted = telemetryCapture.attempted(consent, now, batch, urgent, window.lowerMs)
                    synchronized(commands) {
                        currentConsent()
                        nextTelemetryElapsed = elapsed() + (telemetryCapture.routineDelay(consent, now, window.lowerMs) ?: return@withActiveReport)
                    }
                    if (!admitted) return@withActiveReport
                    if (urgent && !telemetryCapture.recorded(consent, through)) return@withActiveReport
                    pendingTelemetrySession = null
                    route.check()
                    if(uploadTelemetryBatch(protocol,batch,session,scope,consent,now,route)) {
                        route.check()
                        val remaining = queue.acknowledged(queueKey, batch)
                        telemetryDisk.write(queueKey, remaining)
                        pendingTelemetrySession = consent.session.takeIf { TelemetryCapture.isUrgent(remaining) }
                    }
                }
            }
        }
    }
    private fun uploadTelemetryBatch(protocol: AuthProtocol, batch: TechnicalTelemetry.Batch,
                                     session: SessionReply, scope: IdentityScope, consent: TelemetryCapture.Consent,
                                     attemptMs: Long, route: HttpRoute, time: TrustedTime = session.time): Boolean {
        return try {
            protocol.uploadTechnicalTelemetry(batch, session, scope)
        } catch (error: AuthException) {
            val seconds = error.retryAfterSeconds ?: throw error
            route.check()
            val upper = time.window(boot(), elapsed()).upperMs
            check(telemetryCapture.deferUpload(consent, batch, attemptMs, upper, seconds))
            false
        }
    }

    internal fun ownsTelemetrySchedule(ticket: String): Boolean =
        TelemetryWork.valid(ticket) && telemetryCapture.activeConsent()?.session == ticket

    /** WorkManager awaits the controller's existing identity worker and cancels only its own socket. */
    internal suspend fun deliverStoppedTelemetry(ticket: String): Boolean = suspendCancellableCoroutine { continuation ->
        val owned = java.util.concurrent.atomic.AtomicReference<IdentityScope?>()
        continuation.invokeOnCancellation { owned.get()?.cancel() }
        val admitted = submitIfIdle(quiet=true) {
            val success = runCatching {
                sendStoppedTelemetry(ticket, { continuation.isActive }, owned)
            }.getOrDefault(false)
            if (continuation.isActive) continuation.resume(success)
        }
        if (!admitted && continuation.isActive) continuation.resume(false)
    }

    private fun sendStoppedTelemetry(ticket: String, active: () -> Boolean,
                                     owned: java.util.concurrent.atomic.AtomicReference<IdentityScope?>): Boolean {
        if (!active() || !ownsTelemetrySchedule(ticket)) return true
        val initial = journal.snapshot()
        if (initial.phase != LoginPhase.POLICY_CACHED &&
            !(initial.phase == LoginPhase.REFRESHING && initial.refreshReturnPhase == LoginPhase.POLICY_CACHED)) return true
        val stopped = LifecycleAccess.engineStatus(context, state().read())
        when (TelemetryWork.vpnState(stopped)) {
            TelemetryWork.VpnState.ACTIVE -> return true
            TelemetryWork.VpnState.UNKNOWN -> return false
            TelemetryWork.VpnState.STOPPED -> Unit
        }
        val generation = stopped.getLong("generation")
        val original = payload(initial)
        val cachedSession = checkNotNull(original.session)
        val scopeKey = telemetryKey(cachedSession)
        val consent = telemetryCapture.consent(scopeKey)?.takeIf { it.session == ticket } ?: return true
        val queueKey = Identity.hash(("syn443/telemetry-queue/" + scopeKey + "/" + ticket).toByteArray(Charsets.US_ASCII))
        fun checkOwner() {
            val identity = journal.snapshot()
            check(active() && identity.generation == initial.generation && identity.reauthRevision == initial.reauthRevision &&
                telemetryCapture.consent(scopeKey)?.session == ticket)
            val vpn = LifecycleAccess.engineStatus(context, state().read())
            check(TelemetryWork.vpnState(vpn) == TelemetryWork.VpnState.STOPPED && vpn.getLong("generation") == generation)
        }
        checkOwner()
        // Across a process restart the stored deadline can be checked before
        // refreshing a session or contacting the server. A new boot needs a fresh time anchor.
        val cachedTime = runCatching { cachedSession.time.window(boot(), elapsed()) }.getOrNull()
        if (cachedTime != null && telemetryCapture.retryDelay(consent, cachedTime.lowerMs) > 0) return true
        val old = telemetryDisk.read(queueKey)
        val capture = consent.copy(through = maxOf(consent.through, old.capturedThrough))
        val (events, through, gap) = telemetryCapture.sample(stopped, capture, io.syn443.android.BuildConfig.VERSION_CODE)
        if (events.isEmpty() && old.entries.isEmpty()) {
            if (gap > 0L) {
                checkOwner()
                telemetryDisk.write(queueKey, old.recordSourceGap(queueKey, through, gap))
            }
            return through == consent.through || telemetryCapture.recorded(consent, through)
        }
        val physical = PhysicalIdentityRoute.capture(context, wifiOnly=true, unmeteredOnly=true)
        val route = object : HttpRoute {
            override fun check() { checkOwner(); physical.check() }
            override fun resolve(host: String): List<java.net.InetAddress> {
                check()
                return physical.resolve(host).also { check() }
            }
            override fun bind(socket: java.net.Socket) { check(); physical.bind(socket) }
        }
        route.check()
        return withProtocol(initial, original.bootstrap, route) { protocol, scope ->
            owned.set(scope)
            try {
                check(stoppedTelemetryTransport.compareAndSet(null, scope))
                route.check()
                resumeSession(initial, original, protocol, scope, fetch=false) {
                    active() && stoppedTelemetryTransport.get() === scope && owned.get() === scope
                }
                val current = journal.snapshot()
                check(current.phase == LoginPhase.POLICY_CACHED)
                val p = payload(current)
                val session = checkNotNull(p.session)
                check(telemetryKey(session) == scopeKey)
                val permission = protocol.policy(session, scope, cellularApproval = cellularPolicyRead(current,p))
                val previous = checkNotNull(journal.readAssignment(current))
                val verified = Assignments.receive(previous, current, p, permission, boot(), elapsed())
                Assignments.receipt(verified, current, p, boot(), elapsed())
                route.check()
                if (!permission.technicalTelemetry) return@withProtocol true
                val window = permission.time.window(boot(),elapsed())
                val now = window.upperMs
                val queue = old.capture(queueKey, events, through, now, gap)
                if (queue != old) telemetryDisk.write(queueKey, queue)
                if (!telemetryCapture.recorded(consent, through)) return@withProtocol true
                val batch = queue.peek(queueKey) ?: return@withProtocol true
                if (!telemetryCapture.attempted(consent, now, batch, urgent=false, trustedLowerMs=window.lowerMs)) return@withProtocol true
                route.check()
                if (!uploadTelemetryBatch(protocol,batch,session,scope,consent,now,route,permission.time)) return@withProtocol false
                route.check()
                telemetryDisk.write(queueKey, queue.acknowledged(queueKey,batch))
                true
            } finally {
                stoppedTelemetryTransport.compareAndSet(scope,null)
                owned.compareAndSet(scope,null)
            }
        }
    }

    /** Reuse the supervisor's worker and consent; no new timer, wake lock or probe. */
    internal fun syncRuntimeObservation():Boolean {
        val owner = admission.reportTicket() ?: return false
        if(!reportVpnOn())return false
        lateinit var expected:LoginIntent
        lateinit var authority:TelemetryAuthority
        lateinit var consent:TelemetryCapture.Consent
        return submitIfIdle(quiet=true,admit={
            val s=journal.snapshot();val a=telemetryFor(s)
            val c=a?.let {runCatching {telemetryCapture.consent(it.scope)}.getOrNull()}
            if(!admission.current(owner) || a==null || c==null || elapsed()<nextRuntimeElapsed)false
            else {expected=s;authority=a;consent=c;true}
        },onAdmission={nextRuntimeElapsed=elapsed()+60_000}) {
            if (!admission.current(owner) || !reportVpnOn()) return@submitIfIdle
            fun currentConsent() {
                check(admission.current(owner))
                current(expected)
                require(telemetryFor(expected)==authority && telemetryCapture.consent(authority.scope)?.session==consent.session)
            }
            currentConsent();val p=payload(expected);val session=checkNotNull(p.session)
            if (!admission.current(owner)) return@submitIfIdle
            val physical=PhysicalIdentityRoute.capture(context)
            // Metered networks use a five-minute budget. They can truthfully age
            // to stale in the console rather than causing extra radio wakeups.
            val interval=if(physical.unmetered)60_000L else 300_000L
            synchronized(commands) {currentConsent();nextRuntimeElapsed=elapsed()+interval}
            val checkpoint=state().checkpoint();require(checkpoint.desiredOn)
            val journalState = assignedRuntime.read(expected).state.journal
            val active = journalState.active?.let { assignedRuntime.allowed(expected, it) }
            val revision = active?.payload?.revision ?: 0L
            val status=LifecycleAccess.engineStatus(context,state().read())
            val grant = selectionGrant?.takeIf {
                it.authority == authority && it.consentSession == consent.session && consent.routeSelection &&
                    authority.selectionPolicy.isNotEmpty() && authority.selectionPolicy == expected.policyHash &&
                    active != null && active.envelope == journalState.desired && journalState.candidate == null &&
                    status.optLong("generation", -1L) == checkpoint.generation
            }
            val epoch = status.optLong("networkEpoch", -1L)
            fun evidence(): RuntimeRouteEvidence? {
                if (active == null || grant == null || selectionGrant !== grant || epoch < 0L) return null
                return LifecycleAccess.runtimeRouteSelection(checkpoint.generation, epoch, physical.physicalHandle, active.envelope)
            }
            val measured = evidence()
            val sampleBoot = boot()
            val sampled = elapsed()
            val time = session.time.window(sampleBoot, sampled)
            val plain = RuntimeObservationCapture.sample(status, revision, physical.networkKind,
                RuntimeObservation.sampleTime(time), io.syn443.android.BuildConfig.VERSION_CODE)
            val selection = if (grant != null && measured != null && active != null)
                RuntimeSelection.capture(plain, active.engineConfig, measured, grant.sinceElapsed,
                    session.time, sampleBoot, sampled) else null
            val sample = if (selection == null) plain else plain.copy(version = 2, selectedRoute = selection)
            val queueKey=Identity.hash(("syn443/runtime/"+expected.authority+"/"+session.session.deviceId+"/"+session.keyThumbprint).toByteArray(Charsets.US_ASCII))
            val prepared=runtimeDisk.read(queueKey).offer(queueKey,sample)
            if(!prepared.ready(queueKey,time.lowerMs)) {
                // Reuse the same supervisor tick close to the durable deadline.
                // A restart must not repeatedly decrypt a one-hour backoff,
                // nor add another full minute when the deadline is imminent.
                synchronized(commands) {
                    currentConsent()
                    nextRuntimeElapsed=elapsed()+(prepared.notBeforeMs-time.lowerMs).coerceIn(1000,3_600_000)
                }
                return@submitIfIdle
            }
            val report=checkNotNull(prepared.pending)
            val route=object:HttpRoute {
                override fun resolve(host:String)=physical.resolve(host)
                override fun bind(socket:java.net.Socket)=physical.bind(socket)
                override fun check() {
                    currentConsent();require(state().checkpoint().let {it.desiredOn && it.generation==checkpoint.generation})
                    physical.check()
                    if (report.version == 2) {
                        require(selection != null && report.selectedRoute == selection && measured != null && grant != null)
                        require(telemetryCapture.consent(authority.scope)?.routeSelection == true &&
                            selectionGrant === grant && measured == evidence() &&
                            RuntimeSelection.fresh(selection, session.time.window(boot(), elapsed())))
                    }
                    check(admission.current(owner))
                }
            }
            withProtocol(expected,p.bootstrap,route) {protocol,scope->
                withActiveReport(owner, scope) {
                    route.check()
                    val queue=prepared.attempted(queueKey,report,time,interval)
                    runtimeDisk.write(queueKey,queue)
                    route.check()
                    val result = if (report.version == 2) {
                        check(selectionTransport.compareAndSet(null, scope))
                        try {
                            route.check()
                            protocol.reportRuntime(report, session, scope, allowSelection = true)
                        } finally {
                            selectionTransport.compareAndSet(scope, null)
                        }
                    } else protocol.reportRuntime(report, session, scope)
                    route.check()
                    when(result) {
                        AuthProtocol.RuntimeResult.ACKNOWLEDGED->runtimeDisk.write(queueKey,queue.acknowledged(queueKey,report))
                        AuthProtocol.RuntimeResult.CONFLICT->{
                            runtimeDisk.write(queueKey,queue.discard(queueKey).deferred(queueKey,session.time.window(boot(),elapsed()),300_000))
                            nextRuntimeElapsed=elapsed()+300_000
                        }
                        AuthProtocol.RuntimeResult.UNSUPPORTED->{
                            runtimeDisk.write(queueKey,queue.deferred(queueKey,session.time.window(boot(),elapsed()),3_600_000))
                            nextRuntimeElapsed=elapsed()+3_600_000
                        }
                        AuthProtocol.RuntimeResult.THROTTLED->{
                            runtimeDisk.write(queueKey,queue.deferred(queueKey,session.time.window(boot(),elapsed()),300_000))
                            nextRuntimeElapsed=elapsed()+300_000
                        }
                    }
                }
            }
        }
    }
    private fun syncDeviceSubscription():Boolean {
        if(!reportVpnOn())return false
        lateinit var expected:LoginIntent
        var conditional=false
        return submitIfIdle(quiet=true,admit={
            val s=journal.snapshot()
            val authority=deviceSourceAuthority
            if(s.phase!=LoginPhase.POLICY_CACHED || authority==null || authority.generation!=s.generation ||
                authority.session!=s.sessionGeneration || elapsed()<deviceSourcePollAfter)false
            else {expected=s;conditional=authority.conditional;true}
        },onAdmission={deviceSourcePollAfter=elapsed()+300_000}) {
            current(expected);if(!reportVpnOn())return@submitIfIdle
            val p=payload(expected)
            val vpnGeneration=state().checkpoint().generation
            val physical=PhysicalIdentityRoute.capture(context,wifiOnly=true)
            val route=object:HttpRoute {
                override fun resolve(host:String)=physical.resolve(host)
                override fun bind(socket:java.net.Socket)=physical.bind(socket)
                override fun check() {
                    current(expected);require(state().checkpoint().let {it.desiredOn && it.generation==vpnGeneration})
                    physical.check()
                }
            }
            withProtocol(expected,p.bootstrap,route) {protocol,scope->
                check(deviceSourceScope.compareAndSet(null,scope))
                try {
                    route.check()
                    val session=checkNotNull(p.session)
                    val claim=protocol.claimSubscription(session,scope,conditional)
                    if(!claim.available) {
                        synchronized(commands) {current(expected);deviceSourcePollAfter=elapsed()+3_600_000}
                        return@withProtocol
                    }
                    val lease=claim.lease?:return@withProtocol
                    if("wifi" !in lease.networkModes)return@withProtocol
                    val blocked=setOf(p.bootstrap.apiOrigin,p.bootstrap.issuer,p.bootstrap.controlPanelOrigin).filter(String::isNotEmpty).toSet()
                    val response=SubscriptionDownload(http).fetch(lease.credential,route,scope,blocked,
                        lease.validators?.etag.orEmpty(),lease.validators?.lastModified.orEmpty())
                    try {
                        route.check()
                        protocol.submitSubscriptionResult(claim,response,session,scope)
                    } finally {response.body.fill(0)}
                    synchronized(commands) {current(expected);deviceSourcePollAfter=elapsed()+60_000}
                } finally {deviceSourceScope.compareAndSet(scope,null)}
            }
        }
    }
    private fun reportActivation():Boolean {
        if(!reportVpnOn())return false
        lateinit var expected:LoginIntent
        lateinit var report:DeviceActivationReport
        return submitIfIdle(quiet=true,admit={
            val s=journal.snapshot()
            val value=runCatching {assignedRuntime.read(s).state.activationReport}.getOrNull()
            val previous=activationDelivery
            if(s.phase!=LoginPhase.POLICY_CACHED || value==null ||
                previous?.let {it.generation==s.generation && it.hash==value.envelopeHash && (it.done || elapsed()<it.retryAt)}==true)false
            else {expected=s;report=value;true}
        },onAdmission={activationDelivery=ActivationDelivery(expected.generation,report.envelopeHash,elapsed()+60_000,false)}) {
            current(expected)
            val payload=payload(expected)
            val assignment=checkNotNull(journal.readAssignment(expected))
            require(Assignments.report(assignment,expected,payload,boot(),elapsed())==report)
            if(!reportVpnOn())return@submitIfIdle
            try {
                withProtocol(expected,payload.bootstrap) {protocol,scope->
                    protocol.reportActivation(report,checkNotNull(payload.session),scope)
                }
            } catch(error:AuthException) {
                // Superseded publications cannot be acknowledged. All other
                // failures retain the same bounded retry and never change login.
                if(error.reason!=AuthFailure.CONFLICT)throw error
            }
            synchronized(commands) {
                current(expected)
                activationDelivery=ActivationDelivery(expected.generation,report.envelopeHash,0,true)
            }
        }
    }
    /** Only idle supervisor ticks between policy reads may admit one operation.
     * acknowledge() re-reads ERASED under the current identity and commits by CAS.
     * Never prepare a grant or refresh a session just to finish this cleanup. */
    private fun retryOverlayAck(s:LoginIntent):Boolean {
        lateinit var ack:OverlayAck
        lateinit var material:OverlayRuntimeMaterial
        return submitIfIdle(quiet=true,admit={
            if(overlayAcks.isEmpty() || s.phase!=LoginPhase.POLICY_CACHED)false
            else overlayMaterials.values.any {candidate->
                val pending=overlayAcks[candidate.namespace] ?: return@any false
                if(pending.generation!=s.generation || candidate.loginGeneration!=s.generation ||
                    candidate.launchMode!="keyless")return@any false
                val next=pending.retry.admit(s.generation,elapsed(),pending.lastAttempt,pending.throttled) ?: return@any false
                if(!candidate.available() || runCatching {
                    val session=checkNotNull(committedPayload(s).session)
                    session.time.window(session.time.boot,elapsed()).upperMs>=session.session.accessUntilMs ||
                        assignedRuntime.read(s).state.journal.phase=="applying"
                }.getOrDefault(true))return@any false
                ack=pending;material=candidate;pending.retry=next
                true
            }
        }) {
            current(s)
            if(!material.available() || overlayMaterials[material.configHash]!==material)return@submitIfIdle
            val p=committedPayload(s)
            val session=checkNotNull(p.session)
            if(session.time.window(boot(),elapsed()).upperMs>=session.session.accessUntilMs)return@submitIfIdle
            try {
                consumeOverlay(overlayProvisioner(s,p,material.binding,material.configHash,ackOnly=ack))
            } catch(e:AuthException) {
                // Optional cleanup preserves an earlier policy error, but a
                // definitive server refusal still withdraws shared authority.
                if(e.reason in setOf(AuthFailure.ACCESS_DENIED,AuthFailure.REAUTHENTICATE))handleSessionFailure(e.reason)
                throw e
            }
        }
    }
    /** Supervisor calls this only with desired On and an eligible physical
     * network. Reuse the bounded generation/backoff admission. Only a fetch
     * conflict can spend one retry on an early policy read for that operation. */
    private fun refreshOverlayCredential():Boolean {
        lateinit var expected:LoginIntent
        var admitted:ProvisioningRetry?=null
        var recheckPolicy=false
        val owner=overlayOwnership.get()
        var expired:ExpiredOverlayProbe?=null
        return submitIfIdle(admit={
            val s=journal.snapshot()
            val waiting=overlayMaterials.values.any{it.waiting && it.available()}
            if(!waiting && overlayMaterials.isNotEmpty() && owner !is OverlayOwner && overlayOwnership.get()===owner) {
                val stamps=overlayMaterials.values.filter {
                    it.launchMode=="enrolling" && !it.available() && it.authorized()
                }.map{it.stamp}.toSet()
                if(stamps.isNotEmpty())expired=ExpiredOverlayProbe(owner,stamps)
            }
            if(s.phase!=LoginPhase.POLICY_CACHED || (!waiting && expired==null) ||
                runCatching{assignedRuntime.read(s).state.journal.phase=="applying"}.getOrDefault(true))false
            else {
                expected=s
                admitted=overlayRetry.admit(s.generation,elapsed(),lastOverlayFetch)
                recheckPolicy=admitted!=null && overlayConflicts.isNotEmpty() && overlayMaterials.values.any {material->
                    val conflict=overlayConflicts[material.namespace] ?: return@any false
                    conflict.pending && conflict.generation==s.generation && material.waiting && material.available() &&
                        conflict.operation.reference==material.binding.reference && conflict.operation.version==material.binding.version
                }
                admitted!=null
            }
        },onAdmission={overlayRetry=checkNotNull(admitted);lastOverlayFetch=elapsed()}) {
            current(expected)
            val original=payload(expected)
            // Only the engine may have died. An expired setup blocks relaunch
            // even while the signed policy is usable. Check the dispatch fence
            // on the worker, never on a service tick. It permits a probe only.
            expired?.let {probe->
                prepareOverlays(expected,original,checkNotNull(journal.readAssignment(expected)),network=false,probe=probe)
                return@submitIfIdle
            }
            withProtocol(expected,original.bootstrap){protocol,scope->
                // fetchAssignment already prepares deliveries from the verified
                // reply. Never retry the obsolete operation a second time here.
                resumeSession(expected,original,protocol,scope,fetch=recheckPolicy)
                if(!recheckPolicy) {
                    val s=journal.snapshot();current(s)
                    prepareOverlays(s,payload(s),checkNotNull(journal.readAssignment(s)),protocol,scope)
                }
            }
        }
    }
    private fun requireRefreshReplay(login:LoginIntent,currentBoot:Int=boot(),now:Long=elapsed()) {
        if(LoginRecovery.refreshReplayExpired(login,currentBoot,now))throw AuthException(AuthFailure.REFRESH_REPLAY_EXPIRED)
        if(LoginRecovery.resume(login,true,true,currentBoot,now)!=LoginResume.RETRY_REFRESH)
            throw AuthException(AuthFailure.REAUTHENTICATE)
    }

    private fun observeRegisteredRefresh(login: LoginIntent, outcome: Outcome, reason: AuthFailure? = null) {
        if (namespace != "device-login-v1" || testExchange != null || !login.maybeRegistered ||
            workerEpoch != commandEpoch || login.generation == cancelledGeneration) return
        val phase = DeviceSessionRefresh.Phase.entries.firstOrNull { it.name == login.phase.name } ?: return
        val projected = reason?.let { input ->
            DeviceSessionRefresh.Reason.entries.firstOrNull { it.name == input.name } ?: return
        }
        try {
            LocalDiagnosticJournal.registeredRefresh(context, loginBase, DeviceSessionRefresh(phase, outcome, projected))
        } catch (_: Exception) { /* Diagnostics cannot change login or policy state. */ }
    }

    private fun observeRefreshFailure(login: LoginIntent, failure: AuthException, local: Boolean) {
        val outcome = when {
            failure.observedRefreshRefusal -> Outcome.HTTP_REFUSAL
            failure.reason == AuthFailure.REFRESH_REPLAY_EXPIRED -> Outcome.REPLAY_EXPIRED
            local || failure.reason == AuthFailure.SESSION_EXPIRED -> Outcome.LOCAL_PRECONDITION
            else -> Outcome.INDETERMINATE
        }
        observeRegisteredRefresh(login, outcome, failure.reason)
    }

    /** Only a transport that can write a refresh may start the replay clock.
     * The preflight and all subsequent dispatch checks are in-memory. The
     * first write admission persists one operation, under the same lock as
     * retirement. A timed-out worker cannot start it after close(). */
    private inner class RefreshWriteOwner(
        initial: LoginIntent, private var retryBeforeWrite: InterruptedRefresh?, private val retryPath: RefreshPath?,
    ) {
        private val epoch = workerEpoch
        private val startedMs = elapsed() // Retry spacing only. The replay clock still begins in admit().
        private val rejected = AtomicReference<AuthFailure?>()
        @Volatile private var live = true
        @Volatile private var fence = journal.captureDiagnosticFence(initial)
        @Volatile private var login = initial
        val operation = if (initial.phase == LoginPhase.REFRESHING) checkNotNull(initial.operation)
            else IdentityOperation.refresh()

        fun checkOwner(dispatchBoot: Int, dispatchElapsed: Long) {
            val s = login
            try {
                if (s.phase == LoginPhase.REFRESHING) requireRefreshReplay(s, dispatchBoot, dispatchElapsed)
                if (!live || epoch != commandEpoch || epoch != workerEpoch || cancelledGeneration == s.generation ||
                    !journal.ownsDiagnosticFence(fence)) throw AuthException(AuthFailure.CANCELLED)
            } catch (e: AuthException) {
                rejected.set(e.reason)
                throw e
            }
        }

        fun admit() = synchronized(commands) {
            val s = login
            val nowBoot = boot()
            val nowElapsed = elapsed()
            checkOwner(nowBoot, nowElapsed)
            // Once this request may write, even a cancelled caller cannot
            // restore an earlier transport failure for the same request ID.
            retryBeforeWrite = null
            if (s.phase != LoginPhase.REFRESHING) {
                val next = LoginRecovery.beginRefreshWrite(s, s.generation, nowBoot, nowElapsed, operation)
                val saved = commit(s, next)
                login = saved
                fence = journal.captureDiagnosticFence(saved)
            }
        }

        fun close() = synchronized(commands) { live = false }

        fun failure(error: AuthException, ownsRequest: () -> Boolean) {
            if (!error.observedRefreshRefusal && rejected.get() == null) {
                synchronized(commands) {
                    val s = login
                    if (s.phase == LoginPhase.REFRESHING && s.hasCachedPolicyPhase() && epoch == commandEpoch &&
                        epoch == workerEpoch && cancelledGeneration != s.generation && journal.ownsDiagnosticFence(fence)) {
                        val transport = error.reason == AuthFailure.TRANSPORT
                        if ((transport || error.transientRefresh) && ownsRequest()) {
                            interruptedRefresh = InterruptedRefresh(s, epoch, fence, startedMs, error.reason,
                                if (transport && retryBeforeWrite != null) retryPath else null)
                        } else if (error.reason == AuthFailure.CANCELLED && !ownsRequest() && interruptedRefresh == null) {
                            // Cancellation before admission did not spend the shared retry.
                            // Preserve its timestamp and identity. Never mint a new one here.
                            interruptedRefresh = retryBeforeWrite?.takeIf {
                                it.epoch == epoch && it.fence === fence && it.login == s
                            }
                        }
                    }
                }
            }
            observeRefreshFailure(login, error, local = rejected.get() == error.reason)
        }

        fun committed(): LoginIntent = login.also {
            check(it.phase == LoginPhase.REFRESHING && it.operation == operation)
        }
    }

    private fun resumeSession(initial:LoginIntent,original:LoginPayload,protocol:AuthProtocol,scope:IdentityScope,
                              fetch:Boolean=true, retryPath: RefreshPath? = null, observeOverlay:Boolean=false, ownsRequest:()->Boolean={true}) {
        var s=initial;var p=original;var session=checkNotNull(p.session)
        // Hold the exact prior failure only until this attempt can write.
        // Failed preconditions and server refusals consume it as before.
        val prior = synchronized(commands) {
            if (workerEpoch != commandEpoch) null
            else interruptedRefreshFor(s).also { interruptedRefresh = null }
        }
        if(s.phase==LoginPhase.REFRESHING)try { requireRefreshReplay(s) } catch (e: AuthException) {
            observeRefreshFailure(s, e, local = true)
            throw e
        }
        val currentBoot=boot();val now=elapsed()
        val reanchor=session.time.boot!=currentBoot
        val trustedUpper=if(reanchor)null else try {
            if(!session.time.isCurrent(currentBoot,now))throw AuthException(AuthFailure.SESSION_EXPIRED)
            session.time.window(currentBoot,now).upperMs.also {
                if(it>=session.session.refreshUntilMs)throw AuthException(AuthFailure.SESSION_EXPIRED)
            }
        } catch (e: AuthException) {
            observeRefreshFailure(s, e, local = true)
            throw e
        }
        val refresh=s.phase==LoginPhase.REFRESHING || trustedUpper==null ||
            Math.addExact(trustedUpper,30_000)>=session.session.accessUntilMs
        if(refresh) {
            // Discovery, DNS, connect and TLS can fail before any refresh
            // bytes are eligible to leave. Keep an existing attempt intact.
            if(reanchor)session=session.copy(time=protocol.discover(scope).time)
            val writer = RefreshWriteOwner(s, prior, retryPath)
            val operation = writer.operation
            val reply = try {
                try {
                    protocol.refreshAtWrite(operation, session, scope, writer::admit, writer::checkOwner)
                } finally {
                    writer.close()
                }
            } catch(e:AuthException) {
                writer.failure(e, ownsRequest)
                // Optional consumers can swallow failures, but a known server denial must retire the shared permit.
                if(e.reason in setOf(AuthFailure.REAUTHENTICATE,AuthFailure.ACCESS_DENIED))handleSessionFailure(e.reason)
                throw e
            }
            val refreshed=p.copy(session=reply)
            val previous=writer.committed()
            s=protect(previous,refreshed) {hash->LoginRecovery.refreshed(previous,previous.generation,operation.body,reply,hash)}
            observeRegisteredRefresh(previous, Outcome.COMMITTED)
            p=committedPayload(s)
        }
        val renewOverlay=refresh && CapabilityNegotiation.hasRestrictedAvailability(original.advertisedCapabilities)
        if(fetch || renewOverlay) {
            val (ready,payload)=observeDeviceCapabilities(s,p,protocol,scope,observeOverlay || renewOverlay)
            if(fetch) fetchAssignment(ready,payload,protocol,scope)
        }
    }
    // A foreground review can spend one ticket. Neither status polling nor
    // resuming the VPN can turn a read of the approval head into a proposal.
    private class InventoryOffer(
        val login: LoginIntent, val active: AssignedPolicyRuntime.Ticket, val epoch: Long,
        val material: OverlayRuntimeMaterial.Stamp, val issued: Long, val state: String,
        val token: String = java.util.UUID.randomUUID().toString().replace("-", ""),
    )
    private class InventoryObservation(val owner: InventoryOffer, val state: String, val submitted: Long)
    private var inventoryOffer: InventoryOffer? = null // guarded by commands
    private var inventoryObservation: InventoryObservation? = null

    private fun inventoryOwner(s: LoginIntent): OverlayRuntimeMaterial.Stamp {
        check(s.phase == LoginPhase.POLICY_CACHED && s.overlayNamespaces.isNotEmpty() &&
            s.generation != cancelledGeneration && s.sessionGeneration >= 0 && journal.isCurrent(s))
        val view = assignedRuntime.read(s)
        val assignment = view.state.journal
        check(assignment.phase == "committed" && assignment.candidate == null && assignment.active == assignment.desired)
        val verified = checkNotNull(assignedRuntime.allowed(s, assignment.active))
        check(view.permit?.offlineOnly == false && verified.payload.operation == "configure" &&
            verified.payload.targetDevice == s.deviceId && verified.payload.keyThumbprint == s.thumbprint)
        val material = checkNotNull(overlayMaterials[verified.payload.contentHash])
        check(material.loginGeneration == s.generation && material.namespace in s.overlayNamespaces &&
            material.launchMode == "keyless" && material.identityEvidence.isNotEmpty() && material.available())
        val session = checkNotNull(committedPayload(s).session)
        check(session.session.generation == s.sessionGeneration && session.session.deviceId == s.deviceId &&
            session.keyThumbprint == s.thumbprint && session.authority == s.authority &&
            session.time.window(boot(), elapsed()).upperMs < session.session.accessUntilMs)
        return material.stamp
    }

    private fun inventoryCurrent(offer: InventoryOffer): Boolean = runCatching {
        offer.epoch == commandEpoch && elapsed() - offer.issued in 0L until 90_000L &&
            inventoryOwner(offer.login) === offer.material && assignedRuntime.ticket(offer.login) == offer.active
    }.getOrDefault(false)

    // Local metadata only. The token never goes into the shell status, storage
    // or the request to the server. A subsequent review invalidates its predecessor.
    internal fun restrictedAvailability(generation: Long, revision: Long): android.os.Bundle {
        fun result(state: String, ticket: String? = null) = android.os.Bundle().apply {
            putString("state", state)
            if (ticket != null) putString("ticket", ticket)
        }
        return runCatching {
            noVpn()
            synchronized(commands) {
                val s = journal.snapshot()
                require(s.generation == generation && s.revision == revision)
                if (pendingCommands.get() != 0) return@synchronized result("HIDDEN").apply { putBoolean("busy", true) }
                val material = inventoryOwner(s)
                inventoryOffer = null
                if (CapabilityNegotiation.hasRestrictedAvailability(committedPayload(s).advertisedCapabilities))
                    return@synchronized result("APPROVED")
                val active = assignedRuntime.ticket(s)
                val previous = inventoryObservation?.takeIf {
                    it.owner.login == s && it.owner.epoch == commandEpoch &&
                        it.owner.active == active && it.owner.material === material
                }
                val state = previous?.state ?: "AVAILABLE"
                val offer = InventoryOffer(s, active, commandEpoch, material, elapsed(), state)
                inventoryOffer = offer
                result(state, offer.token)
            }
        }.getOrElse { result("HIDDEN") }
    }

    internal fun submitRestrictedInventory(ticket: String, request: Boolean): Boolean {
        val offer = synchronized(commands) { inventoryOffer } ?: return false
        if (ticket != offer.token || request != (offer.state != "PENDING") ||
            runCatching { noVpn() }.isFailure) return false
        return submitIfIdle(quiet = true, admit = {
            inventoryOffer === offer && inventoryCurrent(offer)
        }, onAdmission = { inventoryOffer = null }) {
            val s = offer.login
            fun guard() {
                current(s)
                noVpn()
                check(inventoryCurrent(offer))
            }
            guard()
            val payload = committedPayload(s)
            val policy = checkNotNull(assignedRuntime.allowed(s, assignedRuntime.read(s).state.journal.active))
            requireRegisteredOverlay(policy, payload, s)
            val submitted = synchronized(commands) {
                if (request) elapsed() else checkNotNull(inventoryObservation).submitted
            }
            fun observed(state: String) = synchronized(commands) {
                current(s)
                inventoryObservation = InventoryObservation(offer, state, submitted)
            }
            if (request) observed("PENDING")
            try {
                val head = withProtocol(s, payload.bootstrap) { api, scope ->
                    val session = checkNotNull(payload.session)
                    if (request) api.negotiateRestrictedInventory(session, scope, ::guard)
                    else api.approvedInventory(session, scope, ::guard)
                }
                guard()
                if (CapabilityNegotiation.hasRestrictedAvailability(head.capabilities)) {
                    recordRestrictedHead(s, payload, head, ::guard)
                } else {
                    // Even a fresh GET can race the publisher. Only an explicit
                    // read after the grace period may offer another review.
                    observed(if (elapsed() - submitted >= 90_000L) "RETRY" else "PENDING")
                }
            } catch (e: AuthException) {
                // A refusal can arrive before the protocol's post-response
                // owner check. A stale reply must not change a pending review.
                guard()
                observed(when (e.reason) {
                    AuthFailure.ACCESS_DENIED, AuthFailure.CONFLICT -> "DECLINED"
                    else -> "PENDING"
                })
            }
        }
    }

    private fun recordRestrictedHead(s: LoginIntent, p: LoginPayload, head: CapabilitySnapshot,
                                     guard: (() -> Unit)? = null): Pair<LoginIntent, LoginPayload> {
        require(head.version in 1L..19L && CapabilityNegotiation.hasRestrictedAvailability(head.capabilities))
        val approved = p.copy(advertisedCapabilities = head.capabilities).requireBound(s)
        return recordAvailability(s, approved, guard).also { (ready, now) ->
            check(CapabilityNegotiation.hasRestrictedAvailability(now.advertisedCapabilities) &&
                journal.hasRestrictedNetBird(ready))
        }
    }

    private fun observeDeviceCapabilities(s:LoginIntent,p:LoginPayload,protocol:AuthProtocol,scope:IdentityScope,
                                          observeOverlay:Boolean=false):Pair<LoginIntent,LoginPayload> {
        if (CapabilityNegotiation.hasRestrictedAvailability(p.advertisedCapabilities)) {
            check(journal.hasRestrictedNetBird(s))
            return s to p
        }
        // A foreground refresh can recover a previously approved extended
        // head. Reading it never proposes new capabilities or reserves a key.
        if (observeOverlay && s.overlayNamespaces.isNotEmpty()) {
            val snapshot=protocol.approvedInventory(checkNotNull(p.session),scope)
            current(s)
            if(CapabilityNegotiation.hasRestrictedAvailability(snapshot.capabilities)) {
                return recordRestrictedHead(s,p,snapshot)
            }
        }
        val declaredModules=p.advertisedCapabilities?.filterNot {it==CapabilityNegotiation.CELLULAR_DETECTION}
        val supported=IdentityOperation.supportedCapabilities
        if(declaredModules==CapabilityNegotiation.canonical(supported))return s to p
        val declared=protocol.negotiateCapabilities(checkNotNull(p.session),supported,scope,
            awaitingAssignment=s.phase==LoginPhase.PROVISIONING) ?: return s to p
        if(declared==p.advertisedCapabilities)return s to p
        return recordAvailability(s,p.copy(advertisedCapabilities=declared))
    }
    private fun recordAvailability(s:LoginIntent,approved:LoginPayload,guard:(()->Unit)?=null):Pair<LoginIntent,LoginPayload> {
        val stopped: ((LoginIntent) -> Unit)? = guard?.let { checkOwner -> { _: LoginIntent -> checkOwner() } }
        val ready=protect(s,approved,stopped) {hash->LoginRecovery.capabilitiesRecorded(s,s.generation,hash)}
        val payload=committedPayload(ready)
        // A metadata-only write keeps the lease and its activation ticket.
        journal.readAssignmentWithExpiry(ready)?.let { selected ->
            val prepared=assignedRuntime.prepare(ready,payload,selected.state,subscriptionUntilMs=selected.subscriptionUntilMs)
            synchronized(commands) {current(ready);assignedRuntime.publish(prepared)}
        }
        return ready to payload
    }
    private fun handleSessionFailure(reason:AuthFailure) {synchronized(commands) {
        val s=journal.snapshot();current(s)
        val registeredExchange=s.reauthRevision>0 && s.phase in setOf(LoginPhase.EXCHANGING,LoginPhase.AUTHENTICATED,LoginPhase.ENROLLING)
        if(!registeredExchange && s.phase !in setOf(LoginPhase.INVITING,LoginPhase.PROVISIONING,LoginPhase.POLICY_CACHED,LoginPhase.REFRESHING))return
        // Local credential expiry does not revoke a separately signed offline permit.
        if(reason==AuthFailure.SESSION_EXPIRED && assignedRuntime.status(s).optBoolean("runtimeAuthorized"))return
        reauthenticate(s)
    }}
    private fun reauthenticate(s:LoginIntent) {synchronized(commands) {
        runCatching { journal.clearOfflineReauth(s) }
        clearOverlays();assignedRuntime.clear();commit(s,LoginRecovery.needsReauthentication(s,s.generation));browser=null;policyChanged()
    }}

    private fun restoreOfflineReauth(s: LoginIntent, bootstrap: Bootstrap): Boolean {
        val prepared = runCatching {
            val continuation = journal.readOfflineReauth(s) ?: return false
            val assignment = checkNotNull(journal.readOfflineAssignment(s))
            val thumbprint = Identity.thumbprint(DeviceKey.open(s.keyAlias).publicKey)
            val permit = continuation.permit(s, assignment, bootstrap, thumbprint, boot(), elapsed())
            assignedRuntime.prepareOffline(s, assignment, permit, bootstrap.roots)
        }.getOrNull() ?: return false
        synchronized(commands) { current(s);assignedRuntime.publish(prepared) }
        policyChanged()
        return true
    }

    private class OfflineReauthStagingUnavailable : Exception()

    private fun stageOfflineReauth(s: LoginIntent, next: LoginIntent, continuation: OfflineReauthContinuation) {
        try {
            journal.stageOfflineReauth(s, next, continuation)
        } catch (_: LoginStorageException) {
            runCatching { journal.clearOfflineReauth(s) }
            throw OfflineReauthStagingUnavailable()
        }
    }

    private fun expireOfflineBrowser(s: LoginIntent, payload: LoginPayload): Boolean {
        val pending = payload.pending ?: return false
        val next = LoginRecovery.needsReauthentication(s, s.generation)
        val continuation = runCatching {
            journal.readOfflineReauth(s)?.afterBrowserExpiry(s, pending, next, boot(), elapsed())
        }.getOrNull() ?: return false
        try {
            state().serialized {synchronized(commands) {
                current(s);noVpn()
                stageOfflineReauth(s, next, continuation)
                commit(s, next)
                browser = null
            }}
        } catch (_: OfflineReauthStagingUnavailable) {
            val ordinary = protect(s,payload,beforeStoppedCommit={}) { hash -> next.copy(protectedHash=hash) }
            synchronized(commands) {current(ordinary);clearOverlays();assignedRuntime.clear();browser=null}
            policyChanged()
            return true
        }
        restoreOfflineReauth(next, payload.bootstrap)
        return true
    }

    internal fun finishLocalBrowserExpiry(generation: Long, revision: Long): Boolean {
        val expected = journal.snapshot()
        return submitIfIdle(admit={
            expected.generation == generation && expected.revision == revision && expected.phase == LoginPhase.BROWSER &&
                LoginRecovery.canReauthenticate(expected) && journal.isCurrent(expected) && browserCurrent(expected) == false
        }) {
            current(expected)
            // An offline continuation is optional. Resolve the expired attempt even
            // without a usable lease, just as recovery after a process restart does.
            if (!expireOfflineBrowser(expected, payload(expected))) {
                state().serialized { synchronized(commands) {
                    current(expected)
                    noVpn()
                    reauthenticate(expected)
                } }
            }
        }
    }

    private fun resumeWorker(initial:LoginIntent, retryPath: RefreshPath? = null, observeOverlay:Boolean=false,
                             restoringTrial:Boolean=false) {
        var s=initial
        if(s.phase in setOf(LoginPhase.PROVISIONING,LoginPhase.ENROLLING))lastAssignmentFetch=elapsed()
        val p=payload(s)
        if(s.phase==LoginPhase.NEEDS_REAUTH && restoreOfflineReauth(s,p.bootstrap))return
        if(s.phase in setOf(LoginPhase.POLICY_CACHED,LoginPhase.REFRESHING)) {
            var assignment=journal.readAssignment(s)
            if(assignment!=null) {
                if(assignment.journal.phase=="applying" && !assignedRuntime.contains(s,assignment)) {
                    assignment=Assignments.abort(assignment,s,p,"interrupted_activation")
                    s=persistAssignment(s,p,assignment)
                    prepareOverlays(s,p,assignment,network=false);s=journal.snapshot();current(s)
                } else {
                    prepareOverlays(s,p,assignment,network=false);s=journal.snapshot();current(s)
                    // Overlay recovery may itself advance the trusted clock.
                    // Publish the current assignment and its own optional label.
                    val selected=checkNotNull(journal.readAssignmentWithExpiry(s))
                    val prepared=assignedRuntime.prepare(s,p,selected.state,subscriptionUntilMs=selected.subscriptionUntilMs)
                    synchronized(commands) {current(s);assignedRuntime.publish(prepared)}
                    initialAssignment.settled()
                    policyChanged()
                }
            }
        }
        // A pending restore must not depend on a working network. Normal
        // assignment polling resumes under service ownership after recovery.
        if (restoringTrial) return
        // Keep the installed same-boot permit under its own deadline. The
        // immutable stale record also forbids session replay after recreation.
        if(refreshReplayExpired(s)) {
            val revision=s.generation to s.revision
            if(observedStaleRefresh!=revision) {
                observedStaleRefresh=revision
                observeRegisteredRefresh(s, Outcome.REPLAY_EXPIRED, AuthFailure.REFRESH_REPLAY_EXPIRED)
            }
            return
        }
        when(LoginRecovery.resume(s,true,true,boot(),elapsed(),p.pending,p.user?.time?.boot?:p.session?.time?.boot?: -1)) {
            LoginResume.RETRY_INVITATION->resumeInvitation(s,p)
            LoginResume.BROWSER->synchronized(commands) {current(s);browser=s.generation to Identity.authorization(browserProfile(s,p),checkNotNull(p.pending),p.registration!=null)}
            LoginResume.AUTHENTICATED,LoginResume.RETRY_CLEANUP,LoginResume.RETRY_ENROLLMENT->withProtocol(s,p.bootstrap) {protocol,scope->provision(s,p,protocol,scope)}
            LoginResume.SESSION,LoginResume.REANCHOR_SESSION,LoginResume.RETRY_REFRESH->withProtocol(s,p.bootstrap) {protocol,scope->
                resumeSession(s,p,protocol,scope,retryPath=retryPath,observeOverlay=observeOverlay)
            }
            else->{
                if(s.phase==LoginPhase.BROWSER && expireOfflineBrowser(s,p))return
                if(s.phase==LoginPhase.REFRESHING)
                    observeRegisteredRefresh(s, Outcome.LOCAL_PRECONDITION, AuthFailure.REAUTHENTICATE)
                reauthenticate(s)
            }
        }
    }
    fun retry(expectedGeneration:Long) {submit {
        val s=journal.snapshot();require(s.generation==expectedGeneration)
        when(s.phase) {
            LoginPhase.RESERVED->if(s.method=="invite"){val retired=commit(s,LoginRecovery.cancel(s,s.generation));retire(retired)}else prepareBrowser(s,bootstrap())
            LoginPhase.RETIRING->retire(s)
            LoginPhase.SIGNED_OUT->Unit
            else->resumeWorker(s)
        }
    }}
    /** Compare the reviewed account before the caller changes VPN intent. */
    internal fun cancelReviewed(generation:Long, revision:Long, stopVpn:()->Unit):Boolean = synchronized(commands) {
        val current = journal.snapshot()
        if (current.generation != generation || current.revision != revision ||
            current.phase in setOf(LoginPhase.SIGNED_OUT, LoginPhase.RETIRING)) return@synchronized false
        stopVpn()
        cancel()
        true
    }

    /** Caller serializes this with VPN Stop. No network/Keystore wait is on this path. */
    fun cancel():LoginIntent = synchronized(commands) {
        interruptedRefresh = null
        diagnosticRequest?.let(::closeDiagnosticRequest)
        supportStatus?.let(::closeSupportStatus)
        clearRouteFailureHistory()
        commandEpoch++;inventoryOffer=null;inventoryObservation=null;browser=null;chatTicket=null;invitePreview=null;invitePresentation=null;val previous=cached;cached=null;activationDelivery=null;panelHint=null;panelPoll=null;deviceSourcePollAfter=0;deviceSourceAuthority=null;clearOverlays();assignedRuntime.clear();discardQueued();policyChanged()
        telemetryAuthority=null;selectionGrant=null;nextTelemetryElapsed=0;nextRuntimeElapsed=0;cancelTechnicalTelemetry()
        // Even unreadable storage must not leave an in-memory operation/network request active.
        activeScope?.cancel()
        val s=try {journal.snapshot()} catch(e:Exception) {
            val aliases=listOfNotNull(previous?.first?.keyAlias,workingAlias.takeIf {it.isNotEmpty()}).distinct()
            if(aliases.isNotEmpty())submit {noVpn();aliases.forEach(DeviceKey::deleteOwned);eraseTechnicalTelemetryOnRetirement();throw LoginStorageException(LoginStorageFailure.CORRUPT)}
            throw e
        }
        val next=LoginRecovery.cancel(s,s.generation)
        if(s.phase !in setOf(LoginPhase.SIGNED_OUT,LoginPhase.RETIRING))cancelledGeneration=s.generation
        val retiring=try {if(next==s)s else journal.commit(s,next)} catch(e:Exception) {
            // If disk persistence failed, the old private key must still become unusable. Keep
            // public recovery metadata; never report a durable successful logout in this case.
            if(s.keyAlias.isNotEmpty())submit {noVpn();DeviceKey.deleteOwned(s.keyAlias);eraseTechnicalTelemetryOnRetirement();throw LoginStorageException(LoginStorageFailure.UNAVAILABLE)}
            throw e
        } finally {activeScope?.cancel()}
        if(retiring.generation!=s.generation) {
            unlinkObservation=if(s.maybeRegistered)UnlinkObservation(retiring.generation,UnlinkResult.LOCAL_ONLY,pendingCleanup=true) else null
        }
        if(retiring.phase==LoginPhase.RETIRING)submit {retire(retiring,previous)}
        retiring
    }
    private fun retire(expected:LoginIntent,previous:Pair<LoginIntent,LoginPayload>?=null) {
        // Cancel already fenced the runtime view and persisted Off. Native death/lock release
        // must precede key retirement acknowledgement; keep the UI responsive while it drains.
        val deadline=elapsed()+10_000
        while(true) {
            current(expected)
            if(runCatching {noVpn();NativeRetirement.released(context)}.getOrDefault(false))break
            check(elapsed()<deadline) {"native_retirement_pending"};Thread.sleep(100)
        }
        var s=expected
        val vaultArea=if(namespace=="device-login-v1")"managed-overlay-v1" else namespace
        val sdkStorage=overlaySdkStorage()
        for(owned in expected.retiringOverlays) {
            current(s)
            val vault=OverlayVault(context,owned,{false},{Long.MAX_VALUE},vaultArea)
            val record=vault.snapshot()
            fun allowed()=runCatching{current(s);noVpn();true}.getOrDefault(false)
            if(record==null)check(sdkStorage.retire(owned,null,::allowed))
            else {
                var ownedRecord=record
                if(ownedRecord.phase!=io.syn443.identity.OverlayPhase.RETIRED) {
                    if(ownedRecord.phase!=io.syn443.identity.OverlayPhase.RETIRING)ownedRecord=vault.retiring(ownedRecord)
                    val retiring=ownedRecord
                    check(vault.finishRetirement(retiring){sdkStorage.retire(owned,retiring.identityEvidence.takeIf{it.isNotEmpty()},::allowed)})
                    ownedRecord=checkNotNull(vault.snapshot())
                }
                check(vault.removeRetired(ownedRecord))
            }
            current(s);noVpn()
            s=commit(s,LoginRecovery.overlayRetired(s,s.generation,owned,true,true,true))
        }
        eraseTechnicalTelemetryOnRetirement()
        if(namespace=="device-login-v1")io.syn443.android.chat.ChatOutbox.erase(context)
        check(journal.eraseRetired(s))
        val session=previous?.second?.session
        if(previous!=null && session!=null && previous.first.keyAlias in s.retiringAliases) {
            val scope=IdentityScope()
            try {
                previous.second.requireBound(previous.first)
                synchronized(commands) {current(s);check(activeScope==null);activeScope=scope}
                val protocol=AuthProtocol(previous.second.bootstrap,DeviceKey.open(previous.first.keyAlias),
                    exchange(s.generation,previous.second.bootstrap,true),::boot,::elapsed)
                protocol.revoke(IdentityOperation.revoke(),session,scope)
                val tomb=RegistrationTombstone(previous.first.ownerTag,previous.first.thumbprint)
                synchronized(commands) {
                    s=commit(s,LoginRecovery.serverRevoked(s,s.generation,tomb))
                    unlinkObservation=UnlinkObservation(s.generation,UnlinkResult.REVOKED)
                }
            } catch(_:Exception) {
                // Unknown/offline results retain the public tombstone for a fresh owner login.
            } finally {scope.cancel();synchronized(commands) {if(activeScope===scope)activeScope=null}}
        }
        val pendingInvite=previous?.second?.invitation
        if(previous!=null && pendingInvite!=null && previous.first.keyAlias in s.retiringAliases) {
            val scope=IdentityScope()
            try {
                previous.second.requireBound(previous.first)
                synchronized(commands){current(s);check(activeScope==null);activeScope=scope}
                val protocol=InvitationProtocol(previous.second.bootstrap,DeviceKey.open(previous.first.keyAlias),exchange(s.generation,previous.second.bootstrap,true),::boot,::elapsed)
                val time=protocol.time(scope,pendingInvite.time)
                val claimed=pendingInvite.reply?:protocol.claim(pendingInvite.claim,time,scope)
                protocol.abandon(InvitationOperation.mutation("abandon",claimed.state.id),claimed,time,scope)
                val tomb=RegistrationTombstone(previous.first.ownerTag,previous.first.thumbprint)
                if(tomb in s.tombstones)synchronized(commands) {
                    s=commit(s,LoginRecovery.serverRevoked(s,s.generation,tomb))
                    // Abandoning an invitation is not proof of a device revoke.
                    unlinkObservation=UnlinkObservation(s.generation,UnlinkResult.LOCAL_ONLY)
                }
            }catch(_:Exception){ /* Unknown server outcome keeps a registration tombstone when needed. */ }
            finally {scope.cancel();synchronized(commands){if(activeScope===scope)activeScope=null}}
        }
        for(alias in expected.retiringAliases) {
            DeviceKey.deleteOwned(alias)
            s=commit(s,LoginRecovery.retired(s,s.generation,alias,true,true))
        }
        workingAlias=""
    }
    internal fun shutdownTest() {
        require(testExchange!=null && namespace.startsWith("test-") && io.syn443.android.BuildConfig.DEBUG)
        check(pendingCommands.get()==0);clearOverlays();worker.shutdownNow();http.close()
    }
}
