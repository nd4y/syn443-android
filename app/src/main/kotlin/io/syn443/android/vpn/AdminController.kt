package io.syn443.android.vpn

import android.app.Application
import android.app.KeyguardManager
import android.content.Context
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.provider.Settings
import io.syn443.android.admin.AdminInviteCommand
import io.syn443.android.admin.AdminInviteView
import io.syn443.android.admin.AdminInvitationIpc
import io.syn443.android.admin.AdminReadAction
import io.syn443.android.admin.AdminRevocationIpc
import io.syn443.android.admin.editorDigest
import io.syn443.android.support.DiagnosticWindowSendFence
import io.syn443.identity.*
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/** Controller-process administrative owner. Credentials and browser attempts never survive this process. */
internal class AdminController private constructor(private val context:Application,private val namespace:String,
    private val test:TestDependencies?=null) {
    private class TestDependencies(val encryptionAlias:String,val source:()->AdminDeviceContext?,
        val exchange:IdentityExchange,val boot:()->Int,val elapsed:()->Long,
        val refreshDiscovery:(()->AdminDeviceContext?)?,val editorStore:(()->AdminEditorStore)?,
        val serviceSource:((AdminServiceEntry)->AdminDeviceContext?)?)
    companion object {
        @Volatile private var instance:AdminController?=null
        @Synchronized fun get(context:Context):AdminController {
            check(Application.getProcessName()==context.packageName+":controller") {"admin_controller_process_required"}
            return instance ?: AdminController(context.applicationContext as Application,"admin-login-v1").also {instance=it}
        }
        internal fun isolatedForTest(context:Context,namespace:String,encryptionAlias:String,
            source:()->AdminDeviceContext?,exchange:IdentityExchange,boot:()->Int,elapsed:()->Long,
            refreshDiscovery:(()->AdminDeviceContext?)?=null,editorStore:(()->AdminEditorStore)?=null,
            serviceSource:((AdminServiceEntry)->AdminDeviceContext?)?=null):AdminController {
            require(io.syn443.android.BuildConfig.DEBUG && android.os.Build.HARDWARE in setOf("ranchu","goldfish") &&
                namespace.matches(Regex("test-[a-z0-9-]{1,43}")) &&
                encryptionAlias.matches(Regex("syn443-admin-store-test-[A-Za-z0-9_-]{43}")))
            return AdminController(context.applicationContext as Application,namespace,
                TestDependencies(encryptionAlias,source,exchange,boot,elapsed,refreshDiscovery,editorStore,serviceSource))
        }
        private val operationID=Regex("[a-f0-9]{32}")
        private val digest=Regex("[A-Za-z0-9_-]{43}")
    }
    private enum class Phase { INITIALIZING, SIGNED_OUT, STARTING, BROWSER, AUTHENTICATED, REAUTHENTICATE, UNAVAILABLE }
    // The same immutable choice is captured by discovery, transport and the in-memory owner.
    // Never infer a different source from whatever happens to be available on a later check.
    private class LoginBinding(val service: AdminServiceEntry?, selected: AdminDeviceContext) {
        val source = selected.binding
        val discovery = selected.discovery.binding
    }
    private class Owner(val record:AdminKeyRecord,val binding:LoginBinding,
        val protocol:AdminProtocol,val issuer:AdminIssuerState,val pending:AdminPending,val browser:String,
        val tokenPosts:AtomicInteger,var session:AdminSession?=null) {
        val generation:Long get()=record.generation
    }
    private class Mailbox(val id:String,val generation:Long,var createdAt:Long,var expiresAt:Long,
        var state:String="pending",var reason:String="",var body:ByteArray=ByteArray(0),
        var review:RevocationReview?=null, val inviteScreen:String="", var invitation:InvitationReview?=null,
        val trialScreen: AdminTrialScreen? = null)
    private class InvitationReview(
        val epoch: Long, val admin: Owner, val session: AdminSession, val screen: String,
        val created: Long, val until: Long, val draft: AdminInvitationIssue? = null,
        val snapshot: AdminInvitationSnapshot? = null,
    ) {
        val handle = java.util.UUID.randomUUID().toString().replace("-", "")
    }
    private class RevocationReview(
        val epoch: Long, val admin: Owner, val session: AdminSession, val status: AdminRevocationStatus,
        val created: Long, val until: Long, val handle: String,
    )
    private class BrowserTicket(val id:String,val generation:Long,val epoch:Long,var createdAt:Long,var expiresAt:Long,
        var state:String="pending",var reason:String="",var url:String?=null)
    private class AdvisoryReview(
        val id: String, val epoch: Long, val admin: Owner, val session: AdminSession, val screen: IBinder,
        val foreground: DiagnosticWindowSendFence, val deadline: Long,
    ) {
        val confirmation = RouteAdvisoryResetMailbox()
        var candidates = emptyList<RouteAdvisoryTarget>()
        var state = "pending"
        var reason = ""
        var transport: IdentityScope? = null
    }
    class BrowserResult internal constructor(val state:String,val reason:String,val url:String?=null,val expiresAtElapsedMs:Long=0) {
        override fun toString()="AdminBrowserResult(state=$state, [redacted])"
    }
    class ReadResult internal constructor(val state:String,val reason:String,body:ByteArray=ByteArray(0)) {
        private val bytes=body.copyOf()
        fun bodyBytes():ByteArray=bytes.copyOf()
        override fun toString()="AdminReadResult(state=$state, [redacted])"
    }
    private val commands=Any()
    private val worker=ThreadPoolExecutor(1,1,30,TimeUnit.SECONDS,ArrayBlockingQueue(1),
        {r->Thread(r,"syn443-admin").apply {isDaemon=true}},ThreadPoolExecutor.AbortPolicy()).apply {allowCoreThreadTimeOut(true)}
    private val http=BoundedHttp()
    private val journal by lazy {test?.let {AdminKeyJournal.isolatedForTest(context,namespace,it.encryptionAlias)}
        ?:AdminKeyJournal(context,namespace)}
    private var phase=Phase.INITIALIZING
    private var reason=""
    private var generation=0L
    private var epoch=0L
    private var busy=true
    private var owner:Owner?=null
    // A RAM view may be retired freely; its encrypted outbox must survive logout.
    private var editorCoordinator:AdminEditorCoordinator?=null
    private var activeScope:IdentityScope?=null
    private var activeRead=""
    private var activeBrowser=""
    private var mailbox:Mailbox?=null
    private var browserTicket:BrowserTicket?=null
    private var advisoryReview: AdvisoryReview? = null
    private var invitationReview: InvitationReview? = null
    private val expireInvitation = Runnable {
        synchronized(commands) {
            val current = invitationReview
            if (current != null && !validInvitation(current, elapsed())) invitationReview = null
        }
    }
    private val expireInviteResult = Runnable {
        synchronized(commands) {
            val current = mailbox
            if (current != null && current.inviteScreen.isNotEmpty() &&
                elapsed() !in current.createdAt..current.expiresAt) clearMailbox()
        }
    }
    private var revocationReview: RevocationReview? = null
    private val expireReview = Runnable {
        synchronized(commands) {
            val review = revocationReview
            if (review != null && elapsed() !in review.created until review.until) revocationReview = null
        }
    }
    private val uiDeadline by lazy { Handler(Looper.getMainLooper()) }
    private var retirementRequested=false
    private var retirementPhase=Phase.REAUTHENTICATE
    private var retirementReason="REAUTHENTICATE"
    private val trialObservation = AdminTrialObservation()
    private val pendingTrial = AdminTrialPending<LocalTrialOffer>(::elapsed)
    private val offerTimer = java.util.concurrent.atomic.AtomicReference<Any?>()
    init {enqueue {recover()}}
    private fun elapsed()=test?.elapsed?.invoke() ?:SystemClock.elapsedRealtime()
    private fun boot()=test?.boot?.invoke() ?:Settings.Global.getInt(context.contentResolver,Settings.Global.BOOT_COUNT,0)
    private fun source(service: AdminServiceEntry?): AdminDeviceContext? {
        if (service != null) {
            if (test != null) return test.serviceSource?.invoke(service)
            return LoginController.get(context).adminServiceContext(service)
        }
        if (test != null) return test.source()
        return LoginController.get(context).adminDiscoveryContext()
    }
    private fun current(expected:Long)=synchronized(commands) {epoch==expected && !retirementRequested}
    private fun requireCurrent(expected:Long) {
        if(!current(expected))throw AdminException(AdminFailure.CANCELLED)
        synchronized(commands) {
            if(activeRead.isNotEmpty() && mailbox?.let {it.id==activeRead && it.generation==generation && elapsed() in it.createdAt..it.expiresAt}!=true)
                throw AdminException(AdminFailure.CANCELLED)
            if(activeBrowser.isNotEmpty() && browserTicket?.let {it.id==activeBrowser && it.generation==generation && it.epoch==expected}!=true)
                throw AdminException(AdminFailure.CANCELLED)
        }
    }
    private fun context(expected:Long,binding:LoginBinding):AdminDeviceContext {
        requireCurrent(expected)
        val selected=source(binding.service) ?:throw AdminException(AdminFailure.REAUTHENTICATE)
        if(selected.binding!=binding.source || selected.discovery.binding!=binding.discovery)throw AdminException(AdminFailure.REAUTHENTICATE)
        requireCurrent(expected)
        return selected
    }
    private fun publishRecord(record:AdminKeyRecord)=synchronized(commands) {generation=maxOf(generation,record.generation)}
    private fun clearMailbox() {
        mailbox?.let {
            it.trialScreen?.close()
            if (it.inviteScreen.isNotEmpty()) uiDeadline.removeCallbacks(expireInviteResult)
            it.body.fill(0)
        }
        mailbox=null
    }
    private fun clearInvitation() {
        if (invitationReview != null) uiDeadline.removeCallbacks(expireInvitation)
        invitationReview = null
    }

    private fun validInvitation(review: InvitationReview, now: Long) =
        phase == Phase.AUTHENTICATED && !retirementRequested && epoch == review.epoch &&
            owner === review.admin && review.admin.session === review.session &&
            now in review.created until review.until

    /** A cancelled read never leaves an actionable invitation review. */
    fun receiveInvitation(id: String, expectedGeneration: Long, screen: String, handle: String): Boolean =
        synchronized(commands) {
            val ticket = mailbox ?: return false
            val review = ticket.invitation ?: return false
            if (ticket.id != id || ticket.state != "done" || ticket.generation != generation ||
                generation != expectedGeneration || ticket.inviteScreen != screen ||
                review.screen != screen || review.handle != handle) return false
            val now = elapsed()
            clearMailbox()
            if (now !in ticket.createdAt..ticket.expiresAt || !validInvitation(review, now)) return false
            clearInvitation()
            if (!uiDeadline.postDelayed(expireInvitation, review.until - now)) return false
            invitationReview = review
            true
        }

    fun discardInvitation(expectedGeneration: Long, screen: String): Boolean {
        val active = synchronized(commands) {
            if (expectedGeneration != generation || !operationID.matches(screen)) return false
            val review = invitationReview?.takeIf { it.screen == screen }
            val ticket = mailbox?.takeIf { it.inviteScreen == screen && it.generation == generation }
            if (review == null && ticket == null) return false
            if (review != null) clearInvitation()
            if (ticket != null) clearMailbox()
            if (ticket?.id == activeRead) activeScope else null
        }
        active?.cancel()
        return true
    }
    private fun clearBrowser() {browserTicket?.url=null;browserTicket=null}
    private fun clearRevocation() {
        if (revocationReview != null) uiDeadline.removeCallbacks(expireReview)
        revocationReview = null
    }

    /** Explicit handoff, separate from ordinary read cancellation. Never retain a server request ID in the UI. */
    fun receiveRevocation(id: String, expectedGeneration: Long, handle: String): Boolean = synchronized(commands) {
        val ticket = mailbox ?: return false
        val review = ticket.review ?: return false
        if (generation != expectedGeneration || ticket.generation != generation || ticket.id != id ||
            ticket.state != "done" || review.handle != handle) return false
        val now = elapsed()
        clearMailbox()
        if (now !in ticket.createdAt..ticket.expiresAt || !currentRevocation(review, now)) return false
        clearRevocation()
        if (!uiDeadline.postDelayed(expireReview, review.until - now)) return false
        revocationReview = review
        true
    }

    fun discardRevocation(expectedGeneration: Long, handle: String): Boolean = synchronized(commands) {
        if (generation != expectedGeneration || revocationReview?.handle != handle) return false
        clearRevocation()
        true
    }

    private fun currentRevocation(review: RevocationReview, now: Long) =
        phase == Phase.AUTHENTICATED && !retirementRequested && epoch == review.epoch &&
            owner === review.admin && review.admin.session === review.session &&
            review.status.controlAccess == "active" && review.status.reviewUntilElapsedMs == review.until &&
            now in review.created until review.until

    private fun clearAdvisory() {
        val review = advisoryReview ?: return
        advisoryReview = null
        review.confirmation.revoke(review)
        review.transport?.cancel()
        runCatching { review.foreground.close() }
        review.candidates = emptyList()
    }
    private fun currentAdvisory(review: AdvisoryReview): Boolean =
        advisoryReview === review && !retirementRequested && phase == Phase.AUTHENTICATED &&
            epoch == review.epoch && owner === review.admin && review.admin.session === review.session &&
            elapsed() < review.deadline && review.screen.isBinderAlive && review.foreground.open() &&
            context.getSystemService(KeyguardManager::class.java)?.isDeviceLocked == false

    /** The local preview can only come from the handler of an already running route. */
    fun advisoryStart(id: String, expectedGeneration: Long, screen: IBinder, input: ParcelFileDescriptor): Boolean {
        val foreground = DiagnosticWindowSendFence(input)
        val review = synchronized(commands) {
            if (advisoryReview?.let(::currentAdvisory) == false) clearAdvisory()
            val now = elapsed()
            val signedIn = owner
            val session = signedIn?.session
            if (!operationID.matches(id) || busy || retirementRequested || phase != Phase.AUTHENTICATED ||
                generation != expectedGeneration || signedIn == null || session == null || advisoryReview != null ||
                !screen.isBinderAlive || !foreground.open() || now !in 0..Long.MAX_VALUE - 30_000 ||
                session.accessUntilElapsedMs <= now) {
                runCatching { foreground.close() }
                return false
            }
            AdvisoryReview(id, epoch, signedIn, session, screen, foreground,
                minOf(now + 30_000, session.accessUntilElapsedMs)).also { accepted ->
                advisoryReview = accepted
                try {
                    foreground.watch { synchronized(commands) { if (advisoryReview === accepted) clearAdvisory() } }
                } catch (_: Exception) {
                    clearAdvisory()
                    return false
                }
                uiDeadline.postDelayed({ synchronized(commands) { if (advisoryReview === accepted) clearAdvisory() } },
                    accepted.deadline - now)
            }
        }
        if (LifecycleAccess.advisoryTargets { targets ->
                synchronized(commands) {
                    if (!currentAdvisory(review)) return@synchronized
                    review.candidates = targets.take(16)
                    review.state = if (review.candidates.isEmpty()) "unavailable" else "preview"
                }
            }) return true
        synchronized(commands) { if (advisoryReview === review) clearAdvisory() }
        return false
    }

    fun advisoryView(id: String, expectedGeneration: Long, screen: IBinder): JSONObject = synchronized(commands) {
        val review = advisoryReview?.takeIf { it.id == id && generation == expectedGeneration && it.screen === screen }
        if (review == null || !currentAdvisory(review)) return@synchronized JSONObject().put("state", "unavailable")
        JSONObject().put("state", review.state).apply {
            if (review.reason.isNotEmpty()) put("reason", review.reason)
            if (review.state == "preview") put("routes", JSONArray(review.candidates.mapIndexed { index, target ->
                JSONObject().put("index", index).put("label", target.route.label).put("hops", target.route.hops)
            }))
        }
    }

    fun advisoryConfirm(id: String, expectedGeneration: Long, screen: IBinder, index: Int): Boolean {
        val (review, target, request) = synchronized(commands) {
            val selected = advisoryReview?.takeIf {
                it.id == id && generation == expectedGeneration && it.screen === screen &&
                    it.state == "preview" && currentAdvisory(it)
            } ?: return false
            if (busy) return false
            val target = selected.candidates.getOrNull(index) ?: return false
            val binding = target.review(selected, selected.session)
            val boot = boot()
            val now = elapsed()
            val preview = selected.confirmation.prepare(binding, boot, now) ?: return false
            val request = selected.confirmation.confirm(preview, binding, boot, now) ?: return false
            selected.state = "authorizing"
            selected.candidates = emptyList()
            busy = true
            Triple(selected, target, request)
        }
        fun finish(applied: Boolean, reason: String = "") = synchronized(commands) {
            if (currentAdvisory(review)) {
                review.state = when { applied -> "done"; reason.isNotEmpty() -> "failed"; else -> "unavailable" }
                review.reason = reason
                review.confirmation.abandon(request)
            }
        }
        return enqueue {
            try {
                withScope(review.epoch) { scope ->
                    synchronized(commands) {
                        if (!currentAdvisory(review)) throw AdminException(AdminFailure.CANCELLED)
                        review.transport = scope
                    }
                    val admin = review.admin
                    context(review.epoch, admin.binding)
                    val receipt = admin.protocol.authorizeRouteAdvisoryReset(request, review.session, scope)
                    context(review.epoch, admin.binding)
                    val posted = LifecycleAccess.applyAdvisoryReset(target, { effect ->
                        synchronized(commands) {
                            if (!currentAdvisory(review)) return@synchronized false
                            val binding = target.review(review, review.session)
                            review.foreground.applyIfOpenAfter(
                                authorize = { review.confirmation.consume(receipt, binding, boot(), elapsed()) },
                                effect = effect,
                            )
                        }
                    }, { applied -> finish(applied) })
                    if (!posted) finish(false)
                }
            } catch (error: Exception) {
                finish(false, finite(error))
            }
        }
    }
    private fun closeSession(value:Owner?) {
        val session=value?.session ?:return
        try {value.protocol.logout(session)}catch(_:Exception) { /* Epoch and durable retirement still fence this owner. */ }
    }
    private fun requestRetirement(expected:Long,why:String) {
        val retired=synchronized(commands) {
            if(epoch!=expected)return
            epoch++;retirementRequested=true;retirementPhase=Phase.REAUTHENTICATE;retirementReason=why
            phase=Phase.REAUTHENTICATE;reason=why;clearMailbox();clearBrowser();clearAdvisory();clearRevocation();clearInvitation();clearPendingTrial()
            owner to activeScope
        }
        closeSession(retired.first);retired.second?.cancel()
    }
    /** No alias discovery, device mutation, network call or credential recovery. */
    private fun retireJournal() {
        var record=journal.read();publishRecord(record)
        if(record.phase in setOf(AdminKeyPhase.RESERVED,AdminKeyPhase.BROWSER,AdminKeyPhase.AUTHENTICATED)) {
            record=journal.commit(record,record.copy(revision=record.revision+1,generation=record.generation+1,phase=AdminKeyPhase.RETIRING))
            publishRecord(record)
        }
        if(record.phase==AdminKeyPhase.RETIRING) {
            AdminKey.deleteOwned(record.alias)
            record=journal.commit(record,record.copy(revision=record.revision+1,phase=AdminKeyPhase.SIGNED_OUT,alias=""))
            publishRecord(record)
        }
        check(record.phase==AdminKeyPhase.SIGNED_OUT)
    }
    private fun recover() {
        val record=journal.read();publishRecord(record)
        if(record.phase==AdminKeyPhase.SIGNED_OUT)synchronized(commands) {phase=Phase.SIGNED_OUT;reason=""}
        else synchronized(commands) {
            if(!retirementRequested) {
                retirementRequested=true;retirementPhase=Phase.REAUTHENTICATE;retirementReason="PROCESS_RECREATED"
                phase=Phase.REAUTHENTICATE;reason="PROCESS_RECREATED"
            }
        }
    }
    private fun finite(error:Exception)=when(error) {
        is AdminException->error.reason.name
        is AdminKeyStorageException->"STORAGE_"+error.reason.name
        is DeliveryException->if(error.reason==DeliveryFailure.CANCELLED)"CANCELLED" else "TRANSPORT"
        else->"UNAVAILABLE"
    }
    private fun enqueue(action:()->Unit):Boolean=try {
        worker.execute {
            try {action()}catch(error:Exception) {
                synchronized(commands) {phase=Phase.UNAVAILABLE;reason=finite(error)}
            }finally {finishWorker()}
        }
        true
    }catch(_:Exception) {
        synchronized(commands) {busy=false;phase=Phase.UNAVAILABLE;reason="QUEUE_UNAVAILABLE"}
        false
    }
    private fun finishWorker() {
        val scope=synchronized(commands) {activeScope.also {activeScope=null}}
        scope?.cancel()
        while(true) {
            val retire=synchronized(commands) {
                if(retirementRequested)true else {busy=false;activeRead="";activeBrowser="";false}
            }
            if(!retire)return
            try {retireJournal()}catch(error:Exception) {
                synchronized(commands) {
                    owner=null;editorCoordinator=null
                    busy=false;activeRead="";activeBrowser="";phase=Phase.UNAVAILABLE;reason=finite(error)
                }
                return // Keep retirementRequested set: a new sign-in cannot bypass an unknown cleanup.
            }
            synchronized(commands) {
                owner=null;editorCoordinator=null;clearMailbox();clearBrowser();clearInvitation();clearPendingTrial();retirementRequested=false;phase=retirementPhase;reason=retirementReason
            }
        }
    }
    private fun <T> withScope(expected:Long,action:(IdentityScope)->T):T {
        val scope=IdentityScope()
        synchronized(commands) {requireCurrent(expected);check(activeScope==null);activeScope=scope}
        try {requireCurrent(expected);return action(scope)}
        finally {scope.cancel();synchronized(commands) {if(activeScope===scope)activeScope=null}}
    }
    private fun exchange(expected:Long,binding:LoginBinding,posts:AtomicInteger)=IdentityExchange {method,url,headers,body,child,maxBody->
        fun admitted() {context(expected,binding)}
        val metadata=context(expected,binding).discovery.metadata
        val oidc=metadata.issuer+"/protocol/openid-connect"
        val control=metadata.apiOrigin+"/v1/control/action"
        val reconciliation=metadata.apiOrigin+"/v1/control/configuration/reconcile"
        require(method=="GET" && url in setOf(metadata.issuer+"/.well-known/openid-configuration",oidc+"/certs") ||
            method=="POST" && url in setOf(oidc+"/token",control,reconciliation))
        if(url==reconciliation)require(maxBody==1_048_576 && body!=null && body.size in 1..524_288)
        require(headers.keys.none {it.equals("Origin",ignoreCase=true)})
        val physical=if(test==null)PhysicalIdentityRoute.capture(context) else null
        val route=physical?.let {owned->object:HttpRoute {
            override fun resolve(host:String)=owned.resolve(host)
            override fun bind(socket:java.net.Socket)=owned.bind(socket)
            override fun check() {admitted();owned.check()}
        }}
        if(method=="POST" && url.endsWith("/protocol/openid-connect/token"))posts.incrementAndGet()
        val reply=test?.exchange?.request(method,url,headers,body,child,maxBody)
            ?:if(url==reconciliation)http.configurationReconcile(metadata.apiOrigin,headers,checkNotNull(body),child,route=checkNotNull(route))
            else http.exchange(method,url,headers,body,child,maxBody=maxBody,route=checkNotNull(route),
                maxRequestBody=if(url==control)262_144 else 8192)
        admitted();reply
    }
    fun status():JSONObject=synchronized(commands) {JSONObject().put("generation",generation).put("phase",phase.name)
        .put("busy",busy).put("reason",reason)}
    /** Explicit administrative sign-in only. This anonymous metadata request is
     * never a VPN operation or a replacement for the pinned-root store verifier. */
    private fun loginDiscovery(expected:Long,service:AdminServiceEntry?):AdminDeviceContext {
        requireCurrent(expected)
        source(service)?.let {return it}
        // Only a device login may refresh metadata from its ordinary bootstrap.
        if(service!=null)throw AdminException(AdminFailure.REAUTHENTICATE)
        fun accepted(selected:AdminDeviceContext?):AdminDeviceContext {
            requireCurrent(expected)
            val current=source(null) ?:throw AdminException(AdminFailure.REAUTHENTICATE)
            if(selected==null || current.binding!=selected.binding || current.discovery.binding!=selected.discovery.binding)
                throw AdminException(AdminFailure.REAUTHENTICATE)
            requireCurrent(expected)
            return current
        }
        if(test!=null) {
            val refreshed=test.refreshDiscovery?.invoke()
            return accepted(refreshed)
        }
        val login=LoginController.get(context)
        val original=login.adminBootstrapContext() ?:throw AdminException(AdminFailure.REAUTHENTICATE)
        fun admitted() {
            requireCurrent(expected)
            val current=login.adminBootstrapContext() ?:throw AdminException(AdminFailure.REAUTHENTICATE)
            if(current.binding!=original.binding || current.bootstrap!=original.bootstrap)
                throw AdminException(AdminFailure.REAUTHENTICATE)
            requireCurrent(expected)
        }
        val target=original.bootstrap.apiOrigin+"/.well-known/syn443/bootstrap/"+original.bootstrap.serviceId
        val transport=IdentityExchange {method,url,headers,body,child,maxBody->
            admitted()
            require(method=="GET" && url==target && body==null && maxBody==BootstrapTrust.MAX_MANIFEST &&
                headers==mapOf("Accept" to "application/jose","Cache-Control" to "no-store"))
            val physical=PhysicalIdentityRoute.capture(context)
            val route=object:HttpRoute {
                override fun resolve(host:String)=physical.resolve(host)
                override fun bind(socket:java.net.Socket)=physical.bind(socket)
                override fun check() {admitted();physical.check()}
            }
            http.exchange(method,url,headers,null,child,maxBody=maxBody,route=route).also {admitted()}
        }
        val fetched=withScope(expected) {scope->AdminServiceDiscovery(original.bootstrap,transport).fetch(scope)}
        admitted()
        val selected=login.applyAdminDescriptor(original.binding,fetched.raw)
        return accepted(selected)
    }
    fun start(expectedGeneration:Long,service:AdminServiceEntry?=null):Boolean {
        val admitted=synchronized(commands) {
            if(busy || retirementRequested || generation!=expectedGeneration || phase !in setOf(Phase.SIGNED_OUT,Phase.REAUTHENTICATE))return false
            busy=true;phase=Phase.STARTING;reason="";clearMailbox();clearBrowser();epoch
        }
        return enqueue {
            try {
                requireCurrent(admitted)
                val binding=LoginBinding(service,loginDiscovery(admitted,service))
                require(digest.matches(binding.source));requireCurrent(admitted)
                val initial=journal.read();publishRecord(initial)
                check(initial.phase==AdminKeyPhase.SIGNED_OUT)
                val reserved=journal.commit(initial,initial.copy(revision=initial.revision+1,generation=initial.generation+1,
                    phase=AdminKeyPhase.RESERVED,alias=AdminKey.newAlias()))
                publishRecord(reserved)
                val key=AdminKey.createIfCurrent(reserved.alias) {current(admitted)} ?:throw AdminException(AdminFailure.CANCELLED)
                requireCurrent(admitted)
                val posts=AtomicInteger()
                val protocol=AdminProtocol.fromDiscovery({context(admitted,binding).discovery},key,
                    exchange(admitted,binding,posts),::boot,::elapsed)
                withScope(admitted) {scope->
                    val issuer=protocol.discover(scope);val pending=protocol.newPending(reserved.generation)
                    val browser=protocol.authorization(pending,reserved.generation)
                    requireCurrent(admitted)
                    val persisted=journal.commit(reserved,reserved.copy(revision=reserved.revision+1,phase=AdminKeyPhase.BROWSER))
                    publishRecord(persisted)
                    context(admitted,binding)
                    synchronized(commands) {
                        requireCurrent(admitted)
                        owner=Owner(persisted,binding,protocol,issuer,pending,browser,posts)
                        phase=Phase.BROWSER;reason=""
                    }
                }
            }catch(error:Exception) {requestRetirement(admitted,finite(error))}
        }
    }
    /** Fresh trust/authorization work precedes a short, consume-once UI handoff. No source I/O is on Binder. */
    fun prepareBrowser(id:String,expectedGeneration:Long):Boolean {
        if(!operationID.matches(id))return false
        val selected=synchronized(commands) {
            if(busy || retirementRequested || phase!=Phase.BROWSER || generation!=expectedGeneration)return false
            val owned=owner?.takeIf {it.generation==expectedGeneration} ?:return false
            val now=elapsed();if(now<0 || now>Long.MAX_VALUE-300_000)return false
            clearBrowser();browserTicket=BrowserTicket(id,expectedGeneration,epoch,now,now+60_000)
            busy=true;activeBrowser=id;epoch to owned
        }
        return enqueue {
            val (admitted,owned)=selected
            try {
                context(admitted,owned.binding)
                val url=owned.protocol.authorization(owned.pending,owned.generation)
                context(admitted,owned.binding)
                val profileUntil=owned.protocol.handoffUntilElapsedMs()
                synchronized(commands) {
                    requireCurrent(admitted)
                    val ticket=checkNotNull(browserTicket);val now=elapsed()
                    check(ticket.id==id && ticket.epoch==admitted && ticket.generation==expectedGeneration)
                    if(now>=profileUntil)throw AdminException(AdminFailure.REAUTHENTICATE)
                    if(now !in ticket.createdAt until ticket.expiresAt || now<owned.pending.startedElapsedMs ||
                        now-owned.pending.startedElapsedMs>=300_000) {
                        clearBrowser()
                    } else {
                        ticket.createdAt=now
                        ticket.expiresAt=minOf(ticket.expiresAt,profileUntil,now+5000,owned.pending.startedElapsedMs+300_000)
                        ticket.url=url;ticket.state="done"
                    }
                }
            }catch(error:Exception) {
                if(error is AdminException && error.reason in setOf(AdminFailure.REAUTHENTICATE,AdminFailure.SESSION_EXPIRED,AdminFailure.INVALID_REPLY))
                    requestRetirement(admitted,finite(error))
                else synchronized(commands) {browserTicket?.takeIf {it.id==id && it.epoch==admitted}?.let {it.state="failed";it.reason=finite(error)}}
            }
        }
    }
    fun browserResult(id:String,expectedGeneration:Long):BrowserResult=synchronized(commands) {
        val ticket=browserTicket;val now=elapsed()
        if(!operationID.matches(id) || retirementRequested || phase!=Phase.BROWSER || generation!=expectedGeneration ||
            ticket?.id!=id || ticket.generation!=expectedGeneration || ticket.epoch!=epoch)return@synchronized BrowserResult("gone","")
        if(now<ticket.createdAt || now>=ticket.expiresAt) {clearBrowser();return@synchronized BrowserResult("gone","")}
        if(ticket.state=="done") {
            if(busy)return@synchronized BrowserResult("pending","")
            val url=checkNotNull(ticket.url);clearBrowser();return@synchronized BrowserResult("done","",url,ticket.expiresAt)
        }
        BrowserResult(ticket.state,ticket.reason)
    }
    fun browserCancel(id:String,expectedGeneration:Long):Boolean=synchronized(commands) {
        val ticket=browserTicket
        if(generation!=expectedGeneration || ticket?.id!=id || ticket.generation!=expectedGeneration)return@synchronized false
        clearBrowser();true
    }
    fun callback(raw:String):Boolean=offerCallback(raw)!=null

    internal fun offerCallback(raw:String):AdminReturnRoute? {
        if(raw.length !in 1..8192 || raw.toByteArray(Charsets.UTF_8).size>8192)return null
        val selected=synchronized(commands) {
            if(busy || retirementRequested || phase!=Phase.BROWSER)return null
            val selected=owner ?:return null
            clearBrowser();busy=true;epoch to selected
        }
        val queued=enqueue {
            val (admitted,owned)=selected;val posts=owned.tokenPosts.get()
            try {withScope(admitted) {scope->
                context(admitted,owned.binding)
                val session=owned.protocol.exchangeCallback(raw,owned.pending,owned.generation,owned.issuer,scope)
                try {
                    requireCurrent(admitted)
                    val before=journal.read();check(before==owned.record && before.phase==AdminKeyPhase.BROWSER)
                    val authenticated=journal.commit(before,before.copy(revision=before.revision+1,phase=AdminKeyPhase.AUTHENTICATED))
                    publishRecord(authenticated)
                    context(admitted,owned.binding)
                    synchronized(commands) {requireCurrent(admitted);check(owner===owned);owned.session=session;phase=Phase.AUTHENTICATED;reason=""}
                }catch(error:Exception) {owned.protocol.logout(session);throw error}
            }}catch(error:Exception) {
                val keep=error is AdminException && error.reason==AdminFailure.INVALID_REPLY && owned.tokenPosts.get()==posts &&
                    current(admitted) && try {owned.protocol.authorization(owned.pending,owned.generation)==owned.browser}catch(_:Exception){false}
                if(keep)synchronized(commands) {if(current(admitted))reason="INVALID_REPLY"}
                else requestRetirement(admitted,finite(error))
            }
        }
        return if(queued)AdminReturnRoute(selected.second.binding.service) else null
    }
    fun logout(expectedGeneration:Long):Boolean {
        var schedule=false
        val retired=synchronized(commands) {
            if(generation!=expectedGeneration)return false
            if(!retirementRequested)epoch++
            retirementRequested=true;retirementPhase=Phase.SIGNED_OUT;retirementReason=""
            phase=Phase.REAUTHENTICATE;reason="SIGNING_OUT";clearMailbox();clearBrowser();clearAdvisory();clearRevocation();clearInvitation();clearPendingTrial()
            if(!busy) {busy=true;schedule=true}
            owner to activeScope
        }
        closeSession(retired.first);retired.second?.cancel()
        return if(schedule)enqueue {} else true
    }
    // A counter read is tied to the exact window shown on the card. Even a missing
    // result must not describe a replacement window or a canceled request.
    private fun diagnosticRead(owned:Owner,session:AdminSession,scope:IdentityScope,target:String,windowId:String):String {
        fun changed():Nothing=throw AdminException(AdminFailure.CONFLICT)
        val first=owned.protocol.diagnosticWindow(target,session,scope)
        if(windowId.isEmpty())return JSONObject().put("observedAtMs",first.observedAtMs)
            .put("window",JSONObject(first.wireJson())).put("outcome","window").toString()
        if(first.device!=target || first.windowId!=windowId ||
            first.state!="requested" && first.state!="expired")changed()

        val result=owned.protocol.diagnosticResult(target,first,session,scope)
        val latest=owned.protocol.diagnosticWindow(target,session,scope)
        if(latest.device!=target || latest.windowId!=windowId || latest.requestedAtMs!=first.requestedAtMs ||
            latest.expiresAtMs!=first.expiresAtMs || latest.state!=first.state &&
            !(first.state=="requested" && latest.state=="expired"))changed()

        // A later clock sample cannot extend the server's 24-hour retention.
        val observed=maxOf(first.observedAtMs,result?.observedAtMs ?: 0L,latest.observedAtMs)
        val body=JSONObject().put("observedAtMs",observed).put("window",JSONObject(latest.wireJson()))
        if(result==null)return body.put("outcome","unavailable").toString()
        if(result.device!=target || result.windowId!=windowId || result.receivedAtMs>observed ||
            observed-result.receivedAtMs>=86_400_000L)changed()
        return body.put("outcome","available").put("result",JSONObject(result.wireJson())).toString()
    }
    // Under commands, bind both history reads and the returned summary to the same live session.
    // The mailbox may outlive the worker, but must never extend the access lease.
    private fun checkComparisonOwner(admitted:Long,owned:Owner,session:AdminSession,scope:IdentityScope,id:String) {
        requireCurrent(admitted)
        val ticket=mailbox
        if(phase!=Phase.AUTHENTICATED || owner!==owned || owned.session!==session || activeScope!==scope ||
            activeRead!=id || ticket?.id!=id || ticket.generation!=owned.generation)
            throw AdminException(AdminFailure.CANCELLED)
        ticket.expiresAt=minOf(ticket.expiresAt,session.accessUntilElapsedMs-1,session.sessionUntilElapsedMs-1)
        if(elapsed() !in ticket.createdAt..ticket.expiresAt)throw AdminException(AdminFailure.CANCELLED)
    }
    fun readStart(id:String,expectedGeneration:Long,kind:String,target:String,prefix:String="",publicationRevision:Long=0,
        publicationHash:String="",userOwner:String="",windowId:String="",prepareRevocation:Boolean=false):Boolean {
        val action=AdminReadAction.entries.singleOrNull { it.wire==kind } ?: return false
        if(prepareRevocation && action!=AdminReadAction.REVOCATION)return false
        if(!operationID.matches(id) || !action.accepts(target,prefix,userOwner,windowId))return false
        if(action==AdminReadAction.PUBLICATION || action==AdminReadAction.COMPARISON) {
            val minimum=if(action==AdminReadAction.COMPARISON)2L else 1L
            if(publicationRevision !in minimum..9_007_199_254_740_991L || !publicationHash.matches(Regex("[0-9a-f]{64}")))return false
        } else if(publicationRevision!=0L || publicationHash.isNotEmpty())return false
        val selected=synchronized(commands) {
            if(busy || retirementRequested || phase!=Phase.AUTHENTICATED || generation!=expectedGeneration)return false
            val owned=owner?.takeIf {it.session!=null} ?:return false
            val now=elapsed();if(now<0 || now>Long.MAX_VALUE-60_000)return false
            if(action==AdminReadAction.REVOCATION)clearRevocation()
            clearMailbox();mailbox=Mailbox(id,expectedGeneration,now,now+60_000)
            busy=true;activeRead=id;epoch to owned
        }
        return enqueue {
            val (admitted,owned)=selected
            try {withScope(admitted) {scope->
                var session=checkNotNull(owned.session);val now=elapsed()
                if(now<0 || now>Long.MAX_VALUE-30_000)throw AdminException(AdminFailure.SESSION_EXPIRED)
                if(session.accessUntilElapsedMs<=now+30_000) {
                    val rotated=owned.protocol.refresh(session,owned.issuer,scope)
                    try {
                        context(admitted,owned.binding)
                        synchronized(commands) {requireCurrent(admitted);check(owner===owned);clearRevocation();clearInvitation();owned.session=rotated;session=rotated}
                    }
                    catch(error:Exception) {
                        owned.protocol.logout(rotated)
                        requestRetirement(admitted,"REAUTHENTICATE")
                        throw error
                    }
                }
                var review: RevocationReview? = null
                val body=when(action) {
                    AdminReadAction.DEVICES->owned.protocol.listDevices(target,session,scope,prefix,includeReportExpiry=true).wireJson()
                    AdminReadAction.USERS->owned.protocol.listUsers(target,session,scope,prefix).wireJson()
                    AdminReadAction.OWNER_DEVICES->owned.protocol.listDevices(target,session,scope,prefix,
                        includeReportExpiry=true,owner=userOwner).wireJson()
                    AdminReadAction.CONFIGURATION->owned.protocol.deviceConfiguration(target,session,scope,includeReportExpiry=true).wireJson()
                    AdminReadAction.PUBLICATION->{
                        val request=AdminLayerControl.publication(target,publicationRevision,publicationHash,Identity.random())
                        val view=owned.protocol.layerAction(request,session,scope) as? AdminLayerInventory
                            ?:throw AdminException(AdminFailure.INVALID_REPLY)
                        val facts=checkNotNull(view.publication) {"publication_unavailable"}
                        JSONObject().put("device",view.device).put("revision",view.revision).put("hash",view.hash)
                            .put("authorRef",facts.authorRef).put("publishedAtMs",facts.publishedAtMs).toString()
                    }
                    AdminReadAction.COMPARISON->{
                        fun history(request:AdminLayerRequest):AdminLayerInventory {
                            val view=owned.protocol.layerAction(request,session,scope) as? AdminLayerInventory
                                ?:throw AdminException(AdminFailure.INVALID_REPLY)
                            if(view.device!=target)throw AdminException(AdminFailure.INVALID_REPLY)
                            if(view.currentRevision!=publicationRevision)throw AdminException(AdminFailure.CONFLICT)
                            return view
                        }
                        val head=history(AdminLayerControl.restoreHead(target,publicationRevision,publicationHash,Identity.random()))
                        val previous=head.previous ?:throw AdminException(AdminFailure.INVALID_REPLY)
                        context(admitted,owned.binding)
                        synchronized(commands) {checkComparisonOwner(admitted,owned,session,scope,id)}
                        val prior=history(AdminLayerControl.history(target,previous.revision,previous.hash,Identity.random()))
                        AdminPublicationDelta.compare(head,prior).wireJson()
                    }
                    AdminReadAction.RUNTIME->owned.protocol.deviceRuntime(target,session,scope,includeSelectedRoute=true).wireJson()
                    AdminReadAction.REVOCATION-> {
                        val status = owned.protocol.revocationStatus(target,session,scope)
                        if (!prepareRevocation) status.wireJson() else {
                            val checkedAt = elapsed()
                            val until = minOf(status.reviewUntilElapsedMs, session.accessUntilElapsedMs)
                            if (status.device == target && status.controlAccess == "active" && checkedAt >= now &&
                                until > checkedAt && until - checkedAt <= AdminRevocationIpc.MAX_AGE_MS) {
                                review = RevocationReview(admitted, owned, session, status, checkedAt, until, Identity.random())
                            }
                            AdminRevocationIpc.review(status, review?.handle.orEmpty(), review?.until ?: 0L)
                        }
                    }
                    AdminReadAction.DIAGNOSTIC_WINDOW,AdminReadAction.DIAGNOSTIC_RESULT->
                        diagnosticRead(owned,session,scope,target,windowId)
                }.toByteArray(Charsets.UTF_8)
                try {
                    val maxBytes = if (prepareRevocation) AdminRevocationIpc.REVIEW_BYTES else action.maxBytes
                    require(body.size in 1..maxBytes);context(admitted,owned.binding)
                    val profileUntil=owned.protocol.handoffUntilElapsedMs()
                    synchronized(commands) {
                        if(action==AdminReadAction.COMPARISON)checkComparisonOwner(admitted,owned,session,scope,id)
                        val ticket=mailbox
                        val ended=elapsed()
                        if(current(admitted) && ticket?.id==id && ticket.generation==expectedGeneration && ended in ticket.createdAt..ticket.expiresAt) {
                            if(ended>=profileUntil)throw AdminException(AdminFailure.REAUTHENTICATE)
                            // The shared mailbox uses an inclusive end. A ready reply cannot predate its publication.
                            ticket.createdAt=ended
                            ticket.expiresAt=minOf(ticket.expiresAt,profileUntil-1L)
                            ticket.review=review
                            ticket.body=body.copyOf();ticket.state="done"
                        }
                    }
                }finally {body.fill(0)}
            }}catch(error:Exception) {
                if(error is AdminException && error.reason in setOf(AdminFailure.REAUTHENTICATE,AdminFailure.SESSION_EXPIRED))
                    requestRetirement(admitted,finite(error))
                else synchronized(commands) {mailbox?.takeIf {it.id==id && it.generation==expectedGeneration}?.let {it.state="failed";it.reason=finite(error)}}
            }
        }
    }
    /** Admit the exact review once. Never refresh the token or replay a write on this path. */
    fun applyRevocationStart(id: String, expectedGeneration: Long, device: String, handle: String,
        confirmDevice: String): Boolean {
        if (!operationID.matches(id) || !AdminReadAction.REVOCATION.accepts(device) ||
            confirmDevice != device || !editorDigest(handle)) return false
        val review = synchronized(commands) {
            if (generation != expectedGeneration || busy) return false
            val selected = revocationReview ?: return false
            if (selected.handle != handle || selected.status.device != device) return false
            clearRevocation()
            val now = elapsed()
            if (!currentRevocation(selected, now) || now > Long.MAX_VALUE - 60_000) return false
            clearMailbox()
            mailbox = Mailbox(id, generation, now, now + 60_000)
            busy = true
            activeRead = id
            selected
        }
        return enqueue {
            var enteredProtocol = false
            try {
                withScope(review.epoch) { scope ->
                    val owned = review.admin
                    context(review.epoch, owned.binding)
                    synchronized(commands) {
                        requireCurrent(review.epoch)
                        if (!currentRevocation(review, elapsed())) throw AdminException(AdminFailure.CANCELLED)
                    }
                    enteredProtocol = true
                    val result = owned.protocol.applyRevocation(review.status, confirmDevice, review.session, scope)
                    context(review.epoch, owned.binding)
                    if (result.device != device || result.recordedAtMs <= 0) throw AdminException(AdminFailure.INVALID_REPLY)
                    val body = AdminRevocationIpc.receipt(result.device, result.recordedAtMs)
                    try {
                        synchronized(commands) {
                            requireCurrent(review.epoch)
                            if (generation == expectedGeneration && owner === owned && owned.session === review.session) {
                                val ticket = checkNotNull(mailbox)
                                ticket.body = body.copyOf()
                                ticket.state = "done"
                            }
                        }
                    } finally { body.fill(0) }
                }
            } catch (error: Exception) {
                if (error is AdminException && error.reason in setOf(AdminFailure.REAUTHENTICATE, AdminFailure.SESSION_EXPIRED)) {
                    requestRetirement(review.epoch, finite(error))
                } else synchronized(commands) {
                    mailbox?.takeIf { it.id == id && it.generation == expectedGeneration }?.let {
                        it.state = "failed"
                        it.reason = when (val reason = finite(error)) {
                            // A late cancellation can also follow a committed server write.
                            "CANCELLED" -> if (enteredProtocol) "UNAVAILABLE" else "REVIEW_EXPIRED"
                            "INVALID_CONFIGURATION", "CONFLICT", "ACCESS_DENIED", "INVALID_REPLY", "LIMITED", "TRANSPORT" -> reason
                            else -> "UNAVAILABLE"
                        }
                    }
                }
            }
        }
    }

    /** Invitation codes stay on the controller worker. The UI can request
     * only an action on the exact prepared or inspected object it received. */
    fun startInvitation(id: String, expectedGeneration: Long, screen: String, command: AdminInviteCommand): Boolean {
        if (!operationID.matches(id) || !operationID.matches(screen)) return false
        val read = command.action == "prepare" || command.action == "get" || command.action == "resolve"
        val selected = synchronized(commands) {
            if (busy || retirementRequested || generation != expectedGeneration || phase != Phase.AUTHENTICATED)
                return false
            val owned = owner?.takeIf { it.session != null } ?: return false
            val now = elapsed()
            if (now < 0 || now > Long.MAX_VALUE - 60_001) return false
            val review = if (read) null else {
                val held = invitationReview ?: return false
                if (held.screen != screen || held.handle != command.handle || !validInvitation(held, now))
                    return false
                when (command.action) {
                    "issue" -> if (held.draft == null) return false
                    "approve" -> if (held.snapshot?.result?.state != "pending_approval") return false
                    "revoke" -> if (held.snapshot == null) return false
                    else -> return false
                }
                held
            }
            if (command.action != "issue") clearInvitation()
            clearMailbox()
            // The worker has its own strict pre-dispatch deadline. Keep the
            // result channel alive to report an already committed action.
            if (!uiDeadline.postDelayed(expireInviteResult, 60_001L)) return false
            mailbox = Mailbox(id, generation, now, now + 60_000, inviteScreen = screen)
            busy = true
            activeRead = id
            Triple(epoch, owned, review)
        }
        return enqueue {
            val (admitted, owned, held) = selected
            try {
                withScope(admitted) { scope ->
                    context(admitted, owned.binding)
                    var session = checkNotNull(owned.session)
                    if (read && session.accessUntilElapsedMs - elapsed() <= 30_000L) {
                        val rotated = owned.protocol.refresh(session, owned.issuer, scope)
                        try {
                            context(admitted, owned.binding)
                            synchronized(commands) {
                                requireCurrent(admitted)
                                check(owner === owned)
                                clearRevocation()
                                clearInvitation()
                                owned.session = rotated
                                session = rotated
                            }
                        } catch (e: Exception) {
                            owned.protocol.logout(rotated)
                            requestRetirement(admitted, "REAUTHENTICATE")
                            throw e
                        }
                    }
                    val started = elapsed()
                    if (held != null && (held.session !== session || started !in held.created until held.until))
                        throw AdminException(AdminFailure.CANCELLED)
                    requireCurrent(admitted)
                    var offered: InvitationReview? = null
                    val protocol = owned.protocol
                    val resolving = command.action == "resolve"
                    val view = if (command.action == "prepare" || resolving) {
                        val draft = if (resolving)
                            protocol.resolveInvitation(command.owner, command.minutes, session, scope)
                        else protocol.prepareInvitation(command.owner, command.grant, command.minutes, session)
                        val review = InvitationReview(admitted, owned, session, screen, started, draft.untilElapsedMs, draft = draft)
                        offered = review
                        AdminInviteView("review", draft.owner, draft.expires, draft.untilElapsedMs, review.handle,
                            draft.serviceId, draft.revision, grantHash = if (resolving) draft.grantHash else "")
                    } else {
                        val snapshot = when (command.action) {
                            "get" -> protocol.inspectInvitation(command.id, session, scope)
                            "issue" -> protocol.issueInvitation(checkNotNull(held?.draft), session, scope)
                            "approve" -> protocol.approveInvitation(checkNotNull(held?.snapshot), command.pairCode, session, scope)
                            "revoke" -> protocol.revokeInvitation(checkNotNull(held?.snapshot), session, scope)
                            else -> throw AdminException(AdminFailure.INVALID_CONFIGURATION)
                        }
                        val result = snapshot.result
                        val now = elapsed()
                        if (command.action == "get" && now in started until snapshot.untilElapsedMs &&
                            result.state in setOf("issued", "pending_approval", "provisioning", "ready")) {
                            offered = InvitationReview(admitted, owned, session, screen, started, snapshot.untilElapsedMs,
                                snapshot = snapshot)
                        }
                        AdminInviteView(result.state, result.owner, result.expires, snapshot.untilElapsedMs,
                            handle = offered?.handle.orEmpty(), id = result.id, version = result.version,
                            thumbprint = result.thumbprint, device = result.device, problem = result.problem, link = result.link)
                    }
                    val body = AdminInvitationIpc.encode(view)
                    try {
                        context(admitted, owned.binding)
                        synchronized(commands) {
                            requireCurrent(admitted)
                            val ticket = checkNotNull(mailbox)
                            check(owner === owned && owned.session === session && ticket.id == id && ticket.inviteScreen == screen)
                            if (held != null && invitationReview === held) clearInvitation()
                            ticket.invitation = offered
                            ticket.body = body.copyOf()
                            ticket.state = "done"
                        }
                    } finally { body.fill(0) }
                }
            } catch (error: Exception) {
                if (error is AdminException && error.reason in setOf(AdminFailure.REAUTHENTICATE, AdminFailure.SESSION_EXPIRED)) {
                    requestRetirement(admitted, finite(error))
                } else synchronized(commands) {
                    val ticket = mailbox?.takeIf { it.id == id && it.generation == expectedGeneration && it.inviteScreen == screen }
                    // Recovery is never automatic. Only the original issue
                    // envelope can be requested again after an ambiguous reply.
                    if (held != null && invitationReview === held &&
                        (ticket == null || error !is AdminException ||
                            error.reason !in setOf(AdminFailure.TRANSPORT, AdminFailure.INVALID_REPLY) ||
                            !validInvitation(held, elapsed()))) clearInvitation()
                    ticket?.let {
                        it.state = "failed"
                        it.reason = when (val reason = finite(error)) {
                            "INVALID_CONFIGURATION", "CONFLICT", "ACCESS_DENIED", "INVALID_REPLY", "LIMITED", "TRANSPORT" -> reason
                            else -> "UNAVAILABLE"
                        }
                    }
                }
            }
        }
    }

    fun readResult(id:String,expectedGeneration:Long):ReadResult=synchronized(commands) {
        val ticket=mailbox;val now=elapsed()
        if(!operationID.matches(id) || generation!=expectedGeneration || ticket?.id!=id || ticket.generation!=expectedGeneration)
            return@synchronized ReadResult("gone","")
        if(now !in ticket.createdAt..ticket.expiresAt) {clearMailbox();return@synchronized ReadResult("gone","")}
        ReadResult(ticket.state,ticket.reason,ticket.body)
    }
    /** Same single controller worker and consume-once mailbox as administrative
     * reads. Binder never opens an editor, parses JSON or performs Keystore I/O. */
    fun editorStart(id:String,expectedGeneration:Long,command:AdminEditorCoordinator.Command):Boolean =
        editorOperationStart(id,expectedGeneration,command.kind !in setOf(AdminEditorCoordinator.Kind.OPEN,
            AdminEditorCoordinator.Kind.SAVE_LOCAL,AdminEditorCoordinator.Kind.CLOSE),
            if(command.kind==AdminEditorCoordinator.Kind.PUBLISH)command.reviewDeadline else null) {coordinator,access->
            io.syn443.android.admin.AdminEditorWire.encode(coordinator.execute(command,access))
        }
    fun comparisonStart(id:String,expectedGeneration:Long,command:AdminEditorCoordinator.ComparisonCommand):Boolean =
        editorOperationStart(id,expectedGeneration,command.kind==AdminEditorCoordinator.ComparisonKind.LOAD) {coordinator,access->
            io.syn443.android.admin.AdminComparisonWire.encode(coordinator.comparison(command,access))
        }
    fun promotionStart(id: String, expectedGeneration: Long, command: AdminEditorCoordinator.PromotionCommand): Boolean =
        editorOperationStart(id, expectedGeneration, refreshAccess = false) { coordinator, access ->
            io.syn443.android.admin.AdminPromotionWire.encode(coordinator.promotion(command, access))
        }
    fun promotionDraftStart(id:String,expectedGeneration:Long,command:AdminEditorCoordinator.PromotionDraftCommand):Boolean =
        editorOperationStart(id,expectedGeneration,refreshAccess=false,reviewUntilElapsed=command.reviewDeadline.takeIf {command.save}) { coordinator,access ->
            io.syn443.android.admin.AdminPromotionWire.encode(coordinator.promotionDraft(command,access))
        }
    private interface EditorAccess : AdminEditorCoordinator.Access {
        fun trial(preview: AdminTrialPreview): AdminTrialAccess
        fun launchEnabled(): Boolean
    }

    private fun clearPendingTrial() {
        offerTimer.set(null)
        pendingTrial.clear()
        trialObservation.clear()
    }

    // The remaining state has no credential or material for a second launch.
    // The UI can only read the phase while this same signed-in visit is live.
    internal fun trialProgress(expected: Long, screen: IBinder): Int {
        if (context.getSystemService(KeyguardManager::class.java)?.isDeviceLocked != false) return 0
        return synchronized(commands) {
            val current = owner?.session ?: return@synchronized 0
            val at = elapsed()
            if (retirementRequested || phase != Phase.AUTHENTICATED || generation != expected ||
                owner?.generation != expected || at < 0 || at >= current.accessUntilElapsedMs ||
                at >= current.sessionUntilElapsedMs) return@synchronized 0
            trialObservation.read(screen, expected, at)?.code ?: 0
        }
    }

    private fun observeTrial(
        request: AdminTrialRequest, screen: IBinder, restoreUntil: Long,
        start: (LocalTrialProgress) -> Boolean,
    ): Boolean {
        val progress = LocalTrialProgress()
        val at = elapsed()
        val cutoff = minOf(request.deadline, restoreUntil)
        if (!trialObservation.register(screen, request.generation, at, cutoff, progress)) return false
        var sent = false
        try {
            // A timer may clear only its own attempt and owns no credential.
            if (!uiDeadline.postDelayed({ trialObservation.clear(progress) }, cutoff - at)) return false
            sent = start(progress)
            return sent
        } finally {
            if (!sent) trialObservation.clear(progress)
        }
    }

    private fun unlockedTrial(screen: AdminTrialScreen) = screen.current() &&
        context.getSystemService(KeyguardManager::class.java)?.isDeviceLocked == false && screen.current()

    // A timer has no reference to the editor, operator, Binder, or offer.
    // Reclaimed and later offers cannot be expired by an older callback.
    private fun retainTrialOffer(
        request: AdminTrialRequest, owner: IBinder, input: ParcelFileDescriptor,
        current: AdminTrialScreen, offer: LocalTrialOffer,
    ): ByteArray {
        var retained = false
        var transferred = false
        val timer = Any()
        try {
            val at = elapsed()
            val cutoff = minOf(request.deadline, offer.untilElapsedMs)
            val reply = AdminTrialReply.offer(at, offer.untilElapsedMs, offer.restoreUntilElapsedMs)
            check(at < cutoff && unlockedTrial(current) && offer.available())
            transferred = true
            check(pendingTrial.put(request, owner, input, cutoff, offer))
            offerTimer.set(timer)
            check(uiDeadline.postDelayed({
                if (offerTimer.compareAndSet(timer, null)) pendingTrial.discardExpired()
            }, cutoff - at))
            check(unlockedTrial(current) && elapsed() in at until cutoff && offer.available())
            return reply.encode().also { retained = true }
        } finally {
            if (!retained) {
                offerTimer.compareAndSet(timer, null)
                if (transferred) pendingTrial.discard(request, owner) else offer.close()
            }
        }
    }

    private enum class TrialCommand { CHECK, PREPARE, CONFIRM }

    internal fun startLocalTrialReview(
        id: String, request: AdminTrialRequest, owner: IBinder, input: ParcelFileDescriptor,
    ): Boolean = startTrialOperation(id, request, owner, input, TrialCommand.CHECK)

    internal fun prepareLocalTrialOffer(
        id: String, request: AdminTrialRequest, owner: IBinder, input: ParcelFileDescriptor,
    ): Boolean = startTrialOperation(id, request, owner, input, TrialCommand.PREPARE)

    internal fun confirmLocalTrialOffer(
        id: String, request: AdminTrialRequest, owner: IBinder, input: ParcelFileDescriptor,
    ): Boolean = startTrialOperation(id, request, owner, input, TrialCommand.CONFIRM)

    private fun startTrialOperation(
        id: String, request: AdminTrialRequest, owner: IBinder, input: ParcelFileDescriptor,
        command: TrialCommand,
    ): Boolean {
        val foreground = DiagnosticWindowSendFence(input)
        val screen = AdminTrialScreen { owner.isBinderAlive && foreground.open() }
        var scheduled = false
        try {
            if (!screen.current()) return false
            scheduled = editorOperationStart(id, request.generation, refreshAccess = false,
                reviewUntilElapsed = request.deadline, trialScreen = screen, releaseTrial = foreground::close
            ) { coordinator, access ->
                val confirming = command == TrialCommand.CONFIRM
                val held = if (confirming) pendingTrial.take(request, owner) else null
                if (confirming && held == null) throw AdminException(AdminFailure.CANCELLED)
                if (confirming) offerTimer.set(null) else clearPendingTrial()
                try {
                    val reviewed = coordinator.captureTrialPreview(request.document, request.revision,
                        request.review, request.deadline, access) ?: throw AdminException(AdminFailure.CANCELLED)
                    if ((!confirming && !coordinator.trialAvailable(reviewed)) || !unlockedTrial(screen))
                        throw AdminException(AdminFailure.CANCELLED)
                    val launch = command != TrialCommand.CHECK && access.launchEnabled()
                    if (confirming && !launch || !unlockedTrial(screen))
                        throw AdminException(AdminFailure.CANCELLED)
                    access.trial(reviewed).run { trial ->
                        when {
                            confirming -> {
                                val accepted = LocalTrialRouteReview.confirm(context, trial, checkNotNull(held)) { value ->
                                    val generation = StateStore.get(context).checkpoint().generation
                                    val service = LifecycleAccess.localRouteOwner(generation)
                                    service != null && unlockedTrial(screen) && trial.current() &&
                                        observeTrial(request, owner, value.original.verifiedWindow.restoreDeadlineMs) { progress ->
                                            service.acceptLocalTrial(generation, trial, value, input, confirmed = true,
                                                progress = progress)
                                        }
                                }
                                if (!unlockedTrial(screen)) throw AdminException(AdminFailure.CANCELLED)
                                AdminTrialRequest.result(accepted)
                            }
                            launch -> {
                                val value = LocalTrialRouteReview.prepare(context, trial)
                                if (value == null) AdminTrialReply.checked(false).encode()
                                else retainTrialOffer(request, owner, input, screen, value)
                            }
                            else -> {
                                val passed = LocalTrialRouteReview.checkPath(context, trial)
                                if (!unlockedTrial(screen)) throw AdminException(AdminFailure.CANCELLED)
                                AdminTrialRequest.result(passed)
                            }
                        }
                    }
                } finally {
                    held?.close()
                }
            }
            return scheduled
        } finally {
            if (!scheduled) {
                screen.close()
                foreground.close()
            }
        }
    }

    private fun editorOperationStart(id:String,expectedGeneration:Long,refreshAccess:Boolean,reviewUntilElapsed:Long?=null,
        trialScreen: AdminTrialScreen? = null, releaseTrial: (() -> Unit)? = null,
        work:(AdminEditorCoordinator,EditorAccess)->ByteArray):Boolean {
        if(!operationID.matches(id))return false
        val selected=synchronized(commands) {
            if(busy || retirementRequested || phase!=Phase.AUTHENTICATED || generation!=expectedGeneration)return false
            val owned=owner?.takeIf {it.session!=null} ?:return false
            val now=elapsed();if(now<0 || now>Long.MAX_VALUE-60_000)return false
            // A fresh confirmation never outlives its original review. The
            // mailbox remains checked through journal completion, signing and
            // the captured route's pre-write guard, including without polling.
            // Existing mailboxes use inclusive ranges; review expiry is strict.
            val until=if(reviewUntilElapsed==null)now+60_000 else {
                if(reviewUntilElapsed<=now)return false
                minOf(now+60_000,reviewUntilElapsed-1)
            }
            val deadline = if (trialScreen == null) until else {
                val session = checkNotNull(owned.session)
                if (now >= session.accessUntilElapsedMs || now >= session.sessionUntilElapsedMs) return false
                minOf(until, session.accessUntilElapsedMs - 1, session.sessionUntilElapsedMs - 1)
            }
            val ticket = Mailbox(id,expectedGeneration,now,deadline,trialScreen=trialScreen)
            if (trialScreen == null) clearPendingTrial()
            clearMailbox();mailbox=ticket
            busy=true;activeRead=id;Triple(epoch,owned,ticket)
        }
        return enqueue {
            val (admitted,owned,operation)=selected
            try {withScope(admitted) {scope->
                fun checkedSession(refresh:Boolean):AdminSession {
                    if (trialScreen != null && refresh) throw AdminException(AdminFailure.CANCELLED)
                    context(admitted,owned.binding)
                    var session=checkNotNull(owned.session)
                    val now=elapsed()
                    if(now<0 || now>Long.MAX_VALUE-30_000)throw AdminException(AdminFailure.SESSION_EXPIRED)
                    if(refresh && session.accessUntilElapsedMs<=now+30_000) {
                        val rotated=owned.protocol.refresh(session,owned.issuer,scope)
                        try {
                            context(admitted,owned.binding)
                            synchronized(commands) {requireCurrent(admitted);check(owner===owned);clearRevocation();clearInvitation();owned.session=rotated;session=rotated}
                        }catch(error:Exception) {
                            owned.protocol.logout(rotated);requestRetirement(admitted,"REAUTHENTICATE");throw error
                        }
                    }
                    owned.protocol.layerOwnership(session)
                    return session
                }
                // Local recovery checks the original session first. An explicit
                // server recheck refreshes only when the coordinator sends a read.
                val original = checkedSession(refreshAccess && editorCoordinator?.localRecoveryOnly()!=true)
                val access=object:EditorAccess {
                    override fun localTrialSupported(device: String): Boolean {
                        if (test != null || owned.binding.service != null || trialScreen != null || scope.isCancelled)
                            return false
                        val login = LoginController.get(context)
                        val intent = login.loginIntent()
                        if (intent.phase != LoginPhase.POLICY_CACHED || intent.deviceId != device ||
                            login.adminContextBinding(intent) != owned.binding.source) return false
                        val generation = StateStore.get(context).checkpoint().generation
                        val service = LifecycleAccess.localRouteOwner(generation) ?: return false
                        val runtime = service.captureLocalTrialRuntime { !scope.isCancelled } ?: return false
                        val session = checkedSession(false)
                        if (!owned.protocol.localTrialPreflightSupported(session, scope)) return false
                        return session === checkedSession(false) && login.loginIntent() == intent &&
                            !scope.isCancelled && runtime.confirmed()
                    }
                    override fun launchEnabled(): Boolean {
                        if (test != null || owned.binding.service != null || trialScreen == null ||
                            !trialScreen.current() || scope.isCancelled || refreshAccess) return false
                        val session = checkedSession(false)
                        if (original !== session || !owned.protocol.localTrialLaunchSupported(session, scope))
                            return false
                        return checkedSession(false) === original && trialScreen.current() && !scope.isCancelled
                    }
                    override fun trialForeground(): (() -> Boolean)? {
                        val screen = trialScreen ?: return null
                        return { !scope.isCancelled && screen.current() && !scope.isCancelled }
                    }
                    override fun trial(preview: AdminTrialPreview): AdminTrialAccess {
                        check(trialScreen != null && !refreshAccess)
                        val trial = AdminTrialScope(scope, operation.createdAt, operation.expiresAt,
                            this@AdminController::elapsed, preview::current)
                        return AdminTrialAccess(preview, owned.protocol, original, trial)
                    }
                    override fun ownership()=owned.protocol.layerOwnership(checkedSession(false))
                    override fun check() {checkedSession(false)}
                    override fun action(request:AdminLayerRequest)=owned.protocol.layerAction(request,checkedSession(true),scope)
                    override fun configurationRequestVersion()=owned.protocol.configurationRequestVersion(checkedSession(true),scope)
                    override fun promotionPrepareSupported() = owned.protocol.promotionPrepareSupported(checkedSession(false), scope)
                    override fun promotionDraftCreateVersion()=owned.protocol.promotionDraftCreateVersion(checkedSession(false),scope)
                    override fun preparePromotion(request: AdminLayerRequest): AdminPromotionPrepared {
                        require(request.action == AdminLayerAction.PROMOTION_PREPARE)
                        return owned.protocol.layerAction(request, checkedSession(false), scope) as AdminPromotionPrepared
                    }
                    override fun reconcile(request:AdminOperationRequest)=owned.protocol.operationReconcile(
                        request,checkedSession(AdminLayerControl.promotionDraftSource(request.original)==null),scope)
                    override fun promotionDraftAction(request:AdminLayerRequest):AdminLayerReply {
                        require(request.action==AdminLayerAction.DRAFT_GET ||
                            request.action==AdminLayerAction.DRAFT_PUT && AdminLayerControl.promotionDraftSource(request)!=null)
                        return owned.protocol.layerAction(request,checkedSession(false),scope)
                    }
                    override fun promotionDraftLookup(request:AdminOperationRequest)=owned.protocol.operationReconcile(request,checkedSession(false),scope)
                    override fun reviewDeadline(preview:AdminLayerPreview)=owned.protocol.layerReviewDeadline(preview,checkedSession(false))
                }
                val coordinator=editorCoordinator ?:AdminEditorCoordinator({
                    if(test==null)AdminEditorStore(context)
                    else checkNotNull(test.editorStore) {"isolated_editor_store_required"}.invoke()
                },::boot,::elapsed,if(test==null)({AdminEditorStore.promotion(context)}) else null).also {editorCoordinator=it}
                val body=work(coordinator,access)
                try {
                    require(body.size in 1..524_288);access.check()
                    context(admitted,owned.binding)
                    // Work has closed its transport. A canceled mailbox still
                    // independently prevents delivery of a late result.
                    if (trialScreen != null && !trialScreen.current()) throw AdminException(AdminFailure.CANCELLED)
                    synchronized(commands) {
                        val ticket=mailbox;val ended=elapsed()
                        if(current(admitted) && ticket===operation && operation.generation==expectedGeneration && ended in operation.createdAt..operation.expiresAt) {
                            operation.body=body.copyOf();operation.state="done"
                        }
                    }
                }finally {body.fill(0)}
            }}catch(error:Exception) {
                if(error is AdminException && error.reason in setOf(AdminFailure.REAUTHENTICATE,AdminFailure.SESSION_EXPIRED))
                    requestRetirement(admitted,finite(error))
                else synchronized(commands) {mailbox?.takeIf {it.id==id && it.generation==expectedGeneration}?.let {it.state="failed";it.reason=finite(error)}}
            } finally {
                trialScreen?.close()
                releaseTrial?.invoke()
            }
        }
    }
    fun readCancel(id:String,expectedGeneration:Long):Boolean {
        val scope=synchronized(commands) {
            val ticket=mailbox
            if(generation!=expectedGeneration || ticket?.id!=id || ticket.generation!=expectedGeneration)return false
            clearMailbox();if(activeRead==id)activeScope else null
        }
        scope?.cancel();return true
    }
    /** Fixture cleanup only. A blocked actual owner cannot be made idle or shut down through this hook. */
    internal fun shutdownForTest():Boolean {
        check(test!=null && android.os.Looper.myLooper()!=android.os.Looper.getMainLooper() &&
            !Thread.currentThread().name.startsWith("Binder:"))
        synchronized(commands) {if(busy)return false;clearRevocation();clearInvitation();clearMailbox();clearPendingTrial();worker.shutdown()}
        val stopped=worker.awaitTermination(10,TimeUnit.SECONDS)
        if(stopped)http.close()
        return stopped
    }
}
