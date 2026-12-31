package io.syn443.android.admin

import android.content.ContentResolver
import android.os.Bundle
import android.os.Looper
import android.os.SystemClock
import androidx.core.net.toUri
import io.syn443.android.vpn.AdminReturnRoute
import io.syn443.android.vpn.AdminServiceEntry
import io.syn443.android.vpn.AdminTrialRequest
import io.syn443.android.vpn.AdminTrialReply
import io.syn443.android.vpn.LocalTrialProgress
import io.syn443.android.vpn.serviceAdminSelection
import io.syn443.identity.AdminPublicationDelta
import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.*
import org.json.JSONObject
import java.text.DateFormat
import java.util.Date
import java.util.UUID
import java.util.Locale

internal enum class AdminUiPhase { INITIALIZING, SIGNED_OUT, STARTING, BROWSER, AUTHENTICATED, REAUTHENTICATE, UNAVAILABLE }
internal data class AdminUiStatus(val generation:Long=0,val phase:AdminUiPhase=AdminUiPhase.INITIALIZING,
    val busy:Boolean=false,val reason:String="")
internal enum class AdminPolicyOutcome(val label:String) {
    COMMITTED("Политика применена"),
    DEGRADED("Политика применена с ограничениями"),
    ROLLED_BACK("Выполнен откат политики"),
}
private fun policyAtReport(active: Long) = if (active == 0L) "На момент отчёта активной политики не было."
    else "На момент отчёта действовала политика $active."

internal data class AdminDeviceRow(val id:String,val policyRevision:Long,val desiredRevision:Long,val report:String,
    val currentOutcome:AdminPolicyOutcome?=null,val activePolicyRevision:Long?=null,val receivedAtMs:Long?=null,
    val needsRefresh:Boolean=false,val validUntilElapsedMs:Long?=null) {
    // Keep only the navigation anchor if the card is being rechecked or the read failed.
    fun withoutReport() = AdminDeviceRow(id, 0, 0, "", needsRefresh = true)
    val hasPolicyIssue:Boolean get()=currentOutcome==AdminPolicyOutcome.DEGRADED || currentOutcome==AdminPolicyOutcome.ROLLED_BACK
    fun expire(nowMs: Long): AdminDeviceRow {
        val deadline = validUntilElapsedMs ?: return this
        if (nowMs in 0L until deadline) return this
        val detail = activePolicyRevision?.let { " " + policyAtReport(it) }.orEmpty()
        return copy(report = "Архивный отчёт. $report.$detail Текущее состояние неизвестно.",
            currentOutcome = null, activePolicyRevision = null, validUntilElapsedMs = null)
    }
    override fun toString()="AdminDeviceRow([redacted])"
}
internal data class AdminDevicesPage(val devices:List<AdminDeviceRow>,val next:String,val observedAtMs:Long) {
    // A case-insensitive prefix may fill a whole page with neighbouring IDs.
    // A partial page establishes neither membership nor loss of access.
    fun requireExact(device: String): AdminDeviceRow = devices.singleOrNull { it.id == device }
        ?: throw AdminUiFailure(if (next.isEmpty()) "ACCESS_DENIED" else "UNAVAILABLE")
    fun withRow(row: AdminDeviceRow) = copy(devices = devices.map { if (it.id == row.id) row else it })
    override fun toString()="AdminDevicesPage([redacted])"
}
internal data class AdminUsersPage(val owners:List<String>,val next:String,val observedAtMs:Long) {
    fun requireExact(owner: String): String = owners.singleOrNull { it == owner }
        ?: throw AdminUiFailure(if (next.isEmpty()) "ACCESS_DENIED" else "UNAVAILABLE")
    override fun toString()="AdminUsersPage([redacted])"
}
internal data class AdminDocument(val chunks:List<String>,val summary:String,val publicationRef:AdminPublicationRef?=null,
    val validUntilElapsedMs:Long?=null,val owner:String="",val issuedRevision:Long?=null,
    val route:AdminRouteObservation?=null,val assignment:AdminAssignment?=null) {
    fun expire(nowMs: Long): AdminDocument {
        val deadline = validUntilElapsedMs
        val archived = deadline != null && nowMs !in 0L until deadline
        val next = assignment?.expire(nowMs, archived)
        if (archived)
            return copy(summary = "Архивный отчёт. Срок подтверждения истёк. $summary Текущее состояние неизвестно.",
                validUntilElapsedMs = null, route = null, assignment = next)
        if (route != null && (deadline == null || nowMs !in 0L until route.validUntilElapsedMs))
            return copy(route = null, assignment = next)
        return if (next === assignment) this else copy(assignment = next)
    }
    override fun toString()="AdminDocument([redacted])"
}
internal class AdminBrowserLaunch(val url:String,private val expiresAtElapsedMs:Long) {
    init {require(expiresAtElapsedMs>0)}
    fun fresh(now:Long)=now>=0 && now<expiresAtElapsedMs
    override fun toString()="AdminBrowserLaunch([redacted])"
}
internal enum class AdminReadAction(val wire:String,val maxBytes:Int) {
    DEVICES("devices",32_768), CONFIGURATION("configuration",AdminWire.MAX_BODY), RUNTIME("runtime",4096),
    PUBLICATION("publication",1024), COMPARISON("comparison",16_384), USERS("users",4096), OWNER_DEVICES("user-devices",32_768),
    DIAGNOSTIC_WINDOW("diagnostic-window",4096), DIAGNOSTIC_RESULT("diagnostic-result",4096),
    REVOCATION("revocation",1024);

    // A lost owner on the private IPC must never broaden a scoped read to the full device list.
    fun accepts(target:String,prefix:String="",owner:String="",windowId:String=""):Boolean {
        if (target.length>64 || prefix.length>64 || owner.length>43 || windowId.length>43) return false
        if (this==DIAGNOSTIC_RESULT) {
            if (!editorDigest(windowId)) return false
        } else if (windowId.isNotEmpty()) return false
        if (this==OWNER_DEVICES) {
            if (!editorDigest(owner)) return false
        } else if (owner.isNotEmpty()) return false
        return when(this) {
            USERS -> (target.isEmpty() || editorDigest(target)) &&
                (prefix.isEmpty() || prefix.length<=43 && AdminWire.id.matches(prefix))
            DEVICES, OWNER_DEVICES -> (target.isEmpty() || AdminWire.id.matches(target)) &&
                (prefix.isEmpty() || AdminWire.id.matches(prefix))
            CONFIGURATION, RUNTIME, PUBLICATION, COMPARISON, DIAGNOSTIC_WINDOW, DIAGNOSTIC_RESULT, REVOCATION ->
                prefix.isEmpty() && AdminWire.id.matches(target)
        }
    }
}
internal class AdminUiFailure(code:String):Exception("administrative_operation_failed") {
    val code=code.uppercase(Locale.ROOT)
}

internal fun adminErrorText(code:String)=when(code.uppercase(Locale.ROOT)) {
    "REAUTHENTICATE","SESSION_EXPIRED","ACCOUNT_CHANGED"->"Сессия завершена. Войдите как администратор снова."
    "ACCESS_DENIED"->"Недостаточно прав для этого действия."
    "SERVICE_CHANGED"->"Нажмите «Назад» и заново откройте вход администратора в разделе «Управление». Если кнопки нет, откройте действующий файл сервиса."
    "BUSY"->"Другая операция ещё выполняется. Повторите попытку."
    "TRANSPORT"->"Сервер управления недоступен. Проверьте сеть и повторите попытку."
    "CANCELLED"->"Операция отменена."
    "BROWSER_UNAVAILABLE"->"Не удалось открыть браузер. Проверьте, что он установлен."
    else->"Данные временно недоступны. Обновите состояние и повторите попытку."
}

/** A missing grant is an explicit end of the visit, not a stale phase. */
internal fun readTrialProgress(value: Bundle): LocalTrialProgress.State {
    if (value.keySet() != setOf("ok", "stage") || !value.getBoolean("ok"))
        throw AdminUiFailure("UNAVAILABLE")
    return LocalTrialProgress.State.decode(value.getInt("stage", 0))
        ?: throw AdminUiFailure("REVIEW_EXPIRED")
}

internal interface AdminUiBridge {
    suspend fun status():AdminUiStatus
    suspend fun login(generation:Long):Boolean
    suspend fun logout(generation:Long):Boolean
    suspend fun browser(generation:Long):AdminBrowserLaunch
    suspend fun callback(raw:String)
    suspend fun devices(generation:Long,after:String="",prefix:String=""):AdminDevicesPage
    suspend fun users(generation:Long,after:String="",prefix:String=""):AdminUsersPage = throw AdminUiFailure("UNAVAILABLE")
    suspend fun devicesForOwner(generation:Long,owner:String,after:String="",prefix:String=""):AdminDevicesPage =
        throw AdminUiFailure("UNAVAILABLE")
    suspend fun document(generation:Long,action:AdminReadAction,target:String):AdminDocument
    suspend fun revocationStatus(generation:Long,device:String):AdminAccessView = throw AdminUiFailure("UNAVAILABLE")
    suspend fun applyRevocation(generation:Long,device:String,reviewHandle:String,confirmDevice:String):Long =
        throw AdminUiFailure("UNAVAILABLE")
    suspend fun discardRevocation(generation:Long,reviewHandle:String) {}
    suspend fun diagnostics(generation:Long,device:String,windowId:String=""):AdminDiagnosticView =
        throw AdminUiFailure("UNAVAILABLE")
    suspend fun publicationDelta(generation: Long, reference: AdminPublicationRef): AdminPublicationDelta =
        throw AdminUiFailure("UNAVAILABLE")
    suspend fun publication(generation:Long,reference:AdminPublicationRef):AdminPublicationInfo = throw AdminUiFailure("UNAVAILABLE")
    suspend fun checkLocalTrial(generation: Long, review: AdminEditorModel, owner: AdvisoryScreen): Boolean =
        throw AdminUiFailure("UNAVAILABLE")
    suspend fun reviewLocalTrial(
        generation: Long, review: AdminEditorModel, owner: AdvisoryScreen,
    ): AdminTrialReply = AdminTrialReply.checked(checkLocalTrial(generation, review, owner))
    suspend fun trialProgress(generation: Long, owner: AdvisoryScreen): LocalTrialProgress.State? = null
    suspend fun confirmLocalTrial(
        generation: Long, review: AdminEditorModel, owner: AdvisoryScreen,
    ): Boolean = false
    suspend fun editor(generation:Long,command:io.syn443.android.vpn.AdminEditorCoordinator.Command):AdminEditorModel =
        throw AdminUiFailure("UNAVAILABLE")
    suspend fun comparison(generation:Long,command:io.syn443.android.vpn.AdminEditorCoordinator.ComparisonCommand):AdminComparisonModel =
        throw AdminUiFailure("UNAVAILABLE")
    suspend fun promotion(generation: Long, command: io.syn443.android.vpn.AdminEditorCoordinator.PromotionCommand): AdminPromotionView =
        throw AdminUiFailure("UNAVAILABLE")
    suspend fun promotionDraft(generation:Long,command:io.syn443.android.vpn.AdminEditorCoordinator.PromotionDraftCommand):AdminPromotionDraftResult =
        throw AdminUiFailure("UNAVAILABLE")
    suspend fun invitation(generation: Long, screen: String, command: AdminInviteCommand): AdminInviteView =
        throw AdminUiFailure("UNAVAILABLE")
    suspend fun discardInvitation(generation: Long, screen: String) {}
    val servicePortal:Boolean get()=false
    suspend fun webPanel():String
}

/** All RPCs, UTF-8 decoding, JSON work and chunking stay on IO. No credential,
 * operation body or response is logged, persisted or put in an Activity extra. */
internal class ResolverAdminUiBridge(private val resolver:ContentResolver,
    private val service:AdminServiceEntry?=null):AdminUiBridge {
    override val servicePortal:Boolean get()=service!=null
    private val uri="content://io.syn443.control".toUri()
    private suspend fun rpc(method:String,arg:String?=null,extras:Bundle?=null):Bundle=withContext(Dispatchers.IO) {
        try {resolver.call(uri,method,arg,extras)?:throw AdminUiFailure("UNAVAILABLE")}
        catch(e:CancellationException){throw e}
        catch(e:AdminUiFailure){throw e}
        catch(_:Exception){throw AdminUiFailure("UNAVAILABLE")}
    }
    override suspend fun status():AdminUiStatus=withContext(Dispatchers.IO) {
        val raw=rpc("admin-status").getString("json")?:throw AdminUiFailure("UNAVAILABLE")
        require(raw.toByteArray(Charsets.UTF_8).size<=4096)
        val value=Canonical.parse(raw).jsonObject
        require(value.keys==setOf("generation","phase","busy","reason"))
        val generation=value.getValue("generation").jsonPrimitive.let {require(!it.isString);it.long}
        require(generation in 0..9_007_199_254_740_991L)
        val phase=value.getValue("phase").jsonPrimitive.let {require(it.isString);AdminUiPhase.valueOf(it.content)}
        val busy=value.getValue("busy").jsonPrimitive.let {require(!it.isString);it.boolean}
        val reason=value.getValue("reason").jsonPrimitive.let {require(it.isString && it.content.length<=64);it.content}
        // The saved Activity intent can outlive the controller's service
        // selection. Never present a different selection's session or actions.
        service?.let { requireSelection(it) }
        AdminUiStatus(generation,phase,busy,reason)
    }
    override suspend fun login(generation:Long)=rpc("admin-login",generation.toString(),service?.extras()).getBoolean("admitted")
    override suspend fun logout(generation:Long)=rpc("admin-logout",generation.toString()).getBoolean("admitted")
    override suspend fun browser(generation:Long):AdminBrowserLaunch=withContext(Dispatchers.IO) {
        val id=UUID.randomUUID().toString().replace("-","")
        val extras=Bundle().apply {putLong("generation",generation)}
        if(!rpc("admin-browser-start",id,extras).getBoolean("admitted")) {
            val current=status()
            throw AdminUiFailure(if(current.generation!=generation || current.phase!=AdminUiPhase.BROWSER)"REAUTHENTICATE" else "BUSY")
        }
        val started=SystemClock.elapsedRealtime()
        var launch:AdminBrowserLaunch?=null
        try {
            while(SystemClock.elapsedRealtime()-started in 0..29_999) {
                val reply=rpc("admin-browser-result",id,extras)
                val raw=reply.getString("json")?:throw AdminUiFailure("INVALID_REPLY")
                require(raw.toByteArray(Charsets.UTF_8).size<=4096)
                val meta=Canonical.parse(raw).jsonObject
                when(meta.getValue("state").jsonPrimitive.content) {
                    "pending"->delay(1000)
                    "done"->{
                        val url=reply.getString("url")?:throw AdminUiFailure("INVALID_REPLY")
                        val deadline=reply.get("expiresAtElapsedMs")
                        require(deadline is Long)
                        val now=SystemClock.elapsedRealtime()
                        require(deadline>now && deadline-now<=5000)
                        launch=AdminBrowserLaunch(AdminLoginBrowser.checked(url),deadline)
                        break
                    }
                    "failed"->throw AdminUiFailure(meta["reason"]?.jsonPrimitive?.content?:"UNAVAILABLE")
                    "gone"->{
                        val current=status()
                        throw AdminUiFailure(if(current.generation!=generation || current.phase!=AdminUiPhase.BROWSER)"REAUTHENTICATE" else "UNAVAILABLE")
                    }
                    else->throw AdminUiFailure("INVALID_REPLY")
                }
            }
        } finally {
            withContext(NonCancellable+Dispatchers.IO) {runCatching {rpc("admin-browser-cancel",id,extras)}}
        }
        val ready=launch?:throw AdminUiFailure("UNAVAILABLE")
        if(!ready.fresh(SystemClock.elapsedRealtime()))throw AdminUiFailure("UNAVAILABLE")
        ready
    }
    override suspend fun callback(raw:String) {returnFromBrowser(raw)}

    internal suspend fun returnFromBrowser(raw:String):AdminReturnRoute? {
        require(raw.length in 1..8192)
        val reply=rpc("admin-callback",raw)
        if(!reply.getBoolean("ok") || !reply.getBoolean("admitted"))return null
        val service=when(reply.keySet()) {
            setOf("ok","admitted")->null
            setOf("ok","admitted","selection")->AdminServiceEntry.decode(requireNotNull(reply.getBundle("selection")))
            else->throw AdminUiFailure("INVALID_REPLY")
        }
        return AdminReturnRoute(service)
    }
    private suspend fun read(generation:Long,action:AdminReadAction,target:String,prefix:String="",publication:AdminPublicationRef?=null,
        owner:String="",windowId:String=""):ByteArray {
        require(generation>=0 && action.accepts(target,prefix,owner,windowId))
        require(when (action) {
            AdminReadAction.PUBLICATION -> publication?.device == target
            AdminReadAction.COMPARISON -> publication != null && publication.device == target && publication.revision >= 2L
            else -> publication == null
        })
        val id=UUID.randomUUID().toString().replace("-","")
        val extras=Bundle().apply {
            putLong("generation",generation);putString("action",action.wire);putString("target",target)
            if(prefix.isNotEmpty())putString("prefix",prefix)
            if(action==AdminReadAction.OWNER_DEVICES)putString("owner",owner)
            if(action==AdminReadAction.DIAGNOSTIC_RESULT)putString("windowId",windowId)
            publication?.let {putLong("publicationRevision",it.revision);putString("publicationHash",it.hash)}
        }
        val resultExtras=Bundle().apply {putLong("generation",generation)}
        if(!rpc("admin-read-start",id,extras).getBoolean("admitted")) {
            val current=status()
            throw AdminUiFailure(if(current.generation!=generation || current.phase!=AdminUiPhase.AUTHENTICATED)"REAUTHENTICATE" else "BUSY")
        }
        val started=SystemClock.elapsedRealtime()
        try {
            while(SystemClock.elapsedRealtime()-started in 0..59_999) {
                val reply=rpc("admin-read-result",id,resultExtras)
                val raw=reply.getString("json")?:throw AdminUiFailure("INVALID_REPLY")
                val meta=withContext(Dispatchers.IO) {
                    require(raw.toByteArray(Charsets.UTF_8).size<=4096)
                    Canonical.parse(raw).jsonObject
                }
                when(meta.getValue("state").jsonPrimitive.content) {
                    "pending"->delay(1000)
                    "done"->return (reply.getByteArray("body")?:throw AdminUiFailure("INVALID_REPLY")).also {
                        require(it.size in 1..action.maxBytes)
                    }
                    "failed"->throw AdminUiFailure(meta["reason"]?.jsonPrimitive?.content?:"UNAVAILABLE")
                    "gone"->{
                        val current=status()
                        throw AdminUiFailure(if(current.generation!=generation || current.phase!=AdminUiPhase.AUTHENTICATED)"REAUTHENTICATE" else "UNAVAILABLE")
                    }
                    else->throw AdminUiFailure("INVALID_REPLY")
                }
            }
            throw AdminUiFailure("UNAVAILABLE")
        } finally {
            withContext(NonCancellable+Dispatchers.IO) {runCatching {rpc("admin-read-cancel",id,resultExtras)}}
        }
    }
    override suspend fun devices(generation:Long,after:String,prefix:String)=withContext(Dispatchers.IO) {
        val started = SystemClock.elapsedRealtime()
        val raw = read(generation, AdminReadAction.DEVICES, after, prefix)
        try { AdminWire.page(raw, after, prefix, started) } finally { raw.fill(0) }
    }
    override suspend fun users(generation:Long,after:String,prefix:String)=withContext(Dispatchers.IO) {
        val raw=read(generation,AdminReadAction.USERS,after,prefix)
        try { AdminWire.users(raw,after,prefix) } finally { raw.fill(0) }
    }
    override suspend fun devicesForOwner(generation:Long,owner:String,after:String,prefix:String)=withContext(Dispatchers.IO) {
        val started=SystemClock.elapsedRealtime()
        val raw=read(generation,AdminReadAction.OWNER_DEVICES,after,prefix,owner=owner)
        try { AdminWire.page(raw,after,prefix,started,requireExpiry=true) } finally { raw.fill(0) }
    }
    override suspend fun document(generation:Long,action:AdminReadAction,target:String)=withContext(Dispatchers.IO) {
        require(action in setOf(AdminReadAction.CONFIGURATION,AdminReadAction.RUNTIME))
        val started = SystemClock.elapsedRealtime()
        val raw = read(generation, action, target)
        try { AdminWire.document(raw, action, target, started) } finally { raw.fill(0) }
    }
    private fun invitationInput(generation: Long, screen: String) = Bundle().apply {
        require(generation >= 0 && screen.matches(Regex("[a-f0-9]{32}")))
        putLong("generation", generation)
        putString("screen", screen)
    }

    override suspend fun discardInvitation(generation: Long, screen: String) {
        rpc("admin-invitation-discard", extras = invitationInput(generation, screen))
    }

    override suspend fun invitation(generation: Long, screen: String, command: AdminInviteCommand): AdminInviteView {
        val input = try { invitationInput(generation, screen).apply {
            putBundle("command", AdminInvitationIpc.request(command))
        } } catch (_: Exception) { throw AdminUiFailure("INVALID_CONFIGURATION") }
        var transferring = false
        try {
            return operationReply(generation, "admin-invitation-start", input, AdminInvitationIpc.MAX_BYTES) { id, raw ->
                val view = try { AdminInvitationIpc.decode(raw) }
                    catch (_: Exception) { throw AdminUiFailure("INVALID_REPLY") }
                    finally { raw.fill(0) }
                if (view.handle.isNotEmpty()) {
                    transferring = true
                    val claim = invitationInput(generation, screen).apply { putString("handle", view.handle) }
                    if (!rpc("admin-invitation-receive", id, claim).getBoolean("admitted"))
                        throw AdminUiFailure("REVIEW_EXPIRED")
                }
                if ((view.link.isNotEmpty() || view.handle.isNotEmpty()) &&
                    SystemClock.elapsedRealtime() >= view.untilElapsedMs) throw AdminUiFailure("REVIEW_EXPIRED")
                view
            }
        } catch (error: Exception) {
            if (transferring) withContext(NonCancellable + Dispatchers.IO) {
                runCatching { discardInvitation(generation, screen) }
            }
            throw error
        } finally { input.clear() }
    }

    private fun reviewInput(generation: Long, handle: String) = Bundle().apply {
        putLong("generation", generation)
        putString("reviewHandle", handle)
    }

    override suspend fun revocationStatus(generation: Long, device: String): AdminAccessView {
        require(generation >= 0 && AdminReadAction.REVOCATION.accepts(device))
        val input = Bundle().apply { putLong("generation", generation); putString("device", device) }
        var transferring = ""
        try {
            return operationReply(generation, "admin-revocation-review", input, AdminRevocationIpc.REVIEW_BYTES) { id, raw ->
                val view = try { AdminRevocationIpc.view(raw, device, SystemClock.elapsedRealtime()) }
                    catch (_: Exception) { throw AdminUiFailure("INVALID_REPLY") }
                    finally { raw.fill(0) }
                if (view.reviewHandle.isNotEmpty()) {
                    transferring = view.reviewHandle
                    if (!rpc("admin-revocation-receive", id, reviewInput(generation, transferring)).getBoolean("admitted"))
                        throw AdminUiFailure("REVIEW_EXPIRED")
                }
                view
            }
        } catch (error: Exception) {
            if (transferring.isNotEmpty()) withContext(NonCancellable + Dispatchers.IO) {
                runCatching { discardRevocation(generation, transferring) }
            }
            throw error
        }
    }

    override suspend fun discardRevocation(generation: Long, reviewHandle: String) {
        if (generation >= 0 && editorDigest(reviewHandle))
            rpc("admin-revocation-discard", extras = reviewInput(generation, reviewHandle))
    }

    override suspend fun applyRevocation(generation: Long, device: String, reviewHandle: String,
        confirmDevice: String): Long {
        if (generation < 0 || !AdminReadAction.REVOCATION.accepts(device) || device != confirmDevice)
            throw AdminUiFailure("INVALID_CONFIGURATION")
        if (!editorDigest(reviewHandle)) throw AdminUiFailure("REVIEW_EXPIRED")
        val input = reviewInput(generation, reviewHandle).apply {
            putString("device", device)
            putString("confirmDevice", confirmDevice)
        }
        return operationReply(generation, "admin-revocation-apply", input, AdminRevocationIpc.RECEIPT_BYTES) { _, raw ->
            try { AdminRevocationIpc.recorded(raw, device) }
            catch (_: Exception) { throw AdminUiFailure("INVALID_REPLY") }
            finally { raw.fill(0) }
        }
    }
    override suspend fun diagnostics(generation:Long,device:String,windowId:String)=withContext(Dispatchers.IO) {
        val action=if(windowId.isEmpty())AdminReadAction.DIAGNOSTIC_WINDOW else AdminReadAction.DIAGNOSTIC_RESULT
        val started=SystemClock.elapsedRealtime()
        val raw=read(generation,action,device,windowId=windowId)
        try { diagnosticView(raw,device,windowId,started,SystemClock.elapsedRealtime()) } finally { raw.fill(0) }
    }
    override suspend fun publication(generation:Long,reference:AdminPublicationRef)=withContext(Dispatchers.IO) {
        val raw=read(generation,AdminReadAction.PUBLICATION,reference.device,publication=reference)
        try {AdminPublicationWire.decode(raw,reference)} finally {raw.fill(0)}
    }
    override suspend fun publicationDelta(generation: Long, reference: AdminPublicationRef): AdminPublicationDelta =
        withContext(Dispatchers.IO) {
            val raw = read(generation, AdminReadAction.COMPARISON, reference.device, publication = reference)
            try {
                AdminPublicationDelta.decode(raw, reference.device, reference.revision, reference.hash)
            } catch (_: Exception) {
                throw AdminUiFailure("INVALID_REPLY")
            } finally {
                raw.fill(0)
            }
        }

    internal fun editorInput(generation:Long,command:io.syn443.android.vpn.AdminEditorCoordinator.Command):Bundle {
        require(generation>=0 && command.pages.size<=64 && command.pages.all {it.length<=8192} &&
            command.pages.sumOf {it.toByteArray(Charsets.UTF_8).size}<=262_144)
        return Bundle().apply {
            putLong("generation",generation);putString("kind",command.kind.name);putString("device",command.device)
            putString("binding",command.binding);putLong("localRevision",command.localRevision)
            putStringArrayList("pages",ArrayList(command.pages));putString("reviewBinding",command.reviewBinding)
            putLong("reviewDeadline",command.reviewDeadline)
            putString("comparisonBinding",command.comparisonBinding)
            putString("operationBinding",command.operationBinding)
            command.initialDraft?.let { row ->
                putString("draftId", row.id)
                putLong("draftRevision", row.revision)
                putLong("draftSavedAtMs", row.savedAtMs)
            }
        }
    }
    override suspend fun checkLocalTrial(
        generation: Long, review: AdminEditorModel, owner: AdvisoryScreen,
    ): Boolean = withContext(Dispatchers.IO) {
        fun current() = service == null && owner.active && review.canCheckLocalTrial &&
            SystemClock.elapsedRealtime() < review.reviewDeadlineElapsed
        if (!current()) throw AdminUiFailure("REVIEW_EXPIRED")
        owner.pipe().use { reader ->
            val input = AdminTrialRequest.bundle(generation, review, owner.token, reader)
            if (!current()) throw AdminUiFailure("REVIEW_EXPIRED")
            operationReply(generation, "admin-local-trial-check", input, 1) { _, bytes ->
                val passed = AdminTrialRequest.decode(bytes)
                if (!current()) throw AdminUiFailure("REVIEW_EXPIRED")
                passed
            }.also { if (!current()) throw AdminUiFailure("REVIEW_EXPIRED") }
        }
    }

    override suspend fun reviewLocalTrial(
        generation: Long, review: AdminEditorModel, owner: AdvisoryScreen,
    ): AdminTrialReply = trialReply(generation, review, owner, false, AdminTrialReply.MAX_BYTES) { bytes ->
        AdminTrialReply.decode(bytes, SystemClock.elapsedRealtime())
    }

    override suspend fun trialProgress(generation: Long, owner: AdvisoryScreen): LocalTrialProgress.State? {
        if (service != null || !owner.active || generation !in 0L..9_007_199_254_740_991L) return null
        val input = Bundle().apply { putLong("generation", generation); putBinder("owner", owner.token) }
        val value = rpc("admin-local-trial-progress", extras = input)
        if (!owner.active) return null
        return readTrialProgress(value)
    }

    override suspend fun confirmLocalTrial(
        generation: Long, review: AdminEditorModel, owner: AdvisoryScreen,
    ): Boolean = trialReply(generation, review, owner, true, 1) { AdminTrialRequest.decode(it) }

    private suspend fun <T> trialReply(
        generation: Long, review: AdminEditorModel, owner: AdvisoryScreen,
        confirming: Boolean, limit: Int, decode: (ByteArray) -> T,
    ): T = withContext(Dispatchers.IO) {
        val began = SystemClock.elapsedRealtime()
        fun requireLive() {
            if (service != null || !owner.active || !review.canCheckLocalTrial || review.busy || review.readOnly ||
                SystemClock.elapsedRealtime() !in began until review.reviewDeadlineElapsed)
                throw AdminUiFailure("REVIEW_EXPIRED")
        }
        requireLive()
        val method = if (confirming) "admin-local-trial-confirm" else "admin-local-trial-prepare"
        (if (confirming) owner.confirmationPipe() else owner.pipe()).use { reader ->
            val input = AdminTrialRequest.bundle(generation, review, owner.token, reader)
            requireLive()
            operationReply(generation, method, input, limit) { _, bytes ->
                try {
                    requireLive()
                    decode(bytes)
                } finally {
                    bytes.fill(0)
                }
            }.also { requireLive() }
        }
    }

    override suspend fun editor(generation:Long,command:io.syn443.android.vpn.AdminEditorCoordinator.Command):AdminEditorModel=withContext(Dispatchers.IO) {
        val input=editorInput(generation,command)
        AdminEditorWire.decode(editorReply(generation,"admin-editor-start",input,AdminEditorWire.MAX_BODY))
    }
    override suspend fun comparison(generation:Long,command:io.syn443.android.vpn.AdminEditorCoordinator.ComparisonCommand):AdminComparisonModel=withContext(Dispatchers.IO) {
        require(generation>=0 && AdminWire.id.matches(command.device) && command.documentBinding.length in 1..128 &&
            command.localRevision>0 && command.comparisonBinding.length<=43 && command.offset in 0..8194 && command.page in 0..255 &&
            command.rowId.length<=43 && command.choice in setOf("","LOCAL","CURRENT"))
        val input=Bundle().apply {
            putLong("generation",generation);putString("kind",command.kind.name);putString("device",command.device)
            putString("documentBinding",command.documentBinding);putLong("localRevision",command.localRevision)
            putString("comparisonBinding",command.comparisonBinding);putString("section",command.section.name)
            putInt("offset",command.offset);putString("rowId",command.rowId);putString("side",command.side.name)
            putInt("page",command.page);putString("choice",command.choice)
        }
        AdminComparisonWire.decode(editorReply(generation,"admin-comparison-start",input,AdminComparisonWire.MAX_BODY))
    }
    override suspend fun promotion(generation: Long, command: io.syn443.android.vpn.AdminEditorCoordinator.PromotionCommand) =
        withContext(Dispatchers.IO) {
            require(generation >= 0 && AdminWire.id.matches(command.device) && AdminWire.id.matches(command.target) &&
                command.documentBinding.length == 43 && command.localRevision > 0)
            val input = Bundle().apply {
                putLong("generation", generation)
                putString("device", command.device)
                putString("documentBinding", command.documentBinding)
                putLong("localRevision", command.localRevision)
                putString("kind", command.kind.name)
                putString("target", command.target)
            }
            val raw = editorReply(generation, "admin-promotion-start", input, AdminPromotionWire.MAX_BODY)
            try { AdminPromotionWire.decode(raw) } finally { raw.fill(0) }
        }
    override suspend fun promotionDraft(generation:Long,command:io.syn443.android.vpn.AdminEditorCoordinator.PromotionDraftCommand)=
        withContext(Dispatchers.IO) {
            require(generation>=0 && AdminWire.id.matches(command.device) && editorDigest(command.documentBinding) &&
                command.localRevision>0 && (command.sealBinding.isEmpty() || !command.save && editorDigest(command.sealBinding)) &&
                (if(command.save)editorDigest(command.reviewBinding) && command.reviewDeadline>0 else command.reviewDeadline==0L))
            val input=Bundle().apply {
                putLong("generation",generation)
                putString("device",command.device)
                putString("documentBinding",command.documentBinding)
                putLong("localRevision",command.localRevision)
                putString("reviewBinding",command.reviewBinding)
                putLong("reviewDeadline",command.reviewDeadline)
                putString("sealBinding",command.sealBinding)
            }
            val raw=editorReply(generation,"admin-promotion-draft-start",input,AdminPromotionWire.MAX_STATUS_BYTES)
            try {AdminPromotionWire.decodeStatus(raw)} finally {raw.fill(0)}
        }
    private suspend fun editorReply(generation:Long,startMethod:String,input:Bundle,maxBody:Int):ByteArray {
        require(startMethod in setOf("admin-editor-start","admin-comparison-start","admin-promotion-start","admin-promotion-draft-start"))
        return operationReply(generation,startMethod,input,maxBody) { _, bytes -> bytes }
    }
    private suspend fun <T> operationReply(generation:Long,startMethod:String,input:Bundle,maxBody:Int,
        receive:suspend (String,ByteArray)->T):T=withContext(Dispatchers.IO) {
        require(maxBody in 1..524_288)
        val id=UUID.randomUUID().toString().replace("-","")
        val resultInput=Bundle().apply {putLong("generation",generation)}
        try {
            if(!rpc(startMethod,id,input).getBoolean("admitted")) {
                val current=status()
                throw AdminUiFailure(when {
                    current.generation!=generation || current.phase!=AdminUiPhase.AUTHENTICATED -> "REAUTHENTICATE"
                    startMethod in setOf("admin-revocation-apply", "admin-invitation-start") && !current.busy -> "REVIEW_EXPIRED"
                    else -> "BUSY"
                })
            }
            val started=SystemClock.elapsedRealtime()
            while(SystemClock.elapsedRealtime()-started in 0..59_999) {
                val reply=rpc("admin-read-result",id,resultInput)
                val raw=reply.getString("json")?:throw AdminUiFailure("INVALID_REPLY")
                require(raw.toByteArray(Charsets.UTF_8).size<=4096)
                val meta=Canonical.parse(raw).jsonObject
                when(meta.getValue("state").jsonPrimitive.content) {
                    "pending"->delay(1000)
                    "done"->{
                        val bytes=reply.getByteArray("body")?:throw AdminUiFailure("INVALID_REPLY")
                        if(bytes.size !in 1..maxBody)throw AdminUiFailure("INVALID_REPLY")
                        return@withContext receive(id,bytes)
                    }
                    "failed"->throw AdminUiFailure(meta["reason"]?.jsonPrimitive?.content?:"UNAVAILABLE")
                    "gone"->{
                        val current=status()
                        throw AdminUiFailure(if(current.generation!=generation || current.phase!=AdminUiPhase.AUTHENTICATED)"REAUTHENTICATE" else "UNAVAILABLE")
                    }
                    else->throw AdminUiFailure("INVALID_REPLY")
                }
            }
            throw AdminUiFailure("UNAVAILABLE")
        }finally {
            withContext(NonCancellable+Dispatchers.IO) {runCatching {rpc("admin-read-cancel",id,resultInput)}}
        }
    }
    private suspend fun requireSelection(entry: AdminServiceEntry) {
        val raw = rpc("auth-status").getString("json") ?: throw AdminUiFailure("UNAVAILABLE")
        if (JSONObject(raw).serviceAdminSelection(entry.generation) != entry.selection)
            throw AdminUiFailure("SERVICE_CHANGED")
    }
    private suspend fun serviceOrigin(entry:AdminServiceEntry):String {
        requireSelection(entry)
        val ticket=UUID.randomUUID().toString().replace("-","")
        val request=Bundle().apply {putLong("generation",entry.generation)}
        if(!rpc("auth-portal-start",ticket,request).getBoolean("admitted"))throw AdminUiFailure("UNAVAILABLE")
        repeat(50) {
            val origin=rpc("auth-portal-result",ticket).getString("origin")
            if(origin!=null) {
                requireSelection(entry)
                return origin
            }
            delay(100)
        }
        throw AdminUiFailure("UNAVAILABLE")
    }

    override suspend fun webPanel():String=withContext(Dispatchers.IO) {
        service?.let { return@withContext serviceOrigin(it) }
        // Ordinary device navigation has its own generation and server hint.
        // Never substitute the separate administrative session generation.
        fun generation(raw:String):Long=Canonical.parse(raw).jsonObject.getValue("generation").jsonPrimitive.long
        val captured=generation(rpc("auth-status").getString("json")?:throw AdminUiFailure("UNAVAILABLE"))
        require(captured>=0)
        fun url(reply:Bundle)=reply.getString("url").takeIf {reply.getBoolean("ok")}
        url(rpc("auth-admin-panel",captured.toString()))?.let {return@withContext it}
        rpc("auth-admin-poll",captured.toString())
        val started=SystemClock.elapsedRealtime()
        while(SystemClock.elapsedRealtime()-started in 0..59_999) {
            delay(1000)
            require(generation(rpc("auth-status").getString("json")?:throw AdminUiFailure("UNAVAILABLE"))==captured)
            url(rpc("auth-admin-panel",captured.toString()))?.let {return@withContext it}
        }
        throw AdminUiFailure("UNAVAILABLE")
    }
}

/** Presentation-only decoder. The controller/core independently validates API
 * authority and DTOs; this layer keeps raw configuration text intact. */
internal object AdminWire {
    const val MAX_BODY=524288
    val id=Regex("[A-Za-z0-9_-]{1,64}")
    private fun text(raw:ByteArray):String {
        check(Looper.myLooper()!=Looper.getMainLooper())
        require(raw.size in 1..MAX_BODY)
        return Policy.utf8(raw)
    }
    private fun number(value: JsonElement): Long = value.jsonPrimitive.let {
        require(!it.isString)
        it.long
    }.also { require(it in 0..9_007_199_254_740_991L) }

    // The device clock need not agree with the server clock. Charge the whole
    // Binder read (including queueing and transport) against the server interval.
    private fun deadline(start: Long, observed: Long, until: Long): Long {
        require(observed > 0 && until > observed)
        val duration = until - observed
        require(start in 0L..Long.MAX_VALUE - duration)
        return start + duration
    }

    private fun readTime(start: Long, now: Long?) =
        (now ?: SystemClock.elapsedRealtime()).also { require(start in 0L..it) }

    private fun date(time: Long) =
        DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.MEDIUM).format(Date(time))

    private fun activation(device: String, issued: Long, desired: Long, report: JsonObject,
        observed: Long?, expires: Long?): AdminDeviceRow {
        val state = report["state"]?.jsonPrimitive?.let { require(it.isString); it.content }
        require(state == "reported" || expires == null)
        if (state == "awaiting_report" || state == "not_issued") {
            require((state == "not_issued") == (issued == 0L))
            // Go normally omits empty optional fields. The core also accepts
            // their explicit zero values, never a partial activation.
            require(report["activePolicyRevision"] == JsonPrimitive(0L))
            require(report.all { (key, value) ->
                when (key) {
                    "state", "activePolicyRevision" -> true
                    "policyRevision", "receivedAtMs" -> value == JsonPrimitive(0L)
                    "outcome" -> value == JsonPrimitive("")
                    else -> false
                }
            })
            return AdminDeviceRow(device, issued, desired,
                if (state == "not_issued") "Политика ещё не выдана" else "Ожидается отчёт о применении")
        }
        require(state == "historical" || state == "reported")
        require(report.keys == setOf("state", "policyRevision", "activePolicyRevision", "receivedAtMs", "outcome"))
        val policy = number(report.getValue("policyRevision"))
        val active = number(report.getValue("activePolicyRevision"))
        val received = number(report.getValue("receivedAtMs"))
        require(policy > 0 && received > 0 && (state != "reported" || policy == issued))
        val outcome = when (report.getValue("outcome").jsonPrimitive.let { require(it.isString); it.content }) {
            "committed" -> AdminPolicyOutcome.COMMITTED
            "degraded" -> AdminPolicyOutcome.DEGRADED
            "rolled_back" -> AdminPolicyOutcome.ROLLED_BACK
            else -> throw IllegalArgumentException("invalid_activation_outcome")
        }
        if (outcome == AdminPolicyOutcome.ROLLED_BACK) require(active < policy) else require(active == policy)
        if (expires != null && observed != null && received <= observed) {
            return AdminDeviceRow(device, issued, desired, outcome.label, outcome, active, received,
                validUntilElapsedMs = expires)
        }
        // A previous server may omit the deadline. The list can also include a
        // receipt newer than the timestamp at which the server began its query.
        val kind = if (state == "historical") "Есть только исторический отчёт" else "Снимок"
        val label = "$kind от ${date(received)} по политике $policy. ${outcome.label}. " +
            policyAtReport(active) + " Текущее состояние неизвестно."
        return AdminDeviceRow(device, issued, desired, label)
    }

    fun users(raw:ByteArray,after:String,prefix:String=""):AdminUsersPage {
        require(raw.size in 1..AdminReadAction.USERS.maxBytes && AdminReadAction.USERS.accepts(after,prefix))
        val value=Canonical.parse(text(raw)).jsonObject
        require(value.keys==setOf("users","next","observedAtMs"))
        val observed=number(value.getValue("observedAtMs")).also { require(it>0) }
        val rows=value.getValue("users").jsonArray
        require(rows.size<=32)
        var previous=after
        val owners=rows.map { entry ->
            val row=entry.jsonObject
            require(row.keys==setOf("owner"))
            val owner=row.getValue("owner").jsonPrimitive.let { require(it.isString);it.content }
            require(editorDigest(owner) && owner>previous && owner.startsWith(prefix,ignoreCase=true))
            previous=owner
            owner
        }
        val next=value.getValue("next").jsonPrimitive.let { require(it.isString);it.content }
        require(next.isEmpty() || owners.size==32 && next==owners.last())
        return AdminUsersPage(java.util.Collections.unmodifiableList(owners),next,observed)
    }
    fun page(raw:ByteArray,after:String,prefix:String="",startedElapsedMs:Long=SystemClock.elapsedRealtime(),
        nowElapsedMs:Long?=null,requireExpiry:Boolean=false):AdminDevicesPage {
        require(AdminReadAction.DEVICES.accepts(after,prefix))
        val value=Canonical.parse(text(raw)).jsonObject
        require(value.keys - "reportExpiry" == setOf("devices","next","observedAtMs"))
        val timed = "reportExpiry" in value
        require(!requireExpiry || timed)
        if (timed) require(value.getValue("reportExpiry") == JsonPrimitive(true))
        val observed = number(value.getValue("observedAtMs"))
        require(observed > 0)
        val rows=value.getValue("devices").jsonArray
        require(rows.size<=32)
        val devices=rows.map {entry->
            val row=entry.jsonObject
            require(row.keys - "reportValidUntilMs" == setOf("device","policyRevision","desiredRevision","report"))
            val device=row.getValue("device").jsonPrimitive.let {require(it.isString);it.content}
            require(id.matches(device) && device>after && device.startsWith(prefix,ignoreCase=true))
            val issued=number(row.getValue("policyRevision"))
            val desired=number(row.getValue("desiredRevision"))
            val report=row.getValue("report").jsonObject
            val expires = row["reportValidUntilMs"]?.let { deadline(startedElapsedMs, observed, number(it)) }
            require((expires != null) == (timed && report["state"] == JsonPrimitive("reported")))
            activation(device, issued, desired, report, observed, expires)
        }
        require(devices.map {it.id}.distinct().size==devices.size && devices.zipWithNext().all {it.first.id<it.second.id})
        val next=value.getValue("next").jsonPrimitive.let {require(it.isString);it.content}
        require(next.isEmpty() || devices.size==32 && next==devices.last().id)
        val now = readTime(startedElapsedMs, nowElapsedMs)
        return AdminDevicesPage(devices.map { it.expire(now) }, next, observed)
    }
    // The full configuration supports wide effective-field maps. Only lift the
    // two small activation objects here, without JSON number/string coercion.
    private fun flat(value: Any?): JsonObject {
        require(value is JSONObject && value.length() <= 5)
        return buildJsonObject {
            for (key in value.keys()) {
                when (val item = value.get(key)) {
                    is String -> put(key, item)
                    is Int -> put(key, item)
                    is Long -> put(key, item)
                    else -> throw IllegalArgumentException("invalid_activation_field")
                }
            }
        }
    }

    private fun JSONObject.whole(key: String): Long {
        val value = opt(key)
        require(value is Int || value is Long)
        return (value as Number).toLong().also { require(it in 0..9_007_199_254_740_991L) }
    }

    private fun assignment(root: JSONObject, device: String, issued: Long, receipt: AdminDeviceRow?,
                           start: Long): AdminAssignment {
        val revision = root.whole("revision")
        val state = root.opt("state")
        val until = root.whole("approvalUntilMs")
        require(root.whole("currentRevision") == revision && (!root.has("historical") || root.opt("historical") == false))
        if (revision == 0L) require(state == "unassigned" && until == 0L && root.opt("hash") == "")
        else require((state == "assigned" || state == "expired") && until > 0L && root.has("hash"))
        val source = root.opt("publicationSource")
        if (root.has("publicationSource")) {
            if (issued == 0L) require(source == "not_issued")
            else require(source == "unlinked" || source == "different_revision" ||
                source == "matches_desired" && revision > 0L)
        }
        val issuance = when {
            issued == 0L -> "Политика ещё не выдана."
            source == "matches_desired" -> "Политика $issued выдана по этой версии."
            source == "different_revision" -> "Политика $issued выдана по другой версии."
            source == "unlinked" -> "Выдана политика $issued. Источник не зафиксирован."
            else -> "Выдана политика $issued. Связь с назначением неизвестна."
        }
        // The server provides a clock anchor only for a timed report. Other
        // responses describe the assignment at read time, never a live success.
        val observed = root.optJSONObject("reportTiming")?.whole("observedAtMs")
        val expired = state == "expired" || state == "assigned" && observed != null && until <= observed
        val end = if (state == "assigned" && !expired && observed != null) deadline(start, observed, until) else null
        val application = when {
            state != "assigned" || expired || source != "matches_desired" -> null
            end == null || receipt?.currentOutcome == null -> "Применение этой версии пока не подтверждено."
            receipt.currentOutcome == AdminPolicyOutcome.COMMITTED -> "Устройство подтвердило применение этой версии."
            receipt.currentOutcome == AdminPolicyOutcome.DEGRADED -> "Устройство применило эту версию с ограничениями."
            receipt.activePolicyRevision == 0L -> "Откат на устройстве. Активной политики нет."
            else -> "Откат на устройстве. Активна политика " + requireNotNull(receipt.activePolicyRevision) + "."
        }
        return AdminAssignment(device, revision, issuance, application, end, expired)
    }

    private fun cardReceipt(root: JSONObject, device: String, start: Long, issued: Long?): AdminDeviceRow? {
        if (!root.has("activation")) {
            require(!root.has("reportTiming"))
            return null
        }
        requireNotNull(issued)
        val report = flat(root.opt("activation"))
        val timing = if (root.has("reportTiming")) flat(root.opt("reportTiming")) else null
        if (timing == null) return activation(device, issued, 0, report, null, null)
        require(timing.keys == setOf("observedAtMs", "validUntilMs"))
        val observed = number(timing.getValue("observedAtMs"))
        val expires = deadline(start, observed, number(timing.getValue("validUntilMs")))
        return activation(device, issued, 0, report, observed, expires)
    }

    fun document(raw:ByteArray,action:AdminReadAction,target:String,startedElapsedMs:Long=SystemClock.elapsedRealtime(),
        nowElapsedMs:Long?=null):AdminDocument {
        require(action in setOf(AdminReadAction.CONFIGURATION,AdminReadAction.RUNTIME) && id.matches(target))
        if (action == AdminReadAction.RUNTIME) require(raw.size in 1..4096)
        val text=text(raw)
        val root=JSONObject(text)
        require(root.get("device") is String && root.getString("device")==target)
        // The controller has already parsed the closed inventory schema, including the
        // wide effective-field maps. Never infer an account from the list or a nested layer.
        val owner=if(action==AdminReadAction.CONFIGURATION && root.has("owner")) {
            val value=root.get("owner")
            require(value is String && id.matches(value))
            value.takeIf(::editorDigest).orEmpty()
        } else ""
        require(action == AdminReadAction.CONFIGURATION || !root.has("reportTiming"))
        val config = action == AdminReadAction.CONFIGURATION
        val issued = if (config && root.has("policyRevision")) root.whole("policyRevision") else null
        val receipt = if (config) cardReceipt(root, target, startedElapsedMs, issued) else null
        val assignment = if (config && root.has("state"))
            assignment(root, target, requireNotNull(issued), receipt, startedElapsedMs) else null
        val runtime = if (action == AdminReadAction.RUNTIME) runtimeReceiptSummary(text, target, startedElapsedMs) else null
        val summary=if(action==AdminReadAction.CONFIGURATION) {
            val detail = when {
                receipt == null -> "Статус применения неизвестен."
                receipt.currentOutcome == null -> receipt.report.trimEnd('.') + "."
                else -> "Отчёт от ${date(requireNotNull(receipt.receivedAtMs))} по политике ${receipt.policyRevision}. " +
                    receipt.report + ". " + policyAtReport(requireNotNull(receipt.activePolicyRevision))
            }
            "Конфигурация сервера. $detail Применение политики не подтверждает текущее соединение."
        } else requireNotNull(runtime).summary
        val chunks=ArrayList<String>();var at=0
        while(at<text.length) {
            var end=minOf(at+2048,text.length)
            if(end<text.length && text[end-1].isHighSurrogate() && text[end].isLowSurrogate())end--
            chunks+=text.substring(at,end);at=end
        }
        require(chunks.size<=512)
        val publication=if(action==AdminReadAction.CONFIGURATION && root.has("revision") && root.has("hash")) {
            val revision=root.whole("revision")
            if(revision==0L)null else {
                require(root.get("hash") is String)
                AdminPublicationRef(target,revision,root.getString("hash"))
            }
        } else null
        return AdminDocument(chunks.toList(), summary, publication, receipt?.validUntilElapsedMs ?: runtime?.validUntilElapsedMs,
            owner, issuedRevision = issued, route = runtime?.route, assignment = assignment)
            .expire(readTime(startedElapsedMs, nowElapsedMs))
    }
}
