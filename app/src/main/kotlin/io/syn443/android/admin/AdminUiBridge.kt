package io.syn443.android.admin

import android.content.ContentResolver
import android.os.Bundle
import android.os.Looper
import android.os.SystemClock
import androidx.core.net.toUri
import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.*
import org.json.JSONObject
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
internal data class AdminDeviceRow(val id:String,val policyRevision:Long,val desiredRevision:Long,val report:String,
    val currentOutcome:AdminPolicyOutcome?=null,val activePolicyRevision:Long?=null,val receivedAtMs:Long?=null,
    val needsRefresh:Boolean=false) {
    // Keep only the navigation anchor if the card is being rechecked or the read failed.
    fun withoutReport() = AdminDeviceRow(id, 0, 0, "", needsRefresh = true)
    val hasPolicyIssue:Boolean get()=currentOutcome==AdminPolicyOutcome.DEGRADED || currentOutcome==AdminPolicyOutcome.ROLLED_BACK
    override fun toString()="AdminDeviceRow([redacted])"
}
internal data class AdminDevicesPage(val devices:List<AdminDeviceRow>,val next:String,val observedAtMs:Long) {
    fun withRow(row: AdminDeviceRow) = copy(devices = devices.map { if (it.id == row.id) row else it })
    override fun toString()="AdminDevicesPage([redacted])"
}
internal data class AdminDocument(val chunks:List<String>,val summary:String,val publicationRef:AdminPublicationRef?=null) {
    override fun toString()="AdminDocument([redacted])"
}
internal class AdminBrowserLaunch(val url:String,private val expiresAtElapsedMs:Long) {
    init {require(expiresAtElapsedMs>0)}
    fun fresh(now:Long)=now>=0 && now<expiresAtElapsedMs
    override fun toString()="AdminBrowserLaunch([redacted])"
}
internal enum class AdminReadAction(val wire:String) { DEVICES("devices"), CONFIGURATION("configuration"), RUNTIME("runtime"), PUBLICATION("publication") }
internal class AdminUiFailure(code:String):Exception("administrative_operation_failed") {
    val code=code.uppercase(Locale.ROOT)
}

internal fun adminErrorText(code:String)=when(code.uppercase(Locale.ROOT)) {
    "REAUTHENTICATE","SESSION_EXPIRED","ACCOUNT_CHANGED"->"Сессия завершена. Войдите как администратор снова."
    "ACCESS_DENIED"->"Недостаточно прав для этого действия."
    "BUSY"->"Другая операция ещё выполняется. Повторите попытку."
    "TRANSPORT"->"Сервер управления недоступен. Проверьте сеть и повторите попытку."
    "CANCELLED"->"Операция отменена."
    "BROWSER_UNAVAILABLE"->"Не удалось открыть браузер. Проверьте, что он установлен."
    else->"Данные временно недоступны. Обновите состояние и повторите попытку."
}

internal interface AdminUiBridge {
    suspend fun status():AdminUiStatus
    suspend fun login(generation:Long):Boolean
    suspend fun logout(generation:Long):Boolean
    suspend fun browser(generation:Long):AdminBrowserLaunch
    suspend fun callback(raw:String)
    suspend fun devices(generation:Long,after:String="",prefix:String=""):AdminDevicesPage
    suspend fun document(generation:Long,action:AdminReadAction,target:String):AdminDocument
    suspend fun publication(generation:Long,reference:AdminPublicationRef):AdminPublicationInfo = throw AdminUiFailure("UNAVAILABLE")
    suspend fun editor(generation:Long,command:io.syn443.android.vpn.AdminEditorCoordinator.Command):AdminEditorModel =
        throw AdminUiFailure("UNAVAILABLE")
    suspend fun comparison(generation:Long,command:io.syn443.android.vpn.AdminEditorCoordinator.ComparisonCommand):AdminComparisonModel =
        throw AdminUiFailure("UNAVAILABLE")
    suspend fun promotion(generation: Long, command: io.syn443.android.vpn.AdminEditorCoordinator.PromotionCommand): AdminPromotionView =
        throw AdminUiFailure("UNAVAILABLE")
    suspend fun promotionDraft(generation:Long,command:io.syn443.android.vpn.AdminEditorCoordinator.PromotionDraftCommand):AdminPromotionDraftResult =
        throw AdminUiFailure("UNAVAILABLE")
    suspend fun webPanel():String
}

/** All RPCs, UTF-8 decoding, JSON work and chunking stay on IO. No credential,
 * operation body or response is logged, persisted or put in an Activity extra. */
internal class ResolverAdminUiBridge(private val resolver:ContentResolver):AdminUiBridge {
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
        AdminUiStatus(generation,phase,busy,reason)
    }
    override suspend fun login(generation:Long)=rpc("admin-login",generation.toString()).getBoolean("admitted")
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
                    "gone"->throw AdminUiFailure("UNAVAILABLE")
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
    override suspend fun callback(raw:String) {
        require(raw.length in 1..8192)
        rpc("admin-callback",raw)
    }
    private suspend fun read(generation:Long,action:AdminReadAction,target:String,prefix:String="",publication:AdminPublicationRef?=null):ByteArray {
        require(generation>=0 && (target.isEmpty() && action==AdminReadAction.DEVICES || AdminWire.id.matches(target)))
        require(if(action==AdminReadAction.PUBLICATION)publication?.device==target else publication==null)
        val id=UUID.randomUUID().toString().replace("-","")
        require(prefix.isEmpty() || action==AdminReadAction.DEVICES && AdminWire.id.matches(prefix))
        val extras=Bundle().apply {
            putLong("generation",generation);putString("action",action.wire);putString("target",target)
            if(prefix.isNotEmpty())putString("prefix",prefix)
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
                        require(it.size in 1..(if(action==AdminReadAction.PUBLICATION)1024 else AdminWire.MAX_BODY))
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
        AdminWire.page(read(generation,AdminReadAction.DEVICES,after,prefix),after,prefix)
    }
    override suspend fun document(generation:Long,action:AdminReadAction,target:String)=withContext(Dispatchers.IO) {
        require(action in setOf(AdminReadAction.CONFIGURATION,AdminReadAction.RUNTIME))
        AdminWire.document(read(generation,action,target),action,target)
    }
    override suspend fun publication(generation:Long,reference:AdminPublicationRef)=withContext(Dispatchers.IO) {
        val raw=read(generation,AdminReadAction.PUBLICATION,reference.device,publication=reference)
        try {AdminPublicationWire.decode(raw,reference)} finally {raw.fill(0)}
    }
    override suspend fun editor(generation:Long,command:io.syn443.android.vpn.AdminEditorCoordinator.Command):AdminEditorModel=withContext(Dispatchers.IO) {
        require(generation>=0 && command.pages.size<=64 && command.pages.all {it.length<=8192} &&
            command.pages.sumOf {it.toByteArray(Charsets.UTF_8).size}<=262_144)
        val input=Bundle().apply {
            putLong("generation",generation);putString("kind",command.kind.name);putString("device",command.device)
            putString("binding",command.binding);putLong("localRevision",command.localRevision)
            putStringArrayList("pages",ArrayList(command.pages));putString("reviewBinding",command.reviewBinding)
            putLong("reviewDeadline",command.reviewDeadline)
            putString("comparisonBinding",command.comparisonBinding)
            putString("operationBinding",command.operationBinding)
        }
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
    private suspend fun editorReply(generation:Long,startMethod:String,input:Bundle,maxBody:Int):ByteArray=withContext(Dispatchers.IO) {
        require(startMethod in setOf("admin-editor-start","admin-comparison-start","admin-promotion-start","admin-promotion-draft-start") && maxBody in 1..524_288)
        val id=UUID.randomUUID().toString().replace("-","")
        val resultInput=Bundle().apply {putLong("generation",generation)}
        if(!rpc(startMethod,id,input).getBoolean("admitted")) {
            val current=status()
            throw AdminUiFailure(if(current.generation!=generation || current.phase!=AdminUiPhase.AUTHENTICATED)"REAUTHENTICATE" else "BUSY")
        }
        val started=SystemClock.elapsedRealtime()
        try {
            while(SystemClock.elapsedRealtime()-started in 0..59_999) {
                val reply=rpc("admin-read-result",id,resultInput)
                val raw=reply.getString("json")?:throw AdminUiFailure("INVALID_REPLY")
                require(raw.toByteArray(Charsets.UTF_8).size<=4096)
                val meta=Canonical.parse(raw).jsonObject
                when(meta.getValue("state").jsonPrimitive.content) {
                    "pending"->delay(1000)
                    "done"->return@withContext (reply.getByteArray("body")?:throw AdminUiFailure("INVALID_REPLY")).also {require(it.size in 1..maxBody)}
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
    override suspend fun webPanel():String=withContext(Dispatchers.IO) {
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
    fun page(raw:ByteArray,after:String,prefix:String=""):AdminDevicesPage {
        val value=Canonical.parse(text(raw)).jsonObject
        require(value.keys==setOf("devices","next","observedAtMs"))
        fun number(value:JsonElement):Long=value.jsonPrimitive.let {require(!it.isString);it.long}.also {require(it in 0..9_007_199_254_740_991L)}
        val rows=value.getValue("devices").jsonArray
        require(rows.size<=32)
        val devices=rows.map {entry->
            val row=entry.jsonObject
            require(row.keys==setOf("device","policyRevision","desiredRevision","report"))
            val device=row.getValue("device").jsonPrimitive.let {require(it.isString);it.content}
            require(id.matches(device) && device>after && device.startsWith(prefix,ignoreCase=true))
            val issued=number(row.getValue("policyRevision"))
            val desired=number(row.getValue("desiredRevision"))
            val report=row.getValue("report").jsonObject
            val state=report.getValue("state").jsonPrimitive.let {require(it.isString);it.content}
            if(state=="reported") {
                // Only a current receipt can provide the active revision. A rollback
                // can legitimately leave the recipient without any active policy.
                require(report.keys==setOf("state","policyRevision","activePolicyRevision","receivedAtMs","outcome"))
                require(issued>0 && number(report.getValue("policyRevision"))==issued)
                val active=number(report.getValue("activePolicyRevision"))
                val received=number(report.getValue("receivedAtMs"))
                require(received>0)
                val outcome=when(report.getValue("outcome").jsonPrimitive.let {require(it.isString);it.content}) {
                    "committed"->AdminPolicyOutcome.COMMITTED
                    "degraded"->AdminPolicyOutcome.DEGRADED
                    "rolled_back"->AdminPolicyOutcome.ROLLED_BACK
                    else->throw IllegalArgumentException("invalid_activation_outcome")
                }
                if(outcome==AdminPolicyOutcome.ROLLED_BACK)require(active<issued) else require(active==issued)
                AdminDeviceRow(device,issued,desired,outcome.label,outcome,active,received)
            } else {
                val label=when(state) {
                    "historical"->"Есть только исторический отчёт о применении"
                    "awaiting_report"->"Ожидается отчёт о применении"
                    "not_issued"->"Политика ещё не выдана"
                    else->"Состояние применения неизвестно"
                }
                AdminDeviceRow(device,issued,desired,label)
            }
        }
        require(devices.map {it.id}.distinct().size==devices.size && devices.zipWithNext().all {it.first.id<it.second.id})
        val next=value.getValue("next").jsonPrimitive.let {require(it.isString);it.content}
        require(next.isEmpty() || devices.size==32 && next==devices.last().id)
        return AdminDevicesPage(devices.toList(),next,number(value.getValue("observedAtMs")))
    }
    fun document(raw:ByteArray,action:AdminReadAction,target:String):AdminDocument {
        require(action in setOf(AdminReadAction.CONFIGURATION,AdminReadAction.RUNTIME) && id.matches(target))
        val text=text(raw)
        val root=JSONObject(text)
        require(root.get("device") is String && root.getString("device")==target)
        val summary=if(action==AdminReadAction.CONFIGURATION)
            "Конфигурация сервера. Применение политики не подтверждает текущее соединение."
        else when(root.optString("state")) {
            "recent"->"Последний отчёт устройства: недавний. Текущее соединение не проверялось."
            "stale"->"Последний отчёт устройства устарел. Текущее состояние неизвестно."
            else->"Отчёт устройства отсутствует. Текущее состояние неизвестно."
        }
        val chunks=ArrayList<String>();var at=0
        while(at<text.length) {
            var end=minOf(at+2048,text.length)
            if(end<text.length && text[end-1].isHighSurrogate() && text[end].isLowSurrogate())end--
            chunks+=text.substring(at,end);at=end
        }
        require(chunks.size<=512)
        val publication=if(action==AdminReadAction.CONFIGURATION && root.has("revision") && root.has("hash")) {
            val number=root.get("revision");require(number is Int || number is Long)
            val revision=(number as Number).toLong();require(revision in 0..9_007_199_254_740_991L)
            if(revision==0L)null else {
                require(root.get("hash") is String)
                AdminPublicationRef(target,revision,root.getString("hash"))
            }
        } else null
        return AdminDocument(chunks.toList(),summary,publication)
    }
}
