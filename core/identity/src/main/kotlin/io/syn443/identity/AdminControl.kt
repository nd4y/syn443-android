package io.syn443.identity

import io.syn443.identity.AdminIdentity.Companion.integer
import io.syn443.identity.AdminIdentity.Companion.text
import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import kotlinx.serialization.json.*
import java.util.Collections

class AdminActivation internal constructor(val state:String,val policyRevision:Long,val outcome:String,
    val activePolicyRevision:Long,val receivedAtMs:Long) {
    override fun toString()="AdminActivation([redacted])"
}
class AdminDeviceSummary internal constructor(val device:String,val policyRevision:Long,val desiredRevision:Long,
    val report:AdminActivation,val reportValidUntilMs:Long?) {
    override fun toString()="AdminDeviceSummary([redacted])"
}
class AdminUserPage internal constructor(owners:List<String>,val next:String,val observedAtMs:Long,private val wire:String) {
    val owners:List<String> = Collections.unmodifiableList(ArrayList(owners))
    fun wireJson()=wire
    override fun toString()="AdminUserPage([redacted])"
}
class AdminDevicePage internal constructor(devices:List<AdminDeviceSummary>,val next:String,val observedAtMs:Long,
    private val wire:String,val reportExpiry:Boolean) {
    val devices:List<AdminDeviceSummary> = Collections.unmodifiableList(ArrayList(devices))
    fun wireJson()=wire
    override fun toString()="AdminDevicePage([redacted])"
}
class AdminReportTiming internal constructor(val observedAtMs:Long,val validUntilMs:Long) {
    override fun toString()="AdminReportTiming([redacted])"
}
/** Read-only metadata projection. Explicit wire handoff is for the authorized private UI, never global status/logging. */
class AdminDeviceConfiguration internal constructor(val device:String,val state:String,val revision:Long,
    val policyRevision:Long,val mode:String,val publicationSource:String?,val activation:AdminActivation?,
    private val completeDocument:String,val reportTiming:AdminReportTiming?) {
    fun wireJson()=completeDocument
    override fun toString()="AdminDeviceConfiguration([redacted])"
}
/** Indices into the issued outbounds for this sample's policy revision. */
class AdminSelectedRoute internal constructor(val selectorIndex:Int,val memberIndex:Int,
    val observedAtMs:Long,val validUntilMs:Long) {
    override fun toString()="AdminSelectedRoute([redacted])"
}
// The shared v1 client sample carries the common facts. The administrative
// wire version also accounts for the separately expiring selector observation.
class AdminRuntimeReport internal constructor(val sample:RuntimeObservation.Report,val receivedAtMs:Long,
    val selectedRoute:AdminSelectedRoute?=null) {
    val version:Int get()=if(selectedRoute==null) 1 else 2
    override fun toString()="AdminRuntimeReport([redacted])"
}
/** A historical client observation, not proof that a VPN is currently connected. */
class AdminDeviceRuntime internal constructor(val device:String,val observedAtMs:Long,val state:String,val report:AdminRuntimeReport?,private val wire:String) {
    fun wireJson()=wire
    override fun toString()="AdminDeviceRuntime([redacted])"
}

internal object AdminControl {
    const val PATH="/v1/control/action"
    const val MAX_INTEGER=9_007_199_254_740_991L
    enum class Read(val action:String,val maxReply:Int) {
        DEVICES("configuration.devices.list",32_768),
        CONFIGURATION("configuration.inventory.get",524_288),
        RUNTIME("configuration.runtime.get",4096),
        USERS("configuration.users.list",4096),
        DIAGNOSTIC_WINDOW("diagnostics.window.get",1024),
        DIAGNOSTIC_RESULT("diagnostics.window.result.read",1024),
        REVOCATION("configuration.revocation.get",1024)
    }
    fun id(raw:String)=raw.matches(Regex("[A-Za-z0-9_-]{1,64}"))
    fun request(read:Read,target:String,prefix:String="",includeReportExpiry:Boolean=false,owner:String="",
        includeSelectedRoute:Boolean=false,window:AdminDiagnosticWindow?=null,reviewRequestId:String?=null):ByteArray {
        if(reviewRequestId!=null)require(read==Read.REVOCATION && AdminIdentity.digest(reviewRequestId))
        if(read==Read.DIAGNOSTIC_RESULT) {
            require(window!=null && window.device==target && window.state in setOf("requested","expired"))
            require(AdminIdentity.digest(window.windowId))
        } else require(window==null)
        require(!includeReportExpiry || read==Read.DEVICES || read==Read.CONFIGURATION)
        require(!includeSelectedRoute || read==Read.RUNTIME)
        require(owner.isEmpty() || read==Read.DEVICES && AdminIdentity.digest(owner))
        val page=read==Read.DEVICES || read==Read.USERS
        if(read==Read.USERS) {
            require(target.isEmpty() || AdminIdentity.digest(target))
            require(prefix.length<=43)
        } else require(id(target) || read==Read.DEVICES && target.isEmpty())
        require(prefix.isEmpty() || page && id(prefix))
        return Canonical.encode(buildJsonObject {
            put("version",1);put("requestId",reviewRequestId?:Identity.random());put("action",read.action)
            put("payload",buildJsonObject {
                put(if(page)"after" else "id",target)
                if(window!=null)put("windowId",window.windowId)
                if(owner.isNotEmpty())put("owner",owner)
                if(prefix.isNotEmpty())put("prefix",prefix)
                if(includeReportExpiry)put("includeReportExpiry",true)
                if(includeSelectedRoute)put("includeSelectedRoute",true)
            })
        }).toByteArray(Charsets.UTF_8).also {require(it.size<=8192)}
    }
    fun objectReply(raw:String,read:Read):JsonObject {
        require(raw.toByteArray(Charsets.UTF_8).size in 1..read.maxReply)
        return (if(read==Read.CONFIGURATION)AdminControlJson.parse(raw) else Canonical.parse(raw)).jsonObject
    }
    private fun shape(value:JsonObject,required:Set<String>,optional:Set<String> = emptySet()) {
        require(value.keys.containsAll(required) && value.keys.all {it in required || it in optional} && value.values.none {it==JsonNull})
    }
    private fun JsonObject.number(key:String,minimum:Long=0):Long=getValue(key).integer().also {require(it in minimum..MAX_INTEGER)}
    private fun JsonObject.optionalNumber(key:String)=get(key)?.integer()?.also {require(it in 0..MAX_INTEGER)}?:0
    private fun JsonElement.boolean():Boolean=jsonPrimitive.let {require(!it.isString);it.boolean}
    private fun observation(value:Long,time:TimeWindow) {
        require(value in 1..MAX_INTEGER && value>=time.lowerMs-30_000 && value<=Math.addExact(time.upperMs,30_000))
    }
    private fun activation(value:JsonObject,issued:Long,time:TimeWindow):AdminActivation {
        shape(value,setOf("state","activePolicyRevision"),setOf("policyRevision","outcome","receivedAtMs"))
        val state=value.getValue("state").text();val policy=value.optionalNumber("policyRevision")
        val active=value.number("activePolicyRevision");val received=value.optionalNumber("receivedAtMs")
        val outcome=value["outcome"]?.text()?:""
        require(state in setOf("not_issued","awaiting_report","historical","reported") &&
            received<=Math.addExact(time.upperMs,30_000) && outcome in setOf("","committed","degraded","rolled_back"))
        when(state) {
            "not_issued"->require(issued==0L && policy==0L && active==0L && received==0L && outcome.isEmpty())
            "awaiting_report"->require(issued>0 && policy==0L && active==0L && received==0L && outcome.isEmpty())
            else->{
                require(policy>0 && received>0 && outcome.isNotEmpty())
                if(state=="reported")require(policy==issued)
                if(outcome=="rolled_back")require(active<policy) else require(active==policy)
            }
        }
        return AdminActivation(state,policy,outcome,active,received)
    }
    fun users(value:JsonObject,after:String,time:TimeWindow,wire:String,prefix:String=""):AdminUserPage {
        shape(value,setOf("users","next","observedAtMs"))
        val observed=value.number("observedAtMs",1);observation(observed,time)
        val rows=value.getValue("users").jsonArray;require(rows.size<=32)
        var previous=after
        val owners=rows.map {
            val row=it.jsonObject
            shape(row,setOf("owner"))
            val owner=row.getValue("owner").text()
            require(AdminIdentity.digest(owner) && owner>previous && owner.startsWith(prefix,ignoreCase=true))
            previous=owner
            owner
        }
        val next=value.getValue("next").text()
        require(next.isEmpty() || owners.size==32 && next==owners.last())
        return AdminUserPage(owners,next,observed,wire)
    }
    fun devices(value:JsonObject,after:String,time:TimeWindow,wire:String,prefix:String="",
        includeReportExpiry:Boolean=false):AdminDevicePage {
        shape(value,setOf("devices","next","observedAtMs"),setOf("reportExpiry"))
        // Older servers can return a snapshot even when the optional field was requested.
        val timed="reportExpiry" in value
        if(timed)require(includeReportExpiry && value.getValue("reportExpiry").boolean())
        val observed=value.number("observedAtMs",1);observation(observed,time)
        val entries=value.getValue("devices").jsonArray;require(entries.size<=32)
        var previous=after
        val devices=entries.map {
            val row=it.jsonObject
            shape(row,setOf("device","policyRevision","desiredRevision","report"),setOf("reportValidUntilMs"))
            val device=row.getValue("device").text()
            require(id(device) && device>previous && device.startsWith(prefix,ignoreCase=true))
            previous=device
            val policy=row.number("policyRevision");val desired=row.number("desiredRevision")
            val report=activation(row.getValue("report").jsonObject,policy,time)
            require(("reportValidUntilMs" in row)==(timed && report.state=="reported"))
            val until=row["reportValidUntilMs"]?.let {row.number("reportValidUntilMs",observed+1)}
            AdminDeviceSummary(device,policy,desired,report,until)
        }
        val next=value.getValue("next").text()
        require(next.isEmpty() || devices.size==32 && next==devices.last().device)
        return AdminDevicePage(devices,next,observed,wire,timed)
    }
    fun configuration(value:JsonObject,target:String,time:TimeWindow,wire:String,
        includeReportExpiry:Boolean=false):AdminDeviceConfiguration {
        shape(value,setOf("device","owner","state","revision","hash","policyRevision","mode","approvalUntilMs","layers","currentRevision"),
            setOf("issuedSettings","publicationSource","effective","historical","activation","reportTiming"))
        val device=value.getValue("device").text();require(device==target && id(value.getValue("owner").text()))
        val revision=value.number("revision");require(value.number("currentRevision")==revision)
        val policy=value.number("policyRevision");val approval=value.number("approvalUntilMs")
        val state=value.getValue("state").text();val hash=value.getValue("hash").text();val mode=value.getValue("mode").text()
        val layers=value.getValue("layers").jsonArray;require(layers.size<=20 && layers.all {it is JsonObject})
        require(value["historical"]?.boolean()!=true)
        if(revision==0L)require(state=="unassigned" && hash.isEmpty() && mode.isEmpty() && approval==0L && layers.isEmpty() && "effective" !in value)
        else require(state in setOf("assigned","expired") && hash.matches(Regex("[0-9a-f]{64}")) && approval>0 &&
            mode in setOf("home_wifi","wifi","cellular_restricted","cellular") && layers.isNotEmpty() && value["effective"] is JsonObject)
        value["issuedSettings"]?.let {require(it is JsonObject && policy>0 && it.number("revision",1)==policy)}
        val publication=value["publicationSource"]?.text()
        require(publication==null || publication in setOf("not_issued","unlinked","different_revision","matches_desired"))
        require(publication!="not_issued" || policy==0L)
        val activation=value["activation"]?.let {activation(it.jsonObject,policy,time)}
        val timing=value["reportTiming"]?.let {
            require(includeReportExpiry && activation?.state=="reported")
            val fields=it.jsonObject
            shape(fields,setOf("observedAtMs","validUntilMs"))
            val observed=fields.number("observedAtMs",1)
            observation(observed,time)
            AdminReportTiming(observed,fields.number("validUntilMs",observed+1))
        }
        // All nested layer/effective/issued fields survive privately; this is not their compiler/schema validator.
        return AdminDeviceConfiguration(device,state,revision,policy,mode,publication,activation,wire,timing)
    }
    fun revocationStatus(value:JsonObject,target:String,time:TimeWindow,wire:String,
        review:((Long)->AdminRevocationReview?)?=null):AdminRevocationStatus {
        shape(value,setOf("device","controlAccess","netbirdPeer","proxyRevocation","observedAtMs"))
        val device=value.getValue("device").text()
        require(device==target && id(device))
        val access=value.getValue("controlAccess").text()
        require(access=="active" || access=="revoked")
        val peer=value.getValue("netbirdPeer").text()
        require(peer in setOf("untracked","never_issued","managed","pending","blocked","confirmed"))
        require(access!="revoked" || peer!="managed")
        val proxy=value.getValue("proxyRevocation").text()
        require(proxy=="unsupported")
        val observed=value.number("observedAtMs",1)
        require(time.lowerMs<=observed+30_000 && observed<=time.upperMs)
        return AdminRevocationStatus(device,access,peer,proxy,observed,wire,
            if(access=="active")review?.invoke(observed) else null)
    }

    const val REVOCATION_LIMIT=1024
    fun revocationBody(device:String,confirmDevice:String,reviewId:String,requestId:String):ByteArray {
        if(confirmDevice!=device || !id(device))throw AdminException(AdminFailure.INVALID_CONFIGURATION)
        require(AdminIdentity.digest(reviewId) && AdminIdentity.digest(requestId) && reviewId!=requestId)
        return Canonical.encode(buildJsonObject {
            put("version",1);put("action","configuration.revocation.apply");put("requestId",requestId)
            put("payload",buildJsonObject {
                put("id",device);put("confirmDevice",confirmDevice);put("reviewRequestId",reviewId)
            })
        }).toByteArray(Charsets.UTF_8).also {require(it.size in 1..REVOCATION_LIMIT)}
    }

    fun revocationReceipt(raw:ByteArray,view:AdminRevocationStatus,requestId:String,time:TimeWindow):AdminRevocationReceipt {
        require(raw.size in 1..REVOCATION_LIMIT)
        val value=Canonical.parse(Policy.utf8(raw)).jsonObject
        shape(value,setOf("device","requestId","controlAccess","recordedAtMs","proxyRevocation"))
        require(value.getValue("device").text()==view.device && value.getValue("requestId").text()==requestId)
        require(value.getValue("controlAccess").text()=="revoked" && value.getValue("proxyRevocation").text()=="unsupported")
        val recorded=value.number("recordedAtMs",1)
        require(recorded>=view.observedAtMs && time.lowerMs<=recorded+30_000 && recorded<=time.upperMs)
        return AdminRevocationReceipt(view.device,recorded)
    }
    private fun selectedRoute(route:JsonObject,sample:RuntimeObservation.Report,received:Long,
        observed:Long,until:Long):AdminSelectedRoute {
        shape(route,setOf("selectorIndex","memberIndex","observedAtMs"))
        val selector=route.number("selectorIndex")
        val member=route.number("memberIndex")
        val at=route.number("observedAtMs",1)
        require(selector<=255 && member<=255 && selector!=member)
        require(sample.phase=="online" && sample.sampledAtMs-at in 0L..60_000L)
        // The device clock may lead the server. Neither that skew nor a
        // shortened publication/account lease may extend the selector TTL.
        require(until>observed && until<=Math.addExact(minOf(at,received),60_000L))
        return AdminSelectedRoute(selector.toInt(),member.toInt(),at,until)
    }
    fun runtime(value:JsonObject,target:String,time:TimeWindow,wire:String,includeSelectedRoute:Boolean=false):AdminDeviceRuntime {
        shape(value,setOf("device","observedAtMs","state"),setOf("report","selectedRouteValidUntilMs"))
        val device=value.getValue("device").text();require(device==target)
        val observed=value.number("observedAtMs",1);observation(observed,time)
        val state=value.getValue("state").text();require(state in setOf("none","recent","stale"))
        val withRoute="selectedRouteValidUntilMs" in value
        require(!withRoute || includeSelectedRoute && state=="recent")
        val report=value["report"]?.let {
            val row=it.jsonObject
            val fields=setOf("version","sequence","build","phase","policyRevision","engineKnown","engineActive","network","sampledAtMs","receivedAtMs")
            shape(row,if(withRoute)fields+"selectedRoute" else fields)
            val version=row.number("version",1);val build=row.number("build",1)
            require(version==(if(withRoute)2L else 1L) && build<=2_100_000_000)
            val sample=RuntimeObservation.Report(1,row.number("sequence",1),build.toInt(),row.getValue("phase").text(),
                row.number("policyRevision"),row.getValue("engineKnown").boolean(),row.getValue("engineActive").boolean(),
                row.getValue("network").text(),row.number("sampledAtMs",1)).also {it.validate()}
            val received=row.number("receivedAtMs",1)
            require(received<=observed && sample.sampledAtMs>=received-120_000 && sample.sampledAtMs<=Math.addExact(received,30_000))
            require((state=="recent")== (observed<Math.addExact(minOf(received,sample.sampledAtMs),180_000)))
            val route=if(withRoute)selectedRoute(row.getValue("selectedRoute").jsonObject,sample,received,
                observed,value.number("selectedRouteValidUntilMs",1)) else null
            AdminRuntimeReport(sample,received,route)
        }
        require((state=="none")== (report==null))
        return AdminDeviceRuntime(device,observed,state,report,wire)
    }
}
