package io.syn443.identity

import io.syn443.policy.Canonical
import io.syn443.policy.Journal
import io.syn443.policy.LocalTrialBinding
import io.syn443.policy.VerifiedLocalTrialPermit
import io.syn443.policy.Policy
import io.syn443.policy.SubscriptionExpiry
import io.syn443.policy.Verified
import io.syn443.policy.VerifiedDiagnosticWindow
import io.syn443.policy.VerifiedMeasurementScope
import io.syn443.policy.VerifiedSupportArchivePermit
import io.syn443.policy.VerifiedSupportReconnectPermit
import io.syn443.policy.VerifiedSupportStatusPermit
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.*
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

enum class AuthFailure { CANCELLED, TRANSPORT, INVALID_REPLY, ACCESS_DENIED, REAUTHENTICATE, SESSION_EXPIRED,
    REFRESH_REPLAY_EXPIRED, CONFLICT, PENDING, THROTTLED, UNAVAILABLE, CHAT_UPLOAD_INCOMPLETE }
class AuthException(val reason:AuthFailure, val retryAfterSeconds: Int? = null):Exception(reason.name) {
    /** Scheduling hint for the same journaled refresh only. Grants no authority. */
    var transientRefresh: Boolean = false
        internal set
    /** Local diagnostics only. Authorization still uses the existing reason. */
    var observedRefreshRefusal: Boolean = false
        internal set
}

interface ProofKey { val publicKey:ECPublicKey; fun sign(input:ByteArray):ByteArray }
fun interface IdentityExchange {
    fun request(method:String,url:String,headers:Map<String,String>,body:ByteArray?,scope:BoundedHttp.Scope,maxBody:Int):Reply
}

/** One multi-request operation, permanently cancelled on user Stop/Logout. */
class IdentityScope {
    private val cancelled=AtomicBoolean()
    private val current=AtomicReference<BoundedHttp.Scope?>()
    val isCancelled: Boolean get() = cancelled.get()
    fun ownsRequest(child: BoundedHttp.Scope): Boolean {
        if (isCancelled || current.get() !== child) return false
        return try {
            child.active()
            !isCancelled && current.get() === child
        } catch (_: DeliveryException) { false }
    }
    fun cancel() {cancelled.set(true);current.get()?.cancel()}
    internal fun ensureActive() { if (cancelled.get()) throw DeliveryException(DeliveryFailure.CANCELLED) }
    internal fun <T> request(checkDispatch: (() -> Unit)? = null, onFirstWrite: (() -> Unit)? = null,
        block:(BoundedHttp.Scope)->T):T {
        ensureActive();val child=BoundedHttp.Scope(checkDispatch, onFirstWrite);check(current.compareAndSet(null,child))
        try {ensureActive();return block(child).also {ensureActive()}}
        finally {child.cancel();current.compareAndSet(child,null)}
    }
}

class IssuerState internal constructor(internal val keys:Map<String,RSAPublicKey>,val time:TrustedTime,internal val authority:String)
@Serializable class UserCredential internal constructor(val accessToken:String,val subject:String,val keyThumbprint:String,val time:TrustedTime,internal val authority:String) {
    override fun toString()="UserCredential([redacted])"
}
@Serializable data class DeviceSession(val deviceId:String,val accessToken:String,val refreshToken:String,
    val accessUntilMs:Long,val refreshUntilMs:Long,val generation:Long,val nonce:String) {
    override fun toString()="DeviceSession([redacted])"
}
@Serializable data class SessionReply(val session:DeviceSession,val time:TrustedTime,val authority:String,val keyThumbprint:String) {
    init {
        // Both OIDC and invitation completion wrap the wire session here.
        require(session.accessToken != session.refreshToken && session.nonce != session.accessToken &&
            session.nonce != session.refreshToken)
    }
    override fun toString()="SessionReply([redacted])"
}
/** Bound to the exact original enrollment session. Never marshal this with
 * login state or reuse its deadlines to extend an access token. */
class LocalTrialReceipt internal constructor(
    val witnessId: String,
    val expiresAtMs: Long,
    val time: TrustedTime,
    internal val submitted: SessionReply,
    internal val witness: LocalTrialWitness,
    internal val nonce: String,
) {
    override fun toString() = "LocalTrialReceipt([redacted])"
}

data class OverlayDeliveryReply(val envelope:String?,val consumed:Boolean,val time:TrustedTime) {
    override fun toString()="OverlayDeliveryReply([redacted])"
}

object DiagnosticCounterDelivery {
    const val PATH = "/v1/device/diagnostic-window/counters"
    const val MAX_BYTES = 1024
    const val MAX_EVENTS = 4096
    internal val categories = listOf("lifecycle", "recovery", "network", "dns", "transport", "engine", "engine_failure")

    internal fun body(windowId: String, counters: Map<String, Int>): ByteArray {
        require(windowId.matches(Regex("[A-Za-z0-9_-]{43}")))
        require(counters.keys == categories.toSet())
        require(counters.values.all { it in 0..MAX_EVENTS } && counters.values.sum() <= MAX_EVENTS)
        return buildJsonObject {
            put("windowId", windowId)
            put("counters", buildJsonObject { for (name in categories) put(name, counters.getValue(name)) })
        }.toString().toByteArray(Charsets.UTF_8).also { require(it.size <= MAX_BYTES) }
    }

    internal fun matchesReceipt(receipt: JsonObject, windowId: String, bodyHash: String): Boolean =
        receipt.keys == setOf("windowId", "bodyHash") &&
            receipt["windowId"] == JsonPrimitive(windowId) && receipt["bodyHash"] == JsonPrimitive(bodyHash)
}
data class PolicyReply(val envelope:String,val time:TrustedTime,val deviceSourceFetch:Boolean=false,val deviceSourceValidators:Boolean=false,
    val technicalTelemetry:Boolean=false, val measurementScope:VerifiedMeasurementScope?=null,
    val runtimeSelection:Boolean=false, val subscriptionUntilMs: Long? = null) {
    override fun toString()="PolicyReply([redacted])"
}
data class DiagnosticWindowReply(val window:VerifiedDiagnosticWindow,val time:TrustedTime) {
    override fun toString()="DiagnosticWindowReply([redacted])"
}

/** Approval is scoped to one protected device session and rechecked at dispatch. */
class CellularPolicyReadApproval private constructor(
    private val session:SessionReply,
    private val stillApproved:()->Boolean,
    internal val restricted: Boolean = false,
) {
    override fun toString()="CellularPolicyReadApproval([redacted])"

    internal fun check(current:SessionReply) {
        if(current!=session || !stillApproved())throw AuthException(AuthFailure.CANCELLED)
    }

    companion object {
        /** The extended approval is live session state. A detector receipt or
         * the old enrollment declaration alone must never opt in to NetBird. */
        fun forRestrictedSession(
            login: LoginIntent, payload: LoginPayload, stillApproved: () -> Boolean,
        ): CellularPolicyReadApproval? {
            val approved = payload.advertisedCapabilities
            if (login.phase !in setOf(LoginPhase.PROVISIONING, LoginPhase.POLICY_CACHED) ||
                !CapabilityNegotiation.hasRestrictedAvailability(approved)) return null
            payload.requireBound(login)
            val session = payload.session ?: return null
            if (!stillApproved()) return null
            return CellularPolicyReadApproval(session, {
                CapabilityNegotiation.hasRestrictedAvailability(approved) && stillApproved()
            }, restricted = true)
        }

        fun forCurrentSession(
            login: LoginIntent, payload: LoginPayload, stillApproved: () -> Boolean,
        ): CellularPolicyReadApproval? {
            if(CapabilityNegotiation.CELLULAR_DETECTION !in Policy.capabilities)return null
            payload.requireBound(login)
            return fromConfirmedAvailability(payload.session,payload.advertisedCapabilities,stillApproved)
        }

        internal fun fromConfirmedAvailability(
            session: SessionReply?, approved: List<String>?, stillApproved: () -> Boolean,
        ): CellularPolicyReadApproval? =
            if(session!=null && CapabilityNegotiation.hasDetectorAvailability(approved))
                CellularPolicyReadApproval(session,stillApproved) else null
    }
}

/** Allows one marked-policy recovery using the current protected device session. */
class CellularPolicyReadRecovery private constructor(
    private val session: SessionReply,
    private val stillCurrent: () -> Boolean,
    private val retain: (List<String>) -> Boolean,
    private val stillApproved: () -> Boolean,
) {
    override fun toString() = "CellularPolicyReadRecovery([redacted])"

    internal fun check(current: SessionReply) {
        if (current != session || !stillCurrent()) throw AuthException(AuthFailure.CANCELLED)
    }

    internal fun restore(current: SessionReply, approved: List<String>): CellularPolicyReadApproval? {
        check(current)
        if (!CapabilityNegotiation.hasDetectorAvailability(approved) || !retain(approved)) return null
        check(current)
        return CellularPolicyReadApproval.fromConfirmedAvailability(current, approved) {
            stillCurrent() && stillApproved()
        }
    }

    companion object {
        fun forCurrentSession(
            login: LoginIntent, payload: LoginPayload, stillCurrent: () -> Boolean,
            retain: (List<String>) -> Boolean, stillApproved: () -> Boolean,
        ): CellularPolicyReadRecovery? {
            val detector = CapabilityNegotiation.CELLULAR_DETECTION
            if (detector !in Policy.capabilities) return null
            payload.requireBound(login)
            if (!CapabilityNegotiation.completeDeclaration(payload.advertisedCapabilities)) return null
            val session = payload.session ?: return null
            return forAvailableReader(session, stillCurrent, retain, stillApproved)
        }

        internal fun forAvailableReader(
            session: SessionReply, stillCurrent: () -> Boolean, retain: (List<String>) -> Boolean,
            stillApproved: () -> Boolean,
        ) = CellularPolicyReadRecovery(session, stillCurrent, retain, stillApproved)
    }
}

/** Immutable request must be persisted before dispatch; retries retain the exact body and ID. */
@Serializable data class IdentityOperation(val path:String,val body:String) {
    override fun toString()="IdentityOperation([redacted])"
    fun enrollmentCapabilities():List<String> {
        require(path=="/v1/devices/enroll")
        return Identity.objectJSON(body).getValue("capabilities").jsonArray.map {it.text()}
    }
    init {
        require(path in setOf("/v1/devices/enroll","/v1/identity/devices/revoke","/v1/device/session/refresh","/v1/device/revoke"))
        require(body.toByteArray(Charsets.UTF_8).size<=8192)
        val o=Identity.objectJSON(body)
        require(o.getValue("requestId").text().matches(Regex("[A-Za-z0-9_-]{24,128}")))
        when(path) {
            "/v1/devices/enroll" -> {
                require(o.keys==setOf("requestId","key","capabilities"))
                val key=o.getValue("key").jsonObject
                require(key.keys==setOf("crv","kty","x","y") && key.getValue("crv").text()=="P-256" && key.getValue("kty").text()=="EC")
                require(opaque(key.getValue("x").text()) && opaque(key.getValue("y").text()))
                val capabilities=o.getValue("capabilities").jsonArray.map {it.text()}
                if(!CapabilityNegotiation.hasDetectorAvailability(capabilities)) CapabilityNegotiation.declaration(capabilities)
            }
            "/v1/identity/devices/revoke" -> {
                require(o.keys==setOf("requestId","thumbprints"))
                val keys=o.getValue("thumbprints").jsonArray.map {it.text()}
                require(keys.size in 1..16 && keys.distinct().size==keys.size && keys.all(::opaque))
            }
            else -> require(o.keys==setOf("requestId"))
        }
    }
    companion object {
        val requiredCapabilities=listOf("engine-config.v1","tun.lease.v1","policy.keybound.v2")
        // The base remains valid for old immutable retry bodies. New installs
        // advertise implemented optional modules without rewriting old requests.
        val xmuxCapabilities=requiredCapabilities+listOf("overlay.credentials.v1","route.health.v1","route.failover.v1",
            io.syn443.policy.Policy.RESERVE_PROBE_COOLDOWN,io.syn443.policy.Policy.ROUTE_EXIT_IP,io.syn443.policy.Policy.ROUTE_EXIT_COUNTRY,io.syn443.policy.Policy.ROUTE_DECISION,io.syn443.policy.Policy.ROUTE_ADAPTIVE_TCP,io.syn443.policy.Policy.ROUTE_CHECK_PLAN,io.syn443.policy.Policy.ROUTE_HTTPS_STATUS,io.syn443.policy.Policy.HOME_WIFI_PROOF, io.syn443.policy.Policy.NETWORK_MODE_SELECTION, io.syn443.policy.Policy.DECISION_BUNDLE,
            io.syn443.policy.Policy.ROUTE_XHTTP_XMUX)
        val supportedCapabilities=xmuxCapabilities+Policy.ROUTE_HTTPS_BODY
        val legacyEnrollmentCapabilities=xmuxCapabilities-Policy.ROUTE_XHTTP_XMUX
        fun enroll(key:ECPublicKey,capabilities:List<String> = legacyEnrollmentCapabilities):IdentityOperation {
            require(capabilities==legacyEnrollmentCapabilities || capabilities==xmuxCapabilities ||
                capabilities==supportedCapabilities || CapabilityNegotiation.hasDetectorAvailability(capabilities))
            return IdentityOperation("/v1/devices/enroll",Canonical.encode(buildJsonObject {
                put("requestId",Identity.random());put("key",Identity.jwk(key));put("capabilities",JsonArray(capabilities.map(::JsonPrimitive)))
            }))
        }
        fun cleanup(thumbprints:List<String>)=IdentityOperation("/v1/identity/devices/revoke",Canonical.encode(buildJsonObject {
            put("requestId",Identity.random());put("thumbprints",JsonArray(thumbprints.map(::JsonPrimitive)))
        }))
        fun refresh()=mutation("/v1/device/session/refresh")
        fun revoke()=mutation("/v1/device/revoke")
        private fun mutation(path:String)=IdentityOperation(path,Canonical.encode(buildJsonObject {put("requestId",Identity.random())}))
    }
}

private fun JsonElement.text():String = jsonPrimitive.let {require(it.isString);it.content}
private fun JsonElement.number():Long = jsonPrimitive.let {require(!it.isString);it.long}
private fun opaque(raw:String):Boolean=raw.matches(Regex("[A-Za-z0-9_-]{43}")) && runCatching {Policy.decode64(raw).size==32}.getOrDefault(false)

/** Synchronous protocol worker. The Android controller owns persistence and generation fencing. */
class AuthProtocol internal constructor(bootstrap:Bootstrap,private val key:ProofKey,private val exchange:IdentityExchange,
    private val boot:()->Int,private val elapsed:()->Long,private val trialPause:(Long)->Unit) {
    constructor(bootstrap: Bootstrap, key: ProofKey, exchange: IdentityExchange, boot: () -> Int, elapsed: () -> Long) :
        this(bootstrap, key, exchange, boot, elapsed, { Thread.sleep(it) })
    private val bootstrap=bootstrap.copy(roots=bootstrap.roots.toMap())
    private val archiveSession = AtomicReference<SupportArchiveSession?>()
    init {this.bootstrap.validate()}
    val thumbprint:String get()=Identity.thumbprint(key.publicKey)
    internal val authority:String=Identity.bootstrapAuthority(this.bootstrap)
    private fun request(scope:IdentityScope,method:String,url:String,headers:Map<String,String>,body:ByteArray?,maxBody:Int,
        checkDispatch: (() -> Unit)? = null, onFirstWrite: (() -> Unit)? = null,
        archiveRemainingMs: (() -> Long)? = null, trialRequest: TrialRequest? = null):Reply =
        scope.request(checkDispatch, onFirstWrite) { child ->
            child.archiveRemainingMs = archiveRemainingMs
            child.checkDispatch()
            exchange.request(method,url,headers,body,child,maxBody).also {
                trialRequest?.capture(it)
                // An alternate exchange must cross the same boundary before even a nonce reply.
                if (onFirstWrite != null && !child.writeAdmitted) throw DeliveryException(DeliveryFailure.PROTOCOL)
            }
        }
    private val oidcBase=bootstrap.issuer+"/protocol/openid-connect"
    private fun json(reply:Reply):JsonObject {
        require(reply.single("content-type")?.substringBefore(';')?.trim()?.lowercase()=="application/json")
        return Identity.objectJSON(Policy.utf8(reply.body))
    }
    private fun observed(reply:Reply,started:Long,floor:TrustedTime?=null):TrustedTime =
        TrustedTime.observe(requireNotNull(reply.single("date")),boot(),started,elapsed(),floor)
    private inline fun <T> checked(block:()->T):T = try {block()} catch(e:AuthException) {throw e
    } catch(e:DeliveryException) {throw AuthException(if(e.reason==DeliveryFailure.CANCELLED)AuthFailure.CANCELLED else AuthFailure.TRANSPORT)
    } catch(e:Exception) {throw AuthException(AuthFailure.INVALID_REPLY)}
    private fun status(reply:Reply,expected:Int,observedRefreshRefusal:Boolean=false) {
        if(reply.status==expected)return
        throw AuthException(when(reply.status) {
            202->AuthFailure.PENDING;401->AuthFailure.REAUTHENTICATE;403->AuthFailure.ACCESS_DENIED
            409->AuthFailure.CONFLICT;429->AuthFailure.THROTTLED;in 500..599->AuthFailure.UNAVAILABLE
            else->AuthFailure.INVALID_REPLY
        }).also { it.observedRefreshRefusal=observedRefreshRefusal }
    }
    fun discover(scope:IdentityScope):IssuerState=checked {
        val start=elapsed()
        val reply=request(scope,"GET",bootstrap.issuer+"/.well-known/openid-configuration",mapOf("Cache-Control" to "no-store"),null,65_536)
        status(reply,200);val o=json(reply)
        require(o.getValue("issuer").text()==bootstrap.issuer && o.getValue("authorization_endpoint").text()==oidcBase+"/auth" &&
            o.getValue("token_endpoint").text()==oidcBase+"/token" && o.getValue("jwks_uri").text()==oidcBase+"/certs")
        require("RS256" in o.getValue("id_token_signing_alg_values_supported").jsonArray.map {it.text()} &&
            "ES256" in o.getValue("dpop_signing_alg_values_supported").jsonArray.map {it.text()} &&
            "S256" in o.getValue("code_challenge_methods_supported").jsonArray.map {it.text()})
        val initial=observed(reply,start)
        val keysStart=elapsed()
        val jwks=request(scope,"GET",oidcBase+"/certs",mapOf("Cache-Control" to "no-store"),null,65_536)
        status(jwks,200);json(jwks)
        IssuerState(Identity.rsaKeys(Policy.utf8(jwks.body)),observed(jwks,keysStart,initial),authority)
    }
    fun exchangeCode(code:String,pending:Pending,issuer:IssuerState,scope:IdentityScope):UserCredential=checked {
        require(code.length in 1..4096 && pending.thumbprint==thumbprint && issuer.authority==authority && pending.current(pending.generation,boot(),elapsed()))
        val url=oidcBase+"/token"
        val body=Identity.form(linkedMapOf("grant_type" to "authorization_code","client_id" to bootstrap.clientId,
            "redirect_uri" to Identity.callback,"code_verifier" to pending.verifier,"code" to code)).toByteArray(Charsets.UTF_8)
        var nonce=""
        for(attempt in 0..1) {
            val start=elapsed()
            val proof=Identity.proof(key.publicKey,key::sign,"POST",url,issuer.time.proofSecond(boot(),start),nonce=nonce)
            val reply=request(scope,"POST",url,mapOf("Content-Type" to "application/x-www-form-urlencoded","DPoP" to proof),body,65_536)
            if(reply.status in setOf(400,401) && attempt==0 && json(reply)["error"]?.text()=="use_dpop_nonce") {
                nonce=challenge(reply);continue
            }
            status(reply,200);val o=json(reply);require(o.getValue("token_type").text()=="DPoP")
            val access=o.getValue("access_token").text();val id=o.getValue("id_token").text()
            val expires=o.getValue("expires_in").number();require(expires in 1..600)
            val time=observed(reply,start,issuer.time);val now=time.window(boot(),elapsed()).upperMs/1000
            val identity=Identity.identity(id,access,issuer.keys,bootstrap,pending,now)
            return@checked UserCredential(access,identity.subject,thumbprint,time,authority)
        }
        throw AuthException(AuthFailure.REAUTHENTICATE)
    }
    private fun challenge(reply:Reply):String = requireNotNull(reply.single("dpop-nonce")).also {
        require(it.length in 1..256 && it.all {c->c.code in 33..126})
    }
    private data class Delivered(val reply:Reply,val time:TrustedTime,val nonce:String)
    private class CapabilityApprovalRequired:Exception()
    private class CapabilityApprovalUnreadable:Exception()
    private class ActivationReportingUnavailable:Exception()
    private class ControlPanelUnavailable:Exception()
    private class DeviceSubscriptionUnavailable:Exception()
    private class TelemetryUnavailable:Exception()
    private class RuntimeObservationUnavailable:Exception()
    private fun capabilitySchema(reply: Reply): String? = runCatching {
        reply.single("x-syn443-device-capability-schema")
    }.getOrNull()

    private fun cellularRecoveryRefusal(reply: Reply): Boolean = runCatching {
        capabilitySchema(reply) in setOf("18/15", "19/16") &&
            reply.single("content-type") == "application/json" && reply.single("cache-control") == "no-store" &&
            reply.headers.keys.none { it.lowercase() in setOf("etag", "x-syn443-measurement-scope",
                "x-syn443-diagnostic-window", "x-syn443-subscription-expiry") } &&
            json(reply) == JsonObject(mapOf("code" to JsonPrimitive("client_capability_required")))
    }.getOrDefault(false)

    private fun api(path:String,body:String?,token:String,nonce:String,floor:TrustedTime,scope:IdentityScope,
        maxReply:Int=if(body==null)524_288 else 65_536, acceptMeasurementScope:Boolean=false,
        acceptDiagnosticWindow:Boolean=false, enrollmentRefreshUntilMs: Long? = null, beforeDispatch: ((Int, Long) -> Unit)? = null,
        cellularPolicyDispatch:(()->Unit)?=null, acceptCellularPolicyRefusal:Boolean=false,
        recoveryDispatch:(()->Unit)?=null, onFirstWrite:(()->Unit)?=null):Delivered =
        apiBytes(path,body?.toByteArray(Charsets.UTF_8),token,nonce,floor,scope,maxReply,acceptMeasurementScope,
            acceptDiagnosticWindow,enrollmentRefreshUntilMs,beforeDispatch,cellularPolicyDispatch=cellularPolicyDispatch,
            acceptCellularPolicyRefusal=acceptCellularPolicyRefusal,recoveryDispatch=recoveryDispatch,onFirstWrite=onFirstWrite)
    private fun apiBytes(path:String,body:ByteArray?,token:String,nonce:String,floor:TrustedTime,scope:IdentityScope,
        maxReply:Int, acceptMeasurementScope:Boolean=false, acceptDiagnosticWindow:Boolean=false,
        enrollmentRefreshUntilMs: Long? = null, beforeDispatch: ((Int, Long) -> Unit)? = null,
        foregroundSupportDispatch: (() -> Unit)? = null, cellularPolicyDispatch: (() -> Unit)? = null,
        acceptCellularPolicyRefusal: Boolean = false, recoveryDispatch: (() -> Unit)? = null,
        deferCapabilityRead: Boolean = false, extendedInventory: Boolean = false,
        inventoryDispatch: (() -> Unit)? = null, restrictedPolicyDispatch: (() -> Unit)? = null,
        onFirstWrite: (() -> Unit)? = null, trialRequest: TrialRequest? = null):Delivered {
        require(token.length in 24..16_384 && token.all {it.code in 33..126})
        check(!SupportArchiveDelivery.path(path))
        check(TrialRequest.supported(path) == (trialRequest != null))
        if (trialRequest != null) {
            check(path == trialRequest.path && body === trialRequest.body && enrollmentRefreshUntilMs == null && foregroundSupportDispatch == null &&
                inventoryDispatch == null && restrictedPolicyDispatch == null && cellularPolicyDispatch == null &&
                recoveryDispatch == null && onFirstWrite == null && beforeDispatch == null &&
                maxReply == trialRequest.limit)
        }
        check((path == "/v1/device/session/refresh") == (enrollmentRefreshUntilMs != null))
        if (onFirstWrite != null) check(enrollmentRefreshUntilMs != null && body != null)
        check((SupportStatusDelivery.path(path) || SupportReconnectDelivery.path(path)) ==
            (foregroundSupportDispatch != null))
        if (acceptCellularPolicyRefusal) check(path == "/v1/device/policy" && body == null &&
            !acceptDiagnosticWindow && cellularPolicyDispatch == null)
        if (recoveryDispatch != null) check(path in setOf("/v1/device/policy", "/v1/device/capabilities") && body == null)
        if (deferCapabilityRead) check(body == null && path in setOf("/v1/devices/capabilities", "/v1/device/capabilities"))
        if (inventoryDispatch != null) check(extendedInventory && path == "/v1/device/capabilities")
        if (restrictedPolicyDispatch != null) check(path == "/v1/device/policy" && body == null &&
            !acceptDiagnosticWindow && !acceptCellularPolicyRefusal && cellularPolicyDispatch == null &&
            recoveryDispatch == null)
        val url=bootstrap.apiOrigin+path;val method=if(body==null)"GET" else "POST"
        var currentNonce=nonce
        for(attempt in 0..1) {
            trialRequest?.check()
            val sourceLimit=DeviceSubscription.resultLimit(path)
            val limit=sourceLimit ?: if (trialRequest != null) 1024 else if(path==TechnicalTelemetry.PATH)TechnicalTelemetry.MAX_BYTES
                else if(path==DiagnosticCounterDelivery.PATH)DiagnosticCounterDelivery.MAX_BYTES
                else if(SupportStatusDelivery.path(path))SupportStatusDelivery.MAX_DOCUMENT_BYTES
                else if(SupportReconnectDelivery.path(path))SupportReconnectDelivery.MAX_DOCUMENT_BYTES
                else if(path=="/v1/chat/uploads/part")360_448 else if(path.startsWith("/v1/chat/"))32_768 else 8192
            val currentBoot = boot()
            val start = elapsed()
            val proofSecond = if (enrollmentRefreshUntilMs == null) {
                (trialRequest?.floor ?: floor).proofSecond(currentBoot, start)
            } else {
                if (floor.window(currentBoot, start).upperMs >= enrollmentRefreshUntilMs)
                    throw AuthException(AuthFailure.SESSION_EXPIRED)
                floor.enrollmentRefreshProofSecond(currentBoot, start)
            }
            val checkDispatch: (() -> Unit)? = enrollmentRefreshUntilMs?.let { deadline ->
                {
                    val dispatchBoot = try { boot() }
                    catch (_: IllegalArgumentException) { throw DeliveryException(DeliveryFailure.DEADLINE) }
                    val now = elapsed()
                    if (dispatchBoot != currentBoot || now - start !in 0L until ENROLLMENT_REFRESH_PROOF_BUDGET_MS)
                        throw DeliveryException(DeliveryFailure.DEADLINE)
                    if (floor.window(currentBoot, now).upperMs >= deadline)
                        throw AuthException(AuthFailure.SESSION_EXPIRED)
                    beforeDispatch?.invoke(dispatchBoot, now)
                }
            } ?: foregroundSupportDispatch ?: inventoryDispatch ?: restrictedPolicyDispatch
                ?: trialRequest?.let { it::check }
            val dispatch: (() -> Unit)? = if(cellularPolicyDispatch==null && recoveryDispatch==null)checkDispatch else {
                {
                    checkDispatch?.invoke()
                    recoveryDispatch?.invoke()
                    cellularPolicyDispatch?.invoke()
                }
            }
            val proof=Identity.proof(key.publicKey,key::sign,method,url,proofSecond,token,currentNonce,body,limit)
            val headers=linkedMapOf("Authorization" to "DPoP $token","DPoP" to proof)
            if(body!=null)headers["Content-Type"]=if(sourceLimit!=null)"application/octet-stream" else "application/json"
            if (path == "/v1/device/policy" && body == null) {
                headers["X-SYN443-Accept-Adaptive-XMux"] = "1"
                // The separate diagnostic pull never returns a policy for installation.
                if (!acceptDiagnosticWindow) headers["X-SYN443-Accept-Subscription-Expiry"] = "1"
            }
            if (body == null && (path == "/v1/device/policy" || path == "/v1/device/capabilities" ||
                    path == "/v1/devices/capabilities"))
                headers["X-SYN443-Accept-HTTPS-Body"] = "1"
            if (extendedInventory) {
                check(path == "/v1/device/capabilities" && (body == null || inventoryDispatch != null))
                if (body != null) headers["X-SYN443-Accept-HTTPS-Body"] = "1"
                headers["X-SYN443-Accept-Extended-Capabilities"] = "1"
            }
            if(acceptMeasurementScope) {
                check(path=="/v1/device/policy" && body==null)
                headers["X-SYN443-Accept-Measurement-Scope"]="1"
            }
            if(acceptDiagnosticWindow) {
                check(path=="/v1/device/policy" && body==null && !acceptMeasurementScope)
                headers["X-SYN443-Accept-Diagnostic-Window"]="1"
            }
            if(cellularPolicyDispatch!=null || restrictedPolicyDispatch!=null) {
                check(path=="/v1/device/policy" && body==null)
                headers["X-SYN443-Accept-Cellular-Detection"]="1"
                if (restrictedPolicyDispatch != null) headers["X-SYN443-Accept-NetBird-Restricted"] = "1"
            }
            // A nonce challenge has already crossed the original operation's durable write boundary.
            val reply=request(scope,method,url,headers,body,maxReply,dispatch,if (attempt == 0) onFirstWrite else null,
                trialRequest = trialRequest)
            if (trialRequest != null) {
                trialRequest.check()
                require(reply.body.size <= maxReply)
            }
            val authorizationCode=if(reply.status!=401)null else if(attempt==0)json(reply)["code"]?.text()
                else if(enrollmentRefreshUntilMs!=null)runCatching { json(reply)["code"]?.text() }.getOrNull() else null
            if(reply.status==401 && attempt==0 && authorizationCode=="use_dpop_nonce") {
                val next = challenge(reply)
                if (trialRequest != null) {
                    require(next != currentNonce && json(reply).size == 1)
                    // The challenged operation is still bounded by the latest server clock.
                    trialRequest.floor = observed(reply, start, trialRequest.floor)
                }
                currentNonce=next
                continue
            }
            if (enrollmentRefreshUntilMs != null) {
                // Two nonce challenges exhaust this exchange. Only an unambiguous
                // challenge can schedule the same operation on a later poll.
                val challengedAgain = attempt == 1 && authorizationCode == "use_dpop_nonce" &&
                    runCatching {
                        challenge(reply)
                        json(reply).size == 1
                    }.getOrDefault(false)
                if (challengedAgain || reply.status in setOf(502, 503, 504)) {
                    throw AuthException(AuthFailure.UNAVAILABLE).also {
                        it.transientRefresh = "retry-after" !in reply.headers
                    }
                }
            }
            // Only this exact Go http.Error response proves that send found no
            // prior receipt and rejected the attachment set before publication.
            // All other conflicts keep their original handling and replay IDs.
            if (method == "POST" && path == "/v1/chat/send" && reply.status == 409 &&
                reply.headers["content-type"] == listOf("text/plain; charset=utf-8") &&
                reply.body.contentEquals("chat_upload_incomplete\n".toByteArray(Charsets.US_ASCII))) {
                throw AuthException(AuthFailure.CHAT_UPLOAD_INCOMPLETE)
            }
            if(reply.status==409 && json(reply)["code"]?.text()=="reauthentication_required")
                throw AuthException(AuthFailure.REAUTHENTICATE).also { it.observedRefreshRefusal=enrollmentRefreshUntilMs!=null }
            if (reply.status == 409 && acceptCellularPolicyRefusal && cellularRecoveryRefusal(reply))
                return Delivered(reply, observed(reply, start, floor), currentNonce)
            if (reply.status == 403 && deferCapabilityRead && runCatching {
                json(reply) == JsonObject(mapOf("code" to JsonPrimitive("access_denied")))
            }.getOrDefault(false)) {
                observed(reply,start,floor)
                throw CapabilityApprovalUnreadable()
            }
            if(path=="/v1/devices/enroll" && reply.status==409 && json(reply)["code"]?.text()=="capabilities_update_required")
                throw CapabilityApprovalRequired()
            if(path=="/v1/device/policy/status" && reply.status==404)throw ActivationReportingUnavailable()
            if(path=="/v1/device/control-panel" && reply.status==404)throw ControlPanelUnavailable()
            if(DeviceSubscription.isClaim(path) && reply.status==404)throw DeviceSubscriptionUnavailable()
            if(path==TechnicalTelemetry.PATH && reply.status==404)throw TelemetryUnavailable()
            if (path == TechnicalTelemetry.PATH && (reply.status == 429 || reply.status == 503)) {
                val header = reply.headers["retry-after"]?.singleOrNull()
                val seconds = header?.takeIf { it.length in 1..4 && it.all { c -> c in '0'..'9' } }
                    ?.toIntOrNull()?.takeIf { it in 1..3600 }
                throw AuthException(if (reply.status == 429) AuthFailure.THROTTLED else AuthFailure.UNAVAILABLE, seconds)
            }
            if(path==RuntimeObservation.PATH && reply.status==404)throw RuntimeObservationUnavailable()
            if(path=="/v1/chat/self" && reply.status==404)throw AuthException(AuthFailure.UNAVAILABLE)
            val refreshRefusal=enrollmentRefreshUntilMs!=null && (reply.status==403 ||
                reply.status==401 && authorizationCode!=null && authorizationCode!="use_dpop_nonce")
            status(reply,if(path.endsWith("/revoke") || path=="/v1/device/policy/status" || path==RuntimeObservation.PATH || sourceLimit!=null ||
                (path==TechnicalTelemetry.PATH || DeviceSubscription.isClaim(path) || path==SupportStatusDelivery.OFFER_PATH ||
                    path==SupportReconnectDelivery.OFFER_PATH) && reply.status==204)204 else 200,refreshRefusal)
            return Delivered(reply,observed(reply,start,trialRequest?.floor ?: floor),currentNonce)
        }
        throw AuthException(AuthFailure.REAUTHENTICATE)
    }
    fun enroll(op:IdentityOperation,user:UserCredential,scope:IdentityScope):SessionReply=checked {
        require(op.path=="/v1/devices/enroll" && user.keyThumbprint==thumbprint && user.authority==authority && Identity.objectJSON(op.body).getValue("key")==Identity.jwk(key.publicKey))
        val result=try {api(op.path,op.body,user.accessToken,"",user.time,scope)} catch(_:CapabilityApprovalRequired) {
            val path="/v1/devices/capabilities"
            val snapshot=api(path,null,user.accessToken,"",user.time,scope,8192)
            val before=CapabilityNegotiation.snapshot(Policy.utf8(snapshot.reply.body))
            val wanted=op.enrollmentCapabilities()
            if (wanted.any { it in setOf(Policy.ROUTE_XHTTP_XMUX,Policy.ROUTE_HTTPS_BODY) && it !in before.capabilities } ||
                CapabilityNegotiation.CELLULAR_DETECTION in wanted && !before.capabilities.containsAll(wanted))
                throw AuthException(AuthFailure.CONFLICT)
            // Only the server can confirm whether this immutable retry is a historical declaration.
            val approvedProjection=before.capabilities.containsAll(wanted) &&
                CapabilityNegotiation.completeDeclaration(before.capabilities-CapabilityNegotiation.CELLULAR_DETECTION)
            val operation=if(approvedProjection || CapabilityNegotiation.coversDeviceDeclaration(before.capabilities,wanted))null
                else CapabilityNegotiation.operation("oidc/$authority/$thumbprint/"+Identity.hash(op.body.toByteArray(Charsets.UTF_8)),before,wanted)
            if(operation!=null) {
                val queued=api(path,operation.body,user.accessToken,snapshot.nonce,snapshot.time,scope,8192)
                when(CapabilityNegotiation.response(Policy.utf8(queued.reply.body),operation)) {
                    CapabilityRequestState.QUEUED->throw AuthException(AuthFailure.PENDING)
                    CapabilityRequestState.REJECTED->throw AuthException(AuthFailure.CONFLICT)
                    CapabilityRequestState.APPROVED->Unit
                }
            }
            // A successful independent approval never replaces this original
            // durable enrollment operation or accepts a device session itself.
            api(op.path,op.body,user.accessToken,"",user.time,scope)
        }
        SessionReply(session(result),result.time,authority,thumbprint)
    }
    /** A new same-key login can repeat an already approved declaration for this OIDC owner. */
    fun existingEnrollmentDeclaration(user:UserCredential,scope:IdentityScope):List<String> = checked {
        require(user.keyThumbprint==thumbprint && user.authority==authority)
        val observed=try {
            apiBytes("/v1/devices/capabilities",null,user.accessToken,"",user.time,scope,8192,deferCapabilityRead=true)
        } catch (_:CapabilityApprovalUnreadable) {
            // Pending and denied devices share this approval-read response. Enroll adjudicates the binding.
            return@checked IdentityOperation.legacyEnrollmentCapabilities
        }
        val approved=CapabilityNegotiation.snapshot(Policy.utf8(observed.reply.body))
        when {
            CapabilityNegotiation.hasDetectorAvailability(approved.capabilities) -> approved.capabilities
            approved.capabilities==IdentityOperation.supportedCapabilities.sorted() -> IdentityOperation.supportedCapabilities
            approved.capabilities==IdentityOperation.xmuxCapabilities.sorted() -> IdentityOperation.xmuxCapabilities
            else -> IdentityOperation.legacyEnrollmentCapabilities
        }
    }
    /** Inspect the independent approval head without changing the durable
     * enrollment declaration, issuing a proposal or enabling a policy mode. */
    fun approvedInventory(current: SessionReply, scope: IdentityScope,
                          confirmOwner: () -> Unit = {}): CapabilitySnapshot = checked {
        fun live(time: TrustedTime) {
            confirmOwner()
            bound(current)
            if (time.window(boot(), elapsed()).upperMs >= current.session.accessUntilMs)
                throw AuthException(AuthFailure.REAUTHENTICATE)
        }
        live(current.time)
        val observed = apiBytes("/v1/device/capabilities", null, current.session.accessToken,
            current.session.nonce, current.time, scope, 8192, extendedInventory = true,
            inventoryDispatch = { live(current.time) })
        live(observed.time)
        val schema = requireNotNull(observed.reply.single("x-syn443-device-capability-schema"))
        CapabilityNegotiation.inventory(Policy.utf8(observed.reply.body), schema).also { live(observed.time) }
    }

    /** Explicit device-only negotiation. Neither a proposal receipt nor a
     * compatible historical view is evidence of the new approved head. */
    fun negotiateRestrictedInventory(current: SessionReply, scope: IdentityScope,
                                     confirmOwner: () -> Unit = {}): CapabilitySnapshot = checked {
        val session = current.session
        require(listOf(session.deviceId, session.accessToken, session.refreshToken, session.nonce).all(::opaque) &&
            session.generation in 0L..9_007_199_254_740_991L && session.refreshUntilMs >= session.accessUntilMs)
        fun live(time: TrustedTime) {
            confirmOwner()
            bound(current)
            if (time.window(boot(), elapsed()).upperMs >= session.accessUntilMs)
                throw AuthException(AuthFailure.REAUTHENTICATE)
        }
        fun exchangeHead(nonce: String, time: TrustedTime, body: String? = null): Delivered {
            live(time)
            val result = apiBytes("/v1/device/capabilities", body?.toByteArray(Charsets.UTF_8),
                session.accessToken, nonce, time, scope, 8192, extendedInventory = true,
                inventoryDispatch = { live(time) })
            live(result.time)
            require(result.reply.single("content-type")?.substringBefore(';')?.trim()?.lowercase() == "application/json")
            return result
        }
        fun head(result: Delivered): CapabilitySnapshot {
            require(capabilitySchema(result.reply) == "22/19")
            return CapabilityNegotiation.inventory(Policy.utf8(result.reply.body), "22/19")
        }
        val first = exchangeHead(session.nonce, current.time)
        val before = head(first)
        val device = "device/$authority/$thumbprint/${session.deviceId}/${session.generation}"
        val operation = CapabilityNegotiation.restrictedOperation(device, before) ?: run {
            require(before.capabilities == CapabilityNegotiation.restrictedInventory)
            live(first.time)
            return@checked before
        }
        val receipt = exchangeHead(first.nonce, first.time, operation.body)
        if ("x-syn443-device-capability-schema" in receipt.reply.headers)
            require(capabilitySchema(receipt.reply) == "22/19")
        when (CapabilityNegotiation.response(Policy.utf8(receipt.reply.body), operation)) {
            CapabilityRequestState.QUEUED -> throw AuthException(AuthFailure.PENDING)
            CapabilityRequestState.REJECTED -> throw AuthException(AuthFailure.CONFLICT)
            CapabilityRequestState.APPROVED -> Unit
        }
        val confirmed = exchangeHead(receipt.nonce, receipt.time)
        val after = head(confirmed)
        require(after.authorityHash == before.authorityHash && after.version == operation.expectedVersion &&
            after.hash == operation.proposedHash && after.capabilities == CapabilityNegotiation.restrictedInventory &&
            CapabilityNegotiation.restrictedOperation(device, after) == null)
        live(confirmed.time)
        after
    }

    fun negotiateCapabilities(current:SessionReply,implemented:List<String>,scope:IdentityScope,
        awaitingAssignment: Boolean = false):List<String>? = checked {
        bound(current)
        if(current.time.window(boot(),elapsed()).upperMs>=current.session.accessUntilMs)throw AuthException(AuthFailure.REAUTHENTICATE)
        val path="/v1/device/capabilities"
        val observed=try {
            apiBytes(path,null,current.session.accessToken,current.session.nonce,current.time,scope,8192,
                deferCapabilityRead=awaitingAssignment)
        } catch (_:CapabilityApprovalUnreadable) {
            // Do not infer approval or change credentials. The ordinary policy read adjudicates pending access.
            return@checked null
        }
        val before=CapabilityNegotiation.snapshot(Policy.utf8(observed.reply.body))
        if(CapabilityNegotiation.coversDeviceDeclaration(before.capabilities,implemented))return@checked before.capabilities
        // A current capability list describes approvals, not the server's accepted proposal size.
        val wanted=when(capabilitySchema(observed.reply)) {
            "19/16" -> implemented
            "18/15" -> implemented-Policy.ROUTE_HTTPS_BODY
            else -> implemented-Policy.ROUTE_HTTPS_BODY-Policy.ROUTE_XHTTP_XMUX
        }
        if (implemented==IdentityOperation.supportedCapabilities &&
            CapabilityNegotiation.coversDeviceDeclaration(before.capabilities,IdentityOperation.xmuxCapabilities) &&
            Policy.ROUTE_HTTPS_BODY !in wanted) return@checked before.capabilities
        val operation=CapabilityNegotiation.operation(
            "device/$authority/$thumbprint/${current.session.deviceId}/${current.session.generation}",before,wanted)
            ?:return@checked before.capabilities
        val reply=api(path,operation.body,current.session.accessToken,observed.nonce,observed.time,scope,8192)
        when(CapabilityNegotiation.response(Policy.utf8(reply.reply.body),operation)) {
            CapabilityRequestState.QUEUED->throw AuthException(AuthFailure.PENDING)
            CapabilityRequestState.REJECTED->throw AuthException(AuthFailure.CONFLICT)
            CapabilityRequestState.APPROVED->Unit
        }
        val confirmed=api(path,null,current.session.accessToken,reply.nonce,reply.time,scope,8192)
        val after=CapabilityNegotiation.snapshot(Policy.utf8(confirmed.reply.body))
        require(after.version>=operation.expectedVersion && after.capabilities.containsAll(before.capabilities))
        require(CapabilityNegotiation.coversDeviceDeclaration(after.capabilities,wanted))
        after.capabilities
    }
    fun cleanup(op:IdentityOperation,user:UserCredential,scope:IdentityScope):TrustedTime=checked {
        require(op.path=="/v1/identity/devices/revoke" && user.keyThumbprint==thumbprint && user.authority==authority)
        api(op.path,op.body,user.accessToken,"",user.time,scope).time
    }
    /** The dispatch callback shares the verified clock sample and must use only in-memory owner checks. */
    fun refresh(op:IdentityOperation,previous:SessionReply,scope:IdentityScope,beforeDispatch:(Int,Long)->Unit={_,_->}):SessionReply =
        refreshSession(op, previous, scope, null, beforeDispatch)

    /** The first-write hook must durably commit this exact operation before returning.
     * Dispatch checks run independently before transport and at every HTTP write. */
    fun refreshAtWrite(op:IdentityOperation, previous:SessionReply, scope:IdentityScope,
        onFirstWrite:()->Unit, beforeDispatch:(Int,Long)->Unit):SessionReply =
        refreshSession(op, previous, scope, onFirstWrite, beforeDispatch)

    private fun refreshSession(op:IdentityOperation, previous:SessionReply, scope:IdentityScope,
        onFirstWrite:(()->Unit)?, beforeDispatch:(Int,Long)->Unit):SessionReply=checked {
        require(op.path=="/v1/device/session/refresh");bound(previous)
        val result=api(op.path,op.body,previous.session.refreshToken,previous.session.nonce,previous.time,scope,
            enrollmentRefreshUntilMs=previous.session.refreshUntilMs,beforeDispatch=beforeDispatch,onFirstWrite=onFirstWrite)
        val next=session(result)
        // Compare against the persisted generation. On a lost-reply retry the
        // challenge may already carry the nonce of the accepted rotation.
        val old = previous.session
        fun reused(value: String) = value == old.accessToken || value == old.refreshToken || value == old.nonce
        require(next.deviceId == old.deviceId && next.generation == Math.addExact(old.generation, 1) &&
            !reused(next.accessToken) && !reused(next.refreshToken) && !reused(next.nonce) &&
            next.refreshUntilMs == old.refreshUntilMs)
        SessionReply(next,result.time,authority,thumbprint)
    }
    fun revoke(op:IdentityOperation,current:SessionReply,scope:IdentityScope):TrustedTime=checked {
        require(op.path=="/v1/device/revoke");bound(current)
        // Logout can happen long after VPN Stop. A still-valid refresh lease
        // permits one bounded RAM-only rotation before revocation. Retirement
        // already erased protected storage; a lost response retains its owner
        // tombstone instead of persisting or resurrecting new credentials.
        val live=if(current.time.window(boot(),elapsed()).upperMs>=current.session.accessUntilMs)
            refresh(IdentityOperation.refresh(),current,scope) else current
        api(op.path,op.body,live.session.accessToken,live.session.nonce,live.time,scope).time
    }
    fun policy(current:SessionReply,scope:IdentityScope,acceptMeasurementScope:Boolean=false,
        cellularApproval:CellularPolicyReadApproval?=null, cellularRecovery:CellularPolicyReadRecovery?=null):PolicyReply=checked {
        bound(current)
        val restricted = cellularApproval?.takeIf { it.restricted }
        fun checkRestricted(time: TrustedTime) {
            checkNotNull(restricted).check(current)
            if (time.window(boot(), elapsed()).upperMs >= current.session.accessUntilMs)
                throw AuthException(AuthFailure.SESSION_EXPIRED)
        }
        if (restricted != null) checkRestricted(current.time)
        else require(current.time.window(boot(),elapsed()).upperMs<current.session.accessUntilMs)
        val recovery = cellularRecovery.takeIf { cellularApproval == null }
        var approval = cellularApproval
        fun pull(nonce: String, time: TrustedTime, acceptRefusal: Boolean, guard: (() -> Unit)? = null) =
            api("/v1/device/policy", null, current.session.accessToken, nonce, time, scope,
                acceptMeasurementScope = acceptMeasurementScope,
                cellularPolicyDispatch = approval?.let { ready -> { ready.check(current) } },
                acceptCellularPolicyRefusal = acceptRefusal, recoveryDispatch = guard)
        val first = if (restricted == null) pull(current.session.nonce, current.time, recovery != null)
        else apiBytes("/v1/device/policy", null, current.session.accessToken, current.session.nonce,
            current.time, scope, 524_288, acceptMeasurementScope = acceptMeasurementScope,
            restrictedPolicyDispatch = { checkRestricted(current.time) })
        val result = if (first.reply.status != 409) first else {
            val permitted = checkNotNull(recovery)
            fun checkLive(time: TrustedTime) {
                permitted.check(current)
                if (time.window(boot(), elapsed()).upperMs >= current.session.accessUntilMs)
                    throw AuthException(AuthFailure.SESSION_EXPIRED)
            }
            val snapshot = api("/v1/device/capabilities", null, current.session.accessToken, first.nonce,
                first.time, scope, 8192, recoveryDispatch = { checkLive(first.time) })
            checkLive(snapshot.time)
            require(snapshot.reply.single("content-type") == "application/json")
            val approved = CapabilityNegotiation.snapshot(Policy.utf8(snapshot.reply.body)).capabilities
            approval = permitted.restore(current, approved) ?: throw AuthException(AuthFailure.CONFLICT)
            pull(snapshot.nonce, snapshot.time, false) { checkLive(snapshot.time) }
        }
        if (restricted != null) checkRestricted(result.time)
        require(result.reply.single("content-type")=="application/jose")
        val envelope=Policy.utf8(result.reply.body)
        val window=result.time.window(boot(),elapsed())
        val upper=window.upperMs
        val policy = if (restricted == null) Policy.verifyBound(envelope,bootstrap.roots,current.session.deviceId,thumbprint,upper)
            else Policy.verifyRestrictedBound(envelope,bootstrap.roots,current.session.deviceId,thumbprint,upper)
        if(CapabilityNegotiation.CELLULAR_DETECTION in policy.payload.requiredCapabilities)
            requireNotNull(approval).check(current)
        val fetch=runCatching {result.reply.single("x-syn443-device-source-fetch")=="1"}.getOrDefault(false)
        val validators=fetch && runCatching {result.reply.single("x-syn443-device-source-validators")=="1"}.getOrDefault(false)
        fun optionalHeader(name:String)=result.reply.headers.entries
            .singleOrNull { it.key.equals(name,ignoreCase=true) }?.value?.singleOrNull()
        val telemetry=optionalHeader("x-syn443-telemetry")=="1"
        val runtimeSelection=telemetry && optionalHeader("x-syn443-runtime-observation")=="2"
        val measurementScope=if(acceptMeasurementScope)runCatching {
            result.reply.single("x-syn443-measurement-scope")?.let { VerifiedMeasurementScope.verify(it,policy,bootstrap.roots) }
        }.getOrNull() else null
        val subscriptionUntilMs = optionalHeader("x-syn443-subscription-expiry")?.let { receipt ->
            try {
                SubscriptionExpiry.verify(receipt, policy, bootstrap.roots, window.lowerMs, window.upperMs)
            } catch (_: IllegalArgumentException) {
                null // The optional label cannot invalidate or extend an authenticated policy.
            }
        }
        if (restricted != null) checkRestricted(result.time)
        PolicyReply(envelope,result.time,fetch,validators,telemetry,measurementScope,runtimeSelection,subscriptionUntilMs)
    }
    /** This pull never returns a policy for staging or changes the device session. */
    fun diagnosticWindow(current:SessionReply,active:Verified,scope:IdentityScope,
        cellularApproval:CellularPolicyReadApproval?=null):DiagnosticWindowReply?=checked {
        bound(current)
        val device=current.session.deviceId
        require(active.payload.targetDevice==device && active.payload.keyThumbprint==thumbprint)
        val authorizedUntil=minOf(current.session.accessUntilMs,active.payload.offlineUntilMs)
        require(current.time.window(boot(),elapsed()).upperMs<authorizedUntil)
        val detector = cellularApproval?.takeUnless { it.restricted }
        val response=api("/v1/device/policy",null,current.session.accessToken,current.session.nonce,current.time,scope,
            acceptDiagnosticWindow=true,
            cellularPolicyDispatch=detector?.let {approval->{approval.check(current)}})
        val raw=response.reply.single("x-syn443-diagnostic-window") ?: return@checked null
        require(response.reply.single("content-type")=="application/jose")
        val window=response.time.window(boot(),elapsed())
        require(window.upperMs<authorizedUntil)
        val delivered=Policy.verifyBound(Policy.utf8(response.reply.body),bootstrap.roots,device,thumbprint,window.upperMs)
        if(CapabilityNegotiation.CELLULAR_DETECTION in delivered.payload.requiredCapabilities)
            requireNotNull(detector).check(current)
        val diagnostic=VerifiedDiagnosticWindow.verify(raw,active,bootstrap.roots)
        require(diagnostic.matches(delivered))
        require(diagnostic.current(window.lowerMs,window.upperMs))
        DiagnosticWindowReply(diagnostic,response.time)
    }
    fun controlPanelUntilElapsed(current:SessionReply,scope:IdentityScope):Long=checked {
        bound(current)
        require(bootstrap.controlPanelOrigin.isNotEmpty() && current.time.window(boot(),elapsed()).upperMs<current.session.accessUntilMs)
        val result=try {
            api("/v1/device/control-panel",null,current.session.accessToken,current.session.nonce,current.time,scope,1024)
        }catch(_:ControlPanelUnavailable){return@checked 0L}
        require(result.reply.single("content-type")?.substringBefore(';')?.trim()?.lowercase()=="application/json")
        val value=json(result.reply)
        require(value.keys==setOf("schemaVersion","untilMs") && value.getValue("schemaVersion").number()==1L)
        val until=value.getValue("untilMs").number()
        val observedElapsed=elapsed()
        val upper=result.time.window(boot(),observedElapsed).upperMs
        require(until in 0L..minOf(current.session.accessUntilMs,upper+120_000))
        if(until<=upper)0L else Math.addExact(observedElapsed,until-upper)
    }
    fun claimSubscription(current:SessionReply,scope:IdentityScope,conditional:Boolean=false):DeviceSubscription.Claim=checked {
        bound(current)
        require(current.time.window(boot(),elapsed()).upperMs<current.session.accessUntilMs)
        fun claim(path:String)=api(path,null,current.session.accessToken,current.session.nonce,current.time,scope,65_536)
        var versioned=conditional
        val reply=try {
            if(versioned) {
                try {claim(DeviceSubscription.CONDITIONAL_CLAIM_PATH)}
                catch(_:DeviceSubscriptionUnavailable){versioned=false;claim(DeviceSubscription.CLAIM_PATH)}
            } else claim(DeviceSubscription.CLAIM_PATH)
        }
            catch(_:DeviceSubscriptionUnavailable){return@checked DeviceSubscription.Claim(null,false,current.time)}
        if(reply.reply.status==204) {
            require(reply.reply.body.isEmpty())
            return@checked DeviceSubscription.Claim(null,true,reply.time,versioned)
        }
        require(reply.reply.single("content-type")?.substringBefore(';')?.trim()?.lowercase()=="application/json")
        val lease=Canonical.json.decodeFromJsonElement<DeviceSubscription.Lease>(json(reply.reply)).also {it.validate()}
        require(versioned || lease.validators==null)
        val upper=reply.time.window(boot(),elapsed()).upperMs
        require(lease.until*1000 in (upper+1)..(upper+60_000))
        DeviceSubscription.Claim(lease,true,reply.time,versioned)
    }
    fun submitSubscription(claim:DeviceSubscription.Claim,raw:ByteArray,current:SessionReply,scope:IdentityScope)=checked {
        require(!claim.conditional)
        sendSubscription(claim,current,scope) {it.frame(raw)}
    }
    fun submitSubscriptionResult(claim:DeviceSubscription.Claim,response:Reply,current:SessionReply,scope:IdentityScope)=checked {
        sendSubscription(claim,current,scope) {
            if(claim.conditional)it.conditionalFrame(response)
            else it.frame(response)
        }
    }
    fun uploadTechnicalTelemetry(batch:TechnicalTelemetry.Batch,current:SessionReply,scope:IdentityScope):Boolean=checked {
        bound(current)
        require(current.time.window(boot(),elapsed()).upperMs<current.session.accessUntilMs)
        val body=batch.body()
        try {
            val result=try {
                apiBytes(TechnicalTelemetry.PATH,body,current.session.accessToken,current.session.nonce,current.time,scope,2048)
            }catch(_:TelemetryUnavailable){return@checked false}
            if(result.reply.status==204)return@checked false
            val receipt=json(result.reply)
            receipt.keys==setOf("schemaVersion","eventIds") && receipt["schemaVersion"]==JsonPrimitive(1) &&
                receipt["eventIds"]==JsonArray(batch.events.map {JsonPrimitive(it.id)})
        }finally {body.fill(0)}
    }

    fun uploadDiagnosticCounters(window: DiagnosticWindowReply, active: Verified, counters: Map<String, Int>,
                                 current: SessionReply, scope: IdentityScope): Boolean = checked {
        bound(current)
        require(window.window.matches(active) && active.payload.targetDevice == current.session.deviceId &&
            active.payload.keyThumbprint == thumbprint)
        val deadline = minOf(current.session.accessUntilMs, active.payload.offlineUntilMs)
        val before = window.time.window(boot(), elapsed())
        require(before.upperMs < deadline && window.window.current(before.lowerMs, before.upperMs))
        val body = DiagnosticCounterDelivery.body(window.window.id, counters)
        try {
            val hash = Identity.hash(body)
            val receipt = apiBytes(DiagnosticCounterDelivery.PATH, body, current.session.accessToken,
                current.session.nonce, window.time, scope, DiagnosticCounterDelivery.MAX_BYTES)
            val now = receipt.time.window(boot(), elapsed())
            require(now.upperMs < deadline && window.window.current(now.lowerMs, now.upperMs))
            DiagnosticCounterDelivery.matchesReceipt(json(receipt.reply), window.window.id, hash)
        } finally { body.fill(0) }
    }
    enum class RuntimeResult { ACKNOWLEDGED, UNSUPPORTED, CONFLICT, THROTTLED }
    fun reportRuntime(report:RuntimeObservation.Report,current:SessionReply,scope:IdentityScope,
        allowSelection:Boolean=false):RuntimeResult=checked {
        bound(current)
        require(allowSelection || report.version==1)
        require(current.time.window(boot(),elapsed()).upperMs<current.session.accessUntilMs)
        val body=report.body()
        try {
            val result=try {
                apiBytes(RuntimeObservation.PATH,body,current.session.accessToken,current.session.nonce,current.time,scope,1024)
            }catch(_:RuntimeObservationUnavailable){return@checked RuntimeResult.UNSUPPORTED}
            catch(e:AuthException){return@checked when(e.reason) {
                AuthFailure.CONFLICT->RuntimeResult.CONFLICT
                AuthFailure.THROTTLED->RuntimeResult.THROTTLED
                else->throw e
            }}
            require(result.reply.body.isEmpty())
            RuntimeResult.ACKNOWLEDGED
        }finally {body.fill(0)}
    }
    private fun sendSubscription(claim:DeviceSubscription.Claim,current:SessionReply,scope:IdentityScope,
        encode:(DeviceSubscription.Lease)->ByteArray) {
        bound(current)
        val lease=checkNotNull(claim.lease);require(claim.available)
        val upper=claim.time.window(boot(),elapsed()).upperMs
        require(upper<lease.until*1000 && upper<current.session.accessUntilMs)
        val frame=encode(lease)
        try {
            val path=if(claim.conditional)DeviceSubscription.CONDITIONAL_RESULT_PATH else DeviceSubscription.RESULT_PATH
            val reply=apiBytes(path,frame,current.session.accessToken,current.session.nonce,claim.time,scope,1024)
            require(reply.reply.body.isEmpty())
        } finally {frame.fill(0)}
    }
    /** Older servers may omit this endpoint. Reporting does not refresh or replace authority. */
    fun reportActivation(report:DeviceActivationReport,current:SessionReply,scope:IdentityScope):Boolean=checked {
        bound(current)
        require(current.time.window(boot(),elapsed()).upperMs<current.session.accessUntilMs)
        val result=try {
            api("/v1/device/policy/status",report.body(),current.session.accessToken,current.session.nonce,current.time,scope,8192)
        } catch(_:ActivationReportingUnavailable) {return@checked false}
        require(result.reply.body.isEmpty())
        true
    }
    /** A stable protected operation is persisted before dispatch. Every retry has
     * a fresh proof; account, key, namespace and conservative time are local. */
    fun overlay(operation:OverlayOperation,consume:Boolean,binding:OverlayCredentialBinding,
        current:SessionReply,scope:IdentityScope):OverlayDeliveryReply=checked {
        bound(current)
        if(consume)require(operation.namespace==ManagedOverlay.namespace(binding.address))
        else operation.requireBound(binding)
        require(binding.address.serviceId==bootstrap.serviceId && binding.address.deviceId==current.session.deviceId && binding.keyThumbprint==thumbprint)
        require(current.time.window(boot(),elapsed()).upperMs<current.session.accessUntilMs)
        val result=api("/v1/device/overlay/"+(if(consume)"consume" else "fetch"),operation.body(),current.session.accessToken,current.session.nonce,current.time,scope,24_576)
        require(result.reply.single("content-type")?.substringBefore(';')?.trim()?.lowercase()=="application/json")
        val value=json(result.reply)
        val consumed=value.getValue("consumed").jsonPrimitive.let {require(!it.isString);it.boolean}
        if(consume) {
            require(consumed && value.keys==setOf("consumed"))
            OverlayDeliveryReply(null,true,result.time)
        } else {
            require(!consumed && value.keys==setOf("envelope","consumed"))
            val envelope=value.getValue("envelope").text()
            val time=result.time.window(boot(),elapsed())
            OverlayCredentials.verify(envelope,bootstrap.roots,binding,time.lowerMs,time.upperMs).close()
            OverlayDeliveryReply(envelope,false,result.time)
        }
    }
    /** One bounded chunk/operation; the controller rechecks the account before every call. */
    fun chat(action:String,body:String,current:SessionReply,scope:IdentityScope):String=checked {
        bound(current)
        require(action in setOf("self","inbox","incident/lookup","messages","send","read","uploads/begin","uploads/part","uploads/status","uploads/complete","uploads/cancel","download"))
        require(body.toByteArray(Charsets.UTF_8).size<=if(action=="uploads/part")360_448 else 32_768)
        require(Canonical.parse(body) is JsonObject)
        require(current.time.window(boot(),elapsed()).upperMs<current.session.accessUntilMs)
        val result=api("/v1/chat/$action",body,current.session.accessToken,current.session.nonce,current.time,scope,524_288)
        require(result.reply.single("content-type")?.substringBefore(';')?.trim()?.lowercase()=="application/json")
        Policy.utf8(result.reply.body).also {Canonical.parse(it)}
    }
    /**
     * One foreground dialogue owns its dedicated scope, physical exchange and live dispatch fence.
     * The controller closes this scope on foreground loss, logout, policy or network replacement.
     * The fence must check the same owner, policy generation, route and current login on every call.
     */
    fun supportArchiveOffer(current: SessionReply, scope: IdentityScope,
                            dispatchFence: (Int, Long) -> Unit): SupportArchiveOffer? = checked {
        val started = elapsed()
        val session = SupportArchiveSession(current, scope, archiveSession, started, boot, elapsed) { floor ->
            val window = boundDispatchWindow(current, floor, dispatchFence)
            require(window.upperMs < current.session.refreshUntilMs)
            window
        }
        archiveSession.getAndSet(session)?.close()
        var retained = false
        try {
            val response = archivePost(session, SupportArchiveDelivery.OFFER_PATH)
            if (response.status == 204) return@checked null
            val now = session.admit()
            val permit = VerifiedSupportArchivePermit.verifyOffer(Policy.utf8(response.body), bootstrap.roots,
                checkNotNull(session.authority), now.lowerMs, now.upperMs, "POST", SupportArchiveDelivery.OFFER_PATH)
            session.attach(permit)
            SupportArchiveOffer(session, bootstrap.apiOrigin).also { retained = true }
        } finally {
            if (!retained) session.close()
        }
    }

    /** The reviewed submission is consumed even on transport failure. No hidden retry after a lost reply. */
    fun supportArchiveUpload(current: SessionReply, submission: SupportArchiveSubmission): SupportArchiveReceipt = checked {
        val offer = submission.offer
        val session = offer.session
        try {
            require(session === archiveSession.get() && session.current == current)
            val upload = offer.consume(submission)
            val approval = upload.declaration(session.admit().upperMs)
            try {
                val frame = upload.body(approval, session.admit().upperMs)
                val receipt = try {
                    archivePost(session, SupportArchiveDelivery.UPLOAD_PATH, frame)
                } finally {
                    frame.fill(0)
                }
                val accepted = upload.acceptedAt(approval, receipt.body, session.admit().upperMs)
                session.admit()
                SupportArchiveReceipt(accepted)
            } finally {
                approval.fill(0)
            }
        } finally {
            offer.close()
        }
    }

    // The generic nonce loop cannot re-authorize a second POST. Only the two leaf operations
    // obtain authority here. Their authority call itself can receive at most one nonce challenge.
    private fun archivePost(session: SupportArchiveSession, path: String, frame: ByteArray? = null): Reply {
        val binary = path == SupportArchiveDelivery.UPLOAD_PATH
        require(SupportArchiveDelivery.path(path) && binary == (frame != null))
        val device = session.current.session
        require(device.accessToken.length in 24..16_384 && device.accessToken.all { it.code in 33..126 })
        val url = bootstrap.apiOrigin + path
        val limit = if (binary) SupportArchiveDelivery.MAX_UPLOAD_BYTES else 2
        val maximum = if (path == SupportArchiveDelivery.OFFER_PATH) SupportArchiveDelivery.MAX_OFFER_BYTES
            else SupportArchiveDelivery.MAX_DOCUMENT_BYTES
        for (attempt in 0..1) {
            session.admit()
            if (path != SupportArchiveDelivery.AUTHORITY_PATH) {
                val reply = archivePost(session, SupportArchiveDelivery.AUTHORITY_PATH)
                session.bind(SupportArchiveDelivery.authority(reply.body, session.current))
            }
            val body = frame?.copyOf() ?: "{}".toByteArray(Charsets.US_ASCII)
            val start = elapsed()
            val response = try {
                val proof = Identity.proof(key.publicKey, key::sign, "POST", url, session.time.proofSecond(boot(), start),
                    device.accessToken, session.nonce, body, limit)
                val headers = mapOf("Authorization" to "DPoP ${device.accessToken}", "DPoP" to proof,
                    "Content-Type" to if (binary) SupportArchiveDelivery.CONTENT_TYPE else "application/json")
                request(session.scope, "POST", url, headers, body, maximum,
                    checkDispatch = { checked { session.admit() } }, onFirstWrite = {},
                    archiveRemainingMs = { checked { session.remainingMs() } })
            } finally {
                body.fill(0)
            }
            session.admit()
            require(response.body.size <= maximum)
            if (response.status == 401 && attempt == 0 &&
                json(response) == JsonObject(mapOf("code" to JsonPrimitive("use_dpop_nonce")))) {
                session.nonce = challenge(response)
                continue
            }
            if (response.status == 409 && json(response)["code"]?.text() == "reauthentication_required")
                throw AuthException(AuthFailure.REAUTHENTICATE)
            if (path == SupportArchiveDelivery.OFFER_PATH && response.status == 204) require(response.body.isEmpty())
            else {
                status(response, 200)
                require(response.single("content-type")?.substringBefore(';')?.trim()?.lowercase() == "application/json")
            }
            session.time = observed(response, start, session.time)
            session.admit()
            return response
        }
        throw AuthException(AuthFailure.REAUTHENTICATE)
    }

    /** Explicit foreground one-shot only. The caller fence is checked at both real HTTP writes. */
    fun supportStatusOffer(current:SessionReply,scope:IdentityScope,dispatchFence:(Int,Long)->Unit):SupportStatusOffer?=checked {
        fun guard() = checked {
            bound(current)
            val currentBoot=boot();val now=elapsed()
            if(current.time.window(currentBoot,now).upperMs>=current.session.accessUntilMs)throw AuthException(AuthFailure.SESSION_EXPIRED)
            dispatchFence(currentBoot,now)
        }
        guard()
        val body="{}".toByteArray(Charsets.US_ASCII)
        val response=try {
            apiBytes(SupportStatusDelivery.OFFER_PATH,body,current.session.accessToken,current.session.nonce,current.time,
                scope,SupportStatusDelivery.MAX_OFFER_BYTES,foregroundSupportDispatch=::guard)
        } finally {body.fill(0)}
        guard()
        require(response.reply.body.size<=SupportStatusDelivery.MAX_OFFER_BYTES)
        if(response.reply.status==204) {require(response.reply.body.isEmpty());return@checked null}
        val document=json(response.reply)
        require(document.keys==setOf("command","permit"))
        val command=Canonical.encode(document.getValue("command").jsonObject)
        val raw=document.getValue("permit").let {require(it is JsonPrimitive && it.isString);it.content}
        val window=response.time.window(boot(),elapsed())
        require(window.upperMs<current.session.accessUntilMs)
        val permit=VerifiedSupportStatusPermit.verify(raw,command,bootstrap.roots,current.session.deviceId,
            current.keyThumbprint,window.lowerMs,window.upperMs)
        guard()
        SupportStatusOffer(permit,response.time,current)
    }

    /** Live-permit retries only; post-expiry historical reconciliation is deliberately not wired. */
    fun supportStatusResult(result:SupportStatusResult,current:SessionReply,scope:IdentityScope,
                            dispatchFence:(Int,Long)->Unit):SupportStatusReceipt=checked {
        fun guard() = checked {
            bound(current)
            val currentBoot=boot();val now=elapsed()
            if(current.time.window(currentBoot,now).upperMs>=current.session.accessUntilMs)throw AuthException(AuthFailure.SESSION_EXPIRED)
            require(result.offer.matches(current))
            dispatchFence(currentBoot,now)
        }
        fun dispatch() = checked {guard();result.admit(current,result.offer.time.window(boot(),elapsed()))}
        dispatch()
        val body=result.body()
        val response=try {
            apiBytes(SupportStatusDelivery.RESULT_PATH,body,current.session.accessToken,current.session.nonce,result.offer.time,
                scope,SupportStatusDelivery.MAX_DOCUMENT_BYTES,foregroundSupportDispatch=::dispatch)
        } finally {body.fill(0)}
        guard()
        require(response.reply.body.size<=SupportStatusDelivery.MAX_DOCUMENT_BYTES)
        val receipt=json(response.reply)
        require(receipt.keys==setOf("schemaVersion","commandId","requestHash","state","resultHash","acceptedAtMs") &&
            receipt["schemaVersion"]==JsonPrimitive(1) && receipt["state"]==JsonPrimitive("completed") &&
            receipt["commandId"]==JsonPrimitive(result.commandId) && receipt["requestHash"]==JsonPrimitive(result.requestHash) &&
            receipt["resultHash"]==JsonPrimitive(result.resultHash))
        val accepted=receipt.getValue("acceptedAtMs").number()
        val window=response.time.window(boot(),elapsed())
        require(accepted in result.capturedAfterMs until result.offer.permit.expiresAtMs && accepted<=window.upperMs &&
            accepted-result.capturedAfterMs<=120_000 && result.capturedBeforeMs<=accepted+30_000)
        SupportStatusReceipt(result.commandId,result.requestHash,result.resultHash,accepted)
    }

    /** Explicit foreground fetch. The caller must keep the same owner at dispatch and readback. */
    fun supportReconnectOffer(
        current: SessionReply,
        scope: IdentityScope,
        dispatchFence: (Int, Long) -> Unit,
    ): SupportReconnectOffer? = checked {
        fun guard() = checked { boundDispatchWindow(current, current.time, dispatchFence) }
        guard()
        val body = "{}".toByteArray(Charsets.US_ASCII)
        val delivered = try {
            apiBytes(SupportReconnectDelivery.OFFER_PATH, body, current.session.accessToken, current.session.nonce,
                current.time, scope, SupportReconnectDelivery.MAX_OFFER_BYTES, foregroundSupportDispatch = { guard() })
        } finally {
            body.fill(0)
        }
        val window = boundDispatchWindow(current, delivered.time, dispatchFence)
        require(delivered.reply.body.size <= SupportReconnectDelivery.MAX_OFFER_BYTES)
        if (delivered.reply.status == 204) {
            require(delivered.reply.body.isEmpty())
            return@checked null
        }
        val document = json(delivered.reply)
        require(document.keys == setOf("command", "permit"))
        val command = Canonical.encode(document.getValue("command").jsonObject)
        val raw = document.getValue("permit").let { require(it is JsonPrimitive && it.isString); it.content }
        val permit = VerifiedSupportReconnectPermit.verify(raw, command, bootstrap.roots, current.session.deviceId,
            current.keyThumbprint, window.lowerMs, window.upperMs)
        val latest = boundDispatchWindow(current, delivered.time, dispatchFence)
        require(permit.current(latest.lowerMs, latest.upperMs))
        SupportReconnectOffer(permit, delivered.time, current)
    }

    /** Live, exact foreground submission only. A completed request cannot extend the permit. */
    fun supportReconnectResult(
        submission: SupportReconnectSubmission,
        current: SessionReply,
        scope: IdentityScope,
        dispatchFence: (Int, Long) -> Unit,
    ): SupportReconnectReceipt = checked {
        val offer = submission.offer
        val permit = offer.permit
        fun guard(floor: TrustedTime): TimeWindow = checked {
            require(offer.matches(current))
            val window = boundDispatchWindow(current, floor, dispatchFence)
            require(permit.current(window.lowerMs, window.upperMs))
            window
        }
        guard(offer.time)
        val body = submission.body()
        val delivered = try {
            apiBytes(SupportReconnectDelivery.RESULT_PATH, body, current.session.accessToken, current.session.nonce,
                offer.time, scope, SupportReconnectDelivery.MAX_DOCUMENT_BYTES,
                foregroundSupportDispatch = { guard(offer.time) })
        } finally {
            body.fill(0)
        }
        guard(delivered.time)
        require(delivered.reply.body.size <= SupportReconnectDelivery.MAX_DOCUMENT_BYTES)
        val receipt = json(delivered.reply)
        require(receipt.keys == setOf("schemaVersion", "action", "commandId", "requestHash", "state",
            "resultHash", "acceptedAtMs") &&
            receipt["schemaVersion"] == JsonPrimitive(1) &&
            receipt["action"] == JsonPrimitive(SupportReconnectDelivery.ACTION) &&
            receipt["commandId"] == JsonPrimitive(permit.commandId) &&
            receipt["requestHash"] == JsonPrimitive(permit.requestHash) &&
            receipt["state"] == JsonPrimitive(submission.disposition.wire) &&
            receipt["resultHash"] == JsonPrimitive(submission.resultHash))
        val accepted = receipt.getValue("acceptedAtMs").number()
        val window = guard(delivered.time)
        require(accepted in permit.issuedAtMs until permit.expiresAtMs && accepted <= window.upperMs)
        SupportReconnectReceipt(submission.disposition, accepted)
    }

    private class TrialRequest(val path: String, val body: ByteArray, val witness: LocalTrialWitness,
        var floor: TrustedTime, val guard: (TrustedTime) -> Unit) {
        val limit = if (path == DELIVERY) LocalTrialDelivery.MAX_REPLY else 1024
        private var response: ByteArray? = null
        fun check() {
            guard(floor)
            require(body.size in 1..1024 && Identity.hash(body) == witness.bodyHash)
        }
        fun capture(reply: Reply) {
            response?.fill(0)
            response = reply.body
        }
        fun clear() {
            body.fill(0)
            response?.fill(0)
            response = null
        }

        companion object {
            const val WITNESS = "/v1/device/local-trial/witness"
            const val REVIEW = "/v1/device/local-trial/review"
            const val DELIVERY = "/v1/device/local-trial/delivery"
            fun supported(path: String) = path == WITNESS || path == REVIEW || path == DELIVERY
        }
    }

    /** No trial POST may acquire new authority. Recheck the caller before
     * signing, at the HTTP write boundary, on nonce retries and after I/O. */
    private fun <T> localTrialPost(
        current: SessionReply, scope: IdentityScope, witness: LocalTrialWitness,
        receipt: LocalTrialReceipt?, path: String, dispatchFence: (Int, Long) -> Unit,
        consume: (Delivered, () -> TimeWindow) -> T,
    ): T {
        require(bootstrap.apiOrigin == bootstrap.controlPanelOrigin && bootstrap.tlsCaDer.isEmpty())
        Identity.controlOrigin(bootstrap.apiOrigin)
        require(current.session.deviceId == witness.targetDevice &&
            current.session.generation in 0L..9_007_199_254_740_991L &&
            witness.installedBootstrap.serviceId == bootstrap.serviceId &&
            witness.installedBootstrap.serviceAuthority == authority &&
            current.session.nonce.isNotBlank())
        require(TrialRequest.supported(path) && (receipt == null) == (path == TrialRequest.WITNESS))
        if (receipt != null) require(receipt.submitted == current && receipt.witness === witness)
        val floor = receipt?.time ?: current.time
        fun live(time: TrustedTime): TimeWindow {
            scope.ensureActive()
            val window = boundDispatchWindow(current, time, dispatchFence)
            scope.ensureActive()
            if (window.upperMs >= current.session.refreshUntilMs)
                throw AuthException(AuthFailure.SESSION_EXPIRED)
            if (receipt != null) require(window.upperMs < receipt.expiresAtMs)
            return window
        }
        live(floor)
        val request = TrialRequest(path, witness.bytes(), witness, floor) { live(it) }
        return try {
            val result = apiBytes(path, request.body, current.session.accessToken,
                receipt?.nonce ?: current.session.nonce, floor, scope, request.limit, trialRequest = request)
            request.check()
            live(result.time)
            consume(result) { live(result.time) }
        } finally {
            request.clear()
        }
    }

    /** The witness records only independent commitments. It is not consent. */
    fun witnessLocalTrial(
        current: SessionReply, scope: IdentityScope, witness: LocalTrialWitness,
        dispatchFence: (Int, Long) -> Unit,
    ): LocalTrialReceipt = checked {
        localTrialPost(current, scope, witness, null, TrialRequest.WITNESS, dispatchFence) { result, live ->
            val reply = result.reply
            require(reply.body.size in 1..1024 && reply.single("cache-control") == "no-store" &&
                reply.single("content-type") == "application/json")
            require(reply.headers.keys.all { it == it.lowercase() } && reply.headers.keys.none {
                it in setOf("set-cookie", "location", "www-authenticate", "proxy-authenticate", "authorization")
            })
            require(reply.single("content-encoding")?.lowercase() in setOf(null, "identity"))
            val length = reply.single("content-length")
            if (length != null) require(length == reply.body.size.toString() && reply.single("transfer-encoding") == null)
            else require(reply.single("transfer-encoding")?.lowercase() in setOf(null, "chunked"))
            val doc = json(reply)
            require(doc.keys == setOf("schemaVersion", "witnessId", "expiresAtMs") &&
                doc.getValue("schemaVersion").number() == 2L)
            val id = doc.getValue("witnessId").text()
            val until = doc.getValue("expiresAtMs").number()
            val now = live()
            require(AdminIdentity.digest(id) && until > now.upperMs &&
                until <= minOf(current.session.accessUntilMs, current.session.refreshUntilMs,
                    Math.addExact(result.time.upperMs, 180_000L)))
            LocalTrialReceipt(id, until, result.time, current, witness, result.nonce)
        }
    }

    /** The server signs millisecond timestamps but HTTP Date names a second.
     * Spend at most one second plus the monotonic drift rounding tick. Never
     * use the upper bound as proof of issuance. Every sample rechecks scope,
     * boot, session, ownership and the original exclusive deadlines. */
    private fun trialWindow(target: Long, live: () -> TimeWindow): TimeWindow {
        var window = live()
        if (window.lowerMs >= target) return window
        require(target <= window.upperMs && target - window.lowerMs <= 1_000L)
        var budget = target - window.lowerMs + 1
        while (budget > 0 && window.lowerMs < target) {
            val delay = minOf(budget, 100L)
            try {
                trialPause(delay)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                throw AuthException(AuthFailure.CANCELLED)
            }
            budget -= delay
            window = live()
        }
        require(window.lowerMs >= target)
        return window
    }

    private fun trialAnchor(
        current: SessionReply, admission: LocalTrialAdmission,
        previous: TrustedTime? = null, readUntilMs: Long = admission.expiresAtMs,
    ): LocalTrialReceipt {
        val prior = admission.receipt
        require(current == prior.submitted && prior.witness === admission.intent.witness)
        val count = boot()
        val at = elapsed()
        val device = prior.time.window(count, at)
        val admin = admission.time.window(count, at)
        // A tolerated clock skew is not a shared instant. Even at an inclusive
        // endpoint, keep the later upper bound so no deadline gains time.
        require(device.lowerMs <= admin.upperMs && admin.lowerMs <= device.upperMs)
        val last = previous?.window(count, at) ?: device
        val floor = TrustedTime(count, at, maxOf(device.lowerMs, admin.lowerMs, last.lowerMs),
            maxOf(device.upperMs, admin.upperMs, last.upperMs))
        require(readUntilMs in (floor.upperMs + 1)..admission.expiresAtMs && admission.expiresAtMs <= prior.expiresAtMs)
        return LocalTrialReceipt(prior.witnessId, readUntilMs, floor, current, prior.witness, prior.nonce)
    }

    /** Fetch commitments with their own proof. Read back current owners rather
     * than prolonging the session or the baseline from the original preview. */
    fun inspectLocalTrial(
        current: SessionReply, scope: IdentityScope, admission: LocalTrialAdmission,
        owner: () -> AdminLayerOwnership, baseline: () -> Journal,
        dispatchFence: (Int, Long) -> Unit,
    ): LocalTrialInspection = checked {
        inspectTrial(current, scope, admission, trialAnchor(current, admission), owner, baseline, dispatchFence)
    }

    private fun inspectTrial(
        current: SessionReply, scope: IdentityScope, admission: LocalTrialAdmission, receipt: LocalTrialReceipt,
        owner: () -> AdminLayerOwnership, baseline: () -> Journal, dispatchFence: (Int, Long) -> Unit,
    ): LocalTrialInspection {
        val intent = admission.intent
        scope.ensureActive()
        val snapshot = baseline()
        val startBoot = boot()
        val started = elapsed()
        dispatchFence(startBoot, started)
        val offlineUntil = intent.checkCurrent(current, owner(), snapshot, receipt.time.window(startBoot, started))
        fun checkAt(time: TrustedTime, count: Int, at: Long) {
            dispatchFence(count, at)
            require(at >= started && baseline() === snapshot)
            val window = time.window(count, at)
            require(window.upperMs < admission.expiresAtMs)
            intent.checkDispatch(owner(), count, at, window, offlineUntil)
        }
        fun fence(count: Int, at: Long) = checkAt(receipt.time, count, at)
        return localTrialPost(current, scope, intent.witness, receipt, TrialRequest.REVIEW, ::fence) { result, live ->
            val summary = LocalTrialReview.read(result.reply)
            val window = trialWindow(summary.createdAtMs, live)
            val (binding, expected) = intent.bind(summary, admission.receipt, current, owner(), snapshot, window,
                admission.expiresAtMs)
            val next = LocalTrialReceipt(receipt.witnessId, minOf(receipt.expiresAtMs, summary.trialUntilMs),
                result.time, current, intent.witness, result.nonce)
            LocalTrialInspection(admission, summary, next, binding, expected).also {
                it.check(current, owner(), snapshot, live())
                checkAt(result.time, boot(), elapsed())
                scope.ensureActive()
            }
        }
    }

    /** A single delivery may follow a review. Late data and cancellation
     * invalidate this handle. A retry must fetch fresh independent evidence. */
    fun <T> readReviewedLocalTrial(
        current: SessionReply, scope: IdentityScope, inspection: LocalTrialInspection,
        owner: () -> AdminLayerOwnership, baseline: () -> Journal, dispatchFence: (Int, Long) -> Unit,
        consume: (VerifiedLocalTrialPermit, LocalTrialBinding, ByteArray, TrustedTime) -> T,
    ): T = checked {
        scope.ensureActive()
        require(inspection.claim())
        val snapshot = baseline()
        val startBoot = boot()
        val started = elapsed()
        dispatchFence(startBoot, started)
        inspection.check(current, owner(), snapshot, inspection.next.time.window(startBoot, started))
        fun checkAt(time: TrustedTime, count: Int, at: Long) {
            dispatchFence(count, at)
            require(at >= started && baseline() === snapshot)
            inspection.checkDispatch(owner(), count, at, time.window(count, at))
        }
        fun fence(count: Int, at: Long) = checkAt(inspection.next.time, count, at)
        var accepted = false
        try {
            val result = readLocalTrial(current, scope, inspection.next, inspection.binding, inspection.expectedTrial, ::fence) {
                    permit, bytes, observed ->
                fun confirm() {
                    inspection.check(current, owner(), snapshot, observed.window(boot(), elapsed()))
                    // Signature verification takes time. Re-sample against the latest
                    // server observation before handing over or accepting any result.
                    checkAt(observed, boot(), elapsed())
                    scope.ensureActive()
                }
                confirm()
                inspection.stage(permit, observed)
                consume(permit, inspection.binding, bytes, observed).also { confirm() }
            }
            inspection.complete(owner(), boot(), elapsed())
            accepted = true
            result
        } finally {
            if (!accepted) inspection.discard()
        }
    }

    /** Consume once, including failed attempts. Neither POST creates another
     * witness or admission. A fresh review must match before requesting bytes. */
    fun <T> readConfirmedLocalTrial(
        current: SessionReply, scope: IdentityScope, confirmation: LocalTrialConfirmation,
        owner: () -> AdminLayerOwnership, baseline: () -> Journal, dispatchFence: (Int, Long) -> Unit,
        consume: (VerifiedLocalTrialPermit, LocalTrialBinding, ByteArray, TrustedTime) -> T,
    ): T = checked {
        val floor = confirmation.claim()
        try {
            scope.ensureActive()
            val admission = confirmation.admission(current)
            val snapshot = baseline()
            fun pinned() = baseline().also { require(it === snapshot) }
            fun fence(count: Int, at: Long) {
                confirmation.ensureActive()
                dispatchFence(count, at)
                confirmation.ensureActive()
            }
            val latest = confirmation.bounded(floor, owner(), boot(), elapsed())
            val receipt = trialAnchor(current, admission, latest, confirmation.trialUntilMs)
            val fresh = inspectTrial(current, scope, admission, receipt, owner, ::pinned, ::fence)
            confirmation.check(fresh.metadata)
            readReviewedLocalTrial(current, scope, fresh, owner, ::pinned, ::fence) {
                    permit, binding, bytes, observed ->
                confirmation.check(permit)
                consume(permit, binding, bytes, observed)
            }.also { confirmation.ensureActive() }
        } finally {
            confirmation.invalidate()
        }
    }

    /** Verify a pre-existing, independently reviewed intent. Borrowed candidate
     * bytes live only for this call and confer no right to activate a VPN. */
    internal fun <T> readLocalTrial(
        current: SessionReply, scope: IdentityScope, receipt: LocalTrialReceipt,
        binding: LocalTrialBinding, expectedTrial: String, dispatchFence: (Int, Long) -> Unit,
        review: (VerifiedLocalTrialPermit, ByteArray, TrustedTime) -> T,
    ): T = checked {
        val witness = receipt.witness
        require(binding.ownDevice == witness.targetDevice && binding.trialId == witness.trialId &&
            binding.keyThumbprint == current.keyThumbprint && binding.serviceAuthority == current.authority &&
            binding.baselinePolicyRevision == witness.baselinePolicyRevision &&
            binding.baselineEnvelopeHash == witness.baselineEnvelopeHash &&
            expectedTrial.length in 1..2048)
        localTrialPost(current, scope, witness, receipt, TrialRequest.DELIVERY, dispatchFence) { result, live ->
            LocalTrialDelivery.read(result.reply) { raw, bytes ->
                try {
                    val permit = VerifiedLocalTrialPermit.verifyAt(raw, expectedTrial, bootstrap.roots, binding) { issued ->
                        val window = trialWindow(issued, live)
                        window.lowerMs to window.upperMs
                    }
                    require(permit.matchesCandidate(bytes) && permit.trialUntilMs <= receipt.expiresAtMs &&
                        permit.restoreUntilMs - permit.trialUntilMs > 48_000L)
                    fun checkCurrent() {
                        val latest = live()
                        require(permit.current(binding, latest.lowerMs, latest.upperMs))
                    }
                    checkCurrent()
                    review(permit, bytes, result.time).also { checkCurrent() }
                } catch (failure: DeliveryException) {
                    // The decoder otherwise classifies scope cancellation as malformed input.
                    if (failure.reason == DeliveryFailure.CANCELLED) throw AuthException(AuthFailure.CANCELLED)
                    throw failure
                }
            }
        }
    }

    private fun boundDispatchWindow(
        current: SessionReply,
        floor: TrustedTime,
        dispatchFence: (Int, Long) -> Unit,
    ): TimeWindow {
        bound(current)
        val currentBoot = boot()
        val now = elapsed()
        if (floor.window(currentBoot, now).upperMs >= current.session.accessUntilMs)
            throw AuthException(AuthFailure.SESSION_EXPIRED)
        dispatchFence(currentBoot, now)
        val checkedAt = elapsed()
        require(boot() == currentBoot && checkedAt >= now)
        return floor.window(currentBoot, checkedAt).also {
            if (it.upperMs >= current.session.accessUntilMs) throw AuthException(AuthFailure.SESSION_EXPIRED)
        }
    }

    private fun bound(current:SessionReply) {require(current.authority==authority && current.keyThumbprint==thumbprint)}
    private fun session(result:Delivered):DeviceSession {
        val o=json(result.reply)
        require(o.keys==setOf("deviceId","accessToken","refreshToken","accessUntilMs","refreshUntilMs","generation","nonce"))
        val s=DeviceSession(o.getValue("deviceId").text(),o.getValue("accessToken").text(),o.getValue("refreshToken").text(),
            o.getValue("accessUntilMs").number(),o.getValue("refreshUntilMs").number(),o.getValue("generation").number(),o.getValue("nonce").text())
        val w=result.time.window(boot(),elapsed())
        require(listOf(s.deviceId,s.accessToken,s.refreshToken,s.nonce).all(::opaque) && s.accessToken!=s.refreshToken && s.generation in 0..9_007_199_254_740_991 &&
            s.accessUntilMs>w.upperMs && s.accessUntilMs<=Math.addExact(w.lowerMs,600_000) && s.refreshUntilMs>=s.accessUntilMs &&
            s.refreshUntilMs<=Math.addExact(w.lowerMs,86_400_000))
        return s
    }
}
