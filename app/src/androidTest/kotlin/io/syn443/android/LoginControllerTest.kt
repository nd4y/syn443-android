package io.syn443.android

import android.content.Context
import android.os.Binder
import android.os.IBinder
import android.os.SystemClock
import androidx.core.net.toUri
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import io.syn443.android.chat.*
import io.syn443.android.vpn.DeviceKey
import io.syn443.android.vpn.BootstrapTrustStore
import io.syn443.android.vpn.LoginController
import io.syn443.android.vpn.AssignedPolicyRuntime
import io.syn443.android.vpn.RuntimePolicies
import io.syn443.android.vpn.RuntimeObservationDisk
import io.syn443.android.vpn.TechnicalTelemetryDisk
import io.syn443.android.vpn.TelemetryCapture
import io.syn443.android.vpn.admitDeferredFirstTunnel
import io.syn443.android.vpn.assignmentRefreshDue
import io.syn443.android.vpn.needsForegroundRenewal
import io.syn443.android.vpn.pollUsablePolicy
import io.syn443.android.vpn.LoginJournal
import io.syn443.android.vpn.LoginStorageException
import io.syn443.android.vpn.ManagedOverlayStorage
import io.syn443.android.vpn.OverlayVault
import io.syn443.health.CheckJob
import io.syn443.health.Probe
import io.syn443.health.ProbePool
import io.syn443.health.Stage
import io.syn443.identity.*
import io.syn443.policy.Canonical
import io.syn443.policy.MeasuredBaseline
import io.syn443.policy.Policy
import io.syn443.policy.Payload
import io.syn443.policy.Gate
import io.syn443.policy.Check
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.io.IOException
import java.math.BigInteger
import java.net.URLDecoder
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Base64
import java.util.Locale
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.FutureTask
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/** Actual Android controller/journal/Keystore with synthetic, cryptographically checked replies. */
@RunWith(AndroidJUnit4::class)
class LoginControllerTest {
    private class Server(controlPanelOrigin:String=""):IdentityExchange {
        private val rsa=KeyPairGenerator.getInstance("RSA").apply {initialize(2048)}.generateKeyPair()
        private val root=KeyPairGenerator.getInstance("EC").apply {initialize(ECGenParameterSpec("secp256r1"))}.generateKeyPair()
        val bootstrap=Bootstrap("synthetic","https://id.example.invalid/realms/test","test","https://api.example.invalid",
            mapOf("root" to Base64.getEncoder().encodeToString(root.public.encoded)),controlPanelOrigin=controlPanelOrigin)
        @Volatile var authorization=""
        @Volatile var dropEnrollment=false
        @Volatile var holdCapabilities=false
        @Volatile var dropCapabilityAck=false
        @Volatile var dropCapabilityRead=false
        @Volatile var requireCapabilityApproval=false
        @Volatile var capabilityStatus=200
        @Volatile var capabilityApprovalPending=false
        @Volatile var denyRegisteredEnrollment=false
        var capabilitySchemaHints=listOf("19/16")
        var extendedOverlayHead: List<String>?=null
        var extendedOverlayVersion=2L
        val extendedOverlayMethods=mutableListOf<String>()
        var extendedOverlayReads=0
        var denyExtendedProposal:(()->Unit)?=null
        var beforeExtendedReadReply:((Int)->Unit)?=null
        val restrictedReads=mutableListOf<Pair<Boolean,Boolean>>()
        var maximumCapabilityCount=18
        val capabilityBodies=mutableListOf<String>()
        val capabilities=mutableMapOf<String,List<String>>()
        val capabilityVersions=mutableMapOf<String,Long>()
        var cellularPolicyEngine: String? = null
        var xmuxPolicyEngine: String? = null
        var bodyPolicyEngine: String? = null
        val cellularPolicyReads = mutableListOf<Boolean>()
        @Volatile var holdEnrollment=false
        @Volatile var holdRevoke=false
        @Volatile var dropRevokeReply=false
        @Volatile var policyReady=false
        @Volatile var includeSubscriptionExpiry = false
        @Volatile var panelGrant=false
        @Volatile var panelStatus=200
        @Volatile var foreignPolicyKey=false
        @Volatile var overlayPolicy=false
        @Volatile var managedOverlayPolicy=false
        @Volatile var managedTag="home"
        @Volatile var badOverlayGrant=false
        @Volatile var dropOverlayFetch=false
        @Volatile var overlayFetchStatus=200
        @Volatile var overlayTimeAdvanceMs=0L
        @Volatile var policyTimeAdvanceMs=0L
        @Volatile var overlayCredentialLifetimeMs=300_000L
        @Volatile var holdOverlayFetch=false
        @Volatile var dropOverlayConsume=false
        @Volatile var overlayConsumeStatus=200
        var beforeOverlayFetch:(()->Unit)?=null
        val overlayFetchEntered=CountDownLatch(1);val releaseOverlayFetch=CountDownLatch(1)
        var overlayReference=Identity.random()
        var overlayVersion=1L
        var overlayNetwork="fixture-network"
        var overlaySetupValue=UUID.randomUUID().toString()
        val overlayFetchBodies=mutableListOf<String>();val overlayConsumeBodies=mutableListOf<String>()
        fun overlayBinding(thumb:String)=OverlayCredentialBinding(OverlayAddress(bootstrap.serviceId,LoginRecovery.ownerTag(bootstrap,"synthetic-owner"),sessions.getValue(thumb).deviceId,
            "home","netbird","fixture-resource",overlayNetwork,1,"https://overlay.example.invalid"),thumb,overlayReference,overlayVersion,0,now()+3_600_000)
        private fun managedEngine(thumb:String):String {
            val b=overlayBinding(thumb);val a=b.address
            return org.json.JSONObject().put("outbounds",org.json.JSONArray().put(org.json.JSONObject().put("type","netbird").put("tag",managedTag)
                .put("management_url",a.managementURL).put("managed",org.json.JSONObject().put("overlayId",a.overlayId).put("resourceId",a.resourceId)
                    .put("networkId",a.networkId).put("identityEpoch",a.identityEpoch).put("setupReference",b.reference).put("setupVersion",b.version))))
                .put("route",org.json.JSONObject().put("final",managedTag)).toString()
        }
        private fun overlayReply(thumb:String,request:ByteArray,consume:Boolean):Reply {
            val session=sessions.getValue(thumb);val b=overlayBinding(thumb)
            val operation=Identity.objectJSON(request.toString(Charsets.UTF_8))
            check(operation.keys==setOf("operationId","namespace","reference","version"))
            check(operation.getValue("namespace").jsonPrimitive.content==ManagedOverlay.namespace(b.address))
            if(consume) {
                overlayConsumeBodies+=request.toString(Charsets.UTF_8)
                if(dropOverlayConsume)throw java.io.IOException("synthetic lost overlay consumption ACK")
                if(overlayConsumeStatus!=200)return reply(status=overlayConsumeStatus)
                return reply(text="""{"consumed":true}""",timeMs=now()+overlayTimeAdvanceMs)
            }
            check(operation.getValue("reference").jsonPrimitive.content==b.reference && operation.getValue("version").jsonPrimitive.long==b.version)
            beforeOverlayFetch?.invoke();overlayFetchBodies+=request.toString(Charsets.UTF_8);overlayFetchEntered.countDown()
            if(dropOverlayFetch)throw DeliveryException(DeliveryFailure.TRANSPORT)
            if(overlayFetchStatus!=200)return reply(status=overlayFetchStatus)
            if(holdOverlayFetch)check(releaseOverlayFetch.await(10,TimeUnit.SECONDS))
            val a=b.address
            val issued=now()+overlayTimeAdvanceMs
            val payload=buildJsonObject {
                put("schemaVersion",1);put("audience","syn443-overlay-credential")
                putJsonObject("address") {
                    put("serviceId",a.serviceId);put("ownerTag",a.ownerTag);put("deviceId",session.deviceId);put("overlayId",a.overlayId)
                    put("provider",a.provider);put("resourceId",a.resourceId);put("networkId",a.networkId);put("identityEpoch",a.identityEpoch);put("managementURL",a.managementURL)
                }
                put("keyThumbprint",if(badOverlayGrant)Identity.random() else thumb);put("reference",b.reference);put("version",b.version);put("securityEpoch",b.securityEpoch)
                put("kind","netbird.setup-key");put("issuedAtMs",issued);put("notBeforeMs",issued);put("expiresMs",issued+overlayCredentialLifetimeMs);put("value",overlaySetupValue)
            }
            val input=Identity.encode("""{"alg":"ES256","kid":"root","typ":"syn443-overlay-credential+jws"}""".toByteArray())+"."+Identity.encode(Canonical.encode(payload).toByteArray())
            val envelope=input+"."+Identity.encode(Identity.derToRaw(Signature.getInstance("SHA256withECDSA").run {initSign(root.private);update(input.toByteArray());sign()}))
            return reply(text=Canonical.encode(buildJsonObject{put("consumed",false);put("envelope",envelope)}),timeMs=issued)
        }
        @Volatile var policyRevision=1L
        @Volatile var activationGate = Gate(30, false, listOf(Check("internet", "https_204", "https://health.example.org/generate_204")))
        @Volatile var policyLifetimeMs=3_600_000L
        @Volatile var policyRefreshAfterMs=30_000L
        @Volatile var activationStatus=204
        @Volatile var technicalTelemetry=false
        @Volatile var runtimeSelection=false
        val activationReports=java.util.Collections.synchronizedList(mutableListOf<DeviceActivationReport>())
        @Volatile var engineTag="direct"
        @Volatile var assignedEngineOverride:String?=null
        @Volatile var policyStatus=200
        @Volatile var dropPolicyResponse=false
        @Volatile var policyProblem="test_failure"
        @Volatile var policyDelay: Pair<CountDownLatch, CountDownLatch>? = null
        @Volatile var shortAccess=false
        @Volatile var dropRefresh=false
        @Volatile var refuseRefreshTransport=false
        @Volatile var refreshStatus=200
        @Volatile var refreshDelay: Pair<CountDownLatch, CountDownLatch>? = null
        @Volatile var subject="synthetic-owner"
        @Volatile var replaceRegisteredDevice=false
        @Volatile var chatStatus=200
        @Volatile var chatResponder: ((String, JSONObject) -> Pair<Int, JSONObject>)? = null
        val enrollmentEntered=CountDownLatch(1);val release=CountDownLatch(1)
        val revokeEntered=CountDownLatch(1);val releaseRevoke=CountDownLatch(1)
        val receipts=linkedMapOf<String,String>();val enrollBodies=mutableListOf<String>();val paths=mutableListOf<String>()
        val activeKeys=mutableSetOf<String>()
        val sessions=mutableMapOf<String,DeviceSession>()
        val refreshBodies=mutableListOf<String>()
        private val refreshReceipts=mutableMapOf<String,Pair<String,String>>()
        private val policies=mutableMapOf<String,String>()
        // The issuer, API and their signed policy share a wall clock in this fixture.
        @Volatile var clockAdvanceMs = 0L
        private fun now()=(System.currentTimeMillis()+clockAdvanceMs)/1000*1000
        private fun reply(status:Int=200,text:String="{}",timeMs:Long=now())=Reply(status,mapOf(
            "content-type" to listOf("application/json; charset=utf-8"),
            "date" to listOf(DateTimeFormatter.ofPattern("EEE, dd MMM uuuu HH:mm:ss 'GMT'",Locale.US).withZone(ZoneOffset.UTC).format(Instant.ofEpochMilli(timeMs)))),text.toByteArray())
        private fun jwt(id:Boolean,thumb:String):String {
            val claims=buildJsonObject {
                put("iss",bootstrap.issuer);put("sub",subject);put("aud",if(id)bootstrap.clientId else "syn443-api")
                put("azp",bootstrap.clientId);put("iat",now()/1000);put("exp",now()/1000+300)
                if(id)put("nonce",checkNotNull(authorization.toUri().getQueryParameter("nonce"))) else putJsonObject("cnf") {put("jkt",thumb)}
            }
            val input=Identity.encode("""{"alg":"RS256","kid":"test","typ":"JWT"}""".toByteArray())+"."+Identity.encode(Canonical.encode(claims).toByteArray())
            return input+"."+Identity.encode(Signature.getInstance("SHA256withRSA").run {initSign(rsa.private);update(input.toByteArray());sign()})
        }
        private fun subscriptionReceipt(envelope: String): String {
            val p = Policy.json.decodeFromString<Payload>(Policy.utf8(Policy.decode64(envelope.split('.')[1])))
            val body = buildJsonObject {
                put("schemaVersion", 1)
                put("policySha256", Policy.hash(envelope))
                put("targetDevice", p.targetDevice)
                put("keyThumbprint", p.keyThumbprint)
                put("policyRevision", p.revision)
                put("expiresAtMs", p.offlineUntilMs)
            }
            val header = """{"alg":"ES256","kid":"root","typ":"syn443-subscription-expiry+jws"}"""
            val input = Identity.encode(header.toByteArray()) + "." + Identity.encode(Canonical.encode(body).toByteArray())
            val signature = Signature.getInstance("SHA256withECDSA").run {
                initSign(root.private)
                update(input.toByteArray())
                sign()
            }
            return input + "." + Identity.encode(Identity.derToRaw(signature))
        }

        private fun checkedProof(method:String,url:String,headers:Map<String,String>,body:ByteArray?):String {
            val parts=headers.getValue("DPoP").split('.')
            val header=Identity.objectJSON(Policy.utf8(Policy.decode64(parts[0])));val jwk=header.getValue("jwk").jsonObject
            val key=KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ECPoint(
                BigInteger(1,Policy.decode64(jwk.getValue("x").jsonPrimitive.content)),BigInteger(1,Policy.decode64(jwk.getValue("y").jsonPrimitive.content))),Identity.ecParameters)) as ECPublicKey
            val raw=Policy.decode64(parts[2]);require(raw.size==64)
            val r=BigInteger(1,raw.copyOfRange(0,32)).toByteArray();val s=BigInteger(1,raw.copyOfRange(32,64)).toByteArray()
            val der=byteArrayOf(0x30,(r.size+s.size+4).toByte(),2,r.size.toByte())+r+byteArrayOf(2,s.size.toByte())+s
            check(Signature.getInstance("SHA256withECDSA").run {initVerify(key);update((parts[0]+"."+parts[1]).toByteArray());verify(der)})
            val claims=Identity.objectJSON(Policy.utf8(Policy.decode64(parts[1])))
            check(claims.getValue("htu").jsonPrimitive.content==url && claims.getValue("htm").jsonPrimitive.content==method)
            headers["Authorization"]?.let {
                check(it.startsWith("DPoP ") && claims.getValue("ath").jsonPrimitive.content==Identity.hash(it.removePrefix("DPoP ").toByteArray()))
                if(body!=null)check(claims.getValue("req_hash").jsonPrimitive.content==Identity.hash(body))
                else check("req_hash" !in claims)
            }
            return Identity.thumbprint(key)
        }
        private fun extendedReply(method:String,body:ByteArray?,head:List<String>):Reply {
            fun names(values:List<String>)=JsonArray(values.map(::JsonPrimitive))
            fun digest(values:List<String>)=Identity.hash(Canonical.encode(names(values)).toByteArray())
            extendedOverlayMethods+=method
            val result=if(method=="GET") {
                check(body==null)
                extendedOverlayReads++
                buildJsonObject {
                    put("version",extendedOverlayVersion);put("hash",digest(head))
                    put("capabilities",names(head));put("authorityHash",Identity.hash("fixture capability scope".toByteArray()))
                }
            } else {
                check(method=="POST")
                val raw=checkNotNull(body).toString(Charsets.UTF_8)
                capabilityBodies+=raw
                val input=Identity.objectJSON(raw)
                val full=CapabilityNegotiation.restrictedInventory
                check(input.keys==setOf("requestId","previousHash","capabilities"))
                check(input.getValue("previousHash").jsonPrimitive.content==digest(head))
                check(input.getValue("capabilities")==names(full) && full.containsAll(head) && head!=full)
                denyExtendedProposal?.let { deny ->
                    deny()
                    return reply(403,"""{"code":"access_denied"}""")
                }
                if(!holdCapabilities) {
                    extendedOverlayHead=full
                    extendedOverlayVersion++
                    if(dropCapabilityAck) {
                        dropCapabilityAck=false
                        throw DeliveryException(DeliveryFailure.TRANSPORT)
                    }
                }
                buildJsonObject {
                    put("requestId",input.getValue("requestId"));put("state",if(holdCapabilities)"queued" else "approved")
                    put("version",if(holdCapabilities)0L else extendedOverlayVersion)
                    put("hash",if(holdCapabilities)"" else digest(full))
                }
            }
            val response=reply(text=Canonical.encode(result))
            if(method=="GET")beforeExtendedReadReply?.invoke(extendedOverlayReads)
            return response.copy(headers=response.headers+("x-syn443-device-capability-schema" to listOf("22/19")))
        }
        override fun request(method:String,url:String,headers:Map<String,String>,body:ByteArray?,scope:BoundedHttp.Scope,maxBody:Int):Reply {
            paths.add(java.net.URI(url).path)
            if(url.endsWith("openid-configuration"))return reply(text=Canonical.encode(buildJsonObject {
                put("issuer",bootstrap.issuer);put("authorization_endpoint",bootstrap.issuer+"/protocol/openid-connect/auth")
                put("token_endpoint",bootstrap.issuer+"/protocol/openid-connect/token");put("jwks_uri",bootstrap.issuer+"/protocol/openid-connect/certs")
                put("id_token_signing_alg_values_supported",JsonArray(listOf(JsonPrimitive("RS256"))))
                put("dpop_signing_alg_values_supported",JsonArray(listOf(JsonPrimitive("ES256"))))
                put("code_challenge_methods_supported",JsonArray(listOf(JsonPrimitive("S256"))))
            }))
            if(url.endsWith("/certs"))return reply(text=Canonical.encode(buildJsonObject {putJsonArray("keys") {add(buildJsonObject {
                val key=rsa.public as RSAPublicKey;val bytes=key.modulus.toByteArray().dropWhile {it==0.toByte()}.toByteArray()
                put("kid","test");put("kty","RSA");put("alg","RS256");put("use","sig");put("n",Identity.encode(bytes));put("e","AQAB")
            })}}))
            val thumb=checkedProof(method,url,headers,body)
            if(java.net.URI(url).path in setOf("/v1/device/capabilities","/v1/devices/capabilities")) {
                if(url.endsWith("/device/capabilities"))check(headers.getValue("Authorization")=="DPoP "+sessions.getValue(thumb).accessToken)
                if(dropCapabilityRead && method=="GET")throw DeliveryException(DeliveryFailure.TRANSPORT)
                if(capabilityStatus!=200)return reply(capabilityStatus)
                if(capabilityApprovalPending && method=="GET")return reply(403,"""{"code":"access_denied"}""")
                val before=capabilities.getValue(thumb)
                val extended=extendedOverlayHead
                if (extended!=null && headers["X-SYN443-Accept-Extended-Capabilities"]=="1") {
                    check(url.endsWith("/device/capabilities") && headers["X-SYN443-Accept-HTTPS-Body"]=="1")
                    return extendedReply(method,body,extended)
                }
                if(method=="GET") {
                    val response = reply(text=Canonical.encode(buildJsonObject {
                        put("version",capabilityVersions[thumb]?:0);put("hash",CapabilityNegotiation.hash(before))
                        put("capabilities",JsonArray(before.map(::JsonPrimitive)));put("authorityHash",Identity.hash("fixture capability scope".toByteArray()))
                    }))
                    val hints=if(url.endsWith("/device/capabilities") && capabilitySchemaHints.isNotEmpty())
                        mapOf("x-syn443-device-capability-schema" to capabilitySchemaHints) else emptyMap()
                    val headers=if(cellularPolicyEngine==null)response.headers
                        else response.headers+("content-type" to listOf("application/json"))
                    return response.copy(headers=headers+hints)
                }
                val raw=checkNotNull(body).toString(Charsets.UTF_8);capabilityBodies+=raw
                val input=Identity.objectJSON(raw);val wanted=input.getValue("capabilities").jsonArray.map {it.jsonPrimitive.content}
                val retained=Policy.CELLULAR_DETECTION in before && Policy.CELLULAR_DETECTION in wanted
                if(wanted.size>maximumCapabilityCount+(if(retained)1 else 0) ||
                    Policy.CELLULAR_DETECTION in wanted && !retained)return reply(401,"""{"code":"identity_invalid"}""")
                if(!holdCapabilities && before.toSet()!=wanted.toSet()) {
                    check(input.getValue("previousHash").jsonPrimitive.content==CapabilityNegotiation.hash(before))
                    capabilities[thumb]=wanted;capabilityVersions[thumb]=(capabilityVersions[thumb]?:0)+1
                }
                if(dropCapabilityAck && !holdCapabilities) {dropCapabilityAck=false;throw DeliveryException(DeliveryFailure.TRANSPORT)}
                return reply(text=Canonical.encode(buildJsonObject {
                    put("requestId",input.getValue("requestId"));put("state",if(holdCapabilities)"queued" else "approved")
                    put("version",if(holdCapabilities)0 else capabilityVersions.getValue(thumb))
                    put("hash",if(holdCapabilities)"" else CapabilityNegotiation.hash(wanted))
                }))
            }
            if(java.net.URI(url).path.startsWith("/v1/device/overlay/")) {
                check(headers.getValue("Authorization")=="DPoP "+sessions.getValue(thumb).accessToken)
                return overlayReply(thumb,checkNotNull(body),url.endsWith("/consume"))
            }
            if(java.net.URI(url).path.startsWith("/v1/chat/")) {
                check(headers.getValue("Authorization")=="DPoP "+sessions.getValue(thumb).accessToken)
                chatResponder?.let { respond ->
                    val (status, result) = respond(java.net.URI(url).path.removePrefix("/v1/chat/"),
                        JSONObject(Policy.utf8(checkNotNull(body))))
                    return reply(status, result.toString())
                }
                return reply(chatStatus,"""{"admin":false}""")
            }
            if(url.endsWith("/token")) {
                val form=checkNotNull(body).toString(Charsets.UTF_8).split('&').associate {row->val p=row.split('=',limit=2);p[0] to URLDecoder.decode(p[1],"UTF-8")}
                check(Identity.hash(form.getValue("code_verifier").toByteArray())==authorization.toUri().getQueryParameter("code_challenge"))
                check(thumb==authorization.toUri().getQueryParameter("dpop_jkt"))
                return reply(text=Canonical.encode(buildJsonObject {put("token_type","DPoP");put("id_token",jwt(true,thumb));put("access_token",jwt(false,thumb));put("expires_in",300)}))
            }
            if(url.endsWith("/devices/enroll")) {
                val text=checkNotNull(body).toString(Charsets.UTF_8);enrollBodies.add(text)
                check(Identity.hash(Canonical.encode(Identity.objectJSON(text).getValue("key")).toByteArray())==thumb)
                if(denyRegisteredEnrollment && thumb in sessions)return reply(403,"""{"code":"access_denied"}""")
                val declared=Identity.objectJSON(text).getValue("capabilities").jsonArray.map {it.jsonPrimitive.content}
                if((declared.size>maximumCapabilityCount || Policy.CELLULAR_DETECTION in declared) &&
                    declared.toSet()!=capabilities[thumb]?.toSet())return reply(401,"""{"code":"identity_invalid"}""")
                if(requireCapabilityApproval && capabilities[thumb]?.toSet()?.let{it!=declared.toSet()}==true)
                    return reply(409,"""{"code":"capabilities_update_required"}""")
                val response=receipts.getOrPut(text) {
                    activeKeys.add(thumb)
                    if (cellularPolicyEngine == null || thumb !in capabilities) capabilities[thumb]=declared
                    val device=sessions[thumb]?.deviceId?.takeUnless {replaceRegisteredDevice} ?: Identity.random()
                    val session=DeviceSession(device,Identity.random(),Identity.random(),now()+(if(shortAccess)10_000 else 590_000),now()+86_000_000,0,Identity.random())
                    sessions[thumb]=session;Canonical.json.encodeToString(session)
                }
                enrollmentEntered.countDown()
                if(holdEnrollment)check(release.await(10,TimeUnit.SECONDS))
                if(dropEnrollment) {dropEnrollment=false;throw DeliveryException(DeliveryFailure.TRANSPORT)}
                return reply(text=response)
            }
            if(url.endsWith("/device/session/refresh")) {
                val text=checkNotNull(body).toString(Charsets.UTF_8);refreshBodies.add(text)
                refreshDelay?.let { (entered, release) ->
                    entered.countDown()
                    check(release.await(10, TimeUnit.SECONDS))
                }
                if(refreshStatus!=200)return reply(refreshStatus)
                if(refuseRefreshTransport)throw DeliveryException(DeliveryFailure.TRANSPORT)
                val oldToken=headers.getValue("Authorization").removePrefix("DPoP ")
                val receipt=refreshReceipts.getOrPut(text) {
                    val old=sessions.getValue(thumb);check(oldToken==old.refreshToken)
                    val next=old.copy(accessToken=Identity.random(),refreshToken=Identity.random(),accessUntilMs=now()+590_000,
                        generation=old.generation+1,nonce=Identity.random())
                    sessions[thumb]=next;oldToken to Canonical.json.encodeToString(next)
                }
                check(receipt.first==oldToken)
                if(dropRefresh) {dropRefresh=false;throw DeliveryException(DeliveryFailure.TRANSPORT)}
                return reply(text=receipt.second)
            }
            if(url.endsWith("/device/policy/status")) {
                check(method=="POST" && headers["Authorization"]=="DPoP "+sessions.getValue(thumb).accessToken)
                activationReports.add(Canonical.json.decodeFromString<DeviceActivationReport>(checkNotNull(body).toString(Charsets.UTF_8)))
                return reply(activationStatus,if(activationStatus==204)"" else "{}")
            }
            if(url.endsWith("/device/control-panel")) {
                val session=sessions.getValue(thumb)
                check(method=="GET" && body==null && headers["Authorization"]=="DPoP "+session.accessToken)
                return reply(panelStatus,"""{"schemaVersion":1,"untilMs":${if(panelGrant)now()+60_000 else 0}}""")
            }
            if(url.endsWith("/device/policy")) {
                restrictedReads.add((headers["X-SYN443-Accept-Cellular-Detection"]=="1") to
                    (headers["X-SYN443-Accept-NetBird-Restricted"]=="1"))
                if(dropPolicyResponse)throw DeliveryException(DeliveryFailure.EOF)
                policyDelay?.let { (entered, release) ->
                    entered.countDown()
                    check(release.await(20, java.util.concurrent.TimeUnit.SECONDS))
                }
                if(policyStatus!=200)return reply(policyStatus,org.json.JSONObject().put("code",policyProblem).toString())
                if(!policyReady)return reply(202,"""{"code":"provisioning_pending"}""")
                val session=sessions.getValue(thumb);check(headers.getValue("Authorization")=="DPoP "+session.accessToken)
                val detectorEngine = cellularPolicyEngine
                val xmuxEngine = xmuxPolicyEngine
                val bodyEngine = bodyPolicyEngine
                if (bodyEngine != null) check(headers["X-SYN443-Accept-HTTPS-Body"] == "1")
                if (xmuxEngine != null) check(headers["X-SYN443-Accept-Adaptive-XMux"] == "1")
                val envelope=policies.getOrPut(thumb+foreignPolicyKey+policyRevision) {
                    val engine=detectorEngine ?: xmuxEngine ?: bodyEngine ?: assignedEngineOverride ?: if(managedOverlayPolicy)managedEngine(thumb) else if(overlayPolicy)"""{"outbounds":[{"type":"netbird","tag":"overlay","management_url":"https://overlay.example.invalid"}],"route":{"final":"overlay"}}"""
                        else """{"outbounds":[{"type":"direct","tag":"$engineTag"}],"route":{"final":"$engineTag"}}"""
                    val extra = when {
                        detectorEngine != null || xmuxEngine != null ->
                            listOf("route.health.v1", Policy.ROUTE_DECISION, Policy.ROUTE_ADAPTIVE_TCP) +
                                (if (xmuxEngine != null) listOf(Policy.ROUTE_XHTTP_XMUX) else emptyList()) +
                                (if (detectorEngine != null) listOf(Policy.CELLULAR_DETECTION) else emptyList())
                        bodyEngine != null -> listOf("route.health.v1", Policy.ROUTE_HTTPS_BODY)
                        managedOverlayPolicy -> listOf("overlay.credentials.v1")
                        else -> emptyList()
                    }
                    val algorithm = if (detectorEngine != null || xmuxEngine != null) Policy.ADAPTIVE_ALGORITHM else "m1-local-v1"
                    val issued=now()
                    val payload=Payload(2,policyRevision,0,0,session.deviceId,"syn443-device",issued,issued,issued+minOf(policyRefreshAfterMs,policyLifetimeMs),issued+policyLifetimeMs,
                        IdentityOperation.requiredCapabilities+extra,algorithm,Identity.encode(engine.toByteArray()),Policy.hash(engine),
                        activationGate,
                        keyThumbprint=if(foreignPolicyKey)Identity.random() else thumb)
                    val input=Identity.encode("""{"alg":"ES256","kid":"root","typ":"syn443-policy+jws"}""".toByteArray())+"."+
                        Identity.encode(Canonical.encode(Canonical.parse(Policy.json.encodeToString(payload))).toByteArray())
                    input+"."+Identity.encode(Identity.derToRaw(Signature.getInstance("SHA256withECDSA").run {initSign(root.private);update(input.toByteArray());sign()}))
                }
                val schema = "x-syn443-device-capability-schema" to listOf(if(bodyEngine!=null)"19/16" else "18/15")
                if (detectorEngine != null) {
                    val accepted = headers["X-SYN443-Accept-Cellular-Detection"] == "1"
                    cellularPolicyReads.add(accepted)
                    if (!accepted) {
                        val denied = reply(409, """{"code":"client_capability_required"}""")
                        return denied.copy(headers=denied.headers+mapOf(schema, "content-type" to listOf("application/json"),
                            "cache-control" to listOf("no-store")))
                    }
                }
                val response=reply(text=envelope,timeMs=now()+policyTimeAdvanceMs)
                val responseHeaders = response.headers+mapOf("content-type" to listOf("application/jose"),
                    "x-syn443-telemetry" to listOf(if(technicalTelemetry)"1" else "0"),
                    "x-syn443-runtime-observation" to listOf(if(runtimeSelection)"2" else "1"))
                val negotiated = if (detectorEngine != null || bodyEngine != null) responseHeaders + schema else responseHeaders
                return response.copy(headers = if (includeSubscriptionExpiry && headers["X-SYN443-Accept-Subscription-Expiry"] == "1") {
                    negotiated + ("x-syn443-subscription-expiry" to listOf(subscriptionReceipt(envelope)))
                } else negotiated)
            }
            if(url.endsWith("/identity/devices/revoke")) {
                Identity.objectJSON(checkNotNull(body).toString(Charsets.UTF_8)).getValue("thumbprints").jsonArray.forEach {activeKeys.remove(it.jsonPrimitive.content)}
                return reply(204,"")
            }
            if(url.endsWith("/device/revoke")) {
                revokeEntered.countDown()
                if(holdRevoke)check(releaseRevoke.await(10,TimeUnit.SECONDS))
                activeKeys.remove(thumb)
                if(dropRevokeReply) {dropRevokeReply=false;throw DeliveryException(DeliveryFailure.TRANSPORT)}
                return reply(204,"")
            }
            error("unexpected synthetic endpoint")
        }
    }
    private val context=ApplicationProvider.getApplicationContext<Context>()
    private fun until(predicate:()->Boolean) {
        val end=SystemClock.elapsedRealtime()+20_000
        while(!predicate()) {check(SystemClock.elapsedRealtime()<end) {"isolated login timed out"};Thread.sleep(50)}
    }
    private inner class Fixture(val server:Server=Server(),val beforeQueue:(()->Unit)?=null,val reportVpnOn:(()->Boolean)?=null,
        val testTrustAnchor:TrustAnchor?=null,val monotonicMillis:()->Long=SystemClock::elapsedRealtime,
        private val beforeOfflineReauthWrite:((LoginPhase)->Unit)?=null,
        private val beforeRefreshWrite:(()->Unit)?=null) {
        val namespace="test-"+UUID.randomUUID().toString()
        private fun createController()=LoginController.isolatedForTest(context,namespace,server,beforeQueue,
            anchor=testTrustAnchor,reportVpnOn=reportVpnOn,monotonicMillis=monotonicMillis,
            beforeOfflineReauthWrite=beforeOfflineReauthWrite,beforeRefreshWrite=beforeRefreshWrite)
        var controller=createController()
        val journal=LoginJournal(context,namespace)
        fun idle()=until {!controller.status().getBoolean("busy")}
        fun begin():String {
            val generation=journal.snapshot().generation;controller.start(generation);idle()
            return firstCallback(generation+1)
        }
        fun firstCallback(generation:Long):String {
            check(controller.status().getBoolean("browserReady"));server.authorization=controller.browserUrl(generation)
            val state=checkNotNull(server.authorization.toUri().getQueryParameter("state"))
            return Identity.callback+"?"+Identity.form(mapOf("state" to state,"iss" to server.bootstrap.issuer,"code" to "synthetic-code"))
        }
        fun repeatLogin():String {
            val login=journal.snapshot()
            check(controller.startReauthentication(login.generation,login.revision));idle()
            return repeatCallback()
        }
        fun repeatCallback():String {
            server.authorization=controller.browserUrl(journal.snapshot().generation)
            val uri=server.authorization.toUri()
            check(uri.getQueryParameter("prompt")=="login")
            return Identity.callback+"?"+Identity.form(mapOf("state" to checkNotNull(uri.getQueryParameter("state")),
                "iss" to server.bootstrap.issuer,"code" to "synthetic-code"))
        }
        fun restart() {idle();controller.shutdownTest();controller=createController();controller.recover();idle()}
        fun legacyCache() {
            idle();controller.shutdownTest()
            server.capabilityBodies.clear()
            val s=journal.snapshot();val p=LoginPayload.decode(journal.readProtected(s),s).copy(advertisedCapabilities=null)
            journal.prepare(s,p.encode()).use {prepared->journal.commit(s,LoginRecovery.capabilitiesRecorded(s,s.generation,prepared.hash),prepared)}
            server.capabilities[s.thumbprint]=IdentityOperation.requiredCapabilities
            server.capabilityVersions.remove(s.thumbprint)
            controller=createController()
        }
        fun cleanup() {
            server.release.countDown();server.releaseRevoke.countDown();server.releaseOverlayFetch.countDown();controller.cancel();idle();check(journal.snapshot().phase==LoginPhase.SIGNED_OUT)
            controller.shutdownTest();check(File(context.noBackupFilesDir,"login/$namespace").deleteRecursively())
            val bootstrap=File(context.noBackupFilesDir,"$namespace-bootstrap.json")
            android.util.AtomicFile(bootstrap).delete()
            check(listOf(bootstrap,File(bootstrap.path+".bak"),File(bootstrap.path+".new")).none {it.exists()})
            if(testTrustAnchor!=null) {
                val owned=Regex(Regex.escape("$namespace-trust")+"(?:-admin-[A-Za-z0-9_-]{43})?\\.bin(?:\\.bak|\\.new)?")
                val parent=context.noBackupFilesDir.canonicalFile
                context.noBackupFilesDir.listFiles().orEmpty().filter {it.isFile && owned.matches(it.name)}.forEach {
                    check(it.parentFile?.canonicalFile==parent && it.delete())
                }
                check(context.noBackupFilesDir.listFiles().orEmpty().none {it.isFile && owned.matches(it.name)})
            }
        }
    }
    private fun fixture(beforeQueue:(()->Unit)?=null,controlPanelOrigin:String="",reportVpnOn:(()->Boolean)?=null,
        testTrustAnchor:TrustAnchor?=null,monotonicMillis:()->Long=SystemClock::elapsedRealtime,
        beforeOfflineReauthWrite:((LoginPhase)->Unit)?=null,beforeRefreshWrite:(()->Unit)?=null,block:(Fixture)->Unit) {
        check(android.os.Build.HARDWARE in setOf("ranchu","goldfish"))
        context.contentResolver.call("content://io.syn443.control".toUri(),"disconnect",null,null)
        until {
            val raw=context.contentResolver.call("content://io.syn443.control".toUri(),"status",null,null)?.getString("json")
            raw!=null && org.json.JSONObject(raw).let {
                it.optString("phase")=="Off" && !it.optBoolean("desiredOn") &&
                    it.optBoolean("engineStateKnown") && !it.getBoolean("engineActive")
            }
        }
        val f=Fixture(server=Server(controlPanelOrigin),beforeQueue=beforeQueue,reportVpnOn=reportVpnOn,
            testTrustAnchor=testTrustAnchor,monotonicMillis=monotonicMillis,beforeOfflineReauthWrite=beforeOfflineReauthWrite,
            beforeRefreshWrite=beforeRefreshWrite)
        var failure:Throwable?=null
        try {
            f.controller.configure(Canonical.json.encodeToString(f.server.bootstrap));f.idle()
            val initialized = f.controller.status()
            check(initialized.getBoolean("configured")) {
                val reason = initialized.optString("reason").takeIf { it.matches(Regex("[A-Z_]{1,48}")) } ?: "UNCLASSIFIED"
                "isolated bootstrap was not committed; reason=$reason busy=${initialized.optBoolean("busy")}"
            }
            block(f)
        } catch(e:Throwable) {failure=e;throw e}
        finally {try {f.cleanup()} catch(e:Throwable) {if(failure==null)throw e else failure.addSuppressed(e)}}
    }
    private fun signed(value:Any,root:TrustAnchor,key:java.security.KeyPair,type:String):String {
        val document=when(value) {
            is ServiceDescriptor->Canonical.json.encodeToString(value)
            is RootTransition->Canonical.json.encodeToString(value)
            else->error("unsupported synthetic signed object")
        }
        val header="""{"alg":"ES256","kid":"${root.id}","typ":"$type"}"""
        val input=Identity.encode(header.toByteArray(Charsets.US_ASCII))+"."+
            Identity.encode(Canonical.encode(Canonical.parse(document)).toByteArray(Charsets.UTF_8))
        val signature=Signature.getInstance("SHA256withECDSA").run {initSign(key.private);update(input.toByteArray(Charsets.US_ASCII));sign()}
        return input+"."+Identity.encode(Identity.derToRaw(signature))
    }

    @Test fun activeAccountRejectsInvitationsBeforeChangingItsSessionPolicyOrKeys() {
        val offline=KeyPairGenerator.getInstance("EC").apply {initialize(ECGenParameterSpec("secp256r1"))}.generateKeyPair()
        val anchor=TrustAnchor("synthetic-invite-root",Base64.getEncoder().encodeToString(offline.public.encoded),1)
        fixture(testTrustAnchor=anchor) {f->
            val device=f.server.bootstrap
            val now=System.currentTimeMillis()/1000
            val meta=AdminBootstrap("https://admin-id.example.invalid/realms/control",AdminBootstrap.CLIENT_ID,
                AdminBootstrap.AUDIENCE,"https://admin-api.example.invalid",AdminBootstrap.ASSURANCE_ACR)
            val descriptor=ServiceDescriptor(1,"syn443-client-bootstrap",1,1,device.serviceId,device.issuer,
                device.clientId,device.apiOrigin,device.roots,now,now,now+3600,adminBootstrap=meta)
            val manifest=signed(descriptor,anchor,offline,"syn443-bootstrap+jws")
            val code=Identity.random()
            fun link(origin:String)= "syn443://enroll/v1?"+Identity.form(linkedMapOf(
                "service" to device.serviceId,"origin" to origin,"code" to code,"bootstrap" to manifest))
            val valid=link(device.apiOrigin)
            val trust=BootstrapTrustStore(context,f.namespace+"-trust",anchor)
            // The unmodified invitation is valid for this installation, including its admin metadata.
            assertEquals(device,trust.preview(valid).bootstrap())
            f.server.policyReady=true
            f.controller.callback(f.begin());f.idle()
            val ticket=f.controller.assignmentTicket()
            assertTrue(f.controller.beginAssignment(ticket,emptyList()));f.idle()
            assertTrue(f.controller.finishAssignment(ticket,listOf(true),true));f.idle()
            val owner=f.journal.snapshot()
            assertEquals(LoginPhase.POLICY_CACHED,owner.phase)
            val assignment=checkNotNull(f.journal.readAssignment(owner))
            assertEquals("committed",assignment.journal.phase)
            assertNotNull(assignment.journal.active)
            val protectedBody=f.journal.readProtected(owner)
            val session=checkNotNull(LoginPayload.decode(protectedBody,owner).session).session
            assertTrue(session==f.server.sessions.getValue(owner.thumbprint))
            val publicKey=DeviceKey.open(owner.keyAlias).publicKey.encoded
            fun signingKeys()=java.util.Collections.list(java.security.KeyStore.getInstance("AndroidKeyStore")
                .apply {load(null)}.aliases()).filter {it.startsWith("syn443-dpop-") || it.startsWith("syn443-admin-dpop-")}.toSet()
            val keys=signingKeys()
            assertTrue(owner.keyAlias in keys)
            val paths=f.server.paths.toList()
            assertNull(f.controller.adminDiscoveryContext())
            for (incoming in listOf(valid,valid+"&role=admin",link("https://foreign.example.invalid"),
                valid.replaceFirst("syn443:","other:"),valid)) {
                val id=UUID.randomUUID().toString().replace("-","")
                assertFalse(f.controller.previewInvitation(id,incoming))
                assertEquals("gone",f.controller.invitationPreview(id).getString("state"))
                for (manual in listOf(true,false)) {
                    assertThrows(IllegalStateException::class.java) {f.controller.startInvitation(id,manual)}
                }
                f.idle()
                assertEquals(owner,f.journal.snapshot())
                assertTrue(protectedBody==f.journal.readProtected(owner))
                assertEquals(assignment,f.journal.readAssignment(owner))
                assertNull(f.controller.adminDiscoveryContext())
                assertTrue(keys==signingKeys())
                assertArrayEquals(publicKey,DeviceKey.open(owner.keyAlias).publicKey.encoded)
                assertEquals(paths,f.server.paths)
                assertTrue(f.server.sessions.size==1 && session==f.server.sessions[owner.thumbprint])
            }
        }
    }

    @Test fun signedAdminDiscoveryContextPreservesDeviceIdentityAndFencesTrustAndReauthentication() {
        val offline=KeyPairGenerator.getInstance("EC").apply {initialize(ECGenParameterSpec("secp256r1"))}.generateKeyPair()
        val anchor=TrustAnchor("synthetic-admin-context-root",Base64.getEncoder().encodeToString(offline.public.encoded),1)
        fixture(testTrustAnchor=anchor) {f->
            val store=BootstrapTrustStore(context,f.namespace+"-trust",anchor)
            val meta=AdminBootstrap("https://admin-id.example.invalid/realms/control",AdminBootstrap.CLIENT_ID,
                AdminBootstrap.AUDIENCE,"https://admin-api.example.invalid",AdminBootstrap.ASSURANCE_ACR)
            val device=f.server.bootstrap
            fun descriptor(revision:Long,admin:AdminBootstrap?,bootstrap:Bootstrap=device,rootEpoch:Long=1):ServiceDescriptor {
                val now=System.currentTimeMillis()/1000
                return ServiceDescriptor(1,"syn443-client-bootstrap",rootEpoch,revision,bootstrap.serviceId,bootstrap.issuer,
                    bootstrap.clientId,bootstrap.apiOrigin,bootstrap.roots.toMap(),now,now,now+3600,
                    controlPanelOrigin=bootstrap.controlPanelOrigin,adminBootstrap=admin)
            }
            fun accept(value:ServiceDescriptor,root:TrustAnchor=anchor,key:java.security.KeyPair=offline)=
                store.acceptDefaultDescriptor(signed(value,root,key,"syn443-bootstrap+jws"))
            fun bytes():Map<String,ByteArray> {
                val directory=File(context.noBackupFilesDir,"login/${f.namespace}")
                return directory.listFiles().orEmpty().filter {it.isFile}.associate {it.name to it.readBytes()}
            }
            fun unchanged(before:Map<String,ByteArray>) {
                val after=bytes();assertEquals(before.keys,after.keys)
                before.forEach {(name,value)->assertTrue("owned device journal bytes changed",value.contentEquals(after.getValue(name)))}
            }
            assertNull(f.controller.adminDiscoveryContext())
            assertEquals(device,accept(descriptor(1,meta)))
            assertNotNull(store.adminDiscovery(device))
            assertNull(f.controller.adminDiscoveryContext())
            f.controller.callback(f.begin());f.idle()
            assertEquals(LoginPhase.PROVISIONING,f.journal.snapshot().phase)
            assertNotNull(store.adminDiscovery(device))
            assertNull(f.controller.adminDiscoveryContext())
            assertEquals(device,accept(descriptor(2,null)))
            f.server.policyReady=true;f.server.technicalTelemetry=true
            f.controller.retry(f.journal.snapshot().generation);f.idle()
            assertEquals(LoginPhase.POLICY_CACHED,f.journal.snapshot().phase)
            assertNull(f.controller.adminDiscoveryContext())
            assertTrue(f.controller.chooseTechnicalTelemetry(f.journal.snapshot().generation,true));f.idle()
            val before=f.journal.snapshot();val original=bytes();val paths=f.server.paths.toList()
            val protectedBody=f.journal.readProtected(before)
            val authority=Identity.bootstrapAuthority(LoginPayload.decode(protectedBody,before).bootstrap)
            val publicKey=DeviceKey.open(before.keyAlias).publicKey.encoded
            val consent=context.getSharedPreferences(f.namespace+"-consent",Context.MODE_PRIVATE).all.toMap()
            assertTrue(f.controller.status().getBoolean("telemetryEnabled"))
            assertEquals(device,accept(descriptor(3,meta)))
            val first=checkNotNull(f.controller.adminDiscoveryContext())
            assertEquals(meta,first.discovery.metadata)
            assertEquals(32,Policy.decode64(first.binding).size);assertEquals(32,Policy.decode64(first.discovery.binding).size)
            assertEquals(device,accept(descriptor(4,meta.copy(apiOrigin="https://other-admin-api.example.invalid"))))
            val changed=checkNotNull(f.controller.adminDiscoveryContext())
            assertEquals(first.binding,changed.binding);assertNotEquals(first.discovery.binding,changed.discovery.binding)
            assertEquals(before,f.journal.snapshot());unchanged(original)
            assertTrue("owned device payload changed",protectedBody==f.journal.readProtected(before))
            assertEquals(authority,f.journal.snapshot().authority)
            assertArrayEquals(publicKey,DeviceKey.open(before.keyAlias).publicKey.encoded)
            assertTrue("device consent changed",consent==context.getSharedPreferences(f.namespace+"-consent",Context.MODE_PRIVATE).all)
            assertEquals(paths,f.server.paths)
            assertFalse(first.toString().contains(first.binding))
            val publicStatus=f.controller.status().toString()
            assertFalse(publicStatus.contains(first.binding));assertFalse(publicStatus.contains(first.discovery.binding))
            assertFalse(publicStatus.contains(meta.issuer))
            accept(descriptor(5,meta,device.copy(apiOrigin="https://foreign-device-api.example.invalid")))
            assertNull(f.controller.adminDiscoveryContext());unchanged(original)
            assertEquals(device,accept(descriptor(6,meta)))
            val restored=checkNotNull(f.controller.adminDiscoveryContext())
            assertEquals(first.binding,restored.binding)
            assertEquals(before,f.journal.snapshot());unchanged(original);assertEquals(paths,f.server.paths)
            f.restart()
            val restarted=checkNotNull(f.controller.adminDiscoveryContext())
            assertEquals(restored.binding,restarted.binding);assertEquals(restored.discovery.binding,restarted.discovery.binding)
            val sameOwner=f.journal.snapshot()
            f.server.policyStatus=409;f.server.policyProblem="reauthentication_required"
            f.controller.retry(sameOwner.generation);f.idle()
            assertEquals(LoginPhase.NEEDS_REAUTH,f.journal.snapshot().phase);assertNull(f.controller.adminDiscoveryContext())
            val callback=f.repeatLogin()
            assertNull(f.controller.adminDiscoveryContext())
            f.server.policyStatus=200;f.controller.callback(callback);f.idle()
            val reauthenticated=f.journal.snapshot();assertEquals(LoginPhase.POLICY_CACHED,reauthenticated.phase)
            assertEquals(sameOwner.generation,reauthenticated.generation)
            assertTrue(reauthenticated.reauthRevision>sameOwner.reauthRevision)
            assertEquals(sameOwner.keyAlias,reauthenticated.keyAlias);assertEquals(sameOwner.thumbprint,reauthenticated.thumbprint)
            assertEquals(sameOwner.deviceId,reauthenticated.deviceId);assertEquals(sameOwner.authority,reauthenticated.authority)
            assertArrayEquals(publicKey,DeviceKey.open(reauthenticated.keyAlias).publicKey.encoded)
            val current=checkNotNull(f.controller.adminDiscoveryContext())
            assertNotEquals(restarted.binding,current.binding);assertEquals(restarted.discovery.binding,current.discovery.binding)
            val reauthBytes=bytes();val reauthPaths=f.server.paths.toList()
            val nextKey=KeyPairGenerator.getInstance("EC").apply {initialize(ECGenParameterSpec("secp256r1"))}.generateKeyPair()
            val next=TrustAnchor("synthetic-next-admin-root",Base64.getEncoder().encodeToString(nextKey.public.encoded),2)
            val now=System.currentTimeMillis()/1000
            val transition=RootTransition(1,"syn443-root-transition",anchor.id,next.id,next.spki,2,now,now,now+3600)
            store.rotate(Canonical.json.encodeToString(RootRotation(
                signed(transition,anchor,offline,"syn443-root-transition+jws"),signed(transition,next,nextKey,"syn443-root-transition+jws"))))
            assertNull(f.controller.adminDiscoveryContext())
            assertEquals(device,accept(descriptor(7,meta,rootEpoch=2),next,nextKey))
            val rotated=checkNotNull(f.controller.adminDiscoveryContext())
            assertEquals(current.binding,rotated.binding);assertNotEquals(current.discovery.binding,rotated.discovery.binding)
            assertEquals(device,accept(descriptor(8,null,rootEpoch=2),next,nextKey))
            assertNull(f.controller.adminDiscoveryContext())
            assertEquals(reauthenticated,f.journal.snapshot());unchanged(reauthBytes)
            assertEquals(reauthPaths,f.server.paths)
        }
    }
    @Test fun adminDiscoveryContextRejectsMainAndBinderNamedThreadsWithoutChangingDeviceState()=fixture {f->
        val before=f.journal.snapshot();val paths=f.server.paths.toList()
        assertNull(f.controller.adminDiscoveryContext()) // Actual instrumentation worker, not the main looper.
        assertNull(f.controller.adminBootstrapContext())
        androidx.test.platform.app.InstrumentationRegistry.getInstrumentation().runOnMainSync {
            assertThrows(IllegalStateException::class.java){f.controller.adminDiscoveryContext()}
            assertThrows(IllegalStateException::class.java){f.controller.adminBootstrapContext()}
            assertThrows(IllegalStateException::class.java){f.controller.applyAdminDescriptor("unowned","not-a-manifest")}
        }
        val binder=java.util.concurrent.Executors.newSingleThreadExecutor {r->Thread(r,"Binder:synthetic-admin-context")}
        try {
            assertTrue(binder.submit<Boolean> {
                try {f.controller.adminDiscoveryContext();false}catch(_:IllegalStateException){true}
            }.get(5,TimeUnit.SECONDS))
            assertTrue(binder.submit<Boolean> {
                try {f.controller.adminBootstrapContext();false}catch(_:IllegalStateException){true}
            }.get(5,TimeUnit.SECONDS))
            assertTrue(binder.submit<Boolean> {
                try {f.controller.applyAdminDescriptor("unowned","not-a-manifest");false}catch(_:IllegalStateException){true}
            }.get(5,TimeUnit.SECONDS))
        } finally {binder.shutdownNow();check(binder.awaitTermination(5,TimeUnit.SECONDS))}
        assertEquals(before,f.journal.snapshot());assertEquals(paths,f.server.paths)
    }
    @Test fun adminDescriptorRefreshUsesOrdinaryContextWithoutMetadataAndRejectsCapturedReauthenticationBinding() {
        val offline=KeyPairGenerator.getInstance("EC").apply {initialize(ECGenParameterSpec("secp256r1"))}.generateKeyPair()
        val anchor=TrustAnchor("synthetic-admin-refresh-root",Base64.getEncoder().encodeToString(offline.public.encoded),1)
        fun signed(value:ServiceDescriptor):String {
            val header="""{"alg":"ES256","kid":"${anchor.id}","typ":"syn443-bootstrap+jws"}"""
            val input=Identity.encode(header.toByteArray(Charsets.US_ASCII))+"."+
                Identity.encode(Canonical.encode(Canonical.parse(Canonical.json.encodeToString(value))).toByteArray(Charsets.UTF_8))
            val signature=Signature.getInstance("SHA256withECDSA").run {initSign(offline.private);update(input.toByteArray(Charsets.US_ASCII));sign()}
            return input+"."+Identity.encode(Identity.derToRaw(signature))
        }
        fixture(testTrustAnchor=anchor) {f->
            assertNull(f.controller.adminBootstrapContext())
            f.server.policyReady=true;f.controller.callback(f.begin());f.idle()
            assertEquals(LoginPhase.POLICY_CACHED,f.journal.snapshot().phase)
            val ordinary=checkNotNull(f.controller.adminBootstrapContext())
            assertEquals(f.server.bootstrap,ordinary.bootstrap);assertNull(f.controller.adminDiscoveryContext())
            val before=f.journal.snapshot();val publicKey=DeviceKey.open(before.keyAlias).publicKey.encoded
            val protectedBody=f.journal.readProtected(before);val authority=Identity.bootstrapAuthority(ordinary.bootstrap)
            val consent=context.getSharedPreferences(f.namespace+"-consent",Context.MODE_PRIVATE).all.toMap()
            fun deviceBytes()=File(context.noBackupFilesDir,"login/${f.namespace}").listFiles().orEmpty()
                .filter {it.isFile}.associate {it.name to it.readBytes()}
            fun unchangedDevice(bytes:Map<String,ByteArray>) {
                val current=deviceBytes();assertEquals(bytes.keys,current.keys)
                bytes.forEach {(name,value)->assertArrayEquals(name,value,current.getValue(name))}
            }
            val original=deviceBytes();val paths=f.server.paths.toList()
            val now=System.currentTimeMillis()/1000
            val bootstrap=ordinary.bootstrap
            val legacy=ServiceDescriptor(1,"syn443-client-bootstrap",1,1,bootstrap.serviceId,bootstrap.issuer,
                bootstrap.clientId,bootstrap.apiOrigin,bootstrap.roots.toMap(),now,now,now+3600,
                controlPanelOrigin=bootstrap.controlPanelOrigin)
            val store=BootstrapTrustStore(context,f.namespace+"-trust",anchor)
            assertTrue(store.refreshAdminDescriptor(signed(legacy),bootstrap))
            val root=store.adaptiveAuthorityFingerprint()
            assertNull(f.controller.adminDiscoveryContext())
            assertEquals(ordinary.binding,checkNotNull(f.controller.adminBootstrapContext()).binding)
            val meta=AdminBootstrap("https://admin-id.example.invalid/realms/control",AdminBootstrap.CLIENT_ID,
                AdminBootstrap.AUDIENCE,"https://admin-api.example.invalid",AdminBootstrap.ASSURANCE_ACR)
            val raw=signed(legacy.copy(revision=2,adminBootstrap=meta))
            val applied=checkNotNull(f.controller.applyAdminDescriptor(ordinary.binding,raw))
            assertEquals(ordinary.binding,applied.binding);assertEquals(meta,applied.discovery.metadata)
            val trustFile=File(context.noBackupFilesDir,f.namespace+"-trust.bin")
            val committed=trustFile.readBytes()
            assertEquals(applied.discovery.binding,checkNotNull(f.controller.applyAdminDescriptor(ordinary.binding,raw)).discovery.binding)
            assertArrayEquals(committed,trustFile.readBytes())
            assertEquals(before,f.journal.snapshot());unchangedDevice(original)
            assertEquals(protectedBody,f.journal.readProtected(before));assertEquals(authority,f.journal.snapshot().authority)
            assertArrayEquals(publicKey,DeviceKey.open(before.keyAlias).publicKey.encoded)
            assertEquals(consent,context.getSharedPreferences(f.namespace+"-consent",Context.MODE_PRIVATE).all)
            assertEquals(paths,f.server.paths);assertEquals(root,store.adaptiveAuthorityFingerprint())
            fun trustBytes()=context.noBackupFilesDir.listFiles().orEmpty().filter {it.isFile &&
                (it.name.startsWith(f.namespace+"-trust.") || it.name.startsWith(f.namespace+"-trust-admin-"))}
                .associate {it.name to it.readBytes()}
            fun unchangedTrust(expected:Map<String,ByteArray>) {
                val current=trustBytes();assertEquals(expected.keys,current.keys)
                expected.forEach {(name,value)->assertArrayEquals(name,value,current.getValue(name))}
            }
            val trusted=trustBytes()
            assertNull(f.controller.applyAdminDescriptor(Identity.random(),signed(legacy.copy(revision=3,adminBootstrap=meta))))
            unchangedTrust(trusted)
            assertNull(f.controller.applyAdminDescriptor(ordinary.binding,signed(legacy.copy(revision=3))))
            assertNull(f.controller.adminDiscoveryContext())
            assertEquals(ordinary.binding,checkNotNull(f.controller.adminBootstrapContext()).binding)
            assertNotNull(f.controller.applyAdminDescriptor(ordinary.binding,signed(legacy.copy(revision=4,adminBootstrap=meta))))
            val sameOwner=f.journal.snapshot()
            f.server.policyStatus=409;f.server.policyProblem="reauthentication_required"
            f.controller.retry(sameOwner.generation);f.idle()
            assertEquals(LoginPhase.NEEDS_REAUTH,f.journal.snapshot().phase)
            val beforeReauth=trustBytes()
            assertNull(f.controller.adminBootstrapContext())
            assertNull(f.controller.applyAdminDescriptor(ordinary.binding,signed(legacy.copy(revision=5,adminBootstrap=meta))))
            unchangedTrust(beforeReauth)
            val callback=f.repeatLogin();assertNull(f.controller.adminBootstrapContext())
            f.server.policyStatus=200;f.controller.callback(callback);f.idle()
            val reauthenticated=f.journal.snapshot();val current=checkNotNull(f.controller.adminBootstrapContext())
            assertEquals(sameOwner.generation,reauthenticated.generation);assertTrue(reauthenticated.reauthRevision>sameOwner.reauthRevision)
            assertEquals(before.keyAlias,reauthenticated.keyAlias);assertEquals(before.thumbprint,reauthenticated.thumbprint)
            assertEquals(before.deviceId,reauthenticated.deviceId);assertEquals(authority,reauthenticated.authority)
            assertNotEquals(ordinary.binding,current.binding);assertEquals(bootstrap,current.bootstrap)
            val trustAfterReauth=trustBytes();val deviceAfterReauth=deviceBytes();val currentPaths=f.server.paths.toList()
            val next=signed(legacy.copy(revision=5,adminBootstrap=meta))
            assertNull(f.controller.applyAdminDescriptor(ordinary.binding,next));unchangedTrust(trustAfterReauth)
            assertNotNull(f.controller.applyAdminDescriptor(current.binding,next))
            assertEquals(reauthenticated,f.journal.snapshot());unchangedDevice(deviceAfterReauth)
            assertArrayEquals(publicKey,DeviceKey.open(reauthenticated.keyAlias).publicKey.encoded)
            assertEquals(root,store.adaptiveAuthorityFingerprint());assertEquals(currentPaths,f.server.paths)
            assertFalse(current.toString().contains(current.binding))
        }
    }
    @Test fun cancelledPrequeueTelemetryCannotBorrowTheNextNetwork() = cancelledPrequeueReport(runtime = false)

    @Test fun cancelledPrequeueRuntimeObservationCannotBorrowTheNextNetwork() = cancelledPrequeueReport(runtime = true)

    @Test fun recoveryDefersTechnicalTelemetryWithoutAttemptOrAck() =
        cancelledPrequeueReport(runtime = false, recovery = true)

    @Test fun recoveryDefersRuntimeObservationWithoutAttemptOrAck() =
        cancelledPrequeueReport(runtime = true, recovery = true)

    @Test fun periodicProbeDeferralLeavesBothReportDeadlinesDue() {
        val caller = Thread.currentThread()
        val advance = AtomicLong()
        val loadBatch = AtomicBoolean()
        val workerChecks = AtomicInteger()
        // Let the worker read the real queue, then stop it before opening a socket.
        fixture(reportVpnOn = { Thread.currentThread() === caller || loadBatch.get() && workerChecks.incrementAndGet() == 1 },
            monotonicMillis = { SystemClock.elapsedRealtime() + advance.get() }) { f ->
            f.server.policyReady = true
            f.server.technicalTelemetry = true
            f.controller.callback(f.begin())
            f.idle()
            assertTrue(f.controller.chooseTechnicalTelemetry(f.journal.snapshot().generation, true))
            val paths = f.server.paths.size
            f.server.clockAdvanceMs = advance.addAndGet(12_000)
            val admission = f.controller.admission
            admission.beforePeriodicProbe(10_000) {
                assertFalse(f.controller.syncTechnicalTelemetry())
                assertFalse(f.controller.syncRuntimeObservation())
                assertTrue(f.controller.refreshAssignment(true, initialTelemetryReady = false))
            }
            f.idle()
            assertTrue(f.server.paths.drop(paths).contains("/v1/device/policy"))
            val requests = f.server.paths.toList()
            val capture = TelemetryCapture(context, f.namespace + "-consent")
            val consent = checkNotNull(capture.activeConsent())
            val key = Identity.hash(("syn443/telemetry-queue/" + consent.scope + "/" + consent.session)
                .toByteArray(Charsets.US_ASCII))
            val disk = TechnicalTelemetryDisk(context, f.namespace + "-telemetry")
            val now = System.currentTimeMillis() + advance.get()
            val batchKey = TechnicalTelemetry.Key(consent.session, 52, 1, 1)
            val queued = TechnicalTelemetry.Snapshot(1, key, List(TechnicalTelemetry.MAX_BATCH) {
                TechnicalTelemetry.Queued(batchKey,
                    TechnicalTelemetry.Event(Identity.random(), now, 1, 1, "probe", "dns_timeout", "wifi"))
            })
            disk.write(key, queued)
            val batch = checkNotNull(queued.peek(key))
            assertEquals(32, batch.events.size)
            repeat(2) { assertFalse(f.controller.syncTechnicalTelemetry(initialTelemetryReady = false)) }
            assertFalse(f.controller.status().getBoolean("busy"))
            assertEquals(consent, capture.activeConsent())
            assertEquals(queued, disk.read(key))

            admission.beginRecovery().close()
            // No advance to either channel's ordinary 60/300 s deadline.
            loadBatch.set(true)
            assertTrue(f.controller.syncTechnicalTelemetry(initialTelemetryReady = true))
            f.idle()
            loadBatch.set(false)
            assertEquals(2, workerChecks.get())
            assertEquals(batch, disk.read(key).peek(key))
            assertEquals(consent, capture.activeConsent())
            assertFalse(f.controller.syncTechnicalTelemetry())
            assertTrue(f.controller.syncRuntimeObservation())
            f.idle()

            // A persisted retry still gets its pressure check but cannot resend the
            // same head after only one minute.
            assertTrue(capture.attempted(consent, now, batch, urgent = true))
            val attempted = checkNotNull(capture.activeConsent())
            f.server.clockAdvanceMs = advance.addAndGet(TelemetryCapture.URGENT_MS)
            assertTrue(f.controller.syncTechnicalTelemetry(initialTelemetryReady = false))
            f.idle()
            assertFalse(capture.attempted(attempted, now + TelemetryCapture.URGENT_MS, batch, urgent = true))
            assertEquals(attempted, capture.activeConsent())
            assertEquals(requests, f.server.paths.toList())
        }
    }

    @Test fun recoveryStillAllowsTrustedPolicyRefresh() {
        val advance = AtomicLong()
        fixture(reportVpnOn = { true }, monotonicMillis = { SystemClock.elapsedRealtime() + advance.get() }) { f ->
            f.server.policyReady = true
            f.server.technicalTelemetry = true
            f.controller.callback(f.begin())
            f.idle()
            val login = f.journal.snapshot()
            assertTrue(f.controller.chooseTechnicalTelemetry(login.generation, true))
            val paths = f.server.paths.size
            f.server.clockAdvanceMs = advance.addAndGet(12_000)
            val recovery = f.controller.admission.beginRecovery()
            try {
                assertFalse(f.controller.syncTechnicalTelemetry())
                assertFalse(f.controller.syncRuntimeObservation())
                assertTrue(f.controller.refreshAssignment(true))
                f.idle()
                assertTrue(f.server.paths.drop(paths).contains("/v1/device/policy"))
                assertEquals(LoginPhase.POLICY_CACHED, f.journal.snapshot().phase)
                assertEquals(login.deviceId, f.journal.snapshot().deviceId)
                assertNull(f.controller.admission.reportTicket())
            } finally {
                recovery.close()
            }
            assertNotNull(f.controller.admission.reportTicket())
        }
    }

    private fun cancelledPrequeueReport(runtime: Boolean, recovery: Boolean = false) {
        val prequeue = AtomicReference<(() -> Unit)?>(null)
        val afterAdmission = AtomicBoolean()
        val workerChecks = AtomicInteger()
        val advance = AtomicLong()
        fixture(beforeQueue = { prequeue.getAndSet(null)?.invoke() },
            monotonicMillis = { SystemClock.elapsedRealtime() + advance.get() },
            reportVpnOn = {
                // The fixture has no live VPN. A valid ticket must re-read intent
                // on the worker and stop here. A cancelled ticket must not even
                // consult the next network's state.
                if (afterAdmission.get()) { workerChecks.incrementAndGet(); false } else true
            }) { f ->
            f.server.policyReady = true
            f.server.technicalTelemetry = true
            f.controller.callback(f.begin())
            f.idle()
            val login = f.journal.snapshot()
            assertTrue(f.controller.chooseTechnicalTelemetry(login.generation, true))
            val capture = TelemetryCapture(context, f.namespace + "-consent")
            val consent = checkNotNull(capture.activeConsent())
            val requests = f.server.paths.toList()
            val unchanged: () -> Unit
            if (runtime) {
                val session = checkNotNull(LoginPayload.decode(f.journal.readProtected(login), login).session)
                val key = Identity.hash(("syn443/runtime/" + login.authority + "/" + session.session.deviceId + "/" +
                    session.keyThumbprint).toByteArray(Charsets.US_ASCII))
                val disk = RuntimeObservationDisk(context, f.namespace + "-runtime")
                val queued = RuntimeObservation.empty(key).offer(key,
                    RuntimeObservation.Report(1, 1, 75, "online", 4, true, true, "wifi", 1_800_000_000_000))
                disk.write(key, queued)
                unchanged = { assertEquals(queued, disk.read(key)) }
            } else {
                val key = Identity.hash(("syn443/telemetry-queue/" + consent.scope + "/" + consent.session)
                    .toByteArray(Charsets.US_ASCII))
                val disk = TechnicalTelemetryDisk(context, f.namespace + "-telemetry")
                val entry = TechnicalTelemetry.Queued(TechnicalTelemetry.Key(consent.session, 52, 1, 1),
                    TechnicalTelemetry.Event(Identity.random(), 1_800_000_000_000, 1, 1, "probe", "dns_timeout", "wifi"))
                val queued = TechnicalTelemetry.Snapshot(1, key, listOf(entry))
                disk.write(key, queued)
                unchanged = { assertEquals(queued, disk.read(key)) }
            }
            fun submit() = if (runtime) f.controller.syncRuntimeObservation() else f.controller.syncTechnicalTelemetry()
            if (recovery) {
                val active = f.controller.admission.beginRecovery()
                try {
                    assertFalse(submit())
                    assertFalse(f.controller.status().getBoolean("busy"))
                    assertEquals(consent, capture.activeConsent())
                    unchanged()
                } finally {
                    active.close()
                }
            }
            fun exercise(cancel: Boolean) {
                prequeue.set {
                    assertTrue(f.controller.status().getBoolean("busy"))
                    if (cancel && recovery) {
                        // Even a complete recovery before enqueue must fence the old ticket.
                        f.controller.admission.beginRecovery().close()
                    } else if (cancel) {
                        f.controller.cancelOptionalNetworkWork()
                        f.controller.cancelOptionalNetworkWork() // consecutive network changes
                    }
                    afterAdmission.set(true)
                }
                assertTrue(submit())
                f.idle()
                assertTrue(afterAdmission.getAndSet(false))
                assertNull(prequeue.get())
                assertEquals(if (cancel) 0 else 1, workerChecks.get())
                assertFalse(submit()) // preserve the original supervisor cadence
                assertEquals(login, f.journal.snapshot())
                assertEquals(consent, capture.activeConsent())
                assertEquals(requests, f.server.paths.toList())
                unchanged()
            }
            exercise(cancel = true)
            advance.addAndGet(TelemetryCapture.ROUTINE_MS)
            exercise(cancel = false)
        }
    }

    @Test fun runtimeUploadNeedsExplicitConsentAndCannotBorrowAnArtificialVpnOnHint() {
        fixture(reportVpnOn={true}) {f->
            f.server.policyReady=true;f.server.technicalTelemetry=true;f.server.runtimeSelection=true
            f.controller.callback(f.begin());f.idle()
            val before=f.journal.snapshot()
            assertFalse(f.controller.syncRuntimeObservation())
            val id = before.generation
            fun account() = f.controller.accountStatus()
            fun choice(enabled: Boolean, ticket: String = account().getString("telemetryRouteTicket")) =
                f.controller.chooseRuntimeSelection(id, enabled, ticket)
            assertFalse(account().getBoolean("telemetryRouteAvailable"))
            assertFalse(account().has("telemetryRouteTicket"))
            assertFalse(f.controller.chooseRuntimeSelection(id, true, "t".repeat(43)))
            assertTrue(f.controller.chooseTechnicalTelemetry(id, true))
            assertTrue(account().getBoolean("telemetryRouteAvailable"))
            assertFalse(account().getBoolean("telemetryRouteEnabled"))
            assertFalse(f.controller.status().has("telemetryRouteTicket"))
            val ticket = account().getString("telemetryRouteTicket")
            assertEquals(43, ticket.length)
            assertFalse(f.controller.chooseRuntimeSelection(id + 1, true, ticket))
            assertFalse(choice(true, ticket.drop(1)))
            assertTrue(choice(true, ticket))
            assertTrue(account().getBoolean("telemetryRouteEnabled"))
            assertFalse(choice(false, ticket))
            assertTrue(choice(false)); f.idle()
            assertFalse(account().getBoolean("telemetryRouteEnabled"))
            assertTrue(account().getBoolean("telemetryEnabled"))
            assertTrue(choice(true))
            assertTrue(f.controller.chooseTechnicalTelemetry(id, false)); f.idle()
            assertTrue(f.controller.chooseTechnicalTelemetry(id, true))
            assertFalse(choice(true, ticket))
            assertFalse(account().getBoolean("telemetryRouteEnabled"))
            assertTrue(choice(true))
            assertTrue(f.controller.syncRuntimeObservation());f.idle()
            // The real controller checkpoint is Off. A test hint alone cannot
            // acquire its VPN generation or issue a report through another owner.
            assertFalse(f.server.paths.any {it.endsWith("/device/runtime")})
            assertEquals(before,f.journal.snapshot())
            assertTrue(f.controller.chooseTechnicalTelemetry(before.generation,false));f.idle()
            assertFalse(f.controller.syncRuntimeObservation())
            assertFalse(account().getBoolean("telemetryRouteEnabled"))
            assertFalse(account().has("telemetryRouteTicket"))
        }
        fixture { f ->
            f.server.policyReady = true; f.server.technicalTelemetry = true
            f.controller.callback(f.begin()); f.idle()
            val generation = f.journal.snapshot().generation
            assertTrue(f.controller.chooseTechnicalTelemetry(generation, true))
            val account = f.controller.accountStatus()
            assertFalse(account.getBoolean("telemetryRouteAvailable"))
            assertFalse(f.controller.chooseRuntimeSelection(generation, true, account.getString("telemetryRouteTicket")))
            assertFalse(f.controller.status().getBoolean("telemetryRouteEnabled"))
        }
    }
    @Test fun activationDeliveryUsesDurableDecisionAndCannotChangeLoginOnFailure() {
        val on=java.util.concurrent.atomic.AtomicBoolean()
        fixture(reportVpnOn=on::get) { f ->
            f.server.policyReady=true;f.controller.callback(f.begin());f.idle()
            fun finish(baseline:Boolean,actual:Boolean):AssignmentState {
                val ticket=f.controller.assignmentTicket()
                assertTrue(f.controller.beginAssignment(ticket,listOf(baseline)));f.idle()
                assertTrue(f.controller.finishAssignment(ticket,listOf(actual),true));f.idle()
                return checkNotNull(f.journal.readAssignment(f.journal.snapshot()))
            }
            val first=finish(false,true);val original=f.journal.snapshot()
            assertFalse(f.controller.refreshAssignment(false))
            assertTrue(f.server.activationReports.isEmpty())
            on.set(true);f.server.activationStatus=403
            val reason=f.controller.status().getString("reason")
            assertTrue(f.controller.refreshAssignment(false));f.idle()
            assertEquals(listOf(first.activationReport),f.server.activationReports.toList())
            assertEquals(original,f.journal.snapshot())
            assertEquals(reason,f.controller.status().getString("reason"))
            assertFalse(f.controller.refreshAssignment(false))
            f.server.policyRevision=2;f.server.engineTag="replacement"
            f.controller.retry(original.generation);f.idle()
            val rollback=finish(true,false)
            assertEquals("rolled_back",rollback.journal.phase)
            f.server.activationStatus=204
            assertTrue(f.controller.refreshAssignment(false));f.idle()
            assertEquals(listOf(first.activationReport,rollback.activationReport),f.server.activationReports.toList())
            assertEquals(1L,checkNotNull(rollback.activationReport).activePolicyRevision)
            assertFalse(f.controller.refreshAssignment(false))
            assertEquals(rollback,f.journal.readAssignment(f.journal.snapshot()))
        }
    }
    private fun reportRenewal(f:Fixture):Pair<AssignedPolicyRuntime.Ticket,AssignmentState> {
        f.server.policyReady=true;f.controller.callback(f.begin());f.idle()
        val first=f.controller.assignmentTicket()
        assertTrue(f.controller.beginAssignment(first,listOf(false)));f.idle()
        assertTrue(f.controller.finishAssignment(first,listOf(true),true));f.idle()
        val observed=f.controller.assignmentTicket()
        f.server.policyRevision=2;f.controller.retry(f.journal.snapshot().generation);f.idle()
        val renewed=checkNotNull(f.journal.readAssignment(f.journal.snapshot()))
        assertNull(renewed.activationReport)
        return observed to renewed
    }
    @Test fun renewedActivationReportRequiresNewReceiptAndReusesBoundedDelivery()=fixture(reportVpnOn={true}) {f->
        val (old,renewed)=reportRenewal(f)
        val login=f.journal.snapshot();val config=f.controller.assignedRuntime.config(login);val hash=Policy.hash(config)
        val policies=RuntimePolicies(context) {f.controller}
        val captured=checkNotNull(policies.pendingActivationReport(hash))
        assertNotEquals(old.receipt,captured.receipt);assertEquals(old.activation,captured.activation)
        assertFalse(policies.confirmActive(old,hash) {true})
        assertEquals(renewed,f.journal.readAssignment(login));assertTrue(f.server.activationReports.isEmpty())
        assertTrue(policies.confirmActive(captured,hash) {true});f.idle()
        val recorded=checkNotNull(f.journal.readAssignment(login));val report=checkNotNull(recorded.activationReport)
        assertEquals(renewed,recorded.copy(activationReport=null));assertEquals(login,f.journal.snapshot())
        assertEquals(DeviceActivationReport(1,2,login.policyHash,old.activation,"committed",2),report)
        assertEquals(config,f.controller.assignedRuntime.config(login));assertTrue(f.controller.allowsConnect())
        assertTrue(f.server.activationReports.isEmpty()) // Confirmation itself does no transport.
        assertNull(policies.pendingActivationReport(hash));assertFalse(policies.confirmActive(captured,hash) {true})
        assertTrue(f.controller.refreshAssignment(false));f.idle()
        assertEquals(listOf(report),f.server.activationReports.toList())
        assertFalse(f.controller.refreshAssignment(false));assertEquals(recorded,f.journal.readAssignment(login))
    }
    @Test fun renewedActivationReportRejectsOwnerLossBeforeWorkerAndDurableCommitQuietly()=fixture(reportVpnOn={true}) {f->
        val (_,renewed)=reportRenewal(f);val login=f.journal.snapshot()
        val hash=Policy.hash(f.controller.assignedRuntime.config(login));val policies=RuntimePolicies(context) {f.controller}
        val ticket=checkNotNull(policies.pendingActivationReport(hash));val reason=f.controller.status().getString("reason")
        // The native owner/Stop/network predicate is checked both before preparation and at CAS.
        for(loseAt in 1..2) {
            val checks=java.util.concurrent.atomic.AtomicInteger()
            assertTrue(policies.confirmActive(ticket,hash) {checks.incrementAndGet()<loseAt});f.idle()
            assertEquals(loseAt,checks.get());assertEquals(renewed,f.journal.readAssignment(login))
            assertEquals(login,f.journal.snapshot());assertEquals(reason,f.controller.status().getString("reason"))
            assertTrue(f.controller.allowsConnect());assertTrue(f.server.activationReports.isEmpty())
        }
        assertEquals(ticket,policies.pendingActivationReport(hash))
    }
    @Test fun renewedActivationReportRechecksSignedTimeAfterFinalOwnerFence() {
        val advance=AtomicLong()
        fixture(reportVpnOn={true},monotonicMillis={SystemClock.elapsedRealtime()+advance.get()}) {f->
            val (_,renewed)=reportRenewal(f);val login=f.journal.snapshot()
            val hash=Policy.hash(f.controller.assignedRuntime.config(login));val policies=RuntimePolicies(context) {f.controller}
            val ticket=checkNotNull(policies.pendingActivationReport(hash));val checks=java.util.concurrent.atomic.AtomicInteger()
            val reason=f.controller.status().getString("reason")
            assertTrue(policies.confirmActive(ticket,hash) {
                if(checks.incrementAndGet()==2)advance.set(86_400_000L)
                true
            });f.idle()
            assertEquals(2,checks.get());assertEquals(renewed,f.journal.readAssignment(login))
            assertEquals(login,f.journal.snapshot());assertEquals(reason,f.controller.status().getString("reason"))
            assertNull(policies.pendingActivationReport(hash));assertTrue(f.server.activationReports.isEmpty())
            assertFalse(policies.confirmActive(ticket,hash) {true})
        }
    }
    @Test fun renewedActivationReportFenceUsesPreparedBootWithoutBinderReads() {
        AssignedPolicyContinuityFixture(ManagedAdaptiveRoutesFairnessTest().config()).use {f->
            f.renew(301_000)
            val reads=java.util.concurrent.atomic.AtomicInteger()
            val runtime=AssignedPolicyRuntime({reads.incrementAndGet();f.boot},{f.elapsed})
            val worker=java.util.concurrent.Executors.newSingleThreadExecutor()
            try {
                val prepared=worker.submit<AssignedPolicyRuntime.Prepared> {runtime.prepare(f.login,f.payload,f.state)}.get(30,TimeUnit.SECONDS)
                runtime.publish(prepared)
                val before=reads.get();assertTrue(before>0)
                val hash=Policy.hash(f.raw);val ticket=runtime.ticket(f.login)
                assertEquals(ticket,runtime.pendingActivationReport(f.login,hash))
                assertNull(runtime.pendingActivationReport(f.login,Policy.hash("foreign")))
                assertNull(runtime.pendingActivationReport(f.login.copy(policyHash=Identity.random()),hash))
                f.elapsed=checkNotNull(prepared.permit).deadlineElapsed
                assertNull(runtime.pendingActivationReport(f.login,hash))
                f.elapsed=300_999
                assertNull(runtime.pendingActivationReport(f.login,hash))
                assertEquals(before,reads.get())
                runtime.clear();assertNull(runtime.pendingActivationReport(f.login,hash))
            } finally {worker.shutdownNow()}
        }
    }
    @Test fun legacyCapabilityApprovalSurvivesRestartWithoutChangingAssignedPolicyOrDeviceIdentity()=fixture {f->
        f.server.policyReady=true;f.controller.callback(f.begin());f.idle();val first=f.journal.snapshot()
        val assignment=checkNotNull(f.journal.readAssignment(first));f.legacyCache()
        f.server.holdCapabilities=true;f.controller.recover();f.idle()
        val pending=f.journal.snapshot();assertEquals("PENDING",f.controller.status().getString("reason"))
        assertEquals(first.policyHash,pending.policyHash);assertEquals(assignment,f.journal.readAssignment(pending))
        assertEquals(1,f.server.capabilityBodies.size);assertFalse(f.controller.pollProvisioning(pending.generation+1))
        f.server.holdCapabilities=false;f.restart();val after=f.journal.snapshot()
        assertEquals(LoginPhase.POLICY_CACHED,after.phase);assertEquals(first.policyHash,after.policyHash)
        assertEquals(first.deviceId,after.deviceId);assertEquals(first.keyAlias,after.keyAlias);assertEquals(first.generation,after.generation)
        assertEquals(f.server.capabilityBodies[0],f.server.capabilityBodies[1]);assertEquals(1,f.server.enrollBodies.size)
        val p=LoginPayload.decode(f.journal.readProtected(after),after)
        assertEquals(IdentityOperation.legacyEnrollmentCapabilities.sorted(),p.advertisedCapabilities)
        assertTrue(f.journal.hasAdaptiveXMux(after))
        val posts=f.server.capabilityBodies.size;f.restart();assertEquals(posts,f.server.capabilityBodies.size)
    }
    @Test fun oldServerColdLoginKeepsTheSameSignedClassicAssignmentWithoutAnOversizeProposal()=fixture {f->
        f.server.capabilitySchemaHints=emptyList()
        f.server.maximumCapabilityCount=16
        f.server.policyReady=true
        f.controller.callback(f.begin());f.idle()
        val ticket=f.controller.assignmentTicket()
        assertTrue(f.controller.beginAssignment(ticket,listOf(false)));f.idle()
        assertTrue(f.controller.finishAssignment(ticket,listOf(true),true));f.idle()
        val before=f.journal.snapshot()
        val paths=f.server.paths.size
        val active=checkNotNull(f.journal.readAssignment(before)).journal.active
        assertTrue(f.controller.assignedRuntime.status(before).getBoolean("runtimeAuthorized"))
        f.restart()
        val after=f.journal.snapshot()
        assertEquals(LoginPhase.POLICY_CACHED,after.phase)
        assertEquals(before.deviceId,after.deviceId)
        assertEquals(before.keyAlias,after.keyAlias)
        assertEquals(before.thumbprint,after.thumbprint)
        assertEquals(before.protectedHash,after.protectedHash)
        assertEquals(active,checkNotNull(f.journal.readAssignment(after)).journal.active)
        assertTrue(f.controller.assignedRuntime.status(after).getBoolean("runtimeAuthorized"))
        assertEquals(16,IdentityOperation("/v1/devices/enroll",f.server.enrollBodies.single()).enrollmentCapabilities().size)
        assertTrue(f.server.capabilityBodies.isEmpty())
        val cold=f.server.paths.drop(paths).filter {it in setOf("/v1/device/capabilities","/v1/device/policy")}
        assertEquals(listOf("/v1/device/capabilities","/v1/device/policy"),cold)

        f.server.capabilityApprovalPending=true
        f.restart()
        val denied=f.journal.snapshot()
        assertEquals(LoginPhase.NEEDS_REAUTH,denied.phase)
        assertEquals("ACCESS_DENIED",f.controller.status().getString("reason"))
        assertEquals(before.deviceId,denied.deviceId)
        assertFalse(f.controller.assignedRuntime.status(denied).getBoolean("runtimeAuthorized"))
        assertTrue(f.server.capabilityBodies.isEmpty())
    }
    @Test fun legacyPendingApprovalStillLetsEnrollmentAndPolicyAdjudicateTheSameKey()=fixture { f ->
        f.server.maximumCapabilityCount=16
        f.server.capabilitySchemaHints=emptyList()
        f.server.capabilityApprovalPending=true
        f.controller.callback(f.begin());f.idle()
        val initial=f.journal.snapshot()
        assertEquals(LoginPhase.PROVISIONING,initial.phase)
        assertEquals("PENDING",f.controller.status().getString("reason"))
        assertFalse(f.controller.allowsConnect())
        val key=DeviceKey.open(initial.keyAlias).publicKey.encoded

        fun requireAnotherLogin() {
            f.server.policyStatus=409
            f.server.policyProblem="reauthentication_required"
            f.controller.retry(initial.generation);f.idle()
            assertEquals(LoginPhase.NEEDS_REAUTH,f.journal.snapshot().phase)
        }
        requireAnotherLogin()
        val paths=f.server.paths.size
        f.server.policyStatus=200
        f.controller.callback(f.repeatLogin());f.idle()
        val pending=f.journal.snapshot()
        assertEquals(LoginPhase.PROVISIONING,pending.phase)
        assertEquals("PENDING",f.controller.status().getString("reason"))
        assertEquals(initial.deviceId,pending.deviceId)
        assertEquals(initial.keyAlias,pending.keyAlias)
        assertArrayEquals(key,DeviceKey.open(pending.keyAlias).publicKey.encoded)
        val relevant=listOf("/v1/devices/capabilities","/v1/devices/enroll","/v1/device/capabilities","/v1/device/policy")
        assertEquals(relevant,f.server.paths.drop(paths).filter(relevant::contains))
        assertTrue(f.server.enrollBodies.all {IdentityOperation("/v1/devices/enroll",it).enrollmentCapabilities().size==16})
        assertTrue(f.server.capabilityBodies.isEmpty())

        requireAnotherLogin()
        val deniedPaths=f.server.paths.size
        f.server.denyRegisteredEnrollment=true
        f.controller.callback(f.repeatLogin());f.idle()
        val denied=f.journal.snapshot()
        assertEquals(LoginPhase.NEEDS_REAUTH,denied.phase)
        assertEquals("ACCESS_DENIED",f.controller.status().getString("reason"))
        assertEquals(initial.deviceId,denied.deviceId)
        assertEquals(initial.keyAlias,denied.keyAlias)
        assertFalse(f.controller.allowsConnect())
        assertEquals(relevant.take(2),f.server.paths.drop(deniedPaths).filter(relevant::contains))
    }
    @Test fun cachedPolicyRefreshUsesTheSignedDeadlineOrFiveMinuteLimit() {
        assertFalse(assignmentRefreshDue(150_000,150_000,false))
        assertFalse(assignmentRefreshDue(239_999,1,false))
        assertTrue(assignmentRefreshDue(240_000,600_000,false))
        assertTrue(assignmentRefreshDue(300_000,600_000,false))
        assertTrue(assignmentRefreshDue(60_000,0,false))
        assertFalse(assignmentRefreshDue(29_999,-10_000,false))
        assertTrue(assignmentRefreshDue(30_000,null,false))
        assertFalse(assignmentRefreshDue(-1,null,true))
        assertFalse(assignmentRefreshDue(4_999,0,true))
        assertTrue(assignmentRefreshDue(5_000,600_000,true))
    }
    @Test fun normalPolicyRefreshAdmissionReservesNonceAndVisibleCadenceHeadroom() {
        val defaultAdmission=240_000L
        val existingVisibleCadence=15_000L
        val nonceExchangeBudget=2*20_000L
        assertFalse(assignmentRefreshDue(defaultAdmission-1,600_000,false))
        for(pollOvershoot in 0L..existingVisibleCadence step 1_000L) {
            val admittedAt=defaultAdmission+pollOvershoot
            assertTrue(assignmentRefreshDue(admittedAt,600_000-pollOvershoot,false))
            assertTrue(admittedAt+nonceExchangeBudget<300_000L)
        }
        assertEquals(5_000L,300_000L-(defaultAdmission+existingVisibleCadence+nonceExchangeBudget))
        assertFalse(assignmentRefreshDue(29_999,-1,false))
        assertTrue(assignmentRefreshDue(30_000,-1,false))
        assertFalse(assignmentRefreshDue(-1,600_000,false))
    }
    @Test fun refreshAdmissionCannotAuthorizeAnExpiredLeaseOrDeniedCurrentIntent() {
        AssignedPolicyContinuityFixture(ManagedAdaptiveRoutesFairnessTest().config(choices=1)).use {f->
            val binding=f.binding()
            assertTrue(assignmentRefreshDue(240_000,600_000,false))
            assertNotNull(f.read())
            assertNull(f.read(intent=f.login.copy(phase=LoginPhase.NEEDS_REAUTH)))
            assertNull(f.read(intent=f.login.copy(phase=LoginPhase.RETIRING)))
            assertNotNull(f.read())
            f.elapsed=binding.leaseDeadlineElapsed
            assertTrue(assignmentRefreshDue(240_000,0,false))
            assertNull(f.read())
        }
    }
    private fun Fixture.assertSubscriptionNotice(expected: Boolean) {
        val publicStatus = controller.status()
        val account = controller.accountStatus()
        assertFalse(publicStatus.toString().contains("subscriptionExpired"))
        assertEquals(publicStatus.getString("phase"), account.getString("phase"))
        assertEquals(expected, account.optBoolean("subscriptionExpired"))
        if (expected) {
            assertEquals("POLICY_CACHED", account.getString("phase"))
            assertFalse(account.getJSONObject("assignedPolicy").getBoolean("runtimeAuthorized"))
            assertFalse(controller.allowsConnect())
        }
    }

    private fun Fixture.commitSubscriptionPolicy(lifetimeMs: Long = 120_000L): Long {
        server.policyReady = true
        server.includeSubscriptionExpiry = true
        server.policyLifetimeMs = lifetimeMs
        controller.callback(begin()); idle()
        val staged = journal.snapshot()
        assertEquals(LoginPhase.POLICY_CACHED, staged.phase)
        val received = checkNotNull(journal.readAssignmentWithExpiry(staged))
        val deadline = checkNotNull(received.subscriptionUntilMs)
        assertEquals("prepared", received.state.journal.phase)
        assertSubscriptionNotice(false)
        val ticket = controller.assignmentTicket()
        assertTrue(controller.beginAssignment(ticket, listOf(false))); idle()
        assertTrue(controller.finishAssignment(ticket, listOf(true), true)); idle()
        val selected = checkNotNull(journal.readAssignmentWithExpiry(journal.snapshot()))
        val active = selected.state.journal
        assertEquals("committed", active.phase)
        assertTrue(active.active != null && active.active == active.desired && active.candidate == null)
        assertEquals(deadline, selected.subscriptionUntilMs)
        assertTrue(controller.allowsConnect())
        assertSubscriptionNotice(false)
        return deadline
    }

    // Find the first elapsed millisecond with a certain expiry, including clock drift.
    private fun subscriptionBoundary(time: TrustedTime, deadline: Long): Long {
        var before = time.elapsedMs
        var after = before + (deadline - time.lowerMs) + 60_000L
        check(time.window(time.boot, before).lowerMs < deadline && time.window(time.boot, after).lowerMs >= deadline)
        while (after - before > 1L) {
            val mid = before + (after - before) / 2
            if (time.window(time.boot, mid).lowerMs >= deadline) after = mid else before = mid
        }
        return after
    }

    @Test fun committedSubscriptionExpiryUsesTrustedLowerBoundAndPrivateStatus() {
        val at = AtomicLong(-1)
        fixture(monotonicMillis = { at.get().takeIf { it >= 0 } ?: SystemClock.elapsedRealtime() }) { f ->
            val deadline = f.commitSubscriptionPolicy()
            val owner = f.journal.snapshot()
            val time = checkNotNull(f.journal.readAssignment(owner)?.time)
            val boundary = subscriptionBoundary(time, deadline)
            val paths = f.server.paths.toList()
            at.set(boundary - 1)
            val uncertain = time.window(time.boot, at.get())
            assertEquals(deadline - 1, uncertain.lowerMs)
            assertTrue(uncertain.upperMs >= deadline)
            assertFalse(f.controller.status().getJSONObject("assignedPolicy").getBoolean("runtimeAuthorized"))
            f.assertSubscriptionNotice(false)
            at.set(boundary)
            assertEquals(deadline, time.window(time.boot, at.get()).lowerMs)
            f.assertSubscriptionNotice(true)
            assertFalse(f.controller.assignedRuntime.subscriptionExpired(owner.copy(generation = owner.generation + 1)))
            assertEquals(paths, f.server.paths)

            // Recreate the process on the same boot. No policy reply can renew or supply a receipt.
            f.server.dropPolicyResponse = true
            f.server.includeSubscriptionExpiry = false
            f.restart()
            assertEquals(listOf("/v1/device/policy"), f.server.paths.drop(paths.size))
            assertEquals("TRANSPORT", f.controller.status().getString("reason"))
            f.assertSubscriptionNotice(true)

            // Keep the genuine receipt but restore a trusted time anchor from a different boot.
            val current = f.journal.snapshot()
            val state = checkNotNull(f.journal.readAssignment(current))
            val anotherBoot = state.copy(time = time.copy(boot = time.boot + 1))
            f.journal.prepareAssignment(current, anotherBoot, current, carrySubscriptionExpiry = true).use { prepared ->
                f.journal.commitAssignment(current, prepared)
            }
            assertEquals(deadline, checkNotNull(f.journal.readAssignmentWithExpiry(current)).subscriptionUntilMs)
            val beforeRestart = f.server.paths.size
            f.restart()
            assertEquals(listOf("/v1/device/policy"), f.server.paths.drop(beforeRestart))
            assertEquals(LoginPhase.POLICY_CACHED, f.journal.snapshot().phase)
            assertEquals("TRANSPORT", f.controller.status().getString("reason"))
            assertFalse(f.controller.status().getJSONObject("assignedPolicy").getBoolean("runtimeAuthorized"))
            f.assertSubscriptionNotice(false)
        }
    }

    @Test fun samePolicyWithoutExpiryReceiptClearsSubscriptionNotice() {
        val at = AtomicLong(-1)
        fixture(monotonicMillis = { at.get().takeIf { it >= 0 } ?: SystemClock.elapsedRealtime() }) { f ->
            val deadline = f.commitSubscriptionPolicy()
            val owner = f.journal.snapshot()
            val before = checkNotNull(f.journal.readAssignment(owner))
            val requests = f.server.paths.size
            f.server.includeSubscriptionExpiry = false
            f.controller.retry(owner.generation); f.idle()
            assertEquals(listOf("/v1/device/policy"), f.server.paths.drop(requests))
            val current = f.journal.snapshot()
            assertEquals(LoginPhase.POLICY_CACHED, current.phase)
            val after = checkNotNull(f.journal.readAssignmentWithExpiry(current))
            assertTrue(after.state.journal == before.journal)
            assertNull(after.subscriptionUntilMs)
            assertTrue(f.controller.allowsConnect())
            at.set(subscriptionBoundary(checkNotNull(after.state.time), deadline))
            assertFalse(f.controller.status().getJSONObject("assignedPolicy").getBoolean("runtimeAuthorized"))
            f.assertSubscriptionNotice(false)
        }
    }

    @Test fun failedPolicyFetchPreservesCommittedBytesAndMakesNoAdditionalRequest()=fixture { f ->
        f.server.policyReady=true
        f.controller.callback(f.begin());f.idle()
        val ticket=f.controller.assignmentTicket()
        assertTrue(f.controller.beginAssignment(ticket,listOf(false)));f.idle()
        assertTrue(f.controller.finishAssignment(ticket,listOf(true),true));f.idle()
        val active=f.journal.snapshot()
        val assignment=checkNotNull(f.journal.readAssignment(active))
        val ciphertext=File(context.noBackupFilesDir,"login/${f.namespace}/assignment.bin")
        val stored=ciphertext.readBytes()
        assertTrue(f.controller.allowsConnect())
        assertEquals("committed",assignment.journal.phase)

        var before=f.server.paths.size
        f.server.dropPolicyResponse=true
        f.controller.retry(active.generation);f.idle()
        assertEquals(listOf("/v1/device/policy"),f.server.paths.drop(before))
        assertEquals(active,f.journal.snapshot())
        assertEquals(assignment,f.journal.readAssignment(active))
        assertArrayEquals(stored,ciphertext.readBytes())
        assertTrue(f.controller.allowsConnect())

        before=f.server.paths.size
        f.server.dropPolicyResponse=false
        f.server.policyStatus=403
        f.controller.retry(active.generation);f.idle()
        assertEquals(listOf("/v1/device/policy"),f.server.paths.drop(before))
        val denied=f.journal.snapshot()
        assertEquals(LoginPhase.NEEDS_REAUTH,denied.phase)
        assertEquals(active.policyHash,denied.policyHash)
        assertEquals(active.deviceId,denied.deviceId)
        assertArrayEquals(stored,ciphertext.readBytes())
        assertFalse(f.controller.allowsConnect())
    }
    @Test fun foregroundPollRenewsExpiredCommittedPolicyWithoutStartingVpnOrChangingIdentity()=fixture {f->
        f.server.policyLifetimeMs=15_000
        f.server.policyReady=true
        f.controller.callback(f.begin());f.idle()
        val login=f.journal.snapshot()
        val ticket=f.controller.assignmentTicket()
        assertTrue(f.controller.beginAssignment(ticket,listOf(false)));f.idle()
        assertTrue(f.controller.finishAssignment(ticket,listOf(true),true));f.idle()
        assertTrue(f.controller.allowsConnect())
        assertFalse(f.controller.pollProvisioning(login.generation))
        assertFalse(f.controller.refreshAssignment(false,login.generation+1))
        assertFalse(f.controller.refreshAssignment(false,login.generation))
        until {!f.controller.allowsConnect()}
        val expired=f.controller.status()
        assertEquals("",expired.getString("reason"))
        val assignment=expired.getJSONObject("assignedPolicy")
        assertTrue(needsForegroundRenewal(expired.getString("phase"),"",assignment))
        assertFalse(needsForegroundRenewal("NEEDS_REAUTH","",assignment))
        assertFalse(needsForegroundRenewal("POLICY_CACHED","ACCESS_DENIED",assignment))
        assertFalse(f.controller.pollProvisioning(login.generation+1))
        val reads=f.server.paths.count {it.endsWith("/device/policy")}
        f.server.policyLifetimeMs=3_600_000L
        f.server.policyRevision=2
        assertTrue(f.controller.pollProvisioning(login.generation));f.idle()
        assertEquals(reads+1,f.server.paths.count {it.endsWith("/device/policy")})
        assertFalse(f.controller.pollProvisioning(login.generation))
        val renewed=f.controller.status().getJSONObject("assignedPolicy")
        assertTrue(renewed.getBoolean("runtimeAuthorized"))
        assertFalse(needsForegroundRenewal("POLICY_CACHED","",renewed))
        val fresh=f.journal.snapshot()
        assertEquals(login.generation,fresh.generation)
        assertEquals(login.keyAlias,fresh.keyAlias)
        assertEquals(login.deviceId,fresh.deviceId)
        val status=context.contentResolver.call("content://io.syn443.control".toUri(),"status",null,null)!!
        val vpn=org.json.JSONObject(status.getString("json")!!)
        assertEquals("Off",vpn.getString("phase"));assertFalse(vpn.getBoolean("desiredOn"))
    }
    private fun expiredConnectFixture(shortAccess: Boolean = false, block: (Fixture, AtomicLong) -> Unit) {
        val advance = AtomicLong()
        fixture(monotonicMillis = { SystemClock.elapsedRealtime() + advance.get() }) { f ->
            assertNull(f.controller.requestPolicyConnect(7))
            f.server.policyLifetimeMs = 15_000
            f.server.policyReady = true
            f.server.shortAccess = shortAccess
            f.controller.callback(f.begin()); f.idle()
            val ticket = f.controller.assignmentTicket()
            assertTrue(f.controller.beginAssignment(ticket, listOf(false))); f.idle()
            assertTrue(f.controller.finishAssignment(ticket, listOf(true), true)); f.idle()
            assertTrue(f.controller.allowsConnect())
            assertNull(f.controller.requestPolicyConnect(7))
            advance.set(20_000)
            f.server.clockAdvanceMs = advance.get()
            assertFalse(f.controller.allowsConnect())
            assertTrue(f.controller.canRenewForConnect())
            assertFalse(f.controller.hasRenewedConnectPermit())
            block(f, advance)
        }
    }

    @Test fun explicitConnectWaitsForTheCurrentCommittedPermitAndCompletesOnce() = expiredConnectFixture { f, _ ->
        val vpnGeneration = 7L
        val before = f.journal.snapshot()
        val request = checkNotNull(f.controller.connectOrDefer(vpnGeneration, canDefer = { true }) { error("No permit") })
        assertFalse(request.ready)
        assertEquals(request.id, f.controller.requestPolicyConnect(vpnGeneration)?.id)
        assertFalse(f.controller.completePolicyConnect(vpnGeneration, request.id) { error("No permit") })
        val reads = f.server.paths.count { it == "/v1/device/policy" }
        f.server.policyLifetimeMs = 3_600_000
        f.server.policyRevision = 2
        assertTrue(f.controller.pollProvisioning(before.generation)); f.idle()
        assertEquals(reads + 1, f.server.paths.count { it == "/v1/device/policy" })
        assertEquals(before.deviceId, f.journal.snapshot().deviceId)
        assertEquals(before.keyAlias, f.journal.snapshot().keyAlias)
        assertTrue(f.controller.hasRenewedConnectPermit())
        assertTrue(checkNotNull(f.controller.pendingPolicyConnect(vpnGeneration)).ready)
        var commands = 0
        assertTrue(f.controller.completePolicyConnect(vpnGeneration, request.id) { commands++ })
        assertFalse(f.controller.completePolicyConnect(vpnGeneration, request.id) { commands++ })
        assertEquals(1, commands)
    }

    @Test fun cancelledConnectRejectsAResultThatArrivesFromAnAlreadyRunningRenewal() = expiredConnectFixture { f, _ ->
        val vpnGeneration = 7L
        val request = checkNotNull(f.controller.requestPolicyConnect(vpnGeneration))
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        f.server.policyDelay = entered to release
        f.server.policyLifetimeMs = 3_600_000
        f.server.policyRevision = 2
        try {
            assertTrue(f.controller.pollProvisioning(f.journal.snapshot().generation))
            assertTrue(entered.await(10, java.util.concurrent.TimeUnit.SECONDS))
            f.controller.cancelPolicyConnect()
            assertNull(f.controller.pendingPolicyConnect(vpnGeneration))
        } finally {
            f.server.policyDelay = null
            release.countDown()
        }
        f.idle()
        assertTrue(f.controller.allowsConnect())
        assertFalse(f.controller.completePolicyConnect(vpnGeneration, request.id) { error("Cancelled intent") })
    }

    @Test fun explicitConnectJoinsAnAlreadyRunningCachedSessionRefresh() = expiredConnectFixture(shortAccess = true) { f, _ ->
        val before = f.journal.snapshot()
        val vpnGeneration = 7L
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val refreshes = f.server.refreshBodies.size
        val enrollments = f.server.enrollBodies.size
        val policyReads = f.server.paths.count { it == "/v1/device/policy" }
        f.server.policyLifetimeMs = 3_600_000
        f.server.policyRevision = 2
        f.server.refreshDelay = entered to release
        val request = try {
            assertTrue(f.controller.pollProvisioning(before.generation))
            assertTrue(entered.await(10, TimeUnit.SECONDS))
            val refreshing = f.journal.snapshot()
            assertEquals(LoginPhase.REFRESHING, refreshing.phase)
            assertEquals(LoginPhase.POLICY_CACHED, refreshing.refreshReturnPhase)
            assertTrue(f.controller.canRenewForConnect())
            val pending = checkNotNull(f.controller.connectOrDefer(vpnGeneration, canDefer = { true }) { error("No permit") })
            assertFalse(pending.ready)
            assertEquals(pending.id, f.controller.requestPolicyConnect(vpnGeneration)?.id)
            assertFalse(f.controller.completePolicyConnect(vpnGeneration, pending.id) { error("No permit") })
            assertFalse(f.controller.pollProvisioning(before.generation))
            pending
        } finally {
            f.server.refreshDelay = null
            release.countDown()
        }
        f.idle()
        val renewed = f.journal.snapshot()
        assertEquals(LoginPhase.POLICY_CACHED, renewed.phase)
        assertEquals(before.generation, renewed.generation)
        assertEquals(before.deviceId, renewed.deviceId)
        assertEquals(before.keyAlias, renewed.keyAlias)
        assertEquals(before.thumbprint, renewed.thumbprint)
        assertEquals(before.authority, renewed.authority)
        assertEquals(before.ownerTag, renewed.ownerTag)
        assertEquals(enrollments, f.server.enrollBodies.size)
        assertEquals(refreshes + 1, f.server.refreshBodies.size)
        assertEquals(policyReads + 1, f.server.paths.count { it == "/v1/device/policy" })
        assertTrue(f.controller.hasRenewedConnectPermit())
        var commands = 0
        assertTrue(f.controller.completePolicyConnect(vpnGeneration, request.id) { commands++ })
        assertFalse(f.controller.completePolicyConnect(vpnGeneration, request.id) { commands++ })
        assertEquals(1, commands)
    }

    @Test fun cachedSessionRefreshRetriesItsOriginalRequestWithoutRevivingACancelledTap() = expiredConnectFixture(shortAccess = true) { f, advance ->
        val before = f.journal.snapshot()
        val refreshes = f.server.refreshBodies.size
        val enrollments = f.server.enrollBodies.size
        val policyReads = f.server.paths.count { it == "/v1/device/policy" }
        f.server.dropRefresh = true
        assertTrue(f.controller.pollProvisioning(before.generation)); f.idle()
        val refreshing = f.journal.snapshot()
        assertEquals(LoginPhase.REFRESHING, refreshing.phase)
        assertEquals(LoginPhase.POLICY_CACHED, refreshing.refreshReturnPhase)
        val status = f.controller.status()
        assertEquals("TRANSPORT", status.getString("reason"))
        assertFalse(status.getBoolean("busy"))
        assertTrue(needsForegroundRenewal(status.getString("phase"), status.getString("reason"), status.getJSONObject("assignedPolicy")))
        assertFalse(f.controller.pollProvisioning(before.generation))
        val vpnGeneration = 7L
        val request = checkNotNull(f.controller.connectOrDefer(vpnGeneration, canDefer = { true }) { error("No permit") })
        assertFalse(request.ready)
        assertFalse(f.controller.completePolicyConnect(vpnGeneration, request.id) { error("No permit") })
        f.server.policyLifetimeMs = 3_600_000
        f.server.policyRevision = 2
        f.server.clockAdvanceMs = advance.addAndGet(11_000)
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        f.server.refreshDelay = entered to release
        try {
            assertTrue(f.controller.pollProvisioning(before.generation))
            assertTrue(entered.await(10, TimeUnit.SECONDS))
            assertFalse(f.controller.pollProvisioning(before.generation))
            f.controller.cancelPolicyConnect()
            assertNull(f.controller.pendingPolicyConnect(vpnGeneration))
        } finally {
            f.server.refreshDelay = null
            release.countDown()
        }
        f.idle()
        assertEquals(2, f.server.refreshBodies.drop(refreshes).size)
        assertEquals(f.server.refreshBodies[refreshes], f.server.refreshBodies.last())
        assertEquals(policyReads + 1, f.server.paths.count { it == "/v1/device/policy" })
        assertEquals(enrollments, f.server.enrollBodies.size)
        assertTrue(f.controller.hasRenewedConnectPermit())
        assertEquals(before.deviceId, f.journal.snapshot().deviceId)
        assertEquals(before.keyAlias, f.journal.snapshot().keyAlias)
        assertFalse(f.controller.completePolicyConnect(vpnGeneration, request.id) { error("Cancelled intent") })
    }

    @Test fun refreshingInitialProvisioningCannotBorrowAnExplicitConnectOrCachedRetry() = fixture { f ->
        f.server.shortAccess = true
        f.controller.callback(f.begin()); f.idle()
        val original = f.journal.snapshot()
        assertEquals(LoginPhase.PROVISIONING, original.phase)
        f.server.dropRefresh = true
        f.controller.retry(original.generation); f.idle()
        val refreshing = f.journal.snapshot()
        assertEquals(LoginPhase.REFRESHING, refreshing.phase)
        assertEquals(LoginPhase.PROVISIONING, refreshing.refreshReturnPhase)
        val status = f.controller.status()
        assertEquals("TRANSPORT", status.getString("reason"))
        assertFalse(needsForegroundRenewal(status.getString("phase"), status.getString("reason"), status.getJSONObject("assignedPolicy")))
        assertFalse(f.controller.canRenewForConnect())
        assertNull(f.controller.requestPolicyConnect(7))
        assertFalse(f.controller.pollProvisioning(original.generation))
    }

    @Test fun signedImplicitDirectCandidateCannotReplaceTheLastGoodPolicy() = fixture { f ->
        f.server.policyReady=true
        f.controller.callback(f.begin());f.idle()
        val ticket=f.controller.assignmentTicket()
        assertTrue(f.controller.beginAssignment(ticket,listOf(false)));f.idle()
        assertTrue(f.controller.finishAssignment(ticket,listOf(true),true));f.idle()
        val login=f.journal.snapshot()
        val previous=checkNotNull(f.journal.readAssignment(login))
        val previousEngine=f.controller.assignedRuntime.config(login)
        assertEquals("committed",previous.journal.phase)
        assertEquals(previous.journal.active,previous.journal.lastGood)

        val mixed="""{"outbounds":[{"type":"direct","tag":"outside"},{"type":"http","tag":"proxy","server":"proxy.example.invalid","server_port":8080}]"""
        f.server.policyRevision=2
        f.server.assignedEngineOverride="$mixed}"
        f.controller.retry(login.generation);f.idle()
        val changed=f.journal.snapshot()
        val staged=checkNotNull(f.journal.readAssignment(changed)).journal
        assertEquals("prepared",staged.phase)
        assertEquals(2L,staged.maxRevision)
        assertNotNull(staged.candidate)
        assertFalse(f.controller.status().getJSONObject("assignedPolicy").getBoolean("candidateValidated"))
        assertTrue(f.controller.status().getJSONObject("assignedPolicy").getBoolean("runtimeAuthorized"))
        assertTrue(f.controller.allowsConnect())
        assertEquals(previous.journal.active,staged.active)
        assertEquals(previous.journal.lastGood,staged.lastGood)
        assertEquals(previousEngine,f.controller.assignedRuntime.config(changed))
        assertTrue(f.controller.beginAssignment(f.controller.assignmentTicket(),listOf(true)));f.idle()
        assertEquals(staged,checkNotNull(f.journal.readAssignment(changed)).journal)

        f.server.policyRevision=3
        f.server.assignedEngineOverride="""$mixed,"route":{"final":"proxy"}}"""
        f.controller.retry(login.generation);f.idle()
        val accepted=f.controller.status().getJSONObject("assignedPolicy")
        assertEquals(3L,accepted.getLong("revision"))
        assertTrue(accepted.getBoolean("candidateValidated"))
        assertTrue(accepted.getBoolean("runtimeAuthorized"))
        assertEquals(previousEngine,f.controller.assignedRuntime.config(f.journal.snapshot()))
    }

    @Test fun foregroundRetriesLostRefreshWithALivePolicyBeforeTheReplayWindowCloses() =
        recoverCachedRefresh(vpnOn = false)

    @Test fun runningTunnelRetriesLostRefreshWithoutWaitingForPolicyExpiry() =
        recoverCachedRefresh(vpnOn = true)

    @Test fun foregroundRetriesTemporaryRefreshOutageBeforeTheReplayDeadline() =
        recoverCachedRefresh(vpnOn = false, temporary = true)

    @Test fun runningTunnelRetriesTemporaryRefreshOutageWithoutReenrollment() =
        recoverCachedRefresh(vpnOn = true, temporary = true)

    private fun recoverCachedRefresh(vpnOn: Boolean, temporary: Boolean = false) {
        val advance = AtomicLong()
        fixture(reportVpnOn = { vpnOn }, monotonicMillis = { SystemClock.elapsedRealtime() + advance.get() }) { f ->
            fun advanceTime(ms: Long) { f.server.clockAdvanceMs = advance.addAndGet(ms) }
            f.server.policyReady = true
            f.server.shortAccess = true
            f.server.policyLifetimeMs = 600_000
            f.server.policyRefreshAfterMs = 240_000
            f.controller.callback(f.begin()); f.idle()
            val ticket = f.controller.assignmentTicket()
            assertTrue(f.controller.beginAssignment(ticket, listOf(false))); f.idle()
            assertTrue(f.controller.finishAssignment(ticket, listOf(true), true)); f.idle()
            val before = f.journal.snapshot()
            val enrolled = f.server.enrollBodies.size
            val refreshes = f.server.refreshBodies.size
            advanceTime(12_000)
            if (temporary) f.server.refreshStatus = 503 else f.server.dropRefresh = true
            assertTrue(f.controller.refreshAssignment(true)); f.idle()
            f.server.refreshStatus = 200
            val interrupted = f.journal.snapshot()
            val status = f.controller.status()
            val policy = status.getJSONObject("assignedPolicy")
            assertEquals(LoginPhase.REFRESHING, interrupted.phase)
            val expectedReason = if (temporary) "UNAVAILABLE" else "TRANSPORT"
            assertEquals(expectedReason, status.getString("reason"))
            assertTrue(pollUsablePolicy(status.getString("phase"), status.getString("reason"), policy))
            assertFalse(needsForegroundRenewal("REFRESHING", expectedReason, policy))
            for (reason in listOf("THROTTLED", "ACCESS_DENIED", "SESSION_EXPIRED", "REFRESH_REPLAY_EXPIRED"))
                assertFalse(pollUsablePolicy("REFRESHING", reason, policy))
            assertFalse(pollUsablePolicy("PROVISIONING", expectedReason, policy))
            for (phase in listOf("degraded", "rolled_back"))
                assertTrue(pollUsablePolicy("REFRESHING", expectedReason, org.json.JSONObject(policy.toString()).put("phase", phase)))
            for (phase in listOf("prepared", "applying", "unavailable"))
                assertFalse(pollUsablePolicy("REFRESHING", expectedReason, org.json.JSONObject(policy.toString()).put("phase", phase)))
            assertFalse(pollUsablePolicy("REFRESHING", expectedReason, org.json.JSONObject(policy.toString()).put("candidateValidated", true)))
            assertFalse(pollUsablePolicy("REFRESHING", expectedReason, org.json.JSONObject(policy.toString()).put("runtimeAuthorized", false)))
            val visible = if (vpnOn) null else before.generation
            assertFalse(f.controller.refreshAssignment(false, visible))
            advanceTime(31_000)
            assertFalse(f.controller.refreshAssignment(false, before.generation + 1))
            if (vpnOn) assertFalse(f.controller.refreshAssignment(false, before.generation))
            assertTrue(f.controller.refreshAssignment(false, visible)); f.idle()
            val after = f.journal.snapshot()
            assertEquals(LoginPhase.POLICY_CACHED, after.phase)
            assertTrue(f.controller.hasRenewedConnectPermit())
            assertEquals(before.generation, after.generation)
            assertEquals(before.deviceId, after.deviceId)
            assertEquals(before.keyAlias, after.keyAlias)
            assertEquals(before.thumbprint, after.thumbprint)
            assertEquals(before.sessionGeneration + 1, after.sessionGeneration)
            assertEquals(enrolled, f.server.enrollBodies.size)
            val body = checkNotNull(interrupted.operation).body
            assertEquals(listOf(body,body), f.server.refreshBodies.drop(refreshes))
        }
    }

    /** The session is due for refresh but neither policy clock is due. No
     * chat retries or VPN service run in the background in this fixture. */
    private fun chatRefreshFixture(beforeRefreshWrite: (() -> Unit)? = null,
                                   block: (Fixture, LoginIntent, (Long) -> Unit) -> Unit) {
        val offset = AtomicLong()
        fixture(reportVpnOn = { false }, monotonicMillis = { SystemClock.elapsedRealtime() + offset.get() },
            beforeRefreshWrite = beforeRefreshWrite) { f ->
            f.server.policyReady = true
            f.server.shortAccess = true
            f.server.policyLifetimeMs = 600_000
            f.server.policyRefreshAfterMs = 300_000
            f.controller.callback(f.begin()); f.idle()
            val ticket = f.controller.assignmentTicket()
            assertTrue(f.controller.beginAssignment(ticket, listOf(false))); f.idle()
            assertTrue(f.controller.finishAssignment(ticket, listOf(true), true)); f.idle()
            assertTrue(f.server.refreshBodies.isEmpty())
            f.server.dropRefresh = true
            block(f, f.journal.snapshot()) { ms -> f.server.clockAdvanceMs = offset.addAndGet(ms) }
        }
    }

    private fun Fixture.loseChatRefresh(before: LoginIntent): LoginIntent {
        val id = "a".repeat(32)
        assertTrue(controller.chatStart(id, before.generation, "self", "{}")); idle()
        val failed = controller.chatResult(id, before.generation)
        assertEquals("failed", failed.getString("state"))
        assertEquals("TRANSPORT", failed.getString("reason"))
        val interrupted = journal.snapshot()
        assertEquals(LoginPhase.REFRESHING, interrupted.phase)
        assertEquals(LoginPhase.POLICY_CACHED, interrupted.refreshReturnPhase)
        assertEquals(listOf(checkNotNull(interrupted.operation).body), server.refreshBodies)
        assertEquals(before.sessionGeneration + 1, server.sessions.getValue(before.thumbprint).generation)
        val status = controller.status()
        assertEquals("TRANSPORT", status.getString("reason"))
        assertEquals("TRANSPORT", controller.loginReadStatus().getString("reason"))
        assertTrue(pollUsablePolicy(status.getString("phase"), status.getString("reason"), status.getJSONObject("assignedPolicy")))
        assertFalse(controller.refreshAssignment(false, before.generation))
        return interrupted
    }

    @Test fun chatLostRefreshReplaysOriginalRequestWhilePolicyIsStillCurrent() = chatRefreshFixture { f, before, advance ->
        val lost = f.loseChatRefresh(before)
        val body = checkNotNull(lost.operation).body
        advance(31_000)
        assertFalse(f.controller.refreshAssignment(false, before.generation + 1))
        assertTrue(f.controller.refreshAssignment(false, before.generation)); f.idle()
        val after = f.journal.snapshot()
        assertEquals(LoginPhase.POLICY_CACHED, after.phase)
        assertNull(after.operation)
        assertEquals(before.deviceId, after.deviceId)
        assertEquals(before.keyAlias, after.keyAlias)
        assertEquals(before.sessionGeneration + 1, after.sessionGeneration)
        assertEquals(listOf(body, body), f.server.refreshBodies)
        assertEquals(1, f.server.enrollBodies.size)
        assertFalse(f.server.paths.any { it.startsWith("/v1/chat/") })
        assertTrue(f.controller.hasRenewedConnectPermit())
        assertEquals("", f.controller.status().getString("reason"))
    }

    @Test fun finalRefreshRetryOnNewNetworkKeepsRequestAndDeviceIdentity() {
        val attempts = AtomicInteger()
        chatRefreshFixture(beforeRefreshWrite = {
            if (attempts.incrementAndGet() == 2) throw AuthException(AuthFailure.TRANSPORT)
        }) { f, before, advance ->
            val lost = f.loseChatRefresh(before)
            val body = checkNotNull(lost.operation).body
            // A failed connection at +151 s leaves no ordinary 30 s retry
            // before expiry. Use the real journal and allow time for Keystore.
            advance(151_000)
            assertTrue(f.controller.refreshAssignment(false, networkHandle = 11L, vpnGeneration = 1L)); f.idle()
            assertEquals("TRANSPORT", f.controller.status().getString("reason"))
            assertEquals(lost, f.journal.snapshot())
            assertEquals(listOf(body), f.server.refreshBodies)
            assertFalse(f.controller.refreshAssignment(false, networkHandle = 11L, vpnGeneration = 1L))
            assertFalse(f.controller.refreshAssignment(false, networkHandle = 12L, vpnGeneration = 2L))
            assertEquals(2, attempts.get())

            assertTrue(f.controller.refreshAssignment(false, networkHandle = 12L, vpnGeneration = 1L)); f.idle()
            val after = f.journal.snapshot()
            assertEquals(3, attempts.get())
            assertEquals(listOf(body, body), f.server.refreshBodies)
            assertEquals(LoginPhase.POLICY_CACHED, after.phase)
            assertNull(after.operation)
            assertEquals(before.generation, after.generation)
            assertEquals(before.deviceId, after.deviceId)
            assertEquals(before.keyAlias, after.keyAlias)
            assertEquals(before.thumbprint, after.thumbprint)
            assertEquals(before.sessionGeneration + 1, after.sessionGeneration)
            assertEquals(1, f.server.enrollBodies.size)
            assertTrue(f.controller.hasRenewedConnectPermit())
            assertFalse(f.server.paths.any { it.startsWith("/v1/chat/") })
        }
    }

    @Test fun failedFinalRefreshRetryCannotRepeatAcrossNetworksOrExpiry() {
        val attempts = AtomicInteger()
        chatRefreshFixture(beforeRefreshWrite = {
            if (attempts.incrementAndGet() in 2..4) throw AuthException(AuthFailure.TRANSPORT)
        }) { f, before, advance ->
            val lost = f.loseChatRefresh(before)
            val paths = f.server.paths.toList()
            // Early in the window a different network cannot bypass normal spacing.
            advance(31_000)
            assertTrue(f.controller.refreshAssignment(false, networkHandle = 11L, vpnGeneration = 1L)); f.idle()
            assertEquals("TRANSPORT", f.controller.status().getString("reason"))
            assertFalse(f.controller.refreshAssignment(false, networkHandle = 12L, vpnGeneration = 1L))
            assertEquals(2, attempts.get())

            advance(120_000)
            assertTrue(f.controller.refreshAssignment(false, networkHandle = 11L, vpnGeneration = 1L)); f.idle()
            assertEquals(3, attempts.get())
            assertTrue(f.controller.refreshAssignment(false, networkHandle = 12L, vpnGeneration = 1L)); f.idle()
            assertEquals(4, attempts.get())
            assertEquals("TRANSPORT", f.controller.status().getString("reason"))
            assertEquals(lost, f.journal.snapshot())
            assertFalse(f.controller.refreshAssignment(false, networkHandle = 13L, vpnGeneration = 1L))
            assertFalse(f.controller.refreshAssignment(false, networkHandle = 11L, vpnGeneration = 1L))

            advance(31_000)
            val status = f.controller.status()
            assertEquals("REFRESH_REPLAY_EXPIRED", status.getString("reason"))
            assertTrue(status.getJSONObject("assignedPolicy").getBoolean("runtimeAuthorized"))
            assertFalse(f.controller.refreshAssignment(false, networkHandle = 14L, vpnGeneration = 1L))
            assertFalse(f.controller.refreshAssignment(true))
            assertEquals(4, attempts.get())
            assertEquals(paths, f.server.paths)
            assertEquals(lost, f.journal.snapshot())
        }
    }

    @Test fun chatLostRefreshExpiresWithoutReplayingOrChangingIdentity() = chatRefreshFixture { f, before, advance ->
        val lost = f.loseChatRefresh(before)
        val paths = f.server.paths.toList()
        advance(180_000)
        val status = f.controller.status()
        assertEquals("NEEDS_REAUTH", status.getString("phase"))
        assertEquals("REFRESH_REPLAY_EXPIRED", status.getString("reason"))
        assertEquals("REFRESH_REPLAY_EXPIRED", f.controller.loginReadStatus().getString("reason"))
        assertTrue(status.getJSONObject("assignedPolicy").getBoolean("runtimeAuthorized"))
        assertFalse(f.controller.refreshAssignment(false, before.generation))
        assertFalse(f.controller.refreshAssignment(true))
        assertFalse(f.controller.chatStart("b".repeat(32), before.generation, "self", "{}"))
        assertEquals(paths, f.server.paths)
        assertEquals(lost, f.journal.snapshot())
    }

    @Test fun throttledChatRetryClearsEarlierTransportAdmission() = chatRefreshFixture { f, before, advance ->
        val lost = f.loseChatRefresh(before)
        f.server.refreshStatus = 429
        val id = "c".repeat(32)
        assertTrue(f.controller.chatStart(id, before.generation, "self", "{}")); f.idle()
        assertEquals("THROTTLED", f.controller.chatResult(id, before.generation).getString("reason"))
        advance(31_000)
        assertFalse(f.controller.refreshAssignment(false, before.generation))
        assertEquals(lost, f.journal.snapshot())
        assertEquals(List(2) { checkNotNull(lost.operation).body }, f.server.refreshBodies)
        assertNotEquals("TRANSPORT", f.controller.status().getString("reason"))
    }

    @Test fun cancelledChatBeforeReplayWritePreservesEarlierLostRefresh() {
        val attempts = AtomicInteger()
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        chatRefreshFixture(beforeRefreshWrite = {
            if (attempts.incrementAndGet() == 2) {
                entered.countDown()
                check(release.await(10, TimeUnit.SECONDS))
            }
        }) { f, before, advance ->
            val lost = f.loseChatRefresh(before)
            val body = checkNotNull(lost.operation).body
            val id = "b".repeat(32)
            advance(15_000)
            try {
                assertTrue(f.controller.chatStart(id, before.generation, "self", "{}"))
                assertTrue(entered.await(10, TimeUnit.SECONDS))
                f.controller.chatCancel(id)
            } finally {
                release.countDown()
            }
            f.idle()
            assertEquals("gone", f.controller.chatResult(id, before.generation).getString("state"))
            assertEquals(lost, f.journal.snapshot())
            assertEquals(listOf(body), f.server.refreshBodies)
            val status = f.controller.status()
            assertTrue(pollUsablePolicy(status.getString("phase"), status.getString("reason"), status.getJSONObject("assignedPolicy")))
            // The original attempt is now 31s old, the cancelled attempt only 16s.
            advance(16_000)
            assertTrue(f.controller.refreshAssignment(false, before.generation)); f.idle()
            val after = f.journal.snapshot()
            assertEquals(LoginPhase.POLICY_CACHED, after.phase)
            assertEquals(before.sessionGeneration + 1, after.sessionGeneration)
            assertEquals(before.deviceId, after.deviceId)
            assertEquals(before.keyAlias, after.keyAlias)
            assertEquals(listOf(body, body), f.server.refreshBodies)
            assertFalse(f.server.paths.any { it.startsWith("/v1/chat/") })
        }
    }

    @Test fun cancelledChatCannotScheduleALateRefreshFailure() = cancelChatAfterWrite(replay = false)

    @Test fun cancelledChatAfterReplayWriteCannotReuseEarlierTransportAdmission() = cancelChatAfterWrite(replay = true)

    private fun cancelChatAfterWrite(replay: Boolean) = chatRefreshFixture { f, before, advance ->
        if (replay) {
            f.loseChatRefresh(before)
            f.server.dropRefresh = true
        }
        val id = "d".repeat(32)
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        f.server.refreshDelay = entered to release
        try {
            assertTrue(f.controller.chatStart(id, before.generation, "self", "{}"))
            assertTrue(entered.await(10, TimeUnit.SECONDS))
            f.controller.chatCancel(id)
        } finally {
            f.server.refreshDelay = null
            release.countDown()
        }
        f.idle()
        assertEquals("gone", f.controller.chatResult(id, before.generation).getString("state"))
        assertEquals(LoginPhase.REFRESHING, f.journal.snapshot().phase)
        assertEquals(before.sessionGeneration + 1, f.server.sessions.getValue(before.thumbprint).generation)
        advance(31_000)
        assertFalse(f.controller.refreshAssignment(false, before.generation))
        assertNotEquals("TRANSPORT", f.controller.status().getString("reason"))
        val body = checkNotNull(f.journal.snapshot().operation).body
        assertEquals(List(if (replay) 2 else 1) { body }, f.server.refreshBodies)
    }

    private fun refreshFirstWriteBoundary(beforeWrite: Boolean) {
        val advance = AtomicLong()
        val attempts = AtomicInteger()
        fixture(monotonicMillis = { SystemClock.elapsedRealtime() + advance.get() }, beforeRefreshWrite = {
            if (attempts.incrementAndGet() == 1 && beforeWrite) throw AuthException(AuthFailure.TRANSPORT)
        }) { f ->
            fun advanceTo(ms: Long) { advance.set(ms); f.server.clockAdvanceMs = ms }
            f.server.policyReady = true
            f.server.shortAccess = true
            f.server.policyLifetimeMs = 600_000
            f.controller.callback(f.begin()); f.idle()
            val ticket = f.controller.assignmentTicket()
            assertTrue(f.controller.beginAssignment(ticket, listOf(false))); f.idle()
            assertTrue(f.controller.finishAssignment(ticket, listOf(true), true)); f.idle()
            val assigned = f.journal.snapshot()
            val enrolled = f.server.enrollBodies.size
            val session = f.server.sessions.getValue(assigned.thumbprint)
            assertTrue(f.server.refreshBodies.isEmpty())
            assertEquals(0, attempts.get())
            f.server.dropRefresh = !beforeWrite
            f.controller.retry(assigned.generation); f.idle()
            assertEquals(1, attempts.get())
            assertEquals("TRANSPORT", f.controller.status().getString("reason"))
            assertTrue(f.controller.allowsConnect())
            if (beforeWrite) {
                // No bytes were sent. Neither the protected session nor a replay deadline may change.
                assertEquals(assigned, f.journal.snapshot())
                assertTrue(f.server.refreshBodies.isEmpty())
                assertEquals(session.generation, f.server.sessions.getValue(assigned.thumbprint).generation)
                advanceTo(181_000)
                val waiting = f.controller.status()
                assertEquals("POLICY_CACHED", waiting.getString("phase"))
                assertFalse(waiting.getBoolean("canReauthenticate"))
                assertTrue(waiting.getJSONObject("assignedPolicy").getBoolean("runtimeAuthorized"))
                f.restart()
                val resumed = f.journal.snapshot()
                assertEquals(LoginPhase.POLICY_CACHED, resumed.phase)
                assertNull(resumed.operation)
                assertEquals(assigned.generation, resumed.generation)
                assertEquals(assigned.deviceId, resumed.deviceId)
                assertEquals(assigned.keyAlias, resumed.keyAlias)
                assertEquals(assigned.thumbprint, resumed.thumbprint)
                assertEquals(assigned.policyHash, resumed.policyHash)
                assertEquals(session.generation + 1, resumed.sessionGeneration)
                assertEquals(1, f.server.refreshBodies.size)
                assertEquals(2, attempts.get())
                assertFalse(f.controller.status().getBoolean("canReauthenticate"))
            } else {
                // The server rotated, but neither its reply nor the replay reply reached the client.
                val uncertain = f.journal.snapshot()
                assertEquals(LoginPhase.REFRESHING, uncertain.phase)
                val body = checkNotNull(uncertain.operation).body
                assertTrue(f.server.refreshBodies == listOf(body))
                assertEquals(session.generation + 1, f.server.sessions.getValue(assigned.thumbprint).generation)
                advanceTo(90_000)
                f.server.dropRefresh = true
                f.controller.retry(uncertain.generation); f.idle()
                assertEquals("TRANSPORT", f.controller.status().getString("reason"))
                assertEquals(uncertain, f.journal.snapshot())
                assertTrue(f.server.refreshBodies == listOf(body, body))
                advanceTo(181_000)
                f.restart()
                val expired = f.controller.status()
                assertEquals("NEEDS_REAUTH", expired.getString("phase"))
                assertEquals("REFRESH_REPLAY_EXPIRED", expired.getString("reason"))
                assertTrue(expired.getBoolean("canReauthenticate"))
                assertEquals(uncertain, f.journal.snapshot())
                assertTrue(f.server.refreshBodies == listOf(body, body))
            }
            assertEquals(session.generation + 1, f.server.sessions.getValue(assigned.thumbprint).generation)
            assertEquals(enrolled, f.server.enrollBodies.size)
            assertTrue(f.controller.allowsConnect())
        }
    }

    @Test fun interruptedRefreshExpirySurvivesRestartWithoutExtendingPolicyOrRepeatingEnrollment() {
        refreshFirstWriteBoundary(beforeWrite = true)
        refreshFirstWriteBoundary(beforeWrite = false)
        val advance=AtomicLong()
        fixture(monotonicMillis={SystemClock.elapsedRealtime()+advance.get()}) { f ->
            f.server.policyReady=true
            f.server.shortAccess=true
            f.server.policyLifetimeMs=600_000
            f.server.includeSubscriptionExpiry = true
            f.controller.callback(f.begin());f.idle()
            val ticket=f.controller.assignmentTicket()
            assertTrue(f.controller.beginAssignment(ticket,listOf(false)));f.idle()
            assertTrue(f.controller.finishAssignment(ticket,listOf(true),true));f.idle()
            val assigned=f.journal.snapshot()
            val subscription = checkNotNull(f.journal.readAssignmentWithExpiry(assigned))
            val providerDeadline = checkNotNull(subscription.subscriptionUntilMs)
            assertTrue(f.controller.allowsConnect())
            f.server.refuseRefreshTransport=true
            f.controller.retry(assigned.generation);f.idle()
            val interrupted=f.journal.snapshot()
            assertEquals(LoginPhase.REFRESHING,interrupted.phase)
            assertEquals(LoginPhase.POLICY_CACHED,interrupted.refreshReturnPhase)
            val operation=checkNotNull(interrupted.operation)
            val posts=f.server.refreshBodies.toList()
            assertEquals(listOf(operation.body),posts)
            assertEquals(0L,f.server.sessions.getValue(assigned.thumbprint).generation)
            val enrolled=f.server.enrollBodies.size
            val requests=f.server.paths.toList()
            advance.set(181_000)
            f.server.clockAdvanceMs=advance.get()
            f.restart()
            repeat(2) {
                val status=f.controller.status()
                assertEquals("NEEDS_REAUTH",status.getString("phase"))
                assertEquals("REFRESH_REPLAY_EXPIRED",status.getString("reason"))
                assertTrue(status.getBoolean("canReauthenticate"))
                assertTrue(status.getJSONObject("assignedPolicy").getBoolean("runtimeAuthorized"))
                assertTrue(f.controller.allowsConnect())
                assertFalse(f.controller.refreshAssignment(true))
                assertFalse(f.controller.pollProvisioning(assigned.generation))
                f.controller.retry(assigned.generation);f.idle()
            }
            assertEquals(interrupted,f.journal.snapshot())
            assertEquals(requests,f.server.paths)
            assertEquals(posts,f.server.refreshBodies)
            assertEquals(0L,f.server.sessions.getValue(assigned.thumbprint).generation)
            advance.set(601_000)
            assertFalse(f.controller.allowsConnect())
            assertFalse(f.controller.canRenewForConnect())
            assertFalse(f.controller.status().getJSONObject("assignedPolicy").getBoolean("runtimeAuthorized"))
            assertEquals("REFRESH_REPLAY_EXPIRED",f.controller.status().getString("reason"))
            val time = checkNotNull(subscription.state.time)
            assertTrue(time.window(time.boot, f.monotonicMillis()).lowerMs >= providerDeadline)
            f.assertSubscriptionNotice(false)
            assertEquals(requests,f.server.paths)
            assertFalse(f.controller.startReauthentication(assigned.generation,assigned.revision))
            assertTrue(f.controller.startReauthentication(interrupted.generation,interrupted.revision));f.idle()
            val browser=f.journal.snapshot()
            assertEquals(LoginPhase.BROWSER,browser.phase)
            assertEquals(assigned.deviceId,browser.deviceId)
            assertEquals(assigned.keyAlias,browser.keyAlias)
            assertEquals(assigned.thumbprint,browser.thumbprint)
            assertNull(browser.operation)
            assertNull(browser.refreshReturnPhase)
            assertEquals(enrolled,f.server.enrollBodies.size)
            assertEquals(posts,f.server.refreshBodies)
        }
    }

    private fun Fixture.beginOfflineBrowser(advance: AtomicLong, expectSidecar: Boolean = true): Pair<LoginIntent, Long> {
        server.policyReady = true
        server.shortAccess = true
        controller.callback(begin()); idle()
        val ticket = controller.assignmentTicket()
        assertTrue(controller.beginAssignment(ticket, listOf(false))); idle()
        assertTrue(controller.finishAssignment(ticket, listOf(true), true)); idle()
        val committed = journal.snapshot()
        val deadline = controller.assignedRuntime.read(committed).permit!!.deadlineElapsed
        server.refuseRefreshTransport = true
        controller.retry(committed.generation); idle()
        val interrupted = journal.snapshot()
        assertEquals(LoginPhase.REFRESHING, interrupted.phase)
        advance.set(181_000)
        server.clockAdvanceMs = advance.get()
        restart()
        assertTrue(controller.allowsConnect())
        repeatLogin()
        val browser = journal.snapshot()
        assertEquals(LoginPhase.BROWSER, browser.phase)
        assertFalse(controller.allowsConnect())
        val sidecar = runCatching { journal.readOfflineReauth(browser) }.getOrNull()
        assertEquals(expectSidecar,sidecar!=null)
        return browser to deadline
    }

    @Test fun expiredBrowserRestoresOfflinePolicyAcrossBothJournalWriteBoundaries() {
        val advance = AtomicLong()
        fixture(monotonicMillis={SystemClock.elapsedRealtime()+advance.get()}) { f ->
            val (browser, originalDeadline) = f.beginOfflineBrowser(advance)
            val fixtureKey = DeviceKey.open(browser.keyAlias).publicKey.encoded
            val expectedCallback = f.repeatCallback()
            val paths = f.server.paths.toList()
            val initialWire = f.journal.readProtected(browser)
            val challenge = checkNotNull(LoginPayload.decode(initialWire,browser).pending)
            val continuation = checkNotNull(f.journal.readOfflineReauth(browser))
            val token = f.server.sessions.getValue(browser.thumbprint).accessToken
            assertFalse(continuation.encode().contains(token))
            assertFalse(continuation.encode().contains(challenge.verifier))
            f.restart()
            assertEquals(browser, f.journal.snapshot())
            var explicitStarts = 0
            assertThrows(IllegalStateException::class.java) {
                f.controller.connectOrDefer(1, { false }) { explicitStarts++ }
            }

            advance.addAndGet(301_000)
            val next = LoginRecovery.needsReauthentication(browser,browser.generation)
            val eligible = continuation.afterBrowserExpiry(browser,challenge,next,challenge.bootCount,
                SystemClock.elapsedRealtime()+advance.get())
            // A process death can leave the new sidecar written before the login intent commits.
            f.journal.stageOfflineReauth(browser,next,eligible)
            f.restart()
            assertEquals(next, f.journal.snapshot())
            assertEquals("NEEDS_REAUTH", f.controller.status().getString("phase"))
            assertTrue(f.controller.allowsConnect())
            assertArrayEquals(fixtureKey,DeviceKey.open(next.keyAlias).publicKey.encoded)
            assertEquals(browser.deviceId,next.deviceId)
            assertEquals(browser.policyHash,next.policyHash)
            val restored = checkNotNull(f.controller.assignedRuntime.read(next).permit)
            assertTrue(restored.offlineOnly)
            assertTrue(restored.deadlineElapsed <= originalDeadline)
            assertNull(LoginPayload.decode(f.journal.readProtected(next),next).session)
            assertEquals(0,explicitStarts)
            assertNull(f.controller.connectOrDefer(1, { false }) { explicitStarts++ })
            assertEquals(1,explicitStarts)
            assertFalse(f.controller.refreshAssignment(true))
            assertFalse(f.controller.pollProvisioning(next.generation))
            assertThrows(IllegalArgumentException::class.java) { f.controller.callback(expectedCallback) }
            f.restart()
            assertEquals(next,f.journal.snapshot())
            assertTrue(f.controller.allowsConnect())
            assertEquals(paths,f.server.paths)
            val elapsedBeforeExpiry = restored.deadlineElapsed - (SystemClock.elapsedRealtime()+advance.get())
            advance.addAndGet(elapsedBeforeExpiry+1_000)
            assertFalse(f.controller.allowsConnect())
        }
    }

    @Test fun corruptedOfflineBrowserRecordCannotRestorePolicyOnRestart() {
        val advance = AtomicLong()
        fixture(monotonicMillis={SystemClock.elapsedRealtime()+advance.get()}) { f ->
            val (browser) = f.beginOfflineBrowser(advance)
            val paths = f.server.paths.toList()
            val record = File(context.noBackupFilesDir,"login/${f.namespace}/offline-reauth.bin")
            val wire = record.readBytes()
            assertTrue(wire.size > 30)
            wire[wire.lastIndex] = (wire.last().toInt() xor 1).toByte()
            record.writeBytes(wire)
            assertThrows(LoginStorageException::class.java) { f.journal.readOfflineReauth(browser) }
            advance.addAndGet(301_000)
            f.restart()
            val after = f.journal.snapshot()
            assertEquals(LoginPhase.NEEDS_REAUTH,after.phase)
            assertEquals(browser.deviceId,after.deviceId)
            assertEquals(browser.thumbprint,after.thumbprint)
            assertFalse(f.controller.allowsConnect())
            assertFalse(record.exists())
            assertEquals(paths,f.server.paths)
        }
    }

    @Test fun unwritableOfflineRecordLeavesNormalBrowserAndReauthenticationAvailable() {
        // AtomicFile writes the base file on API29 and a .new file on newer releases.
        // Inject the same I/O error after validation and encryption on either implementation.
        val beforeStart = AtomicLong()
        val failedArmingWrites=AtomicInteger()
        fixture(monotonicMillis={SystemClock.elapsedRealtime()+beforeStart.get()},beforeOfflineReauthWrite={ phase ->
            if(phase==LoginPhase.BROWSER) {
                failedArmingWrites.incrementAndGet()
                throw IOException("synthetic sidecar write error")
            }
        }) { f ->
            val (browser)=f.beginOfflineBrowser(beforeStart,expectSidecar=false)
            assertEquals(1,failedArmingWrites.get())
            assertEquals(LoginPhase.BROWSER,browser.phase)
            assertTrue(f.controller.status().getBoolean("browserReady"))
            assertFalse(f.controller.allowsConnect())
        }

        val beforeExpiry = AtomicLong()
        val failedExpiryWrites=AtomicInteger()
        fixture(monotonicMillis={SystemClock.elapsedRealtime()+beforeExpiry.get()},beforeOfflineReauthWrite={ phase ->
            if(phase==LoginPhase.NEEDS_REAUTH) {
                failedExpiryWrites.incrementAndGet()
                throw IOException("synthetic sidecar write error")
            }
        }) { f ->
            val (browser) = f.beginOfflineBrowser(beforeExpiry)
            val paths = f.server.paths.toList()
            beforeExpiry.addAndGet(301_000)
            assertTrue(f.controller.finishLocalBrowserExpiry(browser.generation,browser.revision)); f.idle()
            val after = f.journal.snapshot()
            assertEquals(1,failedExpiryWrites.get())
            assertEquals(LoginPhase.NEEDS_REAUTH,after.phase)
            assertEquals(browser.deviceId,after.deviceId)
            assertEquals(browser.thumbprint,after.thumbprint)
            assertNotEquals(browser.protectedHash,after.protectedHash)
            assertFalse(f.controller.allowsConnect())
            assertEquals(paths,f.server.paths)
        }
    }

    @Test fun restoredHistoricalOfflineRecordCannotAuthorizeANewerBrowserAttempt() {
        val advance = AtomicLong()
        fixture(monotonicMillis={SystemClock.elapsedRealtime()+advance.get()}) { f ->
            val (browser) = f.beginOfflineBrowser(advance)
            val paths = f.server.paths.toList()
            val record = File(context.noBackupFilesDir,"login/${f.namespace}/offline-reauth.bin")
            advance.addAndGet(301_000)
            assertTrue(f.controller.finishLocalBrowserExpiry(browser.generation,browser.revision)); f.idle()
            assertTrue(f.controller.allowsConnect())
            val historicalWire = record.readBytes()

            f.repeatLogin()
            val newer = f.journal.snapshot()
            assertEquals(LoginPhase.BROWSER,newer.phase)
            assertTrue(newer.reauthRevision > browser.reauthRevision)
            assertNotNull(f.journal.readOfflineReauth(newer))
            record.writeBytes(historicalWire)
            assertThrows(LoginStorageException::class.java) { f.journal.readOfflineReauth(newer) }
            advance.addAndGet(301_000)
            f.restart()
            val after = f.journal.snapshot()
            assertEquals(LoginPhase.NEEDS_REAUTH,after.phase)
            assertEquals(browser.deviceId,after.deviceId)
            assertFalse(f.controller.allowsConnect())
            assertEquals(paths,f.server.paths)
        }
    }

    @Test fun consumedBrowserRefusalCannotRestoreOfflinePolicyAfterDeadline() {
        val advance = AtomicLong()
        fixture(monotonicMillis={SystemClock.elapsedRealtime()+advance.get()}) { f ->
            val (browser) = f.beginOfflineBrowser(advance)
            val paths = f.server.paths.toList()
            val state = checkNotNull(f.server.authorization.toUri().getQueryParameter("state"))
            val refusal = Identity.callback+"?"+Identity.form(mapOf("state" to state,"iss" to f.server.bootstrap.issuer,
                "error" to "access_denied"))
            f.controller.callback(refusal); f.idle()
            val denied = f.journal.snapshot()
            assertEquals(LoginPhase.NEEDS_REAUTH,denied.phase)
            assertEquals(browser.deviceId,denied.deviceId)
            assertNull(f.journal.readOfflineReauth(denied))
            advance.addAndGet(301_000)
            f.restart()
            assertFalse(f.controller.allowsConnect())
            assertEquals(paths,f.server.paths)
        }
    }

    @Test fun interruptedRefreshServerDenialCannotRestoreALiveSignedLeaseAfterRestart() {
        for (statusCode in listOf(401,403)) {
            val advance=AtomicLong()
            fixture(monotonicMillis={SystemClock.elapsedRealtime()+advance.get()}) { f ->
                f.server.policyReady=true
                f.server.shortAccess=true
                f.controller.callback(f.begin());f.idle()
                val ticket=f.controller.assignmentTicket()
                assertTrue(f.controller.beginAssignment(ticket,listOf(false)));f.idle()
                assertTrue(f.controller.finishAssignment(ticket,listOf(true),true));f.idle()
                val login=f.journal.snapshot()
                f.server.dropRefresh=true
                f.controller.retry(login.generation);f.idle()
                assertTrue(f.controller.allowsConnect())
                val interrupted=f.journal.snapshot()
                f.server.dropRefresh=false
                f.server.refreshStatus=statusCode
                f.controller.retry(login.generation);f.idle()
                val denied=f.journal.snapshot()
                assertEquals(LoginPhase.NEEDS_REAUTH,denied.phase)
                assertNull(denied.operation)
                assertEquals(login.deviceId,denied.deviceId)
                assertEquals(login.keyAlias,denied.keyAlias)
                assertEquals(listOf(checkNotNull(interrupted.operation).body,interrupted.operation!!.body),f.server.refreshBodies)
                assertEquals(if(statusCode==401)"REAUTHENTICATE" else "ACCESS_DENIED",f.controller.status().getString("reason"))
                assertFalse(f.controller.allowsConnect())
                advance.set(181_000)
                f.restart()
                assertFalse(f.controller.allowsConnect())
                assertNotEquals("REFRESH_REPLAY_EXPIRED",f.controller.status().getString("reason"))
            }
        }
    }

    @Test fun cachedSessionRefreshDenialInvalidatesTheWaitingConnect() = expiredConnectFixture(shortAccess = true) { f, advance ->
        val original = f.journal.snapshot()
        f.server.dropRefresh = true
        assertTrue(f.controller.pollProvisioning(original.generation)); f.idle()
        assertEquals(LoginPhase.REFRESHING, f.journal.snapshot().phase)
        val request = checkNotNull(f.controller.requestPolicyConnect(7))
        f.server.refreshStatus = 403
        f.server.clockAdvanceMs = advance.addAndGet(11_000)
        assertTrue(f.controller.pollProvisioning(original.generation)); f.idle()
        assertEquals("ACCESS_DENIED", f.controller.status().getString("reason"))
        assertEquals(LoginPhase.NEEDS_REAUTH, f.journal.snapshot().phase)
        assertFalse(f.controller.canRenewForConnect())
        assertFalse(f.controller.pollProvisioning(original.generation))
        assertFalse(f.controller.completePolicyConnect(7, request.id) { error("Denied session") })
        assertEquals(original.deviceId, f.journal.snapshot().deviceId)
        assertEquals(original.keyAlias, f.journal.snapshot().keyAlias)
    }

    @Test fun waitingConnectRejectsExpiredReceiptsNewVpnGenerationsAndPolicyDenial() = expiredConnectFixture { f, advance ->
        val vpnGeneration = 7L
        val expired = checkNotNull(f.controller.requestPolicyConnect(vpnGeneration))
        advance.addAndGet(60_000)
        assertEquals(expired.id, f.controller.requestPolicyConnect(vpnGeneration)?.id)
        advance.addAndGet(60_001)
        f.server.clockAdvanceMs = advance.get()
        assertNull(f.controller.pendingPolicyConnect(vpnGeneration))
        val superseded = checkNotNull(f.controller.requestPolicyConnect(vpnGeneration))
        assertNotEquals(expired.id, superseded.id)
        assertFalse(f.controller.completePolicyConnect(vpnGeneration + 1, superseded.id) { error("Obsolete generation") })
        val denied = checkNotNull(f.controller.requestPolicyConnect(vpnGeneration + 1))
        assertNull(f.controller.pendingPolicyConnect(vpnGeneration))
        assertEquals(denied.id, f.controller.pendingPolicyConnect(vpnGeneration + 1)?.id)
        val before = f.journal.snapshot()
        f.server.policyStatus = 403
        assertTrue(f.controller.pollProvisioning(f.journal.snapshot().generation)); f.idle()
        assertEquals(LoginPhase.NEEDS_REAUTH, f.journal.snapshot().phase)
        assertFalse(f.controller.canRenewForConnect())
        assertFalse(f.controller.allowsConnect())
        f.server.policyStatus = 200
        f.server.policyLifetimeMs = 3_600_000
        f.server.policyRevision = 2
        f.controller.callback(f.repeatLogin()); f.idle()
        assertTrue(f.controller.allowsConnect())
        assertEquals(before.deviceId, f.journal.snapshot().deviceId)
        assertTrue(f.journal.snapshot().reauthRevision > before.reauthRevision)
        assertFalse(f.controller.completePolicyConnect(vpnGeneration + 1, denied.id) { error("Denied policy") })
    }

    @Test fun waitingConnectCannotStartOnAValidatedCandidateBeforeAnActivePermitExists() = expiredConnectFixture { f, _ ->
        val vpnGeneration = 7L
        val request = checkNotNull(f.controller.requestPolicyConnect(vpnGeneration))
        f.server.policyLifetimeMs = 3_600_000
        f.server.policyRevision = 2
        f.server.engineTag = "replacement"
        assertTrue(f.controller.pollProvisioning(f.journal.snapshot().generation)); f.idle()
        val assignment = f.controller.status().getJSONObject("assignedPolicy")
        assertEquals("prepared", assignment.getString("phase"))
        assertFalse(f.controller.hasRenewedConnectPermit())
        assertTrue(assignment.getBoolean("candidateValidated"))
        assertFalse(assignment.getBoolean("runtimeAuthorized"))
        assertFalse(f.controller.completePolicyConnect(vpnGeneration, request.id) { error("Candidate only") })
    }

    @Test fun firstServiceTunnelRechecksTheAcceptedPermitAndPreservesSystemIsolation() = expiredConnectFixture { f, advance ->
        val generation = 7L
        val request = checkNotNull(f.controller.requestPolicyConnect(generation))
        f.server.policyLifetimeMs = 60_000
        f.server.policyRevision = 2
        assertTrue(f.controller.pollProvisioning(f.journal.snapshot().generation)); f.idle()
        var accepted = false
        assertTrue(f.controller.completePolicyConnect(generation, request.id) { accepted = true })
        assertTrue(accepted)
        val config = f.controller.assignedRuntime.config(f.journal.snapshot())
        val exact = Policy.hash(config)
        fun serviceAdmits(isolation: Boolean, hash: String?) =
            admitDeferredFirstTunnel(isolation, hash, f.controller::hasRenewedConnectPermit)
        assertTrue(serviceAdmits(false, exact))
        assertFalse(serviceAdmits(false, Policy.hash("different engine")))

        advance.addAndGet(61_000)
        assertFalse(serviceAdmits(false, null))
        assertFalse(serviceAdmits(false, exact))
        assertTrue(serviceAdmits(true, null))
        assertFalse(serviceAdmits(true, exact))
    }
    @Test fun lostCapabilityAckAndUnavailableEndpointKeepCurrentAssignmentAndStopStillWins()=fixture {f->
        f.server.policyReady=true;f.controller.callback(f.begin());f.idle();val first=f.journal.snapshot();f.legacyCache()
        f.server.capabilityStatus=503;f.controller.recover();f.idle()
        assertEquals("UNAVAILABLE",f.controller.status().getString("reason"));assertEquals(first.policyHash,f.journal.snapshot().policyHash)
        f.server.capabilityStatus=200;f.server.dropCapabilityAck=true;f.restart()
        assertEquals("TRANSPORT",f.controller.status().getString("reason"));assertEquals(1,f.server.capabilityBodies.size)
        f.restart();val after=f.journal.snapshot();assertEquals(first.policyHash,after.policyHash)
        assertEquals(1,f.server.capabilityBodies.size);assertEquals(first.deviceId,after.deviceId)
        val generation=after.generation;f.controller.cancel();f.idle()
        assertEquals(LoginPhase.SIGNED_OUT,f.journal.snapshot().phase);assertFalse(f.controller.pollProvisioning(generation))
    }
    @Test fun oldEnrollmentAckCreatesANewPersistedRequestAndPendingApprovalCanPoll()=fixture {f->
        f.server.dropEnrollment=true;f.controller.callback(f.begin());f.idle();f.controller.shutdownTest()
        val s=f.journal.snapshot();assertEquals(LoginPhase.ENROLLING,s.phase)
        val oldOp=IdentityOperation(s.operation!!.path,Canonical.encode(JsonObject(Identity.objectJSON(s.operation!!.body)+
            ("capabilities" to JsonArray(IdentityOperation.requiredCapabilities.map(::JsonPrimitive))))))
        f.journal.commit(s,s.copy(revision=s.revision+1,operation=oldOp))
        f.server.receipts.clear();f.server.enrollBodies.clear();f.server.capabilities.remove(s.thumbprint);f.server.capabilityVersions.remove(s.thumbprint)
        f.server.requireCapabilityApproval=true;f.server.holdCapabilities=true
        f.controller=LoginController.isolatedForTest(context,f.namespace,f.server,anchor=f.testTrustAnchor)
        f.controller.recover();f.idle();val pending=f.journal.snapshot()
        assertEquals(LoginPhase.ENROLLING,pending.phase);assertEquals("PENDING",f.controller.status().getString("reason"))
        assertEquals(oldOp.body,f.server.enrollBodies[0]);assertNotEquals(oldOp.body,pending.operation!!.body)
        assertEquals(pending.operation!!.body,f.server.enrollBodies[1]);assertEquals(s.keyAlias,pending.keyAlias)
        assertFalse(f.controller.pollProvisioning(pending.generation+1))
        f.server.holdCapabilities=false
        until {f.controller.pollProvisioning(pending.generation)};f.idle()
        val after=f.journal.snapshot();assertEquals(LoginPhase.PROVISIONING,after.phase)
        assertEquals(s.generation,after.generation);assertEquals(s.keyAlias,after.keyAlias)
        assertEquals(3,f.server.capabilityBodies.size);assertEquals(f.server.capabilityBodies[0],f.server.capabilityBodies[1])
        assertTrue(f.server.enrollBodies.drop(1).all{it==pending.operation!!.body})
    }
    @Test fun confirmedCapabilitiesSurviveRefreshAndCannotBecomePublicStatusMetadata()=fixture {f->
        f.server.policyReady=true;f.server.shortAccess=true;f.controller.callback(f.begin());f.idle()
        val posts=f.server.capabilityBodies.size
        f.restart()
        val s=f.journal.snapshot();val p=LoginPayload.decode(f.journal.readProtected(s),s)
        assertEquals(1L,s.sessionGeneration)
        assertEquals(IdentityOperation.legacyEnrollmentCapabilities.sorted(),p.advertisedCapabilities)
        assertTrue(f.journal.hasAdaptiveXMux(s))
        assertEquals(posts,f.server.capabilityBodies.size)
        val status=f.controller.status().toString();assertFalse(status.contains("advertisedCapabilities"));assertFalse(status.contains("overlay.credentials.v1"))
    }

    @Test fun bodyApprovalRestoresIndependentlyOfLegacyCredentials()=fixture { f ->
        f.server.policyReady=true
        f.server.capabilitySchemaHints=listOf("18/15")
        f.server.maximumCapabilityCount=17
        f.controller.callback(f.begin());f.idle()
        val before=f.journal.snapshot()
        val legacy=LoginPayload.decode(f.journal.readProtected(before),before)
        assertEquals(IdentityOperation.legacyEnrollmentCapabilities.sorted(),legacy.advertisedCapabilities)
        assertTrue(f.journal.hasAdaptiveXMux(before))
        assertFalse(f.journal.hasHTTPSBody(before))
        assertEquals(IdentityOperation.xmuxCapabilities.sorted(),f.server.capabilities.getValue(before.thumbprint).sorted())

        f.server.capabilitySchemaHints=listOf("19/16")
        f.server.maximumCapabilityCount=18
        f.server.capabilityBodies.clear()
        f.restart()
        val upgraded=f.journal.snapshot()
        assertEquals(1,f.server.capabilityBodies.size)
        assertTrue(f.journal.hasHTTPSBody(upgraded))
        assertFalse(f.journal.hasCellularDetection(upgraded))
        assertEquals(legacy,LoginPayload.decode(f.journal.readProtected(upgraded),upgraded))
        val directory=File(context.noBackupFilesDir,"login/${f.namespace}")
        val receipt=File(directory,"https-body.bin")
        receipt.writeBytes(File(directory,"adaptive-xmux.bin").readBytes())
        assertFalse(f.journal.hasHTTPSBody(upgraded))
        assertTrue(f.journal.hasAdaptiveXMux(upgraded))
        val reads=f.server.paths.count {it=="/v1/device/capabilities"}
        f.restart()
        val after=f.journal.snapshot()
        assertEquals(LoginPhase.POLICY_CACHED,after.phase)
        assertEquals(before.deviceId,after.deviceId)
        assertEquals(before.thumbprint,after.thumbprint)
        assertEquals(before.policyHash,after.policyHash)
        assertEquals(legacy,LoginPayload.decode(f.journal.readProtected(after),after))
        assertEquals(reads+1,f.server.paths.count {it=="/v1/device/capabilities"})
        assertEquals(1,f.server.capabilityBodies.size)
        assertTrue(f.journal.hasHTTPSBody(after))
        assertTrue(f.journal.hasAdaptiveXMux(after))
        assertFalse(f.controller.status().toString().contains(Policy.ROUTE_HTTPS_BODY))
    }

    @Test fun activeBodyPolicyWaitsForConfirmedCapabilityAfterReceiptDamage()=fixture { f ->
        val digest=Policy.hash("synthetic service response")
        f.server.bodyPolicyEngine="""{"outbounds":[{"type":"direct","tag":"local"}],"route":{"final":"local"},
            "route_checks":[{"outbound":"local","required":true,"checks":[{"method":"https_body",
            "target":"https://probe.example.invalid/ready","expected_body_sha256":"$digest"}]}]}"""
        f.server.policyReady=true
        f.controller.callback(f.begin());f.idle()
        val ticket=f.controller.assignmentTicket()
        assertTrue(f.controller.beginAssignment(ticket,listOf(false)));f.idle()
        assertTrue(f.controller.finishAssignment(ticket,listOf(true),true));f.idle()
        val before=f.journal.snapshot()
        val active=checkNotNull(checkNotNull(f.journal.readAssignment(before)).journal.active)
        val key=DeviceKey.open(before.keyAlias).publicKey.encoded
        assertTrue(f.controller.assignedRuntime.status(before).getBoolean("runtimeAuthorized"))
        assertTrue(f.journal.hasHTTPSBody(before))
        f.server.capabilityBodies.clear()
        val requests=f.server.paths.size
        fun retained(login:LoginIntent) {
            assertEquals(LoginPhase.POLICY_CACHED,login.phase)
            assertEquals(before.deviceId,login.deviceId)
            assertEquals(before.keyAlias,login.keyAlias)
            assertEquals(before.thumbprint,login.thumbprint)
            assertArrayEquals(key,DeviceKey.open(login.keyAlias).publicKey.encoded)
            assertEquals(before.policyHash,login.policyHash)
            val journal=checkNotNull(f.journal.readAssignment(login)).journal
            assertEquals("committed",journal.phase)
            assertEquals(active,journal.active)
            assertEquals(active,journal.lastGood)
            assertTrue(f.server.capabilityBodies.isEmpty())
            assertEquals(1,f.server.enrollBodies.size)
        }
        File(context.noBackupFilesDir,"login/${f.namespace}/https-body.bin").writeBytes(byteArrayOf(3))
        f.server.dropCapabilityRead=true
        f.restart()
        val offline=f.journal.snapshot()
        retained(offline)
        assertEquals("TRANSPORT",f.controller.status().getString("reason"))
        assertFalse(f.journal.hasHTTPSBody(offline))
        assertFalse(f.controller.assignedRuntime.status(offline).getBoolean("runtimeAuthorized"))
        assertFalse(f.controller.allowsConnect())
        fun reads()=f.server.paths.drop(requests).filter { it=="/v1/device/capabilities" || it=="/v1/device/policy" }
        assertEquals(listOf("/v1/device/capabilities"),reads())
        f.server.dropCapabilityRead=false
        f.restart()
        val restored=f.journal.snapshot()
        retained(restored)
        assertEquals(listOf("/v1/device/capabilities","/v1/device/capabilities","/v1/device/policy"),reads())
        assertTrue(f.journal.hasHTTPSBody(restored))
        assertTrue(f.controller.assignedRuntime.status(restored).getBoolean("runtimeAuthorized"))
        assertTrue(f.controller.allowsConnect())
    }

    @Test fun corruptAdaptiveApprovalKeepsLegacyCredentialsAndColdStartReobservesServerApproval()=fixture {f->
        f.server.policyReady=true
        f.controller.callback(f.begin());f.idle()
        f.server.capabilityBodies.clear()
        val before=f.journal.snapshot()
        val legacy=LoginPayload.decode(f.journal.readProtected(before),before)
        val approval=File(context.noBackupFilesDir,"login/${f.namespace}/adaptive-xmux.bin")
        assertTrue(f.journal.hasAdaptiveXMux(before))
        approval.writeBytes(byteArrayOf(1))
        assertFalse(f.journal.hasAdaptiveXMux(before))
        assertEquals(legacy,LoginPayload.decode(f.journal.readProtected(before),before))

        val reads=f.server.paths.count {it=="/v1/device/capabilities"}
        f.restart()
        val after=f.journal.snapshot()
        assertEquals(LoginPhase.POLICY_CACHED,after.phase)
        assertEquals(before.deviceId,after.deviceId)
        assertEquals(before.keyAlias,after.keyAlias)
        assertEquals(before.thumbprint,after.thumbprint)
        assertEquals(before.policyHash,after.policyHash)
        assertEquals(reads+1,f.server.paths.count {it=="/v1/device/capabilities"})
        assertTrue(f.server.capabilityBodies.isEmpty())
        assertTrue(f.journal.hasAdaptiveXMux(after))
        assertEquals(legacy,LoginPayload.decode(f.journal.readProtected(after),after))
    }

    @Test fun alreadyApprovedDetectorRestoresVersionOneWithoutChangingSealedCredentialWire()=fixture {f->
        f.server.policyReady=true
        f.controller.callback(f.begin());f.idle()
        f.server.capabilityBodies.clear()
        val before=f.journal.snapshot()
        val legacy=LoginPayload.decode(f.journal.readProtected(before),before)
        val directory=File(context.noBackupFilesDir,"login/${f.namespace}")
        val xmux=File(directory,"adaptive-xmux.bin")
        val detector=File(directory,"cellular-detection.bin")
        assertTrue(f.journal.hasAdaptiveXMux(before))
        assertFalse(f.journal.hasCellularDetection(before))

        f.server.capabilities[before.thumbprint]=IdentityOperation.supportedCapabilities+
            CapabilityNegotiation.CELLULAR_DETECTION
        f.server.capabilityVersions[before.thumbprint]=15
        assertTrue(xmux.delete())
        val reads=f.server.paths.count {it=="/v1/device/capabilities"}
        f.restart()
        val recovered=f.journal.snapshot()
        assertEquals(LoginPhase.POLICY_CACHED,recovered.phase)
        assertEquals(before.deviceId,recovered.deviceId)
        assertEquals(before.keyAlias,recovered.keyAlias)
        assertEquals(before.thumbprint,recovered.thumbprint)
        assertEquals(before.policyHash,recovered.policyHash)
        assertEquals(legacy,LoginPayload.decode(f.journal.readProtected(recovered),recovered))
        assertTrue(f.journal.hasAdaptiveXMux(recovered))
        assertTrue(f.journal.hasCellularDetection(recovered))
        assertEquals(reads+1,f.server.paths.count {it=="/v1/device/capabilities"})
        assertTrue(f.server.capabilityBodies.isEmpty())

        detector.writeBytes(byteArrayOf(2))
        f.restart()
        val same=f.journal.snapshot()
        assertTrue(f.journal.hasAdaptiveXMux(same))
        assertFalse(f.journal.hasCellularDetection(same))
        assertEquals(legacy,LoginPayload.decode(f.journal.readProtected(same),same))
        assertEquals(reads+1,f.server.paths.count {it=="/v1/device/capabilities"})
        assertTrue(f.server.capabilityBodies.isEmpty())
    }

    private fun legacySignedXmuxEngine(): String {
        val config = org.json.JSONObject(ManagedAdaptiveRoutesFairnessTest().config(choices=1, groupCount=1))
        val adaptive = config.getJSONObject("adaptive_routes")
        val catalogue = org.json.JSONObject(Policy.utf8(Policy.decode64(adaptive.getString("catalogueB64"))))
        val tag = catalogue.keys().asSequence().single()
        catalogue.put(tag, org.json.JSONObject().put("type", "vless").put("tag", tag)
            .put("server", "proxy.example.invalid").put("server_port", 443)
            .put("uuid", "11111111-2222-4333-8444-555555555555")
            .put("transport", org.json.JSONObject().put("type", "xhttp").put("xmux", org.json.JSONObject())))
        adaptive.put("catalogueB64", Identity.encode(Canonical.encode(Canonical.parse(catalogue.toString())).toByteArray()))
        return config.toString()
    }

    private fun detectorGrant() = org.json.JSONObject("""{"control":{"address":"8.8.8.8","hostname":"control.example.invalid","port":443,"path":"/probe"},"comparisons":[{"address":"1.1.1.1","hostname":"one.example.invalid","port":443,"path":"/probe"},{"address":"9.9.9.9","hostname":"two.example.invalid","port":443,"path":"/probe"}]}""")

    @Test fun signedXmuxAssignmentSurvivesFailedDetectorReceiptAndRestoresInOrder()=fixture { f ->
        val legacyEngine = legacySignedXmuxEngine()
        f.server.xmuxPolicyEngine = legacyEngine
        f.server.policyReady = true
        f.controller.callback(f.begin());f.idle()
        val ticket = f.controller.assignmentTicket()
        assertTrue(f.controller.beginAssignment(ticket, listOf(false)));f.idle()
        assertTrue(f.controller.finishAssignment(ticket, listOf(true), true));f.idle()
        val before = f.journal.snapshot()
        val original = checkNotNull(f.journal.readAssignment(before))
        assertEquals("committed", original.journal.phase)
        f.server.capabilityBodies.clear()
        val wire = f.journal.readProtected(before)
        val oldTime = checkNotNull(original.time)
        val signed = Policy.verifyBound(checkNotNull(original.journal.active), f.server.bootstrap.roots,
            before.deviceId, before.thumbprint, oldTime.window(oldTime.boot, SystemClock.elapsedRealtime()).upperMs).payload
        assertTrue(Policy.ROUTE_XHTTP_XMUX in signed.requiredCapabilities)
        assertFalse(Policy.CELLULAR_DETECTION in signed.requiredCapabilities)
        val directory = File(context.noBackupFilesDir, "login/${f.namespace}")
        val xmux = File(directory, "adaptive-xmux.bin")
        val xmuxWire = xmux.readBytes()
        val detector = File(directory, "cellular-detection.bin")
        assertFalse(f.journal.hasCellularDetection(before))
        assertTrue(detector.mkdir())
        val blocker = File(detector, "blocked").apply { writeText("synthetic") }

        fun oldStillAuthorized(login: LoginIntent, detectorApproved: Boolean = false) {
            assertEquals(before.deviceId, login.deviceId)
            assertEquals(before.keyAlias, login.keyAlias)
            assertEquals(before.thumbprint, login.thumbprint)
            assertEquals(before.sessionGeneration, login.sessionGeneration)
            assertEquals(before.protectedHash, login.protectedHash)
            assertEquals(wire, f.journal.readProtected(login))
            assertTrue(f.journal.hasAdaptiveXMux(login))
            assertEquals(detectorApproved, f.journal.hasCellularDetection(login))
            assertArrayEquals(xmuxWire, xmux.readBytes())
            val assignment = checkNotNull(f.journal.readAssignment(login))
            assertEquals(original.journal.active, assignment.journal.active)
            assertEquals(original.journal.lastGood, assignment.journal.lastGood)
            assertTrue(f.controller.assignedRuntime.status(login).getBoolean("runtimeAuthorized"))
        }

        f.server.capabilities[before.thumbprint] = IdentityOperation.supportedCapabilities + Policy.CELLULAR_DETECTION
        f.server.capabilityVersions[before.thumbprint] = 15
        f.server.cellularPolicyEngine = org.json.JSONObject(legacyEngine).put("cellular_detection", detectorGrant()).toString()
        f.server.policyRevision++
        val requestCount = f.server.paths.size
        f.controller.retry(before.generation);f.idle()
        val failed = f.journal.snapshot()
        assertEquals(LoginPhase.POLICY_CACHED, failed.phase)
        assertEquals("CONFLICT", f.controller.status().getString("reason"))
        assertEquals(before.policyHash, failed.policyHash)
        oldStillAuthorized(failed)
        assertEquals(listOf("/v1/device/policy", "/v1/device/capabilities"),
            f.server.paths.drop(requestCount).filter { it in setOf("/v1/device/policy", "/v1/device/capabilities") })
        assertEquals(listOf(false), f.server.cellularPolicyReads)
        assertTrue(f.server.capabilityBodies.isEmpty())

        f.restart()
        val restarted = f.journal.snapshot()
        assertEquals(before.policyHash, restarted.policyHash)
        oldStillAuthorized(restarted)
        assertTrue(f.server.cellularPolicyReads.all { !it })
        assertTrue(blocker.delete())
        assertTrue(detector.delete())
        val readCount = f.server.cellularPolicyReads.size
        f.controller.retry(restarted.generation);f.idle()
        val recovered = f.journal.snapshot()
        oldStillAuthorized(recovered, detectorApproved=true)
        assertEquals(listOf(false, true), f.server.cellularPolicyReads.drop(readCount))
        assertTrue(f.server.capabilityBodies.isEmpty())
        assertTrue(f.controller.assignedRuntime.status(recovered).getBoolean("candidateValidated"))
    }

    private fun Fixture.prepareMarkedCellularReauthentication(alreadyApproved: Boolean): Pair<LoginIntent, AssignmentState> {
        server.policyReady = true
        controller.callback(begin());idle()
        server.capabilityBodies.clear()
        val original = controller.assignmentTicket()
        assertTrue(controller.beginAssignment(original, listOf(false)));idle()
        assertTrue(controller.finishAssignment(original, listOf(true), true));idle()
        val before = journal.snapshot()
        val baseline = checkNotNull(journal.readAssignment(before))
        assertFalse(journal.hasCellularDetection(before))
        assertTrue(journal.hasAdaptiveXMux(before))
        server.policyStatus = 409
        server.policyProblem = "reauthentication_required"
        controller.retry(before.generation);idle()
        assertEquals(LoginPhase.NEEDS_REAUTH, journal.snapshot().phase)
        server.policyStatus = 200
        server.policyRevision++
        if (alreadyApproved) {
            server.capabilities[before.thumbprint] = IdentityOperation.supportedCapabilities + Policy.CELLULAR_DETECTION
            server.capabilityVersions[before.thumbprint] = 15
        }
        server.cellularPolicyEngine = org.json.JSONObject(ManagedAdaptiveRoutesFairnessTest().config(choices=1, groupCount=1))
            .put("cellular_detection", detectorGrant()).toString()
        return before to baseline
    }

    @Test fun reauthenticationRecoversApprovedCellularReceiptAndCommitsMarkedPolicy()=fixture { f ->
        val (before) = f.prepareMarkedCellularReauthentication(alreadyApproved=true)
        val originalKey = DeviceKey.open(before.keyAlias).publicKey.encoded
        val originalSession = f.server.sessions.getValue(before.thumbprint)
        val requestCount = f.server.paths.size
        f.controller.callback(f.repeatLogin());f.idle()
        val after = f.journal.snapshot()
        assertEquals(LoginPhase.POLICY_CACHED, after.phase)
        assertEquals(before.generation, after.generation)
        assertTrue(after.reauthRevision > before.reauthRevision)
        assertEquals(before.deviceId, after.deviceId)
        assertEquals(before.keyAlias, after.keyAlias)
        assertEquals(before.thumbprint, after.thumbprint)
        assertArrayEquals(originalKey, DeviceKey.open(after.keyAlias).publicKey.encoded)
        assertTrue(originalSession.accessToken != f.server.sessions.getValue(after.thumbprint).accessToken)
        assertEquals(setOf(before.thumbprint), f.server.activeKeys)
        val protected = LoginPayload.decode(f.journal.readProtected(after), after)
        assertEquals(16, protected.advertisedCapabilities?.size)
        assertTrue(f.journal.hasAdaptiveXMux(after))
        assertTrue(f.journal.hasCellularDetection(after))
        assertEquals(listOf(false, true), f.server.cellularPolicyReads)
        assertEquals(listOf("/v1/device/policy", "/v1/device/capabilities", "/v1/device/policy"),
            f.server.paths.drop(requestCount).filter { it in setOf("/v1/device/policy", "/v1/device/capabilities") })
        assertTrue(f.server.capabilityBodies.isEmpty())
        val replay=Identity.objectJSON(f.server.enrollBodies.last()).getValue("capabilities").jsonArray
        assertEquals((IdentityOperation.supportedCapabilities+Policy.CELLULAR_DETECTION).sorted(),
            replay.map { it.jsonPrimitive.content })
        assertTrue(f.controller.assignedRuntime.status(after).getBoolean("candidateValidated"))

        val candidate = f.controller.assignmentTicket()
        assertTrue(f.controller.beginAssignment(candidate, listOf(false)));f.idle()
        assertTrue(f.controller.finishAssignment(candidate, listOf(true), true));f.idle()
        val committed = f.journal.snapshot()
        val assignment = checkNotNull(f.journal.readAssignment(committed))
        assertEquals("committed", assignment.journal.phase)
        val binding = checkNotNull(f.controller.assignedRuntime.adaptiveBinding(committed, assignment.journal.active,
            f.controller.assignmentTicket()))
        assertEquals(2L, binding.revision)
        assertEquals("control.example.invalid", checkNotNull(binding.cellularDetection).control.hostname)
    }

    @Test fun reauthenticationWithUnapprovedCellularHeadKeepsPriorAssignment()=fixture { f ->
        val (before, oldAssignment) = f.prepareMarkedCellularReauthentication(alreadyApproved=false)
        val requestCount = f.server.paths.size
        f.controller.callback(f.repeatLogin());f.idle()
        val after = f.journal.snapshot()
        assertEquals(LoginPhase.PROVISIONING, after.phase)
        assertEquals("CONFLICT", f.controller.status().getString("reason"))
        assertEquals(before.deviceId, after.deviceId)
        assertEquals(before.keyAlias, after.keyAlias)
        assertEquals(before.thumbprint, after.thumbprint)
        assertFalse(f.journal.hasCellularDetection(after))
        assertTrue(f.journal.hasAdaptiveXMux(after))
        assertEquals(oldAssignment, f.journal.readAssignment(after))
        assertEquals(listOf(false), f.server.cellularPolicyReads)
        assertEquals(listOf("/v1/device/policy", "/v1/device/capabilities"),
            f.server.paths.drop(requestCount).filter { it in setOf("/v1/device/policy", "/v1/device/capabilities") })
        assertTrue(f.server.capabilityBodies.isEmpty())
        assertFalse(f.controller.assignedRuntime.status(after).getBoolean("runtimeAuthorized"))
    }

    @Test fun administrationEntryUsesTrustedMetadataAndCannotOutliveItsLoginGeneration()=fixture(controlPanelOrigin="https://control.example.invalid") {f->
        assertNull(f.controller.adminPanelUrl(f.journal.snapshot().generation))
        f.server.policyReady=true;f.controller.callback(f.begin());f.idle()
        val generation=f.journal.snapshot().generation
        assertNull(f.controller.adminPanelUrl(generation))
        assertTrue(f.controller.pollAdminPanel(generation));f.idle()
        assertNull(f.controller.adminPanelUrl(generation))
        assertFalse(f.controller.pollAdminPanel(generation))
        f.server.panelGrant=true;f.restart()
        assertNull(f.controller.adminPanelUrl(generation))
        assertTrue(f.controller.pollAdminPanel(generation));f.idle()
        val login=f.journal.snapshot()
        val target="https://control.example.invalid/#device=${login.deviceId}"
        assertEquals(target,f.controller.adminPanelUrl(generation))
        val requests=f.server.paths.toList()
        assertEquals(target,f.controller.adminPanelUrl(generation))
        assertEquals(requests,f.server.paths)
        val status=f.controller.status().toString()
        assertFalse(status.contains(login.deviceId));assertFalse(status.contains("#device="))
        assertNull(f.controller.adminPanelUrl(generation+1))
        assertTrue(f.controller.status().getBoolean("controlPanelAvailable"))
        f.controller.cancel()
        assertNull(f.controller.adminPanelUrl(generation));f.idle()
        assertFalse(f.controller.status().optBoolean("controlPanelAvailable"))
    }
    @Test fun expiredAdministrativeGrantCannotLaunchOfflineOrSurviveExplicitDenial() {
        val advance=AtomicLong()
        fixture(controlPanelOrigin="https://control.example.invalid",
            monotonicMillis={SystemClock.elapsedRealtime()+advance.get()}) {f->
            f.server.policyReady=true;f.server.panelGrant=true;f.controller.callback(f.begin());f.idle()
            val generation=f.journal.snapshot().generation
            assertTrue(f.controller.pollAdminPanel(generation));f.idle()
            assertNotNull(f.controller.adminPanelUrl(generation))
            val requests=f.server.paths.toList()
            advance.set(61_000)
            assertNull(f.controller.adminPanelUrl(generation))
            assertFalse(f.controller.status().getBoolean("controlPanelAvailable"))
            assertEquals(requests,f.server.paths)
            f.server.clockAdvanceMs=advance.get();f.server.panelGrant=false
            assertTrue(f.controller.pollAdminPanel(generation));f.idle()
            assertNull(f.controller.adminPanelUrl(generation))
            assertFalse(f.controller.status().getBoolean("controlPanelAvailable"))
        }
    }
    @Test fun olderIdentityServerKeepsAdministrationHiddenWithoutChangingLogin()=fixture(controlPanelOrigin="https://control.example.invalid") {f->
        f.server.panelStatus=404;f.server.policyReady=true;f.controller.callback(f.begin());f.idle()
        val login=f.journal.snapshot()
        assertTrue(f.controller.pollAdminPanel(login.generation));f.idle()
        assertNull(f.controller.adminPanelUrl(login.generation))
        assertEquals(login,f.journal.snapshot())
    }
    @Test fun cancelledPrequeuePanelDiscoveryCannotExposeOldGenerationTarget() {
        val pause=AtomicBoolean();val entered=CountDownLatch(1);val release=CountDownLatch(1)
        fixture(beforeQueue={if(pause.compareAndSet(true,false)) {entered.countDown();check(release.await(5,TimeUnit.SECONDS))}},
            controlPanelOrigin="https://control.example.invalid") {f->
            f.server.policyReady=true;f.server.panelGrant=true;f.controller.callback(f.begin());f.idle()
            val generation=f.journal.snapshot().generation
            val requests=f.server.paths.count {it=="/v1/device/control-panel"}
            val caller=java.util.concurrent.Executors.newSingleThreadExecutor()
            try {
                pause.set(true)
                val polling=caller.submit<Boolean> {f.controller.pollAdminPanel(generation)}
                assertTrue(entered.await(3,TimeUnit.SECONDS))
                assertTrue(f.controller.status().getBoolean("busy"))
                assertNull(f.controller.adminPanelUrl(generation))
                f.controller.cancel()
                assertNull(f.controller.adminPanelUrl(generation))
                release.countDown();assertTrue(polling.get(5,TimeUnit.SECONDS));f.idle()
                assertEquals(LoginPhase.SIGNED_OUT,f.journal.snapshot().phase)
                assertNull(f.controller.adminPanelUrl(generation));assertNull(f.controller.adminPanelUrl(generation+1))
                assertEquals(requests,f.server.paths.count {it=="/v1/device/control-panel"})
            } finally {release.countDown();caller.shutdownNow();check(caller.awaitTermination(5,TimeUnit.SECONDS))}
        }
    }
    @Test fun legacyBootstrapDoesNotInventAnAdministrationAddress()=fixture {f->
        f.server.policyReady=true;f.controller.callback(f.begin());f.idle()
        assertNull(f.controller.adminPanelUrl(f.journal.snapshot().generation))
        assertFalse(f.controller.status().getBoolean("controlPanelAvailable"))
    }
    @Test fun pendingPollFencesStaleGenerationAndCannotReviveLogout() {
        val pause=AtomicBoolean();val entered=CountDownLatch(1);val release=CountDownLatch(1)
        fixture(beforeQueue={if(pause.compareAndSet(true,false)) {entered.countDown();check(release.await(5,TimeUnit.SECONDS))}}) {f->
            f.controller.callback(f.begin());f.idle()
            val generation=f.journal.snapshot().generation
            assertEquals(LoginPhase.PROVISIONING,f.journal.snapshot().phase)
            assertFalse(f.controller.pollProvisioning(generation+1));assertFalse(f.controller.pollProvisioning(generation))
            val requests=f.server.paths.count {it=="/v1/device/policy"}
            val caller=java.util.concurrent.Executors.newSingleThreadExecutor()
            try {
                pause.set(true)
                val polling=caller.submit {until {f.controller.pollProvisioning(generation)}}
                assertTrue(entered.await(12,TimeUnit.SECONDS));assertTrue(f.controller.status().getBoolean("busy"))
                assertFalse(f.controller.pollProvisioning(generation))
                f.controller.cancel();release.countDown();polling.get(10,TimeUnit.SECONDS);f.idle()
                assertEquals(LoginPhase.SIGNED_OUT,f.journal.snapshot().phase)
                assertFalse(f.controller.pollProvisioning(generation))
                assertEquals(requests,f.server.paths.count {it=="/v1/device/policy"})
            } finally {release.countDown();caller.shutdownNow()}
        }
    }
    @Test fun acceptedCommandIsBusyBeforeExecutorAdmissionAndCancellationDrainsItExactlyOnce() {
        val pause=java.util.concurrent.atomic.AtomicBoolean()
        val entered=CountDownLatch(1);val release=CountDownLatch(1)
        fixture(beforeQueue={if(pause.get()) {entered.countDown();check(release.await(5,TimeUnit.SECONDS))}}) {f->
            val caller=java.util.concurrent.Executors.newSingleThreadExecutor()
            try {
                pause.set(true);val accepted=caller.submit {f.controller.start(0)}
                assertTrue(entered.await(3,TimeUnit.SECONDS))
                assertTrue(f.controller.status().getBoolean("busy"))
                val ticket = Identity.hash("synthetic telemetry consent".toByteArray())
                assertFalse(kotlinx.coroutines.runBlocking { f.controller.deliverStoppedTelemetry(ticket) })
                assertThrows(IllegalArgumentException::class.java) {f.controller.start(0)}
                f.controller.cancel();assertTrue(f.controller.status().getBoolean("busy"))
                pause.set(false);release.countDown();accepted.get(3,TimeUnit.SECONDS);f.idle()
                assertEquals(LoginPhase.SIGNED_OUT,f.journal.snapshot().phase)
                assertEquals(0L,f.journal.snapshot().generation)
                assertFalse(f.controller.status().getBoolean("busy"));assertFalse(f.controller.status().getBoolean("browserReady"))
                // A cancelled pre-queue command does not poison the next admitted generation.
                f.begin();assertEquals(LoginPhase.BROWSER,f.journal.snapshot().phase)
            } finally {pause.set(false);release.countDown();caller.shutdownNow()}
        }
    }
    @Test fun fullQueueAndDiscardedCommandsCannotRemainBusyOrRunAfterCancellation() = fixture {f->
        f.server.holdEnrollment=true;f.controller.callback(f.begin())
        assertTrue(f.server.enrollmentEntered.await(10,TimeUnit.SECONDS))
        val generation=f.journal.snapshot().generation
        f.controller.retry(generation)
        assertThrows(java.util.concurrent.RejectedExecutionException::class.java) {f.controller.retry(generation)}
        assertTrue(f.controller.status().getBoolean("busy"))
        f.controller.cancel();f.server.holdEnrollment=false;f.server.release.countDown();f.idle()
        assertEquals(LoginPhase.SIGNED_OUT,f.journal.snapshot().phase)
        assertEquals(1,f.server.enrollBodies.size);assertFalse(f.controller.status().getBoolean("busy"))
        f.controller.callback(f.begin());f.idle()
        assertEquals(LoginPhase.PROVISIONING,f.journal.snapshot().phase)
        assertTrue(f.journal.snapshot().tombstones.isEmpty());assertEquals(1,f.server.activeKeys.size)
    }
    @Test fun actualControllerRegistersOnceAcrossRestartAndRevokesBeforeDeletingItsKey() = fixture {f->
        f.controller.callback(f.begin());f.idle()
        val s=f.journal.snapshot();assertEquals(LoginPhase.PROVISIONING,s.phase);assertEquals(1,f.server.receipts.size)
        assertFalse(f.controller.allowsConnect())
        f.restart();assertEquals(s,f.journal.snapshot());assertEquals(1,f.server.enrollBodies.size)
        f.controller.cancel();f.idle()
        assertTrue(f.server.activeKeys.isEmpty());assertTrue(f.journal.snapshot().tombstones.isEmpty())
        assertThrows(IllegalStateException::class.java) {DeviceKey.open(s.keyAlias)}
        val out=f.controller.accountStatus()
        assertEquals("SIGNED_OUT",out.getString("phase"))
        assertEquals("REVOKED",out.getString("unlinkResult"))
        assertEquals(0,out.getInt("cleanupPending"))
        assertFalse(f.controller.status().has("unlinkResult"))
        assertFalse(f.controller.loginReadStatus().has("unlinkResult"))
        f.restart()
        assertEquals(out.getLong("generation"),f.controller.accountStatus().getLong("generation"))
        assertFalse(f.controller.accountStatus().has("unlinkResult"))
    }
    @Test fun lostUnlinkReplyIsNotConfirmationAndAnotherOwnerSeesNoCleanup() = fixture {f->
        assertFalse(f.controller.accountStatus().has("unlinkResult"))
        f.controller.callback(f.begin());f.idle()
        val first=f.journal.snapshot()
        f.server.holdRevoke=true
        f.server.dropRevokeReply=true
        assertTrue(f.controller.cancelReviewed(first.generation,first.revision) {})
        try {
            assertTrue(f.server.revokeEntered.await(10,TimeUnit.SECONDS))
            val retiring=f.controller.accountStatus()
            assertEquals("RETIRING",retiring.getString("phase"))
            assertFalse(retiring.has("unlinkResult"))
        } finally {
            f.server.holdRevoke=false
            f.server.releaseRevoke.countDown()
        }
        f.idle()
        assertTrue(f.server.activeKeys.isEmpty())
        val out=f.controller.accountStatus()
        assertEquals("SIGNED_OUT",out.getString("phase"))
        assertEquals("LOCAL_ONLY",out.getString("unlinkResult"))
        assertEquals(1,out.getInt("cleanupPending"))
        assertFalse(out.toString().contains(first.ownerTag))
        assertFalse(out.toString().contains(first.thumbprint))

        f.server.subject="synthetic-other-owner"
        val callback=f.begin()
        assertFalse(f.controller.accountStatus().has("unlinkResult"))
        assertEquals(0,f.controller.status().getInt("cleanupPending"))
        f.controller.callback(callback);f.idle()
        val second=f.journal.snapshot()
        assertEquals(LoginPhase.PROVISIONING,second.phase)
        assertNotEquals(first.ownerTag,second.ownerTag)
        assertTrue(second.tombstones==listOf(RegistrationTombstone(first.ownerTag,first.thumbprint)))
        assertFalse(f.controller.accountStatus().has("unlinkResult"))
        assertEquals(0,f.controller.accountStatus().getInt("cleanupPending"))
        assertFalse(f.server.paths.contains("/v1/identity/devices/revoke"))
        f.controller.cancel();f.idle()
        assertEquals("REVOKED",f.controller.accountStatus().getString("unlinkResult"))
        assertEquals(0,f.controller.status().getInt("cleanupPending"))
        assertTrue(f.journal.snapshot().tombstones==second.tombstones)
        f.restart()
        assertFalse(f.controller.accountStatus().has("unlinkResult"))
        assertEquals(0,f.controller.status().getInt("cleanupPending"))
        f.begin()
        assertFalse(f.controller.accountStatus().has("unlinkResult"))
        f.controller.cancel();f.idle()
        assertFalse(f.controller.accountStatus().has("unlinkResult"))
        f.restart()
        assertFalse(f.controller.accountStatus().has("unlinkResult"))
    }
    @Test fun expiredPublicationReceiptRequiresReauthenticationInsteadOfPermanentProvisioning()=fixture {f->
        f.server.policyStatus=409;f.server.policyProblem="reauthentication_required"
        f.controller.callback(f.begin());f.idle()
        val current=f.journal.snapshot();assertEquals(LoginPhase.NEEDS_REAUTH,current.phase)
        assertFalse(f.controller.pollProvisioning(current.generation))
        assertFalse(f.controller.allowsConnect());assertFalse(f.controller.status().getBoolean("busy"))
    }
    @Test fun missingRegisteredKeyBlocksCachedPolicyAndEnrollmentAfterRestart() =
        verifyRegisteredKeyLoss(replace=false)

    @Test fun replacedRegisteredKeyBlocksReauthenticationAndEnrollmentAfterRestart() =
        verifyRegisteredKeyLoss(replace=true)

    @Test fun missingRegisteredKeyRequiresExplicitLogoutAndFreshOwnerEnrollmentBeforePolicy() =
        verifyRegisteredKeyLoss(replace=false) { f, old ->
            val oldAuthorization = f.server.authorization.toUri()
            val oldSession = f.server.sessions.getValue(old.thumbprint)
            val oldPolicy = checkNotNull(f.journal.readAssignment(old)?.journal?.active)
            val start = f.server.paths.size
            f.controller.cancel(); f.idle()
            val signedOut = f.journal.snapshot()
            assertEquals(LoginPhase.SIGNED_OUT, signedOut.phase)
            assertTrue(signedOut.deviceId.isEmpty() && signedOut.keyAlias.isEmpty() && signedOut.policyHash.isEmpty())
            assertTrue(signedOut.tombstones == listOf(RegistrationTombstone(old.ownerTag, old.thumbprint)))
            assertTrue(f.server.activeKeys == setOf(old.thumbprint))
            assertEquals(start, f.server.paths.size)
            val directory = File(context.noBackupFilesDir, "login/${f.namespace}")
            assertFalse(File(directory, "protected.bin").exists())
            assertFalse(File(directory, "assignment.bin").exists())

            f.restart()
            f.server.policyReady = false
            val callback = f.begin()
            val browser = f.journal.snapshot()
            assertEquals(LoginPhase.BROWSER, browser.phase)
            assertTrue(browser.generation > old.generation && browser.deviceId.isEmpty())
            assertTrue(browser.keyAlias != old.keyAlias && browser.thumbprint != old.thumbprint)
            assertTrue(browser.thumbprint == Identity.thumbprint(DeviceKey.open(browser.keyAlias).publicKey))
            assertTrue(browser.tombstones == signedOut.tombstones)
            assertFalse(f.controller.allowsConnect())
            val authorization = f.server.authorization.toUri()
            for (name in listOf("state", "nonce", "code_challenge")) {
                assertTrue(checkNotNull(authorization.getQueryParameter(name)) != checkNotNull(oldAuthorization.getQueryParameter(name)))
            }
            assertTrue(f.server.activeKeys == setOf(old.thumbprint))
            assertEquals(1, f.server.enrollBodies.size)
            f.controller.callback(callback); f.idle()
            val pending = f.journal.snapshot()
            assertEquals(LoginPhase.PROVISIONING, pending.phase)
            assertTrue(pending.ownerTag == old.ownerTag && pending.tombstones.isEmpty())
            assertTrue(pending.thumbprint == browser.thumbprint && pending.keyAlias == browser.keyAlias)
            assertTrue(pending.deviceId.isNotEmpty() && pending.deviceId != old.deviceId)
            assertTrue(f.server.activeKeys == setOf(pending.thumbprint))
            assertEquals(2, f.server.enrollBodies.size)
            val calls = f.server.paths.drop(start)
            val exchange = calls.indexOfFirst { it.endsWith("/protocol/openid-connect/token") }
            val cleanup = calls.indexOf("/v1/identity/devices/revoke")
            val enroll = calls.indexOf("/v1/devices/enroll")
            assertTrue(exchange >= 0 && exchange < cleanup && cleanup < enroll && enroll < calls.indexOf("/v1/device/policy"))
            assertEquals(1, calls.count { it == "/v1/identity/devices/revoke" })
            val fresh = checkNotNull(LoginPayload.decode(f.journal.readProtected(pending), pending).session).session
            assertTrue(fresh.deviceId == pending.deviceId && fresh == f.server.sessions.getValue(pending.thumbprint))
            val previousValues = setOf(oldSession.accessToken, oldSession.refreshToken, oldSession.nonce)
            val newValues = setOf(fresh.accessToken, fresh.refreshToken, fresh.nonce)
            assertTrue(newValues.size == 3 && newValues.none { it in previousValues })
            assertTrue(pending.policyHash.isEmpty())
            assertNull(f.journal.readAssignment(pending))
            assertFalse(f.controller.allowsConnect())

            f.server.policyReady = true
            f.controller.retry(pending.generation); f.idle()
            assertEquals(LoginPhase.POLICY_CACHED, f.journal.snapshot().phase)
            val ticket = f.controller.assignmentTicket()
            assertTrue(f.controller.beginAssignment(ticket, listOf(false))); f.idle()
            assertTrue(f.controller.finishAssignment(ticket, listOf(true), true)); f.idle()
            f.restart()
            val restored = f.journal.snapshot()
            assertTrue(restored.thumbprint == pending.thumbprint && restored.deviceId == pending.deviceId)
            assertTrue(restored.tombstones.isEmpty() && f.server.activeKeys == setOf(pending.thumbprint))
            assertThrows(IllegalStateException::class.java) { DeviceKey.open(old.keyAlias) }
            assertEquals(2, f.server.enrollBodies.size)
            val state = checkNotNull(f.journal.readAssignment(restored))
            assertEquals("committed", state.journal.phase)
            val clock = checkNotNull(state.time)
            val at = clock.window(clock.boot, SystemClock.elapsedRealtime()).upperMs
            val active = checkNotNull(state.journal.active)
            val roots = f.server.bootstrap.roots
            Policy.verifyBound(active, roots, restored.deviceId, restored.thumbprint, at)
            assertThrows(IllegalArgumentException::class.java) { Policy.verifyBound(oldPolicy, roots, restored.deviceId, restored.thumbprint, at) }
            assertThrows(IllegalArgumentException::class.java) { Policy.verifyBound(active, roots, restored.deviceId, old.thumbprint, at) }
            assertTrue(f.controller.allowsConnect())
        }

    private fun verifyRegisteredKeyLoss(replace:Boolean, afterLoss:((Fixture, LoginIntent)->Unit)?=null)=fixture {f->
        // Own a newly allocated AndroidKeyStore entry. Never select a deletion target from disk.
        val initial=f.journal.snapshot()
        check(f.namespace.startsWith("test-") && initial.phase==LoginPhase.SIGNED_OUT && initial.keyAlias.isEmpty())
        val owned=DeviceKey.create()
        val reserved=try {
            f.journal.commit(initial,LoginRecovery.reserve(initial,initial.generation,f.server.bootstrap,owned.alias))
        } catch(e:Throwable) {
            owned.delete();throw e
        }
        // Once committed, fixture cleanup also owns the alias if an assertion fails.
        val original=Identity.thumbprint(owned.publicKey)
        f.controller.recover();f.idle()
        f.server.policyReady=true;f.controller.callback(f.firstCallback(reserved.generation));f.idle()
        val staged=f.controller.assignmentTicket()
        assertTrue(f.controller.beginAssignment(staged,listOf(false)));f.idle()
        assertTrue(f.controller.finishAssignment(staged,listOf(true),true));f.idle()
        assertTrue(f.controller.allowsConnect())
        if(replace) {
            f.server.policyStatus=409;f.server.policyProblem="reauthentication_required"
            f.controller.retry(reserved.generation);f.idle()
        }
        val before=f.journal.snapshot()
        assertEquals(if(replace) LoginPhase.NEEDS_REAUTH else LoginPhase.POLICY_CACHED,before.phase)
        check(before.keyAlias==owned.alias && before.thumbprint==original && before.deviceId.isNotEmpty())
        val protectedPayload=f.journal.readProtected(before)
        val requests=f.server.paths.size
        assertEquals(1,f.server.enrollBodies.size)
        owned.delete()
        val replacement=if(replace) Identity.thumbprint(DeviceKey.create(owned.alias).publicKey) else null
        check(replacement!=original)

        fun assertFenced() {
            assertTrue(before==f.journal.snapshot())
            assertTrue(protectedPayload==f.journal.readProtected(before))
            val status=f.controller.status()
            assertEquals("LOGIN_UNAVAILABLE",status.getString("reason"))
            assertFalse(status.getBoolean("browserReady"))
            assertFalse(f.controller.allowsConnect())
            val policy=status.getJSONObject("assignedPolicy")
            assertFalse(policy.getBoolean("runtimeAuthorized"))
            assertFalse(policy.getBoolean("candidateValidated"))
            assertEquals(requests,f.server.paths.size)
            assertEquals(1,f.server.enrollBodies.size)
            if(replacement==null) assertThrows(IllegalStateException::class.java){DeviceKey.open(owned.alias)}
            else assertTrue(Identity.thumbprint(DeviceKey.open(owned.alias).publicKey)==replacement)
        }
        f.restart();assertFenced()
        f.controller.retry(before.generation);f.idle();assertFenced()
        assertThrows(IllegalArgumentException::class.java){f.controller.start(before.generation)}
        if(replace) {
            assertTrue(f.controller.startReauthentication(before.generation,before.revision));f.idle()
        }
        assertFenced()
        afterLoss?.invoke(f,before)
    }
    @Test fun repeatKeycloakLoginKeepsDevicePolicyAndFencesPreviousResults()=fixture {f->
        f.server.policyReady=true;f.controller.callback(f.begin());f.idle()
        val staged=f.controller.assignmentTicket()
        assertTrue(f.controller.beginAssignment(staged,listOf(false)));f.idle()
        assertTrue(f.controller.finishAssignment(staged,listOf(true),true));f.idle()
        val before=f.journal.snapshot()
        val oldTicket=f.controller.assignmentTicket()
        val config=f.controller.assignedRuntime.config(before)
        val oldSession=f.server.sessions.getValue(before.thumbprint)
        f.server.policyStatus=409;f.server.policyProblem="reauthentication_required"
        f.controller.retry(before.generation);f.idle()
        val expired=f.journal.snapshot()
        assertEquals(LoginPhase.NEEDS_REAUTH,expired.phase);assertFalse(f.controller.allowsConnect())
        val obsolete=f.repeatLogin()
        assertFalse(f.controller.startReauthentication(expired.generation,expired.revision))
        val selected=f.repeatLogin()
        val directory=File(context.noBackupFilesDir,"login/${f.namespace}")
        val ciphertext=File(directory,"protected.bin")
        val backup=File(directory,"protected.previous.bin")
        ciphertext.copyTo(backup)
        ciphertext.writeBytes(byteArrayOf(1,2,3)) // Interrupted before the new intent hash committed.
        f.restart()
        assertEquals(selected,f.repeatCallback())
        f.controller.callback(obsolete);f.idle()
        assertEquals(LoginPhase.BROWSER,f.journal.snapshot().phase)
        assertEquals(1,f.server.enrollBodies.size)
        f.server.policyStatus=200
        f.controller.callback(selected);f.idle()
        val after=f.journal.snapshot()
        assertEquals(LoginPhase.POLICY_CACHED,after.phase)
        assertEquals(before.keyAlias,after.keyAlias);assertEquals(before.thumbprint,after.thumbprint)
        assertEquals(before.deviceId,after.deviceId);assertEquals(before.ownerTag,after.ownerTag)
        assertEquals(before.generation,after.generation);assertEquals(before.policyHash,after.policyHash)
        assertEquals(config,f.controller.assignedRuntime.config(after))
        assertNotEquals(oldSession.accessToken,f.server.sessions.getValue(after.thumbprint).accessToken)
        assertEquals(setOf(before.thumbprint),f.server.activeKeys)
        assertEquals(2,f.server.enrollBodies.size);assertFalse(backup.exists())
        assertNotEquals(oldTicket,f.controller.assignmentTicket())
        assertTrue(f.controller.finishAssignment(oldTicket,listOf(false),false));f.idle()
        assertEquals(after,f.journal.snapshot());assertTrue(f.controller.allowsConnect())
    }
    @Test fun repeatKeycloakLoginRejectsWrongOwnerAndDifferentDevice()=fixture {f->
        f.server.policyStatus=409;f.server.policyProblem="reauthentication_required"
        f.controller.callback(f.begin());f.idle()
        val before=f.journal.snapshot()
        assertEquals(LoginPhase.NEEDS_REAUTH,before.phase)
        f.server.subject="another-synthetic-owner"
        f.controller.callback(f.repeatLogin());f.idle()
        assertEquals(1,f.server.enrollBodies.size)
        assertEquals(LoginPhase.NEEDS_REAUTH,f.journal.snapshot().phase)
        assertEquals("ACCESS_DENIED",f.controller.status().getString("reason"))
        val read = f.controller.loginReadStatus()
        assertEquals(setOf("schemaVersion","phase","reason","busy","canReauthenticate"),read.keys().asSequence().toSet())
        assertEquals("NEEDS_REAUTH",read.getString("phase"))
        assertEquals("ACCESS_DENIED",read.getString("reason"))
        assertTrue(read.getBoolean("canReauthenticate"))
        assertFalse(read.getBoolean("busy"))
        f.server.subject="synthetic-owner";f.server.replaceRegisteredDevice=true
        f.controller.callback(f.repeatLogin());f.idle()
        val after=f.journal.snapshot()
        assertEquals(LoginPhase.NEEDS_REAUTH,after.phase);assertFalse(f.controller.allowsConnect())
        assertEquals(before.keyAlias,after.keyAlias);assertEquals(before.deviceId,after.deviceId)
        assertEquals(before.ownerTag,after.ownerTag);assertEquals(before.generation,after.generation)
        assertEquals(2,f.server.enrollBodies.size)
    }
    private fun Fixture.expireRefreshFamily(before:LoginIntent) {
        val original=LoginPayload.decode(journal.readProtected(before),before)
        val session=checkNotNull(original.session);val deadline=session.time.upperMs
        val expired=original.copy(session=session.copy(session=session.session.copy(
            accessUntilMs=deadline,refreshUntilMs=deadline)))
        journal.prepare(before,expired.encode()).use {prepared->
            journal.commit(before,LoginRecovery.capabilitiesRecorded(before,before.generation,prepared.hash),prepared)
        }
    }
    @Test fun expiredRefreshFamilyRequiresLoginWithoutContactingTheServer()=fixture {f->
        f.server.policyReady=true;f.controller.callback(f.begin());f.idle()
        val before=f.journal.snapshot();assertEquals(LoginPhase.POLICY_CACHED,before.phase)
        f.expireRefreshFamily(before)
        val paths=f.server.paths.toList()
        f.restart()
        val after=f.journal.snapshot();assertEquals(LoginPhase.NEEDS_REAUTH,after.phase)
        assertEquals(before.deviceId,after.deviceId);assertEquals(before.keyAlias,after.keyAlias)
        assertEquals(before.generation,after.generation);assertEquals(paths,f.server.paths)
        assertEquals("SESSION_EXPIRED",f.controller.status().getString("reason"))
        assertFalse(f.controller.allowsConnect())
    }
    @Test fun expiredRefreshFamilyPreservesAnAuthorizedOfflinePolicy() {
        val at = AtomicLong(-1)
        fixture(monotonicMillis = { at.get().takeIf { it >= 0 } ?: SystemClock.elapsedRealtime() }) { f ->
            val deadline = f.commitSubscriptionPolicy(f.server.policyLifetimeMs)
            val before = f.journal.snapshot()
            val config = f.controller.assignedRuntime.config(before)
            f.expireRefreshFamily(before)
            val paths = f.server.paths.toList()
            f.restart()
            val after = f.journal.snapshot()
            assertEquals(LoginPhase.POLICY_CACHED, after.phase)
            assertEquals(before.deviceId, after.deviceId)
            assertEquals(before.policyHash, after.policyHash)
            assertEquals(config, f.controller.assignedRuntime.config(after))
            assertEquals("SESSION_EXPIRED", f.controller.status().getString("reason"))
            f.assertSubscriptionNotice(false)
            at.set(subscriptionBoundary(checkNotNull(f.journal.readAssignment(after)?.time), deadline))
            assertTrue(f.controller.assignedRuntime.subscriptionExpired(after))
            assertEquals("SESSION_EXPIRED", f.controller.status().getString("reason"))
            f.assertSubscriptionNotice(false)
            assertEquals(paths, f.server.paths)
        }
    }
    @Test fun chatReplyIsPrivateAndDenialDoesNotWithdrawAssignedPolicy()=fixture {f->
        f.server.policyReady=true;f.controller.callback(f.begin());f.idle()
        val before=f.journal.snapshot();val id="a".repeat(32)
        assertTrue(f.controller.chatStart(id,before.generation,"self","{}"));f.idle()
        assertEquals("done",f.controller.chatResult(id,before.generation).getString("state"))
        assertEquals("gone",f.controller.chatResult(id,before.generation+1).getString("state"))
        assertFalse(f.controller.status().toString().contains("admin"))
        f.server.chatStatus=403
        assertTrue(f.controller.chatStart("b".repeat(32),before.generation,"inbox","{}"));f.idle()
        assertEquals("ACCESS_DENIED",f.controller.chatResult("b".repeat(32),before.generation).getString("reason"))
        assertEquals(LoginPhase.POLICY_CACHED,f.journal.snapshot().phase)
        assertEquals(before.generation,f.journal.snapshot().generation)
        assertNotNull(f.controller.assignedRuntime.read(f.journal.snapshot()).candidate)
        f.controller.cancel();f.idle()
        assertEquals("gone",f.controller.chatResult(id,before.generation).getString("state"))
    }
    @Test fun fullBinaryChatPartSurvivesControllerAndSignedRequestBudget() = fixture { f ->
        f.server.policyReady = true
        f.controller.callback(f.begin())
        f.idle()
        val before = f.journal.snapshot()
        val bytes = ByteArray(ChatLimits.chunk) { -1 }
        val upload = ChatLimits.id()
        val part = JSONObject().put("upload", upload).put("part", 99)
            .put("data", Base64.getEncoder().encodeToString(bytes)).put("sha256", ChatLimits.hash(bytes))
        val request = ChatIpc.readStart(ChatIpc.start(before.generation, "uploads/part", part))
        val ticket = ChatLimits.id()
        val received = AtomicBoolean(false)
        f.server.chatResponder = { action, body ->
            check(action == "uploads/part" && body.getString("upload") == upload && body.getInt("part") == 99)
            check(Base64.getDecoder().decode(body.getString("data")).contentEquals(bytes))
            check(body.getString("sha256") == ChatLimits.hash(bytes))
            received.set(true)
            200 to JSONObject().put("ok", true)
        }
        try {
            assertThrows(IllegalArgumentException::class.java) {
                f.controller.chatStart(ticket, before.generation, "uploads/part", "a".repeat(360_449))
            }
            assertTrue(f.controller.chatStart(ticket, request.generation, request.action, request.body))
            f.idle()
            val result = ChatIpc.result(f.controller.chatResult(ticket, request.generation))
            assertTrue((ChatIpc.readResult(result) as JSONObject).getBoolean("ok"))
            assertTrue(received.get())
            assertEquals(before.generation, f.journal.snapshot().generation)
            assertEquals(before.policyHash, f.journal.snapshot().policyHash)
        } finally {
            f.controller.chatCancel(ticket)
            f.server.chatResponder = null
        }
    }

    @Test fun logoutDuringUploadDropsLateSuccessAndIsolatesTheNextAccount() = fixture { f ->
        f.interruptChatUpload(switchAccount = true)
    }

    @Test fun losingAdminDuringUploadRequiresReviewWithoutPublishingOrLoggingOut() = fixture { f ->
        f.interruptChatUpload(switchAccount = false)
    }

    private fun Fixture.interruptChatUpload(switchAccount: Boolean) {
        server.policyReady = true
        controller.callback(begin())
        idle()
        val first = journal.snapshot()
        assertEquals(LoginPhase.POLICY_CACHED, first.phase)
        val dialog = ChatLimits.id()
        val id = ChatLimits.id()
        val remote = ChatLimits.id()
        val bytes = "synthetic attachment".toByteArray()
        val entered = CountDownLatch(1)
        val releasePart = CountDownLatch(1)
        val admin = AtomicBoolean(true)
        val partReply = AtomicInteger()
        val start = server.paths.size
        server.chatResponder = { action, body ->
            when (action) {
                "self" -> 200 to JSONObject().put("admin", admin.get())
                "uploads/begin" -> {
                    check(admin.get() && body.getString("conversation") == dialog && !body.has("localId"))
                    body.remove("conversation")
                    body.remove("clientId")
                    200 to JSONObject().put("attachment", body.put("id", remote))
                        .put("complete", false).put("parts", JSONArray())
                }
                "uploads/part" -> {
                    check(body.getString("upload") == remote && body.getInt("part") == 0)
                    check(Base64.getDecoder().decode(body.getString("data")).contentEquals(bytes))
                    check(body.getString("sha256") == ChatLimits.hash(bytes))
                    entered.countDown()
                    check(releasePart.await(10, TimeUnit.SECONDS))
                    // The wire can deliver a successful response after local cancellation.
                    val status = if (admin.get()) 200 else 403
                    partReply.set(status)
                    status to JSONObject().put("ok", status == 200)
                }
                else -> error("unexpected chat operation")
            }
        }
        fun self(generation: Long): Boolean {
            val ticket = ChatLimits.id()
            assertTrue(controller.chatStart(ticket, generation, "self", "{}"))
            idle()
            val result = controller.chatResult(ticket, generation)
            assertEquals("done", result.getString("state"))
            controller.chatCancel(ticket)
            return JSONObject(result.getString("body")).getBoolean("admin")
        }
        assertTrue(self(first.generation))
        val queue = "test-" + ChatLimits.id()
        val source = File.createTempFile("chat-session-", ".txt", context.cacheDir)
        try {
            source.writeBytes(bytes)
            ChatOutbox(context, first.generation, queue).use { old ->
                val file = old.importFile(source, "synthetic.txt", "text/plain", "file")
                val fileId = file.getString("localId")
                old.saveDraft(id, JSONObject().put("conversation", dialog).put("text", "old")
                    .put("files", JSONArray().put(file)))
                val key = DraftSelection(first.generation, dialog, id, checkNotNull(old.draft(id)))
                val calls = mutableListOf<String>()
                val sender = ChatSend(key, old) { action, body ->
                    calls += action
                    val ticket = ChatLimits.id()
                    assertTrue(controller.chatStart(ticket, key.generation, action, body.toString()))
                    try {
                        if (action == "uploads/part") {
                            try {
                                assertTrue(entered.await(10, TimeUnit.SECONDS))
                                assertEquals("pending", controller.chatResult(ticket, key.generation).getString("state"))
                                if (switchAccount) controller.cancel() else admin.set(false)
                            } finally { releasePart.countDown() }
                        }
                        idle()
                        val result = controller.chatResult(ticket, key.generation)
                        when (result.getString("state")) {
                            "done" -> JSONObject(result.getString("body"))
                            "failed" -> throw ChatFailure(result.getString("reason"))
                            "gone" -> {
                                assertFalse(result.has("body"))
                                throw ChatFailure("ACCOUNT_CHANGED")
                            }
                            else -> error("chat request did not finish")
                        }
                    } finally { controller.chatCancel(ticket) }
                }
                val failure = assertThrows(ChatFailure::class.java) {
                    kotlinx.coroutines.runBlocking { sender.send(false) {} }
                }
                assertEquals(ChatSend.Stage.FINISHED, sender.stage)
                assertEquals(listOf("uploads/begin", "uploads/part"), calls)
                val saved = checkNotNull(old.draft(id))
                val local = saved.getJSONObject(LOCAL)
                if (switchAccount) {
                    assertEquals(200, partReply.get())
                    assertEquals("ACCOUNT_CHANGED", failure.code)
                    assertEquals(LoginPhase.SIGNED_OUT, journal.snapshot().phase)
                    assertEquals(Delivery.QUEUED, delivery(saved))
                    assertEquals(remote, local.getJSONArray("uploads").getString(0))
                    val stale = ChatAttempt(key, local.getString("nonce"), saved)
                    // The isolated controller leaves the test outbox intact. A new
                    // login must isolate it even if logout cleanup was interrupted.
                    server.subject = "another-synthetic-owner"
                    admin.set(false)
                    controller.callback(begin())
                    idle()
                    val second = journal.snapshot()
                    assertEquals(LoginPhase.POLICY_CACHED, second.phase)
                    assertNotEquals(first.ownerTag, second.ownerTag)
                    assertTrue(second.generation > first.generation)
                    assertFalse(controller.chatStart(ChatLimits.id(), key.generation, "uploads/complete",
                        JSONObject().put("upload", remote).toString()))
                    ChatOutbox(context, second.generation, queue).use { fresh ->
                        assertTrue(fresh.drafts().isEmpty())
                        assertThrows(IllegalStateException::class.java) { fresh.chunk(fileId, 0) }
                        val replacement = JSONObject().put("conversation", dialog).put("text", "new").put("files", JSONArray())
                        fresh.saveDraft(id, replacement)
                        // Even a perfect match on draft ID, dialog and body cannot replace generation ownership.
                        val staleClick = DraftSelection(key.generation, dialog, id, replacement)
                        val rejected = assertThrows(ChatFailure::class.java) { fresh.acquire(staleClick, true) }
                        assertEquals("ACCOUNT_CHANGED", rejected.code)
                        assertThrows(ChatFailure::class.java) { old.seal(stale) }
                        assertThrows(ChatFailure::class.java) { old.requireReview(stale, 0) }
                        assertEquals(replacement.toString(), checkNotNull(fresh.draft(id)).toString())
                    }
                } else {
                    assertEquals(403, partReply.get())
                    assertEquals("ACCESS_DENIED", failure.code)
                    assertEquals(Delivery.RETRY, delivery(saved))
                    assertEquals("", local.getJSONArray("uploads").getString(0))
                    ChatOutbox(context, first.generation, queue).use { reopened ->
                        assertNull(nextAutomatic(reopened.drafts(), dialog, dialog))
                        assertArrayEquals(bytes, reopened.chunk(fileId, 0))
                    }
                    assertEquals(first.generation, journal.snapshot().generation)
                    assertEquals(first.policyHash, journal.snapshot().policyHash)
                    assertEquals(LoginPhase.POLICY_CACHED, journal.snapshot().phase)
                }
                assertFalse(self(journal.snapshot().generation))
                assertEquals(listOf("/v1/chat/self", "/v1/chat/uploads/begin", "/v1/chat/uploads/part", "/v1/chat/self"),
                    server.paths.drop(start).filter { it.startsWith("/v1/chat/") })
            }
        } finally {
            releasePart.countDown()
            server.chatResponder = null
            source.delete()
            ChatOutbox.erase(context, queue)
            context.deleteDatabase(File(context.noBackupFilesDir, "$queue.db").path)
        }
    }

    @Test fun chatResumesPersistedRefreshAfterTransportLossWithoutManualLogin()=fixture {f->
        f.server.policyReady=true;f.server.shortAccess=true
        f.server.capabilitySchemaHints=emptyList()
        f.server.maximumCapabilityCount=16
        f.controller.callback(f.begin());f.idle();val initial=f.journal.snapshot()
        f.server.dropRefresh=true;f.restart();val uncertain=f.journal.snapshot()
        assertEquals(LoginPhase.REFRESHING,uncertain.phase)
        val paths=f.server.paths.size
        val id="e".repeat(32)
        assertFalse(f.controller.chatStart(id,uncertain.generation+1,"self","{}"))
        assertTrue(f.controller.chatStart(id,uncertain.generation,"self","{}"));f.idle()
        assertEquals("done",f.controller.chatResult(id,uncertain.generation).getString("state"))
        val resumed=f.journal.snapshot();assertEquals(LoginPhase.POLICY_CACHED,resumed.phase)
        assertEquals(initial.policyHash,resumed.policyHash);assertEquals(initial.keyAlias,resumed.keyAlias)
        assertEquals(2,f.server.refreshBodies.size);assertEquals(f.server.refreshBodies[0],f.server.refreshBodies[1])
        assertEquals(1,f.server.enrollBodies.size);assertEquals(1L,resumed.sessionGeneration)
        assertEquals(listOf("/v1/device/session/refresh","/v1/chat/self"),f.server.paths.drop(paths))
    }
    @Test fun chatCannotResumeRefreshFromAnObsoleteBootOrBypassRecoveryAdmission()=fixture {f->
        f.server.policyReady=true;f.server.shortAccess=true
        f.controller.callback(f.begin());f.idle();f.server.dropRefresh=true;f.restart()
        val uncertain=f.journal.snapshot();assertEquals(LoginPhase.REFRESHING,uncertain.phase)
        val stale=uncertain.copy(operationBoot=uncertain.operationBoot+1,revision=uncertain.revision+1)
        f.journal.commit(uncertain,stale)
        val paths=f.server.paths.size;val id="f".repeat(32)
        assertTrue(f.controller.chatStart(id,stale.generation,"self","{}"));f.idle()
        assertEquals("REAUTHENTICATE",f.controller.chatResult(id,stale.generation).getString("reason"))
        assertEquals(LoginPhase.NEEDS_REAUTH,f.journal.snapshot().phase)
        assertEquals(paths,f.server.paths.size)
    }
    @Test fun cancelledQueuedChatNeverTransmitsAndDoesNotPoisonNextRequest() {
        val pause=AtomicBoolean();val entered=CountDownLatch(1);val release=CountDownLatch(1)
        fixture(beforeQueue={if(pause.compareAndSet(true,false)) {entered.countDown();check(release.await(5,TimeUnit.SECONDS))}}) {f->
            f.controller.callback(f.begin());f.idle();val generation=f.journal.snapshot().generation
            val caller=java.util.concurrent.Executors.newSingleThreadExecutor();val id="c".repeat(32)
            try {
                pause.set(true);val request=caller.submit<Boolean> {f.controller.chatStart(id,generation,"send","{}")}
                assertTrue(entered.await(3,TimeUnit.SECONDS));f.controller.chatCancel(id)
                release.countDown();assertTrue(request.get(3,TimeUnit.SECONDS));f.idle()
                assertFalse(f.server.paths.any {it.startsWith("/v1/chat/")})
                assertEquals("gone",f.controller.chatResult(id,generation).getString("state"))
                assertTrue(f.controller.chatStart("d".repeat(32),generation,"self","{}"));f.idle()
                assertEquals("done",f.controller.chatResult("d".repeat(32),generation).getString("state"))
            } finally {release.countDown();caller.shutdownNow()}
        }
    }
    @Test fun verifiedAssignmentPersistsAcrossControllerDeathAndIsErasedOnLogout() = fixture {f->
        f.server.policyReady=true;f.controller.callback(f.begin());f.idle()
        val current=f.journal.snapshot();assertEquals(LoginPhase.POLICY_CACHED,current.phase)
        val value=checkNotNull(f.journal.readAssignment(current))
        val protected=LoginPayload.decode(f.journal.readProtected(current),current)
        assertEquals(current.policyHash,Assignments.receipt(value,current,protected,protected.session!!.time.boot,SystemClock.elapsedRealtime()))
        assertTrue(f.controller.allowsConnect()) // Explicit Connect is possible; fetch never turns it on.
        val view=f.controller.status().getJSONObject("assignedPolicy")
        assertEquals("prepared",view.getString("phase"));assertTrue(view.getBoolean("candidateValidated"));assertFalse(view.getBoolean("runtimeAuthorized"))
        assertThrows(IllegalStateException::class.java) {f.controller.assignedRuntime.config(current)}
        f.restart();assertEquals(current.generation,f.journal.snapshot().generation);assertEquals(1,f.server.enrollBodies.size)
        assertEquals(value.journal,f.journal.readAssignment(f.journal.snapshot())!!.journal)
        assertTrue(f.controller.status().getJSONObject("assignedPolicy").getBoolean("candidateValidated"))
        f.controller.cancel();assertEquals("unavailable",f.controller.status().getJSONObject("assignedPolicy").getString("phase"));f.idle()
        assertFalse(File(context.noBackupFilesDir,"login/${f.namespace}/assignment.bin").exists())
        assertTrue(f.server.activeKeys.isEmpty());assertTrue(f.journal.snapshot().tombstones.isEmpty())
    }
    @Test fun managedOverlayWithoutItsCredentialNamespaceCannotBecomeARuntimeCandidate() = fixture {f->
        f.server.policyReady=true;f.server.overlayPolicy=true;f.controller.callback(f.begin());f.idle()
        val s=f.journal.snapshot();assertEquals(LoginPhase.POLICY_CACHED,s.phase)
        val view=f.controller.status().getJSONObject("assignedPolicy")
        assertFalse(view.getBoolean("candidateValidated"));assertFalse(view.getBoolean("runtimeAuthorized"))
        assertThrows(IllegalStateException::class.java) {f.controller.assignedRuntime.config(s)}
    }
    @Test fun persistedOverlayClaimsSurviveRestartAndRetireBeforeDeviceKey()=fixture{f->
        f.server.policyReady=true;f.controller.callback(f.begin());f.idle()
        val before=f.journal.snapshot()
        val binding=OverlayCredentialBinding(OverlayAddress(f.server.bootstrap.serviceId,before.ownerTag,before.deviceId,"home","netbird","resource","tenant",1,"https://mesh.example.invalid"),before.thumbprint,Identity.random(),1,0,1_800_000_120_000L)
        val owned=ManagedOverlay.namespace(binding.address)
        val claimed=f.journal.commit(before,LoginRecovery.claimOverlay(before,before.generation,owned))
        val vault=OverlayVault(context,owned,{true},{0},f.namespace);vault.reserve(binding,claimed.generation)
        val storage=ManagedOverlayStorage(context,f.namespace);val directory=storage.directory(owned);check(directory.mkdirs())
        val evidence=Identity.hash("synthetic public SDK key proof".toByteArray())
        File(directory,"syn443-managed-identity.json").writeText("""{"schemaVersion":1,"namespace":"$owned","initialized":true,"identityEvidence":"$evidence"}""")
        val sdk=File(directory,"config.json").apply{writeText("synthetic owned SDK state")}
        try {
            f.restart();assertEquals(listOf(owned),f.journal.snapshot().overlayNamespaces)
            java.io.RandomAccessFile(File(context.noBackupFilesDir,"engine-owner.lock"),"rw").use{file->file.channel.lock().use{
                val started=SystemClock.elapsedRealtime();f.controller.cancel()
                assertTrue(SystemClock.elapsedRealtime()-started<1000)
                assertEquals(listOf(owned),f.journal.snapshot().retiringOverlays)
                Thread.sleep(150);assertTrue(sdk.isFile)
                assertTrue(java.security.KeyStore.getInstance("AndroidKeyStore").apply{load(null)}.containsAlias(before.keyAlias))
            }}
            f.idle();assertEquals(LoginPhase.SIGNED_OUT,f.journal.snapshot().phase)
            assertFalse(directory.exists());assertNull(vault.snapshot())
            assertFalse(java.security.KeyStore.getInstance("AndroidKeyStore").apply{load(null)}.containsAlias(before.keyAlias))
        } finally {
            if(directory.exists()){sdk.delete();File(directory,"syn443-managed-identity.json").delete();directory.delete()}
            directory.parentFile?.delete();directory.parentFile?.parentFile?.delete()
        }
    }
    @Test fun unreadableOwnedOverlayKeepsLogoutPendingUntilTheSameCleanupCanResume()=fixture{f->
        f.server.policyReady=true;f.controller.callback(f.begin());f.idle()
        val before=f.journal.snapshot();val owned="managed-netbird/"+Identity.random()
        f.journal.commit(before,LoginRecovery.claimOverlay(before,before.generation,owned))
        val storage=ManagedOverlayStorage(context,f.namespace);val directory=storage.directory(owned);check(directory.mkdirs())
        val manifest=File(directory,"syn443-managed-identity.json").apply{writeText("corrupt")}
        val sdk=File(directory,"config.json").apply{writeText("preserve until ownership is readable")}
        try {
            f.controller.cancel();f.idle()
            assertEquals(LoginPhase.RETIRING,f.journal.snapshot().phase);assertEquals(listOf(owned),f.journal.snapshot().retiringOverlays)
            assertTrue(sdk.isFile);assertTrue(java.security.KeyStore.getInstance("AndroidKeyStore").apply{load(null)}.containsAlias(before.keyAlias))
            manifest.writeText("""{"schemaVersion":1,"namespace":"$owned","initialized":false,"identityEvidence":""}""")
            f.controller.recover();f.idle()
            assertEquals(LoginPhase.SIGNED_OUT,f.journal.snapshot().phase);assertFalse(directory.exists())
        } finally {
            if(directory.exists()){sdk.delete();manifest.delete();directory.delete()}
            directory.parentFile?.delete();directory.parentFile?.parentFile?.delete()
        }
    }
    // Exercise the actual controller death callback and deliberately replay the
    // old notification after a new owner has reserved the same request ID.
    private class DiagnosticOwner : IBinder by Binder() {
        @Volatile private var alive = true
        @Volatile var death: IBinder.DeathRecipient? = null
            private set

        override fun isBinderAlive() = alive
        override fun linkToDeath(recipient: IBinder.DeathRecipient, flags: Int) {
            check(alive && death == null)
            death = recipient
        }
        override fun unlinkToDeath(recipient: IBinder.DeathRecipient, flags: Int): Boolean {
            if (death !== recipient) return false
            death = null
            return true
        }
        fun die() {
            alive = false
            checkNotNull(death).binderDied()
        }
    }

    @Test fun diagnosticWindowOwnerDeathFencesOldRequestsAndAdmitsANewOwner() {
        val nextBarrier = AtomicReference<Pair<CountDownLatch, CountDownLatch>?>()
        fixture(beforeQueue = {
            nextBarrier.getAndSet(null)?.let { (entered, release) ->
                entered.countDown()
                check(release.await(10, TimeUnit.SECONDS))
            }
        }) { f ->
            f.server.policyReady = true
            f.controller.callback(f.begin())
            f.idle()
            val ticket = f.controller.assignmentTicket()
            assertTrue(f.controller.beginAssignment(ticket, listOf(false)))
            f.idle()
            assertTrue(f.controller.finishAssignment(ticket, listOf(true), true))
            f.idle()
            val id = "a".repeat(32)
            val old = DiagnosticOwner()
            val replacement = DiagnosticOwner()
            fun state(owner: IBinder, accept: Boolean = false) =
                f.controller.diagnosticWindow(id, owner, accept).getString("state")
            fun duringAdmission(owner: DiagnosticOwner, inspect: () -> Unit) {
                val entered = CountDownLatch(1)
                val release = CountDownLatch(1)
                check(nextBarrier.compareAndSet(null, entered to release))
                val admissionResult = FutureTask { f.controller.startDiagnosticWindow(id, owner) }
                Thread(admissionResult, "synthetic-diagnostic-owner").apply { isDaemon = true; start() }
                try {
                    assertTrue(entered.await(5, TimeUnit.SECONDS))
                    inspect()
                } finally {
                    release.countDown()
                    assertTrue(admissionResult.get(5, TimeUnit.SECONDS))
                    f.idle()
                }
            }
            var oldNotification: IBinder.DeathRecipient? = null
            duringAdmission(old) {
                assertEquals("pending", state(old))
                oldNotification = checkNotNull(old.death)
                old.die()
                assertEquals("unavailable", state(old, accept = true))
                assertNull(old.death)
            }
            duringAdmission(replacement) {
                checkNotNull(oldNotification).binderDied()
                f.controller.revokeDiagnosticWindow(id, old)
                assertEquals("unavailable", state(old, accept = true))
                assertEquals("pending", state(replacement))
                assertNotNull(replacement.death)
                f.controller.revokeDiagnosticWindow(id, replacement)
                assertEquals("unavailable", state(replacement))
                assertNull(replacement.death)
            }
        }
    }

    @Test fun assignedRuntimeViewIsWorkerPreparedAndCannotOutliveLogout() = fixture {f->
        f.server.policyReady=true;f.controller.callback(f.begin());f.idle()
        val s=f.journal.snapshot();val p=LoginPayload.decode(f.journal.readProtected(s),s)
        val state=checkNotNull(f.journal.readAssignment(s));val boot=p.session!!.time.boot
        val applying=Assignments.begin(state,s,p,listOf(false),boot,SystemClock.elapsedRealtime())
        val runtime=f.controller.assignedRuntime
        androidx.test.platform.app.InstrumentationRegistry.getInstrumentation().runOnMainSync {
            assertThrows(IllegalStateException::class.java) {runtime.prepare(s,p,applying)}
        }
        val prepared=runtime.prepare(s,p,applying);runtime.publish(prepared)
        val raw=runtime.config(s);val deadline=runtime.leaseDeadline(s,Policy.hash(raw))
        assertTrue(deadline>SystemClock.elapsedRealtime())
        assertTrue(runtime.status(s).getBoolean("runtimeAuthorized"))
        androidx.test.platform.app.InstrumentationRegistry.getInstrumentation().runOnMainSync {
            assertEquals(raw,runtime.config(s)) // Already verified; reads do no Keystore/disk work.
        }
        assertThrows(IllegalArgumentException::class.java) {runtime.leaseDeadline(s,Policy.hash("different"))}
        assertThrows(IllegalArgumentException::class.java) {runtime.config(s.copy(generation=s.generation+1))}
        f.controller.cancel();f.idle()
        assertThrows(IllegalStateException::class.java) {runtime.config(s)}
        assertFalse(runtime.status(f.journal.snapshot()).getBoolean("runtimeAuthorized"))
    }
    @Test fun assignedActivationPersistsBeforeUseAndCommitsAcrossControllerRestart() = fixture {f->
        f.server.policyReady=true;f.controller.callback(f.begin());f.idle()
        val ticket=f.controller.assignmentTicket();val s=f.journal.snapshot()
        androidx.test.platform.app.InstrumentationRegistry.getInstrumentation().runOnMainSync {
            assertTrue(f.controller.beginAssignment(ticket,emptyList()))
        }
        f.idle();assertEquals("applying",f.journal.readAssignment(s)!!.journal.phase)
        assertTrue(f.journal.readAssignment(s)!!.journal.baseline.isEmpty())
        val config=f.controller.assignedRuntime.config(s)
        assertTrue(f.controller.finishAssignment(ticket,listOf(true),true));f.idle()
        val committed=f.journal.readAssignment(s)!!;assertEquals("committed",committed.journal.phase)
        assertEquals(committed.journal.active,committed.journal.lastGood)
        val checked = checkNotNull(f.controller.assignedRuntime.allowed(s, committed.journal.lastGood)).payload
        fun assertLastGoodPair() {
            val pair = io.syn443.android.vpn.RuntimePolicies(context) { f.controller }.status().getJSONObject("lastKnownGoodPair")
            assertEquals(checked.revision, pair.getLong("configRevision"))
            assertEquals(checked.algorithmRevision, pair.getString("algorithmRevision"))
        }
        assertLastGoodPair()
        f.restart();assertEquals(config,f.controller.assignedRuntime.config(f.journal.snapshot()))
        assertLastGoodPair()
        assertEquals("committed",f.journal.readAssignment(f.journal.snapshot())!!.journal.phase)
        assertTrue(f.controller.allowsConnect())
    }
    @Test fun logoutAfterAccessExpiryRotatesOnlyInRamRevokesAndErasesTheProtectedSession()=fixture {f->
        f.server.policyReady=true;f.server.shortAccess=true;f.controller.callback(f.begin());f.idle()
        val s=f.journal.snapshot();val p=LoginPayload.decode(f.journal.readProtected(s),s);val session=checkNotNull(p.session)
        assertTrue(f.server.refreshBodies.isEmpty())
        val now=SystemClock.elapsedRealtime();val until=now+session.session.accessUntilMs-session.time.window(session.time.boot,now).upperMs+200
        while(SystemClock.elapsedRealtime()<until)Thread.sleep(50)
        f.controller.cancel();f.idle()
        val out=f.journal.snapshot();assertEquals(LoginPhase.SIGNED_OUT,out.phase)
        assertEquals(1,f.server.refreshBodies.size);assertEquals(1,f.server.enrollBodies.size)
        assertTrue(f.server.activeKeys.isEmpty());assertTrue(out.tombstones.isEmpty())
        assertFalse(File(context.noBackupFilesDir,"login/${f.namespace}/protected.bin").exists())
        assertFalse(File(context.noBackupFilesDir,"login/${f.namespace}/assignment.bin").exists())
    }
    @Test fun lostLogoutRefreshKeepsRecoveryTombstoneWithoutRestoringSecretsOrRetryingEnrollment()=fixture {f->
        f.server.shortAccess=true;f.controller.callback(f.begin());f.idle()
        val s=f.journal.snapshot();val p=LoginPayload.decode(f.journal.readProtected(s),s);val session=checkNotNull(p.session)
        val now=SystemClock.elapsedRealtime();val until=now+session.session.accessUntilMs-session.time.window(session.time.boot,now).upperMs+200
        while(SystemClock.elapsedRealtime()<until)Thread.sleep(50)
        f.server.dropRefresh=true;f.controller.cancel();f.idle()
        val out=f.journal.snapshot();assertEquals(LoginPhase.SIGNED_OUT,out.phase)
        assertEquals(1,f.server.refreshBodies.size);assertEquals(1,f.server.enrollBodies.size)
        assertEquals(setOf(s.thumbprint),f.server.activeKeys)
        assertTrue(out.tombstones.any {it.ownerTag==s.ownerTag && it.thumbprint==s.thumbprint})
        assertEquals("LOCAL_ONLY",f.controller.accountStatus().getString("unlinkResult"))
        assertEquals(1,f.controller.accountStatus().getInt("cleanupPending"))
        assertFalse(File(context.noBackupFilesDir,"login/${f.namespace}/protected.bin").exists())
    }
    @Test fun assignedLeaseRenewalPersistsWithoutNewActivationAndRetainsDeviceIdentityAcrossRestart() = fixture {f->
        f.server.policyReady=true;f.controller.callback(f.begin());f.idle()
        val ticket=f.controller.assignmentTicket()
        assertTrue(f.controller.beginAssignment(ticket,listOf(false)));f.idle()
        assertTrue(f.controller.finishAssignment(ticket,listOf(true),true));f.idle()
        val before=f.journal.snapshot();val previous=checkNotNull(f.journal.readAssignment(before))
        val config=f.controller.assignedRuntime.config(before)
        f.server.policyRevision=2;f.controller.retry(before.generation);f.idle()
        val after=f.journal.snapshot();val renewed=checkNotNull(f.journal.readAssignment(after))
        assertEquals(before.generation,after.generation);assertEquals(before.deviceId,after.deviceId)
        assertEquals(before.thumbprint,after.thumbprint);assertEquals(before.keyAlias,after.keyAlias)
        assertNotEquals(before.policyHash,after.policyHash)
        assertEquals("committed",renewed.journal.phase);assertNull(renewed.journal.candidate)
        assertEquals(previous.journal.activationGeneration,renewed.journal.activationGeneration)
        assertEquals(2L,renewed.journal.maxRevision);assertEquals(config,f.controller.assignedRuntime.config(after))
        assertTrue(f.controller.status().getJSONObject("assignedPolicy").getBoolean("runtimeAuthorized"))
        assertFalse(f.controller.status().getJSONObject("assignedPolicy").getBoolean("candidateValidated"))
        // A queued result from the old envelope cannot mutate the renewed journal.
        assertTrue(f.controller.finishAssignment(ticket,listOf(false),false));f.idle()
        assertEquals(renewed.journal,f.journal.readAssignment(f.journal.snapshot())!!.journal)
        f.restart();val restored=f.journal.snapshot()
        assertEquals(after.deviceId,restored.deviceId);assertEquals(after.thumbprint,restored.thumbprint)
        assertEquals(renewed.journal,f.journal.readAssignment(restored)!!.journal)
        assertEquals(config,f.controller.assignedRuntime.config(restored));assertTrue(f.controller.allowsConnect())
    }
    @Test fun signedOfflineNasRecoversNonRuAndNewRegressionRollsBackOnlyOnce() = fixture(reportVpnOn = { true }) { f ->
        val gate = Gate(30, true, listOf(
            Check("non_ru", "https_204", "https://outside.example.invalid/generate_204"),
            Check("nas", "tcp_banner", "nas.example.invalid", 22, "SSH-"),
        ))
        f.server.activationGate = gate
        f.server.policyRefreshAfterMs = 300_000L
        f.server.policyReady = true
        f.controller.callback(f.begin())
        f.idle()
        val policies = RuntimePolicies(context) { f.controller }
        fun state() = checkNotNull(f.journal.readAssignment(f.journal.snapshot()))
        fun poll(revision: Long, tag: String) {
            val reads = f.server.paths.count { it == "/v1/device/policy" }
            f.server.engineTag = tag
            f.server.policyRevision = revision
            f.controller.retry(f.journal.snapshot().generation)
            f.idle()
            assertEquals(reads + 1, f.server.paths.count { it == "/v1/device/policy" })
        }
        // Simulate endpoint outcomes in the signed check order. The worker,
        // assignment journal, baseline comparison and delivery use real code.
        fun measure(plan: Gate, nonRu: Boolean, nas: Boolean) = ProbePool().use { pool ->
            assertEquals(gate, plan)
            val batch = CheckJob(pool, Probe { check, scope ->
                scope.enter(Stage.RESPONSE)
                when (check.id) {
                    "non_ru" -> nonRu
                    "nas" -> nas
                    else -> error("unexpected activation check")
                }
            }).run(plan.checks)
            assertTrue(batch.complete && batch.observations.all { it.stage == Stage.RESPONSE && it.failure == null })
            batch.values().also { assertEquals(listOf(nonRu, nas), it) }
        }
        val first = policies.read()
        val original = checkNotNull(policies.allowed(first.journal.candidate, first))
        assertTrue(policies.begin(emptyList()))
        f.idle()
        assertTrue(policies.finish(measure(original.payload.activation, true, true), true))
        f.idle()
        assertEquals("committed", state().journal.phase)
        val good = checkNotNull(state().journal.lastGood)
        assertEquals(original.envelope, good)

        fun replace(revision: Long, tag: String, nonRuBefore: Boolean, nonRuAfter: Boolean): AssignmentState {
            poll(revision, tag)
            val prepared = policies.read()
            val previous = checkNotNull(policies.allowed(prepared.journal.active, prepared))
            val next = checkNotNull(policies.allowed(prepared.journal.candidate, prepared))
            assertEquals(revision, next.payload.revision)
            assertEquals(revision - 1, previous.payload.revision)
            val engineHash = Policy.hash(checkNotNull(policies.config { null }))
            val baseline = checkNotNull(MeasuredBaseline.capture(prepared.journal, previous, engineHash, next,
                7, 11, measure(next.payload.activation, nonRuBefore, false)))
            assertTrue(policies.begin(baseline.values))
            f.idle()
            val applying = state().journal
            assertTrue(baseline.matches(applying, 7, 11))
            assertEquals(next.payload.contentHash, Policy.hash(checkNotNull(policies.config { null })))
            val actual = measure(next.payload.activation, nonRuAfter, false)
            assertEquals(!nonRuBefore || nonRuAfter, Policy.allowsDegraded(applying, next, actual))
            // Hold the final observations constant. Only the measured baseline
            // distinguishes an existing double outage from a new regression.
            val bothDown = listOf(false, false)
            assertEquals(!nonRuBefore, Policy.allowsDegraded(applying, next, bothDown))
            assertEquals(if (nonRuBefore) "rolled_back" else "degraded",
                Policy.finish(applying, next, bothDown, true).phase)
            assertTrue(policies.finish(actual, true))
            f.idle()
            return state().also {
                assertNull(it.journal.candidate)
                assertEquals(good, it.journal.lastGood)
                assertEquals(next.envelope, it.journal.desired)
            }
        }
        val degraded = replace(2, "recovered", nonRuBefore = false, nonRuAfter = true)
        assertEquals("degraded", degraded.journal.phase)
        assertEquals("baseline_also_unavailable", degraded.journal.reason)
        assertEquals(degraded.journal.desired, degraded.journal.active)
        assertTrue(degraded.journal.failedRevisions.isEmpty())
        val recovered = checkNotNull(degraded.activationReport)
        assertEquals("degraded", recovered.outcome)
        assertEquals(2L, recovered.activePolicyRevision)
        assertTrue(f.controller.refreshAssignment(false))
        f.idle()
        assertEquals(listOf(recovered), f.server.activationReports.toList())
        f.restart()
        poll(2, "recovered")
        assertEquals(degraded.journal, state().journal)

        // The same NAS is still down. Only the now-working NON_RU check regresses.
        val failed = replace(3, "regression", nonRuBefore = true, nonRuAfter = false)
        assertEquals("rolled_back", failed.journal.phase)
        assertEquals("activation_failed", failed.journal.reason)
        assertEquals(listOf(3L), failed.journal.failedRevisions)
        assertEquals(good, failed.journal.active)
        assertEquals(original.engineConfig, policies.config { null })
        val rollback = checkNotNull(failed.activationReport)
        assertEquals("rolled_back", rollback.outcome)
        assertEquals(3L, rollback.policyRevision)
        assertEquals(1L, rollback.activePolicyRevision)
        assertTrue(f.controller.refreshAssignment(false))
        f.idle()
        assertFalse(policies.rollback("activation_deadline"))
        // A late success can enter the queue, but cannot publish another outcome.
        assertTrue(f.controller.finishAssignment(f.controller.assignmentTicket(), listOf(true, true), true))
        f.idle()
        assertEquals(failed, state())
        poll(3, "regression")
        assertEquals(failed.journal, state().journal)
        assertEquals(rollback, state().activationReport)
        assertFalse(f.controller.refreshAssignment(false))
        assertEquals(listOf(recovered, rollback), f.server.activationReports.toList())
    }
    @Test fun assignedFailedReplacementRollsBackAndRejectsStaleActivationResults() = fixture {f->
        f.server.policyReady=true;f.controller.callback(f.begin());f.idle()
        val first=f.controller.assignmentTicket()
        assertTrue(f.controller.beginAssignment(first,listOf(false)));f.idle()
        assertTrue(f.controller.finishAssignment(first,listOf(true),true));f.idle()
        val config=f.controller.assignedRuntime.config(f.journal.snapshot())
        f.server.policyRevision=2;f.server.engineTag="replacement"
        f.controller.retry(f.journal.snapshot().generation);f.idle();val second=f.controller.assignmentTicket()
        assertNotEquals(first,second)
        assertTrue(f.controller.beginAssignment(first,listOf(true)));f.idle()
        assertEquals("prepared",f.journal.readAssignment(f.journal.snapshot())!!.journal.phase)
        assertEquals(config,f.controller.assignedRuntime.config(f.journal.snapshot()))
        assertTrue(f.controller.beginAssignment(second,listOf(true)));f.idle()
        assertNotEquals(config,f.controller.assignedRuntime.config(f.journal.snapshot()))
        assertTrue(f.controller.finishAssignment(second,listOf(false),true));f.idle()
        val failed=f.journal.readAssignment(f.journal.snapshot())!!
        assertEquals("rolled_back",failed.journal.phase);assertEquals(listOf(2L),failed.journal.failedRevisions)
        assertEquals(config,f.controller.assignedRuntime.config(f.journal.snapshot()))
        f.server.policyRevision=3;f.controller.retry(f.journal.snapshot().generation);f.idle()
        assertEquals(failed.journal,f.journal.readAssignment(f.journal.snapshot())!!.journal)
        assertEquals(config,f.controller.assignedRuntime.config(f.journal.snapshot()))
    }
    @Test fun preparedRollbackPreflightRequiresTheExactActiveLeaseAndStaysReadOnly() = fixture { f ->
        f.server.policyReady = true
        f.controller.callback(f.begin()); f.idle()
        val policies = io.syn443.android.vpn.RuntimePolicies(context) { f.controller }
        fun visibleStatus() = policies.status(includeRollbackPreflight = true)
        val first = f.controller.assignmentTicket()
        assertFalse(visibleStatus().getBoolean("rollbackLeaseConfirmed"))
        assertTrue(f.controller.beginAssignment(first, listOf(false))); f.idle()
        assertTrue(f.controller.finishAssignment(first, listOf(true), true)); f.idle()
        val previous = f.journal.snapshot()
        assertFalse(visibleStatus().has("rollbackLeaseConfirmed"))

        f.server.policyRevision = 2
        f.server.engineTag = "replacement"
        f.controller.retry(previous.generation); f.idle()
        val staged = f.journal.snapshot()
        val assignment = f.journal.readAssignment(staged)
        val paths = f.server.paths.toList()
        assertTrue(visibleStatus().getBoolean("rollbackLeaseConfirmed"))
        assertFalse(policies.status().has("rollbackLeaseConfirmed"))
        assertFalse(f.controller.assignedRuntime.rollbackLeaseCoversCandidate(previous))
        assertEquals(paths, f.server.paths.toList())
        assertEquals(staged, f.journal.snapshot())
        assertEquals(assignment, f.journal.readAssignment(staged))

        f.server.policyStatus = 403
        f.controller.retry(staged.generation); f.idle()
        assertFalse(visibleStatus().has("rollbackLeaseConfirmed"))
        assertFalse(f.controller.assignedRuntime.rollbackLeaseCoversCandidate(f.journal.snapshot()))
    }

    @Test fun preparedRollbackPreflightCannotConfirmAnActiveLeaseShorterThanTheTrial() {
        val elapsed = SystemClock.elapsedRealtime()
        fixture(monotonicMillis = { elapsed }) { f ->
            f.server.policyReady = true
            f.server.policyLifetimeMs = 25_000
            f.controller.callback(f.begin()); f.idle()
            val first = f.controller.assignmentTicket()
            assertTrue(f.controller.beginAssignment(first, listOf(false))); f.idle()
            assertTrue(f.controller.finishAssignment(first, listOf(true), true)); f.idle()

            f.server.policyRevision = 2
            f.server.engineTag = "replacement"
            f.server.policyLifetimeMs = 3_600_000
            f.controller.retry(f.journal.snapshot().generation); f.idle()
            val policies = io.syn443.android.vpn.RuntimePolicies(context) { f.controller }
            val status = policies.status(includeRollbackPreflight = true)
            assertEquals("prepared", status.getString("phase"))
            assertEquals(1L, status.getLong("activeRevision"))
            assertEquals(1L, status.getLong("lastKnownGoodRevision"))
            assertEquals(2L, status.getLong("candidateRevision"))
            assertFalse(status.getBoolean("rollbackLeaseConfirmed"))
        }
    }

    @Test fun assignedFinishRechecksLocalProofAfterEncryptedPreparation() = fixture {f->
        f.server.policyReady=true;f.controller.callback(f.begin());f.idle()
        val ticket=f.controller.assignmentTicket()
        assertTrue(f.controller.beginAssignment(ticket,listOf(false)));f.idle()
        val applying=f.journal.readAssignment(f.journal.snapshot())!!
        val checks=java.util.concurrent.atomic.AtomicInteger()
        assertTrue(f.controller.finishAssignment(ticket,listOf(true),true) {checks.incrementAndGet()==1})
        f.idle()
        assertEquals(2,checks.get())
        assertEquals(applying.journal,f.journal.readAssignment(f.journal.snapshot())!!.journal)
        assertTrue(f.controller.finishAssignment(ticket,listOf(true),true) {true});f.idle()
        assertEquals("committed",f.journal.readAssignment(f.journal.snapshot())!!.journal.phase)
    }
    @Test fun assignedInterruptedActivationIsPoisonedBeforeRecoveryCanPublishIt() = fixture {f->
        f.server.policyReady=true;f.controller.callback(f.begin());f.idle()
        val ticket=f.controller.assignmentTicket()
        assertTrue(f.controller.beginAssignment(ticket,listOf(false)));f.idle()
        assertTrue(f.controller.status().getJSONObject("assignedPolicy").getBoolean("runtimeAuthorized"))
        f.restart();val state=f.journal.readAssignment(f.journal.snapshot())!!
        assertEquals("rolled_back",state.journal.phase);assertEquals("interrupted_activation",state.journal.reason)
        assertEquals(listOf(1L),state.journal.failedRevisions)
        assertFalse(f.controller.status().getJSONObject("assignedPolicy").getBoolean("runtimeAuthorized"))
        assertTrue(f.controller.finishAssignment(ticket,listOf(true),true));f.idle()
        assertEquals(state.journal,f.journal.readAssignment(f.journal.snapshot())!!.journal)
        assertThrows(IllegalStateException::class.java) {f.controller.assignedRuntime.config(f.journal.snapshot())}
    }
    @Test fun assignedAbortAndLogoutFenceAcceptedButNotYetQueuedTransitions() {
        val admission=CountDownLatch(1);val release=CountDownLatch(1);val pause=AtomicBoolean(false)
        fixture(beforeQueue={if(pause.compareAndSet(true,false)) {admission.countDown();check(release.await(10,TimeUnit.SECONDS))}}) {f->
            f.server.policyReady=true;f.controller.callback(f.begin());f.idle()
            val ticket=f.controller.assignmentTicket()
            assertTrue(f.controller.beginAssignment(ticket,listOf(false)));f.idle()
            pause.set(true)
            val caller=java.util.concurrent.Executors.newSingleThreadExecutor()
            val accepted=caller.submit<Boolean> {f.controller.abortAssignment(ticket,"native_activation_failed")}
            try {
                assertTrue(admission.await(10,TimeUnit.SECONDS))
                assertFalse(f.controller.status().getJSONObject("assignedPolicy").getBoolean("runtimeAuthorized"))
                assertFalse(f.controller.finishAssignment(ticket,listOf(true),true))
                f.server.holdRevoke=true;f.controller.cancel()
                assertTrue(f.server.revokeEntered.await(10,TimeUnit.SECONDS))
                // Retirement occupies the worker; this current-generation retry fills its queue.
                f.controller.retry(f.journal.snapshot().generation)
                release.countDown();assertTrue(accepted.get(5,TimeUnit.SECONDS))
                assertTrue(f.controller.status().getBoolean("busy"))
            } finally {release.countDown();f.server.releaseRevoke.countDown();caller.shutdownNow()}
            f.idle()
            assertEquals(LoginPhase.SIGNED_OUT,f.journal.snapshot().phase)
            assertFalse(File(context.noBackupFilesDir,"login/${f.namespace}/assignment.bin").exists())
            assertTrue(f.controller.finishAssignment(ticket,listOf(true),true));f.idle()
            assertFalse(File(context.noBackupFilesDir,"login/${f.namespace}/assignment.bin").exists())
        }
    }
    @Test fun assignedTransportOutageRetainsLeaseButConfirmedDenialWithdrawsIt() = fixture {f->
        f.server.policyReady=true;f.controller.callback(f.begin());f.idle()
        val ticket=f.controller.assignmentTicket()
        assertTrue(f.controller.beginAssignment(ticket,listOf(false)));f.idle()
        assertTrue(f.controller.finishAssignment(ticket,listOf(true),true));f.idle()
        val config=f.controller.assignedRuntime.config(f.journal.snapshot())
        f.server.policyStatus=503;f.controller.retry(f.journal.snapshot().generation);f.idle()
        assertEquals(config,f.controller.assignedRuntime.config(f.journal.snapshot()));assertTrue(f.controller.allowsConnect())
        f.server.policyStatus=403;f.controller.retry(f.journal.snapshot().generation);f.idle()
        assertEquals(LoginPhase.NEEDS_REAUTH,f.journal.snapshot().phase);assertFalse(f.controller.allowsConnect())
        assertFalse(f.controller.status().getJSONObject("assignedPolicy").getBoolean("runtimeAuthorized"))
    }
    @Test fun withdrawnOrUnreadableAssignmentRejectsRuntimeCommandsWithoutCrashing() = fixture {f->
        f.server.policyReady=true;f.controller.callback(f.begin());f.idle()
        val policies=io.syn443.android.vpn.RuntimePolicies(context) {f.controller}
        assertEquals("prepared",policies.read().journal.phase)
        assertTrue(policies.awaitingInitialPermit())
        assertThrows(IllegalStateException::class.java) { policies.config { "unassigned" } }
        // No running signed candidate exists yet. A managed client must not use
        // an unrelated default endpoint or the unapproved candidate as health.
        assertTrue(runCatching {policies.internetChecks("foreign")}.isFailure)
        val ticket=f.controller.assignmentTicket()
        assertTrue(f.controller.beginAssignment(ticket,listOf(false)));f.idle()
        val applying=policies.read()
        assertFalse(policies.awaitingInitialPermit())
        val candidate=checkNotNull(policies.allowed(applying.journal.candidate,applying))
        assertEquals(candidate.engineConfig, policies.config { error("local fallback must remain unavailable") })
        assertEquals(candidate.payload.activation.checks.filter {it.required && it.type=="https_204"},policies.internetChecks(candidate.payload.contentHash))
        assertTrue(runCatching {policies.internetChecks("foreign")}.isFailure)
        assertTrue(f.controller.finishAssignment(f.controller.assignmentTicket(),listOf(true),true));f.idle()
        assertEquals(candidate.payload.activation.checks.filter {it.required && it.type=="https_204"},policies.internetChecks(candidate.payload.contentHash))
        f.controller.assignedRuntime.clear()
        assertTrue(runCatching {policies.internetChecks(candidate.payload.contentHash)}.isFailure)
        assertTrue(policies.managed());assertEquals("blocked",policies.read().journal.phase)
        assertFalse(policies.awaitingInitialPermit())
        assertFalse(policies.begin(listOf(false)));assertFalse(policies.finish(listOf(true),true))
        assertFalse(policies.rollback("native_activation_failed"))
        var localRead=false
        assertTrue(runCatching {policies.config {localRead=true;"{}"}}.isFailure);assertFalse(localRead)
        val file=File(context.noBackupFilesDir,"login/${f.namespace}/intent.json");val original=file.readBytes()
        try {
            file.writeText("corrupt public intent")
            assertTrue(policies.managed());assertEquals("blocked",policies.read().journal.phase)
            assertFalse(policies.begin(listOf(false)));assertFalse(policies.finish(listOf(true),true))
            assertFalse(policies.rollback("native_activation_failed"));assertFalse(policies.refreshAssigned(true))
        } finally {file.writeBytes(original)}
    }
    @Test fun logoutCannotAcknowledgeRetirementWhileTheNativeOwnerLockIsHeld() = fixture {f->
        f.server.policyReady=true;f.controller.callback(f.begin());f.idle()
        val alias=f.journal.snapshot().keyAlias
        java.io.RandomAccessFile(File(context.noBackupFilesDir,"engine-owner.lock"),"rw").use {file->
            file.channel.lock().use {
                f.controller.cancel();Thread.sleep(250)
                assertEquals(LoginPhase.RETIRING,f.journal.snapshot().phase)
                assertTrue(f.controller.status().getBoolean("busy"));DeviceKey.open(alias)
            }
        }
        f.idle();assertEquals(LoginPhase.SIGNED_OUT,f.journal.snapshot().phase)
        assertThrows(IllegalStateException::class.java) {DeviceKey.open(alias)}
    }
    @Test fun wrongKeyAssignmentNeverGetsAReceiptOrUsableConfiguration() = fixture {f->
        f.server.policyReady=true;f.server.foreignPolicyKey=true
        f.controller.callback(f.begin());f.idle()
        val s=f.journal.snapshot();assertEquals(LoginPhase.PROVISIONING,s.phase);assertTrue(s.policyHash.isEmpty())
        assertNull(f.journal.readAssignment(s));assertFalse(f.controller.allowsConnect())
        assertEquals("INVALID_REPLY",f.controller.status().getString("reason"))
    }
    @Test fun rotatedSessionReplyLossRetriesItsPersistedOperationWithoutLosingThePolicy() = fixture {f->
        f.server.policyReady=true;f.server.shortAccess=true
        f.controller.callback(f.begin());f.idle();val first=f.journal.snapshot();assertEquals(LoginPhase.POLICY_CACHED,first.phase)
        f.server.dropRefresh=true;f.restart();val uncertain=f.journal.snapshot();assertEquals(LoginPhase.REFRESHING,uncertain.phase)
        f.restart();val resumed=f.journal.snapshot()
        assertEquals(LoginPhase.POLICY_CACHED,resumed.phase);assertEquals(1L,resumed.sessionGeneration)
        assertEquals(first.policyHash,resumed.policyHash);assertEquals(first.keyAlias,resumed.keyAlias)
        assertEquals(2,f.server.refreshBodies.size);assertEquals(f.server.refreshBodies[0],f.server.refreshBodies[1])
        assertEquals(1,f.server.enrollBodies.size);assertEquals(1L,f.server.sessions.getValue(resumed.thumbprint).generation)
    }
    @Test fun lostEnrollmentReplyRetriesExactPersistedBodyAndKeyAfterControllerRestart() = fixture {f->
        f.server.dropEnrollment=true;f.controller.callback(f.begin());f.idle()
        val uncertain=f.journal.snapshot();assertEquals(LoginPhase.ENROLLING,uncertain.phase)
        assertEquals(1,f.server.receipts.size);f.restart()
        val registered=f.journal.snapshot();assertEquals(LoginPhase.PROVISIONING,registered.phase)
        assertTrue(registered.keyAlias==uncertain.keyAlias && registered.generation==uncertain.generation)
        assertEquals(2,f.server.enrollBodies.size);assertTrue(f.server.enrollBodies[0]==f.server.enrollBodies[1]);assertEquals(1,f.server.receipts.size)
    }
    @Test fun cancelledCommittedEnrollmentCannotReturnAndFreshOwnerLoginCleansItsOrphan() = fixture {f->
        f.server.holdEnrollment=true;f.controller.callback(f.begin())
        assertTrue(f.server.enrollmentEntered.await(10,TimeUnit.SECONDS))
        val old=f.journal.snapshot();val started=SystemClock.elapsedRealtime();f.controller.cancel()
        assertTrue(SystemClock.elapsedRealtime()-started<3000)
        assertFalse(File(context.noBackupFilesDir,"login/${f.namespace}/protected.bin").exists())
        f.server.holdEnrollment=false;f.server.release.countDown();f.idle()
        assertEquals(LoginPhase.SIGNED_OUT,f.journal.snapshot().phase);assertEquals(1,f.journal.snapshot().tombstones.size)
        assertEquals("LOCAL_ONLY",f.controller.accountStatus().getString("unlinkResult"))
        assertThrows(IllegalStateException::class.java) {DeviceKey.open(old.keyAlias)}
        f.controller.callback(f.begin());f.idle()
        assertEquals(LoginPhase.PROVISIONING,f.journal.snapshot().phase);assertTrue(f.journal.snapshot().tombstones.isEmpty())
        assertEquals(1,f.server.activeKeys.size)
        val cleanup=f.server.paths.indexOf("/v1/identity/devices/revoke");assertTrue(cleanup>0 && cleanup<f.server.paths.lastIndexOf("/v1/devices/enroll"))
        assertEquals("CLEANUP_ACKNOWLEDGED",f.controller.accountStatus().getString("unlinkResult"))
        assertEquals(0,f.controller.status().getInt("cleanupPending"))
        assertFalse(f.controller.status().has("unlinkResult"))
    }
    @Test fun expiredFirstBrowserLinkCanRenewOnceWithoutRetiringItsKey() {
        val at=AtomicLong(-1)
        fixture(monotonicMillis={at.get().takeIf { it>=0 } ?: SystemClock.elapsedRealtime()}) { f->
            val obsolete=f.begin()
            val first=f.journal.snapshot()
            val previousUrl=f.controller.browserUrl(first.generation)
            val pending=checkNotNull(LoginPayload.decode(f.journal.readProtected(first),first).pending)
            at.set(pending.startedElapsedMs+299_999)
            assertTrue(f.controller.status().getBoolean("browserReady"))
            assertFalse(f.controller.startReauthentication(first.generation,first.revision))
            at.set(pending.startedElapsedMs+300_000)
            assertFalse(f.controller.status().getBoolean("browserReady"))
            assertTrue(f.controller.status().getBoolean("browserExpired"))
            assertFalse(f.controller.finishLocalBrowserExpiry(first.generation, first.revision))
            assertEquals(first, f.journal.snapshot())
            assertThrows(IllegalArgumentException::class.java) {f.controller.browserUrl(first.generation)}
            assertTrue(f.controller.startReauthentication(first.generation,first.revision));f.idle()
            val next=f.journal.snapshot()
            assertTrue(next.revision>first.revision)
            assertEquals(first.keyAlias,next.keyAlias)
            assertEquals(first.thumbprint,next.thumbprint)
            assertFalse(next.maybeRegistered)
            assertFalse(f.controller.startReauthentication(first.generation,first.revision))
            val fresh=f.controller.browserUrl(next.generation)
            assertNotEquals(previousUrl,fresh)
            f.controller.callback(obsolete);f.idle()
            assertEquals(next,f.journal.snapshot())
            assertEquals(fresh,f.controller.browserUrl(next.generation))
            assertTrue(f.server.enrollBodies.isEmpty())
            at.set(-1)
        }
    }

    @Test fun foregroundBrowserExpiryWithoutOfflinePolicyPreservesRegisteredIdentity() {
        val at = AtomicLong(-1)
        fixture(monotonicMillis = { at.get().takeIf { it >= 0 } ?: SystemClock.elapsedRealtime() }) { f ->
            f.server.policyReady = true
            f.controller.callback(f.begin()); f.idle()
            val enrolled = f.journal.snapshot()
            val key = DeviceKey.open(enrolled.keyAlias).publicKey.encoded
            f.server.policyStatus = 409
            f.server.policyProblem = "reauthentication_required"
            f.controller.retry(enrolled.generation); f.idle()
            val obsolete = f.repeatLogin()
            val browser = f.journal.snapshot()
            val pending = checkNotNull(LoginPayload.decode(f.journal.readProtected(browser), browser).pending)
            val paths = f.server.paths.toList()
            assertNull(f.journal.readOfflineReauth(browser))
            at.set(pending.startedElapsedMs + 299_999)
            assertFalse(f.controller.finishLocalBrowserExpiry(browser.generation, browser.revision))
            at.incrementAndGet()
            assertTrue(f.controller.status().getBoolean("browserExpired"))
            assertFalse(f.controller.finishLocalBrowserExpiry(browser.generation + 1, browser.revision))
            assertFalse(f.controller.finishLocalBrowserExpiry(browser.generation, browser.revision - 1))
            assertEquals(browser, f.journal.snapshot())

            assertTrue(f.controller.finishLocalBrowserExpiry(browser.generation, browser.revision)); f.idle()
            val after = f.journal.snapshot()
            assertEquals(LoginRecovery.needsReauthentication(browser, browser.generation), after)
            val status = f.controller.status()
            assertTrue(status.getBoolean("canReauthenticate"))
            assertFalse(status.getBoolean("browserReady"))
            assertFalse(status.getBoolean("browserExpired"))
            assertFalse(f.controller.allowsConnect())
            assertFalse(f.controller.finishLocalBrowserExpiry(browser.generation, browser.revision))
            assertThrows(IllegalArgumentException::class.java) { f.controller.callback(obsolete) }
            assertArrayEquals(key, DeviceKey.open(after.keyAlias).publicKey.encoded)

            f.repeatLogin()
            val newer = f.journal.snapshot()
            assertEquals(enrolled.deviceId, newer.deviceId)
            assertEquals(enrolled.keyAlias, newer.keyAlias)
            assertEquals(enrolled.thumbprint, newer.thumbprint)
            assertFalse(f.controller.finishLocalBrowserExpiry(browser.generation, browser.revision))
            assertEquals(newer, f.journal.snapshot())
            assertEquals(paths, f.server.paths)
        }
    }

    @Test fun foregroundBrowserExpiryAtOfflineDeadlineCannotRestorePermit() {
        val advance = AtomicLong()
        val at = AtomicLong(-1)
        fixture(monotonicMillis = { at.get().takeIf { it >= 0 } ?: (SystemClock.elapsedRealtime() + advance.get()) }) { f ->
            val (browser) = f.beginOfflineBrowser(advance)
            val paths = f.server.paths.toList()
            at.set(checkNotNull(f.journal.readOfflineReauth(browser)).deadlineElapsed)
            assertTrue(f.controller.status().getBoolean("browserExpired"))
            assertTrue(f.controller.finishLocalBrowserExpiry(browser.generation, browser.revision)); f.idle()
            val after = f.journal.snapshot()
            assertEquals(LoginRecovery.needsReauthentication(browser, browser.generation), after)
            assertNull(f.journal.readOfflineReauth(after))
            assertFalse(f.controller.allowsConnect())
            f.restart()
            assertEquals(LoginPhase.NEEDS_REAUTH, f.journal.snapshot().phase)
            assertEquals(browser.deviceId, f.journal.snapshot().deviceId)
            assertFalse(f.controller.allowsConnect())
            assertEquals(paths, f.server.paths)
        }
    }

    @Test fun expiredRegisteredBrowserKeepsOriginalDeviceOnRenewedLogin() {
        val advance = AtomicLong(0)
        fixture(monotonicMillis = { SystemClock.elapsedRealtime() + advance.get() }) { f ->
            f.server.policyReady = true
            f.controller.callback(f.begin()); f.idle()
            val enrolled = f.journal.snapshot()
            assertEquals(LoginPhase.POLICY_CACHED, enrolled.phase)
            val publicKey = DeviceKey.open(enrolled.keyAlias).publicKey.encoded
            f.server.policyStatus = 409
            f.server.policyProblem = "reauthentication_required"
            f.controller.retry(enrolled.generation); f.idle()
            assertEquals(LoginPhase.NEEDS_REAUTH, f.journal.snapshot().phase)
            val obsolete = f.repeatLogin()
            val old = f.journal.snapshot()
            val pending = checkNotNull(LoginPayload.decode(f.journal.readProtected(old), old).pending)
            advance.set(300_000)
            f.server.clockAdvanceMs = advance.get()
            assertTrue(SystemClock.elapsedRealtime() + advance.get() >= pending.startedElapsedMs + 300_000)
            assertTrue(f.controller.status().getBoolean("browserExpired"))
            assertThrows(IllegalArgumentException::class.java) { f.controller.browserUrl(old.generation) }
            val fresh = f.repeatLogin()
            f.controller.callback(obsolete); f.idle()
            assertEquals(LoginPhase.BROWSER, f.journal.snapshot().phase)
            assertEquals(1, f.server.enrollBodies.size)
            f.server.policyStatus = 200
            // The previous policy's signed refresh deadline passed while the user was away.
            f.server.policyRevision++
            f.controller.callback(fresh); f.idle()
            val restored = f.journal.snapshot()
            assertEquals(LoginPhase.POLICY_CACHED, restored.phase)
            assertEquals(enrolled.deviceId, restored.deviceId)
            assertEquals(enrolled.keyAlias, restored.keyAlias)
            assertEquals(enrolled.generation, restored.generation)
            assertEquals(enrolled.thumbprint, restored.thumbprint)
            assertArrayEquals(publicKey, DeviceKey.open(restored.keyAlias).publicKey.encoded)
            assertEquals(2, f.server.enrollBodies.size)
        }
    }

    @Test fun staleReviewedLogoutCannotStopVpnOrRetireAnEnrolledDevice() = fixture {f->
        f.server.policyReady=true
        val callback=f.begin()
        val browser=f.journal.snapshot()
        assertFalse(f.controller.status().getBoolean("registrationMayExist"))
        f.controller.callback(callback)
        f.idle()
        val enrolled=f.journal.snapshot()
        assertEquals(LoginPhase.POLICY_CACHED,enrolled.phase)
        assertTrue(f.controller.status().getBoolean("registrationMayExist"))
        var stops=0
        assertFalse(f.controller.cancelReviewed(browser.generation,browser.revision) { stops++ })
        assertFalse(f.controller.cancelReviewed(enrolled.generation+1,enrolled.revision) { stops++ })
        assertEquals(0,stops)
        assertEquals(enrolled,f.journal.snapshot())
        assertEquals(enrolled.thumbprint,Identity.thumbprint(DeviceKey.open(enrolled.keyAlias).publicKey))
        assertTrue(f.controller.cancelReviewed(enrolled.generation,enrolled.revision) { stops++ })
        f.idle()
        assertFalse(f.controller.cancelReviewed(enrolled.generation,enrolled.revision) { stops++ })
        assertEquals(1,stops)
        assertEquals(LoginPhase.SIGNED_OUT,f.journal.snapshot().phase)
        assertThrows(IllegalStateException::class.java) { DeviceKey.open(enrolled.keyAlias) }
    }

    @Test fun unreadableJournalStillCancelsNetworkAndRetiresTheOwnedPrivateKey() = fixture {f->
        f.server.holdEnrollment=true;f.controller.callback(f.begin())
        assertTrue(f.server.enrollmentEntered.await(10,TimeUnit.SECONDS))
        val old=f.journal.snapshot();val file=File(context.noBackupFilesDir,"login/${f.namespace}/intent.json")
        val original=file.readBytes()
        try {
            file.writeText("corrupt public intent")
            assertThrows(LoginStorageException::class.java) {f.controller.cancel()}
            f.server.release.countDown();f.idle()
            assertEquals("BLOCKED",f.controller.status().getString("phase"))
            assertThrows(IllegalStateException::class.java) {DeviceKey.open(old.keyAlias)}
        } finally {file.writeBytes(original);f.server.release.countDown()}
        // Restoring only public metadata cannot revive the deleted proof key or apply a late reply.
        assertEquals(LoginPhase.ENROLLING,f.journal.snapshot().phase)
        f.controller.cancel();f.idle()
        assertEquals(LoginPhase.SIGNED_OUT,f.journal.snapshot().phase)
        assertEquals(1,f.journal.snapshot().tombstones.size)
        assertFalse(File(context.noBackupFilesDir,"login/${f.namespace}/protected.bin").exists())
    }

    @Test fun managedControllerClaimsNamespaceBeforeFetchAndRestoresProtectedMaterialWithoutRefetch()=fixture{f->
        f.server.policyReady=true;f.server.managedOverlayPolicy=true
        f.server.beforeOverlayFetch={
            val login=f.journal.snapshot();val binding=f.server.overlayBinding(login.thumbprint)
            assertEquals(listOf(ManagedOverlay.namespace(binding.address)),login.overlayNamespaces)
            assertEquals(LoginPhase.POLICY_CACHED,login.phase)
        }
        f.controller.callback(f.begin());f.idle()
        val login=f.journal.snapshot();val view=f.controller.assignedRuntime.read(login)
        assertTrue(f.controller.status().getJSONObject("assignedPolicy").getBoolean("candidateValidated"))
        assertFalse(f.controller.status().getJSONObject("assignedPolicy").getBoolean("runtimeAuthorized"))
        val raw=view.candidate!!.engineConfig;assertFalse(raw.contains(f.server.overlaySetupValue))
        val rendered=org.json.JSONObject(f.controller.renderAssigned(raw,File(context.noBackupFilesDir,f.namespace)))
        val outbound=rendered.getJSONArray("outbounds").getJSONObject(0)
        assertEquals(f.server.overlaySetupValue,outbound.getString("setup_key"));assertFalse(outbound.has("managed"))
        assertEquals(ManagedOverlayStorage(context,f.namespace).directory(login.overlayNamespaces.single()).absolutePath,outbound.getString("state_directory"))
        assertEquals(1,f.server.overlayFetchBodies.size)
        f.restart();assertEquals(login.overlayNamespaces,f.journal.snapshot().overlayNamespaces)
        assertTrue(f.controller.status().getJSONObject("assignedPolicy").getBoolean("candidateValidated"))
        assertEquals(1,f.server.overlayFetchBodies.size)
        assertThrows(IllegalArgumentException::class.java){f.controller.renderAssigned(raw+" ",context.noBackupFilesDir)}
    }
    @Test fun managedControllerNativeReceiptErasesGrantAndRecoversKeylessWhileConsumptionIsOffline()=fixture{f->
        f.server.policyReady=true;f.server.managedOverlayPolicy=true;f.server.dropOverlayConsume=true
        f.controller.callback(f.begin());f.idle()
        assertTrue(f.controller.beginAssignment(f.controller.assignmentTicket(),listOf(false)));f.idle()
        val applying=f.controller.assignmentTicket();val login=f.journal.snapshot()
        val raw=f.controller.assignedRuntime.config(login);val hash=Policy.hash(raw);val owned=login.overlayNamespaces.single()
        val session=UUID.randomUUID().toString();f.controller.overlayStarting(session,hash,f.controller.overlayStamp(hash))
        val evidence=Identity.random();val proof=org.json.JSONObject().put("namespace",owned).put("identityEvidence",evidence).toString()
        assertFalse(f.controller.overlayIdentity(UUID.randomUUID().toString(),hash,proof){true})
        assertFalse(f.controller.overlayIdentity(session,hash,proof){false})
        assertTrue(f.controller.overlayIdentity(session,hash,proof){true});f.idle()
        val vault=OverlayVault(context,owned,{true},{0},f.namespace)
        assertEquals(OverlayPhase.ERASED,vault.snapshot()!!.phase);assertEquals(evidence,vault.snapshot()!!.identityEvidence)
        assertFalse(f.controller.overlayHasSetup(hash));assertTrue(f.controller.overlayNeedsRotation(hash))
        val keyless=org.json.JSONObject(f.controller.renderAssigned(raw,File(context.noBackupFilesDir,f.namespace))).getJSONArray("outbounds").getJSONObject(0)
        assertFalse(keyless.has("setup_key"));assertEquals(owned,keyless.getString("managed_namespace"))
        assertTrue(f.controller.finishAssignment(applying,listOf(true),true));f.idle()
        assertNotNull(f.journal.readAssignment(f.journal.snapshot())!!.journal.active)
        f.server.dropOverlayConsume=false;f.controller.retry(f.journal.snapshot().generation);f.idle()
        assertEquals(OverlayPhase.ACKNOWLEDGED,vault.snapshot()!!.phase)
        assertTrue(f.server.overlayConsumeBodies.isNotEmpty());assertEquals(1,f.server.overlayConsumeBodies.toSet().size)
        assertEquals(1,f.server.overlayFetchBodies.size)
        f.server.policyStatus=503;f.restart()
        assertEquals(owned,f.journal.snapshot().overlayNamespaces.single())
        assertEquals(raw,f.controller.assignedRuntime.config(f.journal.snapshot()))
        assertFalse(org.json.JSONObject(f.controller.renderAssigned(raw,File(context.noBackupFilesDir,f.namespace))).getJSONArray("outbounds").getJSONObject(0).has("setup_key"))
        assertEquals(1,f.server.overlayFetchBodies.size)
    }
    @Test fun periodicOverlayErasureRetryPreservesOperationAndBackoffWithoutPolicy() {
        val advance=AtomicLong()
        fixture(monotonicMillis={SystemClock.elapsedRealtime()+advance.get()}) {f->
            f.server.policyRefreshAfterMs=600_000
            f.server.dropOverlayConsume=true
            val (_,hash)=f.startKeylessOverlay()
            val login=f.journal.snapshot()
            val vault=OverlayVault(context,login.overlayNamespaces.single(),{true},{0},f.namespace)
            val original=checkNotNull(vault.snapshot())
            assertEquals(OverlayPhase.ERASED,original.phase)
            val body=original.operation.body()
            assertEquals(listOf(body),f.server.overlayConsumeBodies)
            val before=checkNotNull(f.journal.readAssignment(login))
            f.server.policyStatus=503
            val start=f.server.paths.size
            fun tick(ms:Long,expectedCount:Int) {
                f.server.clockAdvanceMs=advance.addAndGet(ms)
                f.controller.refreshAssignment(false);f.idle()
                assertEquals(List(expectedCount){body},f.server.overlayConsumeBodies)
            }
            tick(5_000,2) // a second lost ACK
            f.server.dropOverlayConsume=false
            f.server.overlayConsumeStatus=429
            tick(0,2)
            tick(10_000,3)
            f.server.overlayConsumeStatus=200
            tick(20_000,3) // rate limit outlasts the ordinary exponential delay
            assertEquals(original,vault.snapshot())
            tick(40_000,4)
            assertEquals(OverlayPhase.ACKNOWLEDGED,vault.snapshot()!!.phase)
            tick(60_000,4)
            assertEquals(listOf(body),f.server.overlayFetchBodies)
            assertTrue(f.server.paths.drop(start).none{it=="/v1/device/policy" || it=="/v1/device/session/refresh"})
            assertEquals(login,f.journal.snapshot())
            val after=checkNotNull(f.journal.readAssignment(login))
            assertEquals(before.time,after.time);assertEquals(before.journal.active,after.journal.active)
            assertEquals("keyless",f.controller.overlayLaunchMode(hash));assertFalse(f.controller.overlayHasSetup(hash))
        }
    }

    @Test fun coldOverlayErasureRetryYieldsToDuePolicyAndSurvivesItsFailure() {
        val advance=AtomicLong()
        fixture(monotonicMillis={SystemClock.elapsedRealtime()+advance.get()}) {f->
            f.server.dropOverlayConsume=true
            val (_,hash)=f.startKeylessOverlay()
            val login=f.journal.snapshot()
            val vault=OverlayVault(context,login.overlayNamespaces.single(),{true},{0},f.namespace)
            val original=checkNotNull(vault.snapshot())
            assertEquals(OverlayPhase.ERASED,original.phase)
            f.server.policyStatus=503;f.server.dropOverlayConsume=false
            f.restart()
            assertEquals(original,vault.snapshot())
            assertEquals("keyless",f.controller.overlayLaunchMode(hash))
            val policy="/v1/device/policy"
            val due=f.server.paths.size
            // The access token has expired. Session renewal and the due policy
            // read must run before cleanup, even though the ACK is also due.
            f.server.clockAdvanceMs=advance.addAndGet(601_000)
            assertTrue(f.controller.refreshAssignment(false));f.idle()
            val refresh="/v1/device/session/refresh"
            assertEquals(listOf(refresh,policy),f.server.paths.drop(due).filter{it==policy || it==refresh})
            assertEquals(login.sessionGeneration+1,f.journal.snapshot().sessionGeneration)
            assertEquals(listOf(original.operation.body()),f.server.overlayConsumeBodies)
            assertEquals(original,vault.snapshot())
            val start=f.server.paths.size
            assertTrue(f.controller.refreshAssignment(false));f.idle()
            assertEquals(listOf("/v1/device/overlay/consume"),f.server.paths.drop(start))
            assertEquals(List(2){original.operation.body()},f.server.overlayConsumeBodies)
            assertEquals(OverlayPhase.ACKNOWLEDGED,vault.snapshot()!!.phase)
            assertEquals(original.identityEvidence,vault.snapshot()!!.identityEvidence)
            assertEquals(1,f.server.overlayFetchBodies.size)
            val raw=f.controller.assignedRuntime.config(f.journal.snapshot())
            val outbound=org.json.JSONObject(f.controller.renderAssigned(raw,File(context.noBackupFilesDir,f.namespace)))
                .getJSONArray("outbounds").getJSONObject(0)
            assertFalse(outbound.has("setup_key"))
        }
    }

    @Test fun overlayErasureThrottleSurvivesGrantChangeForSamePeer() { verifyErasureThrottle(restart=false) }

    @Test fun coldOverlayErasureWaitsThroughImmediatePolicyRefreshAfterThrottle() { verifyErasureThrottle(restart=true) }

    private fun verifyErasureThrottle(restart:Boolean) {
        val advance=AtomicLong()
        fixture(monotonicMillis={SystemClock.elapsedRealtime()+advance.get()}) {f->
            f.server.policyRefreshAfterMs=600_000;f.server.overlayConsumeStatus=429
            val (_,activeHash)=f.startKeylessOverlay()
            val login=f.journal.snapshot()
            val vault=OverlayVault(context,login.overlayNamespaces.single(),{true},{0},f.namespace)
            val erased=checkNotNull(vault.snapshot())
            assertEquals(OverlayPhase.ERASED,erased.phase)
            f.server.overlayConsumeStatus=200
            if(restart) {
                f.restart()
                assertEquals(erased,vault.snapshot())
                assertEquals(listOf(erased.operation.body()),f.server.overlayConsumeBodies)
            }
            f.server.overlayReference=Identity.random();f.server.overlayVersion=2
            f.server.policyRevision=2;f.server.managedTag="renamed-home"
            f.server.clockAdvanceMs=advance.addAndGet(5_000)
            assertTrue(f.controller.refreshAssignment(true));f.idle()
            val candidate=checkNotNull(f.controller.assignedRuntime.read(f.journal.snapshot()).candidate)
            assertEquals(2L,candidate.payload.revision);assertNotEquals(activeHash,candidate.payload.contentHash)
            assertEquals("keyless",f.controller.overlayLaunchMode(candidate.payload.contentHash))
            assertEquals("keyless",f.controller.overlayLaunchMode(activeHash))
            assertEquals(erased,vault.snapshot())
            assertEquals(listOf(erased.operation.body()),f.server.overlayConsumeBodies)
            f.server.clockAdvanceMs=advance.addAndGet(56_000)
            assertTrue(f.controller.refreshAssignment(false));f.idle()
            assertEquals(OverlayPhase.ACKNOWLEDGED,vault.snapshot()!!.phase)
            assertEquals(List(2){erased.operation.body()},f.server.overlayConsumeBodies)
            assertEquals(listOf(erased.operation.body()),f.server.overlayFetchBodies)
        }
    }

    @Test fun overlayErasureRetryHonorsDenialAndQueuedLogout() {
        for(code in listOf(401,403,200)) {
            val advance=AtomicLong()
            val beforeQueue=AtomicReference<(() -> Unit)?>(null)
            fixture(beforeQueue={beforeQueue.getAndSet(null)?.invoke()},
                monotonicMillis={SystemClock.elapsedRealtime()+advance.get()}) {f->
                f.server.dropOverlayConsume=true
                val (session,_)=f.startKeylessOverlay()
                val login=f.journal.snapshot()
                val body=f.server.overlayConsumeBodies.single()
                f.server.dropOverlayConsume=false;f.server.overlayConsumeStatus=code
                f.server.clockAdvanceMs=advance.addAndGet(5_000)
                if(code==200) {
                    // Invalidate the admitted retry before the worker gets it.
                    f.controller.overlayStopped(session)
                    beforeQueue.set {f.controller.cancel()}
                }
                assertTrue(f.controller.refreshAssignment(false));f.idle()
                assertFalse(f.controller.status().getJSONObject("assignedPolicy").getBoolean("runtimeAuthorized"))
                if(code==200) {
                    assertEquals(LoginPhase.SIGNED_OUT,f.journal.snapshot().phase)
                    f.server.managedOverlayPolicy=false;f.server.subject="synthetic-other-owner"
                    f.controller.callback(f.begin());f.idle()
                    val other=f.journal.snapshot()
                    assertEquals(LoginPhase.POLICY_CACHED,other.phase)
                    assertNotEquals(login.ownerTag,other.ownerTag);assertNotEquals(login.generation,other.generation)
                } else {
                    assertEquals(LoginPhase.NEEDS_REAUTH,f.journal.snapshot().phase)
                    assertFalse(f.controller.allowsConnect())
                }
                f.server.clockAdvanceMs=advance.addAndGet(10_000)
                f.controller.refreshAssignment(false);f.idle()
                assertEquals(List(if(code==200)1 else 2){body},f.server.overlayConsumeBodies)
                assertEquals(1,f.server.overlayFetchBodies.size)
            }
        }
    }

    private fun Fixture.startKeylessOverlay(beforeIdentity:(()->Unit)?=null): Pair<String,String> {
        server.policyReady=true
        server.managedOverlayPolicy=true
        controller.callback(begin());idle()
        assertTrue(controller.beginAssignment(controller.assignmentTicket(),listOf(false)));idle()
        val applying=controller.assignmentTicket()
        val login=journal.snapshot()
        val hash=Policy.hash(controller.assignedRuntime.config(login))
        val session=UUID.randomUUID().toString()
        controller.overlayStarting(session,hash,controller.overlayStamp(hash))
        assertEquals("enrolling",controller.overlayLaunchMode(hash))
        assertNull(controller.captureOverlayLease(session,hash))
        beforeIdentity?.invoke()
        val proof=org.json.JSONObject().put("namespace",login.overlayNamespaces.single())
            .put("identityEvidence",Identity.random()).toString()
        // The old registration callback must also fail when a launch with
        // the same session and hash replaces it during the admission check.
        var replaced=false
        assertFalse(controller.overlayIdentity(session,hash,proof){
            if(!replaced){replaced=true;controller.overlayStarting(session,hash,controller.overlayStamp(hash))}
            true
        })
        assertTrue(replaced)
        assertTrue(controller.overlayIdentity(session,hash,proof){true});idle()
        assertTrue(controller.finishAssignment(applying,listOf(true),true));idle()
        assertEquals("keyless",controller.overlayLaunchMode(hash))
        // Registration replaced the material, but the host still launched with a setup key.
        assertNull(controller.captureOverlayLease(session,hash))
        controller.overlayStopped(session)
        assertNull(controller.captureOverlayLease(session,hash))
        controller.overlayStarting(session,hash,controller.overlayStamp(hash))
        return session to hash
    }
    private fun Fixture.restrictedState(expected:String,login:LoginIntent=journal.snapshot()):String {
        val result=controller.restrictedAvailability(login.generation,login.revision)
        assertEquals(expected,result.getString("state"))
        if(expected=="HIDDEN" || expected=="APPROVED") {
            assertFalse(result.containsKey("ticket"))
            return ""
        }
        return checkNotNull(result.getString("ticket")).also {assertTrue(it.matches(Regex("[0-9a-f]{32}")))}
    }

    private fun Fixture.startRestrictedOverlay():LoginIntent {
        server.extendedOverlayHead=null
        val (session,hash)=startKeylessOverlay { restrictedState("HIDDEN") }
        val login=journal.snapshot()
        val view=controller.assignedRuntime.read(login)
        assertEquals("committed",view.state.journal.phase)
        assertFalse(checkNotNull(view.permit).offlineOnly)
        val material=checkNotNull(controller.captureOverlayLease(session,hash)).material
        assertEquals("keyless",material.launchMode)
        assertTrue(material.identityEvidence.isNotEmpty())
        controller.overlayStopped(session)
        assertFalse(journal.hasRestrictedNetBird(login))
        server.extendedOverlayHead=server.capabilities.getValue(login.thumbprint).sorted()
        server.extendedOverlayVersion=server.capabilityVersions[login.thumbprint]?:0L
        return login
    }

    @Test fun restrictedInventoryRequiresCurrentRegisteredOverlayAndFreshTicket() {
        fixture(reportVpnOn={false}) { f ->
            f.server.policyReady=true
            f.controller.callback(f.begin());f.idle()
            assertTrue(f.controller.beginAssignment(f.controller.assignmentTicket(),listOf(false)));f.idle()
            assertTrue(f.controller.finishAssignment(f.controller.assignmentTicket(),listOf(true),true));f.idle()
            val ordinary=f.journal.snapshot()
            assertEquals("committed",f.controller.assignedRuntime.read(ordinary).state.journal.phase)
            assertTrue(ordinary.overlayNamespaces.isEmpty())
            f.restrictedState("HIDDEN")
        }
        val offset=AtomicLong()
        fixture(reportVpnOn={false},monotonicMillis={SystemClock.elapsedRealtime()+offset.get()}) { f ->
            f.restrictedState("HIDDEN")
            val login=f.startRestrictedOverlay()
            val requests=f.server.paths.size
            f.restrictedState("HIDDEN",login.copy(generation=login.generation+1))
            f.restrictedState("HIDDEN",login.copy(revision=login.revision+1))
            val ticket=f.restrictedState("AVAILABLE")
            val foreign=(if(ticket.first()=='0')"1" else "0")+ticket.drop(1)
            assertFalse(f.controller.submitRestrictedInventory(ticket.dropLast(1),true))
            assertFalse(f.controller.submitRestrictedInventory(foreign,true))
            assertFalse(f.controller.submitRestrictedInventory(ticket,false))
            val expiring=f.restrictedState("AVAILABLE")
            assertNotEquals(ticket,expiring)
            assertFalse(f.controller.submitRestrictedInventory(ticket,true))
            offset.addAndGet(90_000)
            f.server.clockAdvanceMs+=90_000
            assertFalse(f.controller.submitRestrictedInventory(expiring,true))
            val renewed=f.restrictedState("AVAILABLE")
            assertNotEquals(expiring,renewed)
            f.idle()
            assertEquals(requests,f.server.paths.size)
            val assignment=f.controller.assignmentTicket()
            f.server.policyRevision++
            f.server.policyLifetimeMs+=120_000L
            f.controller.retry(login.generation);f.idle()
            assertEquals(login.deviceId,f.journal.snapshot().deviceId)
            assertNotEquals(assignment,f.controller.assignmentTicket())
            assertFalse(f.controller.submitRestrictedInventory(renewed,true))
            assertTrue(f.server.extendedOverlayMethods.isEmpty())
            assertFalse(f.journal.hasRestrictedNetBird(f.journal.snapshot()))
        }
    }

    @Test fun restrictedInventoryExplicitApprovalKeepsDeviceAndEnrollment()=fixture(reportVpnOn={false}) { f ->
        val before=f.startRestrictedOverlay()
        val assignment=f.controller.assignmentTicket()
        val key=DeviceKey.open(before.keyAlias).publicKey.encoded
        val enroll=f.server.enrollBodies.size
        val grants=f.server.overlayFetchBodies.size
        val proposals=f.server.capabilityBodies.size
        val requests=f.server.paths.size
        val ticket=f.restrictedState("AVAILABLE")
        assertTrue(f.controller.submitRestrictedInventory(ticket,true))
        f.idle()
        val after=f.journal.snapshot()
        assertFalse(f.controller.submitRestrictedInventory(ticket,true))
        f.restrictedState("APPROVED")
        assertEquals(listOf("GET","POST","GET"),f.server.extendedOverlayMethods)
        assertEquals(List(3){"/v1/device/capabilities"},f.server.paths.drop(requests))
        assertEquals(proposals+1,f.server.capabilityBodies.size)
        assertEquals(enroll,f.server.enrollBodies.size)
        assertEquals(grants,f.server.overlayFetchBodies.size)
        assertEquals(before.deviceId,after.deviceId)
        assertEquals(before.generation,after.generation)
        assertEquals(before.sessionGeneration,after.sessionGeneration)
        assertEquals(before.keyAlias,after.keyAlias)
        assertEquals(before.thumbprint,after.thumbprint)
        assertArrayEquals(key,DeviceKey.open(after.keyAlias).publicKey.encoded)
        assertEquals(before.overlayNamespaces,after.overlayNamespaces)
        assertEquals(assignment,f.controller.assignmentTicket())
        assertTrue(f.journal.hasRestrictedNetBird(after))
        val stored=LoginPayload.decode(f.journal.readProtected(after),after)
        assertEquals(IdentityOperation.legacyEnrollmentCapabilities.sorted(),stored.advertisedCapabilities)
    }

    @Test fun restrictedInventoryPendingAndLostReplyRecoverWithReadOnlyConfirmation() {
        for(queued in listOf(true,false)) fixture(reportVpnOn={false}) { f ->
            f.startRestrictedOverlay()
            f.server.holdCapabilities=queued
            f.server.dropCapabilityAck=!queued
            val requests=f.server.paths.size
            val ticket=f.restrictedState("AVAILABLE")
            assertTrue(f.controller.submitRestrictedInventory(ticket,true))
            f.idle()
            assertEquals(listOf("GET","POST"),f.server.extendedOverlayMethods)
            assertFalse(f.server.dropCapabilityAck)
            assertFalse(f.journal.hasRestrictedNetBird(f.journal.snapshot()))
            assertFalse(f.controller.submitRestrictedInventory(ticket,true))
            var poll=f.restrictedState("PENDING")
            assertNotEquals(ticket,poll)
            assertFalse(f.controller.submitRestrictedInventory(poll,true))
            if(queued) {
                assertTrue(f.controller.submitRestrictedInventory(poll,false))
                f.idle()
                assertEquals(listOf("GET","POST","GET"),f.server.extendedOverlayMethods)
                assertFalse(f.journal.hasRestrictedNetBird(f.journal.snapshot()))
                poll=f.restrictedState("PENDING")
                // Approval happens on the server between the two explicit reads.
                f.server.extendedOverlayHead=CapabilityNegotiation.restrictedInventory
                f.server.extendedOverlayVersion++
                f.server.holdCapabilities=false
            }
            assertTrue(f.controller.submitRestrictedInventory(poll,false))
            f.idle()
            f.restrictedState("APPROVED")
            assertTrue(f.journal.hasRestrictedNetBird(f.journal.snapshot()))
            assertFalse(f.controller.submitRestrictedInventory(poll,false))
            val expected=listOf("GET","POST")+List(if(queued)2 else 1){"GET"}
            assertEquals(expected,f.server.extendedOverlayMethods)
            assertEquals(List(expected.size){"/v1/device/capabilities"},f.server.paths.drop(requests))
        }
    }

    @Test fun restrictedInventoryRetryRequiresReadAfterGraceAndNewConsent() {
        val offset=AtomicLong()
        fixture(reportVpnOn={false},monotonicMillis={SystemClock.elapsedRealtime()+offset.get()}) { f ->
            f.startRestrictedOverlay()
            f.server.holdCapabilities=true
            val first=f.restrictedState("AVAILABLE")
            assertTrue(f.controller.submitRestrictedInventory(first,true))
            f.idle()
            val proposal=f.server.capabilityBodies.last()
            val expired=f.restrictedState("PENDING")
            offset.addAndGet(90_000)
            f.server.clockAdvanceMs+=90_000
            assertFalse(f.controller.submitRestrictedInventory(expired,false))
            // Time alone never offers another POST. A new read must still see an incomplete head.
            val poll=f.restrictedState("PENDING")
            assertFalse(f.controller.submitRestrictedInventory(poll,true))
            assertTrue(f.controller.submitRestrictedInventory(poll,false))
            f.idle()
            val retry=f.restrictedState("RETRY")
            assertEquals(listOf("GET","POST","GET"),f.server.extendedOverlayMethods)
            assertFalse(f.journal.hasRestrictedNetBird(f.journal.snapshot()))
            assertFalse(f.controller.submitRestrictedInventory(first,true))
            assertFalse(f.controller.submitRestrictedInventory(retry,false))
            f.server.holdCapabilities=false
            assertTrue(f.controller.submitRestrictedInventory(retry,true))
            f.idle()
            assertFalse(f.controller.submitRestrictedInventory(retry,true))
            f.restrictedState("APPROVED")
            assertTrue(f.journal.hasRestrictedNetBird(f.journal.snapshot()))
            assertEquals(listOf("GET","POST","GET","GET","POST","GET"),f.server.extendedOverlayMethods)
            assertTrue(proposal==f.server.capabilityBodies.last())
        }
    }

    @Test fun restrictedInventoryDeclinesOnlyWhileTicketIsCurrent() {
        val offset=AtomicLong()
        fixture(reportVpnOn={false},monotonicMillis={SystemClock.elapsedRealtime()+offset.get()}) { f ->
            val login=f.startRestrictedOverlay()
            fun advance(ms:Long) {
                offset.addAndGet(ms)
                f.server.clockAdvanceMs+=ms
            }
            f.server.denyExtendedProposal={}
            assertTrue(f.controller.submitRestrictedInventory(f.restrictedState("AVAILABLE"),true))
            f.idle()
            val retry=f.restrictedState("DECLINED")
            assertEquals(listOf("GET","POST"),f.server.extendedOverlayMethods)
            assertFalse(f.journal.hasRestrictedNetBird(login))
            // The same 403 arrives during a later review, just after its ticket expires.
            advance(75_000)
            f.server.denyExtendedProposal={advance(15_000)}
            assertTrue(f.controller.submitRestrictedInventory(retry,true))
            f.idle()
            assertEquals(90_000L,offset.get())
            assertEquals(listOf("GET","POST","GET","POST"),f.server.extendedOverlayMethods)
            val pending=f.restrictedState("PENDING")
            assertFalse(f.controller.submitRestrictedInventory(pending,true))
            assertFalse(f.journal.hasRestrictedNetBird(login))
        }
    }

    @Test fun restrictedInventoryLogoutDropsLateConfirmationRead()=fixture(reportVpnOn={false}) { f ->
        val previous=f.startRestrictedOverlay()
        val entered=CountDownLatch(1)
        val release=CountDownLatch(1)
        val returned=AtomicBoolean()
        f.server.beforeExtendedReadReply={ read ->
            if(read==2) {
                entered.countDown()
                check(release.await(12,TimeUnit.SECONDS))
                returned.set(true)
            }
        }
        val ticket=f.restrictedState("AVAILABLE")
        try {
            assertTrue(f.controller.submitRestrictedInventory(ticket,true))
            assertTrue(entered.await(12,TimeUnit.SECONDS))
            assertEquals(CapabilityNegotiation.restrictedInventory,f.server.extendedOverlayHead)
            assertFalse(f.journal.hasRestrictedNetBird(previous))
            f.controller.cancel()
        } finally {release.countDown()}
        f.idle()
        assertTrue(returned.get())
        assertEquals(LoginPhase.SIGNED_OUT,f.journal.snapshot().phase)
        f.restrictedState("HIDDEN")
        f.server.beforeExtendedReadReply=null
        val next=f.startRestrictedOverlay()
        assertNotEquals(previous.generation,next.generation)
        assertNotEquals(previous.thumbprint,next.thumbprint)
        assertFalse(f.controller.submitRestrictedInventory(ticket,true))
        f.restrictedState("AVAILABLE")
        assertFalse(f.journal.hasRestrictedNetBird(next))
        assertEquals(listOf("GET","POST","GET"),f.server.extendedOverlayMethods)
    }

    @Test fun restrictedInventoryLogoutRejectsOldSessionTicket()=fixture(reportVpnOn={false}) { f ->
        val previous=f.startRestrictedOverlay()
        val ticket=f.restrictedState("AVAILABLE")
        f.controller.cancel();f.idle()
        assertEquals(LoginPhase.SIGNED_OUT,f.journal.snapshot().phase)
        f.restrictedState("HIDDEN")
        assertFalse(f.controller.submitRestrictedInventory(ticket,true))
        val next=f.startRestrictedOverlay()
        assertNotEquals(previous.generation,next.generation)
        assertNotEquals(previous.thumbprint,next.thumbprint)
        f.restrictedState("HIDDEN",previous)
        val current=f.restrictedState("AVAILABLE")
        assertNotEquals(ticket,current)
        assertFalse(f.controller.submitRestrictedInventory(ticket,true))
        assertTrue(f.server.extendedOverlayMethods.isEmpty())
        assertTrue(f.controller.submitRestrictedInventory(current,true))
        f.idle()
        f.restrictedState("APPROVED")
        assertEquals(listOf("GET","POST","GET"),f.server.extendedOverlayMethods)
    }

    @Test fun visibleOverlayRefreshUsesOnlyApprovedInventoryAndPersistsSeparateReceipts() {
        val offset=java.util.concurrent.atomic.AtomicLong()
        fixture(reportVpnOn={false},monotonicMillis={SystemClock.elapsedRealtime()+offset.get()}) { f ->
            val (session,hash)=f.startKeylessOverlay()
            f.controller.overlayStopped(session)
            val before=f.journal.snapshot()
            val proposals=f.server.capabilityBodies.toList()
            val initial=f.server.overlayFetchBodies.toList()
            val enroll=f.server.enrollBodies.toList()
            assertFalse(f.journal.hasRestrictedNetBird(before))
            fun refresh(head:List<String>,revision:Long) {
                assertFalse(f.controller.refreshAssignment(false,before.generation))
                offset.addAndGet(35_000)
                f.server.clockAdvanceMs+=35_000
                f.server.policyRevision=revision
                f.server.policyLifetimeMs+=120_000
                f.server.extendedOverlayHead=head
                assertTrue(f.controller.refreshAssignment(false,before.generation))
                f.idle()
            }
            val full=CapabilityNegotiation.restrictedInventory
            refresh(full-Policy.NETBIRD_RESTRICTED,2)
            assertEquals(1,f.server.extendedOverlayReads)
            assertFalse(f.journal.hasRestrictedNetBird(f.journal.snapshot()))
            assertFalse(f.server.restrictedReads.last().second)
            refresh(full,3)
            val after=f.journal.snapshot()
            assertTrue(f.journal.hasRestrictedNetBird(after))
            assertEquals(true to true,f.server.restrictedReads.last())
            assertEquals(2,f.server.extendedOverlayReads)
            val protectedBlob=LoginPayload.decode(f.journal.readProtected(after),after)
            assertEquals(IdentityOperation.legacyEnrollmentCapabilities.sorted(),protectedBlob.advertisedCapabilities)
            f.server.policyRevision=4
            f.server.policyLifetimeMs+=120_000L
            f.server.restrictedReads.clear()
            f.restart()
            val restored=f.journal.snapshot()
            assertTrue(f.journal.hasRestrictedNetBird(restored))
            assertEquals(true to true,f.server.restrictedReads.last())
            assertEquals(2,f.server.extendedOverlayReads)
            assertEquals(before.deviceId,restored.deviceId)
            assertEquals(before.keyAlias,restored.keyAlias)
            assertEquals(before.thumbprint,restored.thumbprint)
            assertEquals(before.overlayNamespaces,restored.overlayNamespaces)
            assertEquals(hash,Policy.hash(f.controller.assignedRuntime.config(restored)))
            assertEquals("keyless",f.controller.overlayLaunchMode(hash))
            assertEquals(proposals,f.server.capabilityBodies)
            assertEquals(initial,f.server.overlayFetchBodies)
            assertEquals(enroll,f.server.enrollBodies)
        }
    }

    @Test fun keylessOverlayLeaseRequiresCurrentOwnerAndMatchingExit()=fixture{f->
        val (session,hash)=f.startKeylessOverlay()
        val other=UUID.randomUUID().toString()
        val lease=checkNotNull(f.controller.captureOverlayLease(session,hash))
        assertTrue(lease.current());assertFalse(lease.released())
        assertTrue(lease.matches(session));assertFalse(lease.matches(other));assertFalse(lease.matches(""))
        assertEquals("OverlayOwnerLease([redacted])",lease.toString())
        assertEquals("OverlayRuntimeMaterial([redacted])",lease.material.toString())
        assertEquals("keyless",lease.material.launchMode)
        assertEquals(f.journal.snapshot().generation,lease.material.loginGeneration)
        assertNull(f.controller.captureOverlayLease(other,hash))
        assertNull(f.controller.captureOverlayLease(session,"0".repeat(64)))
        f.controller.overlayStopped(other)
        assertTrue(lease.current());assertFalse(lease.released())
        f.controller.overlayStopped(session)
        assertFalse(lease.current());assertTrue(lease.released())
        assertTrue(lease.matches(session));assertFalse(lease.matches(other))
        assertNull(f.controller.captureOverlayLease(session,hash))
        // Even a non-overlay launch ends this narrow handoff window.
        f.controller.overlayStarting(other,"0".repeat(64),f.controller.overlayStamp("0".repeat(64)))
        f.controller.overlayStopped(other)
        assertFalse(lease.current());assertFalse(lease.released())
        val blank=" ".repeat(16)
        f.controller.overlayStarting(blank,hash,f.controller.overlayStamp(hash))
        assertNull(f.controller.captureOverlayLease(blank,hash))
        f.controller.overlayStopped(blank)
        assertEquals(1,f.server.overlayFetchBodies.size)
    }
    @Test fun keylessOverlayLeaseRejectsRepeatedSessionAndLogout()=fixture{f->
        val (session,hash)=f.startKeylessOverlay()
        val first=checkNotNull(f.controller.captureOverlayLease(session,hash))
        f.controller.overlayStarting(session,hash,f.controller.overlayStamp(hash))
        val second=checkNotNull(f.controller.captureOverlayLease(session,hash))
        assertSame(first.material,second.material)
        assertFalse(first.current());assertFalse(first.released())
        f.controller.overlayStopped(session)
        assertFalse(first.released());assertTrue(second.released())
        f.controller.overlayStarting(session,hash,f.controller.overlayStamp(hash))
        assertFalse(second.released())
        val third=checkNotNull(f.controller.captureOverlayLease(session,hash))
        f.controller.overlayStopped(session)
        assertFalse(first.released());assertFalse(second.released());assertTrue(third.released())
        f.controller.cancel()
        assertFalse(third.current());assertFalse(third.released());assertFalse(third.material.available())
        f.idle()
        assertNull(f.controller.captureOverlayLease(session,hash))
    }
    @Test fun keylessOverlayLeaseRejectsMaterialRenewalWithUnchangedConfig()=fixture{f->
        val (session,hash)=f.startKeylessOverlay()
        val old=checkNotNull(f.controller.captureOverlayLease(session,hash))
        val raw=f.controller.assignedRuntime.config(f.journal.snapshot())
        var renderedStamp:io.syn443.android.vpn.OverlayRuntimeMaterial.Stamp?=null
        f.controller.renderAssigned(raw,File(context.noBackupFilesDir,f.namespace),launched={renderedStamp=it})
        val original=checkNotNull(renderedStamp)
        assertSame(old.material.stamp,original)
        assertTrue(f.controller.overlayLaunchCurrent(session,hash,original))
        f.server.policyLifetimeMs+=120_000L
        f.server.policyRevision=2
        f.controller.retry(f.journal.snapshot().generation);f.idle()
        assertEquals(hash,Policy.hash(f.controller.assignedRuntime.config(f.journal.snapshot())))
        assertEquals("keyless",f.controller.overlayLaunchMode(hash))
        assertFalse(old.material.available());assertFalse(old.current())
        assertNull(f.controller.captureOverlayLease(session,hash))
        assertFalse(f.controller.overlayLaunchCurrent(session,hash,original))
        f.controller.overlayStopped(session)
        assertThrows(io.syn443.android.vpn.OverlayLaunchPending::class.java) {
            f.controller.overlayStarting(session,hash,original)
        }
        assertNull(f.controller.captureOverlayLease(session,hash))
        assertFalse(old.released())
        f.controller.overlayStarting(session,hash,f.controller.overlayStamp(hash))
        val renewed=checkNotNull(f.controller.captureOverlayLease(session,hash))
        assertNotSame(old.material,renewed.material)
        assertTrue(renewed.material.binding.offlineUntilMs>old.material.binding.offlineUntilMs)
        assertEquals(1,f.server.overlayFetchBodies.size)
        f.restart()
        assertFalse(renewed.current());assertFalse(renewed.released())
        assertNull(f.controller.captureOverlayLease(session,hash))
    }
    @Test fun managedControllerLogoutFencesALateCredentialAndKeepsNoRuntimeMaterial()=fixture{f->
        f.server.policyReady=true;f.server.managedOverlayPolicy=true;f.server.holdOverlayFetch=true
        f.controller.callback(f.begin());assertTrue(f.server.overlayFetchEntered.await(12,TimeUnit.SECONDS))
        val login=f.journal.snapshot();assertEquals(1,login.overlayNamespaces.size)
        f.controller.cancel();f.server.releaseOverlayFetch.countDown();f.idle()
        assertEquals(LoginPhase.SIGNED_OUT,f.journal.snapshot().phase)
        assertFalse(f.controller.status().getJSONObject("assignedPolicy").getBoolean("runtimeAuthorized"))
        assertTrue(f.server.overlayConsumeBodies.isEmpty())
        assertNull(OverlayVault(context,login.overlayNamespaces.single(),{false},{Long.MAX_VALUE},f.namespace).snapshot())
        assertFalse(f.controller.overlayIdentity(UUID.randomUUID().toString(),"0".repeat(64),"{}"){true})
    }
    @Test fun managedControllerRejectsSignedWrongAddressAndRetriesTheSameReservedOperation()=fixture{f->
        f.server.policyReady=true;f.server.managedOverlayPolicy=true;f.server.badOverlayGrant=true
        f.controller.callback(f.begin());f.idle()
        val login=f.journal.snapshot();val owned=login.overlayNamespaces.single()
        val vault=OverlayVault(context,owned,{true},{0},f.namespace);val pending=vault.snapshot()!!
        assertEquals(OverlayPhase.RESERVED,pending.phase)
        assertTrue(f.controller.status().getJSONObject("assignedPolicy").getBoolean("candidateValidated"))
        val waitingRaw=f.controller.assignedRuntime.read(login).candidate!!.engineConfig
        val waiting=org.json.JSONObject(f.controller.renderAssigned(waitingRaw,context.noBackupFilesDir)).getJSONArray("outbounds").getJSONObject(0)
        assertTrue(waiting.getBoolean("credential_pending"));assertFalse(waiting.has("setup_key"))
        f.server.badOverlayGrant=false;f.controller.retry(login.generation);f.idle()
        assertEquals(pending.operation,vault.snapshot()!!.operation);assertEquals(OverlayPhase.ENROLLING,vault.snapshot()!!.phase)
        assertEquals(2,f.server.overlayFetchBodies.size);assertEquals(1,f.server.overlayFetchBodies.toSet().size)
        val raw=f.controller.assignedRuntime.read(f.journal.snapshot()).candidate!!.engineConfig
        f.controller.cancel();f.idle()
        assertThrows(IllegalArgumentException::class.java){f.controller.renderAssigned(raw,context.noBackupFilesDir)}
        assertTrue(f.server.overlayConsumeBodies.isEmpty())
    }

    @Test fun managedCredentialOutageKeepsBasePolicyAndRetriesSameOperationBeforeEnrollment()=fixture{f->
        f.server.policyReady=true;f.server.managedOverlayPolicy=true;f.server.dropOverlayFetch=true
        f.controller.callback(f.begin());f.idle()
        val login=f.journal.snapshot();val owned=login.overlayNamespaces.single()
        val record=OverlayVault(context,owned,{true},{0},f.namespace).snapshot()!!
        assertEquals(OverlayPhase.RESERVED,record.phase)
        val raw=f.controller.assignedRuntime.read(login).candidate!!.engineConfig;val hash=Policy.hash(raw)
        assertEquals("waiting",f.controller.overlayLaunchMode(hash));assertFalse(f.controller.overlayHasSetup(hash))
        val waitingSession=UUID.randomUUID().toString()
        f.controller.overlayStarting(waitingSession,hash,f.controller.overlayStamp(hash))
        assertNull(f.controller.captureOverlayLease(waitingSession,hash))
        f.controller.overlayStopped(waitingSession)
        val waiting=org.json.JSONObject(f.controller.renderAssigned(raw,File(context.noBackupFilesDir,f.namespace))).getJSONArray("outbounds").getJSONObject(0)
        assertTrue(waiting.getBoolean("credential_pending"));assertFalse(waiting.has("setup_key"))
        assertFalse(File(waiting.getString("state_directory")).exists())
        assertTrue(f.controller.beginAssignment(f.controller.assignmentTicket(),listOf(false)));f.idle()
        assertTrue(f.controller.finishAssignment(f.controller.assignmentTicket(),listOf(true),true));f.idle()
        assertEquals(raw,f.controller.assignedRuntime.config(f.journal.snapshot()))
        val beforeTime=checkNotNull(f.journal.readAssignment(f.journal.snapshot())!!.time)
        assertEquals(1,f.server.overlayFetchBodies.size)
        f.server.dropOverlayFetch=false;f.server.overlayTimeAdvanceMs=2_000;f.controller.retry(login.generation);f.idle()
        assertEquals("enrolling",f.controller.overlayLaunchMode(hash));assertTrue(f.controller.overlayHasSetup(hash))
        assertEquals(record.operation,OverlayVault(context,owned,{true},{0},f.namespace).snapshot()!!.operation)
        val ready=org.json.JSONObject(f.controller.renderAssigned(raw,File(context.noBackupFilesDir,f.namespace))).getJSONArray("outbounds").getJSONObject(0)
        assertEquals(f.server.overlaySetupValue,ready.getString("setup_key"));assertFalse(ready.has("credential_pending"))
        assertEquals(2,f.server.overlayFetchBodies.size);assertEquals(1,f.server.overlayFetchBodies.toSet().size)
        val persisted=checkNotNull(f.journal.readAssignment(f.journal.snapshot())!!.time)
        assertTrue(persisted.window(persisted.boot,SystemClock.elapsedRealtime()).lowerMs>beforeTime.window(beforeTime.boot,SystemClock.elapsedRealtime()).lowerMs)
        f.restart();assertEquals("enrolling",f.controller.overlayLaunchMode(hash));assertEquals(2,f.server.overlayFetchBodies.size)
    }

    @Test fun periodicManagedCredentialRetryUsesSameOperationWithoutFetchingPolicyOrBypassingBackoff()=fixture{f->
        f.server.policyReady=true;f.server.managedOverlayPolicy=true;f.server.dropOverlayFetch=true
        f.controller.callback(f.begin());f.idle()
        val login=f.journal.snapshot();val owned=login.overlayNamespaces.single()
        val operation=OverlayVault(context,owned,{true},{0},f.namespace).snapshot()!!.operation
        val raw=f.controller.assignedRuntime.read(login).candidate!!.engineConfig;val hash=Policy.hash(raw)
        assertTrue(f.controller.beginAssignment(f.controller.assignmentTicket(),listOf(false)));f.idle()
        assertTrue(f.controller.finishAssignment(f.controller.assignmentTicket(),listOf(true),true));f.idle()
        val policyFetches=f.server.paths.count{it.endsWith("/device/policy")}
        assertEquals(1,f.server.overlayFetchBodies.size)
        f.server.dropOverlayFetch=false
        until{f.controller.refreshAssignment(false)};f.idle()
        assertEquals("enrolling",f.controller.overlayLaunchMode(hash))
        assertEquals(operation,OverlayVault(context,owned,{true},{0},f.namespace).snapshot()!!.operation)
        assertEquals(2,f.server.overlayFetchBodies.size);assertEquals(1,f.server.overlayFetchBodies.toSet().size)
        assertEquals(policyFetches,f.server.paths.count{it.endsWith("/device/policy")})
        assertFalse(f.controller.refreshAssignment(false));f.idle();assertEquals(2,f.server.overlayFetchBodies.size)
        f.controller.cancel();f.idle()
        assertFalse(f.controller.refreshAssignment(false));assertEquals(2,f.server.overlayFetchBodies.size)
    }

    @Test fun managedGrantFailureNeverUsesAKeyAndAuthenticationDenialWithdrawsBaseAuthority() {
        fun exercise(code:Int,advance:AtomicLong=AtomicLong())=fixture(monotonicMillis={SystemClock.elapsedRealtime()+advance.get()}){f->
            f.server.policyReady=true;f.server.managedOverlayPolicy=true;f.server.overlayFetchStatus=code
            if(code==202 || code==409)f.server.policyRefreshAfterMs=600_000
            f.controller.callback(f.begin());f.idle()
            val login=f.journal.snapshot()
            if(code==401 || code==403) {
                assertFalse(f.controller.allowsConnect())
                assertFalse(f.controller.status().getJSONObject("assignedPolicy").getBoolean("runtimeAuthorized"))
                assertFalse(f.controller.status().getJSONObject("assignedPolicy").getBoolean("candidateValidated"))
            } else {
                val candidate=checkNotNull(f.controller.assignedRuntime.read(login).candidate)
                assertEquals("waiting",f.controller.overlayLaunchMode(candidate.payload.contentHash))
                assertFalse(f.controller.overlayHasSetup(candidate.payload.contentHash))
                val outbound=org.json.JSONObject(f.controller.renderAssigned(candidate.engineConfig,File(context.noBackupFilesDir,f.namespace))).getJSONArray("outbounds").getJSONObject(0)
                assertTrue(outbound.getBoolean("credential_pending"));assertFalse(outbound.has("setup_key"))
                assertEquals(OverlayPhase.RESERVED,OverlayVault(context,login.overlayNamespaces.single(),{true},{0},f.namespace).snapshot()!!.phase)
            }
            assertEquals(1,f.server.overlayFetchBodies.size);assertTrue(f.server.overlayConsumeBodies.isEmpty())
            if(code!=202 && code!=409)return@fixture
            val namespace=login.overlayNamespaces.single()
            val vault=OverlayVault(context,namespace,{true},{0},f.namespace)
            val original=checkNotNull(vault.snapshot()).operation
            val hash=checkNotNull(f.controller.assignedRuntime.read(login).candidate).payload.contentHash
            assertTrue(f.controller.beginAssignment(f.controller.assignmentTicket(),listOf(false)));f.idle()
            assertTrue(f.controller.finishAssignment(f.controller.assignmentTicket(),listOf(true),true));f.idle()
            val policy="/v1/device/policy"
            val fetch="/v1/device/overlay/fetch"
            val consume="/v1/device/overlay/consume"
            fun tick(ms:Long):List<String> {
                f.server.clockAdvanceMs=advance.addAndGet(ms)
                val start=f.server.paths.size
                assertTrue(f.controller.refreshAssignment(false));f.idle()
                return f.server.paths.drop(start).filter{it==policy || it==fetch || it==consume}
            }
            f.server.overlayFetchStatus=409
            if(code==202) {
                // Pending alone retries just the same operation. The conflict that
                // follows cannot itself authorize a replacement or bypass backoff.
                assertEquals(listOf(fetch),tick(5_000))
                assertEquals(listOf(original.body(),original.body()),f.server.overlayFetchBodies)
                assertFalse(f.controller.refreshAssignment(false));f.idle()
                assertEquals(OverlayPhase.RESERVED,vault.snapshot()!!.phase)
                assertFalse(f.controller.overlayHasSetup(hash));assertTrue(f.server.overlayConsumeBodies.isEmpty())
                f.server.overlayReference=Identity.random();f.server.overlayVersion=2
                f.server.policyRevision=2;f.server.overlayFetchStatus=200
                assertEquals(listOf(policy,consume,fetch),tick(10_000))
                val next=checkNotNull(vault.snapshot())
                assertEquals(OverlayPhase.ENROLLING,next.phase)
                assertEquals(namespace,next.operation.namespace)
                assertNotEquals(original.operationId,next.operation.operationId)
                assertEquals(f.server.overlayReference,next.operation.reference);assertEquals(2L,next.operation.version)
                assertEquals(listOf(original.body()),f.server.overlayConsumeBodies)
                assertEquals(listOf(original.body(),original.body(),next.operation.body()),f.server.overlayFetchBodies)
                val candidate=checkNotNull(f.controller.assignedRuntime.read(f.journal.snapshot()).candidate)
                assertEquals(2L,candidate.payload.revision);assertNotEquals(hash,candidate.payload.contentHash)
                assertEquals("enrolling",f.controller.overlayLaunchMode(candidate.payload.contentHash))
                assertFalse(f.controller.overlayHasSetup(hash))
            } else {
                // A server returning the same signed assignment and 409 each
                // time earns just one early policy read, then the ordinary one.
                assertEquals(listOf(policy,fetch),tick(5_000))
                assertEquals(listOf(fetch),tick(10_000))
                assertEquals(listOf(fetch),tick(20_000))
                assertEquals(listOf(policy,fetch),tick(210_000))
                assertEquals(List(5){original.body()},f.server.overlayFetchBodies)
                assertTrue(f.server.overlayConsumeBodies.isEmpty())
                assertEquals(OverlayPhase.RESERVED,vault.snapshot()!!.phase)
                assertEquals("waiting",f.controller.overlayLaunchMode(hash));assertFalse(f.controller.overlayHasSetup(hash))
            }
            val current=f.journal.snapshot()
            assertEquals(login.deviceId,current.deviceId);assertEquals(login.thumbprint,current.thumbprint)
            assertEquals(login.generation,current.generation);assertEquals(login.overlayNamespaces,current.overlayNamespaces)
        }
        for(code in listOf(202,400,409,429,503,401,403))exercise(code)
    }
    @Test fun interruptedManagedRegistrationExpiresIntoKeylessProbeUntilCurrentNativeProof()=fixture{f->
        f.server.policyReady=true;f.server.managedOverlayPolicy=true;f.server.overlayCredentialLifetimeMs=10_000
        f.controller.callback(f.begin());f.idle()
        assertTrue(f.controller.beginAssignment(f.controller.assignmentTicket(),listOf(false)));f.idle()
        assertTrue(f.controller.finishAssignment(f.controller.assignmentTicket(),listOf(true),true));f.idle()
        val login=f.journal.snapshot();val raw=f.controller.assignedRuntime.config(login);val hash=Policy.hash(raw)
        val owned=login.overlayNamespaces.single();val vault=OverlayVault(context,owned,{true},{0},f.namespace)
        val original=vault.snapshot()!!;assertEquals(OverlayPhase.ENROLLING,original.phase)
        f.server.policyTimeAdvanceMs=15_000;f.server.overlayTimeAdvanceMs=15_000
        f.controller.retry(login.generation);f.idle()
        assertEquals(OverlayPhase.RECONCILING,vault.snapshot()!!.phase);assertEquals(original.operation,vault.snapshot()!!.operation)
        assertEquals("reconciling",f.controller.overlayLaunchMode(hash));assertFalse(f.controller.overlayHasSetup(hash))
        val probe=org.json.JSONObject(f.controller.renderAssigned(raw,File(context.noBackupFilesDir,f.namespace))).getJSONArray("outbounds").getJSONObject(0)
        assertTrue(probe.getBoolean("recover_existing"));assertFalse(probe.has("setup_key"));assertEquals(1,f.server.overlayFetchBodies.size)
        val session=UUID.randomUUID().toString();f.controller.overlayStarting(session,hash,f.controller.overlayStamp(hash))
        assertNull(f.controller.captureOverlayLease(session,hash))
        val proof=org.json.JSONObject().put("namespace",owned).put("identityEvidence",Identity.random()).toString()
        assertFalse(f.controller.overlayIdentity(session,hash,proof){false})
        assertTrue(f.controller.overlayIdentity(session,hash,proof){true});f.idle()
        assertEquals(OverlayPhase.ACKNOWLEDGED,vault.snapshot()!!.phase)
        assertEquals("keyless",f.controller.overlayLaunchMode(hash));assertEquals(1,f.server.overlayFetchBodies.size)
        val keyless=org.json.JSONObject(f.controller.renderAssigned(raw,File(context.noBackupFilesDir,f.namespace))).getJSONArray("outbounds").getJSONObject(0)
        assertFalse(keyless.has("setup_key"));assertFalse(keyless.has("recover_existing"))
        f.restart();assertEquals("keyless",f.controller.overlayLaunchMode(hash));assertEquals(1,f.server.overlayFetchBodies.size)
    }

    @Test fun expiredManagedAttemptRecoversOnSupervisorTickWithoutFetchingPolicy() {
        for(marked in listOf(false,true)) {
            val advance=AtomicLong()
            fixture(monotonicMillis={SystemClock.elapsedRealtime()+advance.get()}){f->
                f.server.policyReady=true;f.server.managedOverlayPolicy=true
                f.server.policyRefreshAfterMs=600_000;f.server.overlayCredentialLifetimeMs=60_000
                f.controller.callback(f.begin());f.idle()
                assertTrue(f.controller.beginAssignment(f.controller.assignmentTicket(),listOf(false)));f.idle()
                assertTrue(f.controller.finishAssignment(f.controller.assignmentTicket(),listOf(true),true));f.idle()
                val login=f.journal.snapshot();val owned=login.overlayNamespaces.single()
                val raw=f.controller.assignedRuntime.config(login);val hash=Policy.hash(raw)
                val root=File(context.noBackupFilesDir,f.namespace)
                val vault=OverlayVault(context,owned,{true},{0},f.namespace)
                val original=checkNotNull(vault.snapshot())
                assertEquals(OverlayPhase.ENROLLING,original.phase)
                val first=UUID.randomUUID().toString()
                val stamp=checkNotNull(f.controller.overlayStamp(hash))
                f.controller.overlayStarting(first,hash,stamp)
                val evidence=Identity.random()
                val storage=ManagedOverlayStorage(context,f.namespace)
                val directory=storage.directory(owned)
                fun record(name:String,value:String) {
                    val file=File(directory,name)
                    file.writeText(value,Charsets.US_ASCII);android.system.Os.chmod(file.path,384)
                }
                var sibling:OverlayVault?=null
                var siblingState:OverlayEnrollment?=null
                if(marked) {
                    // A distinct candidate has its own expiring grant but no
                    // dispatch. Only the active namespace must be recovered.
                    val network=f.server.overlayNetwork
                    f.server.overlayNetwork="fixture-network-next";f.server.overlayReference=Identity.random()
                    f.server.overlaySetupValue=UUID.randomUUID().toString();f.server.policyRevision=2
                    f.server.clockAdvanceMs=advance.addAndGet(6_000)
                    assertTrue(f.controller.refreshAssignment(true));f.idle()
                    val other=f.journal.snapshot().overlayNamespaces.single{it!=owned}
                    sibling=OverlayVault(context,other,{true},{0},f.namespace)
                    siblingState=checkNotNull(sibling.snapshot())
                    assertEquals(OverlayPhase.ENROLLING,siblingState.phase)
                    assertNull(storage.recoveryEvidence(other))
                    f.server.overlayNetwork=network // The only expected ACK is for the original operation.
                    check(directory.mkdirs())
                    record("syn443-managed-identity.json","""{"schemaVersion":1,"namespace":"$owned","initialized":true,"identityEvidence":"$evidence"}""")
                    record("syn443-registration-attempt-v1","attempt-v1:$evidence")
                    assertEquals(evidence,storage.recoveryEvidence(owned))
                } else assertNull(storage.recoveryEvidence(owned))
                val requests=f.server.paths.toList()
                val before=f.journal.snapshot()
                f.server.policyStatus=503
                f.server.clockAdvanceMs=advance.addAndGet(65_000)
                fun tick()=f.controller.refreshAssignment(false,networkHandle=1L,vpnGeneration=1L)
                assertFalse(tick());f.idle() // A still running owner may finish registration.
                assertEquals(original,vault.snapshot())
                assertThrows(io.syn443.android.vpn.OverlayLaunchPending::class.java){f.controller.renderAssigned(raw,root)}
                f.controller.overlayStopped(first)
                assertTrue(tick());f.idle()
                assertEquals(requests,f.server.paths)
                assertEquals(before,f.journal.snapshot());assertEquals(raw,f.controller.assignedRuntime.config(before))
                assertEquals(siblingState,sibling?.snapshot())
                assertFalse(tick());f.idle()
                if(!marked) {
                    assertEquals(original,vault.snapshot())
                    assertThrows(io.syn443.android.vpn.OverlayLaunchPending::class.java){f.controller.renderAssigned(raw,root)}
                    return@fixture
                }
                val pending=checkNotNull(vault.snapshot())
                assertEquals(original.operation,pending.operation)
                assertEquals(OverlayPhase.RECONCILING,pending.phase);assertEquals("",pending.identityEvidence)
                assertEquals("reconciling",f.controller.overlayLaunchMode(hash))
                val probe=JSONObject(f.controller.renderAssigned(raw,root)).getJSONArray("outbounds").getJSONObject(0)
                assertTrue(probe.getBoolean("recover_existing"));assertFalse(probe.has("setup_key"))
                assertEquals(owned,probe.getString("managed_namespace"))
                val second=UUID.randomUUID().toString()
                assertThrows(io.syn443.android.vpn.OverlayLaunchPending::class.java){f.controller.overlayStarting(second,hash,stamp)}
                f.controller.overlayStarting(second,hash,f.controller.overlayStamp(hash))
                val proof=JSONObject().put("namespace",owned).put("identityEvidence",evidence).toString()
                assertFalse(f.controller.overlayIdentity(first,hash,proof){true})
                assertTrue(f.controller.overlayIdentity(second,hash,proof){true});f.idle()
                assertEquals(pending,vault.snapshot()) // An attempt without a completed Start cannot confirm registration.
                record("syn443-managed-start-v1",evidence)
                assertEquals(evidence,storage.startedEvidence(owned))
                assertEquals(pending,vault.snapshot());assertEquals(requests,f.server.paths)
                assertNull(f.controller.captureOverlayLease(second,hash))
                assertTrue(f.controller.overlayIdentity(second,hash,proof){true});f.idle()
                assertEquals(OverlayPhase.ACKNOWLEDGED,vault.snapshot()!!.phase)
                assertEquals("keyless",f.controller.overlayLaunchMode(hash))
                assertEquals(listOf(original.operation.body()),f.server.overlayConsumeBodies)
                assertEquals(requests+"/v1/device/overlay/consume",f.server.paths)
                assertEquals(login.deviceId,f.journal.snapshot().deviceId)
                f.controller.overlayStopped(second)
            }
        }
    }

    @Test fun interruptedManagedAttemptRecoversActiveAndCandidateWithOneProof()=fixture{f->
        f.server.policyReady=true;f.server.managedOverlayPolicy=true
        f.controller.callback(f.begin());f.idle()
        assertTrue(f.controller.beginAssignment(f.controller.assignmentTicket(),listOf(false)));f.idle()
        assertTrue(f.controller.finishAssignment(f.controller.assignmentTicket(),listOf(true),true));f.idle()
        val login=f.journal.snapshot()
        val active=f.controller.assignedRuntime.config(login)
        val activeHash=Policy.hash(active)
        val owned=login.overlayNamespaces.single()
        val root=File(context.noBackupFilesDir,f.namespace)
        val storage=ManagedOverlayStorage(context,f.namespace)
        val directory=storage.directory(owned)
        val vault=OverlayVault(context,owned,{true},{0},f.namespace)
        val pending=checkNotNull(vault.snapshot())
        assertEquals(OverlayPhase.ENROLLING,pending.phase)
        val request=f.server.overlayFetchBodies.single()
        assertEquals(pending.operation.body(),request)
        fun outbound(raw:String)=JSONObject(f.controller.renderAssigned(raw,root)).getJSONArray("outbounds").getJSONObject(0)
        assertEquals(f.server.overlaySetupValue,outbound(active).getString("setup_key"))
        val previousSession=UUID.randomUUID().toString()
        f.controller.overlayStarting(previousSession,activeHash,f.controller.overlayStamp(activeHash))

        // Stage a different grant for the same peer while the active owner is still enrolling.
        f.server.overlayReference=Identity.random();f.server.policyRevision=2;f.server.managedTag="renamed-home"
        f.controller.retry(login.generation);f.idle()
        val staged=checkNotNull(f.journal.readAssignment(f.journal.snapshot())).journal
        assertNotNull(staged.active);assertNotNull(staged.candidate)
        assertFalse(f.controller.status().getJSONObject("assignedPolicy").getBoolean("candidateValidated"))
        assertEquals(pending,vault.snapshot())

        // Process loss after the native dispatch fence, before the Start record or a live proof.
        val evidence=Identity.random()
        fun record(name:String,value:String) {
            val file=File(directory,name)
            file.writeText(value,Charsets.US_ASCII);android.system.Os.chmod(file.path,384)
        }
        check(directory.mkdirs())
        try {
            record("syn443-managed-identity.json","""{"schemaVersion":1,"namespace":"$owned","initialized":true,"identityEvidence":"$evidence"}""")
            record("syn443-registration-attempt-v1","attempt-v1:$evidence")
            assertEquals(evidence,storage.recoveryEvidence(owned));assertNull(storage.startedEvidence(owned))
            f.server.policyStatus=503
            f.restart()
            val candidate=checkNotNull(f.controller.assignedRuntime.read(f.journal.snapshot()).candidate)
            val candidateHash=candidate.payload.contentHash
            assertEquals(2L,candidate.payload.revision);assertNotEquals(activeHash,candidateHash)
            assertEquals(f.server.overlayReference,JSONObject(candidate.engineConfig).getJSONArray("outbounds")
                .getJSONObject(0).getJSONObject("managed").getString("setupReference"))
            fun checkBoth(recovering:Boolean) {
                val current=f.journal.snapshot()
                assertEquals(listOf(owned),current.overlayNamespaces)
                assertEquals(active,f.controller.assignedRuntime.config(current))
                assertEquals(candidateHash,f.controller.assignedRuntime.read(current).candidate?.payload?.contentHash)
                for(raw in listOf(active,candidate.engineConfig)) {
                    val hash=Policy.hash(raw)
                    assertEquals(if(recovering)"reconciling" else "keyless",f.controller.overlayLaunchMode(hash))
                    assertFalse(f.controller.overlayHasSetup(hash))
                    val node=outbound(raw)
                    assertEquals(owned,node.getString("managed_namespace"))
                    assertEquals(directory.absolutePath,node.getString("state_directory"))
                    assertFalse(node.has("setup_key"));assertFalse(node.has("credential_pending"))
                    if(recovering)assertTrue(node.getBoolean("recover_existing")) else assertFalse(node.has("recover_existing"))
                }
                val state=checkNotNull(vault.snapshot())
                assertEquals(pending.operation,state.operation)
                assertEquals(if(recovering)OverlayPhase.RECONCILING else OverlayPhase.ACKNOWLEDGED,state.phase)
                assertEquals(if(recovering)"" else evidence,state.identityEvidence)
                assertEquals(1,f.server.paths.count{it=="/v1/device/overlay/fetch"})
                assertEquals(if(recovering)0 else 1,f.server.paths.count{it=="/v1/device/overlay/consume"})
                assertEquals(if(recovering)emptyList<String>() else listOf(request),f.server.overlayConsumeBodies)
            }
            checkBoth(true)
            val proof=JSONObject().put("namespace",owned).put("identityEvidence",evidence).toString()
            val session=UUID.randomUUID().toString()
            f.controller.overlayStarting(session,activeHash,f.controller.overlayStamp(activeHash))
            assertNull(f.controller.captureOverlayLease(session,activeHash))
            assertFalse(f.controller.overlayIdentity(previousSession,activeHash,proof){true})
            assertFalse(f.controller.overlayIdentity(session,candidateHash,proof){true})
            assertFalse(f.controller.overlayIdentity(session,activeHash,proof){false})
            record("syn443-managed-start-v1",evidence)
            assertEquals(evidence,storage.startedEvidence(owned))
            checkBoth(true)
            assertTrue(f.controller.overlayIdentity(session,activeHash,proof){true});f.idle()
            checkBoth(false)
            f.server.policyStatus=200
            f.restart()
            checkBoth(false)
        } finally {
            f.controller.cancel();f.idle()
            assertFalse(directory.exists())
            directory.parentFile?.delete();directory.parentFile?.parentFile?.delete()
        }
    }

    @Test fun activePendingIdentityAndFreshCandidateNeverConsumeEachOthersGrant()=fixture{f->
        f.server.policyReady=true;f.server.managedOverlayPolicy=true
        f.controller.callback(f.begin());f.idle()
        assertTrue(f.controller.beginAssignment(f.controller.assignmentTicket(),listOf(false)));f.idle()
        assertTrue(f.controller.finishAssignment(f.controller.assignmentTicket(),listOf(true),true));f.idle()
        val login=f.journal.snapshot();val old=f.controller.assignedRuntime.config(login);val oldHash=Policy.hash(old)
        val session=UUID.randomUUID().toString();f.controller.overlayStarting(session,oldHash,f.controller.overlayStamp(oldHash))
        f.server.overlayReference=Identity.random();f.server.policyRevision=2;f.server.managedTag="renamed-home"
        f.controller.retry(login.generation);f.idle()
        assertEquals(1,f.server.overlayFetchBodies.size);assertTrue(f.server.overlayConsumeBodies.isEmpty())
        assertEquals(old,f.controller.assignedRuntime.config(f.journal.snapshot()))
        assertFalse(f.controller.status().getJSONObject("assignedPolicy").getBoolean("candidateValidated"))
        val proof=org.json.JSONObject().put("namespace",login.overlayNamespaces.single()).put("identityEvidence",Identity.random()).toString()
        assertTrue(f.controller.overlayIdentity(session,oldHash,proof){true});f.idle()
        assertTrue(f.controller.status().getJSONObject("assignedPolicy").getBoolean("candidateValidated"))
        val candidate=f.controller.assignedRuntime.read(f.journal.snapshot()).candidate!!
        assertNotEquals(oldHash,candidate.payload.contentHash);assertFalse(f.controller.overlayHasSetup(candidate.payload.contentHash))
        assertEquals(1,f.server.overlayFetchBodies.size)
        val outbound=org.json.JSONObject(f.controller.renderAssigned(candidate.engineConfig,File(context.noBackupFilesDir,f.namespace))).getJSONArray("outbounds").getJSONObject(0)
        assertFalse(outbound.has("setup_key"));assertEquals(login.overlayNamespaces.single(),outbound.getString("managed_namespace"))
    }
}
