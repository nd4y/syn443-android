package io.syn443.android

import android.content.ContentProvider
import android.content.ContentResolver
import android.content.ContentValues
import android.content.Context
import android.content.pm.ProviderInfo
import android.net.Uri
import android.os.Bundle
import android.os.SystemClock
import androidx.core.net.toUri
import androidx.test.core.app.ApplicationProvider
import io.syn443.android.admin.AdminAccessView
import io.syn443.android.admin.AdminInvitationIpc
import io.syn443.android.admin.AdminInviteCommand
import io.syn443.android.admin.AdminInviteView
import io.syn443.android.admin.AdminRevocationIpc
import io.syn443.android.admin.AdminInitialDraft
import io.syn443.android.admin.AdminPublicationRef
import io.syn443.android.admin.AdminRestoreBinding
import io.syn443.android.admin.AdminUiFailure
import io.syn443.android.admin.AdminUiPhase
import io.syn443.android.admin.ResolverAdminUiBridge
import io.syn443.android.vpn.*
import io.syn443.android.vpn.AdminEditorCoordinator.Command
import io.syn443.android.vpn.AdminEditorCoordinator.Kind
import io.syn443.identity.*
import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.Closeable
import java.io.File
import java.math.BigInteger
import java.net.URI
import java.net.URLDecoder
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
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
import java.util.Collections
import java.util.Locale
import java.util.UUID
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/** Signed synthetic authority with real isolated Keystore/journal/controller workers. Never changes VPN intent. */
class AdminControllerTest {
    private class Gate {
        val entered=CountDownLatch(1)
        val release=CountDownLatch(1)
        fun hold() {entered.countDown();check(release.await(20,TimeUnit.SECONDS)) {"fixture_gate_deadline"}}
        fun reached()=assertTrue("actual worker did not reach the owned barrier",entered.await(15,TimeUnit.SECONDS))
    }
    private class Call(val method:String,val url:String,val headers:Map<String,String>,val body:ByteArray?,val maxBody:Int) {
        override fun toString()="SyntheticAdminCall([redacted])"
    }
    private class Fixture(autoStart:Boolean=true, private val initialElapsed:Long=1_000L):Closeable {
        val context=ApplicationProvider.getApplicationContext<Context>()
        val namespace="test-controller-"+UUID.randomUUID().toString().replace("-","").take(24)
        val aes="syn443-admin-store-test-"+Identity.random()
        val directory=File(context.noBackupFilesDir,"admin-login/$namespace")
        val file=File(directory,"owner.bin")
        private val worker=ThreadPoolExecutor(1,1,30,TimeUnit.SECONDS,ArrayBlockingQueue(1))
        private val offline=ec()
        private val online=ec()
        val anchor=TrustAnchor("controller-offline",Base64.getEncoder().encodeToString(offline.public.encoded),1)
        val metadata=AdminBootstrap("https://controller-id.example.invalid/realms/admin",AdminBootstrap.CLIENT_ID,
            AdminBootstrap.AUDIENCE,"https://controller-api.example.invalid",AdminBootstrap.ASSURANCE_ACR)
        val oidc=metadata.issuer+"/protocol/openid-connect"
        val device="synthetic-device"
        @Volatile var elapsed=initialElapsed
        @Volatile var boot=7
        @Volatile var enabled=true
        @Volatile var deviceBinding=Identity.hash("synthetic-device-context-one".toByteArray())
        @Volatile var onSource:(()->Unit)?=null
        @Volatile var onExchange:((Call)->Reply)?=null
        @Volatile var selectedService: AdminServiceEntry? = null
        val serviceReads = AtomicInteger()
        @Volatile var onMetadata:(()->AdminDeviceContext?)?=null
        val metadataCalls=AtomicInteger()
        private val calls=Collections.synchronizedList(mutableListOf<Call>())
        private val gates=Collections.synchronizedList(mutableListOf<Gate>())
        private val aliases=Collections.synchronizedSet(mutableSetOf<String>())
        private val proofIDs=mutableSetOf<String>()
        private val usedRefresh=mutableSetOf<String>()
        private val verifierFailure=AtomicReference<AssertionError?>()
        private var savedBrowser=emptyMap<String,String>()
        private var currentRefresh=""
        private var currentAccess=""
        private var thumbprint=""
        private var subject="synthetic-admin"
        private var tokenNumber=0
        val wall:Long get()=NOW+elapsed-initialElapsed
        private val descriptor=ServiceDescriptor(1,"syn443-client-bootstrap",1,1,"controller-service",
            "https://device-id.example.invalid/realms/device","syn443-android","https://device-api.example.invalid",
            mapOf("online" to Base64.getEncoder().encodeToString(online.public.encoded)),NOW/1000,NOW/1000,NOW/1000+86_400,
            adminBootstrap=metadata)
        private val manifest=signManifest(descriptor,anchor,offline)
        fun invitationLink(service: String = descriptor.serviceId) = "syn443://enroll/v1?" + Identity.form(linkedMapOf(
            "service" to service, "origin" to descriptor.apiOrigin, "code" to Identity.random(), "bootstrap" to manifest))
        private val floor=BootstrapTrust.descriptor(manifest,anchor,ServiceFloor(),NOW/1000).second
        private val projected=Bootstrap(descriptor.serviceId,descriptor.issuer,descriptor.clientId,descriptor.apiOrigin,
            descriptor.roots.toMap(),controlPanelOrigin=descriptor.controlPanelOrigin)
        private var vpnBefore:JSONObject?=null
        private val sentinelAlias=DeviceKey.newAlias()
        private var sentinelPublic:ByteArray?=null
        private var active:AdminController?=null
        val controller:AdminController get()=checkNotNull(active)
        init {
            assumeTrue(BuildConfig.DEBUG && android.os.Build.HARDWARE in setOf("ranchu","goldfish"))
            try {
                vpnBefore=vpnSnapshot()
                sentinelPublic=onWorker {DeviceKey.create(sentinelAlias).publicKey.encoded}
                if(autoStart)createController()
            }catch(error:Throwable) {
                try {close()}catch(cleanup:Throwable) {error.addSuppressed(cleanup)}
                throw error
            }
        }
        fun <T> onWorker(action:()->T):T=worker.submit<T> {action()}.get(25,TimeUnit.SECONDS)
        fun journal()=AdminKeyJournal.isolatedForTest(context,namespace,aes)
        fun record()=onWorker {journal().read().also {if(it.alias.isNotEmpty())aliases+=it.alias}}
        fun createController() {
            check(active==null)
            active=AdminController.isolatedForTest(context,namespace,aes,{
                try {
                    onSource?.invoke()
                    if(!enabled)null else BootstrapTrust.adminDiscovery(manifest,anchor,floor,projected,wall/1000)
                        ?.let {AdminDeviceContext(deviceBinding,it)}
                }catch(error:AssertionError) {verifierFailure.compareAndSet(null,error);throw error}
            },IdentityExchange {method,url,headers,body,_,maxBody->
                val call=Call(method,url,headers.toMap(),body?.copyOf(),maxBody);calls+=call
                try {
                    assertFalse(headers.keys.any {it.equals("Origin",true)})
                    if(method=="POST")verifyProof(call)
                    val reply=onExchange?.invoke(call) ?:normal(call)
                    // Oversize replies are deliberately permitted only for explicit negative cases.
                    assertTrue(maxBody in 1..524_288)
                    reply
                }catch(error:AssertionError) {verifierFailure.compareAndSet(null,error);throw error}
            },{boot},{elapsed},refreshDiscovery={metadataCalls.incrementAndGet();onMetadata?.invoke()},
                serviceSource = { requested ->
                    serviceReads.incrementAndGet()
                    val current = selectedService
                    if (current == null || current.generation != requested.generation ||
                        current.selection != requested.selection) null else verifiedContext()
                })
            idle()
        }
        fun verifiedContext()=checkNotNull(BootstrapTrust.adminDiscovery(manifest,anchor,floor,projected,wall/1000))
            .let {AdminDeviceContext(deviceBinding,it)}
        fun trustFingerprint()=Identity.hash(Canonical.encode(buildJsonObject {
            put("root",anchor.spki);put("epoch",anchor.epoch);put("service",floor.serviceId);put("revision",floor.revision)
            put("floor",floor.hash);put("ordinary",Identity.bootstrapAuthority(projected))
        }).toByteArray())
        fun assertNoAdminReservation() {
            assertEquals(AdminKeyRecord(),record());assertFalse(directory.exists());assertFalse(file.exists())
            onWorker {assertFalse(keyStore().containsAlias(aes))}
        }
        fun restart() {assertTrue(controller.shutdownForTest());active=null;createController()}
        fun snapshot()=controller.status()
        fun gen()=snapshot().getLong("generation")
        fun idle() {
            await { !controller.status().getBoolean("busy") }
            verifierFailure.get()?.let {throw AssertionError("synthetic signature/transport verification failed",it)}
        }
        fun phase(expected:String) {idle();assertEquals(expected,snapshot().getString("phase"))}
        fun gate()=Gate().also {gates+=it}
        fun callCount()=synchronized(calls) {calls.size}
        fun tokenCalls()=synchronized(calls) {calls.count {it.url==oidc+"/token"}}
        fun controlCalls()=synchronized(calls) {calls.count {it.url==metadata.apiOrigin+"/v1/control/action"}}
        fun refreshCalls()=synchronized(calls) {calls.count {it.url==oidc+"/token" && parameters(checkNotNull(it.body).toString(Charsets.UTF_8))["grant_type"]=="refresh_token"}}
        fun openBrowser():AdminController.BrowserResult {
            assertTrue(controller.start(gen()));phase("BROWSER");record()
            return handoff()
        }
        fun handoff():AdminController.BrowserResult {
            val id=id();assertTrue(controller.prepareBrowser(id,gen()));idle()
            val result=controller.browserResult(id,gen());assertEquals("done",result.state)
            assertNotNull(result.url);savedBrowser=parameters(checkNotNull(URI(result.url).rawQuery))
            assertEquals(AdminBootstrap.CLIENT_ID,savedBrowser["client_id"])
            assertEquals(AdminBootstrap.CALLBACK,savedBrowser["redirect_uri"])
            assertEquals("300",savedBrowser["max_age"])
            assertEquals("gone",controller.browserResult(id,gen()).state)
            return result
        }
        fun callback(error:String?=null,state:String=savedBrowser.getValue("state"))=AdminBootstrap.CALLBACK+"?"+Identity.form(linkedMapOf(
            "state" to state,"iss" to metadata.issuer)+(if(error==null)mapOf("code" to "synthetic-code") else mapOf("error" to error)))
        fun login() {openBrowser();assertTrue(controller.callback(callback()));phase("AUTHENTICATED");record()}
        fun read(kind:String="devices",target:String=if(kind=="devices")"" else device):AdminController.ReadResult {
            val id=id();assertTrue(controller.readStart(id,gen(),kind,target));idle();return controller.readResult(id,gen())
        }
        fun seed(phase:AdminKeyPhase):AdminKeyRecord=onWorker {
            val journal=journal();val initial=journal.read();val alias=AdminKey.newAlias().also {aliases+=it}
            var next=journal.commit(initial,initial.copy(revision=1,generation=1,phase=AdminKeyPhase.RESERVED,alias=alias))
            assertNotNull(AdminKey.createIfCurrent(alias) {journal.read()==next})
            if(phase in setOf(AdminKeyPhase.BROWSER,AdminKeyPhase.AUTHENTICATED)) {
                next=journal.commit(next,next.copy(revision=next.revision+1,phase=AdminKeyPhase.BROWSER))
                if(phase==AdminKeyPhase.AUTHENTICATED)next=journal.commit(next,next.copy(revision=next.revision+1,phase=phase))
            } else if(phase==AdminKeyPhase.RETIRING)next=journal.commit(next,next.copy(revision=next.revision+1,generation=2,phase=phase))
            next
        }
        fun signedOutKeyAbsent(alias:String)=onWorker {assertFalse(keyStore().containsAlias(alias))}
        fun vpnSnapshot():JSONObject {
            fun read(method:String)=JSONObject(checkNotNull(context.contentResolver.call("content://io.syn443.control".toUri(),method,null,null)).getString("json"))
            val state=read("status");val auth=read("auth-status")
            return JSONObject().put("desiredOn",state.getBoolean("desiredOn")).put("generation",state.getLong("generation"))
                .put("configRevision",state.optString("configRevision")).put("telemetryEnabled",auth.optBoolean("telemetryEnabled"))
                .put("method",auth.optString("method"))
        }
        fun assertVpnPreserved() {
            assertEquals(checkNotNull(vpnBefore).toString(),vpnSnapshot().toString())
            onWorker {assertArrayEquals(checkNotNull(sentinelPublic),DeviceKey.open(sentinelAlias).publicKey.encoded)}
        }
        private fun verifyProof(call:Call) {
            val raw=call.headers.getValue("DPoP");val parts=raw.split('.');assertEquals(3,parts.size)
            val header=Identity.objectJSON(Policy.utf8(Policy.decode64(parts[0])))
            assertEquals("ES256",header.getValue("alg").jsonPrimitive.content)
            assertEquals("dpop+jwt",header.getValue("typ").jsonPrimitive.content)
            val jwk=header.getValue("jwk").jsonObject
            assertEquals(setOf("kty","crv","x","y"),jwk.keys);assertEquals("EC",jwk.getValue("kty").jsonPrimitive.content)
            assertEquals("P-256",jwk.getValue("crv").jsonPrimitive.content)
            val key=KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ECPoint(
                BigInteger(1,Policy.decode64(jwk.getValue("x").jsonPrimitive.content)),
                BigInteger(1,Policy.decode64(jwk.getValue("y").jsonPrimitive.content))),Identity.ecParameters)) as ECPublicKey
            assertTrue(Signature.getInstance("SHA256withECDSA").run {
                initVerify(key);update((parts[0]+"."+parts[1]).toByteArray(Charsets.US_ASCII));verify(der(Policy.decode64(parts[2])))
            })
            val claims=Identity.objectJSON(Policy.utf8(Policy.decode64(parts[1])))
            assertEquals("POST",claims.getValue("htm").jsonPrimitive.content);assertEquals(call.url,claims.getValue("htu").jsonPrimitive.content)
            assertTrue(kotlin.math.abs(claims.getValue("iat").jsonPrimitive.long-wall/1000)<=30)
            assertTrue(proofIDs.add(claims.getValue("jti").jsonPrimitive.content))
            val actualThumb=Identity.thumbprint(key)
            val reserved=onWorker {journal().read().also {if(it.alias.isNotEmpty())aliases+=it.alias}}
            assertTrue(reserved.alias.isNotEmpty())
            assertTrue(actualThumb==onWorker {Identity.thumbprint(AdminKey.open(reserved.alias).publicKey)})
            if(call.url==oidc+"/token") {
                assertFalse("ath" in claims);assertFalse("req_hash" in claims)
                thumbprint=actualThumb
                val fields=parameters(checkNotNull(call.body).toString(Charsets.UTF_8))
                assertEquals(AdminBootstrap.CLIENT_ID,fields["client_id"])
                if(fields["grant_type"]=="authorization_code") {
                    assertEquals(AdminBootstrap.CALLBACK,fields["redirect_uri"])
                    assertTrue(savedBrowser.getValue("dpop_jkt")==actualThumb)
                    assertTrue(savedBrowser.getValue("code_challenge")==Identity.hash(fields.getValue("code_verifier").toByteArray(Charsets.US_ASCII)))
                    assertEquals("synthetic-code",fields["code"])
                } else {
                    assertEquals("refresh_token",fields["grant_type"])
                    val refresh=fields.getValue("refresh_token");assertTrue(refresh==currentRefresh && usedRefresh.add(refresh))
                }
            } else {
                assertEquals(metadata.apiOrigin+"/v1/control/action",call.url)
                assertTrue(call.headers.getValue("Authorization")=="DPoP $currentAccess")
                assertTrue(claims.getValue("ath").jsonPrimitive.content==Identity.hash(currentAccess.toByteArray(Charsets.US_ASCII)))
                assertTrue(claims.getValue("req_hash").jsonPrimitive.content==Identity.hash(checkNotNull(call.body)))
                assertFalse("nonce" in claims)
            }
        }
        fun normal(call:Call):Reply=when(call.url) {
            metadata.issuer+"/.well-known/openid-configuration"->reply(Canonical.encode(buildJsonObject {
                put("issuer",metadata.issuer);put("authorization_endpoint",oidc+"/auth");put("token_endpoint",oidc+"/token");put("jwks_uri",oidc+"/certs")
                put("id_token_signing_alg_values_supported",JsonArray(listOf(JsonPrimitive("RS256"))))
                put("dpop_signing_alg_values_supported",JsonArray(listOf(JsonPrimitive("ES256"))))
                put("code_challenge_methods_supported",JsonArray(listOf(JsonPrimitive("S256"))))
            }))
            oidc+"/certs"->reply(Canonical.encode(buildJsonObject {put("keys",JsonArray(listOf(buildJsonObject {
                put("kty","RSA");put("kid","controller-rsa");put("use","sig");put("alg","RS256")
                put("n",unsigned((rsa.public as RSAPublicKey).modulus));put("e","AQAB")
            })))}))
            oidc+"/token"->tokens()
            metadata.apiOrigin+"/v1/control/action"-> {
                val request=Identity.objectJSON(checkNotNull(call.body).toString(Charsets.UTF_8))
                assertEquals(setOf("version","action","requestId","payload"),request.keys)
                assertEquals(1,request.getValue("version").jsonPrimitive.int)
                when(request.getValue("action").jsonPrimitive.content) {
                    "configuration.devices.list"->reply("""{"devices":[{"device":"$device","policyRevision":0,"desiredRevision":0,"report":{"state":"not_issued","activePolicyRevision":0}}],"next":"","observedAtMs":$wall}""")
                    "configuration.inventory.get"->reply("""{"device":"$device","owner":"synthetic-owner","state":"unassigned","revision":0,"hash":"","policyRevision":0,"mode":"","approvalUntilMs":0,"layers":[],"currentRevision":0,"publicationSource":"not_issued"}""")
                    "configuration.runtime.get"->reply("""{"device":"$device","observedAtMs":$wall,"state":"none"}""")
                    else->throw AssertionError("arbitrary control action escaped the typed API")
                }
            }
            else->throw AssertionError("foreign HTTP origin/path")
        }
        fun tokens():Reply {
            tokenNumber++
            fun jwt(id:Boolean):String {
                val body=buildJsonObject {
                    put("iss",metadata.issuer);put("sub",subject);put("aud",if(id)AdminBootstrap.CLIENT_ID else AdminBootstrap.AUDIENCE)
                    put("azp",AdminBootstrap.CLIENT_ID);put("iat",wall/1000);put("exp",wall/1000+300);put("jti","synthetic-$tokenNumber-${Identity.random()}")
                    if(id) {put("nonce",savedBrowser.getValue("nonce"));put("auth_time",wall/1000)}
                    else {put("scope",AdminBootstrap.SCOPE);put("cnf",buildJsonObject {put("jkt",thumbprint)})}
                }
                val header=Identity.encode("""{"alg":"RS256","kid":"controller-rsa","typ":"JWT"}""".toByteArray())
                val input=header+"."+Identity.encode(Canonical.encode(body).toByteArray())
                return input+"."+Identity.encode(Signature.getInstance("SHA256withRSA").run {
                    initSign(rsa.private);update(input.toByteArray(Charsets.US_ASCII));sign()
                })
            }
            currentAccess=jwt(false);currentRefresh=Identity.random()
            return reply(Canonical.encode(buildJsonObject {
                put("token_type","DPoP");put("access_token",currentAccess);put("refresh_token",currentRefresh)
                put("expires_in",300);put("refresh_expires_in",86_400);put("scope",AdminBootstrap.SCOPE);put("id_token",jwt(true))
            }))
        }
        fun reply(text:String="{}",status:Int=200)=Reply(status,mapOf("content-type" to listOf("application/json"),
            "date" to listOf(date(wall))),text.toByteArray(Charsets.UTF_8))
        override fun close() {
            synchronized(gates) {gates.forEach {it.release.countDown()}}
            var canErase=active==null
            try {
                active?.let {owned ->
                    owned.logout(owned.status().getLong("generation"))
                    await { !owned.status().getBoolean("busy") }
                    assertTrue(owned.shutdownForTest())
                    canErase=true
                }
                assertVpnPreserved()
            }finally {
                // Never erase keys/journal beneath a worker whose actual exit is unknown.
                // A failed fixture remains isolated under its exact random namespace.
                check(canErase) {"fixture_owner_not_stopped_state_preserved"}
                try {onWorker {
                    try {journal().read().alias.takeIf {it.isNotEmpty()}?.let {aliases+=it}}catch(_:AdminKeyStorageException) {}
                    synchronized(aliases) {aliases.forEach(AdminKey::deleteOwned)}
                    DeviceKey.deleteOwned(sentinelAlias);keyStore().deleteEntry(aes)
                    directory.listFiles()?.forEach {entry ->
                        check(entry.name in setOf("owner.bin","owner.bin.bak","owner.bin.new"));check(entry.delete())
                    }
                    check(!directory.exists() || directory.delete())
                }}finally {worker.shutdownNow();assertTrue(worker.awaitTermination(5,TimeUnit.SECONDS))}
            }
        }
    }
    companion object {
        private const val NOW=1_800_000_000_000L
        private val rsa:KeyPair by lazy {KeyPairGenerator.getInstance("RSA").apply {initialize(2048)}.generateKeyPair()}
        private fun ec()=KeyPairGenerator.getInstance("EC").apply {initialize(ECGenParameterSpec("secp256r1"))}.generateKeyPair()
        private fun keyStore()=KeyStore.getInstance("AndroidKeyStore").apply {load(null)}
        private fun id()=UUID.randomUUID().toString().replace("-","")
        private fun unsigned(value:BigInteger)=Identity.encode(value.toByteArray().let {if(it[0]==0.toByte())it.copyOfRange(1,it.size) else it})
        private fun parameters(raw:String)=raw.split('&').associate {entry ->val pair=entry.split('=',limit=2)
            URLDecoder.decode(pair[0],"UTF-8") to URLDecoder.decode(pair[1],"UTF-8")}
        private fun date(value:Long)=DateTimeFormatter.ofPattern("EEE, dd MMM yyyy HH:mm:ss 'GMT'",Locale.US)
            .withZone(ZoneOffset.UTC).format(Instant.ofEpochMilli(value))
        private fun der(raw:ByteArray):ByteArray {
            require(raw.size==64)
            fun integer(bytes:ByteArray):ByteArray {val value=BigInteger(1,bytes).toByteArray();return byteArrayOf(2,value.size.toByte())+value}
            val body=integer(raw.copyOfRange(0,32))+integer(raw.copyOfRange(32,64))
            return byteArrayOf(0x30,body.size.toByte())+body
        }
        private fun signManifest(value:ServiceDescriptor,anchor:TrustAnchor,key:KeyPair):String {
            val header=Canonical.encode(buildJsonObject {put("alg","ES256");put("kid",anchor.id);put("typ","syn443-bootstrap+jws")})
            val body=Canonical.encode(Canonical.parse(Canonical.json.encodeToString(value)))
            val input=Identity.encode(header.toByteArray())+"."+Identity.encode(body.toByteArray())
            val signature=Signature.getInstance("SHA256withECDSA").run {initSign(key.private);update(input.toByteArray(Charsets.US_ASCII));sign()}
            return input+"."+Identity.encode(Identity.derToRaw(signature))
        }
        private fun await(predicate:()->Boolean) {
            val deadline=System.nanoTime()+TimeUnit.SECONDS.toNanos(20)
            while(System.nanoTime()<deadline) {if(predicate())return;Thread.sleep(50)}
            throw AssertionError("bounded controller completion deadline")
        }
    }

    @Test fun signedAdminLoginAndThreePrivateReadsKeepDeviceVpnAndPublicStatusUnchanged() {
        Fixture().use {f ->
            val handoff=f.openBrowser();assertEquals(f.elapsed+5000,handoff.expiresAtElapsedMs)
            val reserved=f.record();assertEquals(AdminKeyPhase.BROWSER,reserved.phase)
            assertTrue(f.onWorker {keyStore().containsAlias(reserved.alias)})
            assertTrue(f.controller.callback(f.callback()));f.phase("AUTHENTICATED")
            assertEquals(AdminKeyPhase.AUTHENTICATED,f.record().phase)
            val report="""{"state":"reported","policyRevision":4,"outcome":"rolled_back","activePolicyRevision":3,"receivedAtMs":${f.wall-500}}"""
            val until=f.wall+60_000
            val devices="""{"devices":[{"device":"${f.device}","policyRevision":4,"desiredRevision":0,"report":$report,"reportValidUntilMs":$until}],"next":"","observedAtMs":${f.wall},"reportExpiry":true}"""
            val configuration="""{"device":"${f.device}","owner":"synthetic-owner","state":"unassigned","revision":0,"hash":"","policyRevision":4,"mode":"","approvalUntilMs":0,"layers":[],"currentRevision":0,"publicationSource":"unlinked","activation":$report,"reportTiming":{"observedAtMs":${f.wall},"validUntilMs":$until}}"""
            for(kind in listOf("devices","configuration","runtime")) {
                val expected=when(kind) {"devices"->devices;"configuration"->configuration;else->null}
                f.onExchange={call->
                    val original=f.normal(call)
                    val request=Identity.objectJSON(checkNotNull(call.body).decodeToString())
                    val payload=buildJsonObject {
                        if(kind=="devices")put("after","") else put("id",f.device)
                        if(kind!="runtime")put("includeReportExpiry",true) else put("includeSelectedRoute",true)
                    }
                    assertEquals(payload,request.getValue("payload"))
                    if(expected==null)original else f.reply(expected)
                }
                val result=f.read(kind);assertEquals("done",result.state)
                val bytes=result.bodyBytes();assertTrue(bytes.isNotEmpty())
                if(expected!=null)assertTrue(bytes.contentEquals(expected.toByteArray(Charsets.UTF_8)))
                bytes.fill(0)
                assertFalse(result.bodyBytes().all {it==0.toByte()})
                assertFalse(result.toString().contains(f.device))
            }
            assertEquals(3,f.controlCalls());assertEquals(1,f.tokenCalls())
            val generation=f.gen()
            val owner="Z_a-"+"x".repeat(38)+"A"
            val cursor="Z_a-"+"a".repeat(38)+"A"
            val prefix="z_A-"
            fun usersInput()=Bundle().apply {
                putLong("generation",generation);putString("action","users")
                putString("target",cursor);putString("prefix",prefix)
            }
            fun devicesInput()=Bundle().apply {
                putLong("generation",generation);putString("action","user-devices");putString("owner",owner)
                putString("target","device-before");putString("prefix","SYNTHETIC-")
            }
            val nonCanonical="A".repeat(42)+"B"
            for(input in listOf(
                usersInput().apply { putLong("generation",generation+1) },
                usersInput().apply { putInt("generation",generation.toInt()) },
                usersInput().apply { putString("owner",owner) },
                usersInput().apply { putString("target",nonCanonical) },
                usersInput().apply { putString("prefix","") },
                usersInput().apply { putString("prefix","a".repeat(44)) },
                usersInput().apply { putString("prefix","%") },
                usersInput().apply { putLong("publicationRevision",0) },
                devicesInput().apply { remove("owner") },
                devicesInput().apply { putString("owner","") },
                devicesInput().apply { putString("owner",nonCanonical) },
                devicesInput().apply { putBoolean("owner",true) },
                devicesInput().apply { putString("action","devices") },
                devicesInput().apply { putString("unexpected","") }
            ))assertFalse(f.controller.startAdminRead(id(),input))
            assertEquals(3,f.controlCalls())
            val users="""{"users":[{"owner":"$owner"}],"next":"","observedAtMs":${f.wall}}"""
            for(listingUsers in listOf(true,false)) {
                val response=if(listingUsers)users else devices
                f.onExchange={call->
                    assertEquals(f.metadata.apiOrigin+"/v1/control/action",call.url)
                    val request=Identity.objectJSON(checkNotNull(call.body).decodeToString())
                    assertEquals(1,request.getValue("version").jsonPrimitive.int)
                    assertEquals(if(listingUsers)"configuration.users.list" else "configuration.devices.list",
                        request.getValue("action").jsonPrimitive.content)
                    val expected=buildJsonObject {
                        if(listingUsers) {
                            put("after",cursor);put("prefix",prefix)
                        } else {
                            put("owner",owner);put("after","device-before");put("prefix","SYNTHETIC-")
                            put("includeReportExpiry",true)
                        }
                    }
                    assertEquals(expected,request.getValue("payload"))
                    f.reply(response)
                }
                val op=id()
                assertTrue(f.controller.startAdminRead(op,if(listingUsers)usersInput() else devicesInput()))
                f.idle()
                assertEquals("gone",f.controller.readResult(op,generation+1).state)
                assertEquals("gone",f.controller.readResult(id(),generation).state)
                val result=f.controller.readResult(op,generation)
                assertEquals("done",result.state)
                assertArrayEquals(response.toByteArray(),result.bodyBytes())
                assertFalse(result.toString().contains(owner))
                assertTrue(f.controller.readCancel(op,generation))
                assertEquals("gone",f.controller.readResult(op,generation).state)
            }
            assertEquals(5,f.controlCalls());assertEquals(1,f.tokenCalls())
            // This response could be accepted by the legacy unfiltered reader. A
            // scoped operation must reject it without trying the unfiltered API.
            f.onExchange={f.reply("""{"devices":[],"next":"","observedAtMs":${f.wall}}""")}
            val scoped=id();assertTrue(f.controller.startAdminRead(scoped,devicesInput()));f.idle()
            val failed=f.controller.readResult(scoped,generation)
            assertEquals("failed",failed.state);assertTrue(failed.bodyBytes().isEmpty())
            assertEquals(6,f.controlCalls());assertEquals(1,f.tokenCalls())
            val status=f.snapshot();assertEquals(setOf("generation","phase","busy","reason"),status.keys().asSequence().toSet())
            assertFalse(status.toString().contains(owner))
            assertFalse(status.toString().contains(f.metadata.issuer));assertFalse(status.toString().contains(reserved.alias))
            f.assertVpnPreserved()
        }
    }
    @Test fun foreignCallbackPreservesUnusedAttemptWhileDenialAndCodeReplayNeverReuseCredentials() {
        Fixture().use {f ->
            f.openBrowser();val reserved=f.record();val before=f.tokenCalls()
            assertTrue(f.controller.callback(f.callback(state=Identity.random())));f.phase("BROWSER")
            assertEquals(before,f.tokenCalls());assertEquals(reserved,f.record())
            f.handoff();val raw=f.callback();assertTrue(f.controller.callback(raw));f.phase("AUTHENTICATED")
            assertFalse(f.controller.callback(raw));assertEquals(before+1,f.tokenCalls())
        }
        Fixture().use {f ->
            f.openBrowser();val alias=f.record().alias;val count=f.tokenCalls()
            assertTrue(f.controller.callback(f.callback(error="access_denied")));f.phase("REAUTHENTICATE")
            assertEquals(count,f.tokenCalls());assertEquals(AdminKeyPhase.SIGNED_OUT,f.record().phase);f.signedOutKeyAbsent(alias)
            assertFalse(f.controller.callback(f.callback()));assertEquals(count,f.tokenCalls())
        }
    }
    @Test fun revokedContextAfterRealSignedCodeDispatchCannotPublishLateSessionOrAdmitAnotherOwner() {
        for(changeDevice in listOf(false,true))Fixture().use {f ->
            f.openBrowser();val alias=f.record().alias;val gate=f.gate()
            f.onExchange={call ->f.normal(call).also {if(call.url==f.oidc+"/token")gate.hold()}}
            assertTrue(f.controller.callback(f.callback()));gate.reached()
            if(changeDevice)f.deviceBinding=Identity.hash("synthetic-reauth-context-two".toByteArray()) else f.enabled=false
            assertTrue(f.snapshot().getBoolean("busy"));assertFalse(f.controller.start(f.gen()))
            gate.release.countDown();f.phase("REAUTHENTICATE")
            assertEquals(1,f.tokenCalls());assertEquals(AdminKeyPhase.SIGNED_OUT,f.record().phase);f.signedOutKeyAbsent(alias)
            assertFalse(f.controller.readStart(id(),f.gen(),"devices",""))
        }
    }
    @Test fun logoutDuringBlockedRotatingRefreshRetainsBusyUntilActualExitAndRejectsItsLatePair() {
        Fixture().use {f ->
            f.login();val before=f.record();f.elapsed=275_000;val gate=f.gate()
            f.onExchange={call ->f.normal(call).also {if(call.url==f.oidc+"/token")gate.hold()}}
            val op=id();assertTrue(f.controller.readStart(op,f.gen(),"devices",""));gate.reached()
            val generation=f.gen();val calls=f.callCount();assertTrue(f.controller.logout(generation))
            assertTrue(f.snapshot().getBoolean("busy"));assertFalse(f.controller.shutdownForTest())
            assertFalse(f.controller.start(generation));assertFalse(f.controller.readStart(id(),generation,"devices",""))
            assertEquals(calls,f.callCount());assertEquals(before,f.record())
            assertEquals("gone",f.controller.readResult(op,generation).state);f.assertVpnPreserved()
            gate.release.countDown();f.phase("SIGNED_OUT")
            assertEquals(1,f.refreshCalls());assertEquals(0,f.controlCalls());f.signedOutKeyAbsent(before.alias)
            assertEquals(before.generation+1,f.gen())
        }
    }
    @Test fun exactReadCancellationAndMailboxExpiryNeverReleaseABlockedOwnerOrRetireAValidSession() {
        Fixture().use {f ->
            f.login();val owned=f.record();val gate=f.gate()
            f.onExchange={call ->f.normal(call).also {if(call.url==f.metadata.apiOrigin+"/v1/control/action")gate.hold()}}
            val op=id();val gen=f.gen();assertTrue(f.controller.readStart(op,gen,"devices",""));gate.reached()
            assertFalse(f.controller.readCancel(id(),gen));assertFalse(f.controller.readCancel(op,gen+1))
            assertEquals("pending",f.controller.readResult(op,gen).state)
            assertTrue(f.controller.readCancel(op,gen));assertEquals("gone",f.controller.readResult(op,gen).state)
            assertTrue(f.snapshot().getBoolean("busy"));assertFalse(f.controller.readStart(id(),gen,"devices",""))
            gate.release.countDown();f.phase("AUTHENTICATED");assertEquals(owned,f.record())
            f.onExchange=null;assertEquals("done",f.read().state)
            val expiredGate=f.gate();f.onExchange={call ->f.normal(call).also {if(call.url==f.metadata.apiOrigin+"/v1/control/action")expiredGate.hold()}}
            val expiring=id();assertTrue(f.controller.readStart(expiring,gen,"devices",""));expiredGate.reached()
            f.elapsed+=60_001;assertEquals("gone",f.controller.readResult(expiring,gen).state)
            assertTrue(f.snapshot().getBoolean("busy"));assertFalse(f.controller.readStart(id(),gen,"devices",""))
            expiredGate.release.countDown();f.phase("AUTHENTICATED");assertEquals(owned,f.record())
            f.onExchange={call ->if(call.url==f.metadata.apiOrigin+"/v1/control/action")f.reply(" ".repeat(524_289)) else f.normal(call)}
            val oversized=f.read("configuration");assertEquals("failed",oversized.state);assertTrue(oversized.bodyBytes().isEmpty())
            f.phase("AUTHENTICATED");assertEquals(owned,f.record());f.onExchange=null
            assertFalse(f.controller.readStart(id(),gen,"configuration","x".repeat(65)))
            val userGate=f.gate()
            val account=Identity.hash("synthetic inventory account".toByteArray())
            f.onExchange={call->
                if(call.url==f.metadata.apiOrigin+"/v1/control/action") {
                    userGate.hold()
                    f.reply("""{"users":[{"owner":"$account"}],"next":"","observedAtMs":${f.wall}}""")
                } else f.normal(call)
            }
            val listing=id()
            assertTrue(f.controller.readStart(listing,gen,"users",""));userGate.reached()
            assertTrue(f.controller.readCancel(listing,gen))
            assertFalse(f.controller.readStart(id(),gen,"user-devices","",userOwner=account))
            userGate.release.countDown();f.phase("AUTHENTICATED")
            assertEquals("gone",f.controller.readResult(listing,gen).state)
            assertFalse(f.snapshot().toString().contains(account))
        }
    }
    @Test fun mailboxLeaseExpiryBeforeDispatchRejectsLateHttpWithoutLazyPollingOrReleasingBlockedOwner() {
        Fixture().use {f ->
            f.login();val owned=f.record();val generation=f.gen();val before=f.controlCalls();val gate=f.gate()
            // Block the actual worker at its source admission, before signing
            // or HTTP. Do not poll/readCancel: requireCurrent itself must enforce
            // the mailbox lease rather than depending on lazy result cleanup.
            f.onSource={gate.hold()}
            val op=id();assertTrue(f.controller.readStart(op,generation,"devices",""));gate.reached()
            f.elapsed+=60_001
            assertTrue(f.snapshot().getBoolean("busy"));assertFalse(f.controller.shutdownForTest())
            assertFalse(f.controller.readStart(id(),generation,"devices",""));assertEquals(before,f.controlCalls())
            f.onSource=null;gate.release.countDown();f.phase("AUTHENTICATED")
            assertEquals(before,f.controlCalls());assertEquals("gone",f.controller.readResult(op,generation).state)
            assertEquals(owned,f.record());f.assertVpnPreserved()
            assertEquals("done",f.read().state);assertEquals(before+1,f.controlCalls())
        }
    }
    @Test fun recreatedReservedBrowserAuthenticatedAndRetiringRecordsRequireFreshOwnedKeyRetirement() {
        for(phase in listOf(AdminKeyPhase.RESERVED,AdminKeyPhase.BROWSER,AdminKeyPhase.AUTHENTICATED,AdminKeyPhase.RETIRING))Fixture(false).use {f ->
            val seeded=f.seed(phase);val raw=f.file.readBytes();assertFalse(raw.toString(Charsets.ISO_8859_1).contains(seeded.alias))
            f.createController();f.phase("REAUTHENTICATE")
            assertEquals("PROCESS_RECREATED",f.snapshot().getString("reason"));assertEquals(AdminKeyPhase.SIGNED_OUT,f.record().phase)
            f.signedOutKeyAbsent(seeded.alias);assertEquals(0,f.callCount())
            assertFalse(f.controller.callback(AdminBootstrap.CALLBACK+"?code=old"))
            f.login();assertNotEquals(seeded.alias,f.record().alias)
        }
        Fixture().use {f ->
            f.login();val previous=f.record();val tokens=f.tokenCalls()
            f.restart();f.phase("REAUTHENTICATE");f.signedOutKeyAbsent(previous.alias)
            assertFalse(f.controller.readStart(id(),f.gen(),"devices",""));assertEquals(tokens,f.tokenCalls())
            f.login();assertNotEquals(previous.alias,f.record().alias);assertEquals(0,f.refreshCalls())
        }
    }
    @Test fun corruptOrMissingAdminAesKeyNeverResetsTheJournalOrCreatesANewOwner() {
        for(missing in listOf(false,true))Fixture(false).use {f ->
            val seeded=f.seed(AdminKeyPhase.BROWSER)
            if(missing)f.onWorker {keyStore().deleteEntry(f.aes)}
            else f.file.writeBytes(f.file.readBytes().apply {this[lastIndex]=(this[lastIndex].toInt() xor 1).toByte()})
            val saved=f.file.readBytes();f.createController();f.phase("UNAVAILABLE")
            assertFalse(f.controller.start(f.gen()));assertEquals(0,f.callCount());assertArrayEquals(saved,f.file.readBytes())
            assertTrue(f.onWorker {keyStore().containsAlias(seeded.alias)})
        }
    }
    @Test fun dueRefreshRotatesOnceWhileUncertainDeliveryCannotReplayTheOldPair() {
        Fixture().use {f ->
            f.login();f.elapsed=275_000;assertEquals("done",f.read().state)
            assertEquals(1,f.refreshCalls());assertEquals(1,f.controlCalls());assertEquals("done",f.read().state)
            assertEquals(1,f.refreshCalls());f.phase("AUTHENTICATED")
            f.elapsed = 500_000
            val review = reviewedRegistration(f).first
            f.elapsed = 550_000
            assertTrue(f.elapsed < review.reviewUntilElapsedMs)
            assertEquals("done", f.read().state)
            assertEquals(2, f.refreshCalls())
            val before = f.callCount()
            assertFalse(f.controller.revocationIpc("admin-revocation-apply", id(), blockInput(f, review)))
            assertEquals(before, f.callCount())
        }
        Fixture().use {f ->
            f.login();val owned=f.record();f.elapsed=275_000
            f.onExchange={call ->if(call.url==f.oidc+"/token") {f.normal(call);throw DeliveryException(DeliveryFailure.TRANSPORT)} else f.normal(call)}
            f.read();f.phase("REAUTHENTICATE");assertEquals(1,f.refreshCalls());assertEquals(0,f.controlCalls())
            val count=f.callCount();assertFalse(f.controller.readStart(id(),f.gen(),"devices",""));assertEquals(count,f.callCount())
            f.signedOutKeyAbsent(owned.alias)
        }
    }
    private class InviteScreen(val f: Fixture) {
        val generation = f.gen()
        val screen = id()
        val owner = Identity.random()
        val grant = Identity.random()
        val invitation = Identity.random()
        val thumb = Identity.random()
        val prepare = AdminInviteCommand("prepare", owner, grant, minutes = 3)
        val get = AdminInviteCommand("get", id = invitation)
        val controller = f.controller

        fun input(onScreen: String = screen) = Bundle().apply {
            putLong("generation", generation)
            putString("screen", onScreen)
        }

        fun start(command: AdminInviteCommand, operation: String = id(), onScreen: String = screen) =
            controller.invitationIpc("admin-invitation-start", operation, input(onScreen).apply {
                putBundle("command", AdminInvitationIpc.request(command))
            })

        fun discard(onScreen: String = screen) =
            controller.invitationIpc("admin-invitation-discard", null, input(onScreen))

        fun receive(operation: String, handle: String, onScreen: String = screen) =
            controller.invitationIpc("admin-invitation-receive", operation, input(onScreen).apply {
                putString("handle", handle)
            })

        fun submit(command: AdminInviteCommand): String = id().also { assertTrue(start(command, it)) }

        fun read(operation: String): AdminInviteView {
            f.phase("AUTHENTICATED")
            val reply = controller.readResult(operation, generation)
            assertEquals("done", reply.state)
            val bytes = reply.bodyBytes()
            return try {
                assertFalse(Policy.utf8(bytes).contains(grant))
                AdminInvitationIpc.decode(bytes).also { assertTrue(it.owner == owner) }
            } finally { bytes.fill(0) }
        }

        fun complete(command: AdminInviteCommand): AdminInviteView {
            val operation = submit(command)
            val view = read(operation)
            if (view.handle.isNotEmpty()) {
                assertTrue(view.handle.matches(Regex("[0-9a-f]{32}")) && view.untilElapsedMs > f.elapsed)
                assertTrue(receive(operation, view.handle))
                assertFalse(controller.readCancel(operation, generation))
                assertFalse(receive(operation, view.handle))
            } else assertTrue(controller.readCancel(operation, generation))
            assertEquals("gone", controller.readResult(operation, generation).state)
            return view
        }

        fun failure(command: AdminInviteCommand, reason: String) {
            val operation = submit(command)
            f.phase("AUTHENTICATED")
            val reply = controller.readResult(operation, generation)
            assertEquals("failed", reply.state)
            assertEquals(reason, reply.reason)
            assertTrue(reply.bodyBytes().isEmpty())
            assertTrue(controller.readCancel(operation, generation))
        }

        fun verify(call: Call, action: String, payload: JsonObject): String {
            val envelope = Identity.objectJSON(Policy.utf8(checkNotNull(call.body)))
            assertTrue(envelope.keys == setOf("version", "requestId", "action", "payload"))
            assertTrue(envelope["version"] == JsonPrimitive(1))
            assertTrue(envelope["action"] == JsonPrimitive("invite." + action))
            assertTrue(envelope["payload"] == payload)
            if (action == "recipient.get") assertEquals(1_024, call.maxBody)
            val requestId = envelope.getValue("requestId").jsonPrimitive.content
            assertTrue(requestId.length == 43)
            return requestId
        }
    }

    @Test fun invitationRecipientReviewBindsTheLatestOwnerGrantAndServerDeadline() {
        Fixture().use { f ->
            f.login()
            val ui = InviteScreen(f)
            val otherOwner = Identity.random()
            val oldGrant = Identity.random()
            val currentGrant = Identity.random()
            val observed = f.wall / 1000L
            val maximum = observed + 45L
            val link = f.invitationLink()
            val gate = f.gate()
            val requests = mutableSetOf<String>()
            fun resolve(owner: String) = AdminInviteCommand("resolve", owner = owner, minutes = 10)
            fun issue(view: AdminInviteView) = AdminInviteCommand("issue", handle = view.handle)
            fun recipient(call: Call, owner: String, grantHash: String, until: Long): Reply {
                val request = ui.verify(call, "recipient.get", buildJsonObject { put("owner", owner) })
                assertTrue(requests.add(request))
                return f.reply(Canonical.encode(buildJsonObject {
                    put("owner", owner); put("grantHash", grantHash)
                    put("observedAt", observed); put("maximumExpires", until)
                    put("serviceId", "controller-service"); put("bootstrapRevision", 1)
                }))
            }
            f.onExchange = { call ->
                when (f.controlCalls()) {
                    1 -> recipient(call, otherOwner, ui.grant, observed + 120L).also { gate.hold() }
                    2 -> recipient(call, ui.owner, oldGrant, observed + 90L)
                    3 -> recipient(call, ui.owner, currentGrant, maximum)
                    4 -> {
                        val request = ui.verify(call, "issue", buildJsonObject {
                            put("owner", ui.owner); put("grantHash", currentGrant)
                            put("serviceId", "controller-service"); put("bootstrapRevision", 1)
                            put("expires", maximum)
                        })
                        assertTrue(requests.add(request))
                        f.reply(Canonical.encode(buildJsonObject {
                            put("id", ui.invitation); put("version", 1); put("expires", maximum); put("link", link)
                        }))
                    }
                    else -> throw AssertionError("unexpected invitation dispatch")
                }
            }

            val discarded = ui.submit(resolve(otherOwner))
            gate.reached()
            try {
                assertTrue(ui.discard())
                assertFalse(ui.start(resolve(ui.owner)))
            } finally { gate.release.countDown() }
            f.phase("AUTHENTICATED")
            assertEquals("gone", f.controller.readResult(discarded, ui.generation).state)
            val previous = ui.complete(resolve(ui.owner))
            assertTrue(previous.state == "review" && previous.grantHash == oldGrant)
            assertEquals(observed + 90L, previous.expires)
            val operation = ui.submit(resolve(ui.owner))
            val current = ui.read(operation)
            assertTrue(current.state == "review" && current.grantHash == currentGrant)
            assertTrue(current.handle.isNotEmpty() && current.handle != previous.handle && current.link.isEmpty())
            assertTrue(current.serviceId == "controller-service" && current.revision == 1L)
            assertEquals(maximum, current.expires)
            // Fixed second-aligned clock, zero RTT, one second Date uncertainty and 9 ms drift allowance.
            assertEquals(f.elapsed + 43_991L, current.untilElapsedMs)
            assertFalse(ui.receive(operation, previous.handle))
            assertFalse(ui.receive(discarded, current.handle))
            assertFalse(ui.start(issue(previous)))
            assertTrue(ui.receive(operation, current.handle))
            assertFalse(ui.start(issue(previous)))
            assertFalse(ui.start(issue(current), onScreen = id()))
            assertEquals(3, f.controlCalls())
            assertFalse(f.snapshot().toString().contains(currentGrant))

            val issued = ui.complete(issue(current))
            assertTrue(issued.state == "issued" && issued.id == ui.invitation && issued.link == link)
            assertTrue(issued.grantHash.isEmpty() && issued.handle.isEmpty())
            assertEquals(maximum, issued.expires)
            assertFalse(ui.start(issue(current)))
            assertEquals(4, f.controlCalls())
            assertEquals(4, requests.size)
            assertEquals(0, f.refreshCalls())
        }
    }

    @Test fun invitationBridgeTransfersOneReviewToTheIsolatedIssuer() {
        // The resolver checks elapsedRealtime itself. Anchor the synthetic session
        // on that scale before login, independently of the emulator's uptime.
        Fixture(initialElapsed = SystemClock.elapsedRealtime()).use { f ->
            f.login()
            val ui = InviteScreen(f)
            val observed = f.wall / 1000L
            val maximum = observed + 180
            val link = f.invitationLink()
            f.onExchange = { call ->
                when (f.controlCalls()) {
                    1 -> {
                        ui.verify(call, "recipient.get", buildJsonObject { put("owner", ui.owner) })
                        f.reply(Canonical.encode(buildJsonObject {
                            put("owner", ui.owner); put("grantHash", ui.grant)
                            put("observedAt", observed); put("maximumExpires", maximum)
                            put("serviceId", "controller-service"); put("bootstrapRevision", 1)
                        }))
                    }
                    2 -> {
                        ui.verify(call, "issue", buildJsonObject {
                            put("owner", ui.owner); put("grantHash", ui.grant)
                            put("serviceId", "controller-service"); put("bootstrapRevision", 1)
                            put("expires", maximum)
                        })
                        f.reply(Canonical.encode(buildJsonObject {
                            put("id", ui.invitation); put("version", 1); put("expires", maximum); put("link", link)
                        }))
                    }
                    else -> throw AssertionError("unexpected invitation dispatch")
                }
            }

            // In-process resolver only. Use the actual controller dispatch and mailbox,
            // without registering this provider or changing the :controller singleton.
            val events = Collections.synchronizedList(mutableListOf<String>())
            val provider = object : ContentProvider() {
                private var ticket: String? = null
                override fun onCreate() = true
                override fun query(uri: Uri, projection: Array<out String>?, selection: String?,
                    selectionArgs: Array<out String>?, sortOrder: String?): android.database.Cursor? = error("unused")
                override fun insert(uri: Uri, values: ContentValues?): Uri? = error("unused")
                override fun getType(uri: Uri): String? = error("unused")
                override fun update(uri: Uri, values: ContentValues?, selection: String?,
                    selectionArgs: Array<out String>?): Int = error("unused")
                override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int = error("unused")
                override fun call(method: String, arg: String?, extras: Bundle?): Bundle {
                    val reply = Bundle().apply { putBoolean("ok", true) }
                    if (method == "admin-status") {
                        check(arg == null && extras == null)
                        reply.putString("json", ui.controller.status().toString())
                        return reply
                    }
                    val operation = requireNotNull(arg)
                    val input = requireNotNull(extras)
                    check(input.getLong("generation", -1) == ui.generation)
                    if (method == "admin-invitation-start") {
                        check(ticket == null)
                        ticket = operation
                    }
                    check(operation == ticket)
                    when (method) {
                        "admin-invitation-start", "admin-invitation-receive" -> {
                            check(input.getString("screen") == ui.screen)
                            val admitted = ui.controller.invitationIpc(method, operation, input)
                            events.add("$method=$admitted")
                            reply.putBoolean("admitted", admitted)
                        }
                        "admin-read-result" -> {
                            check(input.keySet() == setOf("generation"))
                            val result = ui.controller.readResult(operation, ui.generation)
                            reply.putString("json", JSONObject().put("state", result.state).put("reason", result.reason).toString())
                            if (result.state == "done") reply.putByteArray("body", result.bodyBytes())
                        }
                        "admin-read-cancel" -> {
                            check(input.keySet() == setOf("generation"))
                            val canceled = ui.controller.readCancel(operation, ui.generation)
                            check(ui.controller.readResult(operation, ui.generation).state == "gone")
                            ticket = null
                            events.add("$method=$canceled")
                            reply.putBoolean("admitted", canceled)
                        }
                        else -> error("unexpected invitation operation")
                    }
                    return reply
                }
            }
            provider.attachInfo(f.context, ProviderInfo().apply { authority = "io.syn443.control" })
            val bridge = ResolverAdminUiBridge(ContentResolver.wrap(provider))
            fun send(command: AdminInviteCommand) = runBlocking {
                bridge.invitation(ui.generation, ui.screen, command)
            }
            val review = send(AdminInviteCommand("resolve", owner = ui.owner, minutes = 10))
            f.phase("AUTHENTICATED")
            assertTrue(review.state == "review" && review.owner == ui.owner && review.grantHash == ui.grant)
            assertTrue(review.handle.isNotEmpty() && review.link.isEmpty() && review.expires == maximum)
            assertEquals(1, f.controlCalls())
            val issue = AdminInviteCommand("issue", handle = review.handle)
            val issued = send(issue)
            f.phase("AUTHENTICATED")
            assertTrue(issued.state == "issued" && issued.link == link && issued.id == ui.invitation)
            assertTrue(issued.owner == ui.owner && issued.handle.isEmpty() && issued.grantHash.isEmpty())
            assertEquals(2, f.controlCalls())
            val failure = assertThrows(AdminUiFailure::class.java) { send(issue) }
            assertEquals("REVIEW_EXPIRED", failure.code)
            assertEquals(listOf(
                "admin-invitation-start=true", "admin-invitation-receive=true", "admin-read-cancel=false",
                "admin-invitation-start=true", "admin-read-cancel=true",
                "admin-invitation-start=false", "admin-read-cancel=false",
            ), events)
            assertEquals(2, f.controlCalls())
            assertEquals(0, f.refreshCalls())
        }
    }

    @Test fun invitationBinderRefusesAnUnavailableSession() {
        assumeTrue(BuildConfig.DEBUG && android.os.Build.HARDWARE in setOf("ranchu", "goldfish"))
        // The actual :controller provider has no synthetic login. Only verify the
        // refusal across Binder, with a generation outside the journal's domain.
        val resolver = ApplicationProvider.getApplicationContext<Context>().contentResolver
        val bridge = ResolverAdminUiBridge(resolver)
        val generation = Long.MAX_VALUE
        val status = runBlocking { bridge.status() }
        assertNotEquals(AdminUiPhase.AUTHENTICATED, status.phase)
        assertNotEquals(generation, status.generation)
        val uri = "content://io.syn443.control".toUri()
        val screen = id()
        val operation = id()
        val command = AdminInviteCommand("resolve", owner = Identity.random(), minutes = 1)
        val input = Bundle().apply {
            putLong("generation", generation)
            putString("screen", screen)
            putBundle("command", AdminInvitationIpc.request(command))
        }
        val denied = checkNotNull(resolver.call(uri, "admin-invitation-start", operation, input))
        assertEquals(setOf("ok", "admitted"), denied.keySet())
        assertTrue(denied.getBoolean("ok"))
        assertFalse(denied.getBoolean("admitted", true))
        val result = checkNotNull(resolver.call(uri, "admin-read-result", operation,
            Bundle().apply { putLong("generation", generation) }))
        assertEquals(setOf("ok", "json"), result.keySet())
        assertTrue(result.getBoolean("ok"))
        assertEquals("gone", JSONObject(result.getString("json")!!).getString("state"))
        val failure = assertThrows(AdminUiFailure::class.java) {
            runBlocking { bridge.invitation(generation, screen, command) }
        }
        assertEquals("REAUTHENTICATE", failure.code)
    }

    @Test fun invitationIssueRecoversOnlyOnExplicitRetryOfTheExactSignedRequest() {
        Fixture().use { f ->
            f.login()
            val ui = InviteScreen(f)
            val review = ui.complete(ui.prepare)
            assertEquals("review", review.state)
            assertEquals("controller-service", review.serviceId)
            assertEquals(1L, review.revision)
            assertEquals(f.wall / 1000 + 180L, review.expires)
            assertTrue(review.link.isEmpty() && review.handle.isNotEmpty())
            val issue = AdminInviteCommand("issue", handle = review.handle)
            val link = f.invitationLink()
            val wrongService = f.invitationLink("different-service")
            assertEquals(0, f.controlCalls())
            val attempts = AtomicInteger()
            var original: ByteArray? = null
            f.onExchange = { call ->
                ui.verify(call, "issue", buildJsonObject {
                    put("owner", ui.owner); put("grantHash", ui.grant); put("serviceId", review.serviceId)
                    put("bootstrapRevision", review.revision); put("expires", review.expires)
                })
                val bytes = checkNotNull(call.body)
                if (original == null) original = bytes.copyOf()
                // Fixture.verifyProof also rejects a repeated DPoP proof on identical bytes.
                assertTrue(bytes.contentEquals(checkNotNull(original)))
                val attempt = attempts.incrementAndGet()
                if (attempt == 1) throw DeliveryException(DeliveryFailure.EOF)
                f.reply(Canonical.encode(buildJsonObject {
                    put("id", ui.invitation); put("version", 1); put("expires", review.expires)
                    put("link", if (attempt == 2) wrongService else link)
                }))
            }
            try {
                ui.failure(issue, "TRANSPORT")
                assertEquals(1, f.controlCalls())
                f.elapsed += 1_000L
                ui.failure(issue, "INVALID_REPLY")
                assertEquals(2, f.controlCalls())
                f.elapsed += 1_000L
                val issued = ui.complete(issue)
                assertEquals("issued", issued.state)
                assertTrue(issued.id == ui.invitation && issued.version == 1L && issued.link == link)
                assertTrue(issued.handle.isEmpty() && issued.untilElapsedMs > f.elapsed)
                assertTrue(issued.expires == review.expires && !f.snapshot().toString().contains(link))
                assertFalse(ui.start(issue))
                assertEquals(3, f.controlCalls())
                assertEquals(0, f.refreshCalls())
            } finally { original?.fill(0) }
        }
    }

    @Test fun invitationApprovalAndRevocationRequireSeparateCurrentServerReads() {
        Fixture().use { f ->
            f.login()
            val ui = InviteScreen(f)
            val expires = f.wall / 1000 + 180L
            val code = "000012"
            fun approve(handle: String) = AdminInviteCommand("approve", handle = handle, pairCode = code)
            fun revoke(handle: String) = AdminInviteCommand("revoke", handle = handle)
            fun status(state: String, version: Long) = f.reply(Canonical.encode(buildJsonObject {
                put("id", ui.invitation); put("owner", ui.owner); put("expires", expires)
                put("state", state); put("version", version); put("thumbprint", ui.thumb); put("device", "")
            }))
            var step = 0
            f.onExchange = { call ->
                when (++step) {
                    1, 3, 5 -> {
                        ui.verify(call, "get", buildJsonObject { put("id", ui.invitation); put("version", 1) })
                        when (step) {
                            1 -> status("pending_approval", 2)
                            3 -> status("provisioning", 3)
                            else -> status("revoked", 4)
                        }
                    }
                    2 -> {
                        ui.verify(call, "approve", buildJsonObject {
                            put("id", ui.invitation); put("version", 2); put("thumbprint", ui.thumb); put("pairCode", code)
                        })
                        status("provisioning", 3)
                    }
                    4 -> {
                        ui.verify(call, "revoke", buildJsonObject { put("id", ui.invitation); put("version", 3) })
                        status("revoked", 4)
                    }
                    else -> throw AssertionError("unexpected invitation dispatch")
                }
            }
            assertFalse(ui.start(approve(id())))
            assertFalse(ui.start(revoke(id())))
            val pending = ui.complete(ui.get)
            assertTrue(pending.state == "pending_approval" && pending.version == 2L && pending.thumbprint == ui.thumb)
            assertTrue(pending.handle.isNotEmpty() && pending.id == ui.invitation)
            val approved = ui.complete(approve(pending.handle))
            assertTrue(approved.state == "provisioning" && approved.version == 3L)
            assertTrue(approved.handle.isEmpty() && approved.link.isEmpty())
            assertFalse(ui.start(approve(pending.handle)))
            assertFalse(ui.start(revoke(pending.handle)))
            val current = ui.complete(ui.get)
            assertTrue(current.handle.isNotEmpty() && current.handle != pending.handle)
            val revoked = ui.complete(revoke(current.handle))
            assertTrue(revoked.state == "revoked" && revoked.version == 4L)
            assertTrue(revoked.handle.isEmpty() && revoked.link.isEmpty())
            assertFalse(ui.start(revoke(current.handle)))
            val terminal = ui.complete(ui.get)
            assertTrue(terminal.state == "revoked" && terminal.handle.isEmpty())
            assertEquals(5, f.controlCalls())
        }
    }

    @Test fun invitationMailboxBindsExactScreenReceiptGenerationAndReviewDeadline() {
        Fixture().use { f ->
            f.login()
            val ui = InviteScreen(f)
            val controller = f.controller
            val command = AdminInvitationIpc.request(ui.prepare)
            val input = ui.input().apply { putBundle("command", command) }
            fun admit(bundle: Bundle) = controller.invitationIpc("admin-invitation-start", id(), bundle)
            assertFalse(admit(Bundle(input).apply { putLong("generation", -1L) }))
            assertFalse(admit(Bundle(input).apply { putLong("generation", ui.generation + 1) }))
            assertFalse(admit(Bundle(input).apply { putInt("generation", ui.generation.toInt()) }))
            assertFalse(admit(Bundle(input).apply { putString("screen", "short") }))
            assertFalse(admit(Bundle(input).apply { putString("handle", id()) }))
            assertFalse(admit(Bundle(input).apply {
                putBundle("command", Bundle(command).apply { putLong("minutes", 3L) })
            }))
            val operation = ui.submit(ui.prepare)
            val review = ui.read(operation)
            val foreign = id()
            // Decoding the mailbox alone does not grant authority to issue.
            assertFalse(ui.start(AdminInviteCommand("issue", handle = review.handle)))
            assertFalse(controller.invitationIpc("admin-invitation-receive", operation, ui.input().apply {
                putLong("generation", ui.generation + 1)
                putString("handle", review.handle)
            }))
            assertFalse(ui.receive(id(), review.handle))
            assertFalse(ui.receive(operation, id()))
            assertFalse(ui.receive(operation, review.handle, foreign))
            assertFalse(ui.discard(foreign))
            assertTrue(controller.readCancel(operation, ui.generation))
            assertFalse(ui.receive(operation, review.handle))
            assertFalse(ui.start(AdminInviteCommand("issue", handle = review.handle)))

            val active = ui.complete(ui.prepare)
            val issue = AdminInviteCommand("issue", handle = active.handle)
            assertFalse(ui.discard(foreign))
            assertFalse(ui.start(issue, onScreen = foreign))
            assertFalse(controller.invitationIpc("admin-invitation-discard", id(), ui.input()))
            assertTrue(ui.discard())
            assertFalse(ui.start(issue))
            val expiring = ui.complete(ui.prepare)
            f.elapsed = expiring.untilElapsedMs
            assertFalse(ui.start(AdminInviteCommand("issue", handle = expiring.handle)))
            assertEquals(0, f.controlCalls())
        }
    }

    @Test fun invitationDiscardCancelAndLeaseDropLateResultsWithoutReleasingBusyOwner() {
        Fixture().use { f ->
            f.login()
            val ui = InviteScreen(f)
            val original = f.record()
            for (mode in listOf("discard", "cancel", "lease")) {
                val gate = f.gate()
                val before = f.controlCalls()
                f.onExchange = { call ->
                    ui.verify(call, "get", buildJsonObject { put("id", ui.invitation); put("version", 1) })
                    gate.hold()
                    f.reply(Canonical.encode(buildJsonObject {
                        put("id", ui.invitation); put("owner", ui.owner); put("expires", f.wall / 1000 + 180L)
                        put("state", "pending_approval"); put("version", 2); put("thumbprint", ui.thumb); put("device", "")
                    }))
                }
                val operation = ui.submit(ui.get)
                gate.reached()
                try {
                    assertFalse(ui.discard(id()))
                    assertEquals("pending", f.controller.readResult(operation, ui.generation).state)
                    when (mode) {
                        "discard" -> assertTrue(ui.discard())
                        "cancel" -> assertTrue(f.controller.readCancel(operation, ui.generation))
                        "lease" -> f.elapsed += 60_001L
                    }
                    assertEquals("gone", f.controller.readResult(operation, ui.generation).state)
                    assertTrue(f.snapshot().getBoolean("busy"))
                    assertFalse(ui.start(ui.get))
                } finally { gate.release.countDown() }
                f.phase("AUTHENTICATED")
                assertEquals("gone", f.controller.readResult(operation, ui.generation).state)
                assertEquals(before + 1, f.controlCalls())
            }
            f.onExchange = null
            assertEquals(original, f.record())
            val review = ui.complete(ui.prepare)
            assertTrue(review.handle.isNotEmpty())
            assertTrue(ui.discard())
        }
    }

    @Test fun invitationDenialConsumesReviewAndFreshLoginCannotInheritOldAuthority() {
        Fixture().use { f ->
            f.login()
            val ui = InviteScreen(f)
            val original = f.record()
            val denied = AdminInviteCommand("issue", handle = ui.complete(ui.prepare).handle)
            f.onExchange = { f.reply("""{"code":"catalog_denied"}""", 403) }
            ui.failure(denied, "ACCESS_DENIED")
            assertFalse(ui.start(denied))
            assertEquals(original, f.record())
            assertEquals(1, f.controlCalls())
            val stale = AdminInviteCommand("issue", handle = ui.complete(ui.prepare).handle)
            f.onExchange = { f.reply("""{"code":"catalog_reauthentication_required"}""", 403) }
            val operation = ui.submit(stale)
            f.phase("REAUTHENTICATE")
            f.signedOutKeyAbsent(original.alias)
            assertEquals("gone", f.controller.readResult(operation, ui.generation).state)
            assertFalse(ui.start(stale))
            f.onExchange = null
            f.login()
            assertFalse(f.controller.invitationIpc("admin-invitation-start", id(), ui.input().apply {
                putLong("generation", f.gen())
                putBundle("command", AdminInvitationIpc.request(stale))
            }))
            assertEquals(2, f.controlCalls())
            assertEquals(0, f.refreshCalls())
            f.assertVpnPreserved()
        }
    }


    private fun reviewedRegistration(f: Fixture, active: Boolean = true, cancel: Boolean = false):
        Pair<AdminAccessView, String> {
        val generation = f.gen()
        val operation = id()
        val before = f.controlCalls()
        var requestId = ""
        val registration = if (active) "active" else "revoked"
        f.onExchange = { call ->
            val request = Identity.objectJSON(checkNotNull(call.body).decodeToString())
            assertEquals(JsonPrimitive("configuration.revocation.get"), request["action"])
            assertEquals(buildJsonObject { put("id", f.device) }, request["payload"])
            requestId = request.getValue("requestId").jsonPrimitive.content
            f.reply("""{"device":"${f.device}","controlAccess":"$registration","netbirdPeer":"pending","proxyRevocation":"unsupported","observedAtMs":${f.wall}}""".padEnd(1024))
        }
        val input = Bundle().apply { putLong("generation", generation); putString("device", f.device) }
        val controller = f.controller
        assertFalse(controller.revocationIpc("admin-revocation-review", operation, Bundle(input).apply {
            putString("confirmDevice", f.device)
        }))
        assertTrue(controller.revocationIpc("admin-revocation-review", operation, input))
        f.phase("AUTHENTICATED")
        f.onExchange = null
        assertEquals(before + 1, f.controlCalls())
        val result = controller.readResult(operation, generation)
        assertEquals("done", result.state)
        val raw = result.bodyBytes()
        assertTrue(requestId.isNotEmpty())
        assertFalse(Policy.utf8(raw).contains(requestId))
        val view = AdminRevocationIpc.view(raw, f.device, f.elapsed)
        assertEquals(registration, view.controlAccess)
        assertEquals(f.wall, view.observedAtMs)
        assertTrue(runCatching { AdminRevocationIpc.view(raw, "different", f.elapsed) }.isFailure)
        assertTrue(runCatching { AdminRevocationIpc.view(raw.copyOf(AdminRevocationIpc.REVIEW_BYTES + 1), f.device, f.elapsed) }.isFailure)
        val claim = Bundle().apply { putLong("generation", generation); putString("reviewHandle", view.reviewHandle) }
        if (active) {
            assertEquals(43, view.reviewHandle.length)
            assertNotEquals(requestId, view.reviewHandle)
            assertFalse(view.toString().contains(view.reviewHandle))
            assertTrue(view.reviewUntilElapsedMs - f.elapsed in 1L..179_000L)
            assertEquals(view.readOnly(), AdminRevocationIpc.view(raw, f.device, view.reviewUntilElapsedMs))
            assertFalse(controller.revocationIpc("admin-revocation-receive", id(), claim))
            if (cancel) assertTrue(controller.readCancel(operation, generation))
            assertEquals(!cancel, controller.revocationIpc("admin-revocation-receive", operation, claim))
        } else {
            assertEquals("", view.reviewHandle)
            assertEquals(0L, view.reviewUntilElapsedMs)
            assertTrue(controller.readCancel(operation, generation))
        }
        assertFalse(controller.revocationIpc("admin-revocation-receive", operation, claim))
        assertEquals("gone", controller.readResult(operation, generation).state)
        raw.fill(0)
        return view to requestId
    }

    private fun blockInput(f: Fixture, review: AdminAccessView) = Bundle().apply {
        putLong("generation", f.gen())
        putString("device", f.device)
        putString("confirmDevice", f.device)
        putString("reviewHandle", review.reviewHandle)
    }

    private fun revocationApplyChecks(f: Fixture) {
        val generation = f.gen()
        val controller = f.controller
        val apply = "admin-revocation-apply"
        val inactive = reviewedRegistration(f, active = false).first
        assertFalse(controller.revocationIpc(apply, id(), blockInput(f, inactive)))
        val canceled = reviewedRegistration(f, cancel = true).first
        assertFalse(controller.revocationIpc(apply, id(), blockInput(f, canceled)))
        val old = reviewedRegistration(f).first
        val latest = reviewedRegistration(f).first
        assertNotEquals(old.reviewHandle, latest.reviewHandle)
        val before = f.callCount()
        val valid = blockInput(f, latest)
        for (invalid in listOf(
            blockInput(f, old),
            Bundle(valid).apply { putLong("generation", generation + 1) },
            Bundle(valid).apply { putInt("generation", generation.toInt()) },
            Bundle(valid).apply { remove("confirmDevice") },
            Bundle(valid).apply { putString("confirmDevice", f.device + " ") },
            Bundle(valid).apply { putString("device", "other"); putString("confirmDevice", "other") },
            Bundle(valid).apply { putString("reviewHandle", "A".repeat(42) + "B") },
            Bundle(valid).apply { putString("reviewRequestId", Identity.random()) },
        )) assertFalse(controller.revocationIpc(apply, id(), invalid))
        val discard = Bundle().apply { putLong("generation", generation); putString("reviewHandle", old.reviewHandle) }
        assertFalse(controller.revocationIpc("admin-revocation-discard", null, discard))
        discard.putString("reviewHandle", latest.reviewHandle)
        assertTrue(controller.revocationIpc("admin-revocation-discard", null, discard))
        assertFalse(controller.revocationIpc(apply, id(), valid))
        assertEquals(before, f.callCount())

        // An inventory check between reading and confirming must keep this review.
        for (expected in listOf("done", "ACCESS_DENIED", "TRANSPORT", "UNAVAILABLE", "INVALID_REPLY", "cancel")) {
            val (view, reviewId) = reviewedRegistration(f)
            if (expected == "done") assertEquals("done", f.read().state)
            val gate = if (expected == "cancel") f.gate() else null
            val calls = f.controlCalls()
            val command = blockInput(f, view)
            val operation = id()
            f.onExchange = { call ->
                val request = Identity.objectJSON(checkNotNull(call.body).decodeToString())
                assertEquals(setOf("action", "requestId", "payload", "version"), request.keys)
                assertEquals(JsonPrimitive(1), request["version"])
                assertEquals(JsonPrimitive("configuration.revocation.apply"), request["action"])
                assertEquals(buildJsonObject {
                    put("id", f.device); put("confirmDevice", f.device); put("reviewRequestId", reviewId)
                }, request["payload"])
                val requestId = request.getValue("requestId").jsonPrimitive.content
                assertNotEquals(requestId, reviewId)
                assertNotEquals(requestId, view.reviewHandle)
                gate?.hold()
                when (expected) {
                    "ACCESS_DENIED" -> f.reply("""{"code":"catalog_denied"}""", 403)
                    "TRANSPORT" -> throw DeliveryException(DeliveryFailure.TRANSPORT)
                    "UNAVAILABLE" -> throw DeliveryException(DeliveryFailure.CANCELLED)
                    else -> {
                        val target = if (expected == "INVALID_REPLY") "other" else f.device
                        f.reply("""{"device":"$target","requestId":"$requestId","controlAccess":"revoked","recordedAtMs":${f.wall},"proxyRevocation":"unsupported"}""")
                    }
                }
            }
            assertTrue(controller.revocationIpc(apply, operation, command))
            if (gate != null) {
                gate.reached()
                assertTrue(controller.readCancel(operation, generation))
                assertFalse(controller.revocationIpc(apply, id(), command))
                gate.release.countDown()
            }
            f.phase("AUTHENTICATED")
            f.onExchange = null
            val reply = controller.readResult(operation, generation)
            val raw = reply.bodyBytes()
            when (expected) {
                "done" -> {
                    assertEquals("done", reply.state)
                    assertEquals(f.wall, AdminRevocationIpc.recorded(raw, f.device))
                    assertTrue(runCatching { AdminRevocationIpc.recorded(raw, "other") }.isFailure)
                    assertTrue(runCatching { AdminRevocationIpc.recorded(
                        """{"device":"${f.device}","recordedAtMs":0}""".toByteArray(), f.device) }.isFailure)
                    assertEquals(setOf("device", "recordedAtMs"), Identity.objectJSON(Policy.utf8(raw)).keys)
                    raw.fill(0)
                }
                "cancel" -> assertEquals("gone", reply.state)
                else -> {
                    assertEquals("failed", reply.state)
                    assertEquals(expected, reply.reason)
                    assertTrue(raw.isEmpty())
                }
            }
            assertFalse(controller.revocationIpc(apply, id(), command))
            assertEquals(calls + 1, f.controlCalls())
            assertEquals(0, f.refreshCalls())
        }
        // A failed new status read invalidates the previously displayed review too.
        val superseded = reviewedRegistration(f).first
        f.onExchange = { f.reply("""{"code":"catalog_denied"}""", 403) }
        assertEquals("failed", f.read("revocation").state)
        f.onExchange = null
        assertFalse(controller.revocationIpc(apply, id(), blockInput(f, superseded)))
        val expired = reviewedRegistration(f).first
        f.elapsed = expired.reviewUntilElapsedMs
        val count = f.callCount()
        assertFalse(controller.revocationIpc(apply, id(), blockInput(f, expired)))
        assertEquals(count, f.callCount())
        f.assertVpnPreserved()
    }

    private fun revocationReadChecks(f: Fixture) {
        val generation = f.gen()
        val before = f.controlCalls()
        fun input(device: String = f.device) = Bundle().apply {
            putLong("generation", generation)
            putString("action", "revocation")
            putString("target", device)
        }
        val digest = Identity.hash("synthetic selection".toByteArray())
        for (invalid in listOf(
            input().apply { putLong("generation", generation + 1) },
            input().apply { remove("target") },
            input().apply { putLong("target", 1L) },
            input(""), input("device-a "), input("d".repeat(65)),
            input().apply { putString("prefix", "") },
            input().apply { putString("prefix", "device") },
            input().apply { putString("owner", digest) },
            input().apply { putString("windowId", digest) },
            input().apply { putLong("publicationRevision", 1L); putString("publicationHash", "a".repeat(64)) },
            input().apply { putBoolean("revoke", true) },
        )) assertFalse(f.controller.startAdminRead(id(), invalid))
        assertEquals(before, f.controlCalls())

        val requestIds = mutableSetOf<String>()
        fun read(device: String, raw: String, status: Int = 200, cancel: Boolean = false): AdminController.ReadResult {
            val gate = if (cancel) f.gate() else null
            val count = f.controlCalls()
            f.onExchange = { call ->
                assertEquals(f.metadata.apiOrigin + "/v1/control/action", call.url)
                val envelope = Identity.objectJSON(checkNotNull(call.body).decodeToString())
                assertEquals(setOf("version", "action", "requestId", "payload"), envelope.keys)
                assertEquals(JsonPrimitive(1), envelope.getValue("version"))
                assertEquals(JsonPrimitive("configuration.revocation.get"), envelope.getValue("action"))
                assertTrue(requestIds.add(envelope.getValue("requestId").jsonPrimitive.content))
                assertEquals(buildJsonObject { put("id", device) }, envelope.getValue("payload"))
                f.reply(raw, status).also { gate?.hold() }
            }
            val operation = id()
            assertTrue(f.controller.startAdminRead(operation, input(device)))
            if (gate != null) {
                gate.reached()
                assertTrue(f.controller.readCancel(operation, generation))
                gate.release.countDown()
            }
            f.phase("AUTHENTICATED")
            assertEquals(count + 1, f.controlCalls())
            val result = f.controller.readResult(operation, generation)
            if (!cancel) assertTrue(f.controller.readCancel(operation, generation))
            assertEquals("gone", f.controller.readResult(operation, generation).state)
            return result
        }
        fun response(device: String, access: String, peer: String) =
            """{"device":"$device","controlAccess":"$access","netbirdPeer":"$peer","proxyRevocation":"unsupported","observedAtMs":${f.wall}}"""
        // A revoked registration need not be present in device inventory.
        for ((device, access, peer) in listOf(Triple("A", "active", "managed"),
            Triple("D-_" + "x".repeat(61), "revoked", "pending"))) {
            val raw = (response(device, access, peer) + "\n").padEnd(1024)
            val reply = read(device, raw)
            assertEquals("done", reply.state)
            val bytes = reply.bodyBytes()
            try {
                assertArrayEquals(raw.toByteArray(), bytes)
                val view = io.syn443.android.admin.accessView(bytes, device)
                assertEquals(device, view.device)
                assertEquals(access, view.controlAccess)
                assertEquals(peer, view.netbirdPeer)
                assertEquals(f.wall, view.observedAtMs)
            } finally { bytes.fill(0) }
        }
        val denied = read(f.device, """{"code":"catalog_denied"}""", 403)
        assertEquals("failed", denied.state)
        assertEquals("ACCESS_DENIED", denied.reason)
        assertTrue(denied.bodyBytes().isEmpty())
        val stale = read(f.device, response("another-device", "active", "managed"))
        assertEquals("failed", stale.state)
        assertEquals("INVALID_REPLY", stale.reason)
        assertTrue(stale.bodyBytes().isEmpty())
        val canceled = read(f.device, response(f.device, "revoked", "confirmed"), cancel = true)
        assertEquals("gone", canceled.state)
        assertTrue(canceled.bodyBytes().isEmpty())
        assertFalse(f.snapshot().toString().contains(f.device))
        f.onExchange = null
        f.assertVpnPreserved()
    }
    @Test fun readDenialAndTransportFailurePreserveValidSessionButUnauthorizedReadRetiresIt() {
        Fixture().use {f ->
            f.login();val owned=f.record()
            revocationReadChecks(f)
            revocationApplyChecks(f)
            assertEquals(owned, f.record())
            for(code in listOf(403,503,-1)) {
                f.onExchange={call ->if(call.url==f.metadata.apiOrigin+"/v1/control/action") {
                    if(code<0)throw DeliveryException(DeliveryFailure.TRANSPORT) else f.reply(status=code)
                } else f.normal(call)}
                val result=f.read();assertEquals("failed",result.state)
                assertEquals(if(code==403)"ACCESS_DENIED" else "TRANSPORT",result.reason)
                f.phase("AUTHENTICATED");assertEquals(owned,f.record());assertEquals(0,f.refreshCalls())
            }
            f.onExchange=null;assertEquals("done",f.read().state)
            f.onExchange={call ->if(call.url==f.metadata.apiOrigin+"/v1/control/action")f.reply(status=401) else f.normal(call)}
            f.read();f.phase("REAUTHENTICATE");f.signedOutKeyAbsent(owned.alias)
        }
    }
    @Test fun catalogFreshAuthenticationChallengeRetiresAdminOwnerWithoutRetryOrDeviceVpnChanges() {
        Fixture().use {f ->
            f.login();val owned=f.record();val trust=f.trustFingerprint()
            f.onExchange={call->if(call.url==f.metadata.apiOrigin+"/v1/control/action")
                f.reply("""{"code":"catalog_reauthentication_required"}""",403) else f.normal(call)}
            f.read();f.phase("REAUTHENTICATE");f.signedOutKeyAbsent(owned.alias)
            assertEquals(1,f.controlCalls());assertEquals(1,f.tokenCalls());assertEquals(0,f.refreshCalls())
            assertEquals(trust,f.trustFingerprint());f.assertVpnPreserved()
            val count=f.callCount();assertFalse(f.controller.readStart(id(),f.gen(),"devices",""));assertEquals(count,f.callCount())
            f.onExchange=null;f.login()
            assertNotEquals(owned.alias,f.record().alias);assertEquals(2,f.tokenCalls());assertEquals(1,f.controlCalls())
            assertEquals(trust,f.trustFingerprint());f.assertVpnPreserved()
            val registration = reviewedRegistration(f).first
            val pending = blockInput(f, registration)
            val operation = id()
            val generation = f.gen()
            f.onExchange = { f.reply("""{"code":"catalog_reauthentication_required"}""", 403) }
            assertTrue(f.controller.revocationIpc("admin-revocation-apply", operation, pending))
            f.phase("REAUTHENTICATE")
            assertEquals("gone", f.controller.readResult(operation, generation).state)
            assertFalse(f.controller.revocationIpc("admin-revocation-apply", id(), pending))
            assertEquals(3, f.controlCalls())
            assertEquals(0, f.refreshCalls())
            f.assertVpnPreserved()
        }
    }
    @Test fun browserHandoffsExpireConsumeOnceAndCancelOnlyTheirBlockedFreshAuthorization() {
        Fixture().use {f ->
            f.openBrowser();val before=f.record();val expiring=id();assertTrue(f.controller.prepareBrowser(expiring,f.gen()));f.idle()
            f.elapsed+=5000;assertEquals("gone",f.controller.browserResult(expiring,f.gen()).state)
            val gate=f.gate();f.onSource={gate.hold()}
            val cancelled=id();assertTrue(f.controller.prepareBrowser(cancelled,f.gen()));gate.reached()
            assertFalse(f.controller.browserCancel(id(),f.gen()));assertFalse(f.controller.browserCancel(cancelled,f.gen()+1))
            assertTrue(f.controller.browserCancel(cancelled,f.gen()));assertEquals("gone",f.controller.browserResult(cancelled,f.gen()).state)
            assertTrue(f.snapshot().getBoolean("busy"));assertFalse(f.controller.prepareBrowser(id(),f.gen()))
            f.onSource=null;gate.release.countDown();f.phase("BROWSER");assertEquals(before,f.record())
            f.handoff();assertTrue(f.controller.callback(f.callback()));f.phase("AUTHENTICATED")
        }
        Fixture().use {f ->
            f.openBrowser();val gate=f.gate();f.onSource={gate.hold()}
            val op=id();assertTrue(f.controller.prepareBrowser(op,f.gen()));gate.reached();f.enabled=false
            f.onSource=null;gate.release.countDown();f.phase("REAUTHENTICATE")
            assertNull(f.controller.browserResult(op,f.gen()).url);assertEquals(0,f.tokenCalls())
        }
    }
    @Test fun bootClockRollbackAndNewDeviceContextCannotBorrowAnAuthenticatedOwner() {
        for(change in 0..2)Fixture().use {f ->
            f.login();val alias=f.record().alias;val calls=f.controlCalls()
            when(change) {0->f.boot++;1->f.elapsed=999;else->f.deviceBinding=Identity.hash("reauthentication-revision-changed".toByteArray())}
            f.read();f.phase("REAUTHENTICATE");assertEquals(calls,f.controlCalls());f.signedOutKeyAbsent(alias)
        }
    }
    @Test fun cancelledPublicationOfAnAlreadyReturnedRefreshRetiresItsConsumedFamilyImmediately() {
        Fixture().use {f ->
            f.login();val owned=f.record();f.elapsed=275_000
            val gate=f.gate();val sourceReads=AtomicInteger();var delivered=false
            f.onExchange={call ->f.normal(call).also {if(call.url==f.oidc+"/token")delivered=true}}
            f.onSource={if(delivered && sourceReads.incrementAndGet()==4) {
                // Controller post-HTTP admission, then core post-HTTP and post-JWT
                // checks run first. The fourth read is after refresh returned,
                // before the controller publishes its rotation.
                assertTrue(Thread.currentThread().stackTrace.none {it.className.startsWith("io.syn443.identity.AdminProtocol")})
                gate.hold()
            }}
            val gen=f.gen();val op=id();assertTrue(f.controller.readStart(op,gen,"devices",""));gate.reached()
            assertTrue(f.controller.readCancel(op,gen));assertTrue(f.snapshot().getBoolean("busy"))
            f.onSource=null;gate.release.countDown();f.phase("REAUTHENTICATE")
            assertEquals(1,f.refreshCalls());assertEquals(0,f.controlCalls());f.signedOutKeyAbsent(owned.alias)
            assertEquals(AdminKeyPhase.SIGNED_OUT,f.record().phase)
            assertFalse(f.controller.readStart(id(),f.gen(),"devices",""))
        }
    }
    @Test fun selectedServiceExpiryBoundsPreparedBrowserAndCompletedRead() {
        for (read in listOf(false, true)) Fixture().use { f ->
            val selected = AdminServiceEntry(21L, id())
            f.selectedService = selected
            f.enabled = false
            // Start four seconds before the signed profile expires. The one-second Date
            // precision and one millisecond of drift leave a 2,999 ms exclusive window.
            f.elapsed += 86_396_000L
            val end = f.elapsed + 2_999L
            assertTrue(f.controller.start(f.gen(), selected))
            f.phase("BROWSER")
            val generation = f.record().generation
            assertEquals(end, f.handoff().expiresAtElapsedMs)
            val operation = id()
            if (read) {
                assertTrue(f.controller.callback(f.callback()))
                f.phase("AUTHENTICATED")
                assertTrue(f.controller.readStart(operation, generation, "devices", ""))
                f.phase("AUTHENTICATED")
            } else {
                assertTrue(f.controller.prepareBrowser(operation, generation))
                f.phase("BROWSER")
            }
            val requests = f.callCount()
            val sourceReads = f.serviceReads.get()
            if (read) {
                f.elapsed = end - 1
                val ready = f.controller.readResult(operation, generation)
                assertEquals("done", ready.state)
                assertTrue(ready.bodyBytes().isNotEmpty())
            }
            for (at in listOf(end, end - 1)) {
                // Expiry consumes the handoff even if a later clock sample regresses.
                f.elapsed = at
                if (read) {
                    val result = f.controller.readResult(operation, generation)
                    assertEquals("gone", result.state)
                    assertTrue(result.bodyBytes().isEmpty())
                } else {
                    val result = f.controller.browserResult(operation, generation)
                    assertEquals("gone", result.state)
                    assertNull(result.url)
                }
            }
            assertEquals(if (read) 1 else 0, f.controlCalls())
            assertEquals(requests, f.callCount())
            assertEquals(sourceReads, f.serviceReads.get())
        }
    }

    @Test fun selectedServiceOwnsLoginRefreshAndLogoutUntilExplicitDeviceLogin() {
        Fixture().use { f ->
            val selected = AdminServiceEntry(21L, id())
            val deviceReads = AtomicInteger()
            f.onSource = { deviceReads.incrementAndGet() }
            f.enabled = false
            f.selectedService = selected
            assertFalse(f.controller.start(f.gen() + 1, selected))
            assertEquals(0, f.serviceReads.get())
            assertTrue(f.controller.start(f.gen(), selected))
            f.phase("BROWSER")
            val reserved = f.record()
            val beforeBrowser = f.serviceReads.get()
            assertTrue(beforeBrowser > 0)
            assertFalse(f.controller.start(f.gen()))
            f.handoff()
            val beforeCallback = f.serviceReads.get()
            assertTrue(beforeCallback > beforeBrowser)
            val route=checkNotNull(f.controller.offerCallback(f.callback()))
            assertSame(selected,route.service)
            assertFalse(route.toString().contains(selected.selection))
            f.phase("AUTHENTICATED")
            assertNull(f.controller.offerCallback(f.callback()))
            val beforeRead = f.serviceReads.get()
            assertTrue(beforeRead > beforeCallback)
            assertEquals("done", f.read().state)
            assertTrue(f.serviceReads.get() > beforeRead)
            f.elapsed = 275_000L
            val beforeRefresh = f.serviceReads.get()
            assertEquals("done", f.read().state)
            assertTrue(f.serviceReads.get() > beforeRefresh)
            assertEquals(1, f.refreshCalls())
            assertEquals(2, f.controlCalls())
            assertTrue(f.record().alias == reserved.alias)
            assertFalse(f.snapshot().toString().contains(selected.selection))
            assertTrue(f.controller.logout(reserved.generation))
            f.phase("SIGNED_OUT")
            f.signedOutKeyAbsent(reserved.alias)
            assertFalse(f.controller.readStart(id(), reserved.generation, "devices", ""))
            assertEquals(0, deviceReads.get())
            assertEquals(0, f.metadataCalls.get())

            val serviceReads = f.serviceReads.get()
            f.selectedService = null
            f.enabled = true
            f.login()
            assertTrue(f.gen() > reserved.generation)
            assertTrue(f.record().alias != reserved.alias)
            assertEquals("done", f.read().state)
            assertTrue(deviceReads.get() > 0)
            assertEquals(serviceReads, f.serviceReads.get())
            f.assertVpnPreserved()
        }
    }

    @Test fun missingOrChangedServiceCannotBorrowDeviceDiscoveryOrPublishLateResults() {
        Fixture().use { f ->
            val deviceReads = AtomicInteger()
            f.onSource = { deviceReads.incrementAndGet() }
            f.onMetadata = { f.verifiedContext() }
            val first = AdminServiceEntry(21L, id())
            for (deviceAvailable in listOf(false, true)) {
                f.enabled = deviceAvailable
                assertTrue(f.controller.start(f.gen(), first))
                f.phase("REAUTHENTICATE")
                f.assertNoAdminReservation()
                assertEquals(0, f.callCount())
                assertEquals(0, deviceReads.get())
                assertEquals(0, f.metadataCalls.get())
            }

            // Even the same verified metadata on the ordinary path cannot replace a retired selection.
            f.selectedService = first
            assertTrue(f.controller.start(f.gen(), first))
            f.phase("BROWSER")
            val pending = f.record()
            val second = AdminServiceEntry(first.generation + 1, first.selection)
            f.selectedService = second
            val handoff = id()
            assertTrue(f.controller.prepareBrowser(handoff, pending.generation))
            f.phase("REAUTHENTICATE")
            assertEquals("gone", f.controller.browserResult(handoff, pending.generation).state)
            f.signedOutKeyAbsent(pending.alias)

            assertTrue(f.controller.start(f.gen(), second))
            f.phase("BROWSER")
            val browser = f.record()
            f.handoff()
            val third = AdminServiceEntry(second.generation, id())
            f.selectedService = third
            assertTrue(f.controller.callback(f.callback()))
            f.phase("REAUTHENTICATE")
            assertEquals(0, f.tokenCalls())
            f.signedOutKeyAbsent(browser.alias)

            assertTrue(f.controller.start(f.gen(), third))
            f.phase("BROWSER")
            f.handoff()
            assertTrue(f.controller.callback(f.callback()))
            f.phase("AUTHENTICATED")
            val signedIn = f.record()
            val gate = f.gate()
            f.onExchange = { call -> f.normal(call).also { gate.hold() } }
            val operation = id()
            assertTrue(f.controller.readStart(operation, signedIn.generation, "devices", ""))
            gate.reached()
            assertEquals(1, f.controlCalls())
            f.deviceBinding = Identity.hash("changed-synthetic-service-binding".toByteArray())
            assertFalse(f.controller.start(f.gen()))
            gate.release.countDown()
            f.phase("REAUTHENTICATE")
            val result = f.controller.readResult(operation, signedIn.generation)
            assertEquals("gone", result.state)
            assertTrue(result.bodyBytes().isEmpty())
            f.signedOutKeyAbsent(signedIn.alias)
            assertEquals(AdminKeyPhase.SIGNED_OUT, f.record().phase)
            assertEquals(0, deviceReads.get())
            assertEquals(0, f.metadataCalls.get())
            assertEquals(1, f.controlCalls())
        }
    }

    @Test fun missingMetadataWaitsForFreshVerifiedSourceBeforeReservingAnAdminKey() {
        Fixture().use {f ->
            f.enabled=false;val trust=f.trustFingerprint();val gate=f.gate()
            f.onMetadata={
                val captured=f.verifiedContext()
                gate.hold();f.enabled=true;captured
            }
            assertTrue(f.controller.start(f.gen()));gate.reached()
            assertTrue(f.snapshot().getBoolean("busy"));f.assertNoAdminReservation()
            assertEquals(0,f.callCount());assertEquals(0,f.tokenCalls());assertEquals(1,f.metadataCalls.get())
            assertFalse(f.controller.start(f.gen()));f.assertVpnPreserved()
            gate.release.countDown();f.phase("BROWSER")
            val owner=f.record();assertEquals(1L,owner.generation);assertEquals(AdminKeyPhase.BROWSER,owner.phase)
            assertTrue(f.onWorker {keyStore().containsAlias(owner.alias)})
            assertEquals(2,f.callCount());assertEquals(1,f.metadataCalls.get());assertEquals(trust,f.trustFingerprint())
            f.handoff();assertTrue(f.controller.callback(f.callback()));f.phase("AUTHENTICATED")
            assertEquals(1,f.tokenCalls());assertEquals(trust,f.trustFingerprint())
        }
        Fixture().use {f ->
            f.enabled=false
            // A genuine descriptor/ticket returned by the loader is still not a
            // published current source. Raw fetched bytes would establish even less.
            f.onMetadata={f.verifiedContext()}
            assertTrue(f.controller.start(f.gen()));f.phase("REAUTHENTICATE")
            f.assertNoAdminReservation();assertEquals(1,f.metadataCalls.get());assertEquals(0,f.callCount())
            assertFalse(f.controller.readStart(id(),f.gen(),"devices",""))
        }
    }
    @Test fun failedInvalidOrAbsentMetadataCannotCreateKeysSessionsOrAutomaticRetries() {
        for(kind in 0..2)Fixture().use {f ->
            f.enabled=false;val trust=f.trustFingerprint()
            f.onMetadata=when(kind) {
                0->null
                1->({throw AdminException(AdminFailure.INVALID_REPLY)})
                else->({throw DeliveryException(DeliveryFailure.TLS)})
            }
            assertTrue(f.controller.start(f.gen()));f.phase("REAUTHENTICATE")
            assertEquals(1,f.metadataCalls.get());assertEquals(0,f.callCount());assertEquals(0,f.tokenCalls())
            f.assertNoAdminReservation();assertEquals(trust,f.trustFingerprint());f.assertVpnPreserved()
            repeat(4) {assertFalse(f.snapshot().getBoolean("busy"));assertEquals("REAUTHENTICATE",f.snapshot().getString("phase"))}
            assertFalse(f.controller.prepareBrowser(id(),f.gen()));assertFalse(f.controller.callback(AdminBootstrap.CALLBACK+"?code=untrusted"))
            assertFalse(f.controller.readStart(id(),f.gen(),"devices",""))
            assertEquals(1,f.metadataCalls.get());assertEquals(0,f.callCount());assertEquals(trust,f.trustFingerprint())
        }
    }
    private fun publicationHistory(f:Fixture,include:Boolean=true):String {
        val author=Identity.hash("synthetic publication author".toByteArray())
        return """{"device":"${f.device}","owner":"synthetic-owner","state":"assigned","revision":2,"hash":"${"a".repeat(64)}","policyRevision":4,"mode":"wifi","approvalUntilMs":${f.wall+600_000},"layers":[{"id":"synthetic-template","kind":"template","priority":0,"revision":1,"changes":[],"permissions":[]},{"id":"${f.device}","kind":"device","priority":0,"revision":1,"changes":[],"permissions":[]}],"effective":{"document":{},"fields":{},"restrictions":[]},"currentRevision":3,"historical":true${if(include)",\"publication\":{\"authorRef\":\"$author\",\"publishedAtMs\":${f.wall-1000}}" else ""}}"""
    }
    private fun restoreEditorIpc(f: Fixture) {
        // Fixture restricts this to the disposable debug AVD. The real controller
        // has no test account. Even a live AdminKeyJournal cannot own this generation.
        val resolver = f.context.contentResolver
        val bridge = ResolverAdminUiBridge(resolver)
        val generation = Long.MAX_VALUE
        assertNotEquals(AdminUiPhase.AUTHENTICATED, runBlocking { bridge.status() }.phase)
        val owner = Identity.hash("synthetic-owner".toByteArray())
        val binding = AdminRestoreBinding.of(owner, AdminPublicationRef(f.device, 2L, "a".repeat(64)))
        val request = Command(Kind.OPEN_RESTORE, f.device, binding)
        val input = bridge.editorInput(generation, request)
        assertEquals(setOf("generation", "kind", "device", "binding", "localRevision", "pages", "reviewBinding",
            "reviewDeadline", "comparisonBinding", "operationBinding"), input.keySet())
        assertEquals("OPEN_RESTORE", input.getString("kind"))
        val (received, decoded) = decodeAdminEditorRequest(input)
        assertEquals(generation, received)
        assertEquals(Kind.OPEN_RESTORE, decoded.kind)
        assertEquals(f.device, decoded.device)
        assertEquals(binding, decoded.binding)
        assertEquals(0L, decoded.localRevision)
        assertTrue(decoded.pages.isEmpty() && decoded.reviewBinding.isEmpty() && decoded.reviewDeadline == 0L)
        assertTrue(decoded.comparisonBinding.isEmpty() && decoded.operationBinding.isEmpty())
        assertNull(decoded.initialDraft)

        // The real provider distinguishes a parsed command denied by the session
        // fence from an invalid envelope. Neither response opens a mailbox.
        fun send(value: Bundle): Bundle {
            check(value.getLong("generation", -1L) == generation)
            return checkNotNull(resolver.call("content://io.syn443.control".toUri(), "admin-editor-start", id(), value))
        }
        val denied = send(input)
        assertEquals(setOf("ok", "admitted"), denied.keySet())
        assertTrue(denied.getBoolean("ok"))
        assertFalse(denied.getBoolean("admitted", true))
        val failure = assertThrows(AdminUiFailure::class.java) {
            runBlocking { bridge.editor(generation, request) }
        }
        assertEquals("REAUTHENTICATE", failure.code)

        fun rejected(edit: Bundle.() -> Unit) {
            val invalid = Bundle(input).apply(edit)
            assertThrows(IllegalArgumentException::class.java) { decodeAdminEditorRequest(invalid) }
            val reply = send(invalid)
            assertEquals(setOf("ok", "error"), reply.keySet())
            assertFalse(reply.getBoolean("ok", true))
            assertEquals("command_rejected", reply.getString("error"))
        }
        rejected { putString("kind", "OPEN_INITIAL") }
        rejected { putString("draftId", "foreign-draft") }
        rejected { remove("comparisonBinding") }
        rejected { putString("binding", binding.dropLast(1) + "B") }
        rejected { putInt("localRevision", 0) }
        rejected { putLong("localRevision", 1L) }
        rejected { putStringArrayList("pages", arrayListOf("{}")) }
        rejected { putString("reviewBinding", binding) }
        rejected { putLong("reviewDeadline", 1L) }
        rejected { putString("comparisonBinding", binding) }
        rejected { putString("operationBinding", binding) }
        rejected { putBoolean("operationBinding", false) }

        // Preserve the two other envelope shapes without sending them to the live provider.
        val initial = bridge.editorInput(1L, Command(Kind.OPEN_INITIAL, f.device, binding,
            initialDraft = AdminInitialDraft("draft-a", 3L, 123L)))
        val draft = checkNotNull(decodeAdminEditorRequest(initial).second.initialDraft)
        assertEquals("draft-a", draft.id)
        assertEquals(3L, draft.revision)
        assertEquals(123L, draft.savedAtMs)
        val legacy = bridge.editorInput(0L, Command(Kind.SAVE_LOCAL, f.device, binding, 4L, listOf("first", "second")))
        legacy.remove("operationBinding")
        val saved = decodeAdminEditorRequest(legacy).second
        assertEquals(Kind.SAVE_LOCAL, saved.kind)
        assertEquals(4L, saved.localRevision)
        assertEquals(listOf("first", "second"), saved.pages)
        assertEquals("", saved.operationBinding)
        assertEquals(0, f.controlCalls())
    }
    private fun diagnosticReadChecks(f: Fixture) {
        val generation = f.gen()
        val windowId = Identity.hash("synthetic diagnostic window".toByteArray())
        val other = Identity.hash("replacement diagnostic window".toByteArray())
        fun input(result: Boolean = true) = Bundle().apply {
            putLong("generation", generation)
            putString("action", if (result) "diagnostic-result" else "diagnostic-window")
            putString("target", f.device)
            if (result) putString("windowId", windowId)
        }

        val before = f.controlCalls()
        for (invalid in listOf(
            input().apply { putLong("generation", generation + 1) },
            input().apply { remove("windowId") },
            input().apply { putString("windowId", "") },
            input().apply { putString("windowId", windowId.dropLast(1) + "B") },
            input().apply { putBoolean("windowId", false) },
            input().apply { putString("owner", other) },
            input().apply { putString("prefix", "device") },
            input().apply { putString("target", "") },
            input().apply { putString("action", "runtime") },
            input(false).apply { putString("windowId", "") },
            input(false).apply { putString("windowId", windowId) },
        )) assertFalse(f.controller.startAdminRead(id(), invalid))
        assertFalse(f.controller.readStart(id(), generation, "diagnostic-result", f.device))
        assertFalse(f.controller.readStart(id(), generation, "diagnostic-window", f.device, windowId = windowId))
        assertEquals(before, f.controlCalls())

        val now = f.wall
        fun window(state: String, key: String = windowId, start: Long = now - 60_000, end: Long = now + 60_000) =
            """{"device":"${f.device}","state":"$state","windowId":"$key","requestedAtMs":$start,"expiresAtMs":$end}"""
        fun counters(received: Long) =
            """{"device":"${f.device}","windowId":"$windowId","receivedAtMs":$received,"counters":{"lifecycle":1,"recovery":0,"network":2,"dns":0,"transport":0,"engine":0,"engine_failure":0}}"""
        val requests = mutableSetOf<String>()
        fun read(first: String, result: Reply? = null, last: String? = null, advance: Long = 0L,
                 windowOnly: Boolean = false, cancel: Boolean = false, retire: Boolean = false): AdminController.ReadResult {
            val expected = if (last != null) 3 else if (result != null) 2 else 1
            val step = AtomicInteger()
            val gate = if (cancel) f.gate() else null
            f.onExchange = { call ->
                val index = step.getAndIncrement()
                assertTrue(index < expected)
                assertEquals(f.metadata.apiOrigin + "/v1/control/action", call.url)
                val request = Identity.objectJSON(checkNotNull(call.body).decodeToString())
                assertEquals(setOf("action", "version", "requestId", "payload"), request.keys)
                assertTrue(requests.add(request.getValue("requestId").jsonPrimitive.content))
                assertEquals(1, request.getValue("version").jsonPrimitive.int)
                assertEquals(if (index == 1) "diagnostics.window.result.read" else "diagnostics.window.get",
                    request.getValue("action").jsonPrimitive.content)
                val payload = buildJsonObject {
                    put("id", f.device)
                    if (index == 1) put("windowId", windowId)
                }
                assertEquals(payload, request.getValue("payload"))
                when (index) {
                    0 -> f.reply(first)
                    1 -> checkNotNull(result).also { gate?.hold() }
                    else -> { f.elapsed += advance; f.reply(checkNotNull(last)) }
                }
            }
            val operation = id()
            assertTrue(f.controller.startAdminRead(operation, input(!windowOnly)))
            if (gate != null) {
                gate.reached()
                assertTrue(f.controller.readCancel(operation, generation))
                gate.release.countDown()
            }
            f.phase(if (retire) "REAUTHENTICATE" else "AUTHENTICATED")
            assertEquals(expected, step.get())
            val reply = f.controller.readResult(operation, generation)
            if (!cancel && !retire) assertTrue(f.controller.readCancel(operation, generation))
            assertEquals("gone", f.controller.readResult(operation, generation).state)
            return reply
        }
        fun done(reply: AdminController.ReadResult, outcome: String, latest: String, result: String? = null) {
            assertEquals("done", reply.state)
            val body = reply.bodyBytes()
            assertTrue(body.size in 1..4096)
            val wire = Identity.objectJSON(body.decodeToString())
            val clock = wire.getValue("observedAtMs").jsonPrimitive
            assertFalse(clock.isString)
            assertTrue(clock.long >= f.wall + 1000)
            assertEquals(buildJsonObject {
                put("observedAtMs", clock.long)
                put("window", Identity.objectJSON(latest))
                put("outcome", outcome)
                if (result != null) put("result", Identity.objectJSON(result))
            }, wire)
            val view = io.syn443.android.admin.diagnosticView(
                body, f.device, if (outcome == "window") "" else windowId, 17L, 17L,
            )
            assertEquals(f.device, view.device)
            assertEquals(outcome, view.outcome)
            assertEquals(if (outcome == "available") listOf(1,0,2,0,0,0,0) else emptyList<Int>(), view.counters)
        }
        fun failed(reply: AdminController.ReadResult, reason: String = "CONFLICT") {
            assertEquals("failed", reply.state)
            assertEquals(reason, reply.reason)
            assertTrue(reply.bodyBytes().isEmpty())
        }
        val empty = """{"device":"${f.device}","state":"none"}"""
        val active = window("requested")
        val data = counters(now - 1000)
        fun missing() = f.reply("""{"code":"diagnostic_result_unavailable"}""", 404)
        done(read(empty, windowOnly = true), "window", empty)
        done(read(active, windowOnly = true), "window", active)
        done(read(active, f.reply(data), active), "available", active, data)
        failed(read(window("requested", other)))
        failed(read(window("canceled")))
        failed(read(active, f.reply(status = 403)), "ACCESS_DENIED")
        failed(read(active, f.reply(data), window("requested", other)))
        failed(read(active, f.reply(data), window("requested", end = now + 61_000)))
        failed(read(active, missing(), window("canceled")))
        val canceled = read(active, f.reply(data), cancel = true)
        assertEquals("gone", canceled.state)
        assertTrue(canceled.bodyBytes().isEmpty())

        val expiring = window("requested", end = now + 1000)
        val expired = window("expired", end = now + 1000)
        done(read(expiring, f.reply(data), expired, advance = 1000), "available", expired, data)
        done(read(expired, missing(), expired), "unavailable", expired)
        failed(read(expired, f.reply(data), expiring))

        // The last get takes five seconds. Its Date upper bound adds the RTT
        // and one second of precision, reaching the exact retention boundary.
        val received = f.wall + 11_000L - 86_400_000L
        val old = window("expired", start = received - 1000, end = received + 59_000)
        failed(read(old, f.reply(counters(received)), old, advance = 5000))
        assertFalse(f.snapshot().toString().contains(windowId))

        // A fresh-authentication challenge retires this isolated admin session
        // before any further window read. It must not look like a missing result.
        val owned = f.record()
        val challenge = f.reply("""{"code":"catalog_reauthentication_required"}""", 403)
        val retired = read(active, challenge, retire = true)
        assertEquals("gone", retired.state)
        assertTrue(retired.bodyBytes().isEmpty())
        f.signedOutKeyAbsent(owned.alias)
        assertEquals(0, f.refreshCalls())
    }
    private fun comparisonInput(f: Fixture) = Bundle().apply {
        putLong("generation", f.gen())
        putString("action", "comparison")
        putString("target", f.device)
        putLong("publicationRevision", 2L)
        putString("publicationHash", "a".repeat(64))
    }

    // One inherited setting becomes a device override. Neither document is IPC data.
    private fun comparisonHistory(f: Fixture, head: Boolean): JSONObject {
        val template = JSONObject("""{
            "schemaVersion":1,
            "graph":{"balancers":{},"chains":{},"final":"direct","profiles":{}},
            "network":{"dnsFinal":"system","dnsStrategy":"prefer_ipv4","requiredNetworks":["tcp"],"schemaVersion":1},
            "activation":{"allowDegraded":false,"checks":[
                {"id":"internet","required":true,"target":"https://health.example.invalid/generate_204","type":"https_204"}],
                "timeoutSeconds":60}
        }""")
        val changes = JSONArray()
        for (key in listOf("schemaVersion", "graph", "network", "activation")) {
            changes.put(JSONObject().put("path", "/$key").put("operation", "set").put("value", template.get(key)))
        }
        val path = "/network/dnsStrategy"
        val revision = if (head) 2L else 1L
        val document = JSONObject(template.toString())
        val overrides = JSONArray()
        if (head) {
            document.getJSONObject("network").put("dnsStrategy", "prefer_ipv6")
            overrides.put(JSONObject().put("path", path).put("operation", "set").put("value", "prefer_ipv6"))
        }
        val permission = JSONObject().put("path", path).put("mode", "free")
        val parent = JSONObject().put("id", "template-a").put("kind", "template").put("priority", 0)
            .put("revision", 1).put("changes", changes).put("permissions", JSONArray().put(permission))
        val active = JSONObject().put("id", f.device).put("kind", "device").put("priority", 0)
            .put("revision", revision).put("changes", overrides).put("permissions", JSONArray())
        val origin = JSONObject().put("layerId", "template-a").put("kind", "template").put("revision", 1)
        val own = JSONObject().put("layerId", f.device).put("kind", "device").put("revision", revision)
        val fields = JSONObject()
        for (leaf in listOf("/activation/allowDegraded", "/activation/checks", "/activation/timeoutSeconds",
            "/graph/balancers", "/graph/chains", "/graph/final", "/graph/profiles",
            "/network/dnsFinal", path, "/network/requiredNetworks", "/network/schemaVersion", "/schemaVersion")) {
            fields.put(leaf, if (head && leaf == path) own else origin)
        }
        val restriction = JSONObject().put("permission", permission).put("origin", origin)
        val effective = JSONObject().put("document", document).put("fields", fields)
            .put("restrictions", JSONArray().put(restriction))
        return JSONObject().put("device", f.device).put("owner", Identity.hash("synthetic-owner".toByteArray()))
            .put("state", "assigned").put("revision", revision).put("currentRevision", 2).put("historical", true)
            .put("hash", (if (head) "a" else "b").repeat(64)).put("policyRevision", 0)
            .put("mode", "wifi").put("approvalUntilMs", NOW + 3_600_000)
            .put("layers", JSONArray().put(parent).put(active)).put("effective", effective).apply {
                if (head) put("previous", JSONObject().put("revision", 1).put("hash", "b".repeat(64)))
            }
    }

    @Test fun publicationComparisonReadsOnlyTheBoundHistoryPairAndReturnsClosedFacts() {
        Fixture().use { f ->
            f.login()
            val generation = f.gen()
            val original = f.record()
            val controller = f.controller
            val initial = f.callCount()
            fun reject(change: Bundle.() -> Unit) {
                assertFalse(controller.startAdminRead(id(), comparisonInput(f).apply(change)))
            }
            reject { putLong("publicationRevision", 1L) }
            reject { putLong("publicationRevision", 9_007_199_254_740_992L) }
            reject { putInt("publicationRevision", 2) }
            reject { remove("publicationHash") }
            reject { putString("publicationHash", "A".repeat(64)) }
            reject { putString("prefix", "x") }
            reject { putString("owner", Identity.random()) }
            reject { putBoolean("includePrevious", true) }
            reject { putLong("generation", generation + 1) }
            assertEquals(initial, f.callCount())

            val ids = mutableSetOf<String>()
            fun read(head: JSONObject = comparisonHistory(f, true), prior: JSONObject = comparisonHistory(f, false),
                status: Int = 200, expected: Int = 2): AdminController.ReadResult {
                val before = f.controlCalls()
                f.onExchange = { call ->
                    assertEquals("POST", call.method)
                    assertEquals(f.metadata.apiOrigin + "/v1/control/action", call.url)
                    val envelope = Identity.objectJSON(Policy.utf8(checkNotNull(call.body)))
                    assertEquals(setOf("action", "version", "requestId", "payload"), envelope.keys)
                    assertEquals(JsonPrimitive(1), envelope["version"])
                    assertEquals(JsonPrimitive("configuration.history.get"), envelope["action"])
                    val requestId = envelope.getValue("requestId").jsonPrimitive.content
                    assertTrue(Policy.decode64(requestId).size == 32 && ids.add(requestId))
                    val first = f.controlCalls() - before == 1
                    val payload = buildJsonObject {
                        put("id", f.device)
                        put("revision", if (first) 2 else 1)
                        put("hash", (if (first) "a" else "b").repeat(64))
                        if (first) put("includePrevious", true)
                    }
                    assertEquals(payload, envelope["payload"])
                    if (first) f.reply(head.toString()) else if (status == 200) f.reply(prior.toString())
                    else f.reply(status = status)
                }
                val operation = id()
                assertTrue(controller.startAdminRead(operation, comparisonInput(f)))
                f.phase("AUTHENTICATED")
                assertEquals(before + expected, f.controlCalls())
                val result = controller.readResult(operation, generation)
                assertTrue(controller.readCancel(operation, generation))
                assertEquals("gone", controller.readResult(operation, generation).state)
                return result
            }
            val result = read()
            assertEquals("done", result.state)
            val bytes = result.bodyBytes()
            assertTrue(bytes.size in 1..16_384)
            val summary = Identity.objectJSON(Policy.utf8(bytes))
            val decoded = AdminPublicationDelta.decode(bytes, f.device, 2L, "a".repeat(64))
            assertEquals(summary, Identity.objectJSON(decoded.wireJson()))
            assertEquals(setOf("device", "revision", "hash", "owner", "beforeMode", "afterMode",
                "beforeUntilMs", "afterUntilMs", "total", "rows"), summary.keys)
            assertEquals(JsonPrimitive(f.device), summary["device"])
            assertEquals(JsonPrimitive(2), summary["revision"])
            assertEquals(JsonPrimitive("a".repeat(64)), summary["hash"])
            assertEquals(JsonPrimitive(Identity.hash("synthetic-owner".toByteArray())), summary["owner"])
            for (key in listOf("beforeMode", "afterMode")) assertEquals(JsonPrimitive("wifi"), summary[key])
            for (key in listOf("beforeUntilMs", "afterUntilMs")) assertEquals(JsonPrimitive(NOW + 3_600_000), summary[key])
            assertEquals(JsonPrimitive(1), summary["total"])
            val row = summary.getValue("rows").jsonArray.single().jsonObject
            assertEquals(setOf("path", "kind"), row.keys)
            assertEquals(JsonPrimitive("/network/dnsStrategy"), row["path"])
            assertEquals(JsonPrimitive("changed_origin"), row["kind"])
            fun failed(reply: AdminController.ReadResult, reason: String) {
                assertEquals("failed", reply.state)
                assertEquals(reason, reply.reason)
                assertTrue(reply.bodyBytes().isEmpty())
            }
            failed(read(head = comparisonHistory(f, true).put("currentRevision", 3), expected = 1), "CONFLICT")
            failed(read(prior = comparisonHistory(f, false).put("currentRevision", 3)), "CONFLICT")
            failed(read(head = comparisonHistory(f, true).put("device", "foreign-device"), expected = 1), "INVALID_REPLY")
            failed(read(prior = comparisonHistory(f, false).put("device", "foreign-device")), "INVALID_REPLY")
            failed(read(prior = comparisonHistory(f, false).put("hash", "c".repeat(64))), "INVALID_REPLY")
            failed(read(prior = comparisonHistory(f, false).put("owner", Identity.hash("other-owner".toByteArray()))),
                "INVALID_REPLY")
            failed(read(status = 403), "ACCESS_DENIED")
            assertEquals(0, f.refreshCalls())
            assertEquals(original, f.record())
            f.assertVpnPreserved()
        }
    }

    @Test fun publicationComparisonDropsCancelledExpiredOrRetiredReads() {
        Fixture().use { f ->
            f.login()
            val generation = f.gen()
            val controller = f.controller
            val head = comparisonHistory(f, true).toString()
            val prior = comparisonHistory(f, false).toString()
            fun start(blockAfter: Int, gate: Gate?): String {
                val before = f.controlCalls()
                f.onExchange = { call ->
                    val step = f.controlCalls() - before
                    assertTrue(step in 1..2)
                    assertEquals(f.metadata.apiOrigin + "/v1/control/action", call.url)
                    f.reply(if (step == 1) head else prior).also {
                        // Pause on the controller's post-response context check, outside the transport.
                        if (step == blockAfter && gate != null) f.onSource = { f.onSource = null; gate.hold() }
                    }
                }
                val operation = id()
                assertTrue(controller.startAdminRead(operation, comparisonInput(f)))
                return operation
            }
            for (step in 1..2) {
                val before = f.controlCalls()
                val gate = f.gate()
                val operation = start(step, gate)
                gate.reached()
                assertTrue(controller.readCancel(operation, generation))
                assertTrue(f.snapshot().getBoolean("busy"))
                gate.release.countDown()
                f.phase("AUTHENTICATED")
                assertEquals(before + step, f.controlCalls())
                assertEquals("gone", controller.readResult(operation, generation).state)
            }
            // Retire a completed comparison before the UI reads its first byte.
            val beforeReady = f.controlCalls()
            val ready = start(0, null)
            f.phase("AUTHENTICATED")
            assertEquals(beforeReady + 2, f.controlCalls())
            assertTrue(controller.readCancel(ready, generation))
            assertFalse(controller.readCancel(ready, generation))
            val cancelled = controller.readResult(ready, generation)
            assertEquals("gone", cancelled.state)
            assertTrue(cancelled.bodyBytes().isEmpty())
            val beforeExpiry = f.controlCalls()
            val expiry = f.gate()
            val expired = start(1, expiry)
            expiry.reached()
            f.elapsed += 60_001L
            expiry.release.countDown()
            f.phase("AUTHENTICATED")
            assertEquals(beforeExpiry + 1, f.controlCalls())
            assertEquals("gone", controller.readResult(expired, generation).state)

            // The token has less time left than a fresh mailbox, but does not yet need rotation.
            f.elapsed += 200_000L
            val timely = start(0, null)
            f.phase("AUTHENTICATED")
            assertEquals("done", controller.readResult(timely, generation).state)
            assertEquals(0, f.refreshCalls())
            f.elapsed += 41_000L
            assertEquals("gone", controller.readResult(timely, generation).state)

            f.onExchange = null
            assertEquals("done", f.read().state)
            assertEquals(1, f.refreshCalls())
            val beforeLogout = f.controlCalls()
            val logout = f.gate()
            val retiring = start(1, logout)
            logout.reached()
            assertTrue(controller.logout(generation))
            assertEquals("gone", controller.readResult(retiring, generation).state)
            logout.release.countDown()
            f.phase("SIGNED_OUT")
            assertEquals(beforeLogout + 1, f.controlCalls())
            assertEquals("gone", controller.readResult(retiring, generation).state)

            f.onExchange = null
            f.login()
            val nextGeneration = f.gen()
            assertNotEquals(generation, nextGeneration)
            val beforeChange = f.controlCalls()
            val changed = f.gate()
            val late = start(2, changed)
            changed.reached()
            f.deviceBinding = Identity.hash("changed-device-context".toByteArray())
            changed.release.countDown()
            f.phase("REAUTHENTICATE")
            assertEquals(beforeChange + 2, f.controlCalls())
            assertEquals("gone", controller.readResult(late, nextGeneration).state)
            f.assertVpnPreserved()
        }
    }

    @Test fun publicationReadRequiresExplicitExactRefAndReturnsOnlyClosedFacts() {
        Fixture().use {f->
            restoreEditorIpc(f)
            f.login();val generation=f.gen();assertEquals(0,f.controlCalls())
            assertFalse(f.controller.readStart(id(),generation,"publication",f.device))
            assertFalse(f.controller.readStart(id(),generation,"publication",f.device,publicationRevision=2,publicationHash="bad"))
            f.onExchange={call->if(call.url==f.metadata.apiOrigin+"/v1/control/action") {
                val envelope=Identity.objectJSON(checkNotNull(call.body).toString(Charsets.UTF_8))
                assertEquals("configuration.history.get",envelope.getValue("action").jsonPrimitive.content)
                val payload=envelope.getValue("payload").jsonObject
                assertEquals(setOf("id","revision","hash","includePublication"),payload.keys)
                assertEquals(JsonPrimitive(true),payload["includePublication"])
                assertEquals(f.device,payload.getValue("id").jsonPrimitive.content)
                assertEquals(2L,payload.getValue("revision").jsonPrimitive.long)
                assertEquals("a".repeat(64),payload.getValue("hash").jsonPrimitive.content)
                f.reply(publicationHistory(f))
            }else f.normal(call)}
            val operation=id()
            assertTrue(f.controller.readStart(operation,generation,"publication",f.device,publicationRevision=2,publicationHash="a".repeat(64)))
            f.idle();val result=f.controller.readResult(operation,generation)
            assertEquals("done",result.state)
            val facts=JSONObject(result.bodyBytes().toString(Charsets.UTF_8))
            assertEquals(setOf("device","revision","hash","authorRef","publishedAtMs"),facts.keys().asSequence().toSet())
            assertEquals(f.device,facts.getString("device"));assertEquals(2L,facts.getLong("revision"))
            assertEquals(Identity.hash("synthetic publication author".toByteArray()),facts.getString("authorRef"))
            assertTrue(result.bodyBytes().size<=1024);assertEquals(1,f.controlCalls())
            assertTrue(f.controller.readCancel(operation,generation));assertEquals("gone",f.controller.readResult(operation,generation).state)
            f.assertVpnPreserved()
            diagnosticReadChecks(f)
            f.assertVpnPreserved()
        }
    }
    @Test fun publicationReadDropsCancelledLoggedOutLateOrMissingMetadata() {
        for(mode in listOf("cancel","logout","missing","malformed"))Fixture().use {f->
            f.login();val generation=f.gen();val gate=f.gate()
            f.onExchange={call->if(call.url==f.metadata.apiOrigin+"/v1/control/action") {
                val body=publicationHistory(f,mode!="missing").let {
                    if(mode=="malformed")it.replace("\"publication\":{","\"publication\":{\"unexpected\":true,") else it
                }
                f.reply(body).also {if(mode in setOf("cancel","logout"))gate.hold()}
            }else f.normal(call)}
            val operation=id()
            assertTrue(f.controller.readStart(operation,generation,"publication",f.device,publicationRevision=2,publicationHash="a".repeat(64)))
            if(mode in setOf("missing","malformed")) {
                f.idle();val result=f.controller.readResult(operation,generation)
                assertEquals("failed",result.state);assertEquals(if(mode=="missing")"UNAVAILABLE" else "INVALID_REPLY",result.reason)
                assertTrue(result.bodyBytes().isEmpty())
            }else {
                gate.reached()
                if(mode=="logout")assertTrue(f.controller.logout(generation)) else assertTrue(f.controller.readCancel(operation,generation))
                assertEquals("gone",f.controller.readResult(operation,generation).state)
                assertTrue(f.snapshot().getBoolean("busy"));gate.release.countDown()
                f.phase(if(mode=="logout")"SIGNED_OUT" else "AUTHENTICATED")
                assertEquals("gone",f.controller.readResult(operation,generation).state)
            }
            assertEquals(1,f.controlCalls());f.assertVpnPreserved()
        }
    }
    @Test fun logoutOrChangedContextDuringMetadataLoadCannotPublishALateAdminOwner() {
        for(logout in listOf(true,false))Fixture().use {f ->
            f.enabled=false;val trust=f.trustFingerprint();val gate=f.gate()
            f.onMetadata={
                val captured=f.verifiedContext()
                gate.hold();f.enabled=true;captured
            }
            val gen=f.gen();assertTrue(f.controller.start(gen));gate.reached();f.assertNoAdminReservation()
            if(logout)assertTrue(f.controller.logout(gen))
            else f.deviceBinding=Identity.hash("changed-while-owned-metadata-was-loading".toByteArray())
            assertTrue(f.snapshot().getBoolean("busy"));assertFalse(f.controller.shutdownForTest())
            assertFalse(f.controller.start(gen));assertFalse(f.controller.prepareBrowser(id(),gen))
            assertEquals(0,f.callCount());assertEquals(1,f.metadataCalls.get());f.assertVpnPreserved()
            gate.release.countDown();f.phase(if(logout)"SIGNED_OUT" else "REAUTHENTICATE")
            f.assertNoAdminReservation();assertEquals(gen,f.gen())
            assertEquals(1,f.metadataCalls.get());assertEquals(0,f.callCount());assertEquals(0,f.tokenCalls())
            assertNull(f.controller.browserResult(id(),f.gen()).url);assertEquals(trust,f.trustFingerprint())
        }
    }
}
