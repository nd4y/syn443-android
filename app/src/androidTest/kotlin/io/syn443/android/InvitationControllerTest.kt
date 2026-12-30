package io.syn443.android

import android.content.ContentProvider
import android.content.ContentResolver
import android.content.ContentValues
import android.content.Context
import android.content.ContextWrapper
import android.content.pm.ProviderInfo
import android.net.Uri
import android.os.Bundle
import android.os.SystemClock
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.test.*
import androidx.lifecycle.LifecycleOwner
import androidx.test.core.app.ApplicationProvider
import androidx.core.net.toUri
import io.syn443.android.vpn.*
import io.syn443.identity.*
import io.syn443.policy.*
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.math.BigInteger
import java.net.URLEncoder
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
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
import java.util.concurrent.TimeUnit
import java.util.concurrent.CopyOnWriteArrayList

class InvitationControllerTest {
    private class Server:IdentityExchange {
        private fun pair()=KeyPairGenerator.getInstance("EC").apply {initialize(ECGenParameterSpec("secp256r1"))}.generateKeyPair()
        private val root=pair();private val online=pair()
        val anchor=TrustAnchor("synthetic-installation",Base64.getEncoder().encodeToString(root.public.encoded),1)
        private val now=System.currentTimeMillis()/1000
        private val descriptor=ServiceDescriptor(1,"syn443-client-bootstrap",1,1,"synthetic","https://id.example.invalid/realms/test","syn443-android","https://api.example.invalid",
            mapOf("online" to Base64.getEncoder().encodeToString(online.public.encoded)),now,now,now+3600)
        private fun signService(document:ServiceDescriptor):String {
            val header=Canonical.encode(buildJsonObject{put("alg","ES256");put("kid",anchor.id);put("typ","syn443-bootstrap+jws")})
            val text=Identity.encode(header.toByteArray())+"."+Identity.encode(Canonical.encode(Canonical.json.encodeToJsonElement(document)).toByteArray())
            val der=Signature.getInstance("SHA256withECDSA").run{initSign(root.private);update(text.toByteArray());sign()}
            return text+"."+Identity.encode(Identity.derToRaw(der))
        }
        private val manifest=signService(descriptor)
        val portalLink=BootstrapTrust.SERVICE_PREFIX+signService(descriptor.copy(controlPanelOrigin="https://panel.example.invalid"))
        val serviceLink=BootstrapTrust.SERVICE_PREFIX+manifest
        val adminLink by lazy {
            val admin=AdminBootstrap("https://admin-id.example.invalid/realms/control",AdminBootstrap.CLIENT_ID,
                AdminBootstrap.AUDIENCE,"https://admin-api.example.invalid",AdminBootstrap.ASSURANCE_ACR)
            BootstrapTrust.SERVICE_PREFIX+signService(descriptor.copy(
                controlPanelOrigin="https://panel.example.invalid",adminBootstrap=admin))
        }
        val updatedRealmLink=BootstrapTrust.SERVICE_PREFIX+signService(descriptor.copy(
            revision=2,issuer="https://id.example.invalid/realms/member",controlPanelOrigin="https://panel.example.invalid"))
        private inner class Recipient(pairCode:String) {
            val link="syn443://enroll/v1?service=synthetic&origin="+URLEncoder.encode(descriptor.apiOrigin,"UTF-8")+"&code="+Identity.random()+"&bootstrap="+URLEncoder.encode(manifest,"UTF-8")
            val state=InvitationState(Identity.random(),2,"pending_approval",pairCode,Identity.random(),"",now+600,Identity.random())
            val device=Identity.random();val access=Identity.random();val refresh=Identity.random()
        }
        @Volatile private var recipient=Recipient("704951")
        val link get()=recipient.link
        val state get()=recipient.state
        val device get()=recipient.device
        val access get()=recipient.access
        val refresh get()=recipient.refresh
        fun replaceInvitation(){recipient=Recipient("397082");approved=false}
        val paths=CopyOnWriteArrayList<String>()
        val claimRequests=CopyOnWriteArrayList<Pair<String,String>>()
        val claimCodeHashes=CopyOnWriteArrayList<String>()
        val completionHashes=CopyOnWriteArrayList<String>()
        val mutations=CopyOnWriteArrayList<Triple<String,String,String>>()
        val policyKeys=CopyOnWriteArrayList<String>()
        @Volatile var timeUnavailable=false
        @Volatile var loseClaimReply=false
        @Volatile var claimUnavailable=false
        @Volatile var approved=false
        @Volatile var publicationError=""
        @Volatile var holdClaim=false
        @Volatile var holdStatus=false
        @Volatile var statusOverride:InvitationState?=null
        @Volatile var completionOverride:InvitationState?=null
        @Volatile var completed=false
        val entered=CountDownLatch(1);val release=CountDownLatch(1)
        private fun reply(status:Int=200,text:String="{}")=Reply(status,mapOf("content-type" to listOf("application/json"),"date" to listOf(
            DateTimeFormatter.ofPattern("EEE, dd MMM uuuu HH:mm:ss 'GMT'",Locale.US).withZone(ZoneOffset.UTC).format(Instant.ofEpochMilli(System.currentTimeMillis()/1000*1000)))),text.toByteArray())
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
            if(java.net.URI(url).path in setOf("/v1/invitations/status","/v1/invitations/complete","/v1/invitations/abandon")) {
                check(claims.getValue("nonce").jsonPrimitive.content==state.nonce)
            }
            check(claims.getValue("htu").jsonPrimitive.content==url && claims.getValue("htm").jsonPrimitive.content==method)
            if(body!=null)check(claims.getValue("req_hash").jsonPrimitive.content==Identity.hash(body))
            headers["Authorization"]?.let {
                check(it.startsWith("DPoP ") && claims.getValue("ath").jsonPrimitive.content==Identity.hash(it.removePrefix("DPoP ").toByteArray()))
                if(body!=null)check(claims.getValue("req_hash").jsonPrimitive.content==Identity.hash(body))
                else check("req_hash" !in claims)
            }
            return Identity.thumbprint(key)
        }

        override fun request(method:String,url:String,headers:Map<String,String>,body:ByteArray?,scope:BoundedHttp.Scope,maxBody:Int):Reply {
            val path=java.net.URI(url).path;paths.add(path)
            if(path=="/v1/invitations/time" && timeUnavailable)throw DeliveryException(DeliveryFailure.DNS)
            if(path=="/v1/invitations/time"){check(method=="GET" && body==null && "DPoP" !in headers && "Authorization" !in headers);return reply(text="""{"serviceId":"synthetic"}""")}
            val thumbprint=checkedProof(method,url,headers,body)
            if(path.startsWith("/v1/invitations/")) {
                val fields=Identity.objectJSON(Policy.utf8(checkNotNull(body)))
                if(path=="/v1/invitations/claim") {
                    check(Identity.hash(Canonical.encode(fields.getValue("key")).toByteArray())==thumbprint)
                    claimCodeHashes.add(Identity.hash(fields.getValue("code").jsonPrimitive.content.toByteArray()))
                } else mutations.add(Triple(path.substringAfterLast('/'),thumbprint,fields.getValue("id").jsonPrimitive.content))
            }
            return when(path){
                "/v1/invitations/claim"->{
                    claimRequests.add(thumbprint to Identity.hash(checkNotNull(body)))
                    if(loseClaimReply){
                        loseClaimReply=false
                        throw DeliveryException(DeliveryFailure.EOF)
                    }
                    if(claimUnavailable)return reply(503)
                    if(holdClaim){holdClaim=false;entered.countDown();check(release.await(10,TimeUnit.SECONDS))}
                    reply(text=Canonical.json.encodeToString(state.copy(error=publicationError)))
                }
                "/v1/invitations/status"->{
                    val snapshot=statusOverride ?: if(approved)state.copy(version=4,state="ready",deviceId=device)else state
                    if(holdStatus){holdStatus=false;entered.countDown();check(release.await(10,TimeUnit.SECONDS))}
                    reply(text=Canonical.json.encodeToString(snapshot))
                }
                "/v1/invitations/complete"->{
                    check(approved);completed=true
                    completionHashes.add(Identity.hash(checkNotNull(body)))
                    val recipientReply=completionOverride
                    val time=System.currentTimeMillis()/1000*1000
                    val session=DeviceSession(recipientReply?.deviceId?:device,access,refresh,time+590000,time+86000000,0,Identity.random())
                    reply(text=Canonical.encode(buildJsonObject{put("session",Canonical.json.encodeToJsonElement(session));put("ownerTag",recipientReply?.ownerTag?:state.ownerTag)}))
                }
                "/v1/device/policy"->{check(headers["Authorization"]=="DPoP $access");policyKeys.add(thumbprint);reply(202,"""{"code":"provisioning_pending"}""")}
                "/v1/device/revoke"->reply(204)
                "/v1/invitations/abandon"->reply(text="""{"revoked":true}""")
                else->error("unexpected identity endpoint")
            }
        }
    }
    private val context=ApplicationProvider.getApplicationContext<Context>()
    private fun until(predicate:()->Boolean){val deadline=SystemClock.elapsedRealtime()+15000;while(!predicate()){check(SystemClock.elapsedRealtime()<deadline);Thread.sleep(30)}}
    private fun fixture(block:(Server,LoginController,LoginJournal,String)->Unit){
        check(android.os.Build.HARDWARE in setOf("ranchu","goldfish"))
        context.contentResolver.call("content://io.syn443.control".toUri(),"disconnect",null,null)
        until {val status=org.json.JSONObject(checkNotNull(context.contentResolver.call("content://io.syn443.control".toUri(),"status",null,null)?.getString("json")));!status.optBoolean("desiredOn")&&!status.optBoolean("engineActive")}
        val namespace="test-invite-"+UUID.randomUUID().toString().replace("-","").take(20)
        val server=Server();val controller=LoginController.isolatedForTest(context,namespace,server,anchor=server.anchor);val journal=LoginJournal(context,namespace)
        try {block(server,controller,journal,namespace)}finally{
            server.release.countDown();controller.cancel();until{!controller.status().getBoolean("busy")};check(journal.snapshot().phase==LoginPhase.SIGNED_OUT)
            controller.shutdownTest();File(context.noBackupFilesDir,"login/$namespace").deleteRecursively()
            android.util.AtomicFile(File(context.noBackupFilesDir,"$namespace-bootstrap.json")).delete()
            android.util.AtomicFile(File(context.noBackupFilesDir,"$namespace-trust.bin")).delete()
            context.noBackupFilesDir.listFiles {file->file.name.startsWith("$namespace-trust-admin-") &&
                file.name.endsWith(".bin")}?.forEach {android.util.AtomicFile(it).delete()}
        }
    }
    @Test fun manualInvitationStaysLocalUntilConfirmationAndThenUsesOrdinarySession()=fixture {server,controller,journal,_->
        val id=UUID.randomUUID().toString().replace("-","")
        assertTrue(controller.previewInvitation(id,server.link));until{!controller.status().getBoolean("busy")}
        assertEquals("verified",controller.invitationPreview(id).getString("state"));assertTrue(server.paths.isEmpty())
        controller.startInvitation(id);until{!controller.status().getBoolean("busy")}
        val pending=journal.snapshot();assertEquals(LoginPhase.INVITING,pending.phase);assertTrue(server.state.pairCode==controller.accountStatus().optString("pairCode"));assertFalse(server.completed)
        server.approved=true;controller.retry(pending.generation);until{!controller.status().getBoolean("busy")}
        val registered=journal.snapshot();assertEquals(LoginPhase.PROVISIONING,registered.phase);assertEquals(server.device,registered.deviceId);assertTrue(server.completed)
        assertTrue("/v1/device/policy" in server.paths);assertTrue(server.paths.none{it.contains("openid")});assertFalse(controller.allowsConnect())
        controller.cancel();until{!controller.status().getBoolean("busy")};assertEquals(LoginPhase.SIGNED_OUT,journal.snapshot().phase)
        assertTrue("/v1/device/revoke" in server.paths);assertThrows(IllegalStateException::class.java){DeviceKey.open(registered.keyAlias)}
    }
    @Test fun unavailableRegistrationAndLostClaimReplyRetryWithTheOriginalKey()=fixture {server,controller,journal,_->
        val id=UUID.randomUUID().toString().replace("-","")
        server.timeUnavailable=true
        assertTrue(controller.previewInvitation(id,server.link))
        until{!controller.status().getBoolean("busy")}
        assertEquals("verified",controller.invitationPreview(id).getString("state"))
        assertTrue(server.paths.isEmpty())

        controller.startInvitation(id)
        until{!controller.status().getBoolean("busy")}
        val first=journal.snapshot()
        assertEquals(LoginPhase.INVITING,first.phase)
        assertEquals("TRANSPORT",controller.status().getString("reason"))
        assertEquals(listOf("/v1/invitations/time"),server.paths.toList())
        assertFalse(controller.allowsConnect())
        val key=Identity.thumbprint(DeviceKey.open(first.keyAlias).publicKey)

        server.timeUnavailable=false
        server.loseClaimReply=true
        controller.retry(first.generation)
        until{!controller.status().getBoolean("busy")}
        assertEquals("TRANSPORT",controller.status().getString("reason"))
        assertEquals(key,server.claimRequests.single().first)
        assertFalse(server.completed)
        assertFalse(controller.allowsConnect())

        controller.retry(first.generation)
        until{!controller.status().getBoolean("busy")}
        val pending=journal.snapshot()
        assertEquals(first.generation,pending.generation)
        assertEquals(first.keyAlias,pending.keyAlias)
        assertEquals(2,server.claimRequests.size)
        assertEquals(server.claimRequests.first(),server.claimRequests.last())
        assertEquals("pending_approval",controller.status().getString("inviteState"))
        assertFalse(controller.allowsConnect())

        server.approved=true
        controller.retry(pending.generation)
        until{!controller.status().getBoolean("busy")}
        assertEquals(server.device,journal.snapshot().deviceId)
        assertEquals(first.keyAlias,journal.snapshot().keyAlias)
        assertEquals(LoginPhase.PROVISIONING,journal.snapshot().phase)
        assertEquals(1,server.paths.count{it=="/v1/invitations/complete"})
        assertTrue("/v1/device/policy" in server.paths)
        assertTrue(server.paths.none{it.contains("openid")})
        assertFalse(controller.allowsConnect())
    }

    @OptIn(ExperimentalTestApi::class)
    @Test fun manualEnrollmentScreenRetriesTransportAndServiceFailureWithTheOriginalKey()=fixture {server,controller,journal,_->
        val id=UUID.randomUUID().toString().replace("-","")
        server.loseClaimReply=true
        assertTrue(controller.previewInvitation(id,server.link))
        until{!controller.status().getBoolean("busy")}
        controller.startInvitation(id)
        until{!controller.status().getBoolean("busy")}
        val first=journal.snapshot()
        assertEquals(LoginPhase.INVITING,first.phase)
        assertEquals("TRANSPORT",controller.status().getString("reason"))
        val claim=server.claimRequests.single()
        assertEquals(Identity.thumbprint(DeviceKey.open(first.keyAlias).publicKey),claim.first)

        // Keep the real screen, journal and invitation protocol. Route only this
        // composition to the isolated controller, never the device's account.
        val retries=CopyOnWriteArrayList<Long>()
        val unexpected=CopyOnWriteArrayList<String>()
        val provider=object:ContentProvider() {
            override fun onCreate()=true
            override fun query(uri:Uri,projection:Array<out String>?,selection:String?,selectionArgs:Array<out String>?,sortOrder:String?):android.database.Cursor?=error("unused")
            override fun insert(uri:Uri,values:ContentValues?):Uri?=error("unused")
            override fun getType(uri:Uri):String?=error("unused")
            override fun update(uri:Uri,values:ContentValues?,selection:String?,selectionArgs:Array<out String>?):Int=error("unused")
            override fun delete(uri:Uri,selection:String?,selectionArgs:Array<out String>?):Int=error("unused")
            override fun call(method:String,arg:String?,extras:Bundle?)=Bundle().apply {
                when(method) {
                    "auth-status"->putString("json",controller.accountStatus().toString())
                    // Keep automatic retries in backoff so only each tap can advance the claim.
                    "auth-poll"->putBoolean("admitted",false)
                    "auth-retry"->{
                        val generation=requireNotNull(arg).toLong()
                        retries.add(generation)
                        controller.retry(generation)
                    }
                    else->{unexpected.add(method);return@apply}
                }
                putBoolean("ok",true)
            }
        }
        provider.attachInfo(context,ProviderInfo().apply {authority="io.syn443.control"})
        val isolated=ContentResolver.wrap(provider)
        val observations=java.util.concurrent.atomic.AtomicInteger()
        runComposeUiTest {
            setContent {
                val host=LocalContext.current
                val local=remember(host) {
                    object:ContextWrapper(host),LifecycleOwner by (host as LifecycleOwner) {
                        override fun getContentResolver()=isolated
                    }
                }
                // A wrapped in-process resolver supports call(), but cannot
                // acquire a remote provider client. Keep both polling and
                // commands on this same isolated provider.
                CompositionLocalProvider(LocalContext provides local) {
                    MaterialTheme {
                        LoginControls(vpnStopped=true) { resolver ->
                            check(resolver === isolated)
                            resolver.call(Uri.parse("content://io.syn443.control"),"auth-status",null,null)
                                .also { observations.incrementAndGet() }
                        }
                    }
                }
            }
            fun screen(text:String) {
                waitUntil(timeoutMillis=15_000) {
                    onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty() &&
                        onAllNodes(hasTestTag("auth-retry") and isEnabled()).fetchSemanticsNodes().isNotEmpty()
                }
                onNodeWithText(text).assertIsDisplayed()
                onNodeWithText("Keycloak",substring=true).assertDoesNotExist()
                for(tag in listOf("auth-start","auth-reauth","auth-open"))onNodeWithTag(tag).assertDoesNotExist()
                val current=journal.snapshot()
                assertEquals(LoginPhase.INVITING,current.phase)
                assertEquals(first.generation,current.generation)
                assertEquals(first.keyAlias,current.keyAlias)
                assertEquals(claim.first,Identity.thumbprint(DeviceKey.open(current.keyAlias).publicKey))
            }
            screen("Сервер привязки недоступен. Подключитесь к сети с доступом к SYN443 и нажмите «Повторить». Приглашение сохранено.")
            server.claimUnavailable=true
            onNodeWithTag("auth-retry").assertTextEquals("Повторить").assertIsDisplayed().performClick()
            screen("Сервер привязки временно недоступен. Приглашение сохранено. Нажмите «Повторить» чуть позже.")
            assertEquals("UNAVAILABLE",controller.status().getString("reason"))
            server.claimUnavailable=false
            onNodeWithTag("auth-retry").assertTextEquals("Повторить").assertIsDisplayed().performClick()
            screen("Ожидается подтверждение администратора")
            onNodeWithTag("invite-pair-code").assertDoesNotExist()
            onNodeWithTag("invite-key-fingerprint").assertDoesNotExist()
            assertFalse(controller.status().has("inviteUntilElapsedMs"))
            val deadline = controller.accountStatus().getLong("inviteUntilElapsedMs")
            assertTrue(deadline - SystemClock.elapsedRealtime() in 1L..600_000L)
            onNodeWithTag("invite-show-pair").assertIsEnabled().assertIsDisplayed().performClick()
            onNodeWithTag("invite-pair-code").assertTextContains(server.state.pairCode,substring=true)
            onNodeWithTag("invite-key-fingerprint").assertTextContains(claim.first, substring = false)
            assertFalse(controller.status().has("inviteThumbprint"))
            assertFalse(controller.status().has("pairCode"))
        }
        assertTrue("Each observed state needs an account read", observations.get() >= 3)
        assertEquals(listOf(first.generation,first.generation),retries.toList())
        assertEquals(listOf(claim,claim,claim),server.claimRequests.toList())
        assertTrue(unexpected.isEmpty())
        assertFalse(server.paths.any{it.contains("openid")})
        assertFalse(server.completed)
        assertFalse(controller.allowsConnect())
    }

    @Test fun cancelledClaimCannotCompleteOrResurrectItsRetiredKey()=fixture {server,controller,journal,_->
        val id=UUID.randomUUID().toString().replace("-","");assertTrue(controller.previewInvitation(id,server.link));until{!controller.status().getBoolean("busy")}
        server.holdClaim=true;controller.startInvitation(id);assertTrue(server.entered.await(10,TimeUnit.SECONDS))
        val pending=journal.snapshot();controller.cancel();server.release.countDown();until{!controller.status().getBoolean("busy")}
        assertEquals(LoginPhase.SIGNED_OUT,journal.snapshot().phase);assertFalse(server.completed)
        assertTrue("/v1/invitations/abandon" in server.paths);assertThrows(IllegalStateException::class.java){DeviceKey.open(pending.keyAlias)}
    }
    private fun cleanWindow(output:String,begin:String,end:String,forbidden:List<String>):Boolean {
        var started=false
        var finished=false
        for(line in output.lineSequence()) {
            val marker = if (line.substringBefore(':').trimEnd()=="I/Syn443Privacy")
                line.substringAfter(':',"").trim() else ""
            when(marker) {
                begin->{
                    if(started)return false
                    started=true
                }
                end->{
                    if(!started || finished)return false
                    finished=true
                }
                else->if(started && !finished && forbidden.any {it in line})return false
            }
        }
        return started && finished
    }

    // Use only the application UID and the instrumented process. No shell identity,
    // log buffer reset, file, or log output in assertion messages or artifacts.
    private fun cleanProcessLog(begin:String,end:String,forbidden:List<String>):Boolean {
        val pid=android.os.Process.myPid()
        val process=try {
            ProcessBuilder("/system/bin/logcat","-b","main","--pid=$pid","-v","tag","-d","-t","4096","*:V").start()
        } catch(_:Exception) {return false}
        val read=FutureTask<Boolean> {
            val bytes=ByteArray(1024*1024)
            try {
                var size=0
                process.inputStream.use {stream->
                    while(size<bytes.size) {
                        val n=stream.read(bytes,size,bytes.size-size)
                        if(n<0)break
                        size+=n
                    }
                }
                size<bytes.size && cleanWindow(bytes.decodeToString(0,size),begin,end,forbidden)
            } finally {bytes.fill(0)}
        }
        return try {
            Thread(read,"invitation-log-check").apply {isDaemon=true;start()}
            read.get(5,TimeUnit.SECONDS) && process.waitFor(1,TimeUnit.SECONDS) && process.exitValue()==0
        } catch(_:Exception) {false} finally {
            read.cancel(true)
            process.destroyForcibly()
            process.errorStream.close()
            process.outputStream.close()
        }
    }

    private fun auditInvitation(block:(Server,LoginController,LoginJournal,MutableList<String>)->Unit) {
        val begin="start-"+UUID.randomUUID()
        val end="finish-"+UUID.randomUUID()
        val forbidden=mutableListOf("syn443://enroll/")
        check(android.util.Log.i("Syn443Privacy",begin)>0)
        fixture {server,controller,journal,_->block(server,controller,journal,forbidden)}
        check(android.util.Log.i("Syn443Privacy",end)>0)
        val first="I/Syn443Privacy: $begin"
        val last="I/Syn443Privacy: $end"
        // Exercise missing, misordered and duplicate boundaries in memory only.
        assertTrue(cleanWindow("before\n$first\nordinary event\n$last\nafter",begin,end,forbidden))
        for(window in listOf(first,last,"$last\n$first","$first\n$first\n$last","$first\n$last\n$last"))
            assertFalse(cleanWindow(window,begin,end,forbidden))
        for(value in forbidden) {
            assertFalse(cleanWindow("$first\nI/Fixture: $value\n$last",begin,end,forbidden))
            assertFalse(cleanWindow("$first\nI/$value: fixture\n$last",begin,end,forbidden))
        }
        assertTrue("Invalid or unsafe invitation log window",cleanProcessLog(begin,end,forbidden))
    }

    @Test fun abandonedInvitationCannotBindOrCompleteWithItsReplacementKey()=auditInvitation {server,controller,journal,forbidden->
        fun idle()=until{!controller.status().getBoolean("busy")}
        fun claim():LoginIntent {
            val id=UUID.randomUUID().toString().replace("-","")
            val link=server.link
            val code=checkNotNull(link.toUri().getQueryParameter("code"))
            forbidden.addAll(listOf(link,code,server.state.pairCode))
            val codeHash=Identity.hash(code.toByteArray())
            assertTrue(controller.previewInvitation(id,link));idle()
            assertEquals("verified",controller.invitationPreview(id).getString("state"))
            controller.startInvitation(id);idle()
            val pending=journal.snapshot()
            assertEquals(LoginPhase.INVITING,pending.phase)
            assertTrue(server.state.pairCode==controller.accountStatus().optString("pairCode"))
            assertEquals(server.state.ownerTag,pending.ownerTag)
            assertTrue(controller.accountStatus().optString("inviteThumbprint") == pending.thumbprint)
            assertFalse(controller.status().has("pairCode"))
            assertFalse(controller.status().has("inviteThumbprint"))
            assertEquals(Identity.thumbprint(DeviceKey.open(pending.keyAlias).publicKey),pending.thumbprint)
            assertEquals(pending.thumbprint,server.claimRequests.last().first)
            assertTrue(server.claimCodeHashes.last()==codeHash)
            assertFalse(controller.allowsConnect())
            return pending
        }

        val first=claim()
        val stale=server.state.copy(version=4,state="ready",deviceId=server.device)
        server.approved=true;server.holdStatus=true
        controller.retry(first.generation)
        try {
            assertTrue(server.entered.await(10,TimeUnit.SECONDS))
            assertEquals(LoginPhase.RETIRING,controller.cancel().phase)
        } finally {server.release.countDown()}
        idle()
        assertEquals(LoginPhase.SIGNED_OUT,journal.snapshot().phase)
        assertFalse(controller.accountStatus().has("inviteThumbprint"))
        assertFalse(controller.accountStatus().has("pairCode"))
        assertEquals(listOf(Triple("status",first.thumbprint,stale.id),Triple("abandon",first.thumbprint,stale.id)),server.mutations.toList())
        assertFalse(server.completed)
        assertFalse("/v1/device/policy" in server.paths)
        assertThrows(IllegalStateException::class.java){DeviceKey.open(first.keyAlias)}

        // Keep the signed service and journal, but bind a new code to another recipient.
        server.replaceInvitation()
        val second=claim()
        assertTrue(second.generation>first.generation)
        assertNotEquals(first.keyAlias,second.keyAlias)
        assertNotEquals(first.thumbprint,second.thumbprint)
        assertNotEquals(first.ownerTag,second.ownerTag)
        assertNotEquals(stale.id,server.state.id)
        assertEquals(2,server.claimCodeHashes.distinct().size)
        assertFalse(controller.cancelReviewed(first.generation,first.revision){fail("stale account review stopped VPN")})

        // Replay the delayed response, then change just one binding at a time.
        server.approved=true
        val ready=server.state.copy(version=4,state="ready",deviceId=server.device)
        val substitutions=listOf(stale,ready.copy(ownerTag=stale.ownerTag),
            ready.copy(id=stale.id),ready.copy(nonce=stale.nonce),ready.copy(pairCode=stale.pairCode))
        for(reply in substitutions) {
            server.statusOverride=reply
            controller.retry(second.generation);idle()
            assertEquals("INVALID_REPLY",controller.status().getString("reason"))
            assertTrue(server.state.pairCode==controller.accountStatus().optString("pairCode"))
            assertEquals(second,journal.snapshot())
            assertFalse("/v1/invitations/complete" in server.paths)
            assertFalse("/v1/device/policy" in server.paths)
            assertFalse(controller.allowsConnect())
        }
        server.statusOverride=null
        // The server accepted the second claim. Neither a foreign owner nor a foreign
        // device in the final session may cross the persisted completion boundary.
        for(reply in listOf(ready.copy(ownerTag=stale.ownerTag),ready.copy(deviceId=stale.deviceId))) {
            server.completionOverride=reply
            controller.retry(second.generation);idle()
            assertEquals("INVALID_REPLY",controller.status().getString("reason"))
            val completing=journal.snapshot()
            assertEquals(LoginPhase.INVITING,completing.phase)
            assertTrue(completing.maybeRegistered)
            assertEquals(second.ownerTag,completing.ownerTag)
            assertEquals(second.thumbprint,completing.thumbprint)
            assertTrue(completing.deviceId.isEmpty())
            assertFalse("/v1/device/policy" in server.paths)
            assertFalse(controller.allowsConnect())
        }
        server.completionOverride=null
        controller.retry(second.generation);idle()
        val registered=journal.snapshot()
        assertEquals(LoginPhase.PROVISIONING,registered.phase)
        assertEquals(second.generation,registered.generation)
        assertEquals(second.keyAlias,registered.keyAlias)
        assertEquals(second.thumbprint,registered.thumbprint)
        assertEquals(ready.ownerTag,registered.ownerTag)
        assertEquals(ready.deviceId,registered.deviceId)
        assertNotEquals(stale.deviceId,registered.deviceId)
        assertEquals(listOf(first.thumbprint,second.thumbprint),server.claimRequests.map{it.first})
        assertEquals(List(substitutions.size+1){Triple("status",second.thumbprint,ready.id)}+List(3){Triple("complete",second.thumbprint,ready.id)},
            server.mutations.drop(2))
        assertEquals(1,server.completionHashes.distinct().size)
        assertEquals(listOf(second.thumbprint),server.policyKeys.toList())
        assertThrows(IllegalStateException::class.java){DeviceKey.open(first.keyAlias)}
        assertFalse(controller.allowsConnect())
    }
    @Test fun standalonePanelIsSingleUseAndNeverRegistersAnAdminDevice()=fixture {server,controller,journal,_->
        val state=journal.snapshot()
        fun ticket()=UUID.randomUUID().toString().replace("-","")
        fun idle()=until{!controller.status().getBoolean("busy")}
        val id=ticket()
        assertTrue(controller.previewInvitation(id,server.portalLink));idle()
        assertEquals("https://panel.example.invalid",controller.invitationPreview(id).getString("panelOrigin"))
        controller.startInvitation(id,false,true);idle()
        controller.recover();idle()
        assertTrue(controller.accountStatus().getBoolean("profilePanel"))
        assertFalse(controller.status().has("profilePanel"))
        assertFalse(controller.accountStatus().has("serviceAdminSelection"))
        assertNull(controller.adminServiceContext(AdminServiceEntry(state.generation,id)))
        val open=ticket()
        assertFalse(controller.requestPortal(open,state.generation+1))
        assertTrue(controller.requestPortal(open,state.generation));idle()
        assertNull(controller.consumePortal(ticket()))
        assertEquals("https://panel.example.invalid",controller.consumePortal(open))
        assertNull(controller.consumePortal(open))
        assertEquals(state,journal.snapshot())
        val stale=ticket()
        assertTrue(controller.requestPortal(stale,state.generation));idle()
        controller.start(state.generation);idle()
        assertNull(controller.consumePortal(stale))
        assertTrue(server.paths.isEmpty())
    }

    @Test fun selectedAdminServiceNeverConsumesADeviceLoginOrPublicStatus()=fixture {server,controller,journal,_->
        val state=journal.snapshot()
        fun ticket()=UUID.randomUUID().toString().replace("-","")
        fun idle()=until{!controller.status().getBoolean("busy")}
        val id=ticket()
        assertTrue(controller.previewInvitation(id,server.adminLink));idle()
        assertFalse(controller.accountStatus().has("serviceAdminSelection"))
        controller.startInvitation(id,false,true);idle()
        val account=controller.accountStatus()
        assertTrue(account.getBoolean("profileReady"))
        val service=AdminServiceEntry(state.generation,account.getString("serviceAdminSelection"))
        assertFalse(service.selection==id)
        assertFalse(service.toString().contains(service.selection))
        assertFalse(controller.status().toString().contains(service.selection))
        assertFalse(controller.status().has("serviceAdminSelection"))
        assertNull(controller.adminBootstrapContext())
        assertNull(controller.adminDiscoveryContext())
        assertNull(controller.adminServiceContext(AdminServiceEntry(state.generation,ticket())))
        assertNull(controller.adminServiceContext(AdminServiceEntry(state.generation+1,service.selection)))
        val authority=checkNotNull(controller.adminServiceContext(service))
        val portal=ticket()
        assertTrue(controller.requestPortal(portal,state.generation));idle()
        assertEquals("https://panel.example.invalid",controller.consumePortal(portal))
        val again=checkNotNull(controller.adminServiceContext(service))
        assertTrue(again.binding==authority.binding && again.discovery.binding==authority.discovery.binding)
        assertEquals(state,journal.snapshot())
        assertTrue(server.paths.isEmpty())
    }

    @Test fun selectedAdminServiceCannotCrossARepeatedSelectionRecoveryOrOrdinaryStart()=fixture {server,controller,journal,_->
        val state=journal.snapshot()
        fun idle()=until{!controller.status().getBoolean("busy")}
        fun selection()=AdminServiceEntry(state.generation,controller.accountStatus().getString("serviceAdminSelection"))
        fun choose():AdminServiceEntry {
            val id=UUID.randomUUID().toString().replace("-","")
            assertTrue(controller.previewInvitation(id,server.adminLink));idle()
            controller.startInvitation(id,false,true);idle()
            return selection()
        }
        val first=choose()
        val binding=checkNotNull(controller.adminServiceContext(first)).binding
        val second=choose()
        assertNull(controller.adminServiceContext(first))
        assertTrue(first.selection!=second.selection)
        assertTrue(checkNotNull(controller.adminServiceContext(second)).binding!=binding)
        controller.recover();idle()
        val third=selection()
        assertEquals("",controller.accountStatus().getString("profileTicket"))
        assertNull(controller.adminServiceContext(second))
        assertNotNull(controller.adminServiceContext(third))
        assertEquals(state,journal.snapshot())
        controller.start(state.generation);idle()
        assertEquals(LoginPhase.BROWSER,journal.snapshot().phase)
        assertNull(controller.adminServiceContext(third))
        assertFalse(controller.accountStatus().has("serviceAdminSelection"))
        assertTrue(server.paths.isEmpty())
    }

    @Test fun reusableProfileNeverNeedsOrCreatesAnInvitation()=fixture {server,controller,journal,_->
        val id=UUID.randomUUID().toString().replace("-","")
        assertTrue(controller.previewInvitation(id,server.serviceLink))
        until{!controller.status().getBoolean("busy")}
        assertTrue(controller.invitationPreview(id).getBoolean("profile"))
        assertTrue(runCatching {controller.startInvitation(id)}.isFailure)
        controller.startInvitation(id,false)
        until{!controller.status().getBoolean("busy")}
        val state=journal.snapshot()
        assertEquals(LoginPhase.BROWSER,state.phase)
        assertEquals("oidc",state.method)
        assertTrue(controller.browserUrl(state.generation).startsWith("https://id.example.invalid/realms/test/protocol/openid-connect/auth?"))
        assertFalse(controller.previewInvitation(id,server.serviceLink))
        assertTrue(server.paths.isEmpty())
    }

    @Test fun realmEligibilityRejectsAnyDeviceHistoryOrActivePolicy() {
        fun eligible(login:LoginIntent=LoginIntent(),setup:Boolean=false,managed:Boolean=false,
                     key:Boolean=false,off:Boolean=true)=LoginController.canChangeRealm(login,setup,managed,key,off)
        assertTrue(eligible())
        for(login in listOf(LoginIntent(phase=LoginPhase.NEEDS_REAUTH),LoginIntent(maybeRegistered=true),
            LoginIntent(keyAlias="existing"),LoginIntent(deviceId="existing"),LoginIntent(thumbprint="existing"),
            LoginIntent(generation=2,revision=4),LoginIntent(tombstones=listOf(RegistrationTombstone("old","key"))))) {
            assertFalse(eligible(login))
        }
        assertFalse(eligible(setup=true))
        assertFalse(eligible(managed=true))
        assertFalse(eligible(key=true))
        assertFalse(eligible(off=false))
    }

    @Test fun signedRealmSwitchUsesOneFreshApprovalWithoutEnrollingOrOpeningTheBrowser()=fixture {server,controller,journal,_->
        fun ticket()=UUID.randomUUID().toString().replace("-","")
        fun idle()=until{!controller.status().getBoolean("busy")}
        val first=ticket()
        assertTrue(controller.previewInvitation(first,server.portalLink));idle()
        assertFalse(controller.invitationPreview(first).has("previousIssuer"))
        controller.startInvitation(first,false,true);idle()
        val id=ticket()
        assertTrue(controller.previewInvitation(id,server.updatedRealmLink));idle()
        val proof=controller.invitationPreview(id)
        assertEquals("https://id.example.invalid/realms/test",proof.getString("previousIssuer"))
        assertEquals("https://id.example.invalid/realms/member",proof.getString("issuer"))
        val firstApproval=proof.getString("realmConfirmation")
        assertTrue(runCatching {controller.startInvitation(id,false,true)}.isFailure)
        assertTrue(runCatching {controller.startInvitation(id,false)}.isFailure)
        assertFalse(controller.confirmRealmChange(ticket(),firstApproval))
        assertFalse(controller.confirmRealmChange(id,Identity.random()))
        // Even a duplicate client ticket cannot make a former review current.
        assertTrue(controller.previewInvitation(id,server.updatedRealmLink));idle()
        assertFalse(controller.confirmRealmChange(id,firstApproval))
        val current=controller.invitationPreview(id).getString("realmConfirmation")
        assertTrue(controller.confirmRealmChange(id,current));idle()
        assertFalse(controller.confirmRealmChange(id,current))
        val saved=controller.accountStatus()
        assertEquals(id,saved.getString("profileTicket"))
        assertTrue(saved.getBoolean("profilePanel"))
        assertFalse(saved.getBoolean("browserReady"))
        assertEquals(LoginIntent(),journal.snapshot())
        controller.recover();idle()
        val same=ticket()
        assertTrue(controller.previewInvitation(same,server.updatedRealmLink));idle()
        assertFalse(controller.invitationPreview(same).has("previousIssuer"))
        assertTrue(controller.invitationPreview(same).getBoolean("profile"))
        assertTrue(server.paths.isEmpty())
    }

    @Test fun profileSaveLeavesLoginUntouchedAndCannotConsumeAnInvitationAsProfile()=fixture {server,controller,journal,_->
        val before=journal.snapshot()
        val id=UUID.randomUUID().toString().replace("-","")
        assertTrue(controller.previewInvitation(id,server.link))
        until{!controller.status().getBoolean("busy")}
        assertTrue(runCatching {controller.startInvitation(id,false,true)}.isFailure)
        assertTrue(controller.previewInvitation(id,server.serviceLink))
        until{!controller.status().getBoolean("busy")}
        controller.startInvitation(id,false,true)
        until{!controller.status().getBoolean("busy")}
        assertEquals(before,journal.snapshot())
        assertEquals(id,controller.accountStatus().getString("profileTicket"))
        assertFalse(controller.status().has("profileTicket"))
        assertFalse(controller.requestPortal(id,before.generation))
        controller.recover()
        until{!controller.status().getBoolean("busy")}
        assertTrue(controller.accountStatus().getBoolean("profileReady"))
        controller.start(before.generation)
        until{!controller.status().getBoolean("busy")}
        assertEquals(LoginPhase.BROWSER,journal.snapshot().phase)
        assertTrue(server.paths.isEmpty())
    }

    @Test fun signedServiceCanPrepareKeycloakWithoutClaimingTheInvitation()=fixture {server,controller,journal,_->
        val id=UUID.randomUUID().toString().replace("-","");assertTrue(controller.previewInvitation(id,server.link));until{!controller.status().getBoolean("busy")}
        controller.startInvitation(id,false);until{!controller.status().getBoolean("busy")}
        val state=journal.snapshot();assertEquals(LoginPhase.BROWSER,state.phase);assertEquals("oidc",state.method)
        assertTrue(controller.browserUrl(state.generation).startsWith("https://id.example.invalid/realms/test/protocol/openid-connect/auth?"))
        assertTrue(server.paths.isEmpty());assertFalse(server.completed)
    }

    @Test fun expiredManualApprovalRequiresActionInsteadOfPollingForever()=fixture {server,controller,journal,_->
        val id=UUID.randomUUID().toString().replace("-","");assertTrue(controller.previewInvitation(id,server.link));until{!controller.status().getBoolean("busy")}
        server.publicationError="reauthentication_required";controller.startInvitation(id);until{!controller.status().getBoolean("busy")}
        val state=journal.snapshot();assertEquals(LoginPhase.NEEDS_REAUTH,state.phase);assertFalse(controller.pollProvisioning(state.generation));assertFalse(server.completed)
    }

}
