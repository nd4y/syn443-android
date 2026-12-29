package io.syn443.identity

import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64

class AdminControlTest {
    @Test fun threeReadActionsBindExactSignedOriginBodyAccessTokenAndFreshDpopProofs() {
        val f=AdminControlFixture();val session=f.login();val oauth=f.oauth.calls.size
        val page=f.client.listDevices("",session,IdentityScope())
        assertEquals(f.lastWire,page.wireJson());assertEquals(f.device,page.devices.single().device)
        assertEquals(4L,page.devices.single().policyRevision);assertEquals(2L,page.devices.single().desiredRevision)
        val report=page.devices.single().report
        assertEquals("reported",report.state);assertEquals(4L,report.policyRevision);assertEquals(4L,report.activePolicyRevision)
        assertEquals("committed",report.outcome);assertTrue(report.receivedAtMs>0)
        val config=f.client.deviceConfiguration(f.device,session,IdentityScope())
        assertEquals(f.lastWire,config.wireJson());assertEquals("wifi",config.mode);assertEquals(2L,config.revision)
        assertEquals(4L,config.policyRevision);assertEquals("assigned",config.state);assertEquals("matches_desired",config.publicationSource)
        assertEquals("reported",checkNotNull(config.activation).state)
        val runtime=f.client.deviceRuntime(f.device,session,IdentityScope())
        assertEquals(f.lastWire,runtime.wireJson());assertEquals("recent",runtime.state)
        val runtimeReport=checkNotNull(runtime.report)
        assertEquals("online",runtimeReport.sample.phase);assertTrue(runtimeReport.receivedAtMs>0)
        f.client.listDevices("",session,IdentityScope())
        assertEquals(listOf("configuration.devices.list","configuration.inventory.get","configuration.runtime.get","configuration.devices.list"),
            f.calls.map {Identity.objectJSON(checkNotNull(it.body).decodeToString()).getValue("action").jsonPrimitive.content})
        f.calls.forEach {f.verify(it,session)}
        assertEquals(f.calls.size,f.calls.map {Identity.objectJSON(checkNotNull(it.body).decodeToString()).getValue("requestId").jsonPrimitive.content}.toSet().size)
        assertEquals(f.calls.size,f.calls.map {f.claims(it).getValue("jti").jsonPrimitive.content}.toSet().size)
        assertEquals(oauth,f.oauth.calls.size);assertTrue(session.available())
        assertFalse(page.reportExpiry);assertNull(page.devices.single().reportValidUntilMs);assertNull(config.reportTiming)
        val until=f.oauth.wall+60_000
        val listWire=f.page(expiry=JsonPrimitive(true),until=JsonPrimitive(until))
        f.handler={f.reply(listWire)}
        val timed=f.client.listDevices("synthetic-a",session,IdentityScope(),"Syn",includeReportExpiry=true)
        assertTrue(timed.reportExpiry);assertEquals(until,checkNotNull(timed.devices.single().reportValidUntilMs))
        assertEquals(listWire,timed.wireJson())
        f.verify(f.calls.last(),session,"synthetic-a","Syn",includeReportExpiry=true)
        val cardWire=" \n"+f.timedConfiguration(f.timing(until))+"\n "
        f.handler={f.reply(cardWire)}
        val card=f.client.deviceConfiguration(f.device,session,IdentityScope(),includeReportExpiry=true)
        val timing=checkNotNull(card.reportTiming)
        assertEquals(cardWire,card.wireJson());assertTrue(card.wireJson().contains("opaqueNested"))
        assertEquals(f.oauth.wall,timing.observedAtMs);assertEquals(until,timing.validUntilMs)
        assertFalse(timing.toString().contains(until.toString()))
        f.verify(f.calls.last(),session,includeReportExpiry=true)
        assertThrows(IllegalArgumentException::class.java) {
            AdminControl.request(AdminControl.Read.RUNTIME,f.device,includeReportExpiry=true)
        }
        for(read in listOf(AdminControl.Read.DEVICES,AdminControl.Read.CONFIGURATION,AdminControl.Read.USERS)) {
            assertThrows(IllegalArgumentException::class.java) {
                AdminControl.request(read,if(read==AdminControl.Read.USERS)"" else f.device,includeSelectedRoute=true)
            }
        }
        assertThrows(UnsupportedOperationException::class.java){(page.devices as MutableList<*>).clear()}
        for(view in listOf(page,page.devices.single(),report,config,runtime,checkNotNull(runtime.report))) {
            assertFalse(view.toString().contains(f.device));assertTrue(view.toString().contains("[redacted]"))
        }
        verifyDiagnosticRequests(f,session)
        verifyRevocationRequests(f,session)
        verifyRevocationApply(f,session)
        assertEquals(oauth,f.oauth.calls.size);assertTrue(session.available())
    }

    private fun verifyRevocationApply(f:AdminControlFixture,session:AdminSession) {
        val consumed=f.review(session).consume(f.client,session)
        assertEquals("AdminRevocationReview([redacted])",consumed.toString())
        val checked=f.review(session)
        val read=f.calls.last()
        assertNotEquals(consumed.requestId,f.requestId(read))
        val reviewId=f.requestId(read)
        assertFalse(checked.wireJson().contains(reviewId))
        assertEquals(f.oauth.elapsed+179_000L,checked.reviewUntilElapsedMs)
        val before=f.calls.size
        val signed=f.signatures
        fun duplicate()=AdminAuthFixture.failure(AdminFailure.CANCELLED) {
            f.client.applyRevocation(checked,f.device,session,IdentityScope())
        }
        f.signHook={f.signHook=null;duplicate()}
        f.beforeWrite={assertTrue(it.hasDispatchCheck);it.admitRequestWrite()}
        f.handler={call->f.reply((" \n"+f.revocationReceipt(call)).padEnd(1024))}
        val result=f.client.applyRevocation(checked,f.device,session,IdentityScope())
        f.beforeWrite=null
        assertEquals(f.device,result.device);assertEquals(f.oauth.wall,result.recordedAtMs)
        assertEquals("AdminRevocationReceipt([redacted])",result.toString())
        assertEquals(0L,checked.reviewUntilElapsedMs)
        duplicate()
        assertEquals(before+1,f.calls.size);assertEquals(signed+1,f.signatures)
        val call=f.calls.last()
        f.verify(call,session,reviewRequestId=reviewId)
        assertNotEquals(reviewId,f.requestId(call))
        assertNotEquals(f.claims(read).getValue("jti"),f.claims(call).getValue("jti"))
        assertEquals("no-store",call.headers["Cache-Control"])
        assertThrows(IllegalArgumentException::class.java) {
            AdminControl.revocationBody(f.device,f.device,reviewId,reviewId)
        }
        assertThrows(IllegalArgumentException::class.java) {
            AdminControl.request(AdminControl.Read.CONFIGURATION,f.device,reviewRequestId=reviewId)
        }
    }

    private fun verifyRevocationRequests(f:AdminControlFixture,session:AdminSession) {
        val peers=listOf("untracked","never_issued","managed","pending","blocked","confirmed")
        for(access in listOf("active","revoked"))for(peer in peers) {
            if(access=="revoked" && peer=="managed")continue
            val observed=if(access=="active")f.oauth.wall-7 else f.oauth.wall+1_000
            val wire=(" \n"+f.revocation(access,peer,observed)+"\n").padEnd(1024)
            val before=f.calls.size
            f.handler={f.reply(wire)}
            val status=f.client.revocationStatus(f.device,session,IdentityScope())
            assertEquals(f.device,status.device);assertEquals(access,status.controlAccess)
            assertEquals(peer,status.netbirdPeer);assertEquals("unsupported",status.proxyRevocation)
            assertEquals(observed,status.observedAtMs);assertEquals(wire,status.wireJson())
            assertEquals("AdminRevocationStatus([redacted])",status.toString())
            if(access=="active")assertTrue(status.reviewUntilElapsedMs in (f.oauth.elapsed+1)..(f.oauth.elapsed+179_000))
            else assertEquals(0L,status.reviewUntilElapsedMs)
            val call=f.calls.drop(before).single()
            val envelope=Identity.objectJSON(checkNotNull(call.body).decodeToString())
            assertEquals(JsonPrimitive("configuration.revocation.get"),envelope.getValue("action"))
            assertEquals("no-store",call.headers["Cache-Control"])
            f.verify(call,session)
        }
        assertEquals(f.calls.size,f.calls.map {f.claims(it).getValue("jti")}.toSet().size)
        assertEquals(f.calls.size,f.calls.map {Identity.objectJSON(checkNotNull(it.body).decodeToString()).getValue("requestId")}.toSet().size)
        val before=f.calls.size;val signatures=f.signatures
        for(id in listOf("","bad/device","x".repeat(65))) {
            AdminAuthFixture.failure(AdminFailure.INVALID_REPLY){f.client.revocationStatus(id,session,IdentityScope())}
        }
        assertEquals(before,f.calls.size);assertEquals(signatures,f.signatures)
    }

    private fun verifyDiagnosticRequests(f:AdminControlFixture,session:AdminSession) {
        val offset=f.calls.size
        val now=f.oauth.wall
        val windowWire=(" \n"+f.diagnosticWindow()+"\n").padEnd(1024)
        f.handler={f.reply(windowWire)}
        val window=f.client.diagnosticWindow(f.device,session,IdentityScope())
        assertEquals(windowWire,window.wireJson());assertEquals("requested",window.state)
        assertEquals(f.device,window.device);assertEquals(f.diagnosticId,window.windowId)
        assertEquals(now-1_234,window.requestedAtMs);assertEquals(now+58_766,window.expiresAtMs)
        assertEquals(now+1_000,window.observedAtMs)
        val resultWire=(" \n"+f.diagnosticResult()+"\n").padEnd(1024)
        f.handler={f.reply(resultWire)}
        val result=checkNotNull(f.client.diagnosticResult(f.device,window,session,IdentityScope()))
        assertEquals(resultWire,result.wireJson());assertEquals(now,result.receivedAtMs)
        assertEquals(now+1_000,result.observedAtMs)
        assertEquals(window.device,result.device);assertEquals(window.windowId,result.windowId)
        assertEquals("AdminDiagnosticWindow([redacted])",window.toString())
        assertEquals("AdminDiagnosticResult([redacted])",result.toString())
        val pair=f.calls.drop(offset)
        assertEquals(listOf("diagnostics.window.get","diagnostics.window.result.read"),
            pair.map {Identity.objectJSON(checkNotNull(it.body).decodeToString()).getValue("action").jsonPrimitive.content})
        f.verify(pair.first(),session);f.verify(pair.last(),session,windowId=f.diagnosticId)
        assertEquals(f.calls.size,f.calls.map {f.claims(it).getValue("jti")}.toSet().size)
        assertEquals(f.calls.size,f.calls.map {Identity.objectJSON(checkNotNull(it.body).decodeToString()).getValue("requestId")}.toSet().size)
        for(state in listOf("canceled","none")) {
            f.handler={f.reply(f.diagnosticWindow(state=state))}
            val blocked=f.client.diagnosticWindow(f.device,session,IdentityScope())
            assertEquals(state,blocked.state)
            if(state=="none") {
                assertEquals("",blocked.windowId);assertEquals(0L,blocked.requestedAtMs);assertEquals(0L,blocked.expiresAtMs)
            }
            val before=f.calls.size;val signatures=f.signatures
            AdminAuthFixture.failure(AdminFailure.INVALID_REPLY) {
                f.client.diagnosticResult(f.device,blocked,session,IdentityScope())
            }
            assertEquals(before,f.calls.size);assertEquals(signatures,f.signatures)
        }
        val before=f.calls.size;val signatures=f.signatures
        AdminAuthFixture.failure(AdminFailure.INVALID_REPLY){f.client.diagnosticResult("other",window,session,IdentityScope())}
        AdminAuthFixture.failure(AdminFailure.INVALID_REPLY){f.client.diagnosticWindow("",session,IdentityScope())}
        assertEquals(before,f.calls.size);assertEquals(signatures,f.signatures)
    }

    @Test fun paginationRequiresAtMostThirtyTwoUniqueOrderedDevicesAndExactContinuation() {
        val f=AdminControlFixture();val session=f.login()
        val ids=(0 until 32).map {"synthetic-"+it.toString().padStart(2,'0')}
        f.handler={f.reply(f.page(ids,ids.last()))}
        assertEquals(32,f.client.listDevices("",session,IdentityScope()).devices.size)
        f.handler={f.reply(f.page(emptyList()))}
        assertTrue(f.client.listDevices(ids.last(),session,IdentityScope()).devices.isEmpty())
        val invalid=listOf(f.page(ids+"synthetic-32"),f.page(listOf("b","a")),f.page(listOf("a","a")),
            f.page(listOf("a"),"a"),f.page(ids,"foreign"),f.page(listOf("bad/id")),f.page(listOf("a")))
        for((index,wire) in invalid.withIndex()) {
            f.handler={f.reply(wire)}
            AdminAuthFixture.failure(AdminFailure.INVALID_REPLY){f.client.listDevices(if(index==6)"z" else "",session,IdentityScope())}
        }
        val count=f.calls.size
        for(invalidId in listOf("bad/id","x".repeat(65),"a?b","a\n")) {
            AdminAuthFixture.failure(AdminFailure.INVALID_REPLY){f.client.listDevices(invalidId,session,IdentityScope())}
            AdminAuthFixture.failure(AdminFailure.INVALID_REPLY){f.client.deviceRuntime(invalidId,session,IdentityScope())}
        }
        assertEquals(count,f.calls.size)

        val owners=(0..32).map {"z_A-"+it.toString().padStart(2,'0')+"x".repeat(36)+"A"}
        val cursor=owners[31]
        val firstWire=" \n"+f.users(owners.take(32),cursor)+"\n"
        f.handler={f.reply(firstWire)}
        val users=f.client.listUsers("",session,IdentityScope(),"Z_a-")
        assertEquals(firstWire,users.wireJson());assertEquals(f.oauth.wall,users.observedAtMs)
        assertEquals(owners.take(32),users.owners);assertEquals(cursor,users.next)
        assertThrows(UnsupportedOperationException::class.java){(users.owners as MutableList<*>).clear()}
        assertEquals("AdminUserPage([redacted])",users.toString())
        f.verify(f.calls.last(),session,prefix="Z_a-")
        assertEquals("configuration.users.list",Identity.objectJSON(checkNotNull(f.calls.last().body).decodeToString()).getValue("action").jsonPrimitive.content)
        f.handler={f.reply(f.users(owners.takeLast(1)))}
        val last=f.client.listUsers(users.next,session,IdentityScope(),owners.last().uppercase())
        assertEquals(owners.last(),last.owners.single());assertTrue(last.next.isEmpty())
        f.verify(f.calls.last(),session,cursor,owners.last().uppercase())
        f.handler={f.reply(f.users(emptyList()))}
        assertTrue(f.client.listUsers("",session,IdentityScope()).owners.isEmpty())
        f.verify(f.calls.last(),session)
        val invalidDigest=cursor.dropLast(1)+"B"
        val single=f.users(listOf(cursor))
        val badPages=listOf(f.users(owners),f.users(owners.take(2).reversed()),f.users(listOf(cursor,cursor)),
            f.users(listOf(cursor),cursor),f.users(owners.take(32),owners[30]),f.users(listOf(invalidDigest)),
            f.users(listOf("short")),f.changed(single,mapOf("observedAtMs" to JsonPrimitive(1))),
            f.changed(single,mapOf("total" to JsonPrimitive(1))),f.changed(single,mapOf("next" to JsonNull)),
            single.replace("\"owner\":","\"device\":1,\"owner\":"),single.replace("\"owner\":","\"owner\":1,\"owner\":"),
            f.page(),single.padEnd(4097))
        for(wire in badPages) {
            f.handler={f.reply(wire)}
            AdminAuthFixture.failure(AdminFailure.INVALID_REPLY){f.client.listUsers("",session,IdentityScope())}
        }
        f.handler={f.reply(single)}
        AdminAuthFixture.failure(AdminFailure.INVALID_REPLY){f.client.listUsers(cursor,session,IdentityScope())}
        AdminAuthFixture.failure(AdminFailure.INVALID_REPLY){f.client.listUsers("",session,IdentityScope(),"zBa")}
    }
    @Test fun deviceSearchBindsLiteralPrefixAndCursorInTheSignedBodyAndRejectsForeignRows() {
        val f=AdminControlFixture()
        val session=f.login()
        val prefix="Z_A"
        f.handler={f.reply(f.page(ids=listOf("z_a-02","z_a-03")))}
        val page=f.client.listDevices("z_a-01",session,IdentityScope(),prefix)
        assertEquals(listOf("z_a-02","z_a-03"),page.devices.map {it.device})
        f.verify(f.calls.single(),session,"z_a-01",prefix)
        f.handler={f.reply(f.page(ids=listOf("zBa")))}
        AdminAuthFixture.failure(AdminFailure.INVALID_REPLY) {f.client.listDevices("",session,IdentityScope(),prefix)}
        val before=f.calls.size
        listOf("%","x.y","x".repeat(65),"А").forEach {
            AdminAuthFixture.failure(AdminFailure.INVALID_REPLY) {f.client.listDevices("",session,IdentityScope(),it)}
        }
        assertEquals(before,f.calls.size)

        val owner=Identity.hash("synthetic-filtered-owner".toByteArray())
        val filtered=f.page(listOf("z_a-02"),expiry=JsonPrimitive(true),until=JsonPrimitive(f.oauth.wall+60_000))
        f.handler={f.reply(filtered)}
        val scoped=f.client.listDevices("z_a-01",session,IdentityScope(),prefix,includeReportExpiry=true,owner=owner)
        assertEquals(filtered,scoped.wireJson());assertTrue(scoped.reportExpiry)
        assertEquals("z_a-02",scoped.devices.single().device)
        f.verify(f.calls.last(),session,"z_a-01",prefix,includeReportExpiry=true,owner=owner)
        f.handler={f.reply(f.page(emptyList()))}
        assertTrue(f.client.listDevices("",session,IdentityScope(),owner=owner).devices.isEmpty())
        f.verify(f.calls.last(),session,owner=owner)
        f.handler={f.reply(filtered.replace("\"device\":","\"owner\":\"$owner\",\"device\":"))}
        AdminAuthFixture.failure(AdminFailure.INVALID_REPLY) {
            f.client.listDevices("",session,IdentityScope(),includeReportExpiry=true,owner=owner)
        }
        val sent=f.calls.size;val signed=f.signatures
        for(invalid in listOf("short",owner+"=",owner.dropLast(1)+"B",owner.dropLast(1)+"/")) {
            AdminAuthFixture.failure(AdminFailure.INVALID_REPLY){f.client.listUsers(invalid,session,IdentityScope())}
            AdminAuthFixture.failure(AdminFailure.INVALID_REPLY){f.client.listDevices("",session,IdentityScope(),owner=invalid)}
        }
        for(invalid in listOf("x".repeat(44),"ки","%","a/b")) {
            AdminAuthFixture.failure(AdminFailure.INVALID_REPLY){f.client.listUsers("",session,IdentityScope(),invalid)}
        }
        assertThrows(IllegalArgumentException::class.java){AdminControl.request(AdminControl.Read.USERS,"",includeReportExpiry=true)}
        assertThrows(IllegalArgumentException::class.java){AdminControl.request(AdminControl.Read.USERS,"",owner=owner)}
        assertEquals(sent,f.calls.size);assertEquals(signed,f.signatures)
    }
    @Test fun configurationPreservesTheEntireUtf8ReplyAndRejectsMismatchedOuterMetadata() {
        val f=AdminControlFixture();val session=f.login()
        val original=" \n"+f.configuration()+"\n "
        f.handler={f.reply(original)}
        val result=f.client.deviceConfiguration(f.device,session,IdentityScope())
        assertEquals(original,result.wireJson());assertTrue(result.wireJson().contains("синтетика"))
        assertTrue(result.wireJson().contains("opaqueNested"))
        for(changes in listOf(mapOf("device" to JsonPrimitive("foreign-device")),mapOf("currentRevision" to JsonPrimitive(3)),
            mapOf("revision" to JsonPrimitive(-1)),mapOf("hash" to JsonPrimitive("unsafe")),
            mapOf("historical" to JsonPrimitive(true)),mapOf("effective" to JsonNull),mapOf("unknown" to JsonPrimitive(true)))) {
            f.handler={f.reply(f.changed(f.configuration(),changes))}
            AdminAuthFixture.failure(AdminFailure.INVALID_REPLY){f.client.deviceConfiguration(f.device,session,IdentityScope())}
        }
        f.handler={f.reply(f.unassigned())}
        assertEquals("unassigned",f.client.deviceConfiguration(f.device,session,IdentityScope()).state)
        f.handler={f.reply(f.changed(f.configuration(),mapOf("state" to JsonPrimitive("expired"))))}
        assertEquals("expired",f.client.deviceConfiguration(f.device,session,IdentityScope()).state)
        f.handler={f.reply(f.page(report=JsonObject(f.activation()+mapOf("state" to JsonPrimitive("historical"),
            "policyRevision" to JsonPrimitive(9),"activePolicyRevision" to JsonPrimitive(9)))))}
        assertEquals(9L,f.client.listDevices("",session,IdentityScope()).devices.single().report.policyRevision)
        f.handler={f.reply(f.page(report=buildJsonObject {put("state","awaiting_report");put("activePolicyRevision",0)}))}
        assertEquals("awaiting_report",f.client.listDevices("",session,IdentityScope()).devices.single().report.state)

        val timed=JsonPrimitive(true)
        val future=JsonPrimitive(f.oauth.wall+60_000)
        val historical=JsonObject(f.activation()+("state" to JsonPrimitive("historical")))
        val pending=buildJsonObject {put("state","awaiting_report");put("activePolicyRevision",0)}
        fun list(wire:String,request:Boolean=true):AdminDevicePage {
            f.handler={f.reply(wire)}
            return f.client.listDevices("",session,IdentityScope(),includeReportExpiry=request)
        }
        fun card(wire:String,request:Boolean=true):AdminDeviceConfiguration {
            f.handler={f.reply(wire)}
            return f.client.deviceConfiguration(f.device,session,IdentityScope(),includeReportExpiry=request)
        }
        val count=f.calls.size
        assertFalse(list(f.page()).reportExpiry)
        assertNull(card(f.configuration()).reportTiming)
        assertEquals(count+2,f.calls.size) // Legacy successful snapshots require no second HTTP call.
        for(report in listOf(historical,pending)) {
            val row=list(f.page(report=report,expiry=timed)).devices.single()
            assertNull(row.reportValidUntilMs)
            AdminAuthFixture.failure(AdminFailure.INVALID_REPLY) {list(f.page(report=report,expiry=timed,until=future))}
            AdminAuthFixture.failure(AdminFailure.INVALID_REPLY) {card(f.timedConfiguration(f.timing(),report))}
        }
        val lower=f.oauth.wall+1
        for(until in listOf(lower,AdminControl.MAX_INTEGER)) {
            val page=list(f.page(expiry=timed,until=JsonPrimitive(until)))
            assertEquals(until,checkNotNull(page.devices.single().reportValidUntilMs))
            assertEquals(until,checkNotNull(card(f.timedConfiguration(f.timing(until))).reportTiming).validUntilMs)
        }
        val withExpiry=f.page(expiry=timed,until=future)
        val withTiming=f.timedConfiguration(f.timing())
        AdminAuthFixture.failure(AdminFailure.INVALID_REPLY) {list(withExpiry,request=false)}
        AdminAuthFixture.failure(AdminFailure.INVALID_REPLY) {card(withTiming,request=false)}
        for(bad in listOf(JsonPrimitive(f.oauth.wall),JsonPrimitive(f.oauth.wall-1),JsonPrimitive("1"),JsonNull,timed)) {
            AdminAuthFixture.failure(AdminFailure.INVALID_REPLY) {list(f.page(expiry=timed,until=bad))}
            val timing=JsonObject(f.timing()+("validUntilMs" to bad))
            AdminAuthFixture.failure(AdminFailure.INVALID_REPLY) {card(f.timedConfiguration(timing))}
        }
        for(wire in listOf(f.page(expiry=timed),f.page(until=future),f.page(expiry=JsonPrimitive(false)),
            f.page(expiry=JsonPrimitive("true"),until=future),f.page(expiry=JsonNull),
            withExpiry.replace(future.toString(),"9007199254740992"))) {
            AdminAuthFixture.failure(AdminFailure.INVALID_REPLY) {list(wire)}
        }
        for(timing in listOf(JsonNull,f.timing(observed=f.oauth.wall-60_000),
            JsonObject(f.timing()-"observedAtMs"),JsonObject(f.timing()+("extra" to timed)),
            JsonObject(f.timing()+("observedAtMs" to JsonPrimitive(f.oauth.wall.toString()))))) {
            AdminAuthFixture.failure(AdminFailure.INVALID_REPLY) {card(f.timedConfiguration(timing))}
        }
        AdminAuthFixture.failure(AdminFailure.INVALID_REPLY) {card(withTiming.replace(future.toString(),"9007199254740992"))}
        for((outcome,active) in listOf("committed" to 3,"degraded" to 0,"rolled_back" to 4,"rolled_back" to 5)) {
            val report=JsonObject(f.activation()+mapOf("outcome" to JsonPrimitive(outcome),"activePolicyRevision" to JsonPrimitive(active)))
            AdminAuthFixture.failure(AdminFailure.INVALID_REPLY) {list(f.page(report=report,expiry=timed,until=future))}
            AdminAuthFixture.failure(AdminFailure.INVALID_REPLY) {card(f.timedConfiguration(f.timing(),report))}
        }
        val rollback=JsonObject(f.activation()+mapOf("outcome" to JsonPrimitive("rolled_back"),"activePolicyRevision" to JsonPrimitive(0)))
        assertEquals(0L,list(f.page(report=rollback,expiry=timed,until=future)).devices.single().report.activePolicyRevision)
        assertEquals(0L,checkNotNull(card(f.timedConfiguration(f.timing(),rollback)).activation).activePolicyRevision)
    }
    @Test fun runtimeReadsValidateRequestedIdentityReportClockAndRecentStaleNoneSemantics() {
        val f=AdminControlFixture();val session=f.login()
        f.handler={f.reply(f.runtime("none"))}
        assertNull(f.client.deviceRuntime(f.device,session,IdentityScope()).report)
        f.handler={f.reply(f.runtime("stale"))}
        assertEquals("stale",f.client.deviceRuntime(f.device,session,IdentityScope()).state)
        for(wire in listOf(f.changed(f.runtime(),mapOf("device" to JsonPrimitive("foreign"))),
            f.changed(f.runtime(),mapOf("state" to JsonPrimitive("none"))),
            f.changed(f.runtime("none"),mapOf("state" to JsonPrimitive("recent"))),
            f.changed(f.runtime(),mapOf("report" to JsonNull)),
            f.runtime(reportChanges=mapOf("sampledAtMs" to JsonPrimitive(f.oauth.wall+31_000))),
            f.runtime(reportChanges=mapOf("engineKnown" to JsonPrimitive(false))),
            f.runtime(reportChanges=mapOf("sequence" to JsonPrimitive("1"))),
            f.changed(f.runtime(),mapOf("observedAtMs" to JsonPrimitive(f.oauth.wall+60_000))))) {
            f.handler={f.reply(wire)}
            AdminAuthFixture.failure(AdminFailure.INVALID_REPLY){f.client.deviceRuntime(f.device,session,IdentityScope())}
        }

        val now=f.oauth.wall
        val expiry="selectedRouteValidUntilMs"
        fun read(wire:String):AdminDeviceRuntime {
            val before=f.calls.size
            f.handler={f.reply(wire)}
            val result=f.client.deviceRuntime(f.device,session,IdentityScope(),includeSelectedRoute=true)
            f.verify(f.calls.drop(before).single(),session,includeSelectedRoute=true)
            assertEquals(wire,result.wireJson())
            return result
        }
        // Opting in is not a request for a mandatory observation. A missing
        // or expired selector still yields the ordinary v1 report or none.
        assertNull(read(f.runtime("none")).report)
        for(state in listOf("recent","stale")) {
            val plain=checkNotNull(read(f.runtime(state)).report)
            assertEquals(1,plain.version);assertNull(plain.selectedRoute)
        }
        val wire=f.routedRuntime()
        val routed=checkNotNull(read(" \n"+wire+"\n").report)
        assertEquals(2,routed.version);assertEquals(4L,routed.sample.policyRevision)
        val route=checkNotNull(routed.selectedRoute)
        assertEquals(0,route.selectorIndex);assertEquals(255,route.memberIndex)
        assertEquals(now-2_000,route.observedAtMs);assertEquals(now+58_000,route.validUntilMs)
        assertEquals("AdminSelectedRoute([redacted])",route.toString())
        assertEquals("AdminRuntimeReport([redacted])",routed.toString())
        val cutShort=f.routedRuntime(until=JsonPrimitive(now+1))
        assertEquals(now+1,checkNotNull(read(cutShort).report?.selectedRoute).validUntilMs)
        // The upper bound uses the earlier of receipt and observation.
        // The device sample may lead receipt by exactly 30 seconds.
        val ahead=f.selection(now+29_500)
        val skew=mapOf("sampledAtMs" to JsonPrimitive(now+29_500))
        val lead=f.routedRuntime(ahead,JsonPrimitive(now+59_500),skew)
        assertEquals(now+29_500,checkNotNull(read(lead).report?.selectedRoute).observedAtMs)
        val oldest=f.selection(now-59_999)
        val lastMs=f.routedRuntime(oldest,JsonPrimitive(now+1),mapOf("sampledAtMs" to JsonPrimitive(now+1)))
        assertEquals(now-59_999,checkNotNull(read(lastMs).report?.selectedRoute).observedAtMs)

        fun reject(raw:String,requested:Boolean=true) {
            val before=f.calls.size
            f.handler={f.reply(raw)}
            AdminAuthFixture.failure(AdminFailure.INVALID_REPLY) {
                f.client.deviceRuntime(f.device,session,IdentityScope(),includeSelectedRoute=requested)
            }
            assertEquals(before+1,f.calls.size)
        }
        reject(wire,requested=false)
        for(bad in listOf(
            f.changed(wire,mapOf("device" to JsonPrimitive("another-device"))),
            f.changed(wire,mapOf("state" to JsonPrimitive("stale"))),
            f.changed(wire,mapOf("unexpected" to JsonPrimitive(true))),
            f.changed(f.runtime("none"),mapOf(expiry to JsonPrimitive(now+1))),
            f.changed(f.runtime(),mapOf(expiry to JsonPrimitive(now+1))),
            f.runtime(reportChanges=mapOf("version" to JsonPrimitive(2),"selectedRoute" to f.selection())),
            f.changed(f.runtime(reportChanges=mapOf("version" to JsonPrimitive(2))),mapOf(expiry to JsonPrimitive(now+1))),
            f.routedRuntime(JsonNull),f.routedRuntime(JsonArray(emptyList())),
            f.routedRuntime(JsonObject(f.selection()-"selectorIndex")),
            f.routedRuntime(until=JsonNull),f.routedRuntime(until=JsonPrimitive((now+58_000).toString())),
            f.routedRuntime(until=JsonPrimitive(now)),f.routedRuntime(until=JsonPrimitive(now+58_001)),
            f.routedRuntime(ahead,JsonPrimitive(now+59_501),skew),
            f.routedRuntime(oldest,JsonPrimitive(now+1),mapOf("sampledAtMs" to JsonPrimitive(now+2))),
            f.routedRuntime(f.selection(now-999)),f.routedRuntime(f.selection(0)),
            wire.replace("\"memberIndex\":255","\"memberIndex\":255.0"),
            wire.replace("\"memberIndex\":255","\"memberIndex\":255,\"memberIndex\":255")
        ))reject(bad)
        for((field,value) in listOf(
            "version" to JsonPrimitive(1), "version" to JsonPrimitive(3), "version" to JsonPrimitive("2"),
            "phase" to JsonPrimitive("recovering"),"engineActive" to JsonPrimitive(false),
            "engineKnown" to JsonPrimitive(false),"policyRevision" to JsonPrimitive(0),
            "sampledAtMs" to JsonPrimitive(now+29_501),"receivedAtMs" to JsonPrimitive(now+1),
            "extra" to JsonPrimitive(false)
        ))reject(f.routedRuntime(reportChanges=mapOf(field to value)))
        for((field,value) in listOf(
            "selectorIndex" to JsonPrimitive(-1),"selectorIndex" to JsonPrimitive(256),
            "memberIndex" to JsonPrimitive(-1),"memberIndex" to JsonPrimitive(256),
            "memberIndex" to JsonPrimitive(0),"memberIndex" to JsonPrimitive("1"),
            "selectorIndex" to JsonPrimitive(false),"observedAtMs" to JsonPrimitive((now-2_000).toString()),
            "tag" to JsonPrimitive("synthetic")
        ))reject(f.routedRuntime(JsonObject(f.selection()+(field to value))))
    }
    @Test fun expiredAccessCannotUseAnOtherwiseLiveRefreshFamilyOrStartAHiddenRefresh() {
        val f=AdminControlFixture(lifetime=2_000_000);val session=f.login();val oauth=f.oauth.calls.size
        f.oauth.elapsed=session.accessUntilElapsedMs
        assertTrue(session.sessionUntilElapsedMs>f.oauth.elapsed);assertTrue(session.available())
        AdminAuthFixture.failure(AdminFailure.REAUTHENTICATE){f.client.listDevices("",session,IdentityScope())}
        assertTrue(f.calls.isEmpty());assertEquals(oauth,f.oauth.calls.size)
        f.oauth.elapsed=session.sessionUntilElapsedMs
        AdminAuthFixture.failure(AdminFailure.SESSION_EXPIRED){f.client.deviceConfiguration(f.device,session,IdentityScope())}
        assertTrue(f.calls.isEmpty())
    }
    @Test fun foreignKeyBootClockLogoutConsumedAndUnguardedOwnersCannotSendControlRequests() {
        for(mode in 0..5) {
            val f=AdminControlFixture();val session=f.login()
            when(mode) {
                0->f.publicOverride=AdminControlFixture.ec().public as ECPublicKey
                1->f.oauth.boot++
                2->f.oauth.elapsed--
                3->f.client.logout(session)
                4->assertTrue(session.consume())
                5->{f.oauth.elapsed=session.accessUntilElapsedMs-1000;f.signHook={f.oauth.elapsed=session.accessUntilElapsedMs}}
            }
            AdminAuthFixture.failure(if(mode==0)AdminFailure.INVALID_REPLY else AdminFailure.REAUTHENTICATE) {
                f.client.deviceRuntime(f.device,session,IdentityScope())
            }
            assertTrue(f.calls.isEmpty())
        }
        val f=AdminControlFixture();val session=f.login();val foreign=AdminControlFixture()
        foreign.client.discover(IdentityScope())
        AdminAuthFixture.failure(AdminFailure.INVALID_REPLY){foreign.client.listDevices("",session,IdentityScope())}
        assertTrue(foreign.calls.isEmpty())
        AdminAuthFixture.failure(AdminFailure.REAUTHENTICATE){f.oauth.client.listDevices("",session,IdentityScope())}
        assertTrue(f.calls.isEmpty())
    }
    @Test fun revokedTrustDuringSigningOrResponseCannotDispatchOrPublishARead() {
        val f=AdminControlFixture();val session=f.login();f.signHook={f.enabled=false}
        AdminAuthFixture.failure(AdminFailure.REAUTHENTICATE){f.client.deviceRuntime(f.device,session,IdentityScope())}
        assertTrue(f.calls.isEmpty());assertTrue(session.available())
        val late=AdminControlFixture();val current=late.login()
        late.handler={late.reply(late.runtime()).also {late.enabled=false}}
        AdminAuthFixture.failure(AdminFailure.REAUTHENTICATE){late.client.deviceRuntime(late.device,current,IdentityScope())}
        assertEquals(1,late.calls.size);assertTrue(current.available())
        verifyRevocationOwnership()
    }

    private fun verifyRevocationOwnership() {
        val f=AdminControlFixture()
        val session=f.login()
        val sameClaims=AdminSession(session.accessToken,session.refreshToken,session.subject,session.keyThumbprint,
            session.authority,session.bootCount,session.accessUntilElapsedMs,session.sessionUntilElapsedMs,
            session.time,session.originalNonce,session.family)
        val foreign=AdminControlFixture()
        fun refused(review:AdminRevocationStatus,reason:AdminFailure=AdminFailure.CANCELLED,
                    client:AdminProtocol=f.client,owner:AdminSession=session,id:String=f.device,
                    scope:IdentityScope=IdentityScope()) {
            val before=f.calls.size;val signatures=f.signatures
            AdminAuthFixture.failure(reason){client.applyRevocation(review,id,owner,scope)}
            assertEquals(before,f.calls.size);assertEquals(signatures,f.signatures)
            assertEquals(0L,review.reviewUntilElapsedMs)
        }
        // Reading the same five values from storage or from another process
        // does not recreate a live, single-use authorization to block a device.
        val issued=f.review(session)
        val copy=AdminRevocationStatus(issued.device,issued.controlAccess,issued.netbirdPeer,
            issued.proxyRevocation,issued.observedAtMs,issued.wireJson())
        assertEquals(issued.wireJson(),copy.wireJson())
        assertEquals("active",copy.controlAccess)
        assertEquals(0L,copy.reviewUntilElapsedMs)
        refused(copy)
        assertTrue(issued.reviewUntilElapsedMs>f.oauth.elapsed)
        val ticket=issued.consume(f.client,session)
        val invalid=AdminRevocationStatus(f.device,"revoked","pending","unsupported",
            issued.observedAtMs,f.revocation("revoked","pending",issued.observedAtMs),ticket)
        refused(invalid)
        refused(issued)
        refused(f.review(session),client=foreign.client)
        assertTrue(foreign.calls.isEmpty())
        refused(f.review(session),owner=sameClaims)
        val mismatch=f.review(session)
        refused(mismatch,AdminFailure.INVALID_CONFIGURATION,id=f.device+" ")
        refused(mismatch)
        refused(f.review(session),scope=IdentityScope().apply {cancel()})
        val revoked=f.review(session,"revoked","pending")
        assertEquals(0L,revoked.reviewUntilElapsedMs)
        refused(revoked)
        val prior=f.review(session)
        f.oauth.boot++
        refused(prior)
        f.oauth.boot--
        val duringSigning=f.review(session)
        val sent=f.calls.size
        f.signHook={f.enabled=false}
        AdminAuthFixture.failure(AdminFailure.REAUTHENTICATE) {
            f.client.applyRevocation(duringSigning,f.device,session,IdentityScope())
        }
        assertEquals(sent,f.calls.size)
        f.enabled=true;f.signHook=null
        val afterWrite=f.review(session)
        f.handler={call->f.reply(f.revocationReceipt(call)).also {session.retire()}}
        AdminAuthFixture.failure(AdminFailure.REAUTHENTICATE) {
            f.client.applyRevocation(afterWrite,f.device,session,IdentityScope())
        }
        assertEquals(0L,afterWrite.reviewUntilElapsedMs)
    }

    @Test fun cancellationAndLogoutDuringReadNeverPublishDataOrConsumeRefreshOwnership() {
        val f=AdminControlFixture();val session=f.login();val signed=f.signatures
        val cancelled=IdentityScope().apply {cancel()}
        AdminAuthFixture.failure(AdminFailure.CANCELLED){f.client.listDevices("",session,cancelled)}
        AdminAuthFixture.failure(AdminFailure.CANCELLED){f.client.listUsers("",session,cancelled)}
        assertTrue(f.calls.isEmpty());assertEquals(signed,f.signatures);assertTrue(session.available())
        val late=IdentityScope();f.handler={f.reply(f.runtime()).also {late.cancel()}}
        AdminAuthFixture.failure(AdminFailure.CANCELLED){f.client.deviceRuntime(f.device,session,late)}
        assertTrue(session.available())
        f.handler={f.reply(f.runtime()).also {f.client.logout(session)}}
        AdminAuthFixture.failure(AdminFailure.REAUTHENTICATE){f.client.deviceRuntime(f.device,session,IdentityScope())}
        assertFalse(session.available())

        for(route in listOf(false,true))for(mode in listOf("cancel","retired","expired","sign","write","logoutAtWrite","response")) {
            val owner=AdminControlFixture();val access=owner.login();val scope=IdentityScope()
            owner.beforeWrite={child->
                if(mode=="write" && owner.calls.size==1)owner.oauth.elapsed+=20_000
                if(mode=="logoutAtWrite" && owner.calls.size==1)owner.client.logout(access)
                child.admitRequestWrite()
            }
            owner.handler={
                if(owner.calls.size==1) {
                    when(mode) {
                        "cancel"->scope.cancel()
                        "retired"->owner.signHook={owner.client.logout(access)}
                        "expired"->owner.oauth.elapsed+=20_000
                        "sign"->owner.signHook={owner.oauth.elapsed+=20_000}
                        "response"->owner.oauth.elapsed+=10_000
                    }
                    owner.reply("""{"code":"catalog_invalid"}""",400)
                } else {
                    owner.oauth.elapsed+=10_001
                    owner.reply(if(route)owner.runtime() else owner.page())
                }
            }
            val reason=when(mode) {
                "cancel"->AdminFailure.CANCELLED
                "retired","logoutAtWrite"->AdminFailure.REAUTHENTICATE
                else->AdminFailure.INVALID_REPLY
            }
            AdminAuthFixture.failure(reason) {
                if(route)owner.client.deviceRuntime(owner.device,access,scope,includeSelectedRoute=true)
                else owner.client.listDevices("",access,scope,includeReportExpiry=true)
            }
            assertEquals(if(mode=="response")2 else 1,owner.calls.size)
        }
    }
    @Test fun finiteServerErrorsAndDpopNonceChallengesNeverRetryOrRotateTokens() {
        val f=AdminControlFixture();val session=f.login();val oauth=f.oauth.calls.size
        for((status,reason) in listOf(401 to AdminFailure.REAUTHENTICATE,403 to AdminFailure.ACCESS_DENIED,
            503 to AdminFailure.TRANSPORT,400 to AdminFailure.INVALID_REPLY,302 to AdminFailure.INVALID_REPLY,429 to AdminFailure.INVALID_REPLY)) {
            val count=f.calls.size
            f.handler={f.reply("""{"error":"use_dpop_nonce"}""",status,mapOf("dpop-nonce" to listOf("synthetic-control-nonce")))}
            AdminAuthFixture.failure(reason){f.client.listDevices("",session,IdentityScope())}
            assertEquals(count+1,f.calls.size);assertTrue(session.available());assertEquals(oauth,f.oauth.calls.size)
        }
        f.handler={throw DeliveryException(DeliveryFailure.TRANSPORT)}
        AdminAuthFixture.failure(AdminFailure.TRANSPORT){f.client.listDevices("",session,IdentityScope())}
        val failedRead=f.calls.size
        AdminAuthFixture.failure(AdminFailure.TRANSPORT) {
            f.client.deviceRuntime(f.device,session,IdentityScope(),includeSelectedRoute=true)
        }
        assertEquals(failedRead+1,f.calls.size)
        assertTrue(session.available())

        val unsupported="""{"code":"catalog_invalid"}"""
        for(configuration in listOf(false,true)) {
            val before=f.calls.size
            val wire=if(configuration)f.configuration() else f.page()
            // The schema error must not supply a clock or reuse the already consumed proof.
            f.handler={if(f.calls.size==before+1)f.reply(unsupported,400,at=f.oauth.wall+60_000) else f.reply(wire)}
            val result=if(configuration)f.client.deviceConfiguration(f.device,session,IdentityScope(),includeReportExpiry=true).wireJson()
                else f.client.listDevices("synthetic-a",session,IdentityScope(),"Syn",includeReportExpiry=true).wireJson()
            assertEquals(wire,result)
            val pair=f.calls.drop(before);assertEquals(2,pair.size)
            pair.forEachIndexed {index,call->f.verify(call,session,"synthetic-a","Syn",includeReportExpiry=index==0)}
            val requests=pair.map {Identity.objectJSON(checkNotNull(it.body).decodeToString())}
            assertEquals(requests.first().getValue("action"),requests.last().getValue("action"))
            assertNotEquals(requests.first().getValue("requestId"),requests.last().getValue("requestId"))
            assertNotEquals(f.claims(pair.first()).getValue("jti"),f.claims(pair.last()).getValue("jti"))
        }
        val runtimeStart=f.calls.size
        val plain=f.runtime()
        f.handler={if(f.calls.size==runtimeStart+1)f.reply(unsupported,400,at=f.oauth.wall+60_000) else f.reply(plain)}
        val fallback=f.client.deviceRuntime(f.device,session,IdentityScope(),includeSelectedRoute=true)
        assertEquals(plain,fallback.wireJson());assertNull(checkNotNull(fallback.report).selectedRoute)
        val reads=f.calls.drop(runtimeStart)
        assertEquals(2,reads.size)
        reads.forEachIndexed { index,call->f.verify(call,session,includeSelectedRoute=index==0) }
        val payloads=reads.map {Identity.objectJSON(checkNotNull(it.body).decodeToString())}
        assertTrue(payloads.all {it.getValue("action")==JsonPrimitive("configuration.runtime.get")})
        assertNotEquals(payloads.first().getValue("requestId"),payloads.last().getValue("requestId"))
        assertNotEquals(f.claims(reads.first()).getValue("jti"),f.claims(reads.last()).getValue("jti"))
        // No third call, and a compatibility read must not accept a v2
        // selector that was never requested in that signed body.
        for(second in listOf(f.reply(unsupported,400),f.reply(f.routedRuntime()))) {
            val before=f.calls.size
            f.handler={if(f.calls.size==before+1)f.reply(unsupported,400) else second}
            AdminAuthFixture.failure(AdminFailure.INVALID_REPLY) {
                f.client.deviceRuntime(f.device,session,IdentityScope(),includeSelectedRoute=true)
            }
            assertEquals(before+2,f.calls.size)
        }
        fun noRepeat(reply:Reply,reason:AdminFailure=AdminFailure.INVALID_REPLY,request:Boolean=true) {
            val before=f.calls.size
            f.handler={reply}
            AdminAuthFixture.failure(reason){f.client.listDevices("",session,IdentityScope(),includeReportExpiry=request)}
            assertEquals(before+1,f.calls.size)
            AdminAuthFixture.failure(reason){f.client.deviceRuntime(f.device,session,IdentityScope(),includeSelectedRoute=request)}
            assertEquals(before+2,f.calls.size)
        }
        val selected=Identity.hash("synthetic-owner-for-compatibility".toByteArray())
        for(response in listOf(f.reply(unsupported,400),f.reply(f.page()))) {
            val before=f.calls.size
            f.handler={response}
            AdminAuthFixture.failure(AdminFailure.INVALID_REPLY) {
                f.client.listDevices("synthetic-a",session,IdentityScope(),"Syn",includeReportExpiry=true,owner=selected)
            }
            f.verify(f.calls.drop(before).single(),session,"synthetic-a","Syn",includeReportExpiry=true,owner=selected)
        }
        val usersBefore=f.calls.size
        f.handler={f.reply(unsupported,400)}
        AdminAuthFixture.failure(AdminFailure.INVALID_REPLY){f.client.listUsers("",session,IdentityScope())}
        f.verify(f.calls.drop(usersBefore).single(),session)
        noRepeat(f.reply(unsupported,400),request=false)
        noRepeat(f.reply(unsupported,400,mapOf("DPoP-Nonce" to listOf("synthetic-control-nonce"))))
        noRepeat(f.reply(unsupported,400,mapOf("content-type" to listOf("text/plain"))))
        noRepeat(f.reply("""{"code":"catalog_invalid","extra":1}""",400))
        noRepeat(f.reply("""{"code":"catalog_invalid","code":"catalog_invalid"}""",400))
        noRepeat(f.reply("""{"code":"catalog_denied"}""",400))
        noRepeat(f.reply(unsupported,401),AdminFailure.REAUTHENTICATE)
        noRepeat(f.reply(unsupported,403),AdminFailure.ACCESS_DENIED)
        noRepeat(f.reply("""{"code":"catalog_reauthentication_required"}""",403),AdminFailure.REAUTHENTICATE)
        noRepeat(f.reply(unsupported,429))
        noRepeat(f.reply(unsupported,503),AdminFailure.TRANSPORT)
        noRepeat(f.reply(unsupported))
        noRepeat(f.reply(f.page(expiry=JsonPrimitive(true))))
        for(second in listOf(f.reply(unsupported,400),f.reply(f.page(expiry=JsonPrimitive(true),until=JsonPrimitive(f.oauth.wall+1))))) {
            val before=f.calls.size
            f.handler={if(f.calls.size==before+1)f.reply(unsupported,400) else second}
            AdminAuthFixture.failure(AdminFailure.INVALID_REPLY){f.client.listDevices("",session,IdentityScope(),includeReportExpiry=true)}
            assertEquals(before+2,f.calls.size)
        }
        assertEquals(oauth,f.oauth.calls.size);assertTrue(session.available())
        verifyDiagnosticDenials(f,session)
        verifyRevocationDenials(f,session)
        verifyRevocationApplyFailures(f,session)
        assertEquals(oauth,f.oauth.calls.size);assertTrue(session.available())
    }

    private fun verifyRevocationApplyFailures(f:AdminControlFixture,session:AdminSession) {
        fun attempt(reason:AdminFailure,scope:IdentityScope=IdentityScope(),respond:(AdminControlFixture.Call)->Reply) {
            val status=f.review(session)
            val read=f.requestId(f.calls.last())
            f.handler=respond
            val before=f.calls.size
            AdminAuthFixture.failure(reason){f.client.applyRevocation(status,f.device,session,scope)}
            AdminAuthFixture.failure(AdminFailure.CANCELLED){f.client.applyRevocation(status,f.device,session,IdentityScope())}
            assertEquals(before+1,f.calls.size)
            f.verify(f.calls.last(),session,reviewRequestId=read)
        }
        for((status,code,reason) in listOf(
            Triple(401,"catalog_denied",AdminFailure.REAUTHENTICATE),
            Triple(403,"catalog_reauthentication_required",AdminFailure.REAUTHENTICATE),
            Triple(403,"catalog_denied",AdminFailure.ACCESS_DENIED),
            Triple(403,"other",AdminFailure.ACCESS_DENIED),
            Triple(400,"catalog_invalid",AdminFailure.INVALID_CONFIGURATION),
            Triple(409,"catalog_revision_conflict",AdminFailure.CONFLICT),
            Triple(409,"other",AdminFailure.INVALID_REPLY),
            Triple(429,"catalog_quota",AdminFailure.LIMITED),
            Triple(503,"catalog_unavailable",AdminFailure.TRANSPORT)
        ))attempt(reason){f.reply("""{"code":"$code"}""",status)}
        attempt(AdminFailure.REAUTHENTICATE){f.reply("{}",401,mapOf("DPoP-Nonce" to listOf("synthetic-nonce")))}
        val cancelled=IdentityScope()
        attempt(AdminFailure.CANCELLED,cancelled){call->cancelled.cancel();f.reply(f.revocationReceipt(call))}
        // A server commit can outlive its response. Recover by one explicit read only.
        attempt(AdminFailure.TRANSPORT){throw DeliveryException(DeliveryFailure.EOF)}
        val before=f.calls.size
        val verified=f.review(session,"revoked","pending")
        assertEquals("revoked",verified.controlAccess);assertEquals(0L,verified.reviewUntilElapsedMs)
        assertEquals(before+1,f.calls.size);f.verify(f.calls.last(),session)
    }

    private fun verifyRevocationDenials(f:AdminControlFixture,session:AdminSession) {
        val invalid="""{"code":"catalog_invalid"}"""
        for((reply,reason) in listOf(
            f.reply("""{"code":"catalog_denied"}""",403) to AdminFailure.ACCESS_DENIED,
            f.reply("""{"code":"catalog_reauthentication_required"}""",403) to AdminFailure.REAUTHENTICATE,
            f.reply(invalid,401) to AdminFailure.REAUTHENTICATE,
            f.reply(invalid,400) to AdminFailure.INVALID_REPLY,
            f.reply(invalid,400,mapOf("DPoP-Nonce" to listOf("synthetic-nonce"))) to AdminFailure.INVALID_REPLY,
            f.reply("""{"code":"diagnostic_result_unavailable"}""",404) to AdminFailure.INVALID_REPLY,
            f.reply(invalid,503) to AdminFailure.TRANSPORT
        )) {
            f.handler={reply};val before=f.calls.size
            AdminAuthFixture.failure(reason){f.client.revocationStatus(f.device,session,IdentityScope())}
            assertEquals(before+1,f.calls.size)
        }
        val canceled=IdentityScope()
        f.handler={canceled.cancel();f.reply(f.revocation())}
        AdminAuthFixture.failure(AdminFailure.CANCELLED){f.client.revocationStatus(f.device,session,canceled)}
    }

    private fun verifyDiagnosticDenials(f:AdminControlFixture,session:AdminSession) {
        f.handler={f.reply(f.diagnosticWindow())}
        val window=f.client.diagnosticWindow(f.device,session,IdentityScope())
        val unavailable="""{"code":"diagnostic_result_unavailable"}"""
        f.handler={f.reply(unavailable+"\n",404)}
        val before404=f.calls.size
        assertNull(f.client.diagnosticResult(f.device,window,session,IdentityScope()))
        assertEquals(before404+1,f.calls.size)
        AdminAuthFixture.failure(AdminFailure.INVALID_REPLY){f.client.diagnosticWindow(f.device,session,IdentityScope())}
        for((reply,reason) in listOf(
            f.reply("""{"code":"catalog_reauthentication_required"}""",403) to AdminFailure.REAUTHENTICATE,
            f.reply("""{"code":"catalog_denied"}""",403) to AdminFailure.ACCESS_DENIED,
            f.reply(unavailable,403) to AdminFailure.ACCESS_DENIED,
            f.reply(unavailable,401) to AdminFailure.REAUTHENTICATE,
            f.reply(unavailable,503) to AdminFailure.TRANSPORT,
            f.reply("""{"code":"catalog_invalid"}""",400) to AdminFailure.INVALID_REPLY
        )) {
            f.handler={reply};val before=f.calls.size
            AdminAuthFixture.failure(reason){f.client.diagnosticWindow(f.device,session,IdentityScope())}
            AdminAuthFixture.failure(reason){f.client.diagnosticResult(f.device,window,session,IdentityScope())}
            assertEquals(before+2,f.calls.size)
        }
        for(reply in listOf(
            f.reply(unavailable),f.reply("""{"code":"unknown"}""",404),
            f.reply("""{"code":"diagnostic_result_unavailable","other":null}""",404),
            f.reply("""{"code":"diagnostic_result_unavailable","code":"diagnostic_result_unavailable"}""",404),
            f.reply(unavailable,404,mapOf("DPoP-Nonce" to listOf("synthetic-control-nonce"))),
            f.reply(unavailable,404,mapOf("content-type" to listOf("text/html"))),
            f.reply(unavailable,404,at=f.oauth.wall-60_000)
        )) {
            f.handler={reply};val before=f.calls.size
            AdminAuthFixture.failure(AdminFailure.INVALID_REPLY){f.client.diagnosticResult(f.device,window,session,IdentityScope())}
            assertEquals(before+1,f.calls.size)
        }
        val canceled=IdentityScope()
        f.handler={canceled.cancel();f.reply(unavailable,404)}
        AdminAuthFixture.failure(AdminFailure.CANCELLED){f.client.diagnosticResult(f.device,window,session,canceled)}
    }

    @Test fun replyBoundsDuplicateJsonWrongContentAndStaleDatesCannotReachThePrivateMailbox() {
        val f=AdminControlFixture();val session=f.login()
        val cases=listOf(f.reply("x".repeat(32_769)),f.reply(""),f.reply("[]"),
            f.reply("""{"devices":[],"devices":[],"next":"","observedAtMs":${f.oauth.wall}}"""),
            f.reply(f.page(),headers=mapOf("content-type" to listOf("text/html"))),
            f.reply(f.page(),at=f.oauth.wall-60_000))
        for(reply in cases) {
            f.handler={reply}
            AdminAuthFixture.failure(AdminFailure.INVALID_REPLY){f.client.listDevices("",session,IdentityScope())}
        }
        f.handler={f.reply("x".repeat(524_289))}
        AdminAuthFixture.failure(AdminFailure.INVALID_REPLY){f.client.deviceConfiguration(f.device,session,IdentityScope())}
        f.handler={f.reply("x".repeat(4097))}
        AdminAuthFixture.failure(AdminFailure.INVALID_REPLY){f.client.deviceRuntime(f.device,session,IdentityScope())}
        verifyDiagnosticBounds(f,session)
        verifyRevocationBounds(f,session)
        verifyRevocationReceiptBounds(f,session)
    }

    private fun verifyRevocationReceiptBounds(f:AdminControlFixture,session:AdminSession) {
        fun bad(make:(AdminControlFixture.Call)->Reply) {
            val status=f.review(session);val before=f.calls.size
            f.handler=make
            AdminAuthFixture.failure(AdminFailure.INVALID_REPLY){f.client.applyRevocation(status,f.device,session,IdentityScope())}
            assertEquals(before+1,f.calls.size);assertEquals(0L,status.reviewUntilElapsedMs)
        }
        for((name,wrong) in listOf(
            "device" to JsonPrimitive("other"),"requestId" to JsonPrimitive(Identity.random()),
            "controlAccess" to JsonPrimitive("active"),"proxyRevocation" to JsonPrimitive("confirmed"),
            "extra" to JsonPrimitive(true),"recordedAtMs" to JsonNull,"recordedAtMs" to JsonPrimitive(0),
            "recordedAtMs" to JsonPrimitive(f.oauth.wall.toString()),"recordedAtMs" to JsonPrimitive(f.oauth.wall-1),
            "recordedAtMs" to JsonPrimitive(f.oauth.wall+1_001),"recordedAtMs" to JsonPrimitive(9_007_199_254_740_992L)
        ))bad {call->f.reply(JsonObject(Identity.objectJSON(f.revocationReceipt(call))+(name to wrong)).toString())}
        bad {call->f.reply(f.revocationReceipt(call).padEnd(1025))}
        bad {call->f.reply(f.revocationReceipt(call).replaceFirst("{","{\"controlAccess\":\"revoked\","))}
        bad {call->f.reply(f.revocationReceipt(call),202)}
        bad {call->f.reply(f.revocationReceipt(call),headers=mapOf("DPoP-Nonce" to listOf("challenge")))}
        bad {call->f.reply(f.revocationReceipt(call),headers=mapOf("content-type" to listOf("text/plain")))}
        bad {call->f.reply(f.revocationReceipt(call),headers=mapOf("date" to listOf("invalid")))}
    }

    private fun verifyRevocationBounds(f:AdminControlFixture,session:AdminSession) {
        // Exercise the exact integer limit separately from the shorter HTTP Date range.
        val maximum=9_007_199_254_740_991L
        for((id,at) in listOf("_" to 1L,("A-_"+"x".repeat(61)) to maximum)) {
            val wire=f.revocation(id=id,at=at)
            val value=AdminControl.objectReply(wire,AdminControl.Read.REVOCATION)
            val status=AdminControl.revocationStatus(value,id,TimeWindow(at,at),wire)
            assertEquals(id,status.device);assertEquals(at,status.observedAtMs)
            assertEquals(0L,status.reviewUntilElapsedMs)
            AdminAuthFixture.failure(AdminFailure.CANCELLED){f.client.applyRevocation(status,id,session,IdentityScope())}
        }
        val raw=f.revocation()
        val document=Identity.objectJSON(raw)
        val stamp=f.oauth.wall
        assertEquals(stamp,AdminControl.revocationStatus(document,f.device,TimeWindow(stamp+30_000,stamp+31_000),raw).observedAtMs)
        assertTrue(runCatching {AdminControl.revocationStatus(document,f.device,TimeWindow(stamp+30_001,stamp+31_000),raw)}.isFailure)
        fun change(field:String,value:JsonElement)=f.changed(raw,mapOf(field to value))
        val bad=document.keys.map {Canonical.encode(JsonObject(document-it))}+listOf(
            raw.padEnd(1025),raw.replaceFirst("{","{\"proxyRevocation\":\"unsupported\","),
            change("device",JsonPrimitive("other")),change("device",JsonNull),
            change("controlAccess",JsonPrimitive("denied")),change("controlAccess",JsonPrimitive(true)),
            change("netbirdPeer",JsonPrimitive("unknown")),change("netbirdPeer",JsonPrimitive(1)),
            change("netBirdPeer",JsonPrimitive("confirmed")),change("proxyRevocation",JsonPrimitive("confirmed")),
            change("proxyRevocation",JsonNull),f.revocation("revoked","managed"),
            change("observedAtMs",JsonPrimitive(f.oauth.wall.toString())),change("observedAtMs",JsonPrimitive(false)),
            f.revocation("revoked","pending",at=1L),f.revocation(at=f.oauth.wall-60_000),
            f.revocation(at=0),f.revocation(at=-1),f.revocation(at=f.oauth.wall+1_001),f.revocation(at=maximum+1),
            raw.replace(f.oauth.wall.toString(),"1.0"),raw.replace(f.oauth.wall.toString(),"1e3")
        )
        for(wire in bad) {
            f.handler={f.reply(wire)};val before=f.calls.size
            AdminAuthFixture.failure(AdminFailure.INVALID_REPLY){f.client.revocationStatus(f.device,session,IdentityScope())}
            assertEquals(before+1,f.calls.size)
        }
    }

    private fun verifyDiagnosticBounds(f:AdminControlFixture,session:AdminSession) {
        val now=f.oauth.wall
        val upper=now+1_000
        fun readWindow(wire:String):AdminDiagnosticWindow {
            f.handler={f.reply(wire)}
            return f.client.diagnosticWindow(f.device,session,IdentityScope())
        }
        fun readResult(wire:String,window:AdminDiagnosticWindow):AdminDiagnosticResult? {
            f.handler={f.reply(wire)}
            return f.client.diagnosticResult(f.device,window,session,IdentityScope())
        }
        val raw=f.diagnosticWindow()
        val open=readWindow(raw)
        // The API can cap a requested TTL at an earlier whole-second grant deadline.
        val clipped=readWindow(f.diagnosticWindow(now-999,now))
        assertEquals("requested",clipped.state);assertTrue(clipped.observedAtMs>=clipped.expiresAtMs)
        assertEquals("expired",readWindow(f.diagnosticWindow(now-59_000,upper,"expired")).state)
        assertEquals("requested",readWindow(f.diagnosticWindow(now-1,now+899_999)).state)
        assertEquals("requested",readWindow(f.diagnosticWindow(now-1,now+60_000)).state)
        val start=upper-86_400_000
        val past=readWindow(f.diagnosticWindow(start,start+60_000,"expired"))
        val historic=checkNotNull(readResult(f.diagnosticResult(start+1),past))
        assertEquals(start+1,historic.receivedAtMs);assertEquals(upper,historic.observedAtMs)
        assertNotNull(readResult(f.diagnosticResult(past.expiresAtMs-1),past))
        assertNotNull(readResult(f.diagnosticResult(open.requestedAtMs),open))
        assertNotNull(readResult(f.diagnosticResult(upper),open))
        for(at in listOf(start,past.expiresAtMs)) {
            AdminAuthFixture.failure(AdminFailure.INVALID_REPLY){readResult(f.diagnosticResult(at),past)}
        }
        fun change(wire:String,key:String,value:JsonElement)=f.changed(wire,mapOf(key to value))
        for(wire in listOf(
            raw.padEnd(1025),raw.replaceFirst("{","{\"state\":\"requested\","),
            change(raw,"state",JsonPrimitive("active")),change(raw,"state",JsonPrimitive("none")),
            change(raw,"state",JsonPrimitive("expired")),change(raw,"device",JsonPrimitive("other")),
            change(raw,"windowId",JsonPrimitive("A".repeat(42)+"B")),change(raw,"windowId",JsonNull),
            change(raw,"requestedAtMs",JsonPrimitive("1")),change(raw,"expiresAtMs",JsonPrimitive(false)),
            change(raw,"observedAtMs",JsonPrimitive(now)),change(f.diagnosticWindow(state="none"),"windowId",JsonNull),
            f.diagnosticWindow(0,60_000),f.diagnosticWindow(upper+1),f.diagnosticWindow(now,now),
            f.diagnosticWindow(now,now-1_000),f.diagnosticWindow(now,now+901_000),
            f.diagnosticWindow(now,now+59_999),f.diagnosticWindow(now,now+60_001),
            f.diagnosticWindow(now,now+900_001),f.diagnosticWindow(now-1,now+900_000)
        ))AdminAuthFixture.failure(AdminFailure.INVALID_REPLY){readWindow(wire)}
        val result=f.diagnosticResult()
        val counts=f.diagnosticCounters()
        fun withCounter(name:String,value:JsonElement)=f.diagnosticResult(counters=JsonObject(counts+(name to value)))
        for(wire in listOf(
            result.padEnd(1025),change(result,"device",JsonPrimitive("other")),
            change(result,"windowId",JsonPrimitive(Identity.hash("different-window".toByteArray()))),
            change(result,"receivedAtMs",JsonPrimitive(now.toString())),change(result,"extra",JsonNull),
            f.diagnosticResult(open.requestedAtMs-1),f.diagnosticResult(upper+1),
            f.diagnosticResult(counters=JsonNull),f.diagnosticResult(counters=JsonObject(counts-"dns")),
            withCounter("extra",JsonPrimitive(0)),withCounter("engine_failure",JsonPrimitive(4097)),
            withCounter("network",JsonPrimitive(1)),withCounter("engine",JsonPrimitive(-1)),
            withCounter("lifecycle",JsonPrimitive("0")),withCounter("recovery",JsonPrimitive(false)),
            withCounter("transport",JsonNull),result.replace("\"dns\":0","\"dns\":0.0"),
            result.replace("\"dns\":0","\"dns\":0,\"dns\":0")
        ))AdminAuthFixture.failure(AdminFailure.INVALID_REPLY){readResult(wire,open)}
    }

    private fun verifyRevocationDeadlines() {
        val f=AdminControlFixture();val session=f.login()
        val start=f.oauth.elapsed
        f.handler={f.oauth.elapsed+=5_000;f.reply(f.revocation(at=f.oauth.wall+950))}
        val delayed=f.client.revocationStatus(f.device,session,IdentityScope())
        assertEquals(start+179_000,delayed.reviewUntilElapsedMs)
        f.oauth.elapsed=delayed.reviewUntilElapsedMs
        AdminAuthFixture.failure(AdminFailure.CANCELLED){f.client.applyRevocation(delayed,f.device,session,IdentityScope())}
        assertEquals(1,f.calls.size)
        val signing=AdminControlFixture();val signed=signing.login()
        val budget=signing.review(signed)
        signing.signHook={signing.oauth.elapsed+=20_000L}
        AdminAuthFixture.failure(AdminFailure.CANCELLED){signing.client.applyRevocation(budget,signing.device,signed,IdentityScope())}
        assertEquals(1,signing.calls.size)
        val tls=AdminControlFixture();val current=tls.login()
        val stale=tls.review(current)
        val until=stale.reviewUntilElapsedMs
        tls.oauth.elapsed=until-1_000
        tls.beforeWrite={child->tls.oauth.elapsed=until;child.admitRequestWrite()}
        AdminAuthFixture.failure(AdminFailure.CANCELLED){tls.client.applyRevocation(stale,tls.device,current,IdentityScope())}
        assertEquals(1,tls.calls.size)
        val aged=AdminControlFixture();val active=aged.login()
        aged.handler={aged.reply(aged.revocation(at=aged.oauth.wall-30_000L))}
        val earlier=aged.client.revocationStatus(aged.device,active,IdentityScope())
        assertEquals(aged.oauth.elapsed+149_000L,earlier.reviewUntilElapsedMs)
        val moved=AdminControlFixture();val owner=moved.login()
        val review=moved.review(owner)
        moved.oauth.elapsed=review.reviewUntilElapsedMs-10_000
        moved.handler={call->moved.reply(moved.revocationReceipt(call),at=moved.oauth.wall+15_000)}
        AdminAuthFixture.failure(AdminFailure.CANCELLED){moved.client.applyRevocation(review,moved.device,owner,IdentityScope())}
        assertEquals(2,moved.calls.size)
    }

    @Test fun newApiClockCanRejectAccessButCannotExtendLeaseOrRollBackItsAcceptedFloor() {
        verifyRevocationDeadlines()
        val f=AdminControlFixture();val session=f.login();val deadline=session.accessUntilElapsedMs
        f.oauth.elapsed=deadline-5000
        f.handler={f.reply(f.page(),at=f.oauth.wall+10_000)}
        AdminAuthFixture.failure(AdminFailure.REAUTHENTICATE){f.client.listDevices("",session,IdentityScope())}
        assertEquals(deadline,session.accessUntilElapsedMs);assertTrue(session.available())
        val stable=AdminControlFixture();val current=stable.login()
        stable.handler={stable.reply(stable.page(),at=stable.oauth.wall+10_000)}
        stable.client.listDevices("",current,IdentityScope())
        stable.handler={stable.reply(stable.page())}
        AdminAuthFixture.failure(AdminFailure.INVALID_REPLY){stable.client.listDevices("",current,IdentityScope())}
        assertTrue(current.available())
        val known=AdminControlFixture();val previous=known.login()
        known.oauth.elapsed=previous.accessUntilElapsedMs-20_000
        known.handler={known.reply(known.page(),at=known.oauth.wall+10_000)}
        known.client.listDevices("",previous,IdentityScope())
        known.oauth.elapsed+=10_000
        val calls=known.calls.size
        AdminAuthFixture.failure(AdminFailure.REAUTHENTICATE){known.client.listDevices("",previous,IdentityScope())}
        assertEquals(calls,known.calls.size);assertTrue(previous.available())
    }
    @Test fun configurationInventoryAcceptsWideLayersAnd4096EffectiveOriginsWithoutTruncation() {
        val f=AdminControlFixture();val session=f.login();val base=Identity.objectJSON(f.configuration())
        // Go-shaped layer/permission/origin data; this exercises the actual authenticated reader, not publication compilation.
        fun wide(width:Int):String {
            val origin=buildJsonObject {put("layerId","t");put("kind","template");put("revision",1)}
            fun path(index:Int)=if(width>512)"/s/g${index/256}/k${index%256}" else "/s/k$index"
            val settings=if(width>512)buildJsonObject {
                for(group in 0 until (width+255)/256)put("g$group",buildJsonObject {
                    for(index in group*256 until minOf(width,(group+1)*256))put("k${index%256}",index)
                })
            } else buildJsonObject {repeat(width){put("k$it",it)}}
            val changes=if(width>512)JsonArray(listOf(buildJsonObject {put("path","/s");put("operation","set");put("value",settings)}))
                else JsonArray((0 until width).map {buildJsonObject {put("path",path(it));put("operation","set");put("value",it)}})
            val permissions=(0 until minOf(width,256)).map {buildJsonObject {put("path",path(it));put("mode","locked")}}
            val layer=buildJsonObject {
                put("id","t");put("kind","template");put("priority",0);put("revision",1)
                put("changes",changes);put("permissions",JsonArray(permissions))
            }
            val effective=buildJsonObject {
                put("document",buildJsonObject {put("s",settings)})
                put("fields",buildJsonObject {repeat(width){put(path(it),origin)}})
                put("restrictions",JsonArray(permissions.map {buildJsonObject {put("permission",it);put("origin",origin)}}))
            }
            return Canonical.encode(JsonObject(base+mapOf("layers" to JsonArray(listOf(layer)),"effective" to effective)))
        }
        for(width in listOf(129,256,4096)) {
            val wire=wide(width)
            assertTrue(wire.toByteArray(Charsets.UTF_8).size<=524_288)
            assertThrows(Exception::class.java){Canonical.parse(wire)}
            f.handler={f.reply(wire)}
            val result=f.client.deviceConfiguration(f.device,session,IdentityScope())
            assertEquals(wire,result.wireJson());assertEquals(f.device,result.device)
            val tree=AdminControlJson.parse(result.wireJson()).jsonObject
            assertEquals(width,tree.getValue("effective").jsonObject.getValue("fields").jsonObject.size)
            val returnedLayer=tree.getValue("layers").jsonArray.single().jsonObject
            assertEquals(if(width>512)1 else width,returnedLayer.getValue("changes").jsonArray.size)
            assertEquals(minOf(width,256),returnedLayer.getValue("permissions").jsonArray.size)
            f.verify(f.calls.last(),session)
        }
        val overflow=wide(4097);assertTrue(overflow.toByteArray(Charsets.UTF_8).size<=524_288)
        f.handler={f.reply(overflow)}
        AdminAuthFixture.failure(AdminFailure.INVALID_REPLY){f.client.deviceConfiguration(f.device,session,IdentityScope())}
        assertTrue(session.available())
    }
    @Test fun configurationCardAdmitsOnlyVerifiedLayerNumbersAndKeepsIntegerMetadata() {
        val f = AdminControlFixture()
        val session = f.login()
        val metadata = Identity.objectJSON(f.timedConfiguration(f.timing()))
        val prefix = JsonObject(metadata - "layers" - "effective").toString().dropLast(1)
        val device = f.device
        val template = """{"layerId":"base","kind":"template","revision":1}"""
        val own = """{"layerId":"$device","kind":"device","revision":2}"""
        val fields = buildJsonObject {
            for (path in listOf("/schemaVersion", "/graph/final", "/graph/profiles", "/graph/chains",
                "/graph/balancers", "/network/dnsStrategy", "/network/dnsFinal", "/network/requiredNetworks",
                "/activation/checks")) put(path, Identity.objectJSON(template))
            for (path in listOf("/activation/timeoutSeconds", "/network/schemaVersion")) put(path, Identity.objectJSON(own))
        }
        // Go retains the original numeric lexemes in the changes and permission choices.
        // The effective network plan has integer values after the device overrides.
        fun inventory(version: String = "1e0", timeout: String = "30.125", alternative: String = "30.125",
                      finalVersion: String = "1"): String {
            val graph = """{"final":"direct","profiles":{},"chains":{},"balancers":{}}"""
            fun network(n: String) = """{"schemaVersion":$n,"dnsStrategy":"prefer_ipv4","dnsFinal":"system","requiredNetworks":["tcp"]}"""
            fun activation(n: String) = """{"timeoutSeconds":$n,"checks":[{"id":"internet","required":true,"type":"https_204","target":"https://health.example.invalid/generate_204"}]}"""
            val permission = """{"path":"/activation/timeoutSeconds","mode":"choice","choices":[30,$alternative]}"""
            val changes = """[{"path":"/schemaVersion","operation":"set","value":1},{"path":"/graph","operation":"set","value":$graph},{"path":"/network","operation":"set","value":${network(version)}},{"path":"/activation","operation":"set","value":${activation(timeout)}}]"""
            val base = """{"id":"base","kind":"template","priority":0,"revision":1,"changes":$changes,"permissions":[$permission]}"""
            val overrides = """[{"path":"/network/schemaVersion","operation":"set","value":$finalVersion},{"path":"/activation/timeoutSeconds","operation":"set","value":30}]"""
            val layer = """{"id":"$device","kind":"device","priority":0,"revision":2,"changes":$overrides,"permissions":null}"""
            val result = """{"schemaVersion":1,"graph":$graph,"network":${network(finalVersion)},"activation":${activation("30")}}"""
            return """$prefix,"layers":[$base,$layer],"effective":{"document":$result,"fields":$fields,"restrictions":[{"permission":$permission,"origin":$template}]}}"""
        }
        val raw = inventory()
        val document = AdminLayerJson.document(raw, inventory = true)
        val effective = document.root.jsonObject.getValue("effective").jsonObject
        val encoded = document.raw(effective.getValue("document")).toByteArray(Charsets.UTF_8).size
        fun padded(bytes: Int) = raw.replaceFirst("\"document\":{", "\"document\":{" + " ".repeat(bytes - encoded))
        val longest = "1." + "0".repeat(62)
        for (wire in listOf(raw, padded(262_144), inventory("1", "30", "1e-308"), inventory(longest, "30", "60"), inventory("1", "30", longest))) {
            f.handler = { f.reply(wire) }
            val card = f.client.deviceConfiguration(device, session, IdentityScope(), includeReportExpiry = true)
            assertEquals(wire, card.wireJson())
            assertEquals(2L, card.revision)
            assertEquals(f.oauth.wall + 60_000, checkNotNull(card.reportTiming).validUntilMs)
            f.verify(f.calls.last(), session, includeReportExpiry = true)
        }
        assertThrows(Exception::class.java) { Canonical.parse(raw) }
        for (read in listOf(AdminControl.Read.DEVICES, AdminControl.Read.RUNTIME)) {
            assertThrows(Exception::class.java) { AdminControl.objectReply(raw, read) }
        }
        val timing = f.oauth.wall + 60_000
        val invalid = listOf(
            padded(262_145), inventory(finalVersion = "1e0"), inventory("1e309"), inventory("1e-309"), inventory(longest + "0"),
            inventory("9007199254740992.0"), inventory("1."), inventory("1e"), inventory("1e0,\"schemaVersion\":1"),
            raw.replace("\"currentRevision\":2", "\"currentRevision\":2.0"),
            raw.replace("\"validUntilMs\":$timing", "\"validUntilMs\":$timing.0"),
            raw.replace("\"opaqueNested\":\"retained\"", "\"opaqueNested\":[1e0]"),
            raw.replace("\"priority\":0", "\"priority\":0.0"),
            raw.replace("\"revision\":1", "\"revision\":1e0"),
            raw.replace("\"mode\":\"choice\",\"choices\":[30,30.125]", "\"mode\":\"range\",\"minimum\":1.0"),
            raw.replaceFirst("\"choices\":[30,30.125]", "\"choices\":[30,30.125,45]"),
            raw.replace("\"permissions\":null", "\"permissions\":null,\"other\":1.5"),
            raw.replaceFirst("\"operation\":\"set\"", "\"operation\":\"delete\""),
        )
        for (wire in invalid) {
            assertNotEquals(raw, wire)
            f.handler = { f.reply(wire) }
            val count = f.calls.size
            AdminAuthFixture.failure(AdminFailure.INVALID_REPLY) {
                f.client.deviceConfiguration(device, session, IdentityScope(), includeReportExpiry = true)
            }
            assertEquals(count + 1, f.calls.size)
        }
        assertTrue(session.available())
    }

    @Test fun configurationJsonKeepsExactBoundsGrammarAndUnrelatedParserLimits() {
        fun members(count:Int)= (0 until count).joinToString(",","{","}"){"\"k$it\":0"}
        fun items(count:Int)=(0 until count).joinToString(",","[","]"){"0"}
        assertEquals(512,AdminControlJson.parse(members(512)).jsonObject.size)
        assertEquals(512,AdminControlJson.parse(items(512)).jsonArray.size)
        for(invalid in listOf(members(513),items(513)))assertThrows(Exception::class.java){AdminControlJson.parse(invalid)}
        val origin="""{"layerId":"t","kind":"template","revision":1}"""
        fun origins(count:Int)=(0 until count).joinToString(",","{","}"){"\"/s/k$it\":$origin"}
        val fields=origins(4096);val exact="""{"effective":{"fields":$fields}}"""
        assertEquals(4096,AdminControlJson.parse(exact).jsonObject.getValue("effective").jsonObject.getValue("fields").jsonObject.size)
        for(invalid in listOf("""{"effective":{"fields":${origins(4097)}}}""", """{"x":$exact}""",
            """{"effective":{"x":{"fields":$fields}}}""", """{"effective":{"fields":{"nested":$fields}}}""",
            """{"effective":[{"fields":$fields}]}""", """{"Effective":{"fields":$fields}}""", "[$exact]")) {
            assertThrows(Exception::class.java){AdminControlJson.parse(invalid)}
        }
        val ordinaryObject=members(65);val ordinaryArray="""{"items":${items(129)}}"""
        for(wide in listOf(ordinaryObject,ordinaryArray)) {
            assertNotNull(AdminControl.objectReply(wide,AdminControl.Read.CONFIGURATION))
            assertThrows(Exception::class.java){Canonical.parse(wide)}
            for(read in listOf(AdminControl.Read.DEVICES,AdminControl.Read.RUNTIME)) {
                assertThrows(Exception::class.java){AdminControl.objectReply(wide,read)}
            }
        }
        val depth24="[".repeat(24)+"0"+"]".repeat(24)
        assertEquals(Canonical.parse(depth24),AdminControlJson.parse(depth24))
        assertThrows(Exception::class.java){AdminControlJson.parse("[$depth24]")}
        val whitespace="{}".padEnd(524_288,' ')
        assertEquals(0,AdminControlJson.parse(whitespace).jsonObject.size)
        assertThrows(Exception::class.java){AdminControlJson.parse(whitespace+" ")}
        val unicode="{\"s\":\""+"é".repeat((524_288-8)/2)+"\"}"
        assertEquals(524_288,unicode.toByteArray(Charsets.UTF_8).size)
        assertEquals(Canonical.parse(unicode),AdminControlJson.parse(unicode))
        assertThrows(Exception::class.java){AdminControlJson.parse(unicode.dropLast(2)+"é\"}")}
        val profile=Canonical.encode(buildJsonObject {
            put("values",JsonArray(listOf(JsonPrimitive(true),JsonPrimitive(false),JsonNull,JsonPrimitive(0),
                JsonPrimitive(9_007_199_254_740_991L),JsonPrimitive(-9_007_199_254_740_991L))))
            put("control",0.toChar().toString());put("pair",String(charArrayOf(0xd83d.toChar(),0xde00.toChar())))
            put("escaped","\\\"")
        })
        assertEquals(Canonical.parse(profile),AdminControlJson.parse(profile))
        assertEquals(Canonical.parse("-0"),AdminControlJson.parse("-0"))
        val invalid=listOf("", "{}{}", "{} true", "[1,]", "{\"a\":1,}", "01", "-01", "+1", "1.0", "1e0", "NaN", "Infinity",
            "9007199254740992", "-9007199254740992", "9".repeat(100), "-", "\"unterminated", "\"\\", "tru", "fals", "nul",
            "{\"a\":1,\"a\":2}", "{\"a\":1,\"\\u0061\":2}", "{\"s\":\"\\uD800\"}", "{\"s\":\"\\uDC00\"}",
            "{\"s\":\"\\x\"}", "{\"s\":\"\\u00\"}", "{\"s\":\"\n\"}", "{\"s\":\""+0xd800.toChar()+"\"}", "{\"s\":\""+0xdc00.toChar()+"\"}")
        for(raw in invalid) {
            assertThrows(Exception::class.java){Canonical.parse(raw)}
            assertThrows(Exception::class.java){AdminControlJson.parse(raw)}
        }
    }
}

/** Generated signed discovery/JWTs and injected transport. No live browser, server ACL or device evidence. */
internal class AdminControlFixture(lifetime:Long=3600, server:Pair<TrustAnchor,String>?=null) {
    data class Call(val method:String,val url:String,val headers:Map<String,String>,val body:ByteArray?,val max:Int)
    val oauth=AdminAuthFixture()
    val device="synthetic-device"
    private val offline=ec()
    private val anchor=server?.first ?: TrustAnchor("synthetic-control-root",Base64.getEncoder().encodeToString(offline.public.encoded),1)
    private val online=Base64.getEncoder().encodeToString(ec().public.encoded)
    private val descriptor=server?.let { BootstrapTrust.descriptor(it.second,it.first,ServiceFloor(),oauth.wall/1000).first }
        ?: ServiceDescriptor(1,"syn443-client-bootstrap",1,1,"synthetic-service",
        "https://device-id.example.invalid/realms/device","syn443-android","https://device-api.example.invalid",
        mapOf("synthetic-online" to online),oauth.wall/1000,oauth.wall/1000,oauth.wall/1000+lifetime,adminBootstrap=oauth.metadata)
    private val raw=server?.second ?: run {
        val header="""{"alg":"ES256","kid":"${anchor.id}","typ":"syn443-bootstrap+jws"}"""
        val payload=Canonical.encode(Canonical.parse(Canonical.json.encodeToString(descriptor)))
        val input=Identity.encode(header.toByteArray())+"."+Identity.encode(payload.toByteArray())
        val signature=Signature.getInstance("SHA256withECDSA").run {initSign(offline.private);update(input.toByteArray(Charsets.US_ASCII));sign()}
        input+"."+Identity.encode(Identity.derToRaw(signature))
    }
    fun signedInvitation(code:String=Identity.random())="syn443://enroll/v1?"+Identity.form(linkedMapOf(
        "service" to descriptor.serviceId, "origin" to descriptor.apiOrigin, "code" to code, "bootstrap" to raw))
    private val floor=BootstrapTrust.descriptor(raw,anchor,ServiceFloor(),oauth.wall/1000).second
    private val expected=Bootstrap(descriptor.serviceId,descriptor.issuer,descriptor.clientId,descriptor.apiOrigin,descriptor.roots)
    var enabled=true
    var publicOverride:ECPublicKey?=null
    var signHook:(()->Unit)?=null
    var beforeWrite:((BoundedHttp.Scope)->Unit)?=null
    var signatures=0
    private val key=object:ProofKey {
        override val publicKey:ECPublicKey get()=publicOverride?:oauth.key.publicKey
        override fun sign(input:ByteArray)=oauth.key.sign(input).also {signatures++;signHook?.invoke()}
    }
    val calls=mutableListOf<Call>()
    var lastWire=""
    var handler:(Call)->Reply={call->
        val action=Identity.objectJSON(checkNotNull(call.body).decodeToString()).getValue("action").jsonPrimitive.content
        reply(when(action){"configuration.devices.list"->page();"configuration.inventory.get"->configuration();else->runtime()})
    }
    private val exchange=IdentityExchange {method,url,headers,body,scope,max->
        if(url==oauth.metadata.apiOrigin+AdminControl.PATH) {
            beforeWrite?.invoke(scope)
            val call=Call(method,url,headers.toMap(),body?.copyOf(),max);calls+=call
            handler(call).also {lastWire=it.body.decodeToString()}
        } else oauth.exchange.request(method,url,headers,body,scope,max)
    }
    val client=AdminProtocol.fromDiscovery({if(enabled)BootstrapTrust.adminDiscovery(raw,anchor,floor,expected,oauth.wall/1000) else null},
        key,exchange,{oauth.boot},{oauth.elapsed})
    private val pending=client.newPending(7)
    init {oauth.handler={call->if(call.url.endsWith("/token"))oauth.tokens(idChanges=mapOf("nonce" to JsonPrimitive(pending.nonce))) else oauth.normal(call)}}
    fun login():AdminSession {
        val issuer=client.discover(IdentityScope())
        return client.exchangeCallback(AdminBootstrap.CALLBACK+"?"+Identity.form(linkedMapOf(
            "code" to "synthetic-code","state" to pending.state,"iss" to oauth.metadata.issuer)),pending,7,issuer,IdentityScope())
    }
    fun claims(call:Call)=Identity.objectJSON(Policy.utf8(Policy.decode64(call.headers.getValue("DPoP").split('.')[1])))
    fun verify(call:Call,session:AdminSession,after:String="",prefix:String="",includeReportExpiry:Boolean=false,owner:String="",
        includeSelectedRoute:Boolean=false,windowId:String="",reviewRequestId:String="") {
        assertEquals("POST",call.method);assertEquals(oauth.metadata.apiOrigin+AdminControl.PATH,call.url)
        assertEquals("application/json",call.headers["Content-Type"]);assertEquals("DPoP "+session.accessToken,call.headers["Authorization"])
        assertFalse(call.headers.keys.any {it.equals("origin",true)})
        val body=checkNotNull(call.body);val envelope=Identity.objectJSON(body.decodeToString())
        assertEquals(setOf("version","requestId","action","payload"),envelope.keys)
        assertEquals(1,envelope.getValue("version").jsonPrimitive.int);assertTrue(AdminIdentity.digest(envelope.getValue("requestId").jsonPrimitive.content))
        val action=envelope.getValue("action").jsonPrimitive.content
        val payload=envelope.getValue("payload").jsonObject
        val expected=buildJsonObject {
            if(action=="configuration.devices.list" || action=="configuration.users.list") {
                put("after",after)
                if(prefix.isNotEmpty())put("prefix",prefix)
                if(owner.isNotEmpty())put("owner",owner)
            } else put("id",device)
            if(reviewRequestId.isNotEmpty()) {
                assertEquals("configuration.revocation.apply",action)
                assertTrue(body.size in 1..1024)
                put("confirmDevice",device);put("reviewRequestId",reviewRequestId)
            }
            if(windowId.isNotEmpty()) {
                assertEquals("diagnostics.window.result.read",action)
                put("windowId",windowId)
            }
            if(includeReportExpiry)put("includeReportExpiry",true)
            if(includeSelectedRoute) {
                assertEquals("configuration.runtime.get",action)
                put("includeSelectedRoute",true)
            }
        }
        assertEquals(expected,payload)
        assertEquals(when(action) {
            "configuration.devices.list"->32_768
            "configuration.inventory.get"->524_288
            "diagnostics.window.get","diagnostics.window.result.read","configuration.revocation.get","configuration.revocation.apply"->1024
            else->4096
        },call.max)
        val raw=call.headers.getValue("DPoP").split('.')
        val header=Identity.objectJSON(Policy.utf8(Policy.decode64(raw[0])))
        assertEquals(setOf("alg","typ","jwk"),header.keys);assertEquals("ES256",header.getValue("alg").jsonPrimitive.content)
        assertEquals("dpop+jwt",header.getValue("typ").jsonPrimitive.content)
        assertEquals(Identity.jwk(oauth.key.publicKey),header["jwk"])
        val proof=claims(call)
        assertEquals(call.url,proof.getValue("htu").jsonPrimitive.content);assertEquals("POST",proof.getValue("htm").jsonPrimitive.content)
        assertEquals(Identity.hash(body),proof.getValue("req_hash").jsonPrimitive.content)
        assertEquals(Identity.hash(session.accessToken.toByteArray(Charsets.US_ASCII)),proof.getValue("ath").jsonPrimitive.content)
        assertFalse("nonce" in proof);assertTrue(AdminIdentity.digest(proof.getValue("jti").jsonPrimitive.content))
        assertTrue(proof.getValue("iat").jsonPrimitive.long in (oauth.wall/1000-30)..(oauth.wall/1000+30))
        val signature=Policy.decode64(raw[2]);assertEquals(64,signature.size)
        fun integer(bytes:ByteArray):ByteArray {val value=BigInteger(1,bytes).toByteArray();return byteArrayOf(2,value.size.toByte())+value}
        val values=integer(signature.copyOfRange(0,32))+integer(signature.copyOfRange(32,64))
        assertTrue(Signature.getInstance("SHA256withECDSA").run {initVerify(oauth.key.publicKey);update((raw[0]+"."+raw[1]).toByteArray(Charsets.US_ASCII));verify(byteArrayOf(0x30,values.size.toByte())+values)})
    }
    fun changed(raw:String,fields:Map<String,JsonElement>)=Canonical.encode(JsonObject(Identity.objectJSON(raw)+fields))
    fun activation()=buildJsonObject {
        put("state","reported");put("policyRevision",4);put("outcome","committed");put("activePolicyRevision",4);put("receivedAtMs",oauth.wall-500)
    }
    fun users(owners:List<String>,next:String="")=Canonical.encode(buildJsonObject {
        put("users",JsonArray(owners.map {owner->buildJsonObject {put("owner",owner)}}))
        put("next",next);put("observedAtMs",oauth.wall)
    })
    fun page(ids:List<String> = listOf(device),next:String="",report:JsonObject=activation(),
        expiry:JsonElement?=null,until:JsonElement?=null)=Canonical.encode(buildJsonObject {
        put("devices",JsonArray(ids.map {buildJsonObject {
            put("device",it);put("policyRevision",4);put("desiredRevision",2);put("report",report)
            if(until!=null)put("reportValidUntilMs",until)
        }}))
        put("next",next);put("observedAtMs",oauth.wall)
        if(expiry!=null)put("reportExpiry",expiry)
    })
    fun timing(until:Long=oauth.wall+60_000,observed:Long=oauth.wall)=buildJsonObject {
        put("observedAtMs",observed);put("validUntilMs",until)
    }
    fun timedConfiguration(timing:JsonElement,report:JsonObject=activation())=
        changed(configuration(),mapOf("reportTiming" to timing,"activation" to report))
    fun configuration()=Canonical.encode(buildJsonObject {
        put("device",device);put("owner","synthetic-owner");put("state","assigned");put("revision",2);put("hash","a".repeat(64))
        put("policyRevision",4);put("mode","wifi");put("approvalUntilMs",oauth.wall+600_000);put("currentRevision",2)
        put("publicationSource","matches_desired");put("activation",activation())
        put("layers",JsonArray(listOf(buildJsonObject {
            put("id","synthetic-layer");put("kind","device");put("priority",0);put("revision",1)
            put("changes",JsonArray(listOf(buildJsonObject {
                put("path","/display");put("operation","set");put("value",buildJsonObject {put("opaqueNested",buildJsonObject {put("label","синтетика")})})
            })));put("permissions",JsonArray(emptyList()))
        })))
        put("effective",buildJsonObject {put("document",buildJsonObject {put("opaqueNested","retained")});put("fields",buildJsonObject {});put("restrictions",JsonArray(emptyList()))})
        put("issuedSettings",buildJsonObject {put("revision",4);put("opaqueNested","retained")})
    })
    fun unassigned()=Canonical.encode(buildJsonObject {
        put("device",device);put("owner","synthetic-owner");put("state","unassigned");put("revision",0);put("hash","")
        put("policyRevision",0);put("mode","");put("approvalUntilMs",0);put("layers",JsonArray(emptyList()));put("currentRevision",0)
        put("publicationSource","not_issued");put("activation",buildJsonObject {put("state","not_issued");put("activePolicyRevision",0)})
    })
    fun review(session:AdminSession,access:String="active",peer:String="managed"):AdminRevocationStatus {
        handler={reply(revocation(access,peer))}
        return client.revocationStatus(device,session,IdentityScope())
    }
    fun requestId(call:Call)=Identity.objectJSON(checkNotNull(call.body).decodeToString()).getValue("requestId").jsonPrimitive.content
    fun revocationReceipt(call:Call)=Canonical.encode(buildJsonObject {
        put("device",device);put("requestId",requestId(call));put("controlAccess","revoked")
        put("recordedAtMs",oauth.wall);put("proxyRevocation","unsupported")
    })
    fun revocation(access:String="active",peer:String="managed",at:Long=oauth.wall,id:String=device)=
        Canonical.encode(buildJsonObject {
            put("device",id);put("controlAccess",access);put("netbirdPeer",peer)
            put("proxyRevocation","unsupported");put("observedAtMs",at)
        })
    val diagnosticId=Identity.hash("synthetic-diagnostic-window".toByteArray())
    fun diagnosticWindow(start:Long=oauth.wall-1_234,end:Long=start+60_000,state:String="requested")=
        Canonical.encode(buildJsonObject {
            put("device",device);put("state",state)
            if(state!="none") {put("windowId",diagnosticId);put("requestedAtMs",start);put("expiresAtMs",end)}
        })
    fun diagnosticCounters()=buildJsonObject {
        put("lifecycle",0);put("recovery",0);put("network",0);put("dns",0)
        put("transport",0);put("engine",0);put("engine_failure",4096)
    }
    fun diagnosticResult(at:Long=oauth.wall,counters:JsonElement=diagnosticCounters())=Canonical.encode(buildJsonObject {
        put("device",device);put("windowId",diagnosticId);put("receivedAtMs",at);put("counters",counters)
    })
    fun runtime(state:String="recent",reportChanges:Map<String,JsonElement> = emptyMap()):String=Canonical.encode(buildJsonObject {
        put("device",device);put("observedAtMs",oauth.wall);put("state",state)
        if(state!="none")put("report",JsonObject(buildJsonObject {
            val age=if(state=="stale")200_000 else 1000
            put("version",1);put("sequence",9);put("build",86);put("phase","online");put("policyRevision",4)
            put("engineKnown",true);put("engineActive",true);put("network","wifi");put("sampledAtMs",oauth.wall-age);put("receivedAtMs",oauth.wall-age+500)
        }+reportChanges))
    })
    fun selection(at:Long=oauth.wall-2_000)=buildJsonObject {
        put("selectorIndex",0);put("memberIndex",255);put("observedAtMs",at)
    }
    fun routedRuntime(route:JsonElement=selection(),until:JsonElement=JsonPrimitive(oauth.wall+58_000),
        reportChanges:Map<String,JsonElement> = emptyMap()):String {
        val fields=mapOf("version" to JsonPrimitive(2),"selectedRoute" to route)+reportChanges
        return changed(runtime(reportChanges=fields),mapOf("selectedRouteValidUntilMs" to until))
    }
    fun reply(wire:String,status:Int=200,headers:Map<String,List<String>> = emptyMap(),at:Long=oauth.wall)=
        Reply(status,mapOf("content-type" to listOf("application/json"),"date" to listOf(AdminAuthFixture.date(at)))+headers,wire.toByteArray(Charsets.UTF_8))
    companion object {
        fun ec()=KeyPairGenerator.getInstance("EC").apply {initialize(ECGenParameterSpec("secp256r1"))}.generateKeyPair()
    }
}
