package io.syn443.identity

import io.syn443.policy.*
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Base64
import java.util.Locale

class AuthProtocolTest {
    @Test fun dormantCellularDetectorIsNeitherAdvertisedNorRequestedOnPolicyReads() {
        assertEquals(18, IdentityOperation.supportedCapabilities.size)
        assertFalse(Policy.CELLULAR_DETECTION in IdentityOperation.supportedCapabilities)
        for (measurement in listOf(false, true)) {
            val f=Fixture();val current=f.current();var calls=0
            f.handler={method,url,headers,_,_,_->
                assertEquals("GET",method)
                assertEquals(b.apiOrigin+"/v1/device/policy",url)
                assertEquals("1", headers["X-SYN443-Accept-HTTPS-Body"])
                assertFalse(headers.containsKey("X-SYN443-Accept-Cellular-Detection"))
                calls++
                json(503)
            }
            error(AuthFailure.UNAVAILABLE) { f.client.policy(current,IdentityScope(),measurement) }
            assertEquals(1,calls)
        }
    }

    @Test fun onlySpecificTemporaryRefreshFailuresAllowAnEarlyPoll() {
        val nonce = json(401, """{"code":"use_dpop_nonce"}""", mapOf("dpop-nonce" to "fixture-value"))
        for (response in listOf(
            json(502), json(503), json(504), json(500), json(501), json(505), json(429),
            json(503, extra = mapOf("retry-after" to "120")),
            json(401, """{"code":"use_dpop_nonce"}"""),
            json(401, """{"code":"use_dpop_nonce","other":true}""", mapOf("dpop-nonce" to "fixture")),
            nonce.copy(headers = nonce.headers + ("dpop-nonce" to listOf("a", "b"))),
            nonce.copy(headers = nonce.headers + ("retry-after" to listOf("90"))),
        )) {
            val f = Fixture()
            val session = f.current()
            var calls = 0
            f.handler = { _, _, _, _, _, _ -> if (++calls == 1) nonce else response }
            val ex = runCatching { f.client.refresh(IdentityOperation.refresh(), session, IdentityScope()) }
                .exceptionOrNull() as AuthException
            assertEquals(2, calls)
            assertEquals(response.status in 502..504 && "retry-after" !in response.headers, ex.transientRefresh)
            if (response.status == 401 && "retry-after" !in response.headers)
                assertEquals(AuthFailure.REAUTHENTICATE, ex.reason)
            if (response.status == 429) assertEquals(AuthFailure.THROTTLED, ex.reason)
        }
    }

    @Test fun onlyTerminalEnrollmentRefreshRepliesProveHttpRefusal() {
        val operation = IdentityOperation.refresh()
        val nonce = json(401, """{"code":"use_dpop_nonce"}""", mapOf("dpop-nonce" to "fixture-new-nonce"))
        val denied = listOf(
            json(401, """{"code":"identity_invalid"}""") to AuthFailure.REAUTHENTICATE,
            json(401, """{"code":"session_reuse"}""") to AuthFailure.REAUTHENTICATE,
            json(403) to AuthFailure.ACCESS_DENIED,
            json(409, """{"code":"reauthentication_required"}""") to AuthFailure.REAUTHENTICATE,
        )
        for ((response, reason) in denied) for (afterNonce in listOf(false, true)) {
            val f = Fixture()
            val session = f.current()
            var requests = 0
            f.handler = { _, _, _, _, _, _ -> if (++requests == 1 && afterNonce) nonce else response }
            val failure = runCatching { f.client.refresh(operation, session, IdentityScope()) }.exceptionOrNull() as AuthException
            assertEquals(reason, failure.reason)
            assertTrue(failure.observedRefreshRefusal)
            assertFalse(failure.transientRefresh)
            assertEquals(if (afterNonce) 2 else 1, requests)
        }
        val f = Fixture()
        val session = f.current()
        f.handler = { _, _, _, _, _, _ -> nonce }
        val exhausted = runCatching { f.client.refresh(operation, session, IdentityScope()) }.exceptionOrNull() as AuthException
        assertEquals(AuthFailure.UNAVAILABLE, exhausted.reason)
        assertTrue(exhausted.transientRefresh)
        assertFalse(exhausted.observedRefreshRefusal)
        assertEquals(2, f.requests.size)
        val local = runCatching {
            f.client.refresh(operation, session, IdentityScope()) { _, _ -> throw AuthException(AuthFailure.REAUTHENTICATE) }
        }.exceptionOrNull() as AuthException
        assertEquals(AuthFailure.REAUTHENTICATE, local.reason)
        assertFalse(local.observedRefreshRefusal)
        assertEquals(2, f.requests.size)
    }

    @Test fun runtimeObservationBindsTheExactRetryBodyAndRequiresAnEmptyAcknowledgment() {
        val f=Fixture();val current=f.current();val report=RuntimeObservation.Report(1,17,75,"online",4,true,true,"wifi",now)
        var expected=report
        var response=json(204,text="")
        f.handler={method,url,headers,raw,_,limit->
            assertEquals("POST",method);assertEquals(b.apiOrigin+RuntimeObservation.PATH,url);assertEquals(1024,limit)
            assertEquals("DPoP "+current.session.accessToken,headers["Authorization"])
            val body=checkNotNull(raw);assertArrayEquals(expected.body(),body)
            val proof=Identity.objectJSON(Policy.utf8(Policy.decode64(headers.getValue("DPoP").split('.')[1])))
            assertEquals(Identity.hash(body),proof.getValue("req_hash").jsonPrimitive.content)
            response
        }
        repeat(2){assertEquals(AuthProtocol.RuntimeResult.ACKNOWLEDGED,f.client.reportRuntime(report,current,IdentityScope()))}
        response=json(204,text="unexpected")
        error(AuthFailure.INVALID_REPLY){f.client.reportRuntime(report,current,IdentityScope())}
        response=json(200,text="")
        error(AuthFailure.INVALID_REPLY){f.client.reportRuntime(report,current,IdentityScope())}

        val selection=RuntimeObservation.Selection(2,0,now-1)
        val extended=report.copy(version=2,sequence=18,selectedRoute=selection)
        var signed=0;var sent=0
        val tracked=object:ProofKey by key {
            override fun sign(input:ByteArray):ByteArray {signed++;return key.sign(input)}
        }
        val client=AuthProtocol(b,tracked,IdentityExchange {m,u,h,body,scope,max->
            sent++;f.handler(m,u,h,body,scope,max)
        },{f.boot},{f.elapsed})
        error(AuthFailure.INVALID_REPLY){client.reportRuntime(extended,current,IdentityScope())}
        error(AuthFailure.INVALID_REPLY){client.reportRuntime(extended,current,IdentityScope(),allowSelection=false)}
        error(AuthFailure.INVALID_REPLY){client.reportRuntime(extended.copy(version=1),current,IdentityScope(),allowSelection=true)}
        error(AuthFailure.INVALID_REPLY){client.reportRuntime(extended.copy(selectedRoute=null),current,IdentityScope(),allowSelection=true)}
        assertEquals(0,signed);assertEquals(0,sent)
        response=json(204,text="")
        assertEquals(AuthProtocol.RuntimeResult.ACKNOWLEDGED,client.reportRuntime(report,current,IdentityScope(),allowSelection=true))
        expected=extended
        repeat(2) {
            assertEquals(AuthProtocol.RuntimeResult.ACKNOWLEDGED,client.reportRuntime(extended,current,IdentityScope(),allowSelection=true))
        }
        response=json(409)
        assertEquals(AuthProtocol.RuntimeResult.CONFLICT,client.reportRuntime(extended,current,IdentityScope(),allowSelection=true))
        response=json(404)
        assertEquals(AuthProtocol.RuntimeResult.UNSUPPORTED,client.reportRuntime(extended,current,IdentityScope(),allowSelection=true))
        // Neither rejection may rewrite a reserved sequence as a v1 fallback.
        assertEquals(5,signed);assertEquals(5,sent)
    }
    @Test fun optionalRuntimeFailuresDoNotReplaceAuthorityAndReauthenticationIsStillRequired() {
        val f=Fixture();val current=f.current();val report=RuntimeObservation.Report(1,17,75,"starting",0,false,false,"wifi",now)
        var response=json(404)
        f.handler={_,_,_,_,_,_->response}
        assertEquals(AuthProtocol.RuntimeResult.UNSUPPORTED,f.client.reportRuntime(report,current,IdentityScope()))
        response=json(409);assertEquals(AuthProtocol.RuntimeResult.CONFLICT,f.client.reportRuntime(report,current,IdentityScope()))
        response=json(429);assertEquals(AuthProtocol.RuntimeResult.THROTTLED,f.client.reportRuntime(report,current,IdentityScope()))
        response=json(409,text="""{"code":"reauthentication_required"}""")
        error(AuthFailure.REAUTHENTICATE){f.client.reportRuntime(report,current,IdentityScope())}
        response=json(403);error(AuthFailure.ACCESS_DENIED){f.client.reportRuntime(report,current,IdentityScope())}
        val cancelled=IdentityScope().apply {cancel()}
        error(AuthFailure.CANCELLED){f.client.reportRuntime(report,current,cancelled)}
        val late=IdentityScope()
        f.handler={_,_,_,_,_,_->late.cancel();json(204,text="")}
        error(AuthFailure.CANCELLED){f.client.reportRuntime(report,current,late)}
    }
    @Test fun telemetryRetryAdviceAcceptsOnlyOneBoundedDeltaOnPressureResponses() {
        val f = Fixture()
        val session = f.current()
        val batch = TechnicalTelemetry.Batch(1, Identity.random(), 52, 0, 1, listOf(
            TechnicalTelemetry.Event(Identity.random(), now, 1, 0, "vpn", "online", "unknown")))
        for (status in listOf(429, 503)) {
            for ((fields, expected) in listOf(
                emptyList<String>() to null, listOf("1") to 1, listOf("3600") to 3600,
                listOf("0") to null, listOf("3601") to null, listOf("+5") to null,
                listOf("1", "2") to null, listOf("9".repeat(50)) to null)) {
                f.handler = { _, _, _, _, _, _ -> json(status).copy(headers = mapOf("retry-after" to fields)) }
                val error = assertThrows(AuthException::class.java) { f.client.uploadTechnicalTelemetry(batch, session, IdentityScope()) }
                assertEquals(if (status == 429) AuthFailure.THROTTLED else AuthFailure.UNAVAILABLE, error.reason)
                assertEquals(expected, error.retryAfterSeconds)
            }
        }
        f.handler = { _, _, _, _, _, _ -> json(403, extra = mapOf("retry-after" to "3600")) }
        assertNull(assertThrows(AuthException::class.java) { f.client.uploadTechnicalTelemetry(batch, session, IdentityScope()) }.retryAfterSeconds)
    }

    @Test fun technicalTelemetryIsProofBoundAndDisabledEndpointDoesNotAcknowledge() {
        val f=Fixture();val current=f.current()
        val batch=TechnicalTelemetry.Batch(1,Identity.random(),52,0,1,listOf(
            TechnicalTelemetry.Event(Identity.random(),now,1,0,"vpn","online","unknown")))
        var status=200
        var receipt="""{"schemaVersion":1,"eventIds":["${batch.events.single().id}"]}"""
        f.handler={method,url,headers,raw,_,maxReply->
            assertEquals("POST",method);assertEquals(b.apiOrigin+TechnicalTelemetry.PATH,url)
            assertEquals("application/json",headers["Content-Type"]);assertEquals(2048,maxReply)
            val bytes=checkNotNull(raw)
            assertArrayEquals(batch.body(),bytes)
            val proof=Identity.objectJSON(Policy.utf8(Policy.decode64(headers.getValue("DPoP").split('.')[1])))
            assertEquals(Identity.hash(bytes),proof.getValue("req_hash").jsonPrimitive.content)
            json(status,text=receipt)
        }
        assertTrue(f.client.uploadTechnicalTelemetry(batch,current,IdentityScope()))
        receipt="""{"schemaVersion":1,"eventIds":["${Identity.random()}"]}"""
        assertFalse(f.client.uploadTechnicalTelemetry(batch,current,IdentityScope()))
        receipt=""
        status=204
        assertFalse(f.client.uploadTechnicalTelemetry(batch,current,IdentityScope()))
        status=404
        assertFalse(f.client.uploadTechnicalTelemetry(batch,current,IdentityScope()))
    }
    @Test fun administrationHintIsBoundedAndOlderServersDenyNavigation() {
        val f=Fixture(b.copy(controlPanelOrigin="https://control.example.invalid"));val current=f.current()
        var response=json(text="""{"schemaVersion":1,"untilMs":${now+60_000}}""")
        f.handler={method,url,headers,body,_,maximum->
            assertEquals("GET",method);assertEquals(b.apiOrigin+"/v1/device/control-panel",url)
            assertEquals("DPoP "+current.session.accessToken,headers["Authorization"])
            assertNull(body);assertEquals(1024,maximum);response
        }
        val expiry=f.client.controlPanelUntilElapsed(current,IdentityScope())
        assertTrue(expiry in (f.elapsed+58_000)..(f.elapsed+60_000))
        response=json(text="""{"schemaVersion":1,"untilMs":0}""")
        assertEquals(0L,f.client.controlPanelUntilElapsed(current,IdentityScope()))
        response=json(404)
        assertEquals(0L,f.client.controlPanelUntilElapsed(current,IdentityScope()))
        response=json(text="""{"schemaVersion":1,"untilMs":${now+600_000}}""")
        error(AuthFailure.INVALID_REPLY){f.client.controlPanelUntilElapsed(current,IdentityScope())}
    }
    @Test fun sourceFetchUploadBindsTheCompleteBinaryFrameToTheDeviceProof() {
        val f=Fixture();val session=f.current();val scope=IdentityScope()
        val lease=DeviceSubscription.Lease(Identity.random(),Identity.random(),now/1000+60,listOf("wifi"),
            SubscriptionCredential("https://source.example.invalid/list?key=synthetic"))
        val payload=ByteArray(10_000){(it%7).toByte()}
        var leaseReply=json(text=Canonical.json.encodeToString(lease))
        f.handler={method,url,headers,body,_,maximum->
            val proof=Identity.objectJSON(Policy.utf8(Policy.decode64(headers.getValue("DPoP").split('.')[1])))
            assertEquals(Identity.hash(session.session.accessToken.toByteArray()),proof.getValue("ath").jsonPrimitive.content)
            if(method=="GET") {
                assertEquals(b.apiOrigin+DeviceSubscription.CLAIM_PATH,url)
                assertNull(body);assertEquals(65_536,maximum);leaseReply
            } else {
                assertEquals(b.apiOrigin+DeviceSubscription.RESULT_PATH,url)
                assertEquals("application/octet-stream",headers["Content-Type"])
                val raw=checkNotNull(body)
                assertArrayEquals((lease.jobId+"\n"+lease.lease+"\n").toByteArray()+payload,raw)
                assertEquals(Identity.hash(raw),proof.getValue("req_hash").jsonPrimitive.content)
                json(204,text="")
            }
        }
        val claim=f.client.claimSubscription(session,scope)
        assertEquals(lease,claim.lease)
        f.client.submitSubscription(claim,payload,session,scope)
        error(AuthFailure.INVALID_REPLY){f.client.submitSubscription(claim,byteArrayOf(),session,scope)}
        leaseReply=json(204,text="");assertTrue(f.client.claimSubscription(session,scope).available)
        leaseReply=json(404);assertFalse(f.client.claimSubscription(session,scope).available)
        leaseReply=json(text=Canonical.json.encodeToString(lease.copy(until=now/1000)))
        error(AuthFailure.INVALID_REPLY){f.client.claimSubscription(session,scope)}
    }
    @Test fun conditionalSourceLeaseSignsMetadataAndFallsBackOnOldServers() {
        val f=Fixture();val session=f.current();val scope=IdentityScope()
        val lease=DeviceSubscription.Lease(Identity.random(),Identity.random(),now/1000+60,listOf("wifi"),
            SubscriptionCredential("https://source.example.invalid/list"),DeviceSubscription.Validators("\"previous\""))
        val seen=mutableListOf<String>()
        var newEndpoint=true
        f.handler={method,url,headers,body,_,_->
            val path=url.removePrefix(b.apiOrigin);seen.add(path)
            when(path) {
                DeviceSubscription.CONDITIONAL_CLAIM_PATH -> {
                    assertEquals("GET",method)
                    if(newEndpoint)json(text=Canonical.json.encodeToString(lease)) else json(404)
                }
                DeviceSubscription.CLAIM_PATH -> json(text=Canonical.json.encodeToString(lease.copy(validators=null)))
                DeviceSubscription.CONDITIONAL_RESULT_PATH -> {
                    assertEquals("POST",method)
                    val raw=checkNotNull(body)
                    val proof=Identity.objectJSON(Policy.utf8(Policy.decode64(headers.getValue("DPoP").split('.')[1])))
                    assertEquals(Identity.hash(raw),proof.getValue("req_hash").jsonPrimitive.content)
                    assertArrayEquals(byteArrayOf(0,83,52,52,51,2),raw.copyOfRange(88,94))
                    val size=((raw[94].toInt() and 255) shl 8) or (raw[95].toInt() and 255)
                    assertEquals(96+size,raw.size)
                    val metadata=Identity.objectJSON(raw.copyOfRange(96,raw.size).decodeToString())
                    assertEquals(304,metadata.getValue("status").jsonPrimitive.int)
                    assertEquals("upload=1; download=2; total=10; expire=0",metadata.getValue("quota").jsonPrimitive.content)
                    json(204,text="")
                }
                else -> kotlin.error("unexpected operation")
            }
        }
        val claim=f.client.claimSubscription(session,scope,conditional=true)
        assertTrue(claim.conditional);assertEquals(lease,claim.lease)
        val response=Reply(304,mapOf("subscription-userinfo" to listOf("upload=1; download=2; total=10; expire=0")),byteArrayOf())
        f.client.submitSubscriptionResult(claim,response,session,scope)
        error(AuthFailure.INVALID_REPLY) {f.client.submitSubscriptionResult(claim,response.copy(body=byteArrayOf(1)),session,scope)}
        val gone=lease.conditionalFrame(Reply(410,mapOf("etag" to listOf("\"ignored\"")),"provider error".toByteArray()))
        assertEquals("""{"status":410}""",gone.copyOfRange(96,gone.size).decodeToString())
        newEndpoint=false
        val fallback=f.client.claimSubscription(session,scope,conditional=true)
        assertFalse(fallback.conditional);assertNull(fallback.lease?.validators)
        assertEquals(listOf(DeviceSubscription.CONDITIONAL_CLAIM_PATH,DeviceSubscription.CONDITIONAL_RESULT_PATH,
            DeviceSubscription.CONDITIONAL_CLAIM_PATH,DeviceSubscription.CLAIM_PATH),seen)
    }
    @Test fun emptyProviderResultsSignOnlyTheStatusMarkerAndOptionalQuota() {
        val f=Fixture();val session=f.current();val scope=IdentityScope()
        val lease=DeviceSubscription.Lease(Identity.random(),Identity.random(),now/1000+60,listOf("wifi"),
            SubscriptionCredential("https://source.example.invalid/list"))
        val claim=DeviceSubscription.Claim(lease,true,session.time,conditional=true)
        val validators=mapOf("etag" to listOf("\"unused\""),"last-modified" to listOf("Wed, 21 Oct 2015 07:28:00 GMT"))
        val quota="upload=1; download=2; total=3; expire=1"
        var sent=0
        for(status in listOf(200,204))for(includeQuota in listOf(true,false)) {
            val providerHeaders=if(includeQuota)validators+("subscription-userinfo" to listOf(quota)) else validators
            f.handler={method,url,headers,body,_,_->
                assertEquals("POST",method)
                assertEquals(b.apiOrigin+DeviceSubscription.CONDITIONAL_RESULT_PATH,url)
                val raw=checkNotNull(body)
                val proof=Identity.objectJSON(Policy.utf8(Policy.decode64(headers.getValue("DPoP").split('.')[1])))
                assertEquals(Identity.hash(raw),proof.getValue("req_hash").jsonPrimitive.content)
                val expected=Canonical.encode(buildJsonObject {
                    put("empty",true);put("status",status)
                    if(includeQuota)put("quota",quota)
                }).toByteArray()
                val prefix=(lease.jobId+"\n"+lease.lease+"\n").toByteArray()+byteArrayOf(0,83,52,52,51,2)
                assertArrayEquals(prefix+byteArrayOf(0,expected.size.toByte())+expected,raw)
                sent++
                json(204,text="")
            }
            val empty=Reply(status,providerHeaders,byteArrayOf())
            f.client.submitSubscriptionResult(claim,empty,session,scope)
            error(AuthFailure.INVALID_REPLY) {f.client.submitSubscriptionResult(claim.copy(conditional=false),empty,session,scope)}
        }
        val invalid=listOf(Reply(204,emptyMap(),byteArrayOf(1)),Reply(304,emptyMap(),byteArrayOf()),
            Reply(200,mapOf("subscription-userinfo" to listOf("x".repeat(1025))),byteArrayOf()),
            Reply(204,mapOf("subscription-userinfo" to listOf("expire=1\n")),byteArrayOf()))
        for(reply in invalid)error(AuthFailure.INVALID_REPLY) {f.client.submitSubscriptionResult(claim,reply,session,scope)}
        assertEquals(4,sent)
        val one=lease.conditionalFrame(Reply(200,mapOf("etag" to validators.getValue("etag")),byteArrayOf(1)))
        assertEquals(1,one.last().toInt())
        val metadata=Identity.objectJSON(one.copyOfRange(96,one.size-1).decodeToString())
        assertEquals(setOf("etag","status"),metadata.keys)
    }
    @Test fun subscriptionHtmlSignsOnlyMarkerAndOptionalQuotaAndRejectsLegacy() {
        val f=Fixture();val session=f.current();val scope=IdentityScope()
        val lease=DeviceSubscription.Lease(Identity.random(),Identity.random(),now/1000+60,listOf("wifi"),
            SubscriptionCredential("https://source.example.invalid/list"),DeviceSubscription.Validators("\"previous\""))
        val claim=DeviceSubscription.Claim(lease,true,session.time,conditional=true)
        val legacy=claim.copy(lease=lease.copy(validators=null),conditional=false)
        val profile="socks5://proxy.example.invalid:1080#synthetic".toByteArray()
        var sent=0
        for(quota in listOf(null,"upload=1; download=2; total=3; expire=1","expire="+"1".repeat(1017))) {
            val fields=mutableMapOf("content-type" to listOf("TeXT/HtmL; ChArSeT=\"UTF-8\""),
                "etag" to listOf("\"untrusted\""),"last-modified" to listOf("Wed, 21 Oct 2015 07:28:00 GMT"))
            if(quota!=null)fields["subscription-userinfo"]=listOf(quota)
            val reply=Reply(200,fields,profile.copyOf())
            f.handler={method,url,headers,body,_,_->
                assertEquals("POST",method)
                assertEquals(b.apiOrigin+DeviceSubscription.CONDITIONAL_RESULT_PATH,url)
                assertTrue(reply.body.all {it==0.toByte()})
                val raw=checkNotNull(body)
                val proof=Identity.objectJSON(Policy.utf8(Policy.decode64(headers.getValue("DPoP").split('.')[1])))
                assertEquals(Identity.hash(raw),proof.getValue("req_hash").jsonPrimitive.content)
                val metadata=Canonical.encode(buildJsonObject {
                    put("html",true);put("status",200)
                    if(quota!=null)put("quota",quota)
                }).toByteArray()
                val prefix=(lease.jobId+"\n"+lease.lease+"\n").toByteArray()+byteArrayOf(0,83,52,52,51,2)
                val size=byteArrayOf((metadata.size ushr 8).toByte(),metadata.size.toByte())
                assertTrue((prefix+size+metadata).contentEquals(raw))
                sent++
                json(204,text="")
            }
            f.client.submitSubscriptionResult(claim,reply,session,scope)
            val previous=reply.copy(body=profile.copyOf())
            error(AuthFailure.INVALID_REPLY) {f.client.submitSubscriptionResult(legacy,previous,session,scope)}
            assertTrue(previous.body.all {it==0.toByte()})
        }
        assertEquals(3,sent)
        f.handler={_,url,_,body,_,_->
            assertEquals(b.apiOrigin+DeviceSubscription.RESULT_PATH,url)
            val expected=(lease.jobId+"\n"+lease.lease+"\n").toByteArray()+profile
            assertTrue(expected.contentEquals(checkNotNull(body)))
            sent++
            json(204,text="")
        }
        f.client.submitSubscriptionResult(legacy,Reply(200,mapOf("content-type" to listOf("text/plain")),
            profile.copyOf()),session,scope)
        assertEquals(4,sent)
    }

    @Test fun subscriptionHtmlRejectsAmbiguousHeadersBeforeSubmission() {
        val f=Fixture();val session=f.current();val scope=IdentityScope()
        val lease=DeviceSubscription.Lease(Identity.random(),Identity.random(),now/1000+60,listOf("wifi"),
            SubscriptionCredential("https://source.example.invalid/list"))
        val claim=DeviceSubscription.Claim(lease,true,session.time,conditional=true)
        f.handler={_,_,_,_,_,_->throw AssertionError("unexpected provider submission")}
        val html=mapOf("content-type" to listOf("text/html"))
        val invalid=listOf(
            html+("Content-Type" to listOf("text/plain")),
            mapOf("content-type" to listOf("text/plain","text/html")),
            mapOf("content-type" to listOf("text/html","text/html")),
            mapOf("content-type" to listOf("text/plain; charset=utf-8, text/html")),
            mapOf("content-type" to listOf("text/html; charset=UTF-8; Charset=other")),
            mapOf("content-type" to listOf("text/html; charset=\"unfinished")),
            mapOf("content-type" to listOf("text /html")),
            mapOf("content-type" to listOf("text/*")),
            mapOf("content-type" to listOf("")),
            html+("subscription-userinfo" to listOf("expire=1","expire=2")),
            html+("subscription-userinfo" to listOf("")),
            html+("subscription-userinfo" to listOf(" ")),
            html+("subscription-userinfo" to listOf("expire=1\n")),
            html+("subscription-userinfo" to listOf("x".repeat(1025)))
        )
        for(fields in invalid)for(conditional in listOf(true,false)) {
            val reply=Reply(200,fields,"synthetic-private-body".toByteArray())
            error(AuthFailure.INVALID_REPLY) {
                f.client.submitSubscriptionResult(claim.copy(conditional=conditional),reply,session,scope)
            }
            assertTrue(reply.body.all {it==0.toByte()})
            assertFalse(reply.toString().contains("synthetic-private-body"))
        }
    }

    @Test fun activationReportBindsBodyToCurrentDeviceProofAndSupportsOlderServers() {
        val f=Fixture();val current=f.current()
        val report=DeviceActivationReport(1,2,Identity.random(),3,"rolled_back",1)
        var response=204
        f.handler={method,url,headers,body,_,maximum->
            assertEquals("POST",method);assertEquals(b.apiOrigin+"/v1/device/policy/status",url)
            assertEquals(8192,maximum);assertEquals("application/json",headers["Content-Type"])
            assertEquals("DPoP "+current.session.accessToken,headers["Authorization"])
            val raw=checkNotNull(body)
            val proof=Identity.objectJSON(Policy.utf8(Policy.decode64(headers.getValue("DPoP").split('.')[1])))
            assertEquals(Identity.hash(raw),proof.getValue("req_hash").jsonPrimitive.content)
            assertEquals(current.session.nonce,proof.getValue("nonce").jsonPrimitive.content)
            assertEquals(report,Canonical.json.decodeFromString<DeviceActivationReport>(raw.toString(Charsets.UTF_8)))
            json(response,text="")
        }
        assertTrue(f.client.reportActivation(report,current,IdentityScope()))
        response=404;assertFalse(f.client.reportActivation(report,current,IdentityScope()))
        error(AuthFailure.INVALID_REPLY) {f.client.reportActivation(report,current.copy(session=current.session.copy(accessUntilMs=now)),IdentityScope())}
        assertEquals(2,f.requests.size)
    }
    private fun capabilitySnapshot(caps:List<String>,version:Long)=Canonical.encode(buildJsonObject {
        put("version",version);put("hash",CapabilityNegotiation.hash(caps));put("capabilities",JsonArray(caps.map(::JsonPrimitive)))
        put("authorityHash",Identity.hash("capability-fixture-authority".toByteArray()))
    })
    private fun capabilityReply(body:ByteArray,state:String,version:Long=0,error:String?=null)=Canonical.encode(buildJsonObject {
        val input=Identity.objectJSON(body.toString(Charsets.UTF_8))
        put("requestId",input.getValue("requestId"));put("state",state);put("version",version)
        put("hash",if(state=="approved")CapabilityNegotiation.hash(input.getValue("capabilities").jsonArray.map {it.jsonPrimitive.content}) else "")
        if(error!=null)put("error",error)
    })
    @Test fun deviceCapabilitiesReusePendingBytesAndRecoverAnUnknownApprovalAck() {
        val f=Fixture();val scope=IdentityScope();val base=IdentityOperation.requiredCapabilities;val wanted=IdentityOperation.xmuxCapabilities
        var caps=base;var version=0L;var posts=0;val bodies=mutableListOf<String>()
        f.handler={method,url,headers,body,_,maximum->
            assertEquals(b.apiOrigin+"/v1/device/capabilities",url);assertEquals(8192,maximum)
            val proof=Identity.objectJSON(Policy.utf8(Policy.decode64(headers.getValue("DPoP").split('.')[1])))
            assertEquals(session().nonce,proof.getValue("nonce").jsonPrimitive.content)
            assertEquals("DPoP "+session().accessToken,headers.getValue("Authorization"))
            if(method=="GET")json(text=capabilitySnapshot(caps,version),extra=mapOf("x-syn443-device-capability-schema" to "18/15")) else {
                val raw=checkNotNull(body);assertEquals(Identity.hash(raw),proof.getValue("req_hash").jsonPrimitive.content)
                bodies+=raw.toString(Charsets.UTF_8);posts++
                if(posts==1)json(text=capabilityReply(raw,"queued")) else {
                    caps=wanted;version=1
                    throw DeliveryException(DeliveryFailure.TRANSPORT)
                }
            }
        }
        error(AuthFailure.PENDING){f.client.negotiateCapabilities(f.current(),wanted,scope)}
        error(AuthFailure.TRANSPORT){f.client.negotiateCapabilities(f.current(),wanted,scope)}
        assertEquals(2,posts);assertEquals(bodies[0],bodies[1])
        assertEquals(wanted.sorted(),f.client.negotiateCapabilities(f.current(),wanted,scope));assertEquals(2,posts)
    }
    @Test fun independentlyApprovedCapabilitiesAreConfirmedBeforeBecomingProtectedMetadata() {
        val f=Fixture();var approved=false;var posts=0
        f.handler={method,_,_,body,_,_->
            if(method=="GET")json(text=capabilitySnapshot(if(approved)IdentityOperation.supportedCapabilities else IdentityOperation.requiredCapabilities,if(approved)1 else 0),
                extra=mapOf("x-syn443-device-capability-schema" to "19/16"))
            else {approved=true;posts++;json(text=capabilityReply(checkNotNull(body),"approved",1))}
        }
        assertEquals(IdentityOperation.supportedCapabilities.sorted(),f.client.negotiateCapabilities(f.current(),IdentityOperation.supportedCapabilities,IdentityScope()))
        assertEquals(1,posts)
        approved=false
        f.handler={method,_,_,body,_,_->if(method=="GET")json(text=capabilitySnapshot(IdentityOperation.requiredCapabilities,0))
            else json(text=capabilityReply(checkNotNull(body),"approved",1))}
        error(AuthFailure.INVALID_REPLY){f.client.negotiateCapabilities(f.current(),IdentityOperation.supportedCapabilities,IdentityScope())}
    }

    @Test fun oldCapabilitySchemaDoesNotAdmitAnXmuxProposalAndStillRecognizesApprovedAvailability() {
        val f=Fixture()
        val before=IdentityOperation.legacyEnrollmentCapabilities
        val supported=IdentityOperation.supportedCapabilities
        val header="x-syn443-device-capability-schema"
        for(hints in listOf(emptyList(),listOf("17/14"),listOf("18/15","18/15"),listOf("18/15, 18/15"))) {
            f.handler={method,_,_,body,_,_->
                assertEquals("GET",method);assertNull(body)
                val response=json(text=capabilitySnapshot(before,4))
                if(hints.isEmpty())response else response.copy(headers=response.headers+(header to hints))
            }
            assertEquals(before.sorted(),f.client.negotiateCapabilities(f.current(),supported,IdentityScope()))
        }
        f.handler={method,_,_,body,_,_->
            assertEquals("GET",method);assertNull(body)
            json(text=capabilitySnapshot(supported,5))
        }
        assertEquals(supported.sorted(),f.client.negotiateCapabilities(f.current(),supported,IdentityScope()))
        assertEquals(5,f.requests.size)
    }

    private fun fullDeviceInventory(): List<String> = (IdentityOperation.supportedCapabilities + listOf(
        CapabilityNegotiation.CELLULAR_DETECTION, "netbird.direct", "netbird.vless", "netbird.restricted.v1"
    )).sorted()

    private fun inventoryWire(names: List<String>, revision: Long): String {
        val sorted = names.sorted()
        val digest = Identity.hash(Canonical.encode(JsonArray(sorted.map(::JsonPrimitive))).toByteArray(Charsets.UTF_8))
        return Canonical.encode(buildJsonObject {
            put("version", revision)
            put("hash", digest)
            put("capabilities", JsonArray(sorted.map(::JsonPrimitive)))
            put("authorityHash", Identity.hash("inventory-fixture".toByteArray()))
        })
    }

    @Test fun extendedInventoryIsAnExplicitBoundReadWithoutFeatureOptIns() {
        val full = fullDeviceInventory()
        val original = IdentityOperation.supportedCapabilities.sorted()
        assertEquals(22, full.size)
        for ((schema, inventory) in listOf("18/15" to original,
            "19/16" to (original + CapabilityNegotiation.CELLULAR_DETECTION).sorted(), "22/19" to full)) {
            val f = Fixture()
            var calls = 0
            f.handler = { method, url, headers, body, _, _ ->
                calls++
                assertEquals("GET", method)
                assertEquals(b.apiOrigin + "/v1/device/capabilities", url)
                assertNull(body)
                assertEquals("1", headers["X-SYN443-Accept-HTTPS-Body"])
                assertEquals("1", headers["X-SYN443-Accept-Extended-Capabilities"])
                assertFalse(headers.containsKey("X-SYN443-Accept-Cellular-Detection"))
                assertFalse(headers.containsKey("X-SYN443-Accept-NetBird-Restricted"))
                json(text = inventoryWire(inventory, inventory.size - 3L),
                    extra = mapOf("x-syn443-device-capability-schema" to schema))
            }
            val observed = f.client.approvedInventory(f.current(), IdentityScope())
            assertEquals(inventory, observed.capabilities)
            assertEquals(inventory.size - 3L, observed.version)
            assertEquals(1, calls)
            assertFalse(observed.toString().contains(observed.authorityHash))
            assertEquals(original, IdentityOperation.supportedCapabilities.sorted())
        }
        assertThrows(IllegalArgumentException::class.java) { CapabilityNegotiation.snapshot(inventoryWire(full, 19)) }
        assertThrows(IllegalArgumentException::class.java) { CapabilityNegotiation.declaration(full) }
    }

    @Test fun extendedInventoryRejectsAmbiguousUnsupportedOrInconsistentReplies() {
        val full = fullDeviceInventory()
        val ok = inventoryWire(full, 19)
        for ((hints, wire) in listOf(
            emptyList<String>() to ok, listOf("22/19", "22/19") to ok, listOf("22/19, 22/19") to ok,
            listOf("23/20") to ok, listOf("19/16") to ok, listOf("18/15") to ok,
            listOf("22/19") to inventoryWire(full + "extra", 19),
            listOf("22/19") to inventoryWire(full, 20),
            listOf("22/19") to inventoryWire(full.dropLast(1), 19),
            listOf("22/19") to inventoryWire(full.dropLast(1) + full.first(), 19),
            listOf("22/19") to ok.replace("netbird.direct", "netbird.changed")
        )) {
            val f = Fixture()
            f.handler = { method, _, _, _, _, _ ->
                assertEquals("GET", method)
                val response = json(text = wire)
                response.copy(headers = response.headers + ("x-syn443-device-capability-schema" to hints))
            }
            assertThrows(AuthException::class.java) { f.client.approvedInventory(f.current(), IdentityScope()) }
        }
    }

    private fun extendedHead(names: List<String>, revision: Long): Reply =
        json(text = inventoryWire(names, revision), extra = mapOf("x-syn443-device-capability-schema" to "22/19"))

    private fun restrictedReceipt(body: ByteArray, state: String, revision: Long = 0): Reply {
        val input = Identity.objectJSON(Policy.utf8(body))
        val hash = Identity.hash(Canonical.encode(input.getValue("capabilities")).toByteArray(Charsets.UTF_8))
        return json(text = Canonical.encode(buildJsonObject {
            put("requestId", input.getValue("requestId"))
            put("state", state)
            put("version", revision)
            put("hash", if (state == "approved") hash else "")
            if (state == "rejected") put("error", "capability_denied")
        }))
    }

    @Test fun restrictedInventoryRequiresTheExactExtendedHeadAndKeepsLegacyNegotiationSeparate() {
        val full = fullDeviceInventory()
        val original = IdentityOperation.supportedCapabilities
        for ((names, version) in listOf(original to 0L, (full - Policy.NETBIRD_RESTRICTED) to 18L)) {
            val f = Fixture()
            val current = f.current()
            val before = CapabilityNegotiation.inventory(inventoryWire(names, version), "22/19")
            val device = "device/${current.authority}/${current.keyThumbprint}/${current.session.deviceId}/${current.session.generation}"
            val expected = checkNotNull(CapabilityNegotiation.restrictedOperation(device, before))
            val methods = mutableListOf<String>()
            f.handler = { method, url, headers, body, _, limit ->
                methods += method
                assertEquals(b.apiOrigin + "/v1/device/capabilities", url)
                assertEquals(8192, limit)
                assertEquals("DPoP " + current.session.accessToken, headers["Authorization"])
                assertEquals(mapOf("X-SYN443-Accept-HTTPS-Body" to "1", "X-SYN443-Accept-Extended-Capabilities" to "1"),
                    headers.filterKeys { it.startsWith("X-SYN443-") })
                val claims = Identity.objectJSON(Policy.utf8(Policy.decode64(headers.getValue("DPoP").split('.')[1])))
                assertEquals(method, claims.getValue("htm").jsonPrimitive.content)
                assertEquals(url, claims.getValue("htu").jsonPrimitive.content)
                if (method == "POST") {
                    assertEquals("application/json", headers["Content-Type"])
                    assertEquals(expected.body, Policy.utf8(checkNotNull(body)))
                    assertEquals(Identity.hash(body), claims.getValue("req_hash").jsonPrimitive.content)
                    val input = Identity.objectJSON(Policy.utf8(body))
                    assertEquals(before.hash, input.getValue("previousHash").jsonPrimitive.content)
                    assertEquals(full, input.getValue("capabilities").jsonArray.map { it.jsonPrimitive.content })
                    restrictedReceipt(body, "approved", version + 1)
                } else {
                    assertNull(body)
                    assertFalse("req_hash" in claims)
                    if (methods.size == 1) extendedHead(names, version) else extendedHead(full, version + 1)
                }
            }
            val approved = f.client.negotiateRestrictedInventory(current, IdentityScope())
            assertEquals(listOf("GET", "POST", "GET"), methods)
            assertEquals(expected.expectedVersion, approved.version)
            assertEquals(expected.proposedHash, approved.hash)
            assertEquals(before.authorityHash, approved.authorityHash)
            assertEquals(full, approved.capabilities)
            assertEquals(approved, f.client.negotiateRestrictedInventory(current, IdentityScope()))
            assertEquals(listOf("GET", "POST", "GET", "GET"), methods)
            f.handler = { method, _, headers, _, _, _ ->
                assertEquals("GET", method)
                assertFalse("X-SYN443-Accept-Extended-Capabilities" in headers)
                json(text = inventoryWire(original, 0), extra = mapOf("x-syn443-device-capability-schema" to "19/16"))
            }
            assertEquals(original.sorted(), f.client.negotiateCapabilities(current, original, IdentityScope()))
            assertEquals(18, IdentityOperation.supportedCapabilities.size)
        }
    }

    @Test fun restrictedInventoryProposalBindsDeviceGenerationAndRetriesIdenticalBytes() {
        val f = Fixture()
        val bodies = mutableListOf<String>()
        val challenge = Identity.hash("synthetic-challenge".toByteArray())
        val current = f.current()
        val rotated = f.current(session(generation = 1))
        val other = f.current(session(device = Identity.hash("other-device".toByteArray())))
        for (owner in listOf(current, current, rotated, other)) {
            var posts = 0
            f.handler = { method, _, headers, body, _, _ ->
                if (method == "GET") extendedHead(IdentityOperation.supportedCapabilities, 0) else {
                    assertEquals("1", headers["X-SYN443-Accept-Extended-Capabilities"])
                    assertEquals("1", headers["X-SYN443-Accept-HTTPS-Body"])
                    val claims = Identity.objectJSON(Policy.utf8(Policy.decode64(headers.getValue("DPoP").split('.')[1])))
                    assertEquals(if (posts == 0) owner.session.nonce else challenge, claims.getValue("nonce").jsonPrimitive.content)
                    bodies += Policy.utf8(checkNotNull(body))
                    if (++posts == 1) json(401, """{"code":"use_dpop_nonce"}""", mapOf("dpop-nonce" to challenge))
                    else restrictedReceipt(body, if (owner == other) "rejected" else "queued")
                }
            }
            error(if (owner == other) AuthFailure.CONFLICT else AuthFailure.PENDING) {
                f.client.negotiateRestrictedInventory(owner, IdentityScope())
            }
            assertEquals(2, posts)
            assertEquals(bodies.last(), bodies[bodies.lastIndex - 1])
        }
        assertEquals(12, f.requests.size)
        assertEquals(bodies[0], bodies[2])
        assertEquals(3, bodies.map { Identity.objectJSON(it).getValue("requestId") }.distinct().size)
    }

    @Test fun restrictedInventoryNeverDowngradesOrAcceptsAnUnconfirmedHead() {
        val original = IdentityOperation.supportedCapabilities
        val full = fullDeviceInventory()
        val schema = "x-syn443-device-capability-schema"
        val first = extendedHead(original, 0)
        val confirmed = extendedHead(full, 1)
        val after = CapabilityNegotiation.inventory(inventoryWire(full, 1), "22/19")
        fun substitute(field: String): Reply = confirmed.copy(body = inventoryWire(full, 1)
            .replace(field, Identity.hash("foreign".toByteArray())).toByteArray())
        fun attempt(start: Reply, last: Reply, expected: Int, receipt: ((ByteArray) -> Reply)? = null) {
            val f = Fixture()
            f.handler = { method, _, _, body, _, _ ->
                when (f.requests.size) {
                    1 -> start
                    2 -> {
                        assertEquals("POST", method)
                        val request = checkNotNull(body)
                        receipt?.invoke(request) ?: restrictedReceipt(request, "approved", 1)
                    }
                    3 -> last
                    else -> throw AssertionError("unexpected negotiation retry")
                }
            }
            error(AuthFailure.INVALID_REPLY) { f.client.negotiateRestrictedInventory(f.current(), IdentityScope()) }
            assertEquals(expected, f.requests.size)
        }
        for (values in listOf(emptyList(), listOf("19/16"), listOf("18/15"), listOf("22/19", "22/19"), listOf("23/20"))) {
            attempt(first.copy(headers = first.headers + (schema to values)), confirmed, 1)
            attempt(first, confirmed.copy(headers = confirmed.headers + (schema to values)), 3)
        }
        attempt(extendedHead(original + "unknown.feature", 1), confirmed, 1)
        attempt(first, confirmed, 2) { restrictedReceipt(it, "approved", 2) }
        attempt(first, confirmed, 2) {
            val receipt = restrictedReceipt(it, "approved", 1)
            receipt.copy(headers = receipt.headers + (schema to listOf("19/16")))
        }
        for (unconfirmed in listOf(first, extendedHead(full, 2), extendedHead(full - Policy.NETBIRD_RESTRICTED, 1),
            substitute(after.authorityHash), substitute(after.hash), extendedHead(full - "netbird.direct" + "unknown.feature", 1))) {
            attempt(first, unconfirmed, 3)
        }
    }

    @Test fun restrictedInventoryRechecksTheForegroundOwnerBeforeEveryWriteAndAfterReplies() {
        for (propose in listOf(true, false)) {
            for (step in 1..(if (propose) 3 else 1)) for (atDispatch in listOf(true, false)) {
                val f = Fixture()
                var current = true
                val guard: () -> Unit = { if (!current) throw AuthException(AuthFailure.CANCELLED) }
                f.handler = { _, _, _, body, child, _ ->
                    if (f.requests.size == step) {
                        current = false
                        if (atDispatch) {
                            child.checkDispatch()
                            fail("stale inventory owner reached the dispatch")
                        }
                    }
                    when {
                        !propose || f.requests.size == 3 -> extendedHead(fullDeviceInventory(), 1)
                        f.requests.size == 1 -> extendedHead(IdentityOperation.supportedCapabilities, 0)
                        else -> restrictedReceipt(checkNotNull(body), "approved", 1)
                    }
                }
                error(AuthFailure.CANCELLED) {
                    if (propose) f.client.negotiateRestrictedInventory(f.current(), IdentityScope(), guard)
                    else f.client.approvedInventory(f.current(), IdentityScope(), guard)
                }
                assertEquals(step, f.requests.size)
            }
        }
    }

    @Test fun restrictedInventoryChecksSessionCancellationAndExpiryAtEveryWrite() {
        val f = Fixture()
        val current = f.current()
        val other = Identity.hash("foreign-owner".toByteArray())
        for (invalid in listOf(current.copy(keyThumbprint = other), current.copy(authority = other),
            f.current(session(device = "../foreign")), f.current(session(generation = -1)))) {
            error(AuthFailure.INVALID_REPLY) { f.client.negotiateRestrictedInventory(invalid, IdentityScope()) }
        }
        error(AuthFailure.REAUTHENTICATE) {
            f.client.negotiateRestrictedInventory(f.current(session().copy(accessUntilMs = now + 1_000)), IdentityScope())
        }
        error(AuthFailure.CANCELLED) { f.client.negotiateRestrictedInventory(current, IdentityScope().also { it.cancel() }) }
        assertTrue(f.requests.isEmpty())
        for (step in 1..3) for (cancel in listOf(false, true)) {
            val trial = Fixture()
            val owner = trial.current(session().copy(accessUntilMs = now + 1_500))
            val scope = IdentityScope()
            trial.handler = { _, _, _, body, child, _ ->
                if (trial.requests.size == step) {
                    if (cancel) scope.cancel() else {
                        trial.elapsed += 500
                        child.checkDispatch()
                        fail("expired dispatch")
                    }
                }
                when (trial.requests.size) {
                    1 -> extendedHead(IdentityOperation.supportedCapabilities, 0)
                    2 -> restrictedReceipt(checkNotNull(body), "approved", 1)
                    else -> extendedHead(fullDeviceInventory(), 1)
                }
            }
            error(if (cancel) AuthFailure.CANCELLED else AuthFailure.REAUTHENTICATE) {
                trial.client.negotiateRestrictedInventory(owner, scope)
            }
            assertEquals(step, trial.requests.size)
        }
        // A valid write does not preserve authorization across a delayed reply.
        val short = f.current(session().copy(accessUntilMs = now + 1_500))
        f.handler = { _, _, _, body, _, _ ->
            when (f.requests.size) {
                1 -> extendedHead(IdentityOperation.supportedCapabilities, 0)
                2 -> restrictedReceipt(checkNotNull(body), "approved", 1)
                else -> {
                    f.elapsed += 500
                    extendedHead(fullDeviceInventory(), 1)
                }
            }
        }
        error(AuthFailure.REAUTHENTICATE) { f.client.negotiateRestrictedInventory(short, IdentityScope()) }
        assertEquals(3, f.requests.size)
    }

    @Test fun httpsBodyOptInAndProposalsRespectServerSchemaAndDetectorApproval() {
        val current = IdentityOperation.supportedCapabilities
        val xmux = IdentityOperation.xmuxCapabilities
        val detector = CapabilityNegotiation.CELLULAR_DETECTION
        val header = "X-SYN443-Accept-HTTPS-Body"
        val schema = "x-syn443-device-capability-schema"
        fun scenario(hints: List<String>, initial: List<String>, expected: List<String>) {
            val f = Fixture()
            var available = initial
            var version = initial.size - IdentityOperation.requiredCapabilities.size.toLong()
            var posts = 0
            f.handler = { method, url, headers, body, _, _ ->
                assertEquals(b.apiOrigin + "/v1/device/capabilities", url)
                if (method == "GET") {
                    assertEquals("1", headers[header])
                    val reply = json(text = capabilitySnapshot(available, version))
                    reply.copy(headers = reply.headers + (schema to hints))
                } else {
                    assertEquals("POST", method)
                    assertFalse(header in headers)
                    val bytes = checkNotNull(body)
                    val wire = Identity.objectJSON(bytes.toString(Charsets.UTF_8))
                    assertEquals(CapabilityNegotiation.hash(initial), wire.getValue("previousHash").jsonPrimitive.content)
                    available = wire.getValue("capabilities").jsonArray.map { it.jsonPrimitive.content }
                    assertEquals(expected.sorted(), available)
                    posts++
                    json(text = capabilityReply(bytes, "approved", ++version))
                }
            }
            assertEquals(expected.sorted(), f.client.negotiateCapabilities(f.current(), current, IdentityScope()))
            assertEquals(if (initial == expected) 0 else 1, posts)
            f.handler = { method, url, headers, _, _, _ ->
                assertEquals("GET", method)
                assertEquals(b.apiOrigin + "/v1/devices/capabilities", url)
                assertEquals("1", headers[header])
                json(text = capabilitySnapshot(available, version))
            }
            val declaration = f.client.existingEnrollmentDeclaration(f.user(), IdentityScope())
            assertEquals(expected.sorted(), declaration.sorted())
            assertEquals(declaration, IdentityOperation.enroll(pub, declaration).enrollmentCapabilities())
        }
        scenario(listOf("18/15"), IdentityOperation.legacyEnrollmentCapabilities, xmux)
        scenario(listOf("18/15"), xmux + detector, xmux + detector)
        scenario(listOf("19/16", "19/16"), xmux, xmux)
        scenario(listOf("19/16, 19/16"), xmux, xmux)
        scenario(listOf("19/16"), xmux, current)
        scenario(listOf("19/16"), xmux + detector, current + detector)

        // Retry the identical historical enrollment. The server must still verify the ancestor.
        val durable = IdentityOperation.enroll(pub, (xmux + detector).sorted())
        val replay = Fixture()
        var submissions = 0
        replay.handler = { method, url, headers, body, _, _ ->
            if (url.endsWith("/devices/enroll")) {
                assertFalse(header in headers)
                assertEquals(durable.body, checkNotNull(body).toString(Charsets.UTF_8))
                submissions++
                if (submissions == 1) json(409, """{"code":"capabilities_update_required"}""")
                else json(text = sessionWire())
            } else {
                assertEquals("GET", method)
                assertEquals(b.apiOrigin + "/v1/devices/capabilities", url)
                assertEquals("1", headers[header])
                json(text = capabilitySnapshot((current + detector).sorted(), 16))
            }
        }
        assertEquals(session().deviceId, replay.client.enroll(durable, replay.user(), IdentityScope()).session.deviceId)
        assertEquals(2, submissions)
        val missing = Fixture()
        missing.handler = { method, _, _, _, _, _ ->
            if (method == "GET") json(text = capabilitySnapshot(current.sorted(), 15))
            else json(409, """{"code":"capabilities_update_required"}""")
        }
        error(AuthFailure.CONFLICT) { missing.client.enroll(durable, missing.user(), IdentityScope()) }

        // An acknowledged upgrade must not lose an already confirmed detector on readback.
        val stale = Fixture()
        var posted = false
        stale.handler = { method, _, _, body, _, _ ->
            if (method == "GET") {
                val inventory = if (posted) current else xmux + detector
                json(text = capabilitySnapshot(inventory, 1), extra = mapOf(schema to "19/16"))
            } else {
                posted = true
                json(text = capabilityReply(checkNotNull(body), "approved", 2))
            }
        }
        error(AuthFailure.INVALID_REPLY) { stale.client.negotiateCapabilities(stale.current(), current, IdentityScope()) }
        assertTrue(posted)
    }

    @Test fun sameKeyOidcReadsFullHttpsBodyApprovalWithoutAuthorizingCellularDetection() {
        val header = "X-SYN443-Accept-HTTPS-Body"
        val detector = CapabilityNegotiation.CELLULAR_DETECTION
        val read = b.apiOrigin + "/v1/devices/capabilities"
        val enroll = b.apiOrigin + "/v1/devices/enroll"
        val policy = b.apiOrigin + "/v1/device/policy"
        for (withDetector in listOf(false, true)) {
            val f = Fixture()
            val user = f.user()
            val full = IdentityOperation.supportedCapabilities
            val approved = (if (withDetector) full + detector else full).sorted()
            val version = if (withDetector) 16L else 15L
            assertEquals(if (withDetector) 19 else 18, approved.size)
            assertTrue(Policy.ROUTE_HTTPS_BODY in approved)
            f.handler = { method, url, headers, body, _, maximum ->
                assertFalse("X-SYN443-Accept-Cellular-Detection" in headers)
                when (url) {
                    read -> {
                        assertEquals("GET", method)
                        assertNull(body)
                        assertEquals(8192, maximum)
                        assertEquals("DPoP " + user.accessToken, headers["Authorization"])
                        assertEquals("1", headers[header])
                        json(text = capabilitySnapshot(approved, version))
                    }
                    enroll -> {
                        assertEquals("POST", method)
                        assertFalse(header in headers)
                        val submitted = Identity.objectJSON(checkNotNull(body).toString(Charsets.UTF_8))
                        assertEquals(Identity.jwk(pub), submitted.getValue("key"))
                        assertEquals(approved, submitted.getValue("capabilities").jsonArray.map { it.jsonPrimitive.content }.sorted())
                        json(text = sessionWire())
                    }
                    else -> {
                        assertEquals(policy, url)
                        assertEquals("GET", method)
                        assertEquals("1", headers[header])
                        json(503)
                    }
                }
            }
            val declaration = f.client.existingEnrollmentDeclaration(user, IdentityScope())
            assertEquals(approved, declaration.sorted())
            val current = f.client.enroll(IdentityOperation.enroll(pub, declaration), user, IdentityScope())
            assertEquals(session().deviceId, current.session.deviceId)
            assertEquals(user.keyThumbprint, current.keyThumbprint)
            // Repeating an approved declaration is not approval for a detector policy read.
            error(AuthFailure.UNAVAILABLE) { f.client.policy(current, IdentityScope()) }
            assertEquals(listOf(read, enroll, policy), f.requests)
        }
    }

    @Test fun sameKeyEnrollmentOnlyRepeatsAnAlreadyApprovedXmuxDeclaration() {
        val f=Fixture()
        val legacy=IdentityOperation.legacyEnrollmentCapabilities
        val supported=IdentityOperation.xmuxCapabilities
        var approved=legacy
        f.handler={method,url,_,body,_,_->
            assertEquals("GET",method);assertEquals(b.apiOrigin+"/v1/devices/capabilities",url);assertNull(body)
            json(text=capabilitySnapshot(approved,4),extra=mapOf("x-syn443-device-capability-schema" to "18/15"))
        }
        assertEquals(legacy, IdentityOperation.enroll(pub).enrollmentCapabilities())
        assertEquals(legacy,f.client.existingEnrollmentDeclaration(f.user(),IdentityScope()))
        approved=supported
        assertEquals(supported,f.client.existingEnrollmentDeclaration(f.user(),IdentityScope()))
        f.handler={_,_,_,_,_,_->json(403,"""{"code":"access_denied"}""")}
        assertEquals(legacy,f.client.existingEnrollmentDeclaration(f.user(),IdentityScope()))
        error(AuthFailure.ACCESS_DENIED){f.client.negotiateCapabilities(f.current(),supported,IdentityScope())}
        assertNull(f.client.negotiateCapabilities(f.current(),supported,IdentityScope(),awaitingAssignment=true))
        f.handler={_,_,_,_,_,_->json(403)}
        error(AuthFailure.ACCESS_DENIED){f.client.existingEnrollmentDeclaration(f.user(),IdentityScope())}
        error(AuthFailure.ACCESS_DENIED){f.client.negotiateCapabilities(f.current(),supported,IdentityScope(),awaitingAssignment=true)}
    }

    @Test fun authenticatedDeviceObservesOnlyTheExactDetectorExtensionWithoutPosting() {
        val f=Fixture()
        val declared=IdentityOperation.supportedCapabilities
        val approved=declared+CapabilityNegotiation.CELLULAR_DETECTION
        var server=approved
        f.handler={method,url,headers,body,_,maximum->
            assertEquals("GET",method)
            assertEquals(b.apiOrigin+"/v1/device/capabilities",url)
            assertEquals("DPoP "+session().accessToken,headers.getValue("Authorization"))
            assertFalse(headers.containsKey("X-SYN443-Accept-Cellular-Detection"))
            assertNull(body)
            assertEquals(8192,maximum)
            json(text=capabilitySnapshot(server,15))
        }
        assertEquals(approved.sorted(),f.client.negotiateCapabilities(f.current(),declared,IdentityScope()))
        server=declared+"fixture.unknown"
        error(AuthFailure.INVALID_REPLY){f.client.negotiateCapabilities(f.current(),declared,IdentityScope())}
        assertEquals(2,f.requests.size)
    }

    private fun detectorPolicyRefusal(hints: List<String> = listOf("18/15"), code: String = "client_capability_required") =
        json(409, """{"code":"$code"}""", mapOf("content-type" to "application/json", "cache-control" to "no-store")).let {
            it.copy(headers = it.headers + ("x-syn443-device-capability-schema" to hints))
        }

    private fun detectorSnapshot(caps: List<String> = IdentityOperation.supportedCapabilities + CapabilityNegotiation.CELLULAR_DETECTION) =
        json(text = capabilitySnapshot(caps, caps.size - IdentityOperation.requiredCapabilities.size.toLong()), extra = mapOf("content-type" to "application/json"))

    private fun loginForPolicy(current: SessionReply) = LoginIntent(
        generation = 1, revision = 5, phase = LoginPhase.PROVISIONING,
        authority = current.authority, serviceId = b.serviceId, keyAlias = "syn443-dpop-" + Identity.random(),
        thumbprint = current.keyThumbprint, ownerTag = LoginRecovery.ownerTag(b, "fixture-subject"),
        protectedHash = Identity.random(), maybeRegistered = true, deviceId = current.session.deviceId,
        sessionGeneration = current.session.generation,
    )

    private fun approvedRestrictedRead(current: SessionReply, active: () -> Boolean = { true }) =
        checkNotNull(CellularPolicyReadApproval.forRestrictedSession(loginForPolicy(current),
            LoginPayload(b, session = current, advertisedCapabilities = fullDeviceInventory()), active))

    private fun policyForRestrictedRead(current: SessionReply, marked: Boolean = true): String {
        val config = """{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}"""
        val base = Payload(2, 1, 0, 0, current.session.deviceId, "syn443-device", now - 1_000, now - 1_000,
            now + 300_000, now + 600_000, IdentityOperation.requiredCapabilities, Policy.BASELINE_ALGORITHM,
            Identity.encode(config.toByteArray()), Policy.hash(config),
            Gate(30, false, listOf(Check("internet", "https_204", "https://health.example.invalid/generate_204"))),
            keyThumbprint = current.keyThumbprint)
        val payload = if (marked) restrictedAssignmentFixture(base) else base
        return signPolicyWire(Canonical.encode(Canonical.parse(Policy.json.encodeToString(payload))), "syn443-policy+jws")
    }

    private fun signPolicyWire(wire: String, type: String): String {
        val header = """{"alg":"ES256","kid":"test-root","typ":"$type"}"""
        val input = Identity.encode(header.toByteArray()) + "." + Identity.encode(wire.toByteArray())
        return input + "." + Identity.encode(Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initSign(root.private)
            update(input.toByteArray())
            sign()
        })
    }

    @Test fun approvedInventoryCannotBeRetainedAcrossAnExpiredReadOrDispatch() {
        for (dispatch in listOf(false,true)) {
            val f=Fixture()
            val short=f.current(session().copy(accessUntilMs=now+1_500))
            f.handler={ _,_,_,_,child,_ ->
                f.elapsed+=500
                if (dispatch) {
                    child.checkDispatch()
                    fail("expired inventory dispatch")
                }
                extendedHead(fullDeviceInventory(),1)
            }
            error(AuthFailure.REAUTHENTICATE) { f.client.approvedInventory(short,IdentityScope()) }
            assertEquals(1,f.requests.size)
        }
    }

    @Test fun restrictedPolicyUsesBothOptInsOnlyForTheBoundDeviceRead() {
        val f = Fixture()
        val current = f.current()
        val approval = approvedRestrictedRead(current)
        val marked = policyForRestrictedRead(current)
        val ordinary = policyForRestrictedRead(current, marked = false)
        val active = Policy.verifyBound(ordinary, b.roots, current.session.deviceId, current.keyThumbprint, now)
        val restricted = Policy.verifyRestrictedBound(marked, b.roots, current.session.deviceId, current.keyThumbprint, now)
        val receipt = subscriptionReceipt(marked, restricted.payload)
        var reply = marked
        var diagnostic = false
        f.handler = { method, url, headers, body, _, limit ->
            assertEquals("GET", method)
            assertEquals(b.apiOrigin + "/v1/device/policy", url)
            assertNull(body)
            assertEquals(524_288, limit)
            assertSubscriptionExpiryOptIn(headers, !diagnostic)
            assertEquals(if (diagnostic) null else "1", headers["X-SYN443-Accept-NetBird-Restricted"])
            assertEquals(if (diagnostic) null else "1", headers["X-SYN443-Accept-Cellular-Detection"])
            assertEquals(if (diagnostic) "1" else null, headers["X-SYN443-Accept-Diagnostic-Window"])
            assertEquals(if (diagnostic) null else "1", headers["X-SYN443-Accept-Measurement-Scope"])
            assertFalse("X-SYN443-Accept-Extended-Capabilities" in headers)
            json(text = reply, extra = mapOf("content-type" to "application/jose", "x-syn443-subscription-expiry" to receipt))
        }
        fun pull() = f.client.policy(current, IdentityScope(), acceptMeasurementScope = true, cellularApproval = approval)
        val accepted = pull()
        assertEquals(marked, accepted.envelope)
        assertEquals(restricted.payload.offlineUntilMs, accepted.subscriptionUntilMs)
        reply = policyForRestrictedRead(current.copy(keyThumbprint = Identity.random()))
        error(AuthFailure.INVALID_REPLY) { pull() }
        reply = policyForRestrictedRead(f.current(session(device = Identity.random())))
        error(AuthFailure.INVALID_REPLY) { pull() }
        reply = ordinary
        val replaced = pull()
        assertEquals(ordinary, replaced.envelope)
        assertNull(replaced.subscriptionUntilMs)
        diagnostic = true
        assertNull(f.client.diagnosticWindow(current, active, IdentityScope(), approval))
        f.handler = { method, url, headers, body, _, _ ->
            assertSubscriptionExpiryOptIn(headers, false)
            assertFalse("X-SYN443-Accept-NetBird-Restricted" in headers)
            assertFalse("X-SYN443-Accept-Cellular-Detection" in headers)
            if (method == "POST") {
                assertEquals(b.apiOrigin + "/v1/devices/enroll", url)
                assertFalse(Policy.utf8(checkNotNull(body)).contains(Policy.NETBIRD_RESTRICTED))
                json(text = sessionWire())
            } else {
                assertTrue(url.endsWith("/capabilities"))
                extendedHead(IdentityOperation.supportedCapabilities, 0)
            }
        }
        f.client.approvedInventory(current, IdentityScope())
        f.client.existingEnrollmentDeclaration(f.user(), IdentityScope())
        f.client.enroll(IdentityOperation.enroll(pub), f.user(), IdentityScope())
    }

    @Test fun restrictedPolicyCannotDowngradeOrBorrowAnOrdinaryApproval() {
        val f = Fixture()
        val current = f.current()
        val login = loginForPolicy(current)
        val full = LoginPayload(b, session = current, advertisedCapabilities = fullDeviceInventory())
        val detector = full.copy(advertisedCapabilities =
            (IdentityOperation.supportedCapabilities + CapabilityNegotiation.CELLULAR_DETECTION).sorted())
        assertNull(CellularPolicyReadApproval.forCurrentSession(login, full) { true })
        assertNull(CellularPolicyReadApproval.forRestrictedSession(login, detector) { true })
        assertNull(CellularPolicyReadApproval.forRestrictedSession(login, full) { false })
        assertNull(CellularPolicyReadApproval.forRestrictedSession(login.copy(phase = LoginPhase.NEEDS_REAUTH), full) { true })
        assertNull(CellularPolicyReadApproval.forRestrictedSession(login,
            full.copy(advertisedCapabilities = fullDeviceInventory() - "netbird.vless")) { true })
        invalid { CellularPolicyReadApproval.forRestrictedSession(login.copy(deviceId = Identity.random()), full) { true } }

        val available = fullDeviceInventory().toMutableList()
        val lost = checkNotNull(CellularPolicyReadApproval.forRestrictedSession(login,
            full.copy(advertisedCapabilities = available)) { true })
        available.remove(Policy.NETBIRD_RESTRICTED)
        error(AuthFailure.CANCELLED) { f.client.policy(current, IdentityScope(), cellularApproval = lost) }
        assertTrue(f.requests.isEmpty())

        val marked = policyForRestrictedRead(current)
        val ordinary = checkNotNull(CellularPolicyReadApproval.forCurrentSession(login, detector) { true })
        for (grant in listOf(null, ordinary)) {
            f.handler = { _, _, headers, _, _, _ ->
                assertFalse("X-SYN443-Accept-NetBird-Restricted" in headers)
                assertEquals(if (grant == null) null else "1", headers["X-SYN443-Accept-Cellular-Detection"])
                json(text = marked, extra = mapOf("content-type" to "application/jose"))
            }
            error(AuthFailure.INVALID_REPLY) { f.client.policy(current, IdentityScope(), cellularApproval = grant) }
        }
        val recovery = CellularPolicyReadRecovery.forAvailableReader(current, { true }, { fail("unexpected recovery"); false }, { true })
        val before = f.requests.size
        f.handler = { _, url, headers, _, _, _ ->
            assertEquals(b.apiOrigin + "/v1/device/policy", url)
            assertEquals("1", headers["X-SYN443-Accept-NetBird-Restricted"])
            detectorPolicyRefusal()
        }
        error(AuthFailure.CONFLICT) {
            f.client.policy(current, IdentityScope(), cellularApproval = approvedRestrictedRead(current), cellularRecovery = recovery)
        }
        assertEquals(before + 1, f.requests.size)
    }

    @Test fun restrictedPolicyRechecksTheOwnerAndDeadlineAtDispatchAndReceipt() {
        val first = Fixture()
        val current = first.current()
        val approval = approvedRestrictedRead(current)
        error(AuthFailure.CANCELLED) {
            first.client.policy(first.current(session(generation = 1)), IdentityScope(), cellularApproval = approval)
        }
        val expired = first.current(session().copy(accessUntilMs = now + 1_000))
        error(AuthFailure.SESSION_EXPIRED) {
            first.client.policy(expired, IdentityScope(), cellularApproval = approvedRestrictedRead(expired))
        }
        assertTrue(first.requests.isEmpty())

        val signed = policyForRestrictedRead(current)
        for (stage in listOf("before", "write", "nonce", "reply")) for (withdraw in listOf(true, false)) {
            val f = Fixture()
            val short = f.current(session().copy(accessUntilMs = now + 1_500))
            var active = true
            val grant = approvedRestrictedRead(short) { active }
            fun interrupt() {
                if (withdraw) active = false else f.elapsed += 500
            }
            if (stage == "before") interrupt()
            f.handler = { _, _, headers, _, child, _ ->
                assertEquals("1", headers["X-SYN443-Accept-NetBird-Restricted"])
                assertEquals("1", headers["X-SYN443-Accept-Cellular-Detection"])
                interrupt()
                if (stage == "write") {
                    child.checkDispatch()
                    fail("revoked write")
                }
                if (stage == "nonce") json(401, """{"code":"use_dpop_nonce"}""", mapOf("dpop-nonce" to Identity.random()))
                else json(text = signed, extra = mapOf("content-type" to "application/jose"))
            }
            error(if (withdraw) AuthFailure.CANCELLED else AuthFailure.SESSION_EXPIRED) {
                f.client.policy(short, IdentityScope(), cellularApproval = grant)
            }
            assertEquals(if (stage == "before") 0 else 1, f.requests.size)
        }
    }

    @Test fun markedPolicyRecoversExactApprovedDetectorWithoutPosting() {
        val f = Fixture()
        val current = f.current()
        val config = """{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}"""
        val policy = Payload(2, 1, 0, 0, current.session.deviceId, "syn443-device", now - 1_000, now - 1_000,
            now + 300_000, now + 600_000, IdentityOperation.requiredCapabilities, "m1-local-v1", Identity.encode(config.toByteArray()),
            Policy.hash(config), Gate(30, false, listOf(Check("internet", "https_204", "https://health.example.invalid/generate_204"))),
            keyThumbprint = current.keyThumbprint)
        val header = """{"alg":"ES256","kid":"test-root","typ":"syn443-policy+jws"}"""
        val wire = Canonical.encode(Canonical.parse(Policy.json.encodeToString(policy)))
        val input = Identity.encode(header.toByteArray()) + "." + Identity.encode(wire.toByteArray())
        val envelope = input + "." + Identity.encode(Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initSign(root.private)
            update(input.toByteArray())
            sign()
        })
        var retained = false
        var writes = 0
        var refuseAgain = false
        val recovery = CellularPolicyReadRecovery.forAvailableReader(current, { true }, { approved ->
            assertTrue(CapabilityNegotiation.hasDetectorAvailability(approved))
            retained = true
            writes++
            true
        }, { retained })
        f.handler = { method, url, headers, body, _, maximum ->
            assertEquals("GET", method)
            assertNull(body)
            assertEquals("DPoP " + current.session.accessToken, headers["Authorization"])
            val proof = Identity.objectJSON(Policy.utf8(Policy.decode64(headers.getValue("DPoP").split('.')[1])))
            assertEquals(url, proof.getValue("htu").jsonPrimitive.content)
            assertEquals("GET", proof.getValue("htm").jsonPrimitive.content)
            assertFalse(proof.containsKey("req_hash"))
            assertSubscriptionExpiryOptIn(headers, url.endsWith("/policy"))
            if (url.endsWith("/capabilities")) {
                assertEquals(8192, maximum)
                assertFalse(headers.containsKey("X-SYN443-Accept-Cellular-Detection"))
                assertFalse(retained)
                detectorSnapshot()
            } else {
                assertTrue(url.endsWith("/policy"))
                assertEquals("1", headers["X-SYN443-Accept-Measurement-Scope"])
                assertEquals(if (retained) "1" else null, headers["X-SYN443-Accept-Cellular-Detection"])
                if (!retained || refuseAgain) detectorPolicyRefusal()
                else Reply(200, mapOf("content-type" to listOf("application/jose"), "date" to listOf(date())), envelope.toByteArray())
            }
        }
        assertEquals(envelope, f.client.policy(current, IdentityScope(), true, cellularRecovery = recovery).envelope)
        val expected = listOf("/policy", "/capabilities", "/policy").map { b.apiOrigin + "/v1/device" + it }
        assertEquals(expected, f.requests)
        assertEquals(1, writes)
        retained = false
        refuseAgain = true
        error(AuthFailure.CONFLICT) { f.client.policy(current, IdentityScope(), true, cellularRecovery = recovery) }
        assertEquals(expected + expected, f.requests)
        assertEquals(2, writes)
    }

    @Test fun cellularPolicyRecoveryIgnoresMissingAmbiguousOrUnrelatedHints() {
        val f = Fixture()
        val current = f.current()
        val recovery = CellularPolicyReadRecovery.forAvailableReader(current, { true }, { kotlin.error("unexpected enrollment") }, { false })
        val exact = detectorPolicyRefusal()
        val untrusted = listOf(detectorPolicyRefusal(emptyList()), detectorPolicyRefusal(listOf("18/15", "18/15")),
            detectorPolicyRefusal(listOf("18/15, 18/15")), detectorPolicyRefusal(listOf("17/14")),
            detectorPolicyRefusal(code = "configuration_conflict"), exact.copy(headers = exact.headers + ("etag" to listOf("private"))),
            exact.copy(body = """{"code":"client_capability_required","extra":true}""".toByteArray()),
            exact.copy(headers = exact.headers + ("x-syn443-subscription-expiry" to listOf("private"))),
            exact.copy(headers = exact.headers + ("X-SYN443-Subscription-Expiry" to listOf("private"))),
            exact.copy(headers = exact.headers - "cache-control"))
        untrusted.forEach { response ->
            f.handler = { method, url, _, _, _, _ ->
                assertEquals("GET", method)
                assertTrue(url.endsWith("/policy"))
                response
            }
            error(AuthFailure.CONFLICT) { f.client.policy(current, IdentityScope(), cellularRecovery = recovery) }
        }
        f.handler = { _, url, _, _, _, _ -> assertTrue(url.endsWith("/policy")); exact }
        error(AuthFailure.CONFLICT) { f.client.policy(current, IdentityScope()) }
        assertEquals(untrusted.size + 1, f.requests.size)
    }

    @Test fun cellularPolicyRecoveryDoesNotRetryAfterOfflineUnapprovedOrUnstoredHead() {
        val f = Fixture()
        val current = f.current()
        var writes = 0
        val recovery = CellularPolicyReadRecovery.forAvailableReader(current, { true }, { writes++; false }, { false })
        fun attempt(reason: AuthFailure, response: () -> Reply) {
            f.handler = { method, url, _, body, _, _ ->
                assertEquals("GET", method)
                assertNull(body)
                if (url.endsWith("/policy")) detectorPolicyRefusal() else response()
            }
            error(reason) { f.client.policy(current, IdentityScope(), cellularRecovery = recovery) }
        }
        attempt(AuthFailure.TRANSPORT) { throw DeliveryException(DeliveryFailure.TRANSPORT) }
        attempt(AuthFailure.CONFLICT) { detectorSnapshot(IdentityOperation.supportedCapabilities) }
        attempt(AuthFailure.CONFLICT) { detectorSnapshot(IdentityOperation.supportedCapabilities + "fixture.unknown") }
        assertEquals(0, writes)
        attempt(AuthFailure.CONFLICT) { detectorSnapshot() }
        assertEquals(1, writes)
        assertEquals(8, f.requests.size)
    }

    @Test fun cellularPolicyRecoveryFencesSessionNonceRetryAndExpiry() {
        val f = Fixture()
        val current = f.current(session().copy(accessUntilMs = now + 2_000))
        var active = true
        val recovery = CellularPolicyReadRecovery.forAvailableReader(current, { active }, { kotlin.error("stale approval") }, { false })
        f.handler = { _, url, _, _, _, _ ->
            if (url.endsWith("/policy")) detectorPolicyRefusal() else {
                active = false
                json(401, """{"code":"use_dpop_nonce"}""", mapOf("dpop-nonce" to Identity.random()))
            }
        }
        error(AuthFailure.CANCELLED) { f.client.policy(current, IdentityScope(), cellularRecovery = recovery) }
        assertEquals(2, f.requests.size)
        active = true
        val replacement = current.copy(session = current.session.copy(generation = current.session.generation + 1))
        error(AuthFailure.CANCELLED) { f.client.policy(replacement, IdentityScope(), cellularRecovery = recovery) }
        assertEquals(3, f.requests.size)
        f.handler = { _, url, _, _, _, _ ->
            if (url.endsWith("/policy")) detectorPolicyRefusal() else {
                f.elapsed += 1_100
                detectorSnapshot()
            }
        }
        error(AuthFailure.SESSION_EXPIRED) { f.client.policy(current, IdentityScope(), cellularRecovery = recovery) }
        assertEquals(5, f.requests.size)
    }

    @Test fun oidcCapabilityApprovalRetainsTheOriginalDurableEnrollmentOperation() {
        val f=Fixture();val op=IdentityOperation.enroll(pub);val enrolls=mutableListOf<String>();val upgrades=mutableListOf<String>()
        var approved=false;var queued=true
        f.handler = { method, url, headers, body, _, _ ->
            val header = "X-SYN443-Accept-HTTPS-Body"
            if (method == "GET") assertEquals("1", headers[header]) else assertFalse(header in headers)
            when {
                url.endsWith("/devices/enroll") -> {
                    enrolls += checkNotNull(body).toString(Charsets.UTF_8)
                    if (!approved) json(409, """{"code":"capabilities_update_required"}""") else json(text = sessionWire())
                }
                method == "GET" -> json(text = capabilitySnapshot(IdentityOperation.requiredCapabilities, 0))
                else -> {
                    assertEquals("POST", method)
                    assertEquals(b.apiOrigin + "/v1/devices/capabilities", url)
                    val raw = checkNotNull(body)
                    upgrades += raw.toString(Charsets.UTF_8)
                    if (queued) { queued = false; json(text = capabilityReply(raw, "queued")) }
                    else { approved = true; json(text = capabilityReply(raw, "approved", 1)) }
                }
            }
        }
        error(AuthFailure.PENDING){f.client.enroll(op,f.user(),IdentityScope())}
        assertEquals(session().deviceId,f.client.enroll(op,f.user(),IdentityScope()).session.deviceId)
        assertEquals(3,enrolls.size);assertTrue(enrolls.all {it==op.body});assertEquals(upgrades[0],upgrades[1])
        var enrollment=0
        f.handler={_,url,_,_,_,_->if(url.endsWith("/devices/enroll")) {
            enrollment++;if(enrollment==1)json(409,"""{"code":"capabilities_update_required"}""") else json(text=sessionWire())
        } else json(text=capabilitySnapshot(IdentityOperation.supportedCapabilities,1))}
        assertEquals(session().deviceId,f.client.enroll(op,f.user(),IdentityScope()).session.deviceId)
        assertEquals(2,enrollment)
    }
    @Test fun capabilityErrorsUnknownModulesCancellationAndMalformedApprovalDoNotGrantAccess() {
        val f=Fixture();val wanted=IdentityOperation.supportedCapabilities
        for((status,reason) in listOf(401 to AuthFailure.REAUTHENTICATE,403 to AuthFailure.ACCESS_DENIED,
            503 to AuthFailure.UNAVAILABLE,404 to AuthFailure.INVALID_REPLY)) {
            f.handler={_,_,_,_,_,_->json(status)}
            error(reason){f.client.negotiateCapabilities(f.current(),wanted,IdentityScope())}
        }
        f.handler={method,_,_,body,_,_->if(method=="GET")json(text=capabilitySnapshot(IdentityOperation.requiredCapabilities,0))
            else json(text=capabilityReply(checkNotNull(body),"rejected",error="capability_conflict"))}
        error(AuthFailure.CONFLICT){f.client.negotiateCapabilities(f.current(),wanted,IdentityScope())}
        val op=IdentityOperation.enroll(pub)
        val baseHandler=f.handler
        f.handler={method,url,headers,body,scope,maximum->if(url.endsWith("/devices/enroll"))json(409,"""{"code":"capabilities_update_required"}""")
            else baseHandler(method,url,headers,body,scope,maximum)}
        error(AuthFailure.CONFLICT){f.client.enroll(op,f.user(),IdentityScope())}
        f.handler={_,_,_,_,_,_->json(text=capabilitySnapshot(wanted+"future.unsupported.v1",1))}
        error(AuthFailure.INVALID_REPLY){f.client.negotiateCapabilities(f.current(),wanted,IdentityScope())}
        f.handler={method,_,_,body,_,_->if(method=="GET")json(text=capabilitySnapshot(IdentityOperation.requiredCapabilities,0))
            else json(text=capabilityReply(checkNotNull(body),"approved",2))}
        error(AuthFailure.INVALID_REPLY){f.client.negotiateCapabilities(f.current(),wanted,IdentityScope())}
        val cancelled=IdentityScope().also {it.cancel()}
        error(AuthFailure.CANCELLED){f.client.negotiateCapabilities(f.current(),wanted,cancelled)}
        error(AuthFailure.REAUTHENTICATE){f.client.negotiateCapabilities(f.current(session().copy(accessUntilMs=now)),wanted,IdentityScope())}
    }
    private fun overlayBinding()=OverlayCredentialBinding(OverlayAddress(b.serviceId,Identity.hash("owner".toByteArray()),session().deviceId,"home","netbird","resource","tenant",1,"https://overlay.example.invalid"),Identity.thumbprint(pub),Identity.hash("reference".toByteArray()),1,0,now+120_000)
    private fun overlayEnvelope(binding:OverlayCredentialBinding):String {
        val a=binding.address
        val body=buildJsonObject {
            put("schemaVersion",1);put("audience","syn443-overlay-credential")
            putJsonObject("address") {
                put("serviceId",a.serviceId);put("ownerTag",a.ownerTag);put("deviceId",a.deviceId);put("overlayId",a.overlayId);put("provider",a.provider);put("resourceId",a.resourceId);put("networkId",a.networkId);put("identityEpoch",a.identityEpoch);put("managementURL",a.managementURL)
            }
            put("keyThumbprint",binding.keyThumbprint);put("reference",binding.reference);put("version",binding.version);put("securityEpoch",binding.securityEpoch);put("kind","netbird.setup-key");put("issuedAtMs",now);put("notBeforeMs",now);put("expiresMs",now+60_000);put("value",java.util.UUID.randomUUID().toString())
        }
        val header=buildJsonObject {put("alg","ES256");put("kid","test-root");put("typ","syn443-overlay-credential+jws")}
        val input=Identity.encode(Canonical.encode(header).toByteArray())+"."+Identity.encode(Canonical.encode(body).toByteArray())
        return input+"."+Identity.encode(Signature.getInstance("SHA256withECDSAinP1363Format").run {initSign(root.private);update(input.toByteArray());sign()})
    }
    @Test fun addressedOverlayDeliveryBindsProofBodySessionAndIndependentEnvelope() {
        val f=Fixture();val binding=overlayBinding()
        val operation=OverlayOperation(Identity.random(),ManagedOverlay.namespace(binding.address),binding.reference,binding.version)
        val envelope=overlayEnvelope(binding)
        f.handler={method,url,headers,bytes,_,maximum->
            assertEquals("POST",method);assertEquals(b.apiOrigin+"/v1/device/overlay/fetch",url);assertEquals(24576,maximum)
            assertEquals(operation.body(),bytes!!.toString(Charsets.UTF_8))
            val proof=Identity.objectJSON(Policy.utf8(Policy.decode64(headers.getValue("DPoP").split('.')[1])))
            assertEquals(Identity.hash(bytes),proof.getValue("req_hash").jsonPrimitive.content)
            assertEquals(Identity.hash(f.current().session.accessToken.toByteArray()),proof.getValue("ath").jsonPrimitive.content)
            json(text=Canonical.encode(buildJsonObject {put("envelope",envelope);put("consumed",false)}))
        }
        val reply=f.client.overlay(operation,false,binding,f.current(),IdentityScope())
        assertEquals(envelope,reply.envelope);assertFalse(reply.consumed);assertFalse(reply.toString().contains(envelope))
        f.handler={_,url,_,bytes,_,_->
            assertEquals(b.apiOrigin+"/v1/device/overlay/consume",url);assertEquals(operation.body(),bytes!!.toString(Charsets.UTF_8));json(text="{\"consumed\":true}")
        }
        val ack=f.client.overlay(operation,true,binding,f.current(),IdentityScope())
        assertTrue(ack.consumed);assertNull(ack.envelope)
        val canceled=IdentityScope().also {it.cancel()}
        error(AuthFailure.CANCELLED){f.client.overlay(operation,true,binding,f.current(),canceled)}
    }
    @Test fun overlayCannotAcceptUnsignedSecretCrossScopeOrFalseConsumption() {
        val f=Fixture();val binding=overlayBinding()
        fun op(b:OverlayCredentialBinding)=OverlayOperation(Identity.random(),ManagedOverlay.namespace(b.address),b.reference,b.version)
        for(body in listOf("{}","{\"consumed\":true}","{\"consumed\":false,\"envelope\":\"unsigned\"}","{\"consumed\":false,\"envelope\":\"\",\"extra\":true}")) {
            f.handler={_,_,_,_,_,_->json(text=body)};error(AuthFailure.INVALID_REPLY){f.client.overlay(op(binding),false,binding,f.current(),IdentityScope())}
        }
        for(body in listOf("{\"consumed\":false}","{\"consumed\":true,\"envelope\":\"must-not-appear\"}","{\"consumed\":\"true\"}")) {
            f.handler={_,_,_,_,_,_->json(text=body)};error(AuthFailure.INVALID_REPLY){f.client.overlay(op(binding),true,binding,f.current(),IdentityScope())}
        }
        f.handler={_,_,_,_,_,_->json(text="{\"consumed\":true}").copy(headers=mapOf("content-type" to listOf("text/html"),"date" to listOf(date())))}
        error(AuthFailure.INVALID_REPLY){f.client.overlay(op(binding),true,binding,f.current(),IdentityScope())}
        for(changed in listOf(binding.copy(address=binding.address.copy(serviceId="other")),binding.copy(address=binding.address.copy(deviceId="another-device")),binding.copy(keyThumbprint=Identity.hash("other".toByteArray())))) {
            error(AuthFailure.INVALID_REPLY){f.client.overlay(op(changed),false,changed,f.current(),IdentityScope())}
        }
        error(AuthFailure.INVALID_REPLY){f.client.overlay(op(binding),false,binding.copy(version=2),f.current(),IdentityScope())}
        error(AuthFailure.INVALID_REPLY){f.client.overlay(op(binding),false,binding,f.current(session().copy(accessUntilMs=now)),IdentityScope())}
        for((status,reason) in listOf(403 to AuthFailure.ACCESS_DENIED,409 to AuthFailure.CONFLICT,503 to AuthFailure.UNAVAILABLE)) {
            f.handler={_,_,_,_,_,_->json(status)};error(reason){f.client.overlay(op(binding),false,binding,f.current(),IdentityScope())}
        }
    }
    @Test fun overlayConsumptionKeepsItsOperationAfterCurrentReferenceAndEpochRefresh() {
        val f=Fixture();val initial=overlayBinding()
        val operation=OverlayOperation(Identity.random(),ManagedOverlay.namespace(initial.address),initial.reference,initial.version)
        val refreshed=initial.copy(reference=Identity.hash("renewed reference".toByteArray()),version=2,securityEpoch=1)
        var calls=0
        f.handler={_,url,headers,bytes,_,_->
            calls++;assertEquals(b.apiOrigin+"/v1/device/overlay/consume",url)
            assertEquals(operation.body(),bytes!!.toString(Charsets.UTF_8))
            val proof=Identity.objectJSON(Policy.utf8(Policy.decode64(headers.getValue("DPoP").split('.')[1])))
            assertEquals(Identity.hash(bytes),proof.getValue("req_hash").jsonPrimitive.content)
            json(text="{\"consumed\":true}")
        }
        val ack=f.client.overlay(operation,true,refreshed,f.current(),IdentityScope())
        assertTrue(ack.consumed);assertNull(ack.envelope);assertEquals(1,calls)
        error(AuthFailure.INVALID_REPLY){f.client.overlay(operation,false,refreshed,f.current(),IdentityScope())}
        error(AuthFailure.INVALID_REPLY){f.client.overlay(operation,true,refreshed.copy(address=refreshed.address.copy(identityEpoch=2)),f.current(),IdentityScope())}
        assertEquals(1,calls)
    }
    @Test fun publicationReauthenticationIsDistinctFromAnIdempotencyConflict() {
        val f=Fixture()
        for((code,expected) in listOf("reauthentication_required" to AuthFailure.REAUTHENTICATE,"idempotency_conflict" to AuthFailure.CONFLICT)) {
            f.handler={_,_,_,_,_,_->json(409,text="""{"code":"$code"}""")}
            error(expected) {f.client.policy(f.current(),IdentityScope())}
        }
        f.handler={_,_,_,_,_,_->json(409,text="not-json")}
        error(AuthFailure.INVALID_REPLY) {f.client.policy(f.current(),IdentityScope())}
    }
    @Test fun chatBindsExactBodyAccountAndScopeWithBoundedLargeReply() {
        val f=Fixture();val body="{\"data\":\""+"a".repeat(349528)+"\"}"
        f.handler={m,u,h,bytes,_,max->
            assertEquals("POST",m);assertEquals(b.apiOrigin+"/v1/chat/uploads/part",u);assertEquals(524288,max)
            assertEquals(body,bytes!!.toString(Charsets.UTF_8))
            val claims=Identity.objectJSON(Policy.utf8(Policy.decode64(h.getValue("DPoP").split('.')[1])))
            assertEquals(Identity.hash(bytes),claims.getValue("req_hash").jsonPrimitive.content)
            assertEquals(Identity.hash(f.current().session.accessToken.toByteArray()),claims.getValue("ath").jsonPrimitive.content)
            json(text="{\"data\":\""+"b".repeat(349528)+"\"}")
        }
        assertTrue(f.client.chat("uploads/part",body,f.current(),IdentityScope()).length>349528)
        error(AuthFailure.INVALID_REPLY) {f.client.chat("uploads/part",body,f.current().copy(keyThumbprint="wrong"),IdentityScope())}
        val scope=IdentityScope();scope.cancel();error(AuthFailure.CANCELLED) {f.client.chat("self","{}",f.current(),scope)}
    }
    @Test fun onlyExactChatSendRefusalCanInvalidateSealedUploadIds() {
        val f = Fixture()
        val marker = "chat_upload_incomplete\n"
        val mime = "text/plain; charset=utf-8"
        val refusal = json(409, text = marker, extra = mapOf("content-type" to mime))
        fun rejected(response: Reply, failure: AuthFailure, action: String = "send") {
            f.handler = { method, url, _, _, _, _ ->
                assertEquals("POST", method)
                assertEquals(b.apiOrigin + "/v1/chat/" + action, url)
                response
            }
            error(failure) { f.client.chat(action, "{}", f.current(), IdentityScope()) }
        }
        rejected(refusal, AuthFailure.CHAT_UPLOAD_INCOMPLETE)
        for (other in listOf("uploads/complete", "uploads/status", "uploads/begin")) {
            rejected(refusal, AuthFailure.INVALID_REPLY, other)
        }
        for (wrong in listOf(marker.trimEnd(), marker + "\n", " " + marker, "chat_upload_incomplete\r\n",
            "chat_upload_incomplete\u0000\n", "idempotency_conflict\n")) {
            rejected(refusal.copy(body = wrong.toByteArray()), AuthFailure.INVALID_REPLY)
        }
        for (wrong in listOf("application/json", "text/plain", "text/plain; charset=UTF-8", mime + "; extra=1")) {
            rejected(refusal.copy(headers = refusal.headers + ("content-type" to listOf(wrong))), AuthFailure.INVALID_REPLY)
        }
        rejected(refusal.copy(headers = refusal.headers - "content-type"), AuthFailure.INVALID_REPLY)
        rejected(refusal.copy(headers = refusal.headers + ("content-type" to listOf(mime, mime))), AuthFailure.TRANSPORT)
        rejected(refusal.copy(status = 403), AuthFailure.ACCESS_DENIED)
        rejected(refusal.copy(status = 503), AuthFailure.UNAVAILABLE)
        rejected(refusal.copy(status = 200), AuthFailure.INVALID_REPLY)
        for (code in listOf("idempotency_conflict", "chat_upload_incomplete")) {
            rejected(json(409, text = """{"code":"$code"}"""), AuthFailure.CONFLICT)
        }
        rejected(json(409, text = """{"code":"reauthentication_required"}"""), AuthFailure.REAUTHENTICATE)
    }

    @Test fun disabledChatSelfIsUnavailableWithoutBorrowingAnotherEndpointOrSession() {
        val f=Fixture();var requests=0
        f.handler={_,url,_,_,_,_->
            requests++;assertEquals(b.apiOrigin+"/v1/chat/self",url)
            json(404,text="not found").copy(headers=mapOf("content-type" to listOf("text/plain"),"date" to listOf(date())))
        }
        error(AuthFailure.UNAVAILABLE) {f.client.chat("self","{}",f.current(),IdentityScope())}
        assertEquals(1,requests)
        f.handler={_,_,_,_,_,_->json(404,text="not found")}
        error(AuthFailure.INVALID_REPLY) {f.client.chat("download","{}",f.current(),IdentityScope())}
        f.handler={_,_,_,_,_,_->json(text="{\"admin\":false,\"conversation\":{\"id\":\"synthetic\"}}")}
        assertTrue(f.client.chat("self","{}",f.current(),IdentityScope()).contains("synthetic"))
    }
    @Test fun chatRejectsUnknownPathOversizeExpiredSessionAndUnsafeJson() {
        val f=Fixture()
        for((action,body) in listOf("../identity" to "{}","self" to "a".repeat(32769),"uploads/part" to "a".repeat(360449),"self" to "[]","self" to "{\"x\":1,\"x\":2}")) {
            error(AuthFailure.INVALID_REPLY) {f.client.chat(action,body,f.current(),IdentityScope())}
        }
        error(AuthFailure.INVALID_REPLY) {f.client.chat("self","{}",f.current(session().copy(accessUntilMs=now)),IdentityScope())}
        for(reply in listOf(json(text="{\"x\":1,\"x\":2}"),json(text="{} "+"x"),json().copy(headers=mapOf("content-type" to listOf("text/html"),"date" to listOf(date()))))) {
            f.handler={_,_,_,_,_,_->reply};error(AuthFailure.INVALID_REPLY) {f.client.chat("self","{}",f.current(),IdentityScope())}
        }
        for((status,reason) in listOf(403 to AuthFailure.ACCESS_DENIED,429 to AuthFailure.THROTTLED,503 to AuthFailure.UNAVAILABLE)) {
            f.handler={_,_,_,_,_,_->json(status)};error(reason) {f.client.chat("self","{}",f.current(),IdentityScope())}
        }
    }
    companion object {
        private const val now=1_800_000_000_000L
        private val ec=KeyPairGenerator.getInstance("EC").apply {initialize(ECGenParameterSpec("secp256r1"))}.generateKeyPair()
        private val rsa=KeyPairGenerator.getInstance("RSA").apply {initialize(2048)}.generateKeyPair()
        private val root=KeyPairGenerator.getInstance("EC").apply {initialize(ECGenParameterSpec("secp256r1"))}.generateKeyPair()
        private val pub=ec.public as ECPublicKey
        private val key=object:ProofKey {
            override val publicKey=pub
            override fun sign(input:ByteArray)=Signature.getInstance("SHA256withECDSA").run {initSign(ec.private);update(input);sign()}
        }
        private val b=Bootstrap("fixture","https://id.example.invalid/realms/test","syn443-android","https://api.example.invalid",
            mapOf("test-root" to Base64.getEncoder().encodeToString(root.public.encoded)))
        private val dateFormat=DateTimeFormatter.ofPattern("EEE, dd MMM uuuu HH:mm:ss 'GMT'",Locale.US).withZone(ZoneOffset.UTC)
        private fun date(ms:Long=now)=dateFormat.format(Instant.ofEpochMilli(ms))
        private fun raw(n:BigInteger)=n.toByteArray().let {if(it.first()==0.toByte())it.drop(1).toByteArray() else it}
        private fun jwks()=Canonical.encode(buildJsonObject {putJsonArray("keys") {add(buildJsonObject {
            val r=rsa.public as RSAPublicKey;put("kid","fixture");put("kty","RSA");put("alg","RS256");put("use","sig")
            put("n",Identity.encode(raw(r.modulus)));put("e","AQAB")
        })}})
        private fun jwt(p:Pending,id:Boolean):String {
            val claims=buildJsonObject {
                put("iss",b.issuer);put("sub","fixture-subject");put("aud",if(id)b.clientId else "syn443-api");put("azp",b.clientId)
                put("iat",now/1000);put("exp",now/1000+300)
                if(id)put("nonce",p.nonce) else putJsonObject("cnf") {put("jkt",p.thumbprint)}
            }
            val input=Identity.encode("""{"alg":"RS256","kid":"fixture","typ":"JWT"}""".toByteArray())+"."+Identity.encode(Canonical.encode(claims).toByteArray())
            return input+"."+Identity.encode(Signature.getInstance("SHA256withRSA").run {initSign(rsa.private);update(input.toByteArray());sign()})
        }
        private fun json(status:Int=200,text:String="{}",extra:Map<String,String> = emptyMap(),time:Long=now)=Reply(status,
            (mapOf("content-type" to "application/json; charset=utf-8","date" to date(time))+extra).mapValues {listOf(it.value)},text.toByteArray())
        private fun session(generation:Long=0,device:String=Identity.hash("fixture-device".toByteArray()),refreshUntil:Long=now+86_000_000)=DeviceSession(
            device,Identity.hash("access-$generation".toByteArray()),Identity.hash("refresh-$generation".toByteArray()),now+590_000,refreshUntil,generation,Identity.hash("nonce-$generation".toByteArray()))
        private fun sessionWire(s:DeviceSession=session())=Policy.json.encodeToString(s)
        private fun error(reason:AuthFailure,block:()->Unit) {try {block();fail("invalid protocol accepted")}catch(e:AuthException) {assertEquals(reason,e.reason);assertNull(e.cause)}}
        private fun invalid(block:()->Unit) {try {block();fail("invalid state accepted")}catch(_:IllegalArgumentException) {}}
    }
    private class Fixture(bootstrap:Bootstrap=b) {
        var elapsed=1000L;var boot=2
        val pending=Identity.newPending(7,Identity.thumbprint(pub),boot,elapsed)
        val requests=mutableListOf<String>()
        var handler:(String,String,Map<String,String>,ByteArray?,BoundedHttp.Scope,Int)->Reply={method,url,_,_,_,_->
            when {
                url.endsWith("openid-configuration")->json(text=Canonical.encode(buildJsonObject {
                    put("issuer",b.issuer);put("authorization_endpoint",b.issuer+"/protocol/openid-connect/auth")
                    put("token_endpoint",b.issuer+"/protocol/openid-connect/token");put("jwks_uri",b.issuer+"/protocol/openid-connect/certs")
                    put("id_token_signing_alg_values_supported",JsonArray(listOf(JsonPrimitive("RS256"))))
                    put("dpop_signing_alg_values_supported",JsonArray(listOf(JsonPrimitive("ES256"))))
                    put("code_challenge_methods_supported",JsonArray(listOf(JsonPrimitive("S256"))))
                }))
                url.endsWith("/certs")->json(text=jwks())
                url.endsWith("/token")->json(text=Canonical.encode(buildJsonObject {
                    put("token_type","DPoP");put("access_token",jwt(pending,false));put("id_token",jwt(pending,true));put("expires_in",300)
                }))
                method=="POST" && url.endsWith("/revoke")->json(204,text="")
                else->json(text=sessionWire())
            }
        }
        val client=AuthProtocol(bootstrap,key,IdentityExchange {m,u,h,body,scope,max->requests.add(u);handler(m,u,h,body,scope,max)}, {boot},{elapsed})
        fun time()=TrustedTime(boot,elapsed,now,now+1000)
        fun current(s:DeviceSession=session())=SessionReply(s,time(),client.authority,pending.thumbprint)
        fun user()=UserCredential(jwt(pending,false),"fixture-subject",pending.thumbprint,time(),client.authority)
        fun login(scope:IdentityScope=IdentityScope())=client.exchangeCode("fixture-code",pending,client.discover(scope),scope)
    }
    @Test fun trustedClockBoundsPrecisionRttDriftAndNeverUsesWallClock() {
        val a=TrustedTime.observe(date(),2,1000,2000)
        assertEquals(a,Policy.json.decodeFromString<TrustedTime>(Policy.json.encodeToString(a)))
        assertEquals(TimeWindow(now,now+2000),a.window(2,2000))
        val w=a.window(2,7000);assertEquals(now+4999,w.lowerMs);assertEquals(now+7001,w.upperMs)
        assertEquals(now/1000+6,a.proofSecond(2,7000))
        val next=TrustedTime.observe(date(now+5000),2,7000,8000,a)
        assertTrue(next.lowerMs>=a.window(2,8000).lowerMs)
    }
    @Test fun clockRejectsRebootRollbackStaleAnchorsAndMalformedDates() {
        val a=TrustedTime.observe(date(),2,1000,1000)
        assertTrue(a.isCurrent(2,86_401_000))
        assertFalse(a.isCurrent(3,2000));assertFalse(a.isCurrent(2,999));assertFalse(a.isCurrent(2,86_401_001))
        invalid {a.window(3,2000)};invalid {a.window(2,999)};invalid {a.window(2,86_401_001)}
        invalid {TrustedTime.observe(date(),2,0,20_001)};invalid {TrustedTime.observe(date(),2,3,2)}
        invalid {TrustedTime.observe(date(now-60_000),2,1000,1000,a)}
        invalid {TrustedTime.observe(date(now+60_000),2,1000,1000,a)}
        invalid {TrustedTime.observe("Fri, 15 Jan 2027 08:00:00 +0100",2,0,1)}
        invalid {TrustedTime(2,0,0,1)};invalid {TrustedTime(2,0,now,now+51_001)}
        invalid {TrustedTime(2,0,now,now+51_000).proofSecond(2,0)}
    }
    @Test fun pinnedDiscoveryAndCodeExchangeVerifyActualRsaTokens() {
        val f=Fixture()
        val base=b.issuer+"/protocol/openid-connect"
        val endpoints=listOf(b.issuer+"/.well-known/openid-configuration","$base/certs","$base/token")
        val original=f.handler
        f.handler={m,u,h,body,s,max->
            if(u=="$base/token") {
                assertEquals("POST",m)
                assertEquals(setOf("Content-Type","DPoP"),h.keys)
                assertEquals("application/x-www-form-urlencoded",h["Content-Type"])
                val form=Policy.utf8(checkNotNull(body))
                assertFalse(form.contains("client_secret"))
                val expected=listOf("grant_type=authorization_code","client_id=${b.clientId}",
                    "redirect_uri=syn443%3A%2F%2Foauth%2Fcallback","code_verifier=${f.pending.verifier}","code=fixture-code")
                assertTrue("Unexpected or duplicate code exchange fields",expected.sorted()==form.split('&').sorted())
                val parts=h.getValue("DPoP").split('.')
                val header=Identity.objectJSON(Policy.utf8(Policy.decode64(parts[0])))
                val proof=Identity.objectJSON(Policy.utf8(Policy.decode64(parts[1])))
                assertEquals(setOf("alg","jwk","typ"),header.keys)
                assertEquals("ES256",header.getValue("alg").jsonPrimitive.content)
                assertEquals("dpop+jwt",header.getValue("typ").jsonPrimitive.content)
                assertEquals(Identity.jwk(pub),header["jwk"])
                assertEquals(setOf("htm","htu","iat","jti"),proof.keys)
                assertEquals(m,proof.getValue("htm").jsonPrimitive.content)
                assertEquals(u,proof.getValue("htu").jsonPrimitive.content)
                for(value in listOf(f.pending.verifier,"fixture-code",f.pending.state,f.pending.nonce)) {
                    assertFalse(header.toString().contains(value))
                    assertFalse(proof.toString().contains(value))
                }
            } else {
                assertEquals("GET",m)
                assertEquals(mapOf("Cache-Control" to "no-store"),h)
                assertNull(body)
            }
            original(m,u,h,body,s,max)
        }
        val credential=f.login()
        assertEquals("fixture-subject",credential.subject);assertEquals(f.pending.thumbprint,credential.keyThumbprint)
        assertFalse(credential.toString().contains(credential.accessToken))
        assertEquals(endpoints,f.requests)
        f.login()
        assertEquals(endpoints+endpoints,f.requests)
    }
    @Test fun discoveryRejectsEndpointSubstitutionMissingAlgorithmsAndMalformedReplies() {
        val f=Fixture();val original=f.handler
        for(change in listOf<(String)->String>({it.replace("/certs","/elsewhere")},{it.replace("ES256","ES384")},{it.replace("S256","plain")},{it.replace("RS256","HS256")})) {
            f.handler={m,u,h,body,s,max->val r=original(m,u,h,body,s,max);r.copy(body=change(r.body.toString(Charsets.UTF_8)).toByteArray())}
            error(AuthFailure.INVALID_REPLY) {f.client.discover(IdentityScope())}
        }
        f.handler={_,_,_,_,_,_->json(text="{\"issuer\":\"a\",\"issuer\":\"b\"}")};error(AuthFailure.INVALID_REPLY) {f.client.discover(IdentityScope())}
        f.handler={_,_,_,_,_,_->json().copy(headers=emptyMap())};error(AuthFailure.INVALID_REPLY) {f.client.discover(IdentityScope())}
    }
    @Test fun oidcNonceChallengeIsOneRetryWithFreshProofAndSameCodeBody() {
        val f=Fixture();val issuer=f.client.discover(IdentityScope());val original=f.handler;var calls=0;var prior="";var bodyHash=""
        f.handler={m,u,h,body,s,max->
            if(u.endsWith("/token")) {
                calls++;val proof=h.getValue("DPoP");assertNotEquals(prior,proof);prior=proof
                val hash=Identity.hash(body!!);if(calls==1)bodyHash=hash else assertEquals(bodyHash,hash)
                if(calls==1)json(400,"""{"error":"use_dpop_nonce"}""",mapOf("dpop-nonce" to "fixture-issuer-nonce"))
                else {assertTrue(Policy.utf8(Policy.decode64(proof.split('.')[1])).contains("fixture-issuer-nonce"));original(m,u,h,body,s,max)}
            } else original(m,u,h,body,s,max)
        }
        f.client.exchangeCode("fixture-code",f.pending,issuer,IdentityScope());assertEquals(2,calls)
        f.handler={_,_,_,_,_,_->json(401,"""{"error":"use_dpop_nonce"}""",mapOf("dpop-nonce" to "again"))}
        error(AuthFailure.REAUTHENTICATE) {f.client.exchangeCode("fixture-code",f.pending,issuer,IdentityScope())}
        f.handler={_,_,_,_,_,_->json(400,"""{"error":"use_dpop_nonce"}""")}
        error(AuthFailure.INVALID_REPLY) {f.client.exchangeCode("fixture-code",f.pending,issuer,IdentityScope())}
    }
    @Test fun tokenRepliesRequireDpopTypedExpiryIdentityAndFreshIssuerTime() {
        val f=Fixture();val issuer=f.client.discover(IdentityScope());val original=f.handler
        error(AuthFailure.INVALID_REPLY) {f.client.exchangeCode("fixture-code",f.pending,IssuerState(issuer.keys,issuer.time,"another-service"),IdentityScope())}
        for(transform in listOf<(String)->String>({it.replace("DPoP","Bearer")},{it.replace("\"expires_in\":300","\"expires_in\":\"300\"")},{it.replace("\"expires_in\":300","\"expires_in\":601")},{it.replace(jwt(f.pending,true),jwt(f.pending,false))})) {
            f.handler={m,u,h,body,s,max->original(m,u,h,body,s,max).let {it.copy(body=transform(it.body.toString(Charsets.UTF_8)).toByteArray())}}
            error(AuthFailure.INVALID_REPLY) {f.client.exchangeCode("fixture-code",f.pending,issuer,IdentityScope())}
        }
        f.handler={m,u,h,body,s,max->original(m,u,h,body,s,max).copy(headers=mapOf("content-type" to listOf("application/json"),"date" to listOf(date(now-60_000))))}
        error(AuthFailure.INVALID_REPLY) {f.client.exchangeCode("fixture-code",f.pending,issuer,IdentityScope())}
        error(AuthFailure.INVALID_REPLY) {f.client.exchangeCode("",f.pending,issuer,IdentityScope())}
        f.elapsed+=300_000;error(AuthFailure.INVALID_REPLY) {f.client.exchangeCode("fixture-code",f.pending,issuer,IdentityScope())}
    }
    @Test fun enrollmentChallengesFreshProofsBindTheSamePersistedRawBody() {
        val f=Fixture();val op=IdentityOperation.enroll(pub);var prior="";var calls=0
        f.handler={m,u,h,body,_,_->
            assertEquals("POST",m);assertEquals(b.apiOrigin+op.path,u);assertEquals(op.body,body!!.toString(Charsets.UTF_8))
            assertEquals("application/json",h["Content-Type"]);val proof=h.getValue("DPoP");assertNotEquals(prior,proof);prior=proof
            val claims=Identity.objectJSON(Policy.utf8(Policy.decode64(proof.split('.')[1])))
            assertEquals(Identity.hash(body),claims.getValue("req_hash").jsonPrimitive.content)
            assertEquals(Identity.hash(f.user().accessToken.toByteArray()),claims.getValue("ath").jsonPrimitive.content)
            if(++calls==1)json(401,"""{"code":"use_dpop_nonce"}""",mapOf("dpop-nonce" to Identity.random())) else json(text=sessionWire())
        }
        val result=f.client.enroll(op,f.user(),IdentityScope());assertEquals(session(),result.session);assertEquals(2,calls)
        assertEquals("IdentityOperation([redacted])",op.toString());assertFalse(result.toString().contains(result.session.accessToken))
    }
    @Test fun serverNonceChallengeCannotLoopAndErrorCategoriesAreRedacted() {
        val f=Fixture();val op=IdentityOperation.enroll(pub)
        f.handler={_,_,_,_,_,_->json(401,"""{"code":"use_dpop_nonce"}""",mapOf("dpop-nonce" to "nonce"))}
        error(AuthFailure.REAUTHENTICATE) {f.client.enroll(op,f.user(),IdentityScope())};assertEquals(2,f.requests.size)
        for((code,reason) in listOf(202 to AuthFailure.PENDING,401 to AuthFailure.REAUTHENTICATE,403 to AuthFailure.ACCESS_DENIED,
            409 to AuthFailure.CONFLICT,429 to AuthFailure.THROTTLED,503 to AuthFailure.UNAVAILABLE,302 to AuthFailure.INVALID_REPLY)) {
            f.handler={_,_,_,_,_,_->json(code,"""{"code":"untrusted-text"}""")};error(reason) {f.client.enroll(op,f.user(),IdentityScope())}
        }
        f.handler={_,_,_,_,_,_->throw DeliveryException(DeliveryFailure.DNS)};error(AuthFailure.TRANSPORT) {f.client.enroll(op,f.user(),IdentityScope())}
    }
    @Test fun invalidSessionShapesTokensScalarTypesAndLifetimesCannotBeCached() {
        val f=Fixture();val op=IdentityOperation.enroll(pub);val s=session()
        for(wire in listOf(sessionWire(s.copy(accessToken="invalid")),sessionWire(s.copy(refreshToken=s.accessToken)),sessionWire(s.copy(generation=-1)),
            sessionWire(s.copy(accessUntilMs=now+1000)),sessionWire(s.copy(accessUntilMs=now+600_001)),sessionWire(s.copy(refreshUntilMs=now+86_400_001)),
            sessionWire(s.copy(refreshUntilMs=now+1000)),sessionWire().replace("\"generation\":0","\"generation\":\"0\""),sessionWire().dropLast(1)+",\"extra\":true}")) {
            f.handler={_,_,_,_,_,_->json(text=wire)};error(AuthFailure.INVALID_REPLY) {f.client.enroll(op,f.user(),IdentityScope())}
        }
        error(AuthFailure.INVALID_REPLY) {f.client.enroll(op,UserCredential("short","subject",f.pending.thumbprint,f.time(),f.client.authority),IdentityScope())}
        error(AuthFailure.INVALID_REPLY) {f.client.enroll(op,UserCredential(jwt(f.pending,false),"subject",Identity.random(),f.time(),f.client.authority),IdentityScope())}
    }
    @Test fun refreshRotatesOneGenerationWithoutExtendingAbsoluteGrantAndRevokeUsesAccess() {
        val f=Fixture();val previous=f.current();val refresh=IdentityOperation.refresh();val next=session(1)
        f.handler={_,u,h,body,_,_->
            if(u.endsWith("/refresh")) {assertEquals("DPoP "+previous.session.refreshToken,h["Authorization"]);assertEquals(refresh.body,body!!.toString(Charsets.UTF_8));json(text=sessionWire(next))}
            else {assertEquals("DPoP "+next.accessToken,h["Authorization"]);json(204,text="")}
        }
        error(AuthFailure.INVALID_REPLY) {f.client.refresh(refresh,previous.copy(authority="wrong"),IdentityScope())}
        error(AuthFailure.INVALID_REPLY) {f.client.policy(previous.copy(keyThumbprint=Identity.random()),IdentityScope())}
        assertEquals(previous,Policy.json.decodeFromString<SessionReply>(Policy.json.encodeToString(previous)))
        val result=f.client.refresh(refresh,previous,IdentityScope());assertEquals(next,result.session)
        f.client.revoke(IdentityOperation.revoke(),result,IdentityScope())
        for(bad in listOf(next.copy(generation=3),next.copy(deviceId=Identity.random()),next.copy(refreshUntilMs=next.refreshUntilMs-1),
            next.copy(accessToken=previous.session.accessToken),next.copy(refreshToken=previous.session.refreshToken),next.copy(nonce=previous.session.nonce))) {
            f.handler={_,_,_,_,_,_->json(text=sessionWire(bad))};error(AuthFailure.INVALID_REPLY) {f.client.refresh(refresh,previous,IdentityScope())}
        }
        val requests=f.requests.size
        f.elapsed+=86_000_001
        error(AuthFailure.SESSION_EXPIRED) {f.client.refresh(refresh,previous,IdentityScope())}
        assertEquals(requests,f.requests.size)
    }
    @Test fun deviceSessionRejectsCollisionsBetweenAccessRefreshAndNonce() {
        val f = Fixture()
        val enrollment = IdentityOperation.enroll(pub)
        val previous = f.current()
        fun collisions(s: DeviceSession) = listOf(
            s.copy(refreshToken = s.accessToken),
            s.copy(nonce = s.accessToken),
            s.copy(nonce = s.refreshToken),
        )
        for (bad in collisions(session())) {
            f.handler = { _, _, _, _, _, _ -> json(text = sessionWire(bad)) }
            error(AuthFailure.INVALID_REPLY) { f.client.enroll(enrollment, f.user(), IdentityScope()) }
            invalid { f.current(bad) }
        }
        for (bad in collisions(session(1))) {
            f.handler = { _, _, _, _, _, _ -> json(text = sessionWire(bad)) }
            error(AuthFailure.INVALID_REPLY) { f.client.refresh(IdentityOperation.refresh(), previous, IdentityScope()) }
        }
        assertEquals(6, f.requests.size)
    }

    @Test fun refreshRejectsAnyPreviousCredentialInEveryNewSessionRole() {
        val f = Fixture()
        val previous = f.current()
        val old = previous.session
        val next = session(1)
        for (value in listOf(old.accessToken, old.refreshToken, old.nonce)) {
            for (bad in listOf(next.copy(accessToken = value), next.copy(refreshToken = value), next.copy(nonce = value))) {
                f.handler = { _, _, _, _, _, _ -> json(text = sessionWire(bad)) }
                error(AuthFailure.INVALID_REPLY) { f.client.refresh(IdentityOperation.refresh(), previous, IdentityScope()) }
            }
        }
        assertEquals(9, f.requests.size)
        f.handler = { _, _, _, _, _, _ -> json(text = sessionWire(next)) }
        assertEquals(next, f.client.refresh(IdentityOperation.refresh(), previous, IdentityScope()).session)
    }

    @Test fun refreshReplayAcceptsChallengeNonceMatchingTheAlreadyRotatedSession() {
        val f = Fixture()
        val previous = f.current()
        val next = session(1)
        val operation = IdentityOperation.refresh()
        var calls = 0
        f.handler = { _, _, headers, body, _, _ ->
            assertArrayEquals(operation.body.toByteArray(), body)
            assertEquals("DPoP " + previous.session.refreshToken, headers["Authorization"])
            val nonce = proofClaims(headers).getValue("nonce").jsonPrimitive.content
            when (++calls) {
                1 -> {
                    assertEquals(previous.session.nonce, nonce)
                    throw DeliveryException(DeliveryFailure.TRANSPORT)
                }
                2 -> {
                    assertEquals(previous.session.nonce, nonce)
                    json(401, """{"code":"use_dpop_nonce"}""", mapOf("dpop-nonce" to next.nonce))
                }
                else -> {
                    assertEquals(next.nonce, nonce)
                    json(text = sessionWire(next))
                }
            }
        }
        error(AuthFailure.TRANSPORT) { f.client.refresh(operation, previous, IdentityScope()) }
        assertEquals(next, f.client.refresh(operation, previous, IdentityScope()).session)
        assertEquals(3, calls)
    }

    @Test fun refreshAtTheConservativeDeadlineRequiresLoginWithoutSendingTheToken() {
        val f=Fixture()
        val deadline=f.time().upperMs
        val atDeadline=f.current(session().copy(accessUntilMs=deadline,refreshUntilMs=deadline))
        error(AuthFailure.SESSION_EXPIRED) {
            f.client.refresh(IdentityOperation.refresh(),atDeadline,IdentityScope())
        }
        assertTrue(f.requests.isEmpty())
    }
    @Test fun localReplayExpiryBlocksRefreshNonceRetryAfterFirstDispatch() {
        val f=Fixture()
        val operation=IdentityOperation.refresh()
        var checks=0
        f.handler={_,_,_,body,_,_->
            assertEquals(operation.body,checkNotNull(body).toString(Charsets.UTF_8))
            json(401,"""{"code":"use_dpop_nonce"}""",mapOf("dpop-nonce" to Identity.random()))
        }
        error(AuthFailure.REFRESH_REPLAY_EXPIRED) {
            f.client.refresh(operation,f.current(),IdentityScope()) { _, _ ->
                if(++checks>1)throw AuthException(AuthFailure.REFRESH_REPLAY_EXPIRED)
            }
        }
        assertEquals(2,checks)
        assertEquals(1,f.requests.size)
    }

    @Test fun enrollmentRefreshProofFitsBothDeployedVerifierEdgesWithUnixRoundingAndDelay() {
        val f = Fixture()
        val time = TrustedTime(f.boot, f.elapsed, now + 999, now + 999 + 49_996)
        val earliest = time.window(f.boot, f.elapsed).lowerMs / 1000
        val latest = time.window(f.boot, f.elapsed + 20_000).upperMs / 1000
        assertEquals(70L, latest - earliest)
        assertTrue(time.proofSecond(f.boot, f.elapsed) > earliest + 10)
        val previous = f.current().copy(time = time)
        val refresh = IdentityOperation.refresh()
        f.handler = { _, url, headers, raw, _, _ ->
            assertEquals(b.apiOrigin + refresh.path, url)
            assertArrayEquals(refresh.body.toByteArray(), raw)
            val issued = proofClaims(headers).getValue("iat").jsonPrimitive.long
            assertEquals(earliest + 10, issued)
            assertEquals(latest - 60, issued)
            json(text = sessionWire(session(1)))
        }
        assertEquals(1L, f.client.refresh(refresh, previous, IdentityScope()).session.generation)
    }
    @Test fun enrollmentRefreshRejectsUnboundedServerTimeBeforeSendingCredentials() {
        val f = Fixture()
        val previous = f.current()
        val refresh = IdentityOperation.refresh()
        val tooWide = TrustedTime(f.boot, f.elapsed, now + 999, now + 999 + 50_000)
        assertEquals(71L, tooWide.window(f.boot, f.elapsed + 20_000).upperMs / 1000 - tooWide.lowerMs / 1000)
        error(AuthFailure.INVALID_REPLY) { f.client.refresh(refresh, previous.copy(time = tooWide), IdentityScope()) }
        for ((boot, elapsed) in listOf(-1 to 1000L, 3 to 1000L, 2 to 999L, 2 to 86_401_001L)) {
            f.boot = boot
            f.elapsed = elapsed
            error(AuthFailure.INVALID_REPLY) { f.client.refresh(refresh, previous, IdentityScope()) }
        }
        assertTrue(f.requests.isEmpty())
    }
    @Test fun enrollmentRefreshNonceRetryRecomputesIssuedTimeAndPreservesRequestBytes() {
        val f = Fixture()
        val previous = f.current().copy(time = TrustedTime(f.boot, f.elapsed, now + 377, now + 27_377))
        val refresh = IdentityOperation.refresh()
        val proofs = mutableListOf<JsonObject>()
        f.handler = { _, _, headers, raw, _, _ ->
            assertArrayEquals(refresh.body.toByteArray(), raw)
            assertEquals("DPoP " + previous.session.refreshToken, headers["Authorization"])
            val proof = proofClaims(headers)
            assertEquals(Identity.hash(checkNotNull(raw)), proof.getValue("req_hash").jsonPrimitive.content)
            val issuingWindow = previous.time.window(f.boot, f.elapsed)
            val latest = previous.time.window(f.boot, f.elapsed + 20_000).upperMs / 1000
            val issued = proof.getValue("iat").jsonPrimitive.long
            assertTrue(issued in (latest - 60)..(issuingWindow.lowerMs / 1000 + 10))
            proofs.add(proof)
            if (proofs.size == 1) {
                f.elapsed += 2_400
                json(401, """{"code":"use_dpop_nonce"}""", mapOf("dpop-nonce" to "fixture-new-nonce"))
            } else json(text = sessionWire(session(1)), time = now + 2_400)
        }
        assertEquals(1L, f.client.refresh(refresh, previous, IdentityScope()).session.generation)
        val (first, second) = proofs
        assertEquals(2, proofs.size)
        assertEquals(previous.session.nonce, first.getValue("nonce").jsonPrimitive.content)
        assertEquals("fixture-new-nonce", second.getValue("nonce").jsonPrimitive.content)
        assertNotEquals(first.getValue("jti"), second.getValue("jti"))
        assertTrue(second.getValue("iat").jsonPrimitive.long > first.getValue("iat").jsonPrimitive.long)
    }
    @Test fun refreshAtWriteRequiresAdmissionAndCommitsOnceAcrossNonce() {
        val f = Fixture()
        val previous = f.current()
        val op = IdentityOperation.refresh()
        val nonce = json(401, """{"code":"use_dpop_nonce"}""", mapOf("dpop-nonce" to "fixture-new-nonce"))
        val next = session(1)
        var commits = 0
        val hook = { commits += 1 }
        // Neither entering the transport nor an unadmitted synthetic reply can start a retry.
        f.handler = { _, _, _, _, _, _ -> nonce }
        error(AuthFailure.TRANSPORT) {
            f.client.refreshAtWrite(op, previous, IdentityScope(), hook) { _, _ -> }
        }
        assertEquals(1, f.requests.size)
        assertEquals(0, commits)
        var sends = 0
        f.handler = { method, url, headers, raw, child, _ ->
            assertEquals("POST", method)
            assertEquals(b.apiOrigin + op.path, url)
            assertArrayEquals(op.body.toByteArray(), raw)
            assertEquals("DPoP " + previous.session.refreshToken, headers["Authorization"])
            val claims = proofClaims(headers)
            assertEquals(if (sends == 0) previous.session.nonce else "fixture-new-nonce", claims.getValue("nonce").jsonPrimitive.content)
            assertEquals(sends, commits)
            child.admitRequestWrite()
            child.admitRequestWrite()
            assertEquals(1, commits)
            if (++sends == 1) nonce else json(text = sessionWire(next))
        }
        val refreshed = f.client.refreshAtWrite(op, previous, IdentityScope(), hook) { _, _ -> }
        assertEquals(next, refreshed.session)
        assertEquals(2, sends)
        assertEquals(1, commits)
    }

    @Test fun refreshAtWriteRechecksProofAndCancellationAfterCommit() {
        for (mode in listOf("expired-proof", "stop", "revoked", "failed-commit")) {
            val f = Fixture()
            val scope = IdentityScope()
            var committed = false
            var admitted = false
            var checks = 0
            f.handler = { _, _, _, _, child, _ ->
                assertEquals(1, checks) // Pre-transport check runs before the journal hook.
                assertFalse(committed)
                child.admitRequestWrite()
                admitted = true
                json(text = sessionWire(session(1)))
            }
            val failure = if (mode == "expired-proof") AuthFailure.TRANSPORT else AuthFailure.CANCELLED
            error(failure) {
                f.client.refreshAtWrite(IdentityOperation.refresh(), f.current(), scope, onFirstWrite = {
                    assertEquals(2, checks)
                    committed = true
                    when (mode) {
                        "expired-proof" -> f.elapsed += 20_000
                        "stop" -> scope.cancel()
                        "failed-commit" -> throw AuthException(AuthFailure.CANCELLED)
                        else -> Unit
                    }
                }) { _, _ ->
                    checks++
                    if (mode == "revoked" && committed) throw AuthException(AuthFailure.CANCELLED)
                }
            }
            assertTrue(committed)
            assertFalse(admitted)
            assertEquals(if (mode == "revoked") 3 else 2, checks)
        }
    }

    @Test fun enrollmentRefreshDoesNotDispatchAfterSlowSigningOrRetryAfterExpiry() {
        val f = Fixture()
        val previous = f.current()
        val refresh = IdentityOperation.refresh()
        val slowKey = object : ProofKey by key {
            override fun sign(input: ByteArray): ByteArray {
                f.elapsed += 20_000
                return key.sign(input)
            }
        }
        val slow = AuthProtocol(b, slowKey, IdentityExchange { _, _, _, _, _, _ ->
            fail("expired enrollment refresh reached transport")
            json(500)
        }, { f.boot }, { f.elapsed })
        error(AuthFailure.TRANSPORT) { slow.refresh(refresh, previous, IdentityScope()) }

        f.elapsed = 1000
        val nearDeadline = now + 2_500
        val expiring = previous.copy(session = previous.session.copy(accessUntilMs = nearDeadline, refreshUntilMs = nearDeadline))
        f.handler = { _, _, _, _, dispatch, _ ->
            f.elapsed += 1_499
            dispatch.checkDispatch()
            fail("refresh at conservative expiry could emit request bytes")
            json(500)
        }
        error(AuthFailure.SESSION_EXPIRED) { f.client.refresh(refresh, expiring, IdentityScope()) }
        assertEquals(1, f.requests.size)

        f.elapsed = 1000
        f.requests.clear()
        f.handler = { _, _, _, _, _, _ ->
            f.elapsed += 1_499
            json(401, """{"code":"use_dpop_nonce"}""", mapOf("dpop-nonce" to "fixture-new-nonce"))
        }
        error(AuthFailure.SESSION_EXPIRED) { f.client.refresh(refresh, expiring, IdentityScope()) }
        assertEquals(1, f.requests.size)
    }
    @Test fun enrollmentRefreshAcceptsValidRotationAtExistingResponseDateBoundary() {
        val f = Fixture()
        val previous = f.current()
        val refresh = IdentityOperation.refresh()
        val next = session(1)
        f.handler = { _, _, _, _, _, _ ->
            f.elapsed += 20_000
            json(text = sessionWire(next), time = now + 20_000)
        }
        assertEquals(next, f.client.refresh(refresh, previous, IdentityScope()).session)
        assertEquals(1, f.requests.size)
    }
    @Test fun enrollmentRefreshChecksElapsedAndOwnerAfterPotentiallySlowBootRead() {
        val f=Fixture()
        val operation=IdentityOperation.refresh()
        val previous=f.current()
        var reads=0
        var requests=0
        val slowBoot=AuthProtocol(b,key,IdentityExchange { _, _, _, _, _, _ ->
            requests++
            json(text=sessionWire(session(1)))
        }, {
            if(++reads==2)f.elapsed+=20_000
            f.boot
        }, {f.elapsed})
        error(AuthFailure.TRANSPORT) {slowBoot.refresh(operation,previous,IdentityScope())}
        assertEquals(2,reads)
        assertEquals(0,requests)

        f.elapsed=1000
        reads=0
        var ownerLive=true
        var writes=0
        var checked=0
        val revoked=AuthProtocol(b,key,IdentityExchange { _, _, _, _, child, _ ->
            child.checkDispatch()
            writes++
            json(text=sessionWire(session(1)))
        }, {
            // The second admission runs on the transport's write boundary.
            if(++reads==3)ownerLive=false
            f.boot
        }, {f.elapsed})
        error(AuthFailure.CANCELLED) {
            revoked.refresh(operation,previous,IdentityScope()) { dispatchBoot, dispatchElapsed ->
                checked++
                assertEquals(f.boot,dispatchBoot)
                assertEquals(f.elapsed,dispatchElapsed)
                if(!ownerLive)throw AuthException(AuthFailure.CANCELLED)
            }
        }
        assertEquals(3,reads)
        assertEquals(2,checked)
        assertEquals(0,writes)
    }
    private fun proofClaims(headers: Map<String, String>): JsonObject =
        Identity.objectJSON(Policy.utf8(Policy.decode64(headers.getValue("DPoP").split('.')[1])))
    @Test fun expiredAccessLogoutRefreshesInRamAndRevokesOnlyTheSameDeviceWithCurrentProof() {
        val f=Fixture();val previous=f.current();f.elapsed=601_000
        val next=session(1).copy(accessUntilMs=now+1_190_000);val revoke=IdentityOperation.revoke()
        f.handler={_,url,headers,body,_,_->
            if(url.endsWith("/refresh")) {
                assertEquals("DPoP "+previous.session.refreshToken,headers["Authorization"])
                json(text=sessionWire(next),time=now+600_000)
            } else {
                assertTrue(url.endsWith("/revoke"));assertEquals(revoke.body,body!!.toString(Charsets.UTF_8))
                assertEquals("DPoP "+next.accessToken,headers["Authorization"])
                val proof=Identity.objectJSON(Policy.utf8(Policy.decode64(headers.getValue("DPoP").split('.')[1])))
                assertEquals(next.nonce,proof.getValue("nonce").jsonPrimitive.content)
                assertEquals(Identity.hash(next.accessToken.toByteArray()),proof.getValue("ath").jsonPrimitive.content)
                json(204,"",time=now+600_000)
            }
        }
        f.client.revoke(revoke,previous,IdentityScope())
        assertEquals(listOf(b.apiOrigin+"/v1/device/session/refresh",b.apiOrigin+"/v1/device/revoke"),f.requests)
        assertEquals(0L,previous.session.generation) // The caller's protected snapshot was not replaced.
    }
    @Test fun freshAccessLogoutDoesNotRotateAndExpiredRefreshOrBootCannotDispatch() {
        val f=Fixture();f.client.revoke(IdentityOperation.revoke(),f.current(),IdentityScope())
        assertEquals(listOf(b.apiOrigin+"/v1/device/revoke"),f.requests)
        for(reboot in listOf(false,true)) {
            val bad=Fixture();val previous=bad.current()
            if(reboot)bad.boot++ else bad.elapsed=86_001_000
            error(if(reboot)AuthFailure.INVALID_REPLY else AuthFailure.SESSION_EXPIRED) {
                bad.client.revoke(IdentityOperation.revoke(),previous,IdentityScope())
            }
            assertTrue(bad.requests.isEmpty())
        }
    }
    @Test fun uncertainExpiredLogoutRefreshNeverReenrollsOrSendsAnOldRevocationCredential() {
        val f=Fixture();val previous=f.current();f.elapsed=601_000
        f.handler={_,url,_,_,_,_->assertTrue(url.endsWith("/refresh"));throw DeliveryException(DeliveryFailure.TRANSPORT)}
        error(AuthFailure.TRANSPORT) {f.client.revoke(IdentityOperation.revoke(),previous,IdentityScope())}
        assertEquals(listOf(b.apiOrigin+"/v1/device/session/refresh"),f.requests)
    }
    @Test fun substitutedOrCancelledLogoutRefreshCannotReachRevocation() {
        for(cancel in listOf(false,true)) {
            val f=Fixture();val previous=f.current();f.elapsed=601_000;val scope=IdentityScope()
            f.handler={_,url,_,_,_,_->
                assertTrue(url.endsWith("/refresh"))
                if(cancel)scope.cancel()
                json(text=sessionWire(session(1,device=if(cancel)previous.session.deviceId else Identity.random()).copy(accessUntilMs=now+1_190_000)),time=now+600_000)
            }
            error(if(cancel)AuthFailure.CANCELLED else AuthFailure.INVALID_REPLY) {f.client.revoke(IdentityOperation.revoke(),previous,scope)}
            assertEquals(listOf(b.apiOrigin+"/v1/device/session/refresh"),f.requests)
        }
    }
    @Test fun ownerCleanupNeedsFreshMatchingIdentityAndNeverReturnsASession() {
        val f=Fixture();val op=IdentityOperation.cleanup(listOf(Identity.random()))
        f.handler={m,u,h,body,_,_->assertEquals("POST",m);assertTrue(u.endsWith("/identity/devices/revoke"));assertEquals(op.body,body!!.toString(Charsets.UTF_8));assertTrue(h["Authorization"]!!.startsWith("DPoP "));json(204,text="")}
        assertEquals(now,f.client.cleanup(op,f.user(),IdentityScope()).lowerMs)
        error(AuthFailure.INVALID_REPLY) {f.client.cleanup(op,UserCredential(jwt(f.pending,false),"subject",f.pending.thumbprint,f.time(),"wrong"),IdentityScope())}
        error(AuthFailure.INVALID_REPLY) {f.client.cleanup(IdentityOperation.revoke(),f.user(),IdentityScope())}
        error(AuthFailure.INVALID_REPLY) {f.client.revoke(op,f.current(),IdentityScope())}
        error(AuthFailure.INVALID_REPLY) {f.client.refresh(op,f.current(),IdentityScope())}
        error(AuthFailure.INVALID_REPLY) {f.client.enroll(op,f.user(),IdentityScope())}
    }
    @Test fun operationsPreserveExactBodiesAndRejectUnboundedOrAmbiguousPersistence() {
        val a=IdentityOperation.enroll(pub);assertEquals(a,Policy.json.decodeFromString<IdentityOperation>(Policy.json.encodeToString(a)))
        assertNotEquals(a.body,IdentityOperation.enroll(pub).body)
        invalid {IdentityOperation("/elsewhere",a.body)};invalid {IdentityOperation(a.path," ".repeat(8193))}
        invalid {IdentityOperation(a.path,a.body.replace("P-256","P-384"))};invalid {IdentityOperation(a.path,a.body.replace("policy.keybound.v2","policy.unsupported"))}
        invalid {IdentityOperation(a.path,a.body.dropLast(1)+",\"requestId\":\"duplicate\"}")}
        invalid {IdentityOperation.cleanup(emptyList())};val t=Identity.random();invalid {IdentityOperation.cleanup(listOf(t,t))}
        invalid {IdentityOperation.cleanup(List(17){Identity.random()})};invalid {IdentityOperation.cleanup(listOf("invalid"))}
        invalid {IdentityOperation(IdentityOperation.revoke().path,"{\"requestId\":24}")}
        invalid {IdentityOperation(IdentityOperation.revoke().path,"{\"requestId\":\"short\"}")}
        invalid {IdentityOperation(IdentityOperation.revoke().path,IdentityOperation.revoke().body.dropLast(1)+",\"extra\":true}")}
        val f=Fixture();assertFalse(f.pending.toString().contains(f.pending.verifier));assertFalse(b.toString().contains(b.issuer))
        assertEquals("Callback([redacted])",Callback("sensitive-code",null).toString())
        assertEquals("UserIdentity([redacted])",UserIdentity("private-subject").toString())
        assertEquals("Reply(status=200, [redacted])",json(text="sensitive-body").toString())
    }
    @Test fun uncertainRefreshRetriesTheSameOperationAndCancelledEnrollmentCannotReturnACredential() {
        val f=Fixture();val previous=f.current();val op=IdentityOperation.refresh();var calls=0;var firstProof=""
        f.handler={_,_,headers,body,_,_->
            assertEquals(op.body,body!!.toString(Charsets.UTF_8))
            if(++calls==1) {firstProof=headers.getValue("DPoP");throw DeliveryException(DeliveryFailure.EOF)}
            assertNotEquals(firstProof,headers.getValue("DPoP"));json(text=sessionWire(session(1)))
        }
        error(AuthFailure.TRANSPORT) {f.client.refresh(op,previous,IdentityScope())}
        assertEquals(0L,previous.session.generation)
        assertEquals(1L,f.client.refresh(op,previous,IdentityScope()).session.generation);assertEquals(2,calls)
        val scope=IdentityScope();f.handler={_,_,_,_,_,_->scope.cancel();json(text=sessionWire())}
        error(AuthFailure.CANCELLED) {f.client.enroll(IdentityOperation.enroll(pub),f.user(),scope)}
    }
    @Test fun oneOperationSupportsSequentialChildrenButCancelRejectsLateAndFutureResults() {
        val f=Fixture();val scope=IdentityScope();f.login(scope);scope.cancel()
        error(AuthFailure.CANCELLED) {f.client.discover(scope)}
        val late=IdentityScope();f.handler={_,_,_,_,_,_->late.cancel();json()}
        error(AuthFailure.CANCELLED) {f.client.discover(late)}
        val active=IdentityScope();f.handler={_,_,_,_,child,_->active.cancel();child.active();json()}
        error(AuthFailure.CANCELLED) {f.client.discover(active)}
    }
    @Test fun policyRequiresJoseAndActualSignatureDeviceAndLocalKeyAtConservativeTime() {
        val f=Fixture();val s=session();val config="""{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}"""
        fun signed(device:String=s.deviceId,thumb:String=f.pending.thumbprint):String {
            val p=Payload(2,1,0,0,device,"syn443-device",now-1000,now-1000,now+300_000,now+600_000,
                IdentityOperation.requiredCapabilities,"m1-local-v1",Identity.encode(config.toByteArray()),Policy.hash(config),Gate(30,false,listOf(Check("internet","https_204","https://health.example.org/generate_204"))),keyThumbprint=thumb)
            val input=Identity.encode("""{"alg":"ES256","kid":"test-root","typ":"syn443-policy+jws"}""".toByteArray())+"."+Identity.encode(Canonical.encode(Canonical.parse(Policy.json.encodeToString(p))).toByteArray())
            return input+"."+Identity.encode(Signature.getInstance("SHA256withECDSAinP1363Format").run {initSign(root.private);update(input.toByteArray());sign()})
        }
        val valid=signed()
        f.handler={m,u,h,body,_,max->assertEquals("GET",m);assertEquals(b.apiOrigin+"/v1/device/policy",u);assertNull(body);assertEquals(524_288,max);assertTrue(h.containsKey("DPoP"));json(text=valid).copy(headers=mapOf("content-type" to listOf("application/jose"),"date" to listOf(date())))}
        val result=f.client.policy(f.current(),IdentityScope());assertEquals(valid,result.envelope);assertFalse(result.toString().contains(valid))
        assertFalse(result.technicalTelemetry);assertFalse(result.runtimeSelection)
        assertFalse(PolicyReply(valid,result.time,technicalTelemetry=true).runtimeSelection)
        val baseline=f.handler
        val telemetry="x-syn443-telemetry"
        val capability="x-syn443-runtime-observation"
        val enabled=mapOf(telemetry to listOf("1"),capability to listOf("2"))
        fun pull(extra:Map<String,List<String>>,envelope:String=valid):PolicyReply {
            f.handler={m,u,h,body,scope,max->
                val normal=baseline(m,u,h,body,scope,max)
                normal.copy(headers=normal.headers+extra,body=envelope.toByteArray())
            }
            return f.client.policy(f.current(),IdentityScope())
        }
        val accepted=pull(enabled)
        assertTrue(accepted.technicalTelemetry);assertTrue(accepted.runtimeSelection)
        assertEquals(valid,accepted.envelope)
        assertTrue(pull(mapOf(telemetry to listOf("1"),"X-SYN443-Runtime-Observation" to listOf("2"))).runtimeSelection)
        for(extra in listOf(enabled-capability,enabled+(capability to emptyList<String>()),
            enabled+(capability to listOf("2","2")),enabled+("X-SYN443-Runtime-Observation" to listOf("2"))) +
            listOf("","1","3","02","2, 2","2 ","+2").map {enabled+(capability to listOf(it))}) {
            val ordinary=pull(extra)
            assertTrue(ordinary.technicalTelemetry);assertFalse(ordinary.runtimeSelection)
            assertEquals(valid,ordinary.envelope)
        }
        for(extra in listOf(enabled-telemetry,enabled+(telemetry to listOf("0")),
            enabled+(telemetry to listOf("1","1")),enabled+("X-SYN443-Telemetry" to listOf("1")))) {
            val ordinary=pull(extra)
            assertFalse(ordinary.technicalTelemetry);assertFalse(ordinary.runtimeSelection)
            assertEquals(valid,ordinary.envelope)
        }
        error(AuthFailure.INVALID_REPLY){pull(enabled,signed(device=Identity.random()))}
        f.handler=baseline
        val mutableRoots=b.roots.toMutableMap()
        val isolated=AuthProtocol(b.copy(roots=mutableRoots),key,IdentityExchange {m,u,h,body,scope,max->f.handler(m,u,h,body,scope,max)},{f.boot},{f.elapsed})
        mutableRoots.clear();assertEquals(valid,isolated.policy(f.current(),IdentityScope()).envelope)
        val original=f.handler
        for(wire in listOf(signed(thumb=Identity.random()),signed(device=Identity.random()),valid.dropLast(2)+"xx")) {
            f.handler={m,u,h,body,scope,max->original(m,u,h,body,scope,max).copy(body=wire.toByteArray())};error(AuthFailure.INVALID_REPLY) {f.client.policy(f.current(),IdentityScope())}
        }
        f.handler={_,_,_,_,_,_->json(text=valid)};error(AuthFailure.INVALID_REPLY) {f.client.policy(f.current(),IdentityScope())}
        val current=f.current();f.elapsed+=600_000;error(AuthFailure.INVALID_REPLY) {f.client.policy(current,IdentityScope())}
    }

    private fun assertSubscriptionExpiryOptIn(headers: Map<String, String>, enabled: Boolean) {
        val name = "X-SYN443-Accept-Subscription-Expiry"
        assertEquals(if (enabled) mapOf(name to "1") else emptyMap(), headers.filterKeys { it.equals(name, true) })
    }

    private fun subscriptionReceipt(envelope: String, p: Payload, deadline: Long = p.offlineUntilMs): String {
        val body = buildJsonObject {
            put("schemaVersion", 1)
            put("policySha256", Policy.hash(envelope))
            put("targetDevice", p.targetDevice)
            put("keyThumbprint", p.keyThumbprint)
            put("policyRevision", p.revision)
            put("expiresAtMs", deadline)
        }
        return signPolicyWire(Canonical.encode(body), "syn443-subscription-expiry+jws")
    }

    @Test fun policyAcceptsSubscriptionExpiryOnlyForTheExactVerifiedReply() {
        val fixture = Fixture()
        val current = fixture.current()
        val envelope = policyForRestrictedRead(current, marked = false)
        val p = Policy.verifyBound(envelope, b.roots, current.session.deviceId, current.keyThumbprint, now).payload
        val good = subscriptionReceipt(envelope, p)
        val name = "X-SYN443-Subscription-Expiry"
        fun pull(values: List<String>, delivered: String = envelope, alias: Boolean = false): PolicyReply {
            fixture.handler = { method, url, headers, body, _, limit ->
                assertEquals("GET", method)
                assertEquals(b.apiOrigin + "/v1/device/policy", url)
                assertNull(body)
                assertSubscriptionExpiryOptIn(headers, true)
                val wire = buildString {
                    append("HTTP/1.1 200 OK\r\nContent-Type: application/jose\r\nDate: ").append(date()).append("\r\n")
                    append("X-SYN443-Device-Source-Fetch: 1\r\nX-SYN443-Device-Source-Validators: 1\r\n")
                    append("X-SYN443-Telemetry: 1\r\nX-SYN443-Runtime-Observation: 2\r\n")
                    values.forEachIndexed { index, value ->
                        append(if (index == 0) name else name.lowercase()).append(": ").append(value).append("\r\n")
                    }
                    append("Content-Length: ").append(delivered.length).append("\r\n\r\n").append(delivered)
                }
                val reply = response(wire.byteInputStream(Charsets.ISO_8859_1), limit)
                if (alias) reply.copy(headers = reply.headers + (name to listOf(good))) else reply
            }
            return fixture.client.policy(current, IdentityScope())
        }
        val accepted = pull(listOf(good))
        assertEquals(p.offlineUntilMs, accepted.subscriptionUntilMs)
        assertFalse(accepted.toString().contains(good))
        assertFalse(accepted.toString().contains(p.offlineUntilMs.toString()))
        assertNull(PolicyReply(envelope, accepted.time).subscriptionUntilMs)
        val damaged = good.substringBeforeLast('.') + "." + "A".repeat(86)
        val rejected = listOf(emptyList(), listOf(""), listOf(good, good), listOf("$good, $good"), listOf(damaged),
            listOf("x".repeat(2049)), listOf(envelope), listOf(subscriptionReceipt(envelope, p, p.offlineUntilMs + 1000)))
        for (values in rejected) {
            val reply = pull(values)
            assertEquals(envelope, reply.envelope)
            assertTrue(reply.deviceSourceFetch && reply.deviceSourceValidators && reply.technicalTelemetry && reply.runtimeSelection)
            assertNull(reply.subscriptionUntilMs)
        }
        assertNull(pull(listOf(good), alias = true).subscriptionUntilMs)
        // The policy is valid at the upper time bound but the lower bound is not yet inside the lease.
        val next = p.copy(notBeforeMs = now + 1)
        val later = signPolicyWire(Canonical.encode(Canonical.parse(Policy.json.encodeToString(next))), "syn443-policy+jws")
        assertNull(pull(listOf(subscriptionReceipt(later, next)), later).subscriptionUntilMs)
        val changed = p.copy(issuedAtMs = p.issuedAtMs - 1)
        val reissued = signPolicyWire(Canonical.encode(Canonical.parse(Policy.json.encodeToString(changed))), "syn443-policy+jws")
        assertNull(pull(listOf(good), reissued).subscriptionUntilMs)
        assertEquals(changed.offlineUntilMs, pull(listOf(subscriptionReceipt(reissued, changed)), reissued).subscriptionUntilMs)
        error(AuthFailure.INVALID_REPLY) { pull(listOf(good), envelope + ".") }
        error(AuthFailure.TRANSPORT) { pull(listOf(good + "\u0000")) }
    }

    @Test fun subscriptionExpiryOptInSurvivesNonceRetryWithoutBorrowingFirstResponse() {
        val fixture = Fixture()
        val current = fixture.current()
        val envelope = policyForRestrictedRead(current, marked = false)
        val p = Policy.verifyBound(envelope, b.roots, current.session.deviceId, current.keyThumbprint, now).payload
        val good = subscriptionReceipt(envelope, p)
        for (onSuccess in listOf(false, true)) {
            var attempts = 0
            val nonce = Identity.random()
            fixture.handler = { method, url, headers, body, _, _ ->
                assertEquals("GET", method)
                assertEquals(b.apiOrigin + "/v1/device/policy", url)
                assertNull(body)
                assertSubscriptionExpiryOptIn(headers, true)
                val challenge = attempts++ == 0
                val expiry = if (onSuccess != challenge) mapOf("x-syn443-subscription-expiry" to good) else emptyMap()
                if (challenge) {
                    json(401, """{"code":"use_dpop_nonce"}""", expiry + ("dpop-nonce" to nonce))
                } else {
                    val proof = Identity.objectJSON(Policy.utf8(Policy.decode64(headers.getValue("DPoP").split('.')[1])))
                    assertEquals(nonce, proof.getValue("nonce").jsonPrimitive.content)
                    json(text = envelope, extra = expiry + ("content-type" to "application/jose"))
                }
            }
            val result = fixture.client.policy(current, IdentityScope())
            assertEquals(2, attempts)
            assertEquals(envelope, result.envelope)
            assertEquals(if (onSuccess) p.offlineUntilMs else null, result.subscriptionUntilMs)
        }
    }

    @Test fun policyAcceptsOnlyOptedInMeasurementScopeSignedForTheExactEnvelope() {
        val fixture = Fixture()
        val second = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val bootstrap = b.copy(roots = b.roots + ("second-root" to Base64.getEncoder().encodeToString(second.public.encoded)))
        val current = fixture.current().copy(authority = Identity.bootstrapAuthority(bootstrap))
        val client = AuthProtocol(bootstrap, key, IdentityExchange { m, u, h, body, scope, max ->
            fixture.handler(m, u, h, body, scope, max)
        }, { fixture.boot }, { fixture.elapsed })
        fun sign(body: String, type: String, kid: String = "test-root", signer: java.security.PrivateKey = root.private): String {
            val header = """{"alg":"ES256","kid":"$kid","typ":"$type"}"""
            val input = Identity.encode(header.toByteArray()) + "." + Identity.encode(body.toByteArray())
            val signature = Signature.getInstance("SHA256withECDSAinP1363Format").run {
                initSign(signer); update(input.toByteArray()); sign()
            }
            return input + "." + Identity.encode(signature)
        }
        val config = """{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"},"route_failover":{}}"""
        val payload = Payload(2, 17, 0, 0, current.session.deviceId, "syn443-device", now - 1_000, now - 1_000,
            now + 300_000, now + 600_000, IdentityOperation.requiredCapabilities + listOf(
                "route.health.v1", "route.failover.v1", Policy.ROUTE_DECISION, Policy.DECISION_BUNDLE),
            Policy.CONFIRMED_ALGORITHM, Identity.encode(config.toByteArray()), Policy.hash(config),
            Gate(30, false, listOf(Check("internet", "https_204", "https://health.example.invalid/generate_204"))),
            keyThumbprint = current.keyThumbprint)
        val program = buildJsonObject { put("revision", 8); put("confirmations", 5); put("minSwitchIntervalMs", 120_000) }
        val decision = buildJsonObject {
            put("schemaVersion", 1); put("algorithmId", Policy.CONFIRMED_ALGORITHM); put("evaluatorMin", 1); put("evaluatorMax", 1)
            put("requiredCapabilities", buildJsonArray { add(Policy.DECISION_BUNDLE); add(Policy.ROUTE_DECISION) })
            put("targetDevice", payload.targetDevice); put("keyThumbprint", payload.keyThumbprint); put("configHash", payload.contentHash)
            put("notBeforeMs", payload.notBeforeMs); put("expiresMs", payload.offlineUntilMs)
            put("policyHash", Policy.hash(Canonical.encode(program))); put("program", program)
        }
        val bundled = payload.copy(decisionBundle = sign(Canonical.encode(decision), "syn443-decision+jws"))
        val envelope = sign(Canonical.encode(Canonical.parse(Policy.json.encodeToString(bundled))), "syn443-policy+jws")
        val expected = Policy.hash("synthetic-approved-treatment")
        val body = buildJsonObject {
            put("schemaVersion", 1); put("policySha256", Policy.hash(envelope)); put("scope", expected)
            put("targetDevice", payload.targetDevice); put("keyThumbprint", payload.keyThumbprint); put("policyRevision", payload.revision)
            put("notBeforeMs", payload.notBeforeMs); put("expiresMs", payload.offlineUntilMs)
        }
        val type = "syn443-measurement-scope+jws"
        val good = sign(Canonical.encode(body), type)
        var scopeHeaders = listOf(good)
        var expiry: String? = subscriptionReceipt(envelope, bundled)
        var optIn = true
        fixture.handler = { method, url, headers, raw, _, _ ->
            assertEquals("GET", method)
            assertEquals(bootstrap.apiOrigin + "/v1/device/policy", url)
            assertNull(raw)
            assertTrue(headers.containsKey("DPoP"))
            assertEquals("1", headers["X-SYN443-Accept-Adaptive-XMux"])
            assertSubscriptionExpiryOptIn(headers, true)
            assertEquals(if (optIn) "1" else null, headers["X-SYN443-Accept-Measurement-Scope"])
            val wire = buildString {
                append("HTTP/1.1 200 OK\r\nContent-Type: application/jose\r\nDate: ${date()}\r\n")
                scopeHeaders.forEach { append("X-SYN443-Measurement-Scope: ").append(it).append("\r\n") }
                expiry?.let { append("X-SYN443-Subscription-Expiry: ").append(it).append("\r\n") }
                append("Content-Length: ${envelope.length}\r\n\r\n").append(envelope)
            }
            response(wire.byteInputStream(Charsets.ISO_8859_1), 524_288)
        }
        fun fetch() = client.policy(current, IdentityScope(), acceptMeasurementScope = optIn)
        val together = fetch()
        val accepted = checkNotNull(together.measurementScope)
        assertEquals(expected, accepted.scope)
        assertEquals(envelope, accepted.envelope)
        assertFalse(accepted.toString().contains(expected))
        assertEquals(bundled.offlineUntilMs, together.subscriptionUntilMs)
        expiry = "invalid"
        val retained = fetch()
        assertEquals(expected, retained.measurementScope?.scope)
        assertNull(retained.subscriptionUntilMs)
        expiry = subscriptionReceipt(envelope, bundled)
        optIn = false
        val withoutScope = fetch()
        assertNull(withoutScope.measurementScope)
        assertEquals(bundled.offlineUntilMs, withoutScope.subscriptionUntilMs)
        expiry = null
        optIn = true
        val damaged = good.substringBeforeLast('.') + "." + "A".repeat(86)
        val rejected = listOf(emptyList(), listOf(good, good), listOf(damaged), listOf("x".repeat(2049)),
            listOf(sign(Canonical.encode(body), type, "second-root", second.private)),
            listOf(sign(Canonical.encode(body), "syn443-decision+jws"))) +
            mapOf("policySha256" to JsonPrimitive(Policy.hash("a different envelope")),
                "targetDevice" to JsonPrimitive(Identity.random()), "keyThumbprint" to JsonPrimitive(Identity.random()),
                "policyRevision" to JsonPrimitive(payload.revision + 1), "notBeforeMs" to JsonPrimitive(payload.notBeforeMs + 1),
                "expiresMs" to JsonPrimitive(payload.offlineUntilMs + 1), "scope" to JsonPrimitive(expected.uppercase()),
                "unexpected" to JsonPrimitive(true)).map { (key, value) ->
                    listOf(sign(Canonical.encode(JsonObject(body + (key to value))), type))
                }
        for (headers in rejected) {
            scopeHeaders = headers
            val fallback = fetch()
            assertEquals(envelope, fallback.envelope)
            assertNull(fallback.measurementScope)
        }
        // Optional JWS validation starts only after a valid HTTP frame.
        for (invalid in listOf("\u0000", "\u00ff", "\r", "\n")) {
            scopeHeaders = listOf(good + invalid)
            error(AuthFailure.TRANSPORT) { fetch() }
        }
    }

    @Test fun diagnosticWindowPullIsExplicitAndRequiresTheAuthenticatedCurrentPolicy() {
        val fixture=Fixture()
        val current=fixture.current(session(device=Identity.random()))
        val config="""{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}"""
        val policy=Payload(2,1,0,0,current.session.deviceId,"syn443-device",now-1_000,now-1_000,
            now+300_000,now+600_000,IdentityOperation.requiredCapabilities,"m1-local-v1",Identity.encode(config.toByteArray()),
            Policy.hash(config),Gate(30,false,listOf(Check("internet","https_204","https://health.example.invalid/generate_204"))),
            keyThumbprint=current.keyThumbprint)
        fun signed(value:String,type:String):String {
            val header="""{"alg":"ES256","kid":"test-root","typ":"$type"}"""
            val input=Identity.encode(header.toByteArray())+"."+Identity.encode(value.toByteArray())
            val signature=Signature.getInstance("SHA256withECDSAinP1363Format").run {
                initSign(root.private);update(input.toByteArray());sign()
            }
            return input+"."+Identity.encode(signature)
        }
        fun envelope(payload:Payload)=signed(Canonical.encode(Canonical.parse(Policy.json.encodeToString(payload))),"syn443-policy+jws")
        val activeEnvelope=envelope(policy)
        val active=Policy.verifyBound(activeEnvelope,b.roots,current.session.deviceId,current.keyThumbprint,now)
        val id=Identity.random()
        val body=buildJsonObject {
            put("schemaVersion",1);put("audience","syn443-diagnostic-window");put("scope","technical-counters.v1")
            put("windowId",id);put("targetDevice",policy.targetDevice);put("keyThumbprint",policy.keyThumbprint)
            put("securityEpoch",policy.securityEpoch);put("revocationFloor",policy.revocationFloor)
            put("policyContentHash",policy.contentHash);put("requestedAtMs",now-2_000)
            put("issuedAtMs",now-1_000);put("expiresAtMs",now+60_000)
        }
        val grant=signed(Canonical.encode(body),"syn443-diagnostic-window+jws")
        var optIn=false
        var cellularOptIn=false
        var responseEnvelope=activeEnvelope
        var offers=listOf(grant)
        fixture.handler={method,url,headers,raw,_,maximum->
            assertEquals("GET",method);assertEquals(b.apiOrigin+"/v1/device/policy",url)
            assertEquals(524_288,maximum);assertNull(raw)
            assertTrue(headers.containsKey("DPoP"))
            assertEquals("1", headers["X-SYN443-Accept-Adaptive-XMux"])
            assertEquals(if(cellularOptIn)"1" else null,headers["X-SYN443-Accept-Cellular-Detection"])
            assertEquals(if(optIn)"1" else null,headers["X-SYN443-Accept-Diagnostic-Window"])
            assertFalse(headers.containsKey("X-SYN443-Accept-Measurement-Scope"))
            val responseHeaders=mapOf("content-type" to listOf("application/jose"),"date" to listOf(date()))
            Reply(200,if(offers.isEmpty())responseHeaders else responseHeaders+("x-syn443-diagnostic-window" to offers),
                responseEnvelope.toByteArray())
        }
        assertEquals(activeEnvelope,fixture.client.policy(current,IdentityScope()).envelope)
        optIn=true
        val optInHandler=fixture.handler
        val window=checkNotNull(fixture.client.diagnosticWindow(current,active,IdentityScope()))
        assertEquals(id,window.window.id)
        val marker=CapabilityNegotiation.CELLULAR_DETECTION
        val declared=CapabilityNegotiation.canonical(IdentityOperation.supportedCapabilities.filterNot {it==marker})
        var stillApproved=true
        assertNull(CellularPolicyReadApproval.fromConfirmedAvailability(current,declared) {stillApproved})
        val cellular=checkNotNull(CellularPolicyReadApproval.fromConfirmedAvailability(
            current,CapabilityNegotiation.canonical(declared+marker)) {stillApproved})
        cellularOptIn=true
        optIn=false
        assertEquals(activeEnvelope,fixture.client.policy(current,IdentityScope(),cellularApproval=cellular).envelope)
        optIn=true
        assertEquals(id,fixture.client.diagnosticWindow(current,active,IdentityScope(),cellular)?.window?.id)
        val beforeRevocation=fixture.requests.size
        stillApproved=false
        error(AuthFailure.CANCELLED) {fixture.client.policy(current,IdentityScope(),cellularApproval=cellular)}
        error(AuthFailure.CANCELLED) {fixture.client.diagnosticWindow(current,active,IdentityScope(),cellular)}
        stillApproved=true
        val replacementSession=current.copy(session=current.session.copy(generation=current.session.generation+1))
        error(AuthFailure.CANCELLED) {fixture.client.policy(replacementSession,IdentityScope(),cellularApproval=cellular)}
        assertEquals(beforeRevocation,fixture.requests.size)
        fixture.handler={method,url,headers,raw,scope,maximum->
            optInHandler(method,url,headers,raw,scope,maximum)
            stillApproved=false
            json(401,"""{"code":"use_dpop_nonce"}""",mapOf("dpop-nonce" to Identity.random()))
        }
        error(AuthFailure.CANCELLED) {fixture.client.diagnosticWindow(current,active,IdentityScope(),cellular)}
        assertEquals(beforeRevocation+1,fixture.requests.size)
        cellularOptIn=false
        val counts=DiagnosticCounterDelivery.categories.associateWith { if(it=="dns")2 else 0 }
        val expected="""{"windowId":"$id","counters":{"lifecycle":0,"recovery":0,"network":0,"dns":2,"transport":0,"engine":0,"engine_failure":0}}"""
        var validReceipt=true
        var status=200
        var posts=0
        fixture.handler={method,url,headers,raw,_,maximum->
            posts++
            assertEquals("POST",method)
            assertEquals(b.apiOrigin+DiagnosticCounterDelivery.PATH,url)
            assertEquals("DPoP "+current.session.accessToken,headers["Authorization"])
            assertEquals("application/json",headers["Content-Type"])
            assertFalse(headers.containsKey("Origin"))
            assertFalse(headers.containsKey("X-SYN443-Accept-Adaptive-XMux"))
            assertFalse(headers.containsKey("X-SYN443-Accept-Cellular-Detection"))
            assertEquals(1024,maximum)
            val bytes=checkNotNull(raw)
            assertEquals(expected,String(bytes,Charsets.UTF_8))
            val proof=Identity.objectJSON(Policy.utf8(Policy.decode64(headers.getValue("DPoP").split('.')[1])))
            val digest=Identity.hash(bytes)
            assertEquals(digest,proof.getValue("req_hash").jsonPrimitive.content)
            val result=if(validReceipt)digest else Identity.random()
            json(status,text="""{"windowId":"$id","bodyHash":"$result"}""")
        }
        assertTrue(fixture.client.uploadDiagnosticCounters(window,active,counts,current,IdentityScope()))
        validReceipt=false
        assertFalse(fixture.client.uploadDiagnosticCounters(window,active,counts,current,IdentityScope()))
        status=204
        error(AuthFailure.INVALID_REPLY) { fixture.client.uploadDiagnosticCounters(window,active,counts,current,IdentityScope()) }
        error(AuthFailure.INVALID_REPLY) {
            fixture.client.uploadDiagnosticCounters(window,active,counts+("engine" to 4096),current,IdentityScope())
        }
        error(AuthFailure.CANCELLED) {
            fixture.client.uploadDiagnosticCounters(window,active,counts,current,IdentityScope().apply { cancel() })
        }
        assertEquals(3,posts)
        fixture.handler=optInHandler
        offers=emptyList()
        assertNull(fixture.client.diagnosticWindow(current,active,IdentityScope()))
        offers=listOf(grant,grant)
        error(AuthFailure.TRANSPORT) { fixture.client.diagnosticWindow(current,active,IdentityScope()) }
        offers=listOf(grant)
        responseEnvelope=envelope(policy.copy(securityEpoch=1))
        error(AuthFailure.INVALID_REPLY) { fixture.client.diagnosticWindow(current,active,IdentityScope()) }
        responseEnvelope=activeEnvelope
        offers=listOf(signed(Canonical.encode(JsonObject(body+("issuedAtMs" to JsonPrimitive(now+1)))),
            "syn443-diagnostic-window+jws"))
        error(AuthFailure.INVALID_REPLY) { fixture.client.diagnosticWindow(current,active,IdentityScope()) }
    }
}
