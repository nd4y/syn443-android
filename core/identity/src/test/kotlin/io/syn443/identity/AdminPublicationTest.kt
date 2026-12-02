package io.syn443.identity

import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test
import java.math.BigInteger
import java.security.Signature

/** Synthetic authenticated peer; no provider, real account or engine action. */
class AdminPublicationTest {
    private class Fixture {
        val f=AdminControlFixture()
        val author=Identity.hash("synthetic publication author".toByteArray())
        val hash="a".repeat(64)
        val time=TimeWindow(f.oauth.wall,f.oauth.wall+1000)
        fun request()=AdminLayerControl.publication(f.device,2,hash,Identity.random())
        fun metadata()=buildJsonObject {put("authorRef",author);put("publishedAtMs",f.oauth.wall-1000)}
        fun history(metadata:JsonElement?=metadata(),changes:Map<String,JsonElement> = emptyMap()):String {
            val base=Canonical.parse(f.configuration()).jsonObject
            val template=buildJsonObject {
                put("id","synthetic-template");put("kind","template");put("priority",0);put("revision",1)
                put("changes",JsonArray(emptyList()));put("permissions",JsonArray(emptyList()))
            }
            val layers=listOf(template)+base.getValue("layers").jsonArray.map {JsonObject(it.jsonObject+mapOf("id" to JsonPrimitive(f.device)))}
            return JsonObject(base+mapOf("historical" to JsonPrimitive(true),"currentRevision" to JsonPrimitive(3),"layers" to JsonArray(layers))+
                (metadata?.let {mapOf("publication" to it)}?:emptyMap())+changes).toString()
        }
        fun parse(raw:String=history(),request:AdminLayerRequest=request())=
            AdminLayerControl.parseReply(request,raw,time) as AdminLayerInventory
    }
    private fun invalid(block:()->Unit) {
        val error=assertThrows(AdminException::class.java,block)
        assertEquals(AdminFailure.INVALID_REPLY,error.reason);assertNull(error.cause)
    }

    @Test fun publicationReadOptsInWithoutChangingLegacyHistoryOrCreatingAuthority() {
        val f=Fixture();val id=Identity.random()
        val legacy=AdminLayerControl.history(f.f.device,2,f.hash,id)
        val read=AdminLayerControl.publication(f.f.device,2,f.hash,id)
        val before=read.bodyBytes();read.bodyBytes().fill(0)
        assertArrayEquals(before,read.bodyBytes())
        val old=Canonical.parse(legacy.wireJson()).jsonObject
        val current=Canonical.parse(read.wireJson()).jsonObject
        assertEquals(AdminLayerAction.HISTORY,read.action);assertTrue(read.action.requiresFreshMfa)
        assertEquals(setOf("id","revision","hash"),old.getValue("payload").jsonObject.keys)
        assertEquals(JsonObject(old.getValue("payload").jsonObject+mapOf("includePublication" to JsonPrimitive(true))),current.getValue("payload"))
        assertEquals(old-"payload",current-"payload")
        assertEquals("AdminLayerRequest([redacted])",read.toString())
    }

    @Test fun publicationFactsBindExactSelectedRevisionDeviceHashAndTrustedTime() {
        val f=Fixture();val value=f.parse();val facts=checkNotNull(value.publication)
        assertEquals(f.f.device,value.device);assertEquals(2L,value.revision);assertEquals(f.hash,value.hash)
        assertEquals(3L,value.currentRevision);assertTrue(value.historical)
        assertEquals(f.author,facts.authorRef);assertEquals(f.f.oauth.wall-1000,facts.publishedAtMs)
        assertEquals("AdminPublicationFacts([redacted])",facts.toString())
        assertFalse(facts.toString().contains(f.author))
    }

    @Test fun publicationMetadataRejectsMalformedUnsolicitedFutureAndCrossScopeReplies() {
        val f=Fixture()
        for(metadata in listOf<JsonElement>(JsonNull,JsonPrimitive(false),JsonArray(emptyList()),
            buildJsonObject {put("authorRef",f.author);put("publishedAtMs",f.time.upperMs+1)},
            buildJsonObject {put("authorRef",f.author);put("publishedAtMs",0)},
            buildJsonObject {put("authorRef",f.author);put("publishedAtMs",JsonPrimitive("1000"))},
            buildJsonObject {put("authorRef","unrelated actor name");put("publishedAtMs",1000)},
            JsonObject(f.metadata()+mapOf("comment" to JsonPrimitive("unsolicited"))))) {
            invalid {f.parse(f.history(metadata))}
        }
        for(change in listOf(mapOf("device" to JsonPrimitive("foreign-device")),mapOf("revision" to JsonPrimitive(3)),
            mapOf("hash" to JsonPrimitive("b".repeat(64))),mapOf("historical" to JsonPrimitive(false))))invalid {f.parse(f.history(changes=change))}
        invalid {f.parse(f.history(),AdminLayerControl.history(f.f.device,2,f.hash,Identity.random()))}
        val duplicate=f.history().replace("\"authorRef\":", "\"authorRef\":\"${f.author}\",\"authorRef\":")
        invalid {f.parse(duplicate)}
    }

    @Test fun legacyAndMissingPublicationNeverInferAuthorFromOwnerOrPreviousFacts() {
        val f=Fixture();assertNotNull(f.parse().publication)
        val missing=f.history(metadata=null,changes=mapOf("owner" to JsonPrimitive(f.author)))
        assertNull(f.parse(missing).publication)
        assertNull(f.parse(missing,AdminLayerControl.history(f.f.device,2,f.hash,Identity.random())).publication)
        invalid {f.parse(f.history(),AdminLayerControl.inventory(f.f.device,Identity.random()))}
    }

    @Test fun publicationProtocolUsesExistingSignedOriginExactBodyDpopAndFreshMfa() {
        val f=Fixture();val session=f.f.login();val request=f.request()
        f.f.handler={f.f.reply(f.history())}
        val value=f.f.client.layerAction(request,session,IdentityScope()) as AdminLayerInventory
        assertEquals(f.author,checkNotNull(value.publication).authorRef)
        val call=f.f.calls.single();assertEquals("POST",call.method)
        assertEquals(f.f.oauth.metadata.apiOrigin+AdminControl.PATH,call.url)
        assertEquals("DPoP "+session.accessToken,call.headers["Authorization"])
        assertEquals("no-store",call.headers["Cache-Control"]);assertArrayEquals(request.bodyBytes(),checkNotNull(call.body))
        val claims=f.f.claims(call)
        assertEquals(call.url,claims.getValue("htu").jsonPrimitive.content)
        assertEquals(Identity.hash(request.bodyBytes()),claims.getValue("req_hash").jsonPrimitive.content)
        assertEquals(Identity.hash(session.accessToken.toByteArray(Charsets.US_ASCII)),claims.getValue("ath").jsonPrimitive.content)
        val parts=call.headers.getValue("DPoP").split('.');val raw=Policy.decode64(parts[2])
        fun integer(bytes:ByteArray):ByteArray {val value=BigInteger(1,bytes).toByteArray();return byteArrayOf(2,value.size.toByte())+value}
        val signature=integer(raw.copyOfRange(0,32))+integer(raw.copyOfRange(32,64))
        assertTrue(Signature.getInstance("SHA256withECDSA").run {
            initVerify(f.f.oauth.key.publicKey);update((parts[0]+"."+parts[1]).toByteArray(Charsets.US_ASCII))
            verify(byteArrayOf(0x30,signature.size.toByte())+signature)
        })
        val stale=Fixture();val old=stale.f.login();stale.f.oauth.elapsed+=301_000
        assertEquals(AdminFailure.REAUTHENTICATE,assertThrows(AdminException::class.java) {
            stale.f.client.layerAction(stale.request(),old,IdentityScope())
        }.reason)
        assertTrue(stale.f.calls.isEmpty())
        val challenge=Fixture();val challenged=challenge.f.login()
        challenge.f.handler={challenge.f.reply("""{"error":"catalog_reauthentication_required"}""",403)}
        assertEquals(AdminFailure.REAUTHENTICATE,assertThrows(AdminException::class.java) {
            challenge.f.client.layerAction(challenge.request(),challenged,IdentityScope())
        }.reason)
        assertEquals(1,challenge.f.calls.size)
    }

    @Test fun publicationProtocolRejectsGoneScopeAndKeepsMalformedFailureClosed() {
        val gone=Fixture();val session=gone.f.login();gone.f.enabled=false
        assertThrows(AdminException::class.java) {gone.f.client.layerAction(gone.request(),session,IdentityScope())}
        assertTrue(gone.f.calls.isEmpty())
        val f=Fixture();val current=f.f.login();f.f.handler={f.f.reply(f.history(JsonPrimitive(false)))}
        val error=assertThrows(AdminException::class.java) {f.f.client.layerAction(f.request(),current,IdentityScope())}
        assertEquals(AdminFailure.INVALID_REPLY,error.reason);assertNull(error.cause)
        assertEquals(1,f.f.calls.size);assertFalse(error.toString().contains(f.author))
    }
}
