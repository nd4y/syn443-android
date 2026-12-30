package io.syn443.identity

import io.syn443.policy.Canonical
import java.net.InetAddress
import java.net.Socket
import java.util.UUID
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import org.junit.Assert.*
import org.junit.Test

class SubscriptionDownloadTest {
    private fun address(vararg parts:Int)=InetAddress.getByAddress(parts.map(Int::toByte).toByteArray())
    private fun prefix(vararg parts:Int)=parts.joinToString(".")+"/24"
    private val source="https://source.example.invalid/list"
    private val usageHeader="SYN443-Accept-Usage"
    private val panel=SubscriptionCredential("https://panel.example.invalid/v1/local/addresses",mapOf(
        "Authorization" to "Bearer ${Identity.hash("synthetic-reader".toByteArray())}",
        "Accept" to "application/json","User-Agent" to "SYN443-Address/1"))
    private val client=UUID(0x0123456789ab4defL,Long.MIN_VALUE+1).toString()
    private val agent="SYN443-Subscription/1"
    private val route=object:HttpRoute {
        override fun resolve(host:String)=listOf(address(8,8,8,8),address(127,0,0,1),address(169,254,169,254))
        override fun bind(socket:Socket) { error("No network in transport fixture") }
        override fun check()=Unit
    }

    private fun lease(credential:SubscriptionCredential)=DeviceSubscription.Lease(
        Identity.random(),Identity.random(),60,listOf("wifi"),credential)

    @Test fun strictSubscriptionAdmitsOnlyTheFirstHttpWrite() {
        val credential=SubscriptionCredential(source,mapOf("Accept" to "*/*"))
        val order=mutableListOf<String>()
        val download=SubscriptionDownload {_,headers,child,_,_,_->
            assertFalse(headers.containsKey(usageHeader))
            order+="transport"
            child.admitRequestWrite()
            child.admitRequestWrite()
            order+="send"
            Reply(200,emptyMap(),"example".toByteArray())
        }
        val scope=IdentityScope()
        assertThrows(IllegalArgumentException::class.java) {
            download.fetch(credential,route,scope,emptySet(),onFirstWrite={ order+="redirect" })
        }
        assertThrows(IllegalStateException::class.java) {
            download.fetch(credential,route,scope,emptySet(),strictOrigin=true,onFirstWrite={ error("retired") })
        }
        assertEquals(listOf("transport"),order)
        order.clear()
        val response=download.fetch(credential,route,scope,emptySet(),strictOrigin=true,onFirstWrite={ order+="first" })
        assertEquals(200,response.status)
        assertEquals(listOf("transport","first","send"),order)

        // The real emulator fixture uses a non-default TLS port. Neither the
        // credential nor an ordinary fetch can inherit an earlier opt-in.
        for (request in listOf(panel,panel.copy(url=panel.url.replace(".invalid/",".invalid:8443/")))) {
            for (enabled in listOf(false,true,false)) {
                order.clear()
                val fetcher=SubscriptionDownload {uri,headers,child,_,_,_->
                    assertEquals(request.url,uri.toASCIIString())
                    val expected=if(enabled)panel.headers+(usageHeader to "v1") else panel.headers
                    assertTrue(expected==headers)
                    child.admitRequestWrite()
                    child.admitRequestWrite()
                    order+="send"
                    Reply(204,emptyMap(),byteArrayOf())
                }
                val result=fetcher.fetch(request,route,IdentityScope(),emptySet(),
                    strictOrigin=true,requestPanelUsage=enabled) { order+="first" }
                assertEquals(204,result.status)
                assertEquals(listOf("first","send"),order)
                assertFalse(request.headers.containsKey(usageHeader))
            }
        }
    }

    @Test fun subscriptionByteLimitCannotExceedDeviceBudget() {
        BoundedHttp().use {http->
            SubscriptionDownload(http)
            for(limit in listOf(1,65_536,8*1024*1024,DeviceSubscription.MAX_BODY)) {
                SubscriptionDownload(http,maxBytes=limit)
            }
            for(limit in listOf(-1,0,DeviceSubscription.MAX_BODY+1,Int.MAX_VALUE)) {
                assertThrows(IllegalArgumentException::class.java) { SubscriptionDownload(http,maxBytes=limit) }
            }
        }
    }

    @Test fun strictOriginStopsBeforeAnyRedirectAndClearsItsBody() {
        val mirror="https://mirror.example.invalid"
        val credential=SubscriptionCredential(source,redirectOrigins=listOf(mirror),clientId=client)
        for(status in listOf(300,301,302,303,304,305,306,307,308,399)) {
            for(location in listOf("/other",source,"$mirror/next")) {
                var requests=0
                val body="synthetic".toByteArray()
                val download=SubscriptionDownload {uri,headers,_,_,_,_->
                    requests++
                    assertEquals(source,uri.toASCIIString())
                    assertTrue(headers["X-HWID"]==client)
                    Reply(status,mapOf("location" to listOf(location)),body)
                }
                assertThrows(IllegalArgumentException::class.java) {
                    download.fetch(credential,route,IdentityScope(),emptySet(),strictOrigin=true)
                }
                assertEquals(1,requests)
                assertTrue(body.all {it==0.toByte()})
            }
        }
        for (location in listOf("/v1/local/addresses", "$mirror/next")) {
            var requests=0
            val body="synthetic".toByteArray()
            val download=SubscriptionDownload {_,headers,_,_,_,_->
                requests++
                assertEquals("v1",headers[usageHeader])
                Reply(307,mapOf("location" to listOf(location)),body)
            }
            assertThrows(IllegalArgumentException::class.java) {
                download.fetch(panel,route,IdentityScope(),emptySet(),strictOrigin=true,requestPanelUsage=true)
            }
            assertEquals(1,requests)
            assertTrue(body.all {it==0.toByte()})
        }
        val conditional=SubscriptionDownload {_,headers,_,_,_,_->
            assertEquals("synthetic",headers["If-None-Match"])
            Reply(304,emptyMap(),byteArrayOf())
        }
        assertEquals(304,conditional.fetch(credential,route,IdentityScope(),emptySet(),
            etag="synthetic",strictOrigin=true).status)
    }

    @Test fun subscriptionResponsePreservesJsonAndRejectsDuplicateQuotaInStrictMode() {
        val credential=SubscriptionCredential(source,mapOf("Accept" to "application/json"))
        var repeatHeader=false
        var body=byteArrayOf()
        val download=SubscriptionDownload {_,headers,_,_,_,_->
            assertEquals("application/json",headers["Accept"])
            val extra=if(repeatHeader)"SUBSCRIPTION-USERINFO: \r\n" else ""
            val wire="HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: application/json; charset=utf-8\r\n"+
                "Subscription-Userinfo: upload=1; download=2; total=10; expire=300\r\n"+extra+"\r\n{}"
            response(wire.byteInputStream(),DeviceSubscription.MAX_BODY,allowGzip=true).also {body=it.body}
        }
        val reply=download.fetch(credential,route,IdentityScope(),emptySet(),strictOrigin=true)
        assertEquals("application/json; charset=utf-8",reply.single("content-type"))
        assertEquals("{}",reply.body.decodeToString())
        assertEquals(300L,SubscriptionLimits.expires(reply,100,0))
        repeatHeader=true
        assertThrows(IllegalArgumentException::class.java) {
            download.fetch(credential,route,IdentityScope(),emptySet(),strictOrigin=true)
        }
        assertArrayEquals(ByteArray(2),body)
        val legacy=download.fetch(credential,route,IdentityScope(),emptySet())
        assertEquals("{}",legacy.body.decodeToString())
        assertEquals(2,legacy.headers.getValue("subscription-userinfo").size)
        assertThrows(IllegalArgumentException::class.java) { SubscriptionLimits.expires(legacy,100,0) }
    }

    @Test fun virtualClientLeasePreservesLegacyEncodingAndRedactsIdentity() {
        val legacy=lease(SubscriptionCredential(source,mapOf("User-Agent" to "legacy")))
        val old=Canonical.json.encodeToString(legacy)
        assertFalse(old.contains("clientId"))
        val decoded=Canonical.json.decodeFromString<DeviceSubscription.Lease>(old)
        decoded.validate()
        assertTrue(decoded.credential.clientId.isEmpty())
        assertEquals(legacy,decoded)
        val approved=legacy.copy(credential=SubscriptionCredential(source,clientId=client))
        val wire=Canonical.json.encodeToString(approved)
        assertTrue(wire.contains("\"clientId\":\""+client+"\""))
        val received=Canonical.json.decodeFromString<DeviceSubscription.Lease>(wire)
        received.validate()
        assertEquals(approved,received)
        assertFalse(received.toString().contains(client))
        assertFalse(received.credential.toString().contains(client))
        assertFalse(received.credential.toString().contains(source))
        assertTrue(received.credential.headers.isEmpty())
        for (variant in "89ab") received.credential.copy(clientId=client.replaceRange(19,20,variant.toString())).validate()
    }

    @Test fun virtualClientRejectsMalformedIdsAndHeaderOverridesBeforeDispatch() {
        val download=SubscriptionDownload {_,_,_,_,_,_-> error("Unexpected provider request")}
        fun refused(credential:SubscriptionCredential) {
            assertThrows(IllegalArgumentException::class.java) {credential.validate()}
            assertThrows(IllegalArgumentException::class.java) {lease(credential).validate()}
            val failure=assertThrows(IllegalArgumentException::class.java) {
                download.fetch(credential,route,IdentityScope(),emptySet())
            }
            assertFalse(failure.toString().contains(client))
        }
        for (value in listOf(client.uppercase(),client.drop(1),client+" ",client+"\r\n",client.replace("-",""),
            "{"+client+"}",client.replaceRange(14,15,"5"),client.replaceRange(19,20,"7"),client.replaceRange(19,20,"c"),
            client.replaceRange(35,36,"g"),UUID(0,0).toString())) {
            refused(SubscriptionCredential(source,clientId=value))
        }
        for (key in listOf("X-HWID","x-hwid","X-HwId","X-HWID ","X-Device-ID",usageHeader,usageHeader.lowercase())) {
            for (id in listOf("",client)) refused(SubscriptionCredential(source,mapOf(key to client),clientId=id))
        }
        for (headers in listOf(mapOf("uSeR-AgEnT" to "custom"),mapOf("User-Agent" to agent,"user-agent" to agent),
            mapOf("Authorization" to "a","authorization" to "b"),mapOf("Accept" to "text/plain\r\nX-HWID: bad"))) {
            refused(SubscriptionCredential(source,headers,clientId=client))
        }
        val headers=mutableMapOf("Accept" to "text/plain")
        val credential=SubscriptionCredential(source,headers,clientId=client)
        lease(credential).validate()
        headers["X-HWID"]=client
        refused(credential)

        fun noUsage(request:SubscriptionCredential=panel,strict:Boolean=true,etag:String="",modified:String="") {
            val failure=assertThrows(IllegalArgumentException::class.java) {
                download.fetch(request,route,IdentityScope(),emptySet(),etag,modified,
                    strictOrigin=strict,requestPanelUsage=true)
            }
            assertFalse(failure.toString().contains(panel.headers.getValue("Authorization")))
        }
        noUsage(strict=false)
        noUsage(etag="tag")
        noUsage(modified="Wed, 21 Oct 2015 07:28:00 GMT")
        noUsage(panel.copy(redirectOrigins=listOf("https://mirror.example.invalid")))
        noUsage(panel.copy(clientId=client))
        for (path in listOf("/source","/v1/local/addresses/","/v1/local/%61ddresses",
            "/other/../v1/local/addresses","/v1/local/addresses?","/v1/local/addresses?q=1")) {
            noUsage(panel.copy(url="https://panel.example.invalid$path"))
        }
        for (name in panel.headers.keys) noUsage(panel.copy(headers=panel.headers-name))
        for ((key,value) in listOf("Authorization" to ("Bearer "+"A".repeat(42)),
            "Authorization" to ("Bearer "+"A".repeat(42)+"B"),
            "Authorization" to ("bearer "+"A".repeat(43)),
            "User-Agent" to agent,"Accept" to "*/*","X-Api-Key" to "extra",usageHeader to "v1")) {
            noUsage(panel.copy(headers=panel.headers+(key to value)))
        }

        // The real HTTP adapter must never bind a socket for a disallowed
        // answer, even with an approved client and an explicit private scope.
        var resolutions=0
        val denied=object:HttpRoute by route {
            override fun resolve(host:String):List<InetAddress> {
                resolutions++
                return listOf(address(127,0,0,1),address(169,254,169,254),address(100,100,100,200))
            }
        }
        BoundedHttp().use { http ->
            val requested=SubscriptionCredential(source,allowedNetworks=listOf(prefix(100,100,100,0)),clientId=client)
            val failure=assertThrows(DeliveryException::class.java) {
                SubscriptionDownload(http).fetch(requested,denied,IdentityScope(),emptySet())
            }
            assertEquals(DeliveryFailure.DNS,failure.reason)
        }
        assertEquals(1,resolutions)
    }

    @Test fun virtualClientRedirectsDropIdentityAndCustomAcceptPermanently() {
        val supplied=mapOf("Authorization" to "Bearer fixture","X-Api-Key" to "fixture",
            "uSeR-aGeNt" to agent,"Accept" to "application/json")
        for (mirror in listOf("https://mirror.example.invalid","https://source.example.invalid:8443")) {
            val credential=SubscriptionCredential(source,supplied,listOf(mirror),clientId=client)
            var requests=0
            val download=SubscriptionDownload {uri,headers,_,_,bound,_->
                assertEquals(listOf(address(8,8,8,8)),bound.resolve(uri.host))
                assertEquals(agent,headers["User-Agent"])
                assertEquals(1,headers.keys.count {it.equals("User-Agent",ignoreCase=true)})
                if (requests<2) {
                    assertTrue(headers["X-HWID"]==client)
                    assertEquals("application/json",headers["Accept"])
                    assertEquals("Bearer fixture",headers["Authorization"])
                    assertEquals("fixture",headers["X-Api-Key"])
                } else assertEquals(mapOf("User-Agent" to agent,"Accept" to "*/*"),headers)
                assertEquals(requests==0,headers.containsKey("If-None-Match"))
                assertEquals(requests==0,headers.containsKey("If-Modified-Since"))
                when (++requests) {
                    1 -> Reply(307,mapOf("location" to listOf("https://SOURCE.example.invalid:443/next")),byteArrayOf())
                    2 -> Reply(302,mapOf("location" to listOf(mirror+"/other")),byteArrayOf())
                    3 -> Reply(308,mapOf("location" to listOf(source)),byteArrayOf())
                    else -> Reply(200,mapOf("etag" to listOf("\"alternate\"")),"fixture".toByteArray())
                }
            }
            val result=download.fetch(credential,route,IdentityScope(),emptySet(),"\"prior\"","Wed, 21 Oct 2015 07:28:00 GMT")
            assertEquals(4,requests)
            assertEquals(200,result.status)
            assertNull(result.single("etag"))
            assertFalse(supplied.containsKey("X-HWID"))
            requests=0
            assertThrows(IllegalArgumentException::class.java) {
                download.fetch(credential,route,IdentityScope(),setOf(mirror),"\"prior\"","Wed, 21 Oct 2015 07:28:00 GMT")
            }
            assertEquals(2,requests)
        }
    }

    @Test fun virtualClientRefusalNeverRetriesWithAnotherIdentity() {
        val credential=SubscriptionCredential(source,clientId=client)
        for (status in listOf(401,403,404,410,429,503)) {
            var requests=0
            val download=SubscriptionDownload {_,headers,_,_,_,_->
                requests++
                assertEquals(setOf("User-Agent","Accept","X-HWID"),headers.keys)
                assertEquals(agent,headers["User-Agent"])
                assertEquals("*/*",headers["Accept"])
                assertTrue(headers["X-HWID"]==client)
                Reply(status,mapOf("location" to listOf("/ignored"),"x-hwid" to listOf(client)),byteArrayOf())
            }
            val reply=download.fetch(credential,route,IdentityScope(),emptySet())
            assertEquals(1,requests)
            assertEquals(status,reply.status)
            val frame=lease(credential).conditionalFrame(reply)
            assertEquals("{\"status\":"+status+"}",frame.copyOfRange(96,frame.size).decodeToString())
        }
    }

    @Test fun validatorsAreScopedToTheOriginalRepresentationEvenOnSameOriginRedirect() {
        val route=object:HttpRoute {
            override fun resolve(host:String)=listOf(address(8,8,8,8))
            override fun bind(socket:Socket)=Unit
            override fun check()=Unit
        }
        val credential=SubscriptionCredential("https://source.example.invalid/initial")
        val seen=mutableListOf<String>()
        var redirect=false
        var finish=304
        val download=SubscriptionDownload {uri,headers,_,_,_,_->
            seen.add(uri.rawPath)
            if(uri.rawPath=="/initial") {
                assertEquals("\"cached\"",headers["If-None-Match"])
                if(redirect)Reply(307,mapOf("location" to listOf("/other")),byteArrayOf())
                else Reply(304,emptyMap(),byteArrayOf())
            } else {
                assertFalse(headers.containsKey("If-None-Match"))
                Reply(finish,mapOf("etag" to listOf("\"different\"")),if(finish==200)"content".toByteArray() else byteArrayOf())
            }
        }
        assertEquals(304,download.fetch(credential,route,IdentityScope(),emptySet(),"\"cached\"").status)
        redirect=true;finish=200
        val redirected=download.fetch(credential,route,IdentityScope(),emptySet(),"\"cached\"")
        assertEquals(200,redirected.status);assertNull(redirected.single("etag"))
        finish=304
        assertThrows(IllegalArgumentException::class.java) {
            download.fetch(credential,route,IdentityScope(),emptySet(),"\"cached\"")
        }
        assertEquals(listOf("/initial","/initial","/other","/initial","/other"),seen)
    }

    @Test fun privateAddressesRequireExplicitScopeAndNeverAllowMetadataOrLoopback() {
        val local=address(10,12,34,56)
        val metadata=address(100,100,100,200)
        val default=SubscriptionEgress(emptyList())
        assertTrue(default.allows(address(8,8,8,8)))
        assertFalse(default.allows(local))
        val scoped=SubscriptionEgress(listOf(prefix(10,12,34,0),prefix(100,100,100,0),prefix(127,0,0,0),"fd00::/32"))
        assertTrue(scoped.allows(local))
        assertFalse(scoped.allows(address(10,12,35,1)))
        assertFalse(scoped.allows(metadata))
        assertFalse(scoped.allows(address(127,0,0,1)))
        assertFalse(scoped.allows(address(169,254,169,254)))
        assertTrue(scoped.allows(InetAddress.getByName("fd00::1")))
        assertFalse(scoped.allows(InetAddress.getByName("fd00:ec2::254")))
        assertFalse(default.allows(InetAddress.getByName("2001:db8::1")))
        assertTrue(default.allows(InetAddress.getByName("2606:4700::1111")))
        assertThrows(IllegalArgumentException::class.java) {SubscriptionEgress(listOf(prefix(10,12,34,1)))}
    }

    @Test fun redirectRechecksResolvedAddressesAndNeverRestoresRemovedCredentials() {
        val initial="https://source.example.invalid/list?key=synthetic"
        val alternate="https://mirror.example.invalid"
        val visited=mutableListOf<String>()
        val authorized=mapOf("Authorization" to "Bearer synthetic","X-Api-Key" to "synthetic","User-Agent" to "syn443-test")
        val route=object:HttpRoute {
            override fun resolve(host:String)=listOf(address(8,8,8,8),address(127,0,0,1))
            override fun bind(socket:Socket)=Unit
            override fun check()=Unit
        }
        val download=SubscriptionDownload {uri,headers,_,remaining,bound,_ ->
            assertTrue(remaining in 1L..30_000L)
            assertEquals(listOf(address(8,8,8,8)),bound.resolve(uri.host))
            visited.add(uri.toString())
            when(visited.size) {
                1 -> {
                    assertEquals(authorized+mapOf("If-None-Match" to "synthetic-etag"),headers)
                    Reply(302,mapOf("location" to listOf("$alternate/redirected")),byteArrayOf())
                }
                2 -> {
                    assertEquals(mapOf("User-Agent" to "syn443-test"),headers)
                    Reply(307,mapOf("location" to listOf(initial)),byteArrayOf())
                }
                else -> {
                    assertEquals(mapOf("User-Agent" to "syn443-test"),headers)
                    Reply(200,emptyMap(),"provider data".toByteArray())
                }
            }
        }
        val credential=SubscriptionCredential(initial,authorized,listOf(alternate))
        assertEquals("provider data",download.fetch(credential,route,IdentityScope(),emptySet(),"synthetic-etag").body.decodeToString())
        assertEquals(listOf(initial,"$alternate/redirected",initial),visited)
        visited.clear()
        assertThrows(IllegalArgumentException::class.java) {
            download.fetch(credential,route,IdentityScope(),setOf(alternate),"synthetic-etag")
        }
        assertEquals(listOf(initial),visited)
    }
}
