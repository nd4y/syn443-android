package io.syn443.identity

import org.junit.Assert.*
import org.junit.Test
import org.junit.BeforeClass
import org.junit.AfterClass
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URI
import java.io.ByteArrayOutputStream
import java.util.zip.GZIPOutputStream
import java.nio.file.Files
import java.security.KeyStore
import java.util.concurrent.*
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.*
import io.syn443.policy.Canonical
import kotlinx.serialization.json.*

class BoundedHttpTest {
    private fun dnsV6(index:Int)=InetAddress.getByAddress(ByteArray(16).apply {
        this[0]=0x20;this[1]=0x01;this[2]=0x0d;this[3]=0xb8.toByte()
        this[14]=(index ushr 8).toByte();this[15]=index.toByte()
    })
    private fun dnsV4(index:Int)=InetAddress.getByAddress(byteArrayOf(127,0,(index ushr 8).toByte(),index.toByte()))

    @Test fun capturedAddressSelectionKeepsFirstChoiceAndLateAlternateInsideFourAttempts() {
        val ipv6=(1..1024).map(::dnsV6)
        val ipv4=dnsV4(1)
        assertEquals(listOf(ipv6[0],ipv4,ipv6[1],ipv6[2]),controlAddressCandidates(ipv6+ipv4))
        val reverse=(1..6).map(::dnsV4)
        assertEquals(listOf(reverse[0],ipv6[0],reverse[1],reverse[2]),controlAddressCandidates(reverse+ipv6[0]))
    }
    @Test fun capturedAddressSelectionPreservesSingleFamilyDuplicatesAndEmptyResults() {
        assertTrue(controlAddressCandidates(emptyList()).isEmpty())
        val ipv6=(1..6).map(::dnsV6)
        assertEquals(ipv6.take(4),controlAddressCandidates(ipv6))
        assertEquals(listOf(ipv6[0]),controlAddressCandidates(List(32){ipv6[0]}))
        val ipv4=dnsV4(1)
        assertEquals(listOf(ipv6[0],ipv4,ipv6[1],ipv6[2]),controlAddressCandidates(
            listOf(ipv6[0],ipv6[0],ipv6[1],ipv6[2],ipv6[1],ipv6[3],ipv4,ipv4)))
    }
    @Test fun capturedAddressSelectionStopsOnceFourUniqueAndEarliestAlternateAreKnown() {
        val prefix=listOf(dnsV6(1),dnsV4(1),dnsV6(2),dnsV4(2))
        val answers=object:java.util.AbstractList<InetAddress>() {
            override val size:Int get()=1025
            override fun get(index:Int):InetAddress {
                check(index in prefix.indices) {"Unexpected tail inspection"}
                return prefix[index]
            }
        }
        assertEquals(prefix,controlAddressCandidates(answers))
    }
    @Test fun conditionalProviderLengthDoesNotCreateBodyOrRelaxIdentityFraming() {
        val wire="HTTP/1.1 304 Not Modified\r\nContent-Length: 1024\r\nETag: \"fixture\"\r\n\r\n".toByteArray()
        val provider=response(wire.inputStream(),2048,allowGzip=true)
        assertEquals(304,provider.status);assertEquals(0,provider.body.size)
        assertEquals("\"fixture\"",provider.single("etag"))
        assertThrows(DeliveryException::class.java) {response(wire.inputStream(),2048)}
    }
    companion object {
        private val directory=Files.createTempDirectory("syn443-identity-tls")
        private val file=directory.resolve("fixture.p12")
        private val password="synthetic-test-fixture".toCharArray()
        private lateinit var serverContext:SSLContext
        private lateinit var trusted:SSLSocketFactory
        @BeforeClass @JvmStatic fun prepare() {
            val process=ProcessBuilder(java.nio.file.Path.of(System.getProperty("java.home"),"bin","keytool").toString(),
                "-genkeypair","-alias","fixture","-keyalg","EC","-groupname","secp256r1","-storetype","PKCS12",
                "-keystore",file.toString(),"-storepass",String(password),"-dname","CN=localhost","-ext","SAN=dns:localhost","-validity","1","-noprompt")
                .redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.DISCARD).start()
            assertTrue(process.waitFor(15,TimeUnit.SECONDS));assertEquals(0,process.exitValue())
            val store=KeyStore.getInstance("PKCS12").apply {Files.newInputStream(file).use {load(it,password)}}
            val km=KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {init(store,password)}
            val tm=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {init(store)}
            serverContext=SSLContext.getInstance("TLS").apply {init(km.keyManagers,null,null)}
            trusted=SSLContext.getInstance("TLS").apply {init(null,tm.trustManagers,null)}.socketFactory
        }
        @AfterClass @JvmStatic fun clean() {Files.deleteIfExists(file);Files.deleteIfExists(directory)}
        private fun reply(raw:String,max:Int=65536)=response(raw.byteInputStream(Charsets.US_ASCII),max)
        private fun rejected(raw:String) {assertThrows(Exception::class.java) {reply(raw)}}
    }
    @Test fun strictHttpFramingBoundsAndContentArePreserved() {
        assertEquals("test",String(reply("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntest").body))
        assertEquals("test",String(reply("HTTP/1.0 200\r\n\r\ntest").body))
        assertEquals("test",String(reply("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nte\r\n2\r\nst\r\n0\r\n\r\n").body))
        assertEquals(0,reply("HTTP/1.1 204 No Content\r\n\r\n").body.size)
        assertEquals(302,reply("HTTP/1.1 302 Found\r\nLocation: https://other.example.invalid\r\nContent-Length: 0\r\n\r\n").status)
        val value=reply("HTTP/1.1 401 Unauthorized\r\nDPoP-Nonce: challenge\r\nContent-Length: 0\r\n\r\n")
        assertEquals("challenge",value.single("dpop-nonce"));assertNull(value.single("absent"))
        val trailers=reply("HTTP/1.1 401 Unauthorized\r\nDPoP-Nonce: initial\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nDPoP-Nonce: ignored\r\n\r\n")
        assertEquals("initial",trailers.single("dpop-nonce"))
    }
    @Test fun ambiguousMalformedAndOversizedFramesCannotBecomeSuccess() {
        for(raw in listOf("HTTP/1.1 200 OK\n\n","HTTP/1.1 200 OK\r\nDPoP-Nonce: invalid\rbare\r\n\r\n","HTTP/1.1 100 Continue\r\n\r\n","HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nok",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n","HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n","HTTP/1.1 200 OK\r\n bad: folded\r\n\r\n","HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nshort".dropLast(2),
            "HTTP/1.1 204 No Content\r\nContent-Length: 1\r\n\r\nx","HTTP/1.1 200 OK\r\nX-Large: "+"x".repeat(16384)+"\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nz\r\n","HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nxBAD\r\n0\r\n\r\n")) rejected(raw)
        assertThrows(DeliveryException::class.java) {reply("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n12345",4)}
        assertThrows(DeliveryException::class.java) {reply("HTTP/1.1 200 OK\r\n\r\n12345",4)}
        assertThrows(DeliveryException::class.java) {reply("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n12345\r\n0\r\n\r\n",4)}
        assertThrows(DeliveryException::class.java) {reply("HTTP/1.1 401 Unauthorized\r\nDPoP-Nonce: first\r\nDPoP-Nonce: second\r\n\r\n").single("dpop-nonce")}
    }
    private fun tlsRequest(host:String="localhost",factory:SSLSocketFactory=trusted,status:Int=200,body:ByteArray?=null,
        route:HttpRoute?=null,query:String?=null,wireResponse:ByteArray?=null,
        maxBytes:Int=DeviceSubscription.MAX_BODY):Reply {
        val server=serverContext.serverSocketFactory.createServerSocket(0,2,InetAddress.getByName("127.0.0.1")) as SSLServerSocket
        val worker=Executors.newSingleThreadExecutor {r->Thread(r).apply {isDaemon=true}}
        val serving=worker.submit {runCatching {server.accept().use {socket->socket.soTimeout=2000
            val input=socket.inputStream.buffered();var size=0;var first=true;var length=0
            fun line():String {val text=StringBuilder();while(true){val c=input.read();require(c>=0 && ++size<32768);if(c==10)return text.toString().trimEnd('\r');text.append(c.toChar())}}
            while(true) {val text=line();if(first){assertEquals((if(body==null)"GET" else "POST")+" /test"+(query?.let {"?$it"}?:"")+" HTTP/1.1",text);first=false};if(text.startsWith("Content-Length: "))length=text.substringAfter(": ").toInt();if(text.isEmpty())break}
            if(body!=null) {assertEquals(body.size,length);assertArrayEquals(body,input.readNBytes(length))}
            socket.outputStream.write(wireResponse?:"HTTP/1.1 $status Test\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".toByteArray())
        }}}
        return try {BoundedHttp().use {
            val url="https://$host:${server.localPort}/test"
            if(query==null)it.exchange(if(body==null)"GET" else "POST",url,body=body,factory=factory,route=route)
            else it.subscription(URI("$url?$query"),emptyMap(),BoundedHttp.Scope(),5_000,checkNotNull(route),factory,maxBytes)
        }}
        finally {server.close();serving.get(4,TimeUnit.SECONDS);worker.shutdownNow()}
    }
    @Test fun subscriptionTlsPreservesQueryAndBoundsDecodedGzip() {
        val route=object:HttpRoute {
            override fun resolve(host:String)=listOf(InetAddress.getByAddress(byteArrayOf(127,0,0,1)))
            override fun bind(socket:Socket)=Unit
            override fun check()=Unit
        }
        assertEquals("ok",String(tlsRequest(route=route,query="id=synthetic%20source").body))
        val clear=ByteArray(1024){'a'.code.toByte()}
        val bytes=ByteArrayOutputStream().apply {GZIPOutputStream(this).use {it.write(clear)}}.toByteArray()
        val raw="HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: ${bytes.size}\r\n\r\n".toByteArray()+bytes
        assertArrayEquals(clear,response(raw.inputStream(),clear.size,allowGzip=true).body)
        assertThrows(DeliveryException::class.java) {response(raw.inputStream(),clear.size-1,allowGzip=true)}
        assertThrows(DeliveryException::class.java) {response(raw.inputStream(),clear.size)}
    }
    @Test fun subscriptionTlsEnforcesPerRequestWireAndInflatedLimits() {
        val route=object:HttpRoute {
            override fun resolve(host:String)=listOf(InetAddress.getByAddress(byteArrayOf(127,0,0,1)))
            override fun bind(socket:Socket)=Unit
            override fun check()=Unit
        }
        val limit=65_536
        fun read(wire:ByteArray,maxBytes:Int=limit)=tlsRequest(
            route=route,query="id=synthetic",wireResponse=wire,maxBytes=maxBytes)
        fun gzip(size:Int):ByteArray {
            val compressed=ByteArrayOutputStream().apply {
                GZIPOutputStream(this).use {it.write(ByteArray(size))}
            }.toByteArray()
            check(compressed.size<limit)
            return "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: ${compressed.size}\r\n\r\n".toByteArray()+compressed
        }
        assertEquals(limit,read(gzip(limit)).body.size)
        val oversized=gzip(limit+1)
        // The wire frame fits. Only the decoded size exceeds the panel's limit.
        assertEquals(DeliveryFailure.PROTOCOL,assertThrows(DeliveryException::class.java) {read(oversized)}.reason)
        assertEquals(limit+1,read(oversized,8*1024*1024).body.size)
        // Missing bytes would be EOF if the length were checked only after reading.
        val headers="HTTP/1.1 200 OK\r\nContent-Length: ${limit+1}\r\n\r\n".toByteArray()
        assertEquals(DeliveryFailure.PROTOCOL,assertThrows(DeliveryException::class.java) {read(headers)}.reason)
    }
    @Test fun emptyProviderTlsReportsExpiryAndRejectsPayloadOnNoContent() {
        val route=object:HttpRoute {
            override fun resolve(host:String)=listOf(InetAddress.getByAddress(byteArrayOf(127,0,0,1)))
            override fun bind(socket:Socket)=Unit
            override fun check()=Unit
        }
        val lease=DeviceSubscription.Lease(Identity.random(),Identity.random(),1,listOf("wifi"),
            SubscriptionCredential("https://source.example.invalid/list"))
        val quota="upload=1;download=2;total=10;expire=1"
        val headers="ETag: \"unused\"\r\nSubscription-Userinfo: $quota\r\nConnection: close\r\n\r\n"
        for(status in listOf(200,204)) {
            val length=if(status==200)"Content-Length: 0\r\n" else ""
            val wire="HTTP/1.1 $status Test\r\n"+length+headers
            val reply=tlsRequest(route=route,query="id=synthetic",wireResponse=wire.toByteArray())
            val frame=lease.conditionalFrame(reply)
            assertEquals("""{"empty":true,"quota":"$quota","status":$status}""",frame.copyOfRange(96,frame.size).decodeToString())
        }
        for(length in listOf("","Content-Length: 0\r\n","Content-Length: 1\r\n")) {
            val wire="HTTP/1.1 204 Test\r\n"+length+headers+"x"
            assertEquals(DeliveryFailure.PROTOCOL,assertThrows(DeliveryException::class.java) {
                tlsRequest(route=route,query="id=synthetic",wireResponse=wire.toByteArray())
            }.reason)
        }
    }
    @Test fun subscriptionHtmlUsesOnlyCompleteDecodedRepresentations() {
        val lease=DeviceSubscription.Lease(Identity.random(),Identity.random(),1,listOf("wifi"),
            SubscriptionCredential("https://source.example.invalid/list"))
        val payload="socks5://proxy.example.invalid:1080#synthetic".toByteArray()
        val quota="upload=1; download=2; total=3; expire=1"
        val headers="HTTP/1.1 200 OK\r\ncoNTent-TYpe:\tTeXt/HtML \t; charset=\"UTF-8\"\r\n"+
            "Subscription-UserInfo: $quota\r\nETag: \"discard\"\r\nLast-Modified: Wed, 21 Oct 2015 07:28:00 GMT\r\n"
        fun read(bytes:ByteArray,limit:Int=payload.size)=response(bytes.inputStream(),limit,allowGzip=true)
        fun fixed(bytes:ByteArray)=("${headers}Content-Length: ${bytes.size}\r\n\r\n").toByteArray()+bytes
        val compressed=ByteArrayOutputStream().apply {GZIPOutputStream(this).use {it.write(payload)}}.toByteArray()
        val gzip=("${headers}Content-Encoding: gzip\r\nContent-Length: ${compressed.size}\r\n\r\n").toByteArray()+compressed
        val chunked=("${headers}Transfer-Encoding: chunked\r\n\r\n${payload.size.toString(16)}\r\n").toByteArray()+
            payload+"\r\n0\r\nContent-Type: text/plain\r\n\r\n".toByteArray()
        for(candidate in listOf(read(fixed(payload)),read(gzip,compressed.size+payload.size),read(chunked))) {
            assertTrue(candidate.body.contentEquals(payload))
            val frame=lease.conditionalFrame(candidate)
            val metadata="""{"html":true,"quota":"$quota","status":200}""".toByteArray()
            assertEquals(96+metadata.size,frame.size)
            assertTrue(metadata.contentEquals(frame.copyOfRange(96,frame.size)))
            assertTrue(candidate.body.all {it==0.toByte()})
        }
        val truncated=fixed(payload).let {it.copyOf(it.size-1)}
        assertThrows(java.io.EOFException::class.java) {read(truncated)}
        assertThrows(DeliveryException::class.java) {read(fixed(payload),payload.size-1)}
        val duplicate=("${headers}CONTENT-TYPE: text/plain\r\nContent-Length: 1\r\n\r\nx").toByteArray()
        val ambiguous=read(duplicate)
        assertEquals(2,ambiguous.headers.getValue("content-type").size)
        assertThrows(IllegalArgumentException::class.java) {lease.conditionalFrame(ambiguous)}
        assertEquals(0,ambiguous.body.single().toInt())
    }

    @Test fun subscriptionHtmlLeavesProfilesEmptyAndNotModifiedFramesIntact() {
        val lease=DeviceSubscription.Lease(Identity.random(),Identity.random(),1,listOf("wifi"),
            SubscriptionCredential("https://source.example.invalid/list"),DeviceSubscription.Validators("\"prior\""))
        fun wire(status:Int,type:String?,body:String):Reply {
            val mime=type?.let {"Content-Type: $it\r\n"}.orEmpty()
            val bytes="HTTP/1.1 $status OK\r\n${mime}ETag: \"safe\"\r\nContent-Length: ${body.length}\r\n\r\n$body"
            return response(bytes.byteInputStream(),1024,allowGzip=true)
        }
        val profile="socks5://proxy.example.invalid:1080#synthetic"
        for(mime in listOf(null,"text/plain; charset=UTF-8;","application/octet-stream",
            "application/vnd.synthetic+json; name=\"one,two;three\"","text/html-extra")) {
            val framed=lease.conditionalFrame(wire(200,mime,profile))
            val expected="""{"etag":"\"safe\"","status":200}"""+profile
            assertTrue(expected.toByteArray().contentEquals(framed.copyOfRange(96,framed.size)))
        }
        for(mime in listOf("text/html","TEXT/HTML; charset=utf-8;")) {
            val reply=wire(200,mime,"<html>synthetic</html>")
            val frame=lease.conditionalFrame(reply)
            val expected="""{"html":true,"status":200}""".toByteArray()
            assertTrue(expected.contentEquals(frame.copyOfRange(96,frame.size)))
            assertTrue(reply.body.all {it==0.toByte()})
        }
        for(status in listOf(200,204,304)) {
            val framed=lease.conditionalFrame(wire(status,"text/html",""))
            val expected=if(status==304)"""{"etag":"\"safe\"","status":304}""" else """{"empty":true,"status":$status}"""
            assertTrue(expected.toByteArray().contentEquals(framed.copyOfRange(96,framed.size)))
        }
    }

    @Test fun actualTlsUsesTrustAndHostnameVerificationAndDoesNotFollowRedirects() {
        assertEquals("ok",String(tlsRequest().body))
        assertEquals("ok",String(tlsRequest(body="Привет".toByteArray(Charsets.UTF_8)).body))
        assertEquals(302,tlsRequest(status=302).status)
        assertEquals(DeliveryFailure.TLS,assertThrows(DeliveryException::class.java){tlsRequest(factory=SSLSocketFactory.getDefault() as SSLSocketFactory)}.reason)
        assertEquals(DeliveryFailure.TLS,assertThrows(DeliveryException::class.java){tlsRequest(host="127.0.0.1")}.reason)
    }
    @Test fun capturedRouteRetriesTcpAddressesWithFreshBoundSocketsAndRejectsLateReplies() {
        val sockets=arrayListOf<Socket>();var loseAfterBind=false;var checks=0
        val route=object:HttpRoute {
            override fun resolve(host:String)=listOf(InetAddress.getByName("127.0.0.2"),InetAddress.getByName("127.0.0.1"))
            override fun bind(socket:Socket) {assertFalse(socket.isConnected);sockets.add(socket)}
            override fun check() {checks++;if(loseAfterBind && sockets.size==2)throw DeliveryException(DeliveryFailure.TRANSPORT)}
        }
        assertEquals("ok",String(tlsRequest(route=route).body));assertEquals(2,sockets.size)
        assertTrue(sockets.all {it.isClosed});assertNotSame(sockets[0],sockets[1]);assertTrue(checks>=8)
        sockets.clear();loseAfterBind=true
        assertEquals(DeliveryFailure.TRANSPORT,assertThrows(DeliveryException::class.java){tlsRequest(route=route)}.reason)
        assertTrue(sockets.all {it.isClosed})
        // A route can disappear after the final byte. The authenticated reply still must not escape.
        var resolved=false;var binds=0;var checked=0
        val vanished=object:HttpRoute {
            override fun resolve(host:String)=listOf(InetAddress.getByName("127.0.0.1")).also {resolved=true}
            override fun bind(socket:Socket) {binds++}
            override fun check() {if(resolved && ++checked>=6)throw DeliveryException(DeliveryFailure.TRANSPORT)}
        }
        assertEquals(DeliveryFailure.TRANSPORT,assertThrows(DeliveryException::class.java){tlsRequest(route=vanished)}.reason)
        assertEquals(1,binds)
    }

    private class CapturedAddresses(private vararg val answers: InetAddress) : HttpRoute {
        val sockets = mutableListOf<Socket>()
        override fun resolve(host: String) = answers.toList()
        override fun bind(socket: Socket) {
            assertTrue(sockets.all { it.isClosed })
            sockets.add(socket)
        }
        override fun check() = Unit
    }

    @Test fun stalledHandshakeFallsBackBeforeWritingOneAuthenticatedPost() {
        val stalled = dnsV4(2)
        val healthy = dnsV4(1)
        val route = CapturedAddresses(stalled, healthy)
        val worker = Executors.newSingleThreadExecutor()
        try {
            ServerSocket(0, 1, stalled).use { first ->
                first.soTimeout = 5000
                serverContext.serverSocketFactory.createServerSocket(first.localPort, 1, healthy).use { second ->
                    second.soTimeout = 5000
                    val reply = worker.submit<ByteArray> {
                        first.accept().use { blackhole ->
                            blackhole.soTimeout = 5000
                            // ClientHello arrived, but this peer never completes TLS.
                            assertEquals(22, blackhole.getInputStream().read())
                            second.accept().use { socket ->
                                socket.soTimeout = 3000
                                val input = socket.getInputStream().buffered()
                                val headers = StringBuilder()
                                while (!headers.endsWith("\r\n\r\n")) {
                                    val byte = input.read()
                                    check(byte >= 0 && headers.length < 8192)
                                    headers.append(byte.toChar())
                                }
                                assertTrue(headers.startsWith("POST /test HTTP/1.1\r\n"))
                                assertTrue(headers.contains("Host: localhost:${first.localPort}\r\n"))
                                val received = input.readNBytes(3)
                                socket.getOutputStream().write("HTTP/1.1 204 OK\r\n\r\n".toByteArray())
                                received
                            }
                        }
                    }
                    val body = byteArrayOf(1, 2, 3)
                    BoundedHttp().use { client ->
                        val response = client.exchange("POST", "https://localhost:${first.localPort}/test",
                            body = body, route = route, factory = trusted, timeoutMs = 4000)
                        assertEquals(204, response.status)
                    }
                    assertArrayEquals(body, reply.get(5, TimeUnit.SECONDS))
                    assertEquals(2, route.sockets.size)
                    assertTrue(route.sockets.all { it.isClosed })
                }
            }
        } finally {
            worker.shutdownNow()
        }
    }

    @Test fun invalidTlsIdentityNeverTriesAnotherAddress() {
        val route = CapturedAddresses(dnsV4(1), dnsV4(2))
        val failure = assertThrows(DeliveryException::class.java) {
            tlsRequest(host = "127.0.0.1", route = route)
        }
        assertEquals(DeliveryFailure.TLS, failure.reason)
        assertTrue(route.sockets.single().isClosed)
    }

    @Test fun timeoutAfterHttpDispatchNeverReplaysOnAnotherAddress() {
        val route = CapturedAddresses(dnsV4(1), dnsV4(2))
        val worker = Executors.newSingleThreadExecutor()
        val release = CountDownLatch(1)
        try {
            serverContext.serverSocketFactory.createServerSocket(0, 1, dnsV4(1)).use { server ->
                server.soTimeout = 4000
                val received = worker.submit<Int> {
                    server.accept().use { socket ->
                        socket.soTimeout = 4000
                        val first = socket.getInputStream().read()
                        check(release.await(5, TimeUnit.SECONDS))
                        first
                    }
                }
                BoundedHttp().use { client ->
                    val failure = assertThrows(DeliveryException::class.java) {
                        client.exchange("POST", "https://localhost:${server.localPort}/test",
                            body = byteArrayOf(42), route = route, factory = trusted, timeoutMs = 2000)
                    }
                    assertEquals(DeliveryFailure.DEADLINE, failure.reason)
                }
                release.countDown()
                assertEquals('P'.code, received.get(5, TimeUnit.SECONDS).toInt())
                assertTrue(route.sockets.single().isClosed)
            }
        } finally {
            release.countDown()
            worker.shutdownNow()
        }
    }

    @Test fun diagnosticUploadChecksConsentAgainBeforeItWritesAnyCounterBytes() {
        val loopback=InetAddress.getByAddress(byteArrayOf(127,0,0,1))
        val checks=AtomicInteger()
        val route=object:HttpRoute {
            override fun resolve(host:String)=listOf(loopback)
            override fun bind(socket:Socket)=Unit
            // On a single address, the seventh check is after authenticated
            // headers and before the body. Fail the exact boundary.
            override fun check() {
                if(checks.incrementAndGet()==7)throw DeliveryException(DeliveryFailure.CANCELLED)
            }
        }
        val server=serverContext.serverSocketFactory.createServerSocket(0,1,loopback) as SSLServerSocket
        val worker=Executors.newSingleThreadExecutor()
        try {
            val received=worker.submit<Int> {
                server.accept().use { socket ->
                    socket.soTimeout=3_000
                    val input=socket.inputStream.buffered()
                    val headers=StringBuilder()
                    while(!headers.endsWith("\r\n\r\n")) {
                        val next=input.read()
                        check(next>=0 && headers.length<8192)
                        headers.append(next.toChar())
                    }
                    assertTrue(headers.startsWith("POST ${DiagnosticCounterDelivery.PATH} HTTP/1.1\r\n"))
                    try { input.read() }
                    catch(_:java.io.EOFException) { -1 }
                    catch(_:SSLException) { -1 } // The owned raw socket closes without close-notify.
                }
            }
            BoundedHttp().use { http ->
                val url="https://localhost:${server.localPort}${DiagnosticCounterDelivery.PATH}"
                val error=assertThrows(DeliveryException::class.java) {
                    http.exchange("POST",url,body=byteArrayOf(42),factory=trusted,route=route,timeoutMs=4_000)
                }
                assertEquals(DeliveryFailure.CANCELLED,error.reason)
            }
            assertEquals(7,checks.get())
            assertEquals(-1,received.get(4,TimeUnit.SECONDS).toInt())
        } finally {
            server.close()
            worker.shutdownNow()
        }
    }
    @Test fun enrollmentRefreshDispatchDeadlineStopsBeforeAuthorizationHeadersReachTlsPeer() {
        assertRefreshDispatchFailureBeforeWire(DeliveryException(DeliveryFailure.DEADLINE))
        assertRefreshDispatchFailureBeforeWire(AuthException(AuthFailure.SESSION_EXPIRED))
    }

    @Test fun refreshWriteCannotStartDuringDnsTcpOrFailedTls() {
        val commits = AtomicInteger()
        fun scope() = BoundedHttp.Scope(null) { commits.incrementAndGet() }
        val path = "/v1/device/session/refresh"
        val url = "https://localhost" + path
        BoundedHttp().use { http ->
            val dns = assertThrows(DeliveryException::class.java) {
                http.exchange("POST", url, body = byteArrayOf(1), scope = scope(), route = CapturedAddresses())
            }
            assertEquals(DeliveryFailure.DNS, dns.reason)
            val tcp = assertThrows(DeliveryException::class.java) {
                http.exchange("POST", url, body = byteArrayOf(1), scope = scope(),
                    connect = { _, _, _ -> throw java.net.ConnectException() })
            }
            assertEquals(DeliveryFailure.TRANSPORT, tcp.reason)
            val worker = Executors.newSingleThreadExecutor()
            try {
                serverContext.serverSocketFactory.createServerSocket(0, 1, dnsV4(1)).use { server ->
                    server.soTimeout = 4_000
                    val peer = worker.submit {
                        server.accept().use { socket ->
                            socket.soTimeout = 3_000
                            // Only localhost is in the certificate. Expect the client to abort.
                            try { (socket as SSLSocket).startHandshake() } catch (_: java.io.IOException) { }
                        }
                    }
                    val tls = assertThrows(DeliveryException::class.java) {
                        http.exchange("POST", "https://127.0.0.1:${server.localPort}$path", body = byteArrayOf(1),
                            scope = scope(), factory = trusted, route = CapturedAddresses(dnsV4(1)), timeoutMs = 4_000)
                    }
                    assertEquals(DeliveryFailure.TLS, tls.reason)
                    peer.get(4, TimeUnit.SECONDS)
                }
            } finally { worker.shutdownNow() }
        }
        assertEquals(0, commits.get())
    }

    @Test fun refreshWriteCommitsBetweenTlsAndHeadersAndFencesTheBody() {
        for (mode in listOf("commit-failed", "revoked", "no-body", "allow")) {
            val path = "/v1/device/session/refresh"
            val anchors = AtomicInteger()
            val checks = AtomicInteger()
            val rejection = AuthException(AuthFailure.CANCELLED)
            val handshake = CountDownLatch(1)
            val worker = Executors.newSingleThreadExecutor()
            try {
                serverContext.serverSocketFactory.createServerSocket(0, 1, dnsV4(1)).use { server ->
                    server.soTimeout = 4_000
                    val received = worker.submit<Int> {
                        server.accept().use { socket ->
                            socket.soTimeout = 3_000
                            (socket as SSLSocket).startHandshake()
                            handshake.countDown()
                            val input = socket.inputStream.buffered()
                            fun next(): Int = try { input.read() }
                                catch (_: java.io.EOFException) { -1 }
                                catch (_: SSLException) { -1 }
                            if (mode == "no-body" || mode == "allow") {
                                val header = StringBuilder()
                                while (!header.endsWith("\r\n\r\n")) {
                                    val byte = next()
                                    check(byte >= 0 && header.length < 8_192)
                                    header.append(byte.toChar())
                                }
                                assertTrue(header.startsWith("POST $path HTTP/1.1\r\n"))
                                assertTrue(header.contains("\r\nAuthorization: DPoP fixture\r\n"))
                                assertEquals(1, anchors.get())
                            }
                            val byte = next()
                            if (mode == "allow") {
                                socket.outputStream.write("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".toByteArray())
                            }
                            byte
                        }
                    }
                    val scope = BoundedHttp.Scope(dispatchCheck = {
                        val check = checks.incrementAndGet()
                        if (mode == "revoked" && check == 2 || mode == "no-body" && check == 3) throw rejection
                    }, onFirstWrite = {
                        check(handshake.await(2, TimeUnit.SECONDS))
                        assertEquals(1, checks.get())
                        assertEquals(1, anchors.incrementAndGet())
                        if (mode == "commit-failed") throw rejection
                    })
                    BoundedHttp().use { http ->
                        fun send() = http.exchange("POST", "https://localhost:${server.localPort}$path",
                            headers = mapOf("Authorization" to "DPoP fixture"), body = byteArrayOf(42),
                            scope = scope, factory = trusted, route = CapturedAddresses(dnsV4(1)), timeoutMs = 4_000)
                        if (mode == "allow") assertEquals(204, send().status)
                        else assertSame(rejection, assertThrows(AuthException::class.java) { send() })
                    }
                    assertEquals(if (mode == "allow") 42 else -1, received.get(4, TimeUnit.SECONDS).toInt())
                    assertEquals(1, anchors.get())
                    assertEquals(when (mode) { "commit-failed" -> 1; "revoked" -> 2; else -> 3 }, checks.get())
                }
            } finally { worker.shutdownNow() }
        }
    }

    @Test fun dispatchScopeRechecksCancellationAfterTheAdmissionCallback() {
        lateinit var scope:BoundedHttp.Scope
        var checks=0
        scope=BoundedHttp.Scope {
            checks++
            scope.cancel()
        }
        val failure=assertThrows(DeliveryException::class.java) {scope.checkDispatch()}
        assertEquals(DeliveryFailure.CANCELLED,failure.reason)
        assertEquals(1,checks)
    }

    @Test fun supportStatusFenceStopsBothPathsAtBothActualTlsWriteBoundaries() {
        for (path in listOf("/v1/device/support-status/offer", "/v1/device/support-status/result")) {
            for (rejectedWrite in 1..2) assertForegroundSupportWriteRejected(path, rejectedWrite)
        }
    }

    @Test fun supportReconnectFenceStopsBothPathsAtBothActualTlsWriteBoundaries() {
        for (path in listOf(SupportReconnectDelivery.OFFER_PATH, SupportReconnectDelivery.RESULT_PATH)) {
            for (rejectedWrite in 1..2) assertForegroundSupportWriteRejected(path, rejectedWrite)
        }
    }

    private fun assertForegroundSupportWriteRejected(path: String, rejectedWrite: Int) {
        val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        val server = serverContext.serverSocketFactory.createServerSocket(0, 1, loopback) as SSLServerSocket
        val worker = Executors.newSingleThreadExecutor { task -> Thread(task).apply { isDaemon = true } }
        val enteredTransport = AtomicBoolean()
        val writeChecks = AtomicInteger()
        val origin = "https://localhost:${server.localPort}"
        val reconnect = if (SupportReconnectDelivery.path(path)) SupportReconnectTransportTest.Fixture(origin) else null
        val status = if (reconnect == null) SupportStatusTransportFixture(origin) else null
        val offerPath = path.endsWith("/offer")
        val submission = if (reconnect != null && !offerPath) {
            SupportReconnectSubmission.prepare(reconnect.offer(), SupportReconnectDisposition.ACKNOWLEDGED)
        } else null
        val expectedBody = when {
            offerPath -> "{}".toByteArray(Charsets.US_ASCII)
            submission != null -> submission.body()
            else -> requireNotNull(status).result.body()
        }
        val route = object : HttpRoute {
            override fun resolve(host: String) = listOf(loopback)
            override fun bind(socket: Socket) = Unit
            override fun check() = Unit
        }
        try {
            val received = worker.submit<Int> {
                server.accept().use { socket ->
                    socket.soTimeout = 3_000
                    (socket as SSLSocket).startHandshake()
                    val input = socket.inputStream.buffered()
                    fun next(): Int = try { input.read() }
                    catch (_: java.io.EOFException) { -1 }
                    catch (_: SSLException) { -1 }
                    if (rejectedWrite == 2) {
                        val headers = StringBuilder()
                        while (!headers.endsWith("\r\n\r\n")) {
                            val value = next()
                            check(value >= 0 && headers.length < 8192)
                            headers.append(value.toChar())
                        }
                        assertTrue(headers.startsWith("POST $path HTTP/1.1\r\n"))
                        assertTrue(headers.contains("\r\nAuthorization: DPoP "))
                        assertTrue(headers.contains("\r\nDPoP: "))
                        assertTrue(headers.contains("\r\nContent-Length: ${expectedBody.size}\r\n"))
                    }
                    next()
                }
            }
            BoundedHttp().use { http ->
                val exchange = IdentityExchange { method, url, headers, body, scope, max ->
                    assertEquals("POST", method)
                    assertEquals(origin + path, url)
                    assertArrayEquals(expectedBody, body)
                    enteredTransport.set(true)
                    http.exchange(method, url, headers, body, scope, maxBody = max, factory = trusted,
                        route = route, timeoutMs = 4_000)
                }
                val client = reconnect?.client(exchange) ?: requireNotNull(status).protocol(exchange)
                val dispatchFence: (Int, Long) -> Unit = { boot, elapsed ->
                    assertEquals(reconnect?.boot ?: requireNotNull(status).boot, boot)
                    assertEquals(reconnect?.elapsed ?: requireNotNull(status).elapsed, elapsed)
                    if (enteredTransport.get() && writeChecks.incrementAndGet() == rejectedWrite)
                        throw AuthException(AuthFailure.CANCELLED)
                }
                val failure = assertThrows(AuthException::class.java) {
                    if (reconnect != null) {
                        if (offerPath) client.supportReconnectOffer(reconnect.current, IdentityScope(), dispatchFence)
                        else client.supportReconnectResult(requireNotNull(submission), reconnect.current, IdentityScope(), dispatchFence)
                    } else {
                        val fixture = requireNotNull(status)
                        if (offerPath) client.supportStatusOffer(fixture.current, IdentityScope(), dispatchFence)
                        else client.supportStatusResult(fixture.result, fixture.current, IdentityScope(), dispatchFence)
                    }
                }
                assertEquals(AuthFailure.CANCELLED, failure.reason)
            }
            assertTrue(enteredTransport.get())
            assertEquals(rejectedWrite, writeChecks.get())
            assertEquals(-1, received.get(4, TimeUnit.SECONDS).toInt())
        } finally {
            expectedBody.fill(0)
            server.close()
            worker.shutdownNow()
        }
    }

    private fun assertRefreshDispatchFailureBeforeWire(dispatchFailure: Exception) {
        val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        val server = serverContext.serverSocketFactory.createServerSocket(0, 1, loopback) as SSLServerSocket
        val worker = Executors.newSingleThreadExecutor()
        val checks = AtomicInteger()
        try {
            val received = worker.submit<Int> {
                server.accept().use { socket ->
                    socket.soTimeout = 3_000
                    (socket as javax.net.ssl.SSLSocket).startHandshake()
                    try { socket.inputStream.read() }
                    catch (_: java.io.EOFException) { -1 }
                    catch (_: SSLException) { -1 }
                }
            }
            BoundedHttp().use { http ->
                val scope = BoundedHttp.Scope {
                    checks.incrementAndGet()
                    throw dispatchFailure
                }
                val failure = assertThrows(Exception::class.java) {
                    http.exchange("POST", "https://localhost:${server.localPort}/v1/device/session/refresh",
                        headers = mapOf("Authorization" to "DPoP fixture"), body = byteArrayOf(42),
                        factory = trusted, scope = scope, timeoutMs = 4_000)
                }
                assertSame(dispatchFailure, failure)
            }
            assertEquals(1, checks.get())
            assertEquals(-1, received.get(4, TimeUnit.SECONDS).toInt())
        } finally {
            server.close()
            worker.shutdownNow()
        }
    }

    @Test fun capturedRouteHasNoDefaultDnsFallbackAndBoundedAttempts() {
        BoundedHttp().use {http->
            var resolved=0;val sockets=arrayListOf<Socket>()
            val route=object:HttpRoute {
                override fun resolve(host:String):List<InetAddress> {resolved++;return emptyList()}
                override fun bind(socket:Socket) {error("empty DNS cannot bind")}
                override fun check() {}
            }
            assertEquals(DeliveryFailure.DNS,assertThrows(DeliveryException::class.java) {
                http.exchange("GET","https://localhost/",route=route,connect={_,_,_->error("default route must not run")})
            }.reason);assertEquals(1,resolved)
            val refused=object:HttpRoute {
                override fun resolve(host:String)=(2..10).map {InetAddress.getByName("127.0.0.$it")}
                override fun bind(socket:Socket) {sockets.add(socket);throw java.io.IOException("synthetic bind refusal")}
                override fun check() {}
            }
            assertEquals(DeliveryFailure.TRANSPORT,assertThrows(DeliveryException::class.java) {
                http.exchange("GET","https://localhost/",route=refused)
            }.reason)
            assertEquals(4,sockets.size);assertTrue(sockets.all {it.isClosed})
            val scope=BoundedHttp.Scope()
            val cancelled=object:HttpRoute {
                override fun resolve(host:String)=listOf(InetAddress.getByName("127.0.0.1"))
                override fun bind(socket:Socket) {sockets.add(socket);scope.cancel()}
                override fun check() {}
            }
            assertEquals(DeliveryFailure.CANCELLED,assertThrows(DeliveryException::class.java) {
                http.exchange("GET","https://localhost/",scope=scope,route=cancelled)
            }.reason)
            assertTrue(sockets.all {it.isClosed})
        }
    }
    @Test fun absoluteDeadlineAndExplicitCancelCloseAStalledTlsSocket() {
        for(cancel in listOf(false,true)) {
            val server=ServerSocket(0,2,InetAddress.getByName("127.0.0.1"));val accepted=CountDownLatch(1);val stop=CountDownLatch(1)
            val serving=Executors.newSingleThreadExecutor {r->Thread(r).apply {isDaemon=true}}
            val task=serving.submit {server.accept().use {accepted.countDown();stop.await(3,TimeUnit.SECONDS)}}
            val caller=Executors.newSingleThreadExecutor();val scope=BoundedHttp.Scope()
            try {BoundedHttp().use {client->
                val result=caller.submit<DeliveryFailure> {try {client.exchange("GET","https://localhost:${server.localPort}/",scope=scope,timeoutMs=if(cancel)2000 else 200);error("stall passed")}catch(e:DeliveryException){e.reason}}
                assertTrue(accepted.await(2,TimeUnit.SECONDS));val start=System.nanoTime();if(cancel)scope.cancel()
                assertEquals(if(cancel)DeliveryFailure.CANCELLED else DeliveryFailure.DEADLINE,result.get(800,TimeUnit.MILLISECONDS))
                assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime()-start)<750)
            }} finally {scope.cancel();stop.countDown();server.close();task.get(4,TimeUnit.SECONDS);serving.shutdownNow();caller.shutdownNow()}
        }
    }
    @Test fun nonInterruptibleResolutionCannotGrowWorkersOrRetainWaitingRetries() {
        val active=AtomicInteger();val peak=AtomicInteger();val entered=CountDownLatch(2);val release=CountDownLatch(1)
        val callers=Executors.newFixedThreadPool(2)
        BoundedHttp().use {client->
            val connector:(Socket,java.net.URI,Int)->Unit={_,_,_->val n=active.incrementAndGet();peak.accumulateAndGet(n,::maxOf);entered.countDown();while(release.count>0)try{release.await()}catch(_:InterruptedException){};active.decrementAndGet();throw java.net.UnknownHostException("synthetic")}
            try {
                val a=callers.submit<DeliveryFailure>{try{client.exchange("GET","https://dns.example.invalid/",timeoutMs=150,connect=connector);error("DNS passed")}catch(e:DeliveryException){e.reason}}
                val b=callers.submit<DeliveryFailure>{try{client.exchange("GET","https://dns.example.invalid/",timeoutMs=150,connect=connector);error("DNS passed")}catch(e:DeliveryException){e.reason}}
                assertTrue(entered.await(2,TimeUnit.SECONDS));assertEquals(DeliveryFailure.DEADLINE,a.get(1,TimeUnit.SECONDS));assertEquals(DeliveryFailure.DEADLINE,b.get(1,TimeUnit.SECONDS))
                val queuedScope=BoundedHttp.Scope()
                val queued=callers.submit<DeliveryFailure>{try{client.exchange("GET","https://dns.example.invalid/",scope=queuedScope,timeoutMs=1000,connect=connector);error("queued DNS passed")}catch(e:DeliveryException){e.reason}}
                val until=System.nanoTime()+TimeUnit.MILLISECONDS.toNanos(300)
                while(client.waitingRequests==0 && System.nanoTime()<until)Thread.yield()
                assertEquals(1,client.waitingRequests)
                assertEquals(DeliveryFailure.CAPACITY,assertThrows(DeliveryException::class.java){client.exchange("GET","https://dns.example.invalid/",timeoutMs=30,connect=connector)}.reason)
                queuedScope.cancel();assertEquals(DeliveryFailure.CANCELLED,queued.get(1,TimeUnit.SECONDS))
                repeat(3) {assertEquals(DeliveryFailure.DEADLINE,assertThrows(DeliveryException::class.java){client.exchange("GET","https://dns.example.invalid/",timeoutMs=30,connect=connector)}.reason)}
                assertEquals(2,peak.get())
            } finally {release.countDown();callers.shutdownNow()}
        }
    }
    @Test fun callerInputsAndResponseAuthorityHeadersAreBounded() {
        BoundedHttp().use {client->
            for(header in listOf(mapOf("Host" to "other"),mapOf("DPoP" to "a\r\nb"),mapOf("DPoP" to "a","dpop" to "b")))
                assertThrows(IllegalArgumentException::class.java){client.exchange("GET","https://api.example.invalid/",headers=header)}
            assertThrows(IllegalArgumentException::class.java){client.exchange("GET","https://api.example.invalid/",body=byteArrayOf())}
            assertThrows(IllegalArgumentException::class.java){client.exchange("POST","https://api.example.invalid/",body=ByteArray(8193))}
            val scope=BoundedHttp.Scope();scope.cancel()
            assertEquals(DeliveryFailure.CANCELLED,assertThrows(DeliveryException::class.java){client.exchange("GET","https://api.example.invalid/",scope=scope)}.reason)
        }
    }
    @Test fun workerFailuresAreFixedCategoriesAndCallerInterruptionIsPreserved() {
        BoundedHttp().use {client->
            for((cause,expected) in listOf(java.net.UnknownHostException("sensitive fixture detail") to DeliveryFailure.DNS,
                java.net.SocketTimeoutException("sensitive fixture detail") to DeliveryFailure.DEADLINE,
                java.io.EOFException("sensitive fixture detail") to DeliveryFailure.EOF,
                java.io.IOException("sensitive fixture detail") to DeliveryFailure.TRANSPORT,
                DeliveryException(DeliveryFailure.PROTOCOL) to DeliveryFailure.PROTOCOL)) {
                val error=assertThrows(DeliveryException::class.java) {client.exchange("GET","https://api.example.invalid/",connect={_,_,_->throw cause})}
                assertEquals(expected,error.reason);assertEquals(expected.name,error.message);assertNull(error.cause)
            }
            try {
                Thread.currentThread().interrupt()
                val error=assertThrows(DeliveryException::class.java){client.exchange("GET","https://api.example.invalid/",connect={_,_,_->throw java.io.IOException("synthetic")})}
                assertEquals(DeliveryFailure.CANCELLED,error.reason);assertTrue(Thread.currentThread().isInterrupted)
            } finally {Thread.interrupted()}
        }
    }
    @Test fun issuerDiscoveryUsesFreshSocketScopesThroughRealTlsRequests() {
        val ec=java.security.KeyPairGenerator.getInstance("EC").apply {initialize(java.security.spec.ECGenParameterSpec("secp256r1"))}.generateKeyPair()
        val rsa=java.security.KeyPairGenerator.getInstance("RSA").apply {initialize(2048)}.generateKeyPair().public as java.security.interfaces.RSAPublicKey
        val key=object:ProofKey {
            override val publicKey=ec.public as java.security.interfaces.ECPublicKey
            override fun sign(input:ByteArray)=error("Discovery must not request a device signature")
        }
        val server=serverContext.serverSocketFactory.createServerSocket(0,2,InetAddress.getByName("127.0.0.1")) as SSLServerSocket
        val issuer="https://localhost:${server.localPort}/realms/test"
        val bootstrap=Bootstrap("tls-fixture",issuer,"syn443-android","https://api.example.invalid",
            mapOf("test-root" to java.util.Base64.getEncoder().encodeToString(ec.public.encoded)))
        val discovery=Canonical.encode(buildJsonObject {
            put("issuer",issuer);put("authorization_endpoint",issuer+"/protocol/openid-connect/auth")
            put("token_endpoint",issuer+"/protocol/openid-connect/token");put("jwks_uri",issuer+"/protocol/openid-connect/certs")
            put("id_token_signing_alg_values_supported",JsonArray(listOf(JsonPrimitive("RS256"))))
            put("dpop_signing_alg_values_supported",JsonArray(listOf(JsonPrimitive("ES256"))))
            put("code_challenge_methods_supported",JsonArray(listOf(JsonPrimitive("S256"))))
        })
        val keys=Canonical.encode(buildJsonObject {putJsonArray("keys") {add(buildJsonObject {
            put("kid","fixture");put("kty","RSA");put("alg","RS256");put("use","sig");put("e","AQAB")
            put("n",Identity.encode(rsa.modulus.toByteArray().let {if(it.first()==0.toByte())it.drop(1).toByteArray() else it}))
        })}})
        val worker=Executors.newSingleThreadExecutor()
        val serving=worker.submit {
            for((path,body) in listOf("/realms/test/.well-known/openid-configuration" to discovery,"/realms/test/protocol/openid-connect/certs" to keys)) {
                server.accept().use {socket->
                    socket.soTimeout=2000;val reader=socket.inputStream.bufferedReader(Charsets.US_ASCII)
                    assertEquals("GET $path HTTP/1.1",reader.readLine());var lines=0
                    while(!reader.readLine().isNullOrEmpty())check(++lines<=20)
                    val date=java.time.format.DateTimeFormatter.ofPattern("EEE, dd MMM uuuu HH:mm:ss 'GMT'",java.util.Locale.US)
                        .withZone(java.time.ZoneOffset.UTC).format(java.time.Instant.now())
                    val data=body.toByteArray(Charsets.UTF_8)
                    socket.outputStream.write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nDate: $date\r\nContent-Length: ${data.size}\r\n\r\n".toByteArray(Charsets.US_ASCII))
                    socket.outputStream.write(data);socket.outputStream.flush()
                }
            }
        }
        try {BoundedHttp().use {transport->
            val client=AuthProtocol(bootstrap,key,IdentityExchange {m,u,h,body,scope,max->transport.exchange(m,u,h,body,scope,factory=trusted,maxBody=max)},
                {2},{System.nanoTime()/1_000_000})
            val scope=IdentityScope();assertEquals(setOf("fixture"),client.discover(scope).keys.keys)
            scope.cancel();assertEquals(AuthFailure.CANCELLED,assertThrows(AuthException::class.java){client.discover(scope)}.reason)
            serving.get(5,TimeUnit.SECONDS)
        }} finally {server.close();worker.shutdownNow()}
    }
}
