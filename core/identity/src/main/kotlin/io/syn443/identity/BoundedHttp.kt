package io.syn443.identity

import java.io.ByteArrayOutputStream
import java.io.ByteArrayInputStream
import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.Inet6Address
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.util.concurrent.*
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import java.util.zip.GZIPInputStream
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

enum class DeliveryFailure { CAPACITY, CANCELLED, DEADLINE, DNS, TLS, EOF, TRANSPORT, PROTOCOL }
class DeliveryException(val reason: DeliveryFailure):Exception(reason.name)
data class Reply(val status: Int, val headers: Map<String,List<String>>, val body: ByteArray) {
    override fun toString()="Reply(status=$status, [redacted])"
    fun single(name:String):String? {
        val values=headers[name.lowercase()]?:return null
        if(values.size!=1)throw DeliveryException(DeliveryFailure.PROTOCOL)
        return values.single()
    }
}

/** Captured physical route. DNS, socket binding and freshness checks share one network. */
interface HttpRoute {
    fun resolve(host:String):List<InetAddress>
    fun bind(socket:Socket)
    fun check()
}

/** A cancelled queued task may never run. Only the writer or the cancelling
 * caller owns this private copy, so cancellation cannot clear a live write. */
internal class PendingArchiveBody(source: ByteArray) {
    private val pending = AtomicReference<ByteArray?>(source.copyOf())
    fun write(output: OutputStream) {
        val owned = pending.getAndSet(null) ?: throw DeliveryException(DeliveryFailure.CANCELLED)
        try { output.write(owned) } finally { owned.fill(0) }
    }
    fun clear() { pending.getAndSet(null)?.fill(0) }
}

/** One controller-owned instance survives logout/retry; blocked platform DNS cannot grow the pool. */
class BoundedHttp:AutoCloseable {
    private val workers=ThreadPoolExecutor(2,2,30,TimeUnit.SECONDS,ArrayBlockingQueue(1),
        ThreadFactory {r->Thread(r,"syn443-identity-http").apply {isDaemon=true}},ThreadPoolExecutor.AbortPolicy())
        .apply {allowCoreThreadTimeOut(true)}
    internal val waitingRequests:Int get()=workers.queue.size
    private class DispatchAuthFailure(val failure: AuthException) : Exception()
    class Scope internal constructor(private val dispatchCheck: (() -> Unit)?, private val onFirstWrite: (() -> Unit)?) {
        constructor():this(null, null)
        internal constructor(dispatchCheck: (() -> Unit)?):this(dispatchCheck, null)
        internal val hasDispatchCheck get() = dispatchCheck != null
        @Volatile internal var archiveRemainingMs: (() -> Long)? = null
        internal fun archiveTimeout(timeoutMs: Long): Long {
            // At most twelve archive POSTs including authority and nonce challenges.
            active()
            val budget = minOf(timeoutMs, 10_000L, archiveRemainingMs?.invoke() ?: 10_000L)
            active()
            if (budget <= 0) throw DeliveryException(DeliveryFailure.DEADLINE)
            return budget
        }
        private val writeStarted = onFirstWrite?.let { AtomicBoolean() }
        @Volatile internal var writeAdmitted = false
            private set
        private val socket=AtomicReference<Socket?>()
        private val stopped=AtomicBoolean()
        private val future=AtomicReference<Future<*>?>()
        internal fun attach(raw:Socket) {socket.getAndSet(raw)?.let {runCatching {it.close()}};if(stopped.get())finish();active()}
        internal fun bind(value:Future<*>) {check(future.compareAndSet(null,value));if(stopped.get())value.cancel(true)}
        internal fun active() {if(stopped.get())throw DeliveryException(DeliveryFailure.CANCELLED)}
        internal fun checkDispatch() {
            active()
            dispatchCheck?.invoke()
            active()
        }
        /** Call only at the first HTTP write, after successful TLS. A failed or
         * still-running journal commit never grants a competing writer access. */
        fun admitRequestWrite() = admitRequestWrite {}
        internal fun admitRequestWrite(afterCommit: () -> Unit) {
            checkDispatch()
            val commit = onFirstWrite ?: return
            if (writeAdmitted) return
            if (!checkNotNull(writeStarted).compareAndSet(false, true)) throw DeliveryException(DeliveryFailure.PROTOCOL)
            commit()
            active()
            afterCommit()
            checkDispatch()
            writeAdmitted = true
        }
        internal fun finish() {socket.getAndSet(null)?.let {runCatching {it.close()}}}
        fun cancel() {stopped.set(true);finish();future.get()?.cancel(true)}
    }
    /** Blocking only on the dedicated identity coordinator; never call from Binder or the UI. */
    fun exchange(method:String,url:String,headers:Map<String,String> = emptyMap(),body:ByteArray? = null,
        scope:Scope=Scope(),timeoutMs:Long=20_000,maxBody:Int=65_536,
        factory:SSLSocketFactory=SSLSocketFactory.getDefault() as SSLSocketFactory,route:HttpRoute?=null,maxRequestBody:Int=8192,
        connect:(Socket,URI,Int)->Unit={socket,uri,remaining->socket.connect(InetSocketAddress(uri.host,if(uri.port>0)uri.port else 443),remaining)}):Reply {
        require(timeoutMs in 1..20_000 && maxBody in 1..524_288 && method in setOf("GET","POST"))
        val uri=Identity.https(url)
        if(uri.rawPath==DiagnosticCounterDelivery.PATH) {
            require(uri.rawQuery==null && method=="POST" && route!=null && body!=null &&
                body.size in 1..DiagnosticCounterDelivery.MAX_BYTES)
        }
        val archiveLimit = Identity.archiveRequestLimit(method, uri.rawPath, body)
        if (archiveLimit != null) {
            require(route != null && scope.hasDispatchCheck)
            val replyLimit = if (uri.rawPath == SupportArchiveDelivery.OFFER_PATH) SupportArchiveDelivery.MAX_OFFER_BYTES
                else SupportArchiveDelivery.MAX_DOCUMENT_BYTES
            require(maxBody <= replyLimit)
        }
        val requestLimit=archiveLimit ?: if(route!=null && method=="POST")DeviceSubscription.resultLimit(uri.path) ?: 360_448 else 360_448
        require(maxRequestBody in 1..requestLimit)
        require((method=="GET" && body==null) || (method=="POST" && body!=null && body.size<=maxRequestBody))
        return exchangeUri(method,uri,headers,body,scope,timeoutMs,maxBody,factory,route,false,connect)
    }

    /** Fixed administrative reconciliation only. Other identity exchanges keep
     * their existing request and response ceilings. A captured physical route
     * remains mandatory; this is a resource boundary, not authorization. */
    fun configurationReconcile(origin:String,headers:Map<String,String>,body:ByteArray,scope:Scope=Scope(),
        timeoutMs:Long=20_000,factory:SSLSocketFactory=SSLSocketFactory.getDefault() as SSLSocketFactory,
        route:HttpRoute):Reply {
        Identity.controlOrigin(origin)
        require(timeoutMs in 1..20_000 && body.size in 1..524_288)
        require(headers.keys.none {it.equals("Origin",ignoreCase=true)})
        val uri=Identity.https(origin+AdminOperationReconcile.PATH)
        return exchangeUri("POST",uri,headers,body,scope,timeoutMs,1_048_576,factory,route,false) {_,_,_->
            error("Reconciliation requires a captured route")
        }
    }

    internal fun subscription(uri:URI,headers:Map<String,String>,scope:Scope,timeoutMs:Long,route:HttpRoute,
        factory:SSLSocketFactory,maxBytes:Int=DeviceSubscription.MAX_BODY):Reply {
        require(timeoutMs in 1..30_000 && uri.scheme=="https" && uri.host!=null)
        require(maxBytes in 1..DeviceSubscription.MAX_BODY)
        return exchangeUri("GET",uri,headers,null,scope,timeoutMs,maxBytes,factory,route,true) {_,_,_->
            error("Subscription request requires a captured route")
        }
    }

    private fun exchangeUri(method:String,uri:URI,headers:Map<String,String>,body:ByteArray?,scope:Scope,
        timeoutMs:Long,maxBody:Int,factory:SSLSocketFactory,route:HttpRoute?,gzip:Boolean,
        connect:(Socket,URI,Int)->Unit):Reply {
        val reserved=setOf("host","content-length","connection","transfer-encoding","accept-encoding")
        require(headers.size<=16)
        val safeHeaders = headers.toMap()
        require(safeHeaders.size<=16 && safeHeaders.keys.map {it.lowercase()}.distinct().size==safeHeaders.size)
        require(safeHeaders.all {(k,v)->k.matches(Regex("[A-Za-z0-9-]{1,64}")) && k.lowercase() !in reserved && v.length<=16_384 && v.all {it.code in 32..126}})
        require(safeHeaders.entries.sumOf {it.key.length+it.value.length}<=24_576)
        val archive = !gzip && SupportArchiveDelivery.path(uri.rawPath)
        val upload = archive && uri.rawPath == SupportArchiveDelivery.UPLOAD_PATH
        val contentType = safeHeaders.entries.singleOrNull { it.key.equals("Content-Type", true) }?.value
        if (archive) {
            require(contentType == if (upload) RemoteArchiveUpload.CONTENT_TYPE else "application/json")
            require(safeHeaders.keys.none { it.equals("Content-Encoding", true) || it.equals("Origin", true) })
        } else if (contentType != null) {
            require(contentType.split(',').none {
                it.substringBefore(';').trim().equals(RemoteArchiveUpload.CONTENT_TYPE, true)
            })
        }
        val budget = if (archive) scope.archiveTimeout(timeoutMs) else timeoutMs
        val deadline=System.nanoTime()+TimeUnit.MILLISECONDS.toNanos(budget)
        val contentLength = body?.size
        val safeBody = if (archive) null else body?.copyOf()
        val archiveBody = if (archive) PendingArchiveBody(requireNotNull(body)) else null
        var future:Future<Reply>?=null
        try {
            if(Thread.currentThread().isInterrupted)throw DeliveryException(DeliveryFailure.CANCELLED)
            scope.active()
            future=workers.submit<Reply> {
                scope.active()
                fun remaining():Int {scope.active();val ms=TimeUnit.NANOSECONDS.toMillis(deadline-System.nanoTime());if(ms<=0)throw DeliveryException(DeliveryFailure.DEADLINE);return ms.coerceAtMost(budget).toInt()}
                fun checkWriteAdmission(first: Boolean = false) {
                    try {
                        if (first) scope.admitRequestWrite { remaining(); route?.check() }
                        else scope.checkDispatch()
                    } catch (failure: AuthException) { throw DispatchAuthFailure(failure) }
                }
                try {
                    val tls = establishTls(uri, factory, route, scope, ::remaining, connect)
                    remaining()
                    route?.check()
                    val path=uri.rawPath.ifEmpty {"/"}+(uri.rawQuery?.let {"?$it"}?:"");val host=uri.rawAuthority
                    val request=buildString {
                        append("$method $path HTTP/1.1\r\nHost: $host\r\nConnection: close\r\nAccept-Encoding: ${if(gzip)"gzip" else "identity"}\r\n")
                        safeHeaders.forEach {(name,value)->append("$name: $value\r\n")}
                        if(contentLength!=null)append("Content-Length: $contentLength\r\n")
                        append("\r\n")
                    }.toByteArray(Charsets.US_ASCII)
                    tls.soTimeout=remaining()
                    val output=tls.outputStream
                    checkWriteAdmission(first = true)
                    if (archive) { route?.check(); remaining() }
                    else if (scope.writeAdmitted) remaining()
                    output.write(request)
                    if(contentLength!=null) {
                        if (uri.rawPath == DiagnosticCounterDelivery.PATH || uri.rawPath == RuntimeObservation.PATH) {
                            remaining()
                            route?.check()
                        }
                        checkWriteAdmission()
                        if (archive) { route?.check(); remaining() }
                        if (archiveBody != null) archiveBody.write(output) else output.write(checkNotNull(safeBody))
                    }
                    output.flush()
                    response(tls.inputStream.buffered(),maxBody,gzip) {tls.soTimeout=remaining()}.also {remaining();route?.check()}
                } finally {scope.finish()} // Close the raw FD, without waiting for TLS close-notify.
            }
            scope.bind(future)
            val left=deadline-System.nanoTime();if(left<=0)throw DeliveryException(DeliveryFailure.DEADLINE)
            return future.get(left,TimeUnit.NANOSECONDS).also {if(System.nanoTime()>=deadline)throw DeliveryException(DeliveryFailure.DEADLINE)}
        } catch(e:RejectedExecutionException) {throw DeliveryException(DeliveryFailure.CAPACITY)
        } catch(e:TimeoutException) {throw DeliveryException(DeliveryFailure.DEADLINE)
        } catch(e:CancellationException) {throw DeliveryException(DeliveryFailure.CANCELLED)
        } catch(e:InterruptedException) {Thread.currentThread().interrupt();throw DeliveryException(DeliveryFailure.CANCELLED)
        } catch(e:ExecutionException) {
            // Closing the owned socket may finish the worker before cancel()
            // reaches Future.cancel. Explicit cancellation still owns the result.
            scope.active()
            throw when(val cause=e.cause) {
                is DeliveryException->cause
                is DispatchAuthFailure->cause.failure
                is java.net.UnknownHostException->DeliveryException(DeliveryFailure.DNS)
                is javax.net.ssl.SSLException->DeliveryException(DeliveryFailure.TLS)
                is EOFException->DeliveryException(DeliveryFailure.EOF)
                is java.net.SocketTimeoutException->DeliveryException(DeliveryFailure.DEADLINE)
                else->DeliveryException(DeliveryFailure.TRANSPORT)
            }
        } finally {
            archiveBody?.clear()
            scope.cancel();future?.cancel(true);(future as? Runnable)?.let {workers.remove(it)}
        }
    }
    // Address retries end here. No HTTP header, proof or request body has been sent.
    private fun establishTls(
        uri: URI,
        factory: SSLSocketFactory,
        route: HttpRoute?,
        scope: Scope,
        remaining: () -> Int,
        connect: (Socket, URI, Int) -> Unit
    ): SSLSocket {
        val port = if (uri.port > 0) uri.port else 443
        if (route == null) {
            val socket = Socket()
            scope.attach(socket)
            connect(socket, uri, remaining())
            return handshake(socket, uri.host, port, factory, remaining())
        }

        route.check()
        val addresses = controlAddressCandidates(route.resolve(uri.host))
        remaining()
        route.check()
        if (addresses.isEmpty()) throw java.net.UnknownHostException()
        for ((index, address) in addresses.withIndex()) {
            val socket = Socket()
            scope.attach(socket)
            try {
                route.check()
                route.bind(socket)
                route.check()
                socket.connect(InetSocketAddress(address, port), minOf(remaining(), 2500))
            } catch (failure: java.io.IOException) {
                scope.finish()
                remaining()
                route.check()
                if (index == addresses.lastIndex) throw failure
                continue
            }
            route.check()
            val budget = remaining()
            val last = index == addresses.lastIndex
            // Give a stalled peer only a share of the remaining read budget.
            // A single answer or the final address keeps the full remaining time.
            val timeout = if (last) budget else minOf(5000, maxOf(1, budget / 2))
            try {
                return handshake(socket, uri.host, port, factory, timeout)
            } catch (failure: java.net.SocketTimeoutException) {
                if (last) throw failure
                scope.finish()
                remaining()
                route.check()
            }
        }
        error("No control address attempted")
    }

    private fun handshake(
        socket: Socket, host: String, port: Int, factory: SSLSocketFactory, timeout: Int
    ): SSLSocket {
        val tls = factory.createSocket(socket, host, port, true) as SSLSocket
        tls.soTimeout = timeout
        tls.sslParameters = tls.sslParameters.apply {
            endpointIdentificationAlgorithm = "HTTPS"
            applicationProtocols = arrayOf("http/1.1")
        }
        tls.startHandshake()
        return tls
    }

    override fun close() {workers.shutdownNow()}
}

private const val CONTROL_ADDRESS_ATTEMPTS = 4

/** Follow DNS preference on the first attempt and reserve the second for the
 * earliest address of the other family. Retain only the first unique candidates
 * and stop scanning once the alternate and attempt list are known. */
internal fun controlAddressCandidates(answers: List<InetAddress>): List<InetAddress> {
    val first = answers.firstOrNull() ?: return emptyList()
    val firstIsIpv6 = first is Inet6Address
    val earliest = ArrayList<InetAddress>(CONTROL_ADDRESS_ATTEMPTS)
    var alternate: InetAddress? = null
    for (address in answers) {
        if (earliest.size < CONTROL_ADDRESS_ATTEMPTS && address !in earliest) earliest.add(address)
        if (alternate == null && (address is Inet6Address) != firstIsIpv6) alternate = address
        if (earliest.size == CONTROL_ADDRESS_ATTEMPTS && alternate != null) break
    }
    return (listOfNotNull(first, alternate) + earliest).distinct().take(CONTROL_ADDRESS_ATTEMPTS)
}

internal fun response(input:InputStream,maxBody:Int,allowGzip:Boolean=false,beforeRead:()->Unit={}):Reply {
    var headerBudget=16_384
    fun line(max:Int=16_384):String {
        val out=StringBuilder()
        while(true) {
            beforeRead();if(--headerBudget<0 || out.length>=max)throw DeliveryException(DeliveryFailure.PROTOCOL)
            val c=input.read();if(c<0)throw EOFException()
            if(out.endsWith("\r") && c!=10)throw DeliveryException(DeliveryFailure.PROTOCOL)
            if(c==10) {if(!out.endsWith("\r"))throw DeliveryException(DeliveryFailure.PROTOCOL);return out.dropLast(1).toString()}
            if(c!=13 && c!=9 && c !in 32..126)throw DeliveryException(DeliveryFailure.PROTOCOL)
            out.append(c.toChar())
        }
    }
    val match=Regex("HTTP/1\\.[01] ([2-5][0-9]{2})(?: [ -~]*)?").matchEntire(line())?:throw DeliveryException(DeliveryFailure.PROTOCOL)
    val status=match.groupValues[1].toInt();val headers=linkedMapOf<String,MutableList<String>>()
    while(true) {
        val text=line();if(text.isEmpty())break
        val split=text.indexOf(':');if(split<1 || !text.substring(0,split).matches(Regex("[A-Za-z0-9-]{1,64}")))throw DeliveryException(DeliveryFailure.PROTOCOL)
        val name=text.substring(0,split).lowercase();if(headers.size>=128 && name !in headers)throw DeliveryException(DeliveryFailure.PROTOCOL)
        headers.getOrPut(name){arrayListOf()}.add(text.substring(split+1).trim())
    }
    val result=Reply(status,headers,byteArrayOf())
    val length=result.single("content-length");val encoding=result.single("transfer-encoding")
    val contentEncoding=result.single("content-encoding")?.lowercase()
    val gzip=allowGzip && contentEncoding=="gzip"
    if(length!=null && encoding!=null || encoding!=null && encoding.lowercase()!="chunked" ||
        !gzip && contentEncoding !in setOf(null,"identity"))throw DeliveryException(DeliveryFailure.PROTOCOL)
    val count=length?.let {if(!it.matches(Regex("0|[1-9][0-9]{0,7}")))throw DeliveryException(DeliveryFailure.PROTOCOL);it.toInt().also {n->if(n>maxBody)throw DeliveryException(DeliveryFailure.PROTOCOL)}}
    val out=ByteArrayOutputStream()
    fun readCount(size:Int) {
        if(size<0 || size>maxBody-out.size())throw DeliveryException(DeliveryFailure.PROTOCOL)
        val buffer=ByteArray(minOf(8192,maxOf(size,1)));var left=size
        while(left>0) {beforeRead();val n=input.read(buffer,0,minOf(left,buffer.size));if(n<0)throw EOFException();if(n==0)throw DeliveryException(DeliveryFailure.PROTOCOL);out.write(buffer,0,n);left-=n}
    }
    // A conditional provider 304 may advertise the representation's length.
    // It still ends at the header terminator and the connection is not reused.
    if(status==304 && allowGzip)return result
    if(status==204 || status==304) {
        if(encoding!=null || count!=null && count!=0)throw DeliveryException(DeliveryFailure.PROTOCOL)
        // Subscription GETs request Connection: close. Before reporting a provider
        // 204 as empty, reject undeclared bytes under the same absolute deadline.
        if(status==204 && allowGzip) {
            beforeRead()
            if(input.read()!=-1)throw DeliveryException(DeliveryFailure.PROTOCOL)
        }
        return result
    }
    if(encoding!=null) {
        var chunks=0
        while(true) {
            if(++chunks>1024)throw DeliveryException(DeliveryFailure.PROTOCOL)
            val chunk=line(16);if(!chunk.matches(Regex("[A-Fa-f0-9]{1,6}")))throw DeliveryException(DeliveryFailure.PROTOCOL)
            val size=chunk.toInt(16)
            if(size==0) {while(line().isNotEmpty()) { /* bounded trailers are ignored, never authority headers */ };break}
            readCount(size);if(line(2).isNotEmpty())throw DeliveryException(DeliveryFailure.PROTOCOL)
        }
    } else if(count!=null)readCount(count) else {
        val buffer=ByteArray(8192)
        while(true) {beforeRead();val n=input.read(buffer);if(n<0)break;if(n==0 || out.size()+n>maxBody)throw DeliveryException(DeliveryFailure.PROTOCOL);out.write(buffer,0,n)}
    }
    val raw=out.toByteArray()
    if(!gzip)return result.copy(body=raw)
    try {
        val decoded=ByteArrayOutputStream()
        GZIPInputStream(ByteArrayInputStream(raw)).use {compressed->
            val buffer=ByteArray(8192)
            while(true) {
                beforeRead();val n=compressed.read(buffer)
                if(n<0)break
                if(n==0 || decoded.size()+n>maxBody)throw DeliveryException(DeliveryFailure.PROTOCOL)
                decoded.write(buffer,0,n)
            }
        }
        return result.copy(body=decoded.toByteArray())
    } finally {raw.fill(0)}
}
