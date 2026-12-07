package io.syn443.android

import io.syn443.identity.BoundedHttp
import io.syn443.identity.DeliveryException
import io.syn443.identity.DeliveryFailure
import io.syn443.identity.Reply
import io.syn443.identity.TechnicalTelemetry
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import mockwebserver3.QueueDispatcher
import mockwebserver3.RecordedRequest
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import java.io.Closeable
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** Test-only TLS receiver: payload arrives, but no ACK is sent before cancellation. */
internal class TelemetryPriorityHttpFixture(private val mismatchedTlsName:Boolean=false) : Closeable {
    enum class Proof {
        NOT_ENTERED,BUSY_BEFORE_ENTRY,ENTERED_NO_TCP,REQUEST_RECEIVED,
        TCP_TLS_UNOBSERVED,TCP_CLIENT_TLS_SOCKET,TCP_SERVER_TLS_SOCKET,TCP_TLS_SOCKETS,
        TCP_CLIENT_TLS_HANDSHAKE,TCP_SERVER_TLS_HANDSHAKE,TCP_TLS_HANDSHAKES_NO_REQUEST,
        TCP_SERVER_PARSER_BOUND,TCP_HTTP_HEADERS_PARSED,TCP_HTTP_REQUEST_DISPATCHED,
        CAPACITY,CANCELLED,DEADLINE,DNS,TLS,EOF,TRANSPORT,PROTOCOL
    }
    class Observation(val proof:Proof,val request:mockwebserver3.RecordedRequest?)
    // A DNS-shaped TLS identity supplies SNI, but the raw connection never resolves it.
    private val loopback=InetAddress.getByAddress(byteArrayOf(127,0,0,1))
    private val tlsHost=if(mismatchedTlsName)"mismatch.fixture.invalid" else TLS_HOST
    private val certificate=HeldCertificate.Builder().addSubjectAlternativeName(TLS_HOST).build()
    private val serverTLS=HandshakeCertificates.Builder().heldCertificate(certificate).build()
    private val clientTLS=HandshakeCertificates.Builder().addTrustedCertificate(certificate.certificate).build()
    private val clientWitness=TelemetryTLSWitness()
    private val serverWitness=TelemetryTLSWitness()
    private val httpWitness=TelemetryHttpWitness()
    private val clientFactory=TelemetryTLSWitnessFactory(clientTLS.sslSocketFactory(),clientWitness,owns={ raw ->
        raw!=null && raw===socket && raw.isConnected && !raw.isClosed
    })
    private val http=BoundedHttp()
    private val scripted=object:QueueDispatcher() {
        override fun peek():MockResponse {
            // 5.5.1: on this paired worker after TLS, peek follows all HTTP/1 headers.
            // Accept-loop peeks are another thread; tunnel peeks precede TLS registration.
            httpWitness.headersParsed(Thread.currentThread())
            return super.peek()
        }
        override fun dispatch(request:RecordedRequest):MockResponse {
            // 5.5.1 adds a completely parsed request to its queue before this callback.
            if(request.requestLine=="POST ${TechnicalTelemetry.PATH} HTTP/1.1")
                httpWitness.requestDispatched(Thread.currentThread())
            return super.dispatch(request)
        }
    }
    val server=MockWebServer().apply {
        // The fixture serves the same HTTP/1.1 wire format that BoundedHttp writes after TLS.
        protocolNegotiationEnabled=false
        dispatcher=scripted
        useHttps(TelemetryTLSWitnessFactory(serverTLS.sslSocketFactory(),serverWitness,::ownsServerSocket,
            onOwnedSocketCreated={httpWitness.bind(Thread.currentThread())}))
        start(loopback,0)
    }
    val entered=CountDownLatch(1)
    val cancelled=CountDownLatch(1)
    val releaseOwner=CountDownLatch(1)
    @Volatile var socket:Socket?=null
        private set
    @Volatile var failure:DeliveryFailure?=null
        private set
    @Volatile private var connected=false
    val pinnedLoopbackConnected:Boolean
        get()=connected && socket?.inetAddress==loopback && socket?.port==server.port

    private fun ownsServerSocket(raw:Socket?):Boolean {
        val client=socket ?: return false
        // The fixture owns one loopback connection. Pair locally; never export its ports.
        return raw!=null && raw.isConnected && !raw.isClosed && client.isConnected && !client.isClosed &&
            client.localPort>0 && raw.port==client.localPort && raw.localPort==server.port
    }
    fun observe(request:mockwebserver3.RecordedRequest?,actorBusy:Boolean=false):Observation {
        return Observation(readiness(failure,request!=null,entered.count==0L,actorBusy,connected,
            clientWitness.snapshot(),serverWitness.snapshot(),httpWitness.snapshot()),request)
    }
    companion object {
        internal const val TLS_HOST="telemetry.fixture.invalid"
        internal fun readiness(failure:DeliveryFailure?,requestReceived:Boolean,entered:Boolean,actorBusy:Boolean,
                               connected:Boolean,client:TelemetryTLSWitness.Phase,server:TelemetryTLSWitness.Phase,
                               http:TelemetryHttpWitness.Phase=TelemetryHttpWitness.Phase.UNOBSERVED):Proof = when(failure) {
            DeliveryFailure.CAPACITY->Proof.CAPACITY
            DeliveryFailure.CANCELLED->Proof.CANCELLED
            DeliveryFailure.DEADLINE->Proof.DEADLINE
            DeliveryFailure.DNS->Proof.DNS
            DeliveryFailure.TLS->Proof.TLS
            DeliveryFailure.EOF->Proof.EOF
            DeliveryFailure.TRANSPORT->Proof.TRANSPORT
            DeliveryFailure.PROTOCOL->Proof.PROTOCOL
            null->when {
                requestReceived->Proof.REQUEST_RECEIVED
                !entered->if(actorBusy)Proof.BUSY_BEFORE_ENTRY else Proof.NOT_ENTERED
                connected->when {
                    http==TelemetryHttpWitness.Phase.REQUEST_DISPATCHED->Proof.TCP_HTTP_REQUEST_DISPATCHED
                    http==TelemetryHttpWitness.Phase.HEADERS_PARSED->Proof.TCP_HTTP_HEADERS_PARSED
                    client==TelemetryTLSWitness.Phase.HANDSHAKE_COMPLETED && server==TelemetryTLSWitness.Phase.HANDSHAKE_COMPLETED &&
                        http==TelemetryHttpWitness.Phase.WORKER_BOUND->Proof.TCP_SERVER_PARSER_BOUND
                    client==TelemetryTLSWitness.Phase.HANDSHAKE_COMPLETED && server==TelemetryTLSWitness.Phase.HANDSHAKE_COMPLETED->Proof.TCP_TLS_HANDSHAKES_NO_REQUEST
                    client==TelemetryTLSWitness.Phase.HANDSHAKE_COMPLETED->Proof.TCP_CLIENT_TLS_HANDSHAKE
                    server==TelemetryTLSWitness.Phase.HANDSHAKE_COMPLETED->Proof.TCP_SERVER_TLS_HANDSHAKE
                    client==TelemetryTLSWitness.Phase.SOCKET_CREATED && server==TelemetryTLSWitness.Phase.SOCKET_CREATED->Proof.TCP_TLS_SOCKETS
                    client==TelemetryTLSWitness.Phase.SOCKET_CREATED->Proof.TCP_CLIENT_TLS_SOCKET
                    server==TelemetryTLSWitness.Phase.SOCKET_CREATED->Proof.TCP_SERVER_TLS_SOCKET
                    else->Proof.TCP_TLS_UNOBSERVED
                }
                else->Proof.ENTERED_NO_TCP
            }
        }
    }

    fun exchange(body:ByteArray,scope:BoundedHttp.Scope):Reply {
        entered.countDown()
        try {
            return http.exchange("POST","https://$tlsHost:${server.port}${TechnicalTelemetry.PATH}",
                mapOf("Content-Type" to "application/json"),body,scope,maxBody=2048,
                factory=clientFactory,connect={raw,uri,remaining->
                    check(uri.host==tlsHost && uri.port==server.port)
                    val target=InetSocketAddress(loopback,server.port)
                    check(!target.isUnresolved && target.address.isLoopbackAddress)
                    socket=raw;raw.connect(target,remaining)
                    connected=true
                    check(pinnedLoopbackConnected)
                })
        } catch(error:DeliveryException) {
            failure=error.reason
            if(error.reason==DeliveryFailure.CANCELLED)cancelled.countDown()
            check(releaseOwner.await(10,TimeUnit.SECONDS)) {"Synthetic telemetry owner was not released"}
            throw error
        }
    }

    override fun close() {
        httpWitness.invalidate()
        releaseOwner.countDown()
        // Release the empty response queue even on a failed assertion.
        server.enqueue(MockResponse.Builder().code(204).build())
        http.close()
        server.close()
    }
}
