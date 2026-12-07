package io.syn443.android

import io.syn443.identity.BoundedHttp
import io.syn443.identity.DeliveryException
import io.syn443.identity.DeliveryFailure
import io.syn443.identity.Reply
import io.syn443.identity.TechnicalTelemetry
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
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
        NOT_ENTERED,BUSY_BEFORE_ENTRY,ENTERED_NO_TCP,TCP_NO_REQUEST,REQUEST_RECEIVED,
        CAPACITY,CANCELLED,DEADLINE,DNS,TLS,EOF,TRANSPORT,PROTOCOL
    }
    class Observation(val proof:Proof,val request:mockwebserver3.RecordedRequest?)
    // A DNS-shaped TLS identity supplies SNI, but the raw connection never resolves it.
    private val loopback=InetAddress.getByAddress(byteArrayOf(127,0,0,1))
    private val tlsHost=if(mismatchedTlsName)"mismatch.fixture.invalid" else TLS_HOST
    private val certificate=HeldCertificate.Builder().addSubjectAlternativeName(TLS_HOST).build()
    private val serverTLS=HandshakeCertificates.Builder().heldCertificate(certificate).build()
    private val clientTLS=HandshakeCertificates.Builder().addTrustedCertificate(certificate.certificate).build()
    private val http=BoundedHttp()
    val server=MockWebServer().apply {
        // The fixture serves the same HTTP/1.1 wire format that BoundedHttp writes after TLS.
        protocolNegotiationEnabled=false
        useHttps(serverTLS.sslSocketFactory())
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

    companion object {
        internal const val TLS_HOST="telemetry.fixture.invalid"
    }

    fun observe(request:mockwebserver3.RecordedRequest?,actorBusy:Boolean=false):Observation {
        val proof=when(failure) {
            DeliveryFailure.CAPACITY->Proof.CAPACITY
            DeliveryFailure.CANCELLED->Proof.CANCELLED
            DeliveryFailure.DEADLINE->Proof.DEADLINE
            DeliveryFailure.DNS->Proof.DNS
            DeliveryFailure.TLS->Proof.TLS
            DeliveryFailure.EOF->Proof.EOF
            DeliveryFailure.TRANSPORT->Proof.TRANSPORT
            DeliveryFailure.PROTOCOL->Proof.PROTOCOL
            null->when {
                request!=null->Proof.REQUEST_RECEIVED
                entered.count!=0L->if(actorBusy)Proof.BUSY_BEFORE_ENTRY else Proof.NOT_ENTERED
                connected->Proof.TCP_NO_REQUEST
                else->Proof.ENTERED_NO_TCP
            }
        }
        return Observation(proof,request)
    }

    fun exchange(body:ByteArray,scope:BoundedHttp.Scope):Reply {
        entered.countDown()
        try {
            return http.exchange("POST","https://$tlsHost:${server.port}${TechnicalTelemetry.PATH}",
                mapOf("Content-Type" to "application/json"),body,scope,maxBody=2048,
                factory=clientTLS.sslSocketFactory(),connect={raw,uri,remaining->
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
        releaseOwner.countDown()
        // Release the empty response queue even on a failed assertion.
        server.enqueue(MockResponse.Builder().code(204).build())
        http.close()
        server.close()
    }
}
