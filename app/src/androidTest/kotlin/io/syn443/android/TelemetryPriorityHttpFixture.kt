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
internal class TelemetryPriorityHttpFixture : Closeable {
    private val certificate=HeldCertificate.Builder().addSubjectAlternativeName("127.0.0.1").build()
    private val serverTLS=HandshakeCertificates.Builder().heldCertificate(certificate).build()
    private val clientTLS=HandshakeCertificates.Builder().addTrustedCertificate(certificate.certificate).build()
    private val http=BoundedHttp()
    val server=MockWebServer().apply {
        useHttps(serverTLS.sslSocketFactory())
        start(InetAddress.getByName("127.0.0.1"),0)
    }
    val entered=CountDownLatch(1)
    val cancelled=CountDownLatch(1)
    val releaseOwner=CountDownLatch(1)
    @Volatile var socket:Socket?=null
        private set
    @Volatile var failure:DeliveryFailure?=null
        private set

    fun exchange(body:ByteArray,scope:BoundedHttp.Scope):Reply {
        entered.countDown()
        try {
            return http.exchange("POST","https://127.0.0.1:${server.port}${TechnicalTelemetry.PATH}",
                mapOf("Content-Type" to "application/json"),body,scope,maxBody=2048,
                factory=clientTLS.sslSocketFactory(),connect={raw,uri,remaining->
                    check(uri.host=="127.0.0.1" && uri.port==server.port)
                    socket=raw;raw.connect(InetSocketAddress(InetAddress.getByName("127.0.0.1"),server.port),remaining)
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
