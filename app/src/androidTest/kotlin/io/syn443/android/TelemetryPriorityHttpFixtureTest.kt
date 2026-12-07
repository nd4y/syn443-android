package io.syn443.android

import android.os.SystemClock
import io.syn443.identity.BoundedHttp
import io.syn443.identity.DeliveryException
import io.syn443.identity.DeliveryFailure
import io.syn443.identity.Identity
import io.syn443.identity.TechnicalTelemetry
import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit

class TelemetryPriorityHttpFixtureTest {
    @Test fun mismatchedTlsNameIsRejectedBeforeAnyHttpRequestOnThePinnedLoopback() {
        TelemetryPriorityHttpFixture(mismatchedTlsName=true).use {held->
            val scope=BoundedHttp.Scope()
            // This negative case has no deliberately retained controller owner.
            held.releaseOwner.countDown()
            val delivery=FutureTask<DeliveryFailure?> {
                try {held.exchange("{}".toByteArray(),scope);null} catch(error:DeliveryException) {error.reason}
            }
            val thread=Thread(delivery,"synthetic-telemetry-name-rejection")
            try {
                thread.start()
                assertEquals(DeliveryFailure.TLS,delivery.get(5,TimeUnit.SECONDS))
                assertEquals(DeliveryFailure.TLS,held.failure)
                assertTrue(held.pinnedLoopbackConnected)
                assertEquals(0,held.server.requestCount)
                assertTrue(checkNotNull(held.socket).isClosed)
            } finally {
                scope.cancel();held.releaseOwner.countDown()
                thread.join(5_000);assertFalse(thread.isAlive)
            }
        }
    }
    @Test fun actualTelemetryBodyReachesNumericTlsPeerAndCancellationRetainsTheOwnerUntilExit() {
        val key=Identity.hash("synthetic-telemetry-fixture".toByteArray())
        val event=TechnicalTelemetry.Event(Identity.random(),System.currentTimeMillis(),SystemClock.elapsedRealtime(),0,"vpn","online","wifi")
        val queue=TechnicalTelemetry.Snapshot(1,key,listOf(TechnicalTelemetry.Queued(
            TechnicalTelemetry.Key(Identity.random(),BuildConfig.VERSION_CODE,1,1),event)))
        val body=checkNotNull(queue.peek(key)).body()
        TelemetryPriorityHttpFixture().use {held->
            val scope=BoundedHttp.Scope()
            val delivery=FutureTask<DeliveryFailure?> {
                try {held.exchange(body,scope);null} catch(error:DeliveryException) {error.reason}
            }
            val thread=Thread(delivery,"synthetic-telemetry-wire-owner")
            try {
                thread.start()
                assertTrue(held.entered.await(5,TimeUnit.SECONDS))
                val observed=held.observe(held.server.takeRequest(5,TimeUnit.SECONDS))
                when(observed.proof) {
                    TelemetryPriorityHttpFixture.Proof.NOT_ENTERED->fail("Telemetry fixture was not entered")
                    TelemetryPriorityHttpFixture.Proof.BUSY_BEFORE_ENTRY->fail("Telemetry owner remained busy before entry")
                    TelemetryPriorityHttpFixture.Proof.ENTERED_NO_TCP->fail("Telemetry fixture entered without a completed TCP connection")
                    TelemetryPriorityHttpFixture.Proof.TCP_NO_REQUEST->fail("Telemetry TCP connected without a recorded HTTP request")
                    TelemetryPriorityHttpFixture.Proof.CAPACITY->fail("Telemetry fixture capacity failure")
                    TelemetryPriorityHttpFixture.Proof.CANCELLED->fail("Telemetry fixture cancelled before readiness")
                    TelemetryPriorityHttpFixture.Proof.DEADLINE->fail("Telemetry fixture deadline before readiness")
                    TelemetryPriorityHttpFixture.Proof.DNS->fail("Telemetry fixture DNS failure")
                    TelemetryPriorityHttpFixture.Proof.TLS->fail("Telemetry fixture TLS failure")
                    TelemetryPriorityHttpFixture.Proof.EOF->fail("Telemetry fixture EOF before readiness")
                    TelemetryPriorityHttpFixture.Proof.TRANSPORT->fail("Telemetry fixture transport failure")
                    TelemetryPriorityHttpFixture.Proof.PROTOCOL->fail("Telemetry fixture protocol failure")
                    TelemetryPriorityHttpFixture.Proof.REQUEST_RECEIVED->Unit
                }
                val received=checkNotNull(observed.request)
                assertEquals("POST ${TechnicalTelemetry.PATH} HTTP/1.1",received.requestLine)
                assertEquals(listOf(TelemetryPriorityHttpFixture.TLS_HOST),received.handshakeServerNames)
                assertTrue(held.pinnedLoopbackConnected)
                assertArrayEquals(body,checkNotNull(received.body).toByteArray())
                assertEquals(1,held.server.requestCount)
                scope.cancel()
                assertTrue(held.cancelled.await(5,TimeUnit.SECONDS))
                assertEquals(DeliveryFailure.CANCELLED,held.failure)
                assertTrue(checkNotNull(held.socket).isClosed)
                assertFalse(delivery.isDone)
                held.releaseOwner.countDown()
                assertEquals(DeliveryFailure.CANCELLED,delivery.get(5,TimeUnit.SECONDS))
            } finally {
                scope.cancel();held.releaseOwner.countDown()
                thread.join(5_000);assertFalse(thread.isAlive)
            }
        }
    }
}
