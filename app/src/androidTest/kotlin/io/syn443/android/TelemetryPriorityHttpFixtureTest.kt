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
    @Test fun serverParserMarkersRequireThePairedWorkerAndCannotOverrideDeliveryEvidence() {
        val owner=Thread.currentThread()
        val unrelated=Thread() // Identity only; no extra worker or network request is started.
        val progress=TelemetryHttpWitness()
        progress.headersParsed(owner)
        progress.requestDispatched(unrelated)
        assertEquals(TelemetryHttpWitness.Phase.UNOBSERVED,progress.snapshot())
        progress.bind(owner);progress.bind(unrelated)
        progress.headersParsed(unrelated)
        assertEquals(TelemetryHttpWitness.Phase.WORKER_BOUND,progress.snapshot())
        progress.headersParsed(owner)
        progress.requestDispatched(unrelated)
        assertEquals(TelemetryHttpWitness.Phase.HEADERS_PARSED,progress.snapshot())
        progress.requestDispatched(owner);progress.headersParsed(owner)
        assertEquals(TelemetryHttpWitness.Phase.REQUEST_DISPATCHED,progress.snapshot())
        val abandoned=TelemetryHttpWitness()
        abandoned.bind(owner);abandoned.invalidate()
        abandoned.headersParsed(owner);abandoned.requestDispatched(owner);abandoned.bind(unrelated)
        assertEquals(TelemetryHttpWitness.Phase.WORKER_BOUND,abandoned.snapshot())
        val tls=TelemetryTLSWitness.Phase.HANDSHAKE_COMPLETED
        val expected=mapOf(
            TelemetryHttpWitness.Phase.UNOBSERVED to TelemetryPriorityHttpFixture.Proof.TCP_TLS_HANDSHAKES_NO_REQUEST,
            TelemetryHttpWitness.Phase.WORKER_BOUND to TelemetryPriorityHttpFixture.Proof.TCP_SERVER_PARSER_BOUND,
            TelemetryHttpWitness.Phase.HEADERS_PARSED to TelemetryPriorityHttpFixture.Proof.TCP_HTTP_HEADERS_PARSED,
            TelemetryHttpWitness.Phase.REQUEST_DISPATCHED to TelemetryPriorityHttpFixture.Proof.TCP_HTTP_REQUEST_DISPATCHED)
        assertEquals(TelemetryHttpWitness.Phase.entries.toSet(),expected.keys)
        for((http,proof) in expected) {
            assertEquals(proof,TelemetryPriorityHttpFixture.readiness(null,false,true,false,true,tls,tls,http))
            assertEquals(TelemetryPriorityHttpFixture.Proof.REQUEST_RECEIVED,
                TelemetryPriorityHttpFixture.readiness(null,true,true,false,true,tls,tls,http))
            for(failure in DeliveryFailure.entries)assertEquals(
                TelemetryPriorityHttpFixture.readiness(failure,false,true,false,true,tls,tls),
                TelemetryPriorityHttpFixture.readiness(failure,false,true,false,true,tls,tls,http))
        }
        assertEquals(TelemetryPriorityHttpFixture.Proof.TCP_TLS_UNOBSERVED,
            TelemetryPriorityHttpFixture.readiness(null,false,true,false,true,
                TelemetryTLSWitness.Phase.UNOBSERVED,TelemetryTLSWitness.Phase.UNOBSERVED,
                TelemetryHttpWitness.Phase.WORKER_BOUND))
    }
    @Test fun closedTlsProgressCannotRegressOrOverrideAnObservedDeliveryFailure() {
        // State/classifier boundary only. The other three roots require actual owned TLS and HTTP.
        val witness=TelemetryTLSWitness()
        val unseen=TelemetryTLSWitness.Phase.UNOBSERVED
        val created=TelemetryTLSWitness.Phase.SOCKET_CREATED
        val completed=TelemetryTLSWitness.Phase.HANDSHAKE_COMPLETED
        assertEquals(unseen,witness.snapshot())
        witness.socketCreated();assertEquals(created,witness.snapshot())
        witness.handshakeCompleted();assertEquals(completed,witness.snapshot())
        witness.socketCreated();assertEquals(completed,witness.snapshot())
        val expected=mapOf(
            (unseen to unseen) to TelemetryPriorityHttpFixture.Proof.TCP_TLS_UNOBSERVED,
            (created to unseen) to TelemetryPriorityHttpFixture.Proof.TCP_CLIENT_TLS_SOCKET,
            (unseen to created) to TelemetryPriorityHttpFixture.Proof.TCP_SERVER_TLS_SOCKET,
            (created to created) to TelemetryPriorityHttpFixture.Proof.TCP_TLS_SOCKETS,
            (completed to unseen) to TelemetryPriorityHttpFixture.Proof.TCP_CLIENT_TLS_HANDSHAKE,
            (completed to created) to TelemetryPriorityHttpFixture.Proof.TCP_CLIENT_TLS_HANDSHAKE,
            (unseen to completed) to TelemetryPriorityHttpFixture.Proof.TCP_SERVER_TLS_HANDSHAKE,
            (created to completed) to TelemetryPriorityHttpFixture.Proof.TCP_SERVER_TLS_HANDSHAKE,
            (completed to completed) to TelemetryPriorityHttpFixture.Proof.TCP_TLS_HANDSHAKES_NO_REQUEST)
        val typed=mapOf(DeliveryFailure.CAPACITY to TelemetryPriorityHttpFixture.Proof.CAPACITY,
            DeliveryFailure.CANCELLED to TelemetryPriorityHttpFixture.Proof.CANCELLED,
            DeliveryFailure.DEADLINE to TelemetryPriorityHttpFixture.Proof.DEADLINE,
            DeliveryFailure.DNS to TelemetryPriorityHttpFixture.Proof.DNS,
            DeliveryFailure.TLS to TelemetryPriorityHttpFixture.Proof.TLS,
            DeliveryFailure.EOF to TelemetryPriorityHttpFixture.Proof.EOF,
            DeliveryFailure.TRANSPORT to TelemetryPriorityHttpFixture.Proof.TRANSPORT,
            DeliveryFailure.PROTOCOL to TelemetryPriorityHttpFixture.Proof.PROTOCOL)
        assertEquals(DeliveryFailure.entries.toSet(),typed.keys)
        for((pair,proof) in expected) {
            assertEquals(proof,TelemetryPriorityHttpFixture.readiness(null,false,true,false,true,pair.first,pair.second))
            assertEquals(TelemetryPriorityHttpFixture.Proof.REQUEST_RECEIVED,
                TelemetryPriorityHttpFixture.readiness(null,true,true,false,true,pair.first,pair.second))
            for((failure,reason) in typed)assertEquals(reason,
                TelemetryPriorityHttpFixture.readiness(failure,true,true,false,true,pair.first,pair.second))
        }
        assertEquals(TelemetryPriorityHttpFixture.Proof.ENTERED_NO_TCP,
            TelemetryPriorityHttpFixture.readiness(null,false,true,false,false,completed,completed))
    }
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
                    TelemetryPriorityHttpFixture.Proof.TCP_TLS_UNOBSERVED->fail("TCP connected; owned TLS socket creation unobserved")
                    TelemetryPriorityHttpFixture.Proof.TCP_CLIENT_TLS_SOCKET->fail("Client TLS socket observed; server TLS socket unobserved")
                    TelemetryPriorityHttpFixture.Proof.TCP_SERVER_TLS_SOCKET->fail("Server TLS socket observed; client TLS socket unobserved")
                    TelemetryPriorityHttpFixture.Proof.TCP_TLS_SOCKETS->fail("Both TLS sockets observed; handshake completion unobserved")
                    TelemetryPriorityHttpFixture.Proof.TCP_CLIENT_TLS_HANDSHAKE->fail("Client TLS handshake observed; server completion unobserved")
                    TelemetryPriorityHttpFixture.Proof.TCP_SERVER_TLS_HANDSHAKE->fail("Server TLS handshake observed; client completion unobserved")
                    TelemetryPriorityHttpFixture.Proof.TCP_TLS_HANDSHAKES_NO_REQUEST->fail("Both TLS handshakes observed; HTTP request unrecorded")
                    TelemetryPriorityHttpFixture.Proof.TCP_SERVER_PARSER_BOUND->fail("Server parser worker bound; headers milestone unobserved")
                    TelemetryPriorityHttpFixture.Proof.TCP_HTTP_HEADERS_PARSED->fail("Server HTTP headers parsed; complete request unrecorded")
                    TelemetryPriorityHttpFixture.Proof.TCP_HTTP_REQUEST_DISPATCHED->fail("Server request dispatch observed; readiness poll unobserved")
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
