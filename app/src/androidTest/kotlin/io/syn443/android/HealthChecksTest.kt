package io.syn443.android

import io.syn443.health.*
import io.syn443.policy.Check
import io.syn443.recovery.PhysicalTransport
import io.syn443.android.vpn.AndroidProbeResolver
import io.syn443.android.vpn.PolicyChecks
import android.net.DnsResolver
import android.os.CancellationSignal
import org.junit.Assert.*
import org.junit.Test
import java.net.InetAddress
import java.net.ServerSocket
import java.util.concurrent.*

/** Loopback only, safe on a configured physical phone; no VPN/configuration/OS changes. */
class HealthChecksTest {
    @Test fun handoverTimeoutEligibilityIsBoundToTransportValidationAndStage() {
        for (transport in PhysicalTransport.entries) {
            for (validated in listOf(false, true)) {
                for (stage in Stage.entries + null) {
                    val eligible = when (transport) {
                        PhysicalTransport.WIFI -> validated && stage in listOf(Stage.RESOLVE, Stage.TLS)
                        PhysicalTransport.CELLULAR -> stage == Stage.CONNECT || stage == Stage.TLS
                        else -> false
                    }
                    for (failure in Failure.entries + null) {
                        assertEquals(eligible && failure == Failure.TIMEOUT,
                            PolicyChecks.isHandoverRecoveryTimeout(failure, stage, transport, validated))
                    }
                }
            }
        }
    }

    @Test fun validatedWifiHandoverRequiresProofFromEveryFailedMandatoryCheck() {
        val pass = CheckObservation(Outcome.PASS)
        val dnsTimeout = CheckObservation(Outcome.FAIL, Failure.TIMEOUT, Stage.RESOLVE)
        val closedTransport = CheckObservation(Outcome.FAIL, Failure.TLS, Stage.TLS, tlsDetail = TlsFailureDetail.EOF,
            transientTlsTransport = true)
        val tlsTrust = CheckObservation(Outcome.FAIL, Failure.TLS, Stage.TLS, tlsDetail = TlsFailureDetail.TRUST)
        val ambiguousTls = CheckObservation(Outcome.FAIL, Failure.TLS, Stage.TLS, tlsDetail = TlsFailureDetail.TRANSPORT)
        val responseTimeout = CheckObservation(Outcome.FAIL, Failure.TIMEOUT, Stage.RESPONSE)
        val tlsTimeout = CheckObservation(Outcome.FAIL, Failure.TIMEOUT, Stage.TLS)
        fun closed(vararg rows: CheckObservation) = PolicyChecks.onlyClosedHandshakes(
            Batch(rows.map { it.outcome }, rows.toList()))
        assertTrue(closed(pass, closedTransport))
        assertFalse(closed(pass))
        for (other in listOf(tlsTrust, ambiguousTls, tlsTimeout, dnsTimeout, responseTimeout,
                CheckObservation(Outcome.DEADLINE), CheckObservation(Outcome.CANCELLED))) {
            assertFalse(closed(other, closedTransport))
            assertFalse(closed(closedTransport, other))
        }
        assertTrue(eligible(pass, closedTransport))
        assertTrue(eligible(dnsTimeout, closedTransport))
        assertTrue(eligible(closedTransport, dnsTimeout))
        assertTrue(eligible(pass, dnsTimeout))
        assertFalse(eligible(closedTransport, tlsTrust, dnsTimeout))
        assertFalse(eligible(tlsTrust, closedTransport))
        assertFalse(eligible(ambiguousTls, closedTransport))
        assertFalse(eligible(responseTimeout, dnsTimeout))
        assertFalse(eligible(ambiguousTls))
        assertTrue(eligible(tlsTimeout))
        assertTrue(eligible(tlsTimeout, dnsTimeout))
        assertTrue(eligible(closedTransport, tlsTimeout))
        assertFalse(eligible(tlsTimeout, validated = false))
        assertFalse(eligible(tlsTimeout, tlsTrust))
        assertFalse(eligible(tlsTrust, tlsTimeout))
        assertFalse(eligible(ambiguousTls, tlsTimeout))
        assertFalse(eligible(responseTimeout, tlsTimeout))
        assertFalse(eligible(tlsTimeout, CheckObservation(Outcome.CANCELLED)))
        assertFalse(eligible(closedTransport, CheckObservation(Outcome.DEADLINE)))
        assertFalse(eligible(pass))
        assertFalse(eligible(closedTransport, validated = false))
        assertFalse(PolicyChecks.isHandoverRecoveryEligible(Batch(listOf(Outcome.FAIL)),
            PhysicalTransport.WIFI, networkValidated = true))
    }

    @Test fun isolatedServfailConfirmsOnlyOneRequiredRealHttpsTargetOnValidatedWifi() {
        val target = Check("online", "https_204", "https://example.org/")
        val obs = CheckObservation(Outcome.FAIL, Failure.DNS, Stage.RESOLVE, DnsResult.SERVFAIL)
        val batch = Batch(listOf(Outcome.FAIL), listOf(obs))
        fun allowed(
            input: Batch = batch, checks: List<Check> = listOf(target),
            transport: PhysicalTransport = PhysicalTransport.WIFI, validated: Boolean = true,
        ) = PolicyChecks.isHandoverRecoveryEligible(input, transport, validated, checks)
        for (transport in PhysicalTransport.entries) {
            assertEquals(transport == PhysicalTransport.WIFI, allowed(transport = transport))
            assertFalse(allowed(transport = transport, validated = false))
        }
        for (dns in DnsResult.entries + null) {
            assertEquals(dns == DnsResult.SERVFAIL, allowed(Batch(batch.outcomes, listOf(obs.copy(dnsResult = dns)))))
        }
        assertFalse(allowed(checks = emptyList()))
        assertFalse(allowed(checks = listOf(target.copy(type = "dns"))))
        assertFalse(allowed(checks = listOf(target.copy(required = false))))
        assertFalse(allowed(checks = listOf(target, target)))
        assertFalse(allowed(Batch(listOf(Outcome.FAIL))))
        for (extra in Outcome.entries) {
            val other = if (extra == Outcome.FAIL) obs else CheckObservation(extra)
            assertFalse(allowed(Batch(listOf(Outcome.FAIL, extra), listOf(obs, other))))
            assertFalse(allowed(Batch(listOf(extra, Outcome.FAIL), listOf(other, obs))))
        }
        val scope = io.syn443.recovery.HandoverRecoveryProbe.Scope(1, 2, PhysicalTransport.WIFI)
        val allowance = io.syn443.recovery.HandoverRecoveryProbe()
        allowance.pathChanged(scope)
        assertTrue(allowed() && allowance.request(scope, 5_000, PolicyChecks.onlyClosedHandshakes(batch)))
        assertTrue(allowance.dispatched(scope, 5_001))
        assertFalse(allowance.request(scope, 6_000))
        allowance.pathChanged(scope)
        assertFalse(allowance.request(scope, 30_000))
        allowance.pathChanged(scope)
        allowance.succeeded(scope, true, 42_000)
        assertFalse(allowance.request(scope, 43_000, PolicyChecks.onlyClosedHandshakes(batch)))
    }

    @Test fun isolatedWifiConnectAndResponseTimeoutUseOnlyInitialPathAllowance() {
        val pass = CheckObservation(Outcome.PASS)
        val trust = CheckObservation(Outcome.FAIL, Failure.TLS, Stage.TLS, tlsDetail = TlsFailureDetail.TRUST)
        val dns = CheckObservation(Outcome.FAIL, Failure.TIMEOUT, Stage.RESOLVE)
        for (stage in listOf(Stage.CONNECT, Stage.RESPONSE)) {
            val timeout = CheckObservation(Outcome.FAIL, Failure.TIMEOUT, stage)
            assertTrue(eligible(timeout))
            assertTrue(eligible(pass, timeout))
            assertTrue(eligible(timeout, pass))
            assertFalse(eligible(timeout, validated = false))
            assertEquals(stage == Stage.CONNECT, eligible(timeout, transport = PhysicalTransport.CELLULAR))
            for (other in listOf(trust, dns, timeout, CheckObservation(Outcome.DEADLINE),
                    CheckObservation(Outcome.CANCELLED), CheckObservation(Outcome.UNAVAILABLE))) {
                assertFalse(eligible(timeout, other))
                assertFalse(eligible(other, timeout))
            }
            val batch = Batch(listOf(Outcome.FAIL), listOf(timeout))
            assertFalse(PolicyChecks.onlyClosedHandshakes(batch))
            val scope = io.syn443.recovery.HandoverRecoveryProbe.Scope(1, 2, PhysicalTransport.WIFI)
            val allowance = io.syn443.recovery.HandoverRecoveryProbe()
            allowance.pathChanged(scope)
            assertTrue(allowance.request(scope, 5_000, PolicyChecks.onlyClosedHandshakes(batch)))
            assertTrue(allowance.dispatched(scope, 5_001))
            assertFalse(allowance.request(scope, 40_000))
            allowance.pathChanged(scope)
            allowance.succeeded(scope, true, 41_000)
            assertFalse(allowance.request(scope, 42_000, PolicyChecks.onlyClosedHandshakes(batch)))
        }
        assertFalse(eligible(CheckObservation(Outcome.FAIL, Failure.TIMEOUT, Stage.REQUEST)))
        assertFalse(eligible(CheckObservation(Outcome.FAIL, Failure.TRANSPORT, Stage.RESPONSE)))
    }

    @Test fun cellularHandoverRequiresProofFromEveryFailureRegardlessOfOrder() {
        val eof = CheckObservation(Outcome.FAIL, Failure.TLS, Stage.TLS, tlsDetail = TlsFailureDetail.EOF,
            transientTlsTransport = true)
        val socket = CheckObservation(Outcome.FAIL, Failure.TRANSPORT, Stage.TLS, tlsDetail = TlsFailureDetail.TRANSPORT,
            transientTlsTransport = true)
        val trust = CheckObservation(Outcome.FAIL, Failure.TLS, Stage.TLS, tlsDetail = TlsFailureDetail.TRUST)
        val ambiguous = CheckObservation(Outcome.FAIL, Failure.TLS, Stage.TLS, tlsDetail = TlsFailureDetail.TRANSPORT)
        val connectTimeout = CheckObservation(Outcome.FAIL, Failure.TIMEOUT, Stage.CONNECT)
        val tlsTimeout = CheckObservation(Outcome.FAIL, Failure.TIMEOUT, Stage.TLS)
        val dnsTimeout = CheckObservation(Outcome.FAIL, Failure.TIMEOUT, Stage.RESOLVE)
        fun lte(vararg observations: CheckObservation, validated: Boolean = false) =
            eligible(*observations, transport = PhysicalTransport.CELLULAR, validated = validated)

        assertTrue(lte(eof))
        assertTrue(lte(eof, validated = true))
        assertTrue(lte(socket))
        assertTrue(lte(tlsTimeout, eof))
        assertTrue(lte(socket, connectTimeout))
        assertFalse(lte(trust, eof))
        assertFalse(lte(eof, trust, tlsTimeout))
        assertFalse(lte(eof, ambiguous))
        assertFalse(lte(ambiguous, socket, connectTimeout))
        assertFalse(lte(dnsTimeout, eof))
        for (incomplete in listOf(Outcome.UNAVAILABLE, Outcome.CANCELLED, Outcome.DEADLINE)) {
            assertFalse(lte(eof, CheckObservation(incomplete)))
        }
        assertFalse(lte(trust))
        assertFalse(lte(ambiguous))
        assertTrue(lte(tlsTimeout))
        assertTrue(lte(connectTimeout, validated = true))
        assertFalse(lte(trust, tlsTimeout))
        assertFalse(lte(trust, connectTimeout))
        assertFalse(lte(ambiguous, tlsTimeout))
        assertFalse(lte(dnsTimeout, connectTimeout))
        assertTrue(lte(tlsTimeout, connectTimeout))
        assertTrue(lte(connectTimeout, tlsTimeout))
        assertFalse(lte(tlsTimeout, trust))
        assertFalse(lte(dnsTimeout))
    }

    private fun eligible(
        vararg observations: CheckObservation, transport: PhysicalTransport = PhysicalTransport.WIFI, validated: Boolean = true,
    ): Boolean {
        val batch = Batch(observations.map { it.outcome }, observations.toList())
        return PolicyChecks.isHandoverRecoveryEligible(batch, transport, validated)
    }

    @Test fun slowAndroidSocketReadHasAnAbsoluteDeadline() {
        val server = ServerSocket(0, 1, InetAddress.getLoopbackAddress())
        val worker = Executors.newSingleThreadExecutor { r -> Thread(r).apply { isDaemon = true } }
        val serving = worker.submit { runCatching { server.accept().use { socket ->
            for (b in "SSH-2.0-test".toByteArray()) {
                socket.getOutputStream().write(b.toInt()); Thread.sleep(100)
            }
        } } }
        try {
            ProbePool().use { pool ->
                val job = CheckJob(pool, NetworkProbe(), { android.os.SystemClock.elapsedRealtime() }, 250)
                val result = job.run(listOf(Check("ssh", "tcp_banner", server.inetAddress.hostAddress, server.localPort, "SSH-2.0")))
                assertEquals(listOf(Outcome.FAIL), result.outcomes)
            }
        } finally { server.close(); worker.shutdownNow(); serving.get(3, TimeUnit.SECONDS) }
    }
    @Test fun cancelledAndroidBatchCannotBecomeAFalseBaseline() {
        ProbePool().use { pool ->
            val job = CheckJob(pool, Probe { _, _ -> error("cancelled probe must not run") }, { android.os.SystemClock.elapsedRealtime() })
            job.cancel()
            val result = job.run(listOf(Check("internet", "https_204", "https://example.org/")))
            assertFalse(result.complete)
            assertEquals(listOf(Outcome.CANCELLED), result.outcomes)
            assertThrows(IllegalStateException::class.java) { result.values() }
        }
    }

    @Test fun androidDnsHandoverRefreshReplacesStaleAnswerWithoutDisablingCacheWrites() {
        val stale = InetAddress.getByAddress(byteArrayOf(192.toByte(), 0, 2, 1))
        val current = InetAddress.getByAddress(byteArrayOf(192.toByte(), 0, 2, 2))
        var cached = stale
        val seen = mutableListOf<Int>()
        fun query(fresh: Boolean) = AndroidProbeResolver(
            query = { _, flags, _, answer ->
                seen += flags
                if (flags == DnsResolver.FLAG_NO_CACHE_LOOKUP) cached = current
                answer.onAnswer(listOf(cached), 0)
            },
            freshDns = fresh,
        )
        val host = "probe.example.invalid"
        assertEquals(stale, query(false).resolve(host))
        assertEquals(current, query(true).resolve(host))
        assertEquals(current, query(false).resolve(host))
        assertEquals(stale, query(true).resolve("192.0.2.1"))
        assertEquals(listOf(DnsResolver.FLAG_EMPTY, DnsResolver.FLAG_NO_CACHE_LOOKUP, DnsResolver.FLAG_EMPTY), seen)
    }

    @Test fun androidDnsLiteralNeverStartsPlatformQuery() {
        val resolver = AndroidProbeResolver(query = { _, _, _, _ -> error("literal must not query DNS") })
        assertEquals("192.0.2.1", resolver.resolve("192.0.2.1").hostAddress)
        assertEquals(16, resolver.resolve("2001:db8::1").address.size)
    }
    @Test fun androidDnsCallbacksKeepFailuresDistinctAndCancelQuery() {
        val expected = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        var signal: CancellationSignal? = null
        val success = AndroidProbeResolver(query = { _, _, cancel, callback ->
            signal = cancel; callback.onAnswer(listOf(expected), 0)
        })
        assertEquals(expected, success.resolve("host.example.org")); assertTrue(checkNotNull(signal).isCanceled)
        for (mode in 0..2) {
            val failure = AndroidProbeResolver(query = { _, _, cancel, callback ->
                signal = cancel
                when (mode) {
                    0 -> callback.onAnswer(listOf(expected), 3)
                    1 -> callback.onAnswer(emptyList(), 0)
                    else -> callback.onError()
                }
            })
            assertThrows(java.net.UnknownHostException::class.java) { failure.resolve("host.example.org") }
            assertTrue(checkNotNull(signal).isCanceled)
        }
    }
    @Test fun androidDnsRetainsBoundedDistinctAddressesForFallbackAndStillCancelsQuery() {
        val first=InetAddress.getByAddress(ByteArray(16).apply {this[15]=1})
        val other=InetAddress.getByAddress(byteArrayOf(127,0,0,1))
        lateinit var signal:CancellationSignal
        val resolver=AndroidProbeResolver(query={_, _,cancel,callback->
            signal=cancel;callback.onAnswer(listOf(first,first,other),0)
        })
        assertEquals(listOf(first,other),resolver.resolveAll("host.example.org"));assertTrue(signal.isCanceled)
        val answers=(1..20).map {InetAddress.getByAddress(byteArrayOf(198.toByte(),51,100,it.toByte()))}
        val bounded=AndroidProbeResolver(query={_, _,_,callback->callback.onAnswer(answers,0)})
        assertEquals(answers.take(16),bounded.resolveAll("host.example.org"))
        assertEquals(listOf(other),resolver.resolveAll("127.0.0.1"))
    }
    @Test fun platformDnsResponsesReachOnlyCurrentInternetDiagnostics() {
        val clock = java.util.concurrent.atomic.AtomicLong(100)
        val snapshot = io.syn443.android.vpn.PolicyCheckSnapshot(clock::get)
        val cases = listOf(3 to DnsResult.NXDOMAIN, 2 to DnsResult.SERVFAIL, 5 to DnsResult.REFUSED,
            0 to DnsResult.NO_ADDRESSES, 4 to DnsResult.OTHER_RCODE, -1 to DnsResult.RESOLVER_ERROR)
        ProbePool().use { pool ->
            for ((rcode, expected) in cases) {
                val resolver = AndroidProbeResolver(query = { _, _, _, callback ->
                    if (rcode < 0) callback.onError() else callback.onAnswer(emptyList(),rcode)
                    callback.onAnswer(listOf(InetAddress.getLoopbackAddress()), 0)
                })
                val job = CheckJob(pool, NetworkProbe(resolve=resolver::resolveAll))
                val batch = job.run(listOf(Check("internet", "https_204", "https://example.org/")))
                assertEquals(CheckObservation(Outcome.FAIL, Failure.DNS, Stage.RESOLVE, expected),batch.observations.single())
                snapshot.record(batch,1,2,3)
                val view = snapshot.read(1,2,3,true)
                assertEquals(expected.name,view.getJSONObject("lastBatch").getJSONArray("checks").getJSONObject(0).getString("dnsResult"))
                assertEquals(1,io.syn443.android.vpn.internetCheckFailures(view).size)
                assertFalse(view.toString().contains("example.org"))
                assertTrue(io.syn443.android.vpn.internetCheckFailures(snapshot.read(1,3,3,true)).isEmpty())
                assertTrue(io.syn443.android.vpn.internetCheckFailures(snapshot.read(1,2,4,true)).isEmpty())
            }
            clock.addAndGet(30_001)
            assertTrue(io.syn443.android.vpn.internetCheckFailures(snapshot.read(1,2,3,true)).isEmpty())
        }
    }
    @Test fun androidDnsDeadlineCancelsQueryAndRejectsLateSuccess() {
        lateinit var callback: AndroidProbeResolver.Answer
        lateinit var signal: CancellationSignal
        val resolver = AndroidProbeResolver(query = { _, _, cancel, cb -> signal = cancel; callback = cb }, timeoutMillis = 50)
        assertThrows(java.net.SocketTimeoutException::class.java) { resolver.resolve("host.example.org") }
        assertTrue(signal.isCanceled)
        callback.onAnswer(listOf(InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))), 0)
        for (limit in listOf(0L, 2_501L)) assertThrows(IllegalArgumentException::class.java) {
            AndroidProbeResolver(timeoutMillis = limit)
        }
    }
    @Test fun androidDnsCancellationReleasesWorkersForNextPolicyCheck() {
        ProbePool().use { pool ->
            val caller = Executors.newSingleThreadExecutor()
            try {
                repeat(3) {
                    val entered = CountDownLatch(1); val cancelled = CountDownLatch(1)
                    val resolver = AndroidProbeResolver(query = { _, _, signal, _ ->
                        signal.setOnCancelListener { cancelled.countDown() }; entered.countDown()
                    })
                    val job = CheckJob(pool, Probe { _, scope ->
                        scope.enter(Stage.RESOLVE); resolver.resolve("host.example.org"); true
                    })
                    val result = caller.submit<Batch> { job.run(listOf(Check("internet", "https_204", "https://example.org/"))) }
                    assertTrue(entered.await(2, TimeUnit.SECONDS)); job.cancel()
                    assertEquals(Outcome.CANCELLED, result.get(2, TimeUnit.SECONDS).outcomes.single())
                    assertTrue(cancelled.await(2, TimeUnit.SECONDS))
                }
                val resolver = AndroidProbeResolver(query = { _, _, _, callback ->
                    callback.onAnswer(listOf(InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))), 0)
                })
                val next = CheckJob(pool, Probe { _, _ -> resolver.resolve("host.example.org"); true })
                assertEquals(Outcome.PASS, next.run(listOf(Check("internet", "https_204", "https://example.org/"))).outcomes.single())
            } finally { caller.shutdownNow() }
        }
    }
}
