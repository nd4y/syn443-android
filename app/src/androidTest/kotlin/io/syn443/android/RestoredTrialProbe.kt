package io.syn443.android

import android.net.InetAddresses
import android.os.SystemClock
import io.syn443.android.vpn.LocalTrialRestoreEvidence
import io.syn443.android.vpn.LocalTrialSession
import io.syn443.health.Batch
import io.syn443.health.CheckJob
import io.syn443.health.NetworkProbe
import io.syn443.health.ProbePool
import io.syn443.identity.Identity
import io.syn443.policy.Check
import io.syn443.policy.Policy
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import java.io.DataInputStream
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit.MILLISECONDS
import javax.net.ssl.SSLSocket

/** The probe uses one test-only trust store, the production HTTPS reader and a
 * socket bound to the fixture VPN. The proxy terminates TLS without forwarding. */
internal class RestoredTrialProbe {
    private val host = "health.example.invalid"
    private val destination = InetAddresses.parseNumericAddress(TrialFixtureVpnService.DESTINATION)
    private val loopback = InetAddresses.parseNumericAddress("127.0.0.1")
    private val identity = HeldCertificate.Builder().addSubjectAlternativeName(host).build()
    private val origin = HandshakeCertificates.Builder().heldCertificate(identity).build().sslSocketFactory()
    private val trust = HandshakeCertificates.Builder().addTrustedCertificate(identity.certificate)
        .build().sslSocketFactory()

    private class Reading(val batch: Batch, val started: Long, val completed: Long)

    private fun signedChecks(
        f: LocalTrialSessionTest.Fixture, session: LocalTrialSession<LocalTrialSessionTest.Owner>,
    ): List<Check> {
        val evidence = f.service.snapshot()
        val binding = session.journalBinding
        val assignment = evidence.assignment
        val raw = checkNotNull(assignment.active)
        check(assignment.phase == "committed" && assignment.candidate == null &&
            assignment.desired == raw && assignment.lastGood == raw && raw == f.service.envelope &&
            Identity.hash(raw.toByteArray()) == binding.baselineEnvelopeHash)
        f.elapsed = SystemClock.elapsedRealtime()
        val verified = Policy.verifyBound(raw, evidence.bootstrap.roots, f.evidence.ownDevice,
            f.evidence.keyThumbprint, f.fresh().lowerMs)
        check(verified.payload.revision == binding.baselinePolicyRevision &&
            verified.engineConfig == f.service.engine && evidence.runningContentHash == binding.baselineContentHash)
        val targets = Policy.internetChecks(true, verified, binding.baselineContentHash)
        check(targets.size == session.trialWindow.baselineRequiredCount &&
            targets == listOf(Check("one", "https_204", "https://$host/one"),
                Check("two", "https_204", "https://$host/two")))
        return targets
    }

    fun verify(
        f: LocalTrialSessionTest.Fixture, session: LocalTrialSession<LocalTrialSessionTest.Owner>,
        tun: TrialFixtureTun, proxies: TrialFixtureProxies, alive: () -> Boolean,
    ): BooleanArray {
        val ready = SystemClock.elapsedRealtime()
        val window = session.trialWindow
        val deadline = window.restoreDeadlineMs
        val targets = signedChecks(f, session)
        val evidence = LocalTrialRestoreEvidence(targets, ready, deadline)
        fun current() = alive() && tun.current() && f.owner === f.restored && f.desired &&
            f.boot == window.boot && f.epoch == window.networkEpoch && f.service.leaseDeadline > deadline &&
            SystemClock.elapsedRealtime() < deadline
        check(current())
        val result = proxies.onRestoredBaseline(tun.network) { listener ->
            exchange(tun, listener, targets, deadline, ::current)
        }
        check(current() && targets == signedChecks(f, session))
        val values = checkNotNull(evidence.complete(targets, result.batch, false, current(),
            result.started, result.completed, SystemClock.elapsedRealtime()))
        check(values.size == targets.size && values.all { it })
        check(evidence.complete(targets, result.batch, false, current(),
            result.started, result.completed, SystemClock.elapsedRealtime()) == null)
        return values
    }

    private fun exchange(
        tun: TrialFixtureTun, listener: ServerSocket, targets: List<Check>,
        deadline: Long, current: () -> Boolean,
    ): Reading = ProbePool().use { pool ->
        val probe = NetworkProbe(synthetic = false, tls = trust, resolve = { name ->
            check(name == host && tun.current())
            listOf(destination)
        }, socketFactory = {
            check(tun.current())
            tun.network.socketFactory.createSocket()
        }, verifyPeer = { name, leaf ->
            name == host && leaf == identity.certificate
        }, retryClosedHandshake = true)
        val job = CheckJob(pool, probe, SystemClock::elapsedRealtime)
        val worker = Executors.newSingleThreadExecutor()
        try {
            val result = worker.submit<Reading> {
                val started = SystemClock.elapsedRealtime()
                val batch = job.run(targets)
                Reading(batch, started, SystemClock.elapsedRealtime())
            }
            var until = deadline
            for (target in targets) {
                check(current())
                until = minOf(deadline, SystemClock.elapsedRealtime() + 3_000L)
                listener.soTimeout = remaining(until)
                listener.accept().use { socket ->
                    check(socket.localPort == listener.localPort && socket.inetAddress == loopback)
                    serve(socket, target, until)
                }
                check(current())
            }
            result.get(remaining(until).toLong(), MILLISECONDS)
        } finally {
            job.cancel()
            worker.shutdownNow()
            check(worker.awaitTermination(500, MILLISECONDS))
        }
    }

    private fun remaining(until: Long): Int =
        (until - SystemClock.elapsedRealtime()).also { check(it in 1L..3_000L) }.toInt()

    private fun serve(socket: Socket, target: Check, until: Long) {
        // Do not buffer past CONNECT into the next TLS record.
        val header = StringBuilder()
        val input = DataInputStream(socket.getInputStream())
        while (!header.endsWith("\r\n\r\n")) {
            check(header.length < 2_048)
            socket.soTimeout = remaining(until)
            header.append(input.readUnsignedByte().toChar())
        }
        check(header.toString().substringBefore("\r\n") == "CONNECT ${destination.hostAddress}:443 HTTP/1.1")
        socket.getOutputStream().apply {
            write("HTTP/1.1 200 Connection established\r\n\r\n".toByteArray(Charsets.US_ASCII))
            flush()
        }
        (origin.createSocket(socket, host, socket.port, true) as SSLSocket).use { tls ->
            tls.useClientMode = false
            tls.soTimeout = remaining(until)
            tls.startHandshake()
            val path = target.https204Uri().rawPath
            val request = "GET $path HTTP/1.1\r\nHost: $host\r\nConnection: close\r\n\r\n".toByteArray(Charsets.US_ASCII)
            tls.soTimeout = remaining(until)
            val actual = ByteArray(request.size)
            DataInputStream(tls.inputStream).readFully(actual)
            check(actual.contentEquals(request))
            tls.outputStream.apply {
                write("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".toByteArray(Charsets.US_ASCII))
                flush()
            }
        }
    }
}
