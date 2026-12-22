package io.syn443.android.vpn

import io.syn443.decision.NetworkMode
import io.syn443.health.Batch
import io.syn443.health.Failure
import io.syn443.health.NetworkProbe
import io.syn443.health.Outcome
import io.syn443.health.Probe
import io.syn443.health.Stage
import io.syn443.policy.CellularDetectionPolicy
import io.syn443.policy.Check
import java.net.InetAddress
import java.net.Proxy
import java.net.Socket
import java.net.URI
import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.atomic.AtomicBoolean

/** A fixed, policy-bound round using literal addresses and the normal TLS trust path. */
internal class CellularProbeRound(
    grant: CellularDetectionPolicy,
    private val bindPhysical: (Socket) -> Boolean,
    private val current: () -> Boolean,
    private val clock: () -> Long,
    private val admission: AdaptiveStartAdmission.Result,
) {
    private val endpoints = (listOf(grant.control) + grant.comparisons).associateBy { it.hostname }
    private val invalidated = AtomicBoolean(false)
    private val checks = endpoints.values.mapIndexed { index, endpoint ->
        Check("cellular-$index", "https_204",
            URI("https", null, endpoint.hostname, endpoint.port, endpoint.path, null, null).toASCIIString(),
            required = true)
    }
    private val controlPassed = AtomicBoolean(false)
    private val network = NetworkProbe(resolve = { host ->
        listOf(InetAddress.getByAddress(requireNotNull(endpoints[host]).addressBytes()))
    }, socketFactory = {
        if (!canOpenSocket()) unavailable()
        val socket = Socket(Proxy.NO_PROXY)
        var accepted = false
        try {
            // Android creates the kernel socket lazily. VpnService.protect
            // reads its descriptor directly, before Network.bindSocket would
            // materialize it. Query an option without changing it or dialing.
            socket.getReuseAddress()
            accepted = canOpenSocket() && bindPhysical(socket) && canOpenSocket()
        } catch (_: Exception) {
            accepted = false
        } finally {
            if (!accepted) runCatching { socket.close() }
        }
        if (!accepted) unavailable()
        socket
    }, verifyPeer = { host, cert ->
        val expected = requireNotNull(endpoints[host]).spkiSha256
        expected == null || MessageDigest.isEqual(MessageDigest.getInstance("SHA-256").digest(cert.publicKey.encoded),
            Base64.getUrlDecoder().decode(expected))
    })
    private val job = PolicyChecks.cellularJob(Probe { check, scope ->
        val now = clock()
        val isControl = check == checks.first()
        if (invalidated.get() || !admission.allowed || !current() || now < admission.observedAtMs ||
            (isControl && now > admission.latestStartMs) || (!isControl && !controlPassed.get()) ||
            now - admission.observedAtMs >= 9_000L) unavailable()
        val passed = network.run(check, scope)
        scope.requireActive()
        if (isControl && passed) controlPassed.set(true)
        passed
    })

    private fun canOpenSocket(): Boolean {
        if (invalidated.get() || !admission.allowed || !current()) return false
        val now = clock()
        return now >= admission.observedAtMs && now - admission.observedAtMs < 9_000L &&
            (controlPassed.get() || now <= admission.latestStartMs)
    }

    fun cancel() = job.cancel()

    fun run(): NetworkMode? {
        val batch = job.run(checks)
        if (invalidated.get() || !current() || clock() - admission.observedAtMs >= 9_000L) return null
        return classifyCellularRound(batch)
    }

    private fun unavailable(): Nothing {
        invalidated.set(true)
        throw IllegalStateException("cellular_probe_unavailable")
    }
}

internal fun classifyCellularRound(batch: Batch): NetworkMode? {
    val outcomes = batch.observations
    if (outcomes.size != 3 || outcomes.first().outcome != Outcome.PASS) return null
    val comparisons = outcomes.drop(1)
    if (comparisons.all { it.outcome == Outcome.PASS }) return NetworkMode.CELLULAR
    // Only attributable network failures before an HTTP response contribute.
    // TLS authentication, an unexpected status and local admission are ambiguous.
    if (comparisons.all {
            it.outcome == Outcome.FAIL && (it.stage == Stage.CONNECT &&
                it.failure in setOf(Failure.TIMEOUT, Failure.TRANSPORT) || it.stage == Stage.TLS && it.failure == Failure.TIMEOUT)
        }) return NetworkMode.CELLULAR_RESTRICTED
    return null
}
