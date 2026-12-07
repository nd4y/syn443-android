package io.syn443.android

import android.os.Bundle
import android.os.SystemClock
import io.syn443.identity.AuthException
import io.syn443.identity.AuthFailure
import io.syn443.identity.AuthProtocol
import io.syn443.identity.Bootstrap
import io.syn443.identity.BoundedHttp
import io.syn443.identity.DeviceSession
import io.syn443.identity.Identity
import io.syn443.identity.IdentityExchange
import io.syn443.identity.IdentityScope
import io.syn443.identity.InstalledBootstrapEvidence
import io.syn443.identity.LocalTrialWitnessRequest
import io.syn443.identity.ProofKey
import io.syn443.identity.SessionReply
import io.syn443.identity.TrustedTime
import io.syn443.policy.Canonical
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.util.Base64
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory

internal class Ac26WitnessFixture(arguments: Bundle) {
    private val port = checkNotNull(arguments.getString("ac26Port")).toInt().also { require(it in 1024..65535) }
    val origin = "https://127.0.0.1:$port"
    private val adminChallenge = checkNotNull(arguments.getString("ac26Challenge"))
        .also { require(it.matches(Regex("[A-Za-z0-9_-]{43}"))) }
    private val factory = run {
        val encoded = checkNotNull(arguments.getString("ac26Certificate"))
        require(encoded.length in 1..4096)
        val certificate = CertificateFactory.getInstance("X.509")
            .generateCertificate(Base64.getDecoder().decode(encoded).inputStream())
        val trust = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null)
            setCertificateEntry("ac26-fixture", certificate)
        }
        val managers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(trust) }
        SSLContext.getInstance("TLS").apply { init(null, managers.trustManagers, null) }.socketFactory
    }

    fun verify(
        adminOrigin: String, actor: String, previewId: String, previewHash: String, device: String,
        adminKey: ProofKey, deviceKey: ProofKey, bootstrap: Bootstrap, installed: InstalledBootstrapEvidence,
        reviewRemainingMs: Long,
    ) {
        check(bootstrap.apiOrigin == origin && reviewRemainingMs in 1..180_000)
        val trialId = Identity.random()
        val requestId = Identity.random()
        val baselineHash = Identity.hash("synthetic AC26 baseline".toByteArray())
        val intent = buildJsonObject {
            put("domain", "syn443.local-trial-intent/v1")
            put("origin", adminOrigin)
            put("actor", actor)
            put("action", "configuration.local-trial.v1")
            put("requestId", requestId)
            put("trialId", trialId)
            put("previewId", previewId)
            put("previewHash", previewHash)
        }
        val intentHash = Identity.hash(Canonical.encode(intent).toByteArray())
        val prepare = Canonical.encode(buildJsonObject {
            put("Origin", adminOrigin)
            put("Actor", actor)
            put("RequestID", requestId)
            put("TrialID", trialId)
            put("PreviewID", previewId)
            put("PreviewHash", previewHash)
            put("Device", device)
            put("DeviceJKT", Identity.thumbprint(deviceKey.publicKey))
            put("BaselineHash", baselineHash)
            put("Bootstrap", buildJsonObject {
                put("serviceId", installed.serviceId)
                put("descriptorRevision", installed.descriptorRevision)
                put("descriptorHash", installed.descriptorHash)
                put("anchorHash", installed.anchorHash)
                put("serviceAuthority", installed.serviceAuthority)
            })
        }).toByteArray()
        val elapsed = SystemClock::elapsedRealtime
        val prepareStarted = elapsed()
        val prepareUrl = "$origin/ac26-fixture/prepare"
        val adminProof = Identity.proof(adminKey.publicKey, adminKey::sign, "POST", prepareUrl,
            System.currentTimeMillis() / 1000, adminChallenge, body = prepare)
        BoundedHttp().use { http ->
            val reply = try {
                http.exchange("POST", prepareUrl, mapOf("Authorization" to "DPoP $adminChallenge",
                    "DPoP" to adminProof, "Content-Type" to "application/json"), prepare,
                    timeoutMs = 5000, maxBody = 1024, factory = factory, maxRequestBody = 2048)
            } finally { prepare.fill(0) }
            check(reply.status == 200)
            val now = elapsed()
            val time = TrustedTime.observe(checkNotNull(reply.single("date")), 1, prepareStarted, now)
            val credentials = Identity.objectJSON(reply.body.toString(Charsets.UTF_8))
            check(credentials.keys == setOf("access", "nonce"))
            val access = credentials.getValue("access").jsonPrimitive.also { check(it.isString) }.content
            val nonce = credentials.getValue("nonce").jsonPrimitive.also { check(it.isString) }.content
            val session = SessionReply(DeviceSession(device, access, Identity.random(),
                time.upperMs + 120_000, time.upperMs + 180_000, 1, nonce), time,
                Identity.bootstrapAuthority(bootstrap), Identity.thumbprint(deviceKey.publicKey))
            val witness = LocalTrialWitnessRequest(trialId, device, intentHash, 11, baselineHash, 4, installed)
            var negativeControl = true
            var requestHash = ""
            val transport = IdentityExchange { method, url, headers, body, scope, maxBytes ->
                check(url == "$origin/v1/device/local-trial/witness")
                val bytes = checkNotNull(body)
                val sent = if (negativeControl) {
                    val wrong = bytes + byteArrayOf(' '.code.toByte())
                    val proof = try {
                        Identity.proof(deviceKey.publicKey, deviceKey::sign, method, url,
                            time.proofSecond(1, elapsed()), access, nonce, wrong, 1024)
                    } finally { wrong.fill(0) }
                    headers + ("DPoP" to proof)
                } else {
                    requestHash = Identity.hash(bytes)
                    headers
                }
                http.exchange(method, url, sent, bytes, scope, timeoutMs = 5000, maxBody = maxBytes,
                    factory = factory, maxRequestBody = 1024)
            }
            val protocol = AuthProtocol(bootstrap, deviceKey, transport, { 1 }, elapsed)
            val fence: (Int, Long) -> Unit = { boot, at -> check(boot == 1 && at - prepareStarted < reviewRemainingMs) }
            val refused = runCatching { protocol.localTrialWitness(witness, session, IdentityScope(), fence) }.exceptionOrNull()
            check(refused is AuthException && refused.reason == AuthFailure.ACCESS_DENIED)
            negativeControl = false
            val receipt = protocol.localTrialWitness(witness, session, IdentityScope(), fence)
            check(requestHash.isNotEmpty() && receipt.witnessId == requestHash)
        }
    }
}
