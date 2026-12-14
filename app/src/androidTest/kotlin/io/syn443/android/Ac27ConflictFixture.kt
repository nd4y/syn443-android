package io.syn443.android

import android.os.Bundle
import android.os.SystemClock
import io.syn443.identity.AdminBootstrap
import io.syn443.identity.BoundedHttp
import io.syn443.identity.Identity
import io.syn443.identity.IdentityExchange
import io.syn443.identity.ProofKey
import io.syn443.policy.Canonical
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.io.Closeable
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.util.Base64
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory

/** Only the synthetic OIDC bootstrap is routed through fixture endpoints.
 * Control requests keep their original URI, DPoP headers and exact body. */
internal class Ac27ConflictFixture(arguments: Bundle) : Closeable {
    init {
        require(BuildConfig.DEBUG && android.os.Build.HARDWARE in setOf("ranchu", "goldfish"))
        require(android.os.Build.VERSION.SDK_INT == 35)
    }

    private val port = checkNotNull(arguments.getString("ac27Port")).toInt().also { require(it in 1024..65535) }
    private val origin = "https://127.0.0.1:$port"
    private val issuer = checkNotNull(arguments.getString("ac27Issuer"))
        .also { require(it.matches(Regex("https://127\\.0\\.0\\.1:[0-9]{4,5}/realms/admin"))) }
    val device = checkNotNull(arguments.getString("ac27Device"))
        .also { require(it.matches(Regex("[A-Za-z0-9_-]{8,64}"))) }
    val code = checkNotNull(arguments.getString("ac27Code"))
        .also { require(it.matches(Regex("[A-Za-z0-9_-]{43}"))) }
    private val challenge = checkNotNull(arguments.getString("ac27Challenge"))
        .also { require(it != code && it.matches(Regex("[A-Za-z0-9_-]{43}"))) }
    val metadata = AdminBootstrap(issuer, AdminBootstrap.CLIENT_ID, AdminBootstrap.AUDIENCE, origin, AdminBootstrap.ASSURANCE_ACR)

    private val factory = run {
        val encoded = checkNotNull(arguments.getString("ac27Certificate"))
        require(encoded.length in 1..4096)
        val certificate = CertificateFactory.getInstance("X.509")
            .generateCertificate(Base64.getDecoder().decode(encoded).inputStream())
        val trust = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null)
            setCertificateEntry("ac27-fixture", certificate)
        }
        val managers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(trust) }
        SSLContext.getInstance("TLS").apply { init(null, managers.trustManagers, null) }.socketFactory
    }
    private val http = BoundedHttp()

    val elapsed = SystemClock::elapsedRealtime

    fun exchange(pendingNonce: () -> String): IdentityExchange = IdentityExchange { method, url, headers, body, scope, maxBytes ->
        val oidc = "$issuer/protocol/openid-connect"
        when (url) {
            "$origin/v1/control/action" -> {
                check(method == "POST" && headers.keys.none { it.equals("Origin", true) })
                check(headers.getValue("Authorization").startsWith("DPoP "))
                http.exchange(method, url, headers, body, scope, maxBody = maxBytes, factory = factory, maxRequestBody = 262_144)
            }
            "$issuer/.well-known/openid-configuration", "$oidc/certs" -> {
                check(method == "GET" && body == null && headers.keys.none { it.equals("Authorization", true) })
                val path = if (url.endsWith("/certs")) "jwks" else "discovery"
                http.exchange(method, "$origin/ac27-fixture/$path", scope = scope, maxBody = maxBytes, factory = factory)
            }
            "$oidc/token" -> {
                check(method == "POST" && body != null && body.size in 1..8192)
                val request = Canonical.encode(buildJsonObject {
                    put("nonce", pendingNonce())
                    put("form", body.toString(Charsets.UTF_8))
                }).toByteArray(Charsets.UTF_8)
                try {
                    http.exchange(method, "$origin/ac27-fixture/session",
                        mapOf("Authorization" to "DPoP $challenge", "DPoP" to headers.getValue("DPoP"),
                            "Content-Type" to "application/json"), request, scope, maxBody = maxBytes,
                        factory = factory, maxRequestBody = 16_384)
                } finally {
                    request.fill(0)
                }
            }
            else -> error("Unexpected AC27 fixture origin or path")
        }
    }

    fun finish(key: ProofKey) {
        val url = "$origin/ac27-fixture/finish"
        val body = "{}".toByteArray(Charsets.UTF_8)
        val proof = Identity.proof(key.publicKey, key::sign, "POST", url, System.currentTimeMillis() / 1000, challenge, body = body)
        val reply = http.exchange("POST", url, mapOf("Authorization" to "DPoP $challenge", "DPoP" to proof,
            "Content-Type" to "application/json"), body, maxBody = 1024, factory = factory)
        check(reply.status == 204)
    }

    override fun close() = http.close()
}
