package io.syn443.identity

import io.syn443.identity.AdminIdentity.Companion.integer
import io.syn443.identity.AdminIdentity.Companion.text
import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import kotlin.system.exitProcess

/** Explicit Actions-only JavaExec. No JUnit report, device credentials or persistent trust. */
object AdminKeycloakFixture {
    private const val BOOT = 1
    private const val GENERATION = 1L
    private enum class Stage {
        INPUT, CERTIFICATE, NEGATIVE_TLS, DESCRIPTOR, DISCOVERY, AUTHORIZATION, BROWSER,
        EXCHANGE, ASSURANCE, REFRESH, ROTATION, RETIREMENT
    }

    private var stage = Stage.INPUT

    @JvmStatic fun main(args: Array<String>) {
        try {
            check(args.isEmpty() && System.getenv("GITHUB_ACTIONS") == "true")
            val input = input()
            BoundedHttp().use { exercise(input, it) }
            println("Native administrator HTTPS discovery, OTP, DPoP exchange and refresh passed")
        } catch (failure: Throwable) {
            val suffix = if (failure is AdminException) "_" + failure.reason.name else ""
            println("Native administrator HTTPS failed at " + stage.name.lowercase() + suffix)
            exitProcess(1)
        }
    }

    private class Input(
        val issuer: String, val caDer: ByteArray, val username: String, val userId: String,
        val password: String, val otpSecret: String
    )

    private fun input(): Input {
        val raw = System.`in`.readNBytes(16_385)
        val fields = try {
            require(raw.size in 1..16_384)
            Policy.utf8(raw).replace("\r\n", "\n").removeSuffix("\n").split('\n')
        } finally {
            raw.fill(0)
        }
        require(fields.size == 6)
        val issuer = fields[0]
        val match = checkNotNull(Regex("""https://127[.]0[.]0[.]1:([1-9][0-9]{3,4})/realms/syn443-test""").matchEntire(issuer))
        require(match.groupValues[1].toInt() in 1024..65535)
        val ca = Base64.getDecoder().decode(fields[1])
        require(ca.size in 1..8192 && Base64.getEncoder().encodeToString(ca) == fields[1])
        for (index in 2..3) require(fields[index].length in 1..256 && fields[index].all { it.code in 33..126 })
        require(fields[4].length in 16..256 && fields[4].all { it.code in 32..126 })
        require(Regex("[A-Za-z0-9]{32}").matches(fields[5]))
        return Input(issuer, ca, fields[2], fields[3], fields[4], fields[5])
    }

    private fun trust(caDer: ByteArray): SSLSocketFactory {
        val ca = CertificateFactory.getInstance("X.509").generateCertificate(caDer.inputStream()) as X509Certificate
        require(ca.encoded.contentEquals(caDer) && ca.basicConstraints >= 0)
        ca.checkValidity()
        val roots = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setCertificateEntry("temporary-issuer", ca)
        }
        val trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(roots) }
        return SSLContext.getInstance("TLS").apply { init(null, trust.trustManagers, null) }.socketFactory
    }

    private fun ecKey(): KeyPair = KeyPairGenerator.getInstance("EC").apply {
        initialize(ECGenParameterSpec("secp256r1"))
    }.generateKeyPair()

    private fun sign(key: KeyPair, input: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
        initSign(key.private)
        update(input)
        sign()
    }

    private fun signedService(issuer: String): () -> AdminDiscovery? {
        val root = ecKey()
        val anchor = TrustAnchor("fixture-root", Base64.getEncoder().encodeToString(root.public.encoded), 1)
        val now = System.currentTimeMillis() / 1000
        val descriptor = ServiceDescriptor(
            1, "syn443-client-bootstrap", 1, 1, "fixture-service",
            "https://device.example.invalid/realms/device", "syn443-android", "https://device-api.example.invalid",
            mapOf("publication" to Base64.getEncoder().encodeToString(ecKey().public.encoded)),
            now - 30, now - 30, now + 900, controlPanelOrigin = "https://console.example.invalid",
            adminBootstrap = AdminBootstrap(issuer, AdminBootstrap.CLIENT_ID, AdminBootstrap.AUDIENCE,
                "https://control.example.invalid", AdminBootstrap.ASSURANCE_ACR)
        )
        val header = """{"alg":"ES256","kid":"${anchor.id}","typ":"syn443-bootstrap+jws"}"""
        val payload = Canonical.encode(Canonical.parse(Canonical.json.encodeToString(descriptor)))
        val message = Identity.encode(header.toByteArray()) + "." + Identity.encode(payload.toByteArray())
        val signed = message + "." + Identity.encode(Identity.derToRaw(sign(root, message.toByteArray(Charsets.US_ASCII))))
        val manifest = BootstrapTrust.serviceManifest(BootstrapTrust.SERVICE_PREFIX + signed)
        val floor = BootstrapTrust.descriptor(manifest, anchor, ServiceFloor(), now).second
        val expected = Bootstrap(descriptor.serviceId, descriptor.issuer, descriptor.clientId, descriptor.apiOrigin,
            descriptor.roots, controlPanelOrigin = descriptor.controlPanelOrigin)
        return { BootstrapTrust.adminDiscovery(manifest, anchor, floor, expected, System.currentTimeMillis() / 1000) }
    }

    private fun exercise(input: Input, http: BoundedHttp) {
        stage = Stage.CERTIFICATE
        val factory = trust(input.caDer)
        val discovery = input.issuer + "/.well-known/openid-configuration"
        val oidc = input.issuer + "/protocol/openid-connect"
        stage = Stage.NEGATIVE_TLS
        // The JVM's default trust store must reject the same endpoint, before any credential is sent.
        val rejected = runCatching { http.exchange("GET", discovery) }.exceptionOrNull()
        check(rejected is DeliveryException && rejected.reason == DeliveryFailure.TLS)

        stage = Stage.DESCRIPTOR
        val proof = ecKey()
        val key = object : ProofKey {
            override val publicKey = proof.public as ECPublicKey
            override fun sign(input: ByteArray) = AdminKeycloakFixture.sign(proof, input)
        }
        val thumbprint = Identity.thumbprint(key.publicKey)
        val start = System.nanoTime()
        fun elapsed() = (System.nanoTime() - start) / 1_000_000L
        var calls = 0
        val transport = IdentityExchange { method, url, headers, body, scope, limit ->
            calls++
            require(limit == 65_536 && headers.keys.none { it.equals("Authorization", ignoreCase = true) })
            when (url) {
                discovery, "$oidc/certs" -> require(method == "GET" && body == null && "DPoP" !in headers)
                "$oidc/token" -> require(method == "POST" && body != null && !headers["DPoP"].isNullOrEmpty())
                else -> error("unexpected endpoint")
            }
            http.exchange(method, url, headers, body, scope, maxBody = limit, factory = factory)
        }
        val client = AdminProtocol.fromDiscovery(signedService(input.issuer), key, transport, { BOOT }, ::elapsed)
        stage = Stage.DISCOVERY
        val issuer = client.discover(IdentityScope())
        check(calls == 2 && issuer.keys.isNotEmpty() && issuer.keyThumbprint == thumbprint)
        stage = Stage.AUTHORIZATION
        val pending = client.newPending(GENERATION)
        val authorization = client.authorization(pending, GENERATION)
        check(authorization.startsWith("$oidc/auth?"))
        stage = Stage.BROWSER
        val callback = AdminKeycloakBrowser.login(input.issuer, input.caDer, authorization,
            input.username, input.password, input.otpSecret)
        stage = Stage.EXCHANGE
        val first = client.exchangeCallback(callback, pending, GENERATION, issuer, IdentityScope())
        check(calls in 3..4 && first.available())
        stage = Stage.ASSURANCE
        val authenticatedAt = checkNotNull(checkAccess(first, issuer, input, thumbprint, elapsed()))
        stage = Stage.REFRESH
        val beforeRefresh = calls
        val next = client.refresh(first, issuer, IdentityScope())
        stage = Stage.ROTATION
        check(calls - beforeRefresh in 1..2)
        check(first.accessToken != next.accessToken && first.refreshToken != next.refreshToken)
        check(first.subject == next.subject && first.authority == next.authority && first.family === next.family)
        check(next.sessionUntilElapsedMs <= first.sessionUntilElapsedMs && next.accessUntilElapsedMs > elapsed())
        checkAccess(next, issuer, input, thumbprint, elapsed(), authenticatedAt)
        stage = Stage.RETIREMENT
        check(!first.available() && next.available())
        val afterRefresh = calls
        val replay = runCatching { client.refresh(first, issuer, IdentityScope()) }.exceptionOrNull()
        check(replay is AdminException && replay.reason == AdminFailure.REAUTHENTICATE)
        check(calls == afterRefresh && next.available())
        client.logout(next)
        check(calls == afterRefresh && !next.available())
    }

    /** Independently verify the signature before checking the Keycloak-specific assurance claims. */
    private fun checkAccess(
        session: AdminSession, issuer: AdminIssuerState, input: Input, thumbprint: String,
        elapsed: Long, previousAuth: Long? = null
    ): Long? {
        check(session.subject == input.userId && session.keyThumbprint == thumbprint)
        val parts = session.accessToken.split('.')
        check(parts.size == 3)
        val header = Identity.objectJSON(Policy.utf8(Policy.decode64(parts[0])))
        check(header.getValue("alg").text() == "RS256")
        val key = issuer.keys.getValue(header.getValue("kid").text())
        check(Signature.getInstance("SHA256withRSA").run {
            initVerify(key)
            update((parts[0] + "." + parts[1]).toByteArray(Charsets.US_ASCII))
            verify(Policy.decode64(parts[2]))
        })
        val claims = Identity.objectJSON(Policy.utf8(Policy.decode64(parts[1])))
        check(claims.getValue("iss").text() == input.issuer && claims.getValue("sub").text() == input.userId)
        check(claims.getValue("azp").text() == AdminBootstrap.CLIENT_ID)
        val audience = claims.getValue("aud")
        val audiences = if (audience is JsonArray) audience.map { it.text() } else listOf(audience.text())
        check(AdminBootstrap.AUDIENCE in audiences && audiences.none { it == "syn443-api" || it == "syn443-android" })
        check(claims.getValue("cnf").jsonObject.getValue("jkt").text() == thumbprint)
        val scopes = AdminIdentity.scope(claims.getValue("scope").text())
        check(scopes.containsAll(setOf("openid", "syn443.control")) && "offline_access" !in scopes)
        val authenticated = claims["auth_time"]?.integer()
        if (previousAuth == null) {
            check(claims.getValue("acr").text() == AdminBootstrap.ASSURANCE_ACR)
            val methods = claims.getValue("amr").jsonArray.map { it.text() }
            check(methods.size in 1..16 && methods.distinct().size == methods.size && "otp" in methods)
            val time = session.time.window(BOOT, elapsed)
            val signed = Math.multiplyExact(checkNotNull(authenticated), 1000L)
            check(signed in (time.upperMs - 600_000 + 1)..(time.lowerMs + 30_000))
        } else {
            // A refresh may omit the authentication time, but cannot create a new MFA event.
            check(authenticated == null || authenticated in 1L..previousAuth)
        }
        return authenticated
    }
}
