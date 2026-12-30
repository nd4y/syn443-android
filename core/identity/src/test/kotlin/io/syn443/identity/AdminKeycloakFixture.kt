package io.syn443.identity

import io.syn443.identity.AdminIdentity.Companion.integer
import io.syn443.identity.AdminIdentity.Companion.text
import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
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

/** Explicit Actions-only JavaExec. No JUnit report, real credentials or persistent trust. */
object AdminKeycloakFixture {
    private const val BOOT = 1
    private const val GENERATION = 1L
    private const val PUBLICATION_CALLS = 48
    private enum class Stage {
        INPUT, CERTIFICATE, NEGATIVE_TLS, DESCRIPTOR, DISCOVERY, AUTHORIZATION, BROWSER, EXCHANGE,
        ASSURANCE, REFRESH, ROTATION, RETIREMENT,
        CONTROL_TLS, CONTROL_LIST, CONTROL_CARD, CONTROL_REFRESHED, CONTROL_REVOKED,
        CONTROL_CARD_DENIED, CONTROL_SCOPE_DENIED, POLICY,
        POLICY_INVENTORY, POLICY_PROTOCOL, POLICY_SAVE, POLICY_DRAFTS, POLICY_DRAFT,
        POLICY_PREVIEW, POLICY_POLL, POLICY_PUBLISH, POLICY_HISTORY,
        DEVICE_SETUP, DEVICE_FETCH, DEVICE_RECEIVE, DEVICE_ACTIVATE, DEVICE_REPORT, DEVICE_FINAL,
        DISCOVERY_HTTP, DISCOVERY_TYPE, DISCOVERY_JSON, DISCOVERY_NO_DATE, DISCOVERY_DATE,
        DISCOVERY_CLOCK, DISCOVERY_WIDTH, DISCOVERY_ISSUER, DISCOVERY_AUTH, DISCOVERY_TOKEN,
        DISCOVERY_JWKS, DISCOVERY_RS256, DISCOVERY_ES256, DISCOVERY_S256, JWKS_HTTP, JWKS_TYPE,
        JWKS_JSON, JWKS_NO_DATE, JWKS_DATE, JWKS_CLOCK, JWKS_KEYS, EXCHANGE_HTTP, EXCHANGE_TYPE,
        EXCHANGE_JSON, EXCHANGE_NO_DATE, EXCHANGE_DATE, EXCHANGE_CLOCK, EXCHANGE_CHALLENGE,
        EXCHANGE_NONCE, EXCHANGE_PAIR, EXCHANGE_TTL, EXCHANGE_ACCESS, EXCHANGE_ID, EXCHANGE_CNF,
        EXCHANGE_SCOPE, EXCHANGE_AUTH_TIME, EXCHANGE_HASH, EXCHANGE_EXPIRY, REFRESH_HTTP, REFRESH_TYPE,
        REFRESH_JSON, REFRESH_NO_DATE, REFRESH_DATE, REFRESH_CLOCK, REFRESH_CHALLENGE, REFRESH_NONCE,
        REFRESH_PAIR, REFRESH_TTL, REFRESH_ACCESS, REFRESH_ID, REFRESH_CNF, REFRESH_SCOPE,
        REFRESH_AUTH_TIME, REFRESH_HASH, REFRESH_EXPIRY
    }

    private enum class Endpoint(
        val http: Stage, val type: Stage, val json: Stage, val missingDate: Stage, val date: Stage, val clock: Stage
    ) {
        DISCOVERY(Stage.DISCOVERY_HTTP, Stage.DISCOVERY_TYPE, Stage.DISCOVERY_JSON,
            Stage.DISCOVERY_NO_DATE, Stage.DISCOVERY_DATE, Stage.DISCOVERY_CLOCK),
        JWKS(Stage.JWKS_HTTP, Stage.JWKS_TYPE, Stage.JWKS_JSON,
            Stage.JWKS_NO_DATE, Stage.JWKS_DATE, Stage.JWKS_CLOCK),
        EXCHANGE(Stage.EXCHANGE_HTTP, Stage.EXCHANGE_TYPE, Stage.EXCHANGE_JSON,
            Stage.EXCHANGE_NO_DATE, Stage.EXCHANGE_DATE, Stage.EXCHANGE_CLOCK),
        REFRESH(Stage.REFRESH_HTTP, Stage.REFRESH_TYPE, Stage.REFRESH_JSON,
            Stage.REFRESH_NO_DATE, Stage.REFRESH_DATE, Stage.REFRESH_CLOCK)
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
        val password: String, val otpSecret: String, val controlOrigin: String, val controlDer: ByteArray,
        val device: List<String>
    )

    private fun input(): Input {
        val raw = System.`in`.readNBytes(16_385)
        val fields = try {
            require(raw.size in 1..16_384)
            Policy.utf8(raw).replace("\r\n", "\n").removeSuffix("\n").split('\n')
        } finally {
            raw.fill(0)
        }
        require(fields.size == 15)
        val issuer = fields[0]
        val match = checkNotNull(Regex("""https://127[.]0[.]0[.]1:([1-9][0-9]{3,4})/realms/syn443-test""").matchEntire(issuer))
        require(match.groupValues[1].toInt() in 1024..65535)
        val ca = Base64.getDecoder().decode(fields[1])
        require(ca.size in 1..4096 && Base64.getEncoder().encodeToString(ca) == fields[1])
        for (index in 2..3) require(fields[index].length in 1..256 && fields[index].all { it.code in 33..126 })
        require(fields[4].length in 16..256 && fields[4].all { it.code in 32..126 })
        require(Regex("[A-Za-z0-9]{32}").matches(fields[5]))
        val api = checkNotNull(Regex("""https://127[.]0[.]0[.]1:([1-9][0-9]{3,4})""").matchEntire(fields[6]))
        require(api.groupValues[1].toInt() in 1024..65535 && api.groupValues[1] != match.groupValues[1])
        val controlDer = Base64.getDecoder().decode(fields[7])
        require(controlDer.size in 1..4096 && Base64.getEncoder().encodeToString(controlDer) == fields[7])
        require(!controlDer.contentEquals(ca))
        return Input(issuer, ca, fields[2], fields[3], fields[4], fields[5], fields[6], controlDer, fields.drop(8))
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

    private fun signedService(issuer: String, controlOrigin: String): () -> AdminDiscovery? {
        val root = ecKey()
        val anchor = TrustAnchor("fixture-root", Base64.getEncoder().encodeToString(root.public.encoded), 1)
        val now = System.currentTimeMillis() / 1000
        val descriptor = ServiceDescriptor(
            1, "syn443-client-bootstrap", 1, 1, "fixture-service",
            "https://device.example.invalid/realms/device", "syn443-android", "https://device-api.example.invalid",
            mapOf("publication" to Base64.getEncoder().encodeToString(ecKey().public.encoded)),
            now - 30, now - 30, now + 900, controlPanelOrigin = "https://console.example.invalid",
            adminBootstrap = AdminBootstrap(issuer, AdminBootstrap.CLIENT_ID, AdminBootstrap.AUDIENCE,
                controlOrigin, AdminBootstrap.ASSURANCE_ACR)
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

    // These checks only localize a failure. Never replace a reply or bypass the actual protocol,
    // even if an observation differs at a clock boundary. Keep only the fixed stage, not the body.
    private class Trace(val identity: AdminIdentity, val thumbprint: String) {
        var clock: TrustedTime? = null
        lateinit var issuer: AdminIssuerState
        lateinit var nonce: String
        var previous: AdminSession? = null
        var challenged = false
    }

    private fun Trace.inspect(endpoint: Endpoint, reply: Reply, started: Long, ended: Long, resume: Stage) {
        val refresh = endpoint == Endpoint.REFRESH
        val token = refresh || endpoint == Endpoint.EXCHANGE
        try {
            stage = endpoint.http
            val challenge = token && !challenged && reply.status in setOf(400, 401)
            check(reply.status == 200 || challenge)
            stage = endpoint.type
            check(reply.single("content-type")?.substringBefore(';')?.trim()?.lowercase() == "application/json")
            stage = endpoint.json
            check(reply.body.size in 1..65_536)
            val text = Policy.utf8(reply.body)
            val data = try {
                Identity.objectJSON(text)
            } catch (failure: Exception) {
                // A count from the rejected discovery document can only select a narrower label.
                // Neither this count nor any alternatively parsed data is accepted by the client.
                if (endpoint == Endpoint.DISCOVERY &&
                    runCatching { Canonical.json.parseToJsonElement(text).jsonObject.size > 64 }.getOrDefault(false)) {
                    stage = Stage.DISCOVERY_WIDTH
                }
                throw failure
            }
            when (endpoint) {
                Endpoint.DISCOVERY -> checkDiscovery(data, identity.metadata.issuer)
                Endpoint.JWKS -> {
                    stage = Stage.JWKS_KEYS
                    Identity.rsaKeys(text)
                }
                Endpoint.EXCHANGE, Endpoint.REFRESH -> if (challenge) {
                    stage = if (refresh) Stage.REFRESH_CHALLENGE else Stage.EXCHANGE_CHALLENGE
                    check(data["error"]?.text() == "use_dpop_nonce")
                    stage = if (refresh) Stage.REFRESH_NONCE else Stage.EXCHANGE_NONCE
                    val value = checkNotNull(reply.single("dpop-nonce"))
                    check(value.length in 1..256 && value.all { it.code in 33..126 })
                    challenged = true
                }
            }
            stage = if ("date" in reply.headers) endpoint.date else endpoint.missingDate
            val date = checkNotNull(reply.single("date"))
            TrustedTime.observe(date, BOOT, started, ended)
            stage = endpoint.clock
            val observed = TrustedTime.observe(date, BOOT, started, ended, clock)
            clock = observed
            if (token && !challenge) checkToken(data, observed, refresh)
            stage = resume
        } catch (_: Exception) {
            // Preserve the probe stage for the caller's own AdminFailure. Never expose an exception.
        }
    }

    private fun checkDiscovery(data: JsonObject, issuer: String) {
        val oidc = issuer + "/protocol/openid-connect"
        stage = Stage.DISCOVERY_ISSUER
        check(data.getValue("issuer").text() == issuer)
        stage = Stage.DISCOVERY_AUTH
        check(data.getValue("authorization_endpoint").text() == "$oidc/auth")
        stage = Stage.DISCOVERY_TOKEN
        check(data.getValue("token_endpoint").text() == "$oidc/token")
        stage = Stage.DISCOVERY_JWKS
        check(data.getValue("jwks_uri").text() == "$oidc/certs")
        fun supports(marker: Stage, name: String, expected: String) {
            stage = marker
            val values = data.getValue(name).jsonArray.map { it.text() }
            check(values.size in 1..32 && values.distinct().size == values.size && expected in values)
        }
        supports(Stage.DISCOVERY_RS256, "id_token_signing_alg_values_supported", "RS256")
        supports(Stage.DISCOVERY_ES256, "dpop_signing_alg_values_supported", "ES256")
        supports(Stage.DISCOVERY_S256, "code_challenge_methods_supported", "S256")
    }

    private fun Trace.checkToken(data: JsonObject, observed: TrustedTime, refresh: Boolean) {
        val prior = previous
        stage = if (refresh) Stage.REFRESH_PAIR else Stage.EXCHANGE_PAIR
        check(data.getValue("token_type").text() == "DPoP")
        val access = data.getValue("access_token").text()
        val rotating = data.getValue("refresh_token").text()
        check(access.length in 24..16_384 && rotating.length in 24..16_384 && access != rotating &&
            access.all { it.code in 33..126 } && rotating.all { it.code in 33..126 })
        check(Identity.form(linkedMapOf("grant_type" to "refresh_token", "client_id" to AdminBootstrap.CLIENT_ID,
            "refresh_token" to rotating)).toByteArray().size <= 8192)
        check(prior == null || access != prior.accessToken && rotating != prior.refreshToken)
        stage = if (refresh) Stage.REFRESH_TTL else Stage.EXCHANGE_TTL
        val expires = data.getValue("expires_in").integer()
        check(expires in 1..600 && data.getValue("refresh_expires_in").integer() in 1..86_400)
        stage = if (refresh) Stage.REFRESH_ID else Stage.EXCHANGE_ID
        val id = data["id_token"]?.text()
        val principal = try {
            identity.tokens(id, access, issuer.keys, thumbprint, nonce,
                observed.window(BOOT, observed.elapsedMs), !refresh, prior?.subject)
        } catch (failure: Exception) {
            // Only literal tags from the local AdminIdentity.tokens call sites are permitted.
            // If symbols are absent or move, retain the generic verification category.
            val line = failure.stackTrace.firstOrNull {
                it.className == "io.syn443.identity.AdminIdentity" && it.methodName == "tokens"
            }?.lineNumber ?: -1
            stage = when (line) {
                82, 83, 104 -> if (refresh) Stage.REFRESH_CNF else Stage.EXCHANGE_CNF
                84, 85 -> if (refresh) Stage.REFRESH_SCOPE else Stage.EXCHANGE_SCOPE
                in 88..92 -> if (refresh) Stage.REFRESH_ID else Stage.EXCHANGE_ID
                in 94..98 -> if (refresh) Stage.REFRESH_AUTH_TIME else Stage.EXCHANGE_AUTH_TIME
                in 100..103 -> if (refresh) Stage.REFRESH_HASH else Stage.EXCHANGE_HASH
                else -> if (refresh) Stage.REFRESH_ACCESS else Stage.EXCHANGE_ACCESS
            }
            throw failure
        }
        stage = if (refresh) Stage.REFRESH_EXPIRY else Stage.EXCHANGE_EXPIRY
        val expiry = Math.multiplyExact(principal.accessExpiresSeconds, 1000L)
        check(expiry >= Math.addExact(observed.lowerMs, (expires - 1) * 1000L) &&
            expiry <= Math.addExact(observed.upperMs, (expires + 1) * 1000L))
        stage = if (refresh) Stage.REFRESH_SCOPE else Stage.EXCHANGE_SCOPE
        data["scope"]?.let {
            val claims = Identity.objectJSON(Policy.utf8(Policy.decode64(access.split('.')[1])))
            check(AdminIdentity.scope(it.text()) == AdminIdentity.scope(claims.getValue("scope").text()))
        }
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

        stage = Stage.CONTROL_TLS
        val controlFactory = trust(input.controlDer)
        val endpointUrl = input.controlOrigin + "/v1/control/action"
        // Neither the JVM default nor the independent issuer CA is an API trust root.
        for (roots in listOf(SSLSocketFactory.getDefault() as SSLSocketFactory, factory)) {
            val denied = runCatching { http.exchange("GET", endpointUrl, factory = roots) }.exceptionOrNull()
            check(denied is DeliveryException && denied.reason == DeliveryFailure.TLS)
        }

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
        val source = signedService(input.issuer, input.controlOrigin)
        val trace = Trace(checkNotNull(source()).identity(), thumbprint)
        var controlCalls = 0
        var policyCalls = 0
        var expectedAction: String? = null
        val transport = IdentityExchange { method, url, headers, body, scope, limit ->
            calls++
            if (url == endpointUrl) {
                val expectedStages = listOf(Stage.CONTROL_LIST, Stage.CONTROL_CARD, Stage.CONTROL_REFRESHED,
                    Stage.CONTROL_REVOKED, Stage.CONTROL_CARD_DENIED, Stage.CONTROL_SCOPE_DENIED)
                val action = expectedAction
                val requestLimit = if (action == null || stage == Stage.POLICY_PROTOCOL) 8192 else 262_144
                check(method == "POST" && body != null && body.size in 1..requestLimit)
                val common = setOf("Content-Type", "Cache-Control", "Authorization", "DPoP")
                if (action == null) {
                    check(controlCalls < expectedStages.size && expectedStages[controlCalls] == stage)
                    val cardRead = stage == Stage.CONTROL_CARD || stage == Stage.CONTROL_CARD_DENIED
                    check(limit == if (cardRead) 524_288 else 32_768)
                    check(headers.keys == common)
                    controlCalls++
                } else {
                    check(controlCalls == 2 && policyCalls < PUBLICATION_CALLS)
                    val envelope = AdminLayerJson.document(Policy.utf8(body)).root.jsonObject
                    check(envelope.getValue("action").text() == action)
                    check(limit == if (stage == Stage.POLICY_PROTOCOL) 4096 else 524_288)
                    if (stage == Stage.POLICY_POLL) {
                        val review = "X-SYN443-Configuration-Review"
                        check(headers.keys == common + review && headers[review] == "reasons")
                    } else check(headers.keys == common)
                    policyCalls++
                    expectedAction = null
                }
                check(headers["Authorization"]?.startsWith("DPoP ") == true && !headers["DPoP"].isNullOrEmpty())
                return@IdentityExchange http.exchange(method, url, headers, body, scope, maxBody = limit,
                    factory = controlFactory, maxRequestBody = requestLimit)
            }
            require(limit == 65_536 && headers.keys.none { it.equals("Authorization", ignoreCase = true) })
            val endpoint = when (url) {
                discovery -> Endpoint.DISCOVERY
                "$oidc/certs" -> Endpoint.JWKS
                "$oidc/token" -> if (trace.previous == null) Endpoint.EXCHANGE else Endpoint.REFRESH
                else -> error("unexpected endpoint")
            }
            when (endpoint) {
                Endpoint.DISCOVERY, Endpoint.JWKS -> require(method == "GET" && body == null && "DPoP" !in headers)
                Endpoint.EXCHANGE, Endpoint.REFRESH -> require(method == "POST" && body != null && !headers["DPoP"].isNullOrEmpty())
            }
            val resume = stage
            stage = endpoint.http
            val started = elapsed()
            val reply = http.exchange(method, url, headers, body, scope, maxBody = limit, factory = factory)
            trace.inspect(endpoint, reply, started, elapsed(), resume)
            reply
        }
        val client = AdminProtocol.fromDiscovery(source, key, transport, { BOOT }, ::elapsed)
        stage = Stage.DISCOVERY
        val issuer = client.discover(IdentityScope())
        check(calls == 2 && issuer.keys.isNotEmpty() && issuer.keyThumbprint == thumbprint)
        stage = Stage.AUTHORIZATION
        val pending = client.newPending(GENERATION)
        trace.issuer = issuer
        trace.clock = issuer.time
        trace.nonce = pending.nonce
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
        stage = Stage.CONTROL_LIST
        checkInventory(client, first, available = true)
        stage = Stage.CONTROL_CARD
        val card = client.deviceConfiguration(AdminKeycloakPublication.DEVICE, first, IdentityScope(), includeReportExpiry = true)
        check(card.device == AdminKeycloakPublication.DEVICE && card.state == "unassigned" && card.revision == 0L)
        check(card.policyRevision == 0L && card.activation?.state == "not_issued")
        check(controlCalls == 2)

        stage = Stage.POLICY
        val device = AdminDeviceDelivery(input.issuer, input.controlOrigin, controlFactory, ::elapsed, input.device) { step ->
            stage = when (step) {
                "device_setup" -> Stage.DEVICE_SETUP
                "device_fetch" -> Stage.DEVICE_FETCH
                "device_receive" -> Stage.DEVICE_RECEIVE
                "device_activate" -> Stage.DEVICE_ACTIVATE
                "device_report" -> Stage.DEVICE_REPORT
                "device_final" -> Stage.DEVICE_FINAL
                else -> error("unexpected device stage")
            }
        }
        AdminKeycloakPublication.exercise(client, first, input.controlOrigin, ::elapsed, device) { action ->
            check(expectedAction == null)
            stage = when (action) {
                "configuration.inventory.get" -> Stage.POLICY_INVENTORY
                "configuration.protocol.get" -> Stage.POLICY_PROTOCOL
                "configuration.layers.draft.put" -> Stage.POLICY_SAVE
                "configuration.layers.drafts.list" -> Stage.POLICY_DRAFTS
                "configuration.layers.draft.get" -> Stage.POLICY_DRAFT
                "configuration.preview.request" -> Stage.POLICY_PREVIEW
                "configuration.request.get" -> Stage.POLICY_POLL
                "configuration.publish" -> Stage.POLICY_PUBLISH
                "configuration.history.get" -> Stage.POLICY_HISTORY
                else -> error("unexpected control action")
            }
            expectedAction = action
        }
        check(policyCalls == PUBLICATION_CALLS && expectedAction == null && controlCalls == 2)
        device.verifyComplete()
        stage = Stage.REFRESH
        trace.previous = first
        trace.clock = first.time
        trace.challenged = false
        val beforeRefresh = calls
        val next = client.refresh(first, issuer, IdentityScope())
        stage = Stage.ROTATION
        check(calls - beforeRefresh in 1..2)
        check(first.accessToken != next.accessToken && first.refreshToken != next.refreshToken)
        check(first.subject == next.subject && first.authority == next.authority && first.family === next.family)
        check(next.sessionUntilElapsedMs <= first.sessionUntilElapsedMs && next.accessUntilElapsedMs > elapsed())
        checkAccess(next, issuer, input, thumbprint, elapsed(), authenticatedAt)
        stage = Stage.CONTROL_REFRESHED
        checkInventory(client, next, available = true, desiredRevision = 3)
        stage = Stage.CONTROL_REVOKED
        checkInventory(client, next, available = false)
        check(controlCalls == 4)
        // The operator retains an unrelated template scope. The previous card
        // must immediately disappear, including when requested by its exact ID.
        stage = Stage.CONTROL_CARD_DENIED
        val deniedCard = runCatching {
            client.deviceConfiguration(AdminKeycloakPublication.DEVICE, next, IdentityScope(), includeReportExpiry = true)
        }.exceptionOrNull()
        check(deniedCard is AdminException && deniedCard.reason == AdminFailure.ACCESS_DENIED)
        check(controlCalls == 5 && next.available())
        // With the final, unrelated grant withdrawn the inventory itself is
        // forbidden even though the same OIDC session is still valid.
        stage = Stage.CONTROL_SCOPE_DENIED
        val deniedList = runCatching {
            client.listDevices("", next, IdentityScope(), includeReportExpiry = true)
        }.exceptionOrNull()
        check(deniedList is AdminException && deniedList.reason == AdminFailure.ACCESS_DENIED)
        check(controlCalls == 6)

        stage = Stage.RETIREMENT
        check(!first.available() && next.available())
        val afterRefresh = calls
        val replay = runCatching { client.refresh(first, issuer, IdentityScope()) }.exceptionOrNull()
        check(replay is AdminException && replay.reason == AdminFailure.REAUTHENTICATE)
        check(calls == afterRefresh && next.available())
        client.logout(next)
        check(calls == afterRefresh && !next.available())
    }

    private fun checkInventory(client: AdminProtocol, session: AdminSession, available: Boolean,
                               desiredRevision: Long = 0L) {
        val page = client.listDevices("", session, IdentityScope(), includeReportExpiry = true)
        check(page.reportExpiry && page.observedAtMs > 0L && page.next.isEmpty())
        if (!available) {
            check(page.devices.isEmpty())
            return
        }
        val only = page.devices.single()
        check(only.device == AdminKeycloakPublication.DEVICE && only.policyRevision == desiredRevision)
        check(only.desiredRevision == desiredRevision)
        if (desiredRevision == 0L) {
            check(only.report.state == "not_issued" && only.reportValidUntilMs == null)
        } else {
            check(only.report.state == "reported" && only.report.outcome == "committed")
            check(only.report.activePolicyRevision == desiredRevision && only.report.policyRevision == desiredRevision)
            check(only.report.receivedAtMs in 1..page.observedAtMs)
            check(checkNotNull(only.reportValidUntilMs) > page.observedAtMs)
        }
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
        val confirmation = claims.getValue("cnf").jsonObject
        check(confirmation.keys == setOf("jkt", "kc-jkt-type"))
        check(confirmation.getValue("jkt").text() == thumbprint && confirmation.getValue("kc-jkt-type").text() == "DPoP")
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
