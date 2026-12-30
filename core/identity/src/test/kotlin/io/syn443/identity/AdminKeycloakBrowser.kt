package io.syn443.identity

import io.syn443.policy.Policy
import java.io.ByteArrayOutputStream
import java.net.CookieManager
import java.net.CookiePolicy
import java.net.URI
import java.net.URLDecoder
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.ByteBuffer
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Duration
import java.util.concurrent.TimeUnit
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.TrustManagerFactory

/** One synthetic browser session for the ephemeral Actions realm. Never dispatch the app callback. */
internal object AdminKeycloakBrowser {
    fun login(
        issuer: String, caDer: ByteArray, authorization: String,
        username: String, password: String, otpSecret: String
    ): String = try {
        require(System.getenv("GITHUB_ACTIONS") == "true")
        require(issuer.matches(Regex("https://127[.]0[.]0[.]1:[1-9][0-9]{3,4}/realms/syn443-test")))
        require(URI(issuer).port in 1024..65535)
        require(username.length in 1..256 && username.all { it.code in 33..126 })
        require(password.length in 16..256 && password.all { it.code in 32..126 })
        require(otpSecret.matches(Regex("[A-Za-z0-9]{32}")))
        val start = endpoint(authorization, "$issuer/protocol/openid-connect/auth")
        val params = query(start)
        require(params.size == 11 && params["client_id"] == AdminBootstrap.CLIENT_ID &&
            params["redirect_uri"] == AdminBootstrap.CALLBACK && params["response_type"] == "code" &&
            params["scope"] == AdminBootstrap.SCOPE && params["acr_values"] == AdminBootstrap.ASSURANCE_ACR &&
            params["max_age"] == "300" && params["code_challenge_method"] == "S256")
        for (key in listOf("state", "nonce", "code_challenge", "dpop_jkt")) {
            require(AdminIdentity.digest(params.getValue(key)))
        }

        val cookies = CookieManager(null, CookiePolicy.ACCEPT_ORIGINAL_SERVER)
        try {
            val client = browser(caDer, cookies)
            val login = exchange(client, start)
            val challenge = exchange(client, form(login, "kc-form-login", issuer),
                mapOf("username" to username, "password" to password, "credentialId" to ""))
            // As in the Go assurance fixture, an empty submission must return another OTP form.
            val retry = exchange(client, form(challenge, "kc-otp-login-form", issuer), mapOf("otp" to ""))
            val location = exchange(client, form(retry, "kc-otp-login-form", issuer),
                mapOf("otp" to otp(otpSecret)), redirect = true)
            val reply = query(endpoint(location, AdminBootstrap.CALLBACK))
            require(reply.keys.all { it in setOf("code", "iss", "state", "session_state") })
            require(reply["state"] == params["state"] && reply["iss"] == issuer &&
                reply.getValue("code").length in 1..4096)
            location
        } finally {
            cookies.cookieStore.removeAll()
        }
    } catch (failure: Throwable) {
        if (failure is InterruptedException) Thread.currentThread().interrupt()
        // The JVM may include the URL or form contents in an exception message or nested cause.
        throw IllegalStateException("admin_keycloak_browser_failed")
    }

    private fun browser(caDer: ByteArray, cookies: CookieManager): HttpClient {
        require(caDer.size in 1..8192)
        val ca = CertificateFactory.getInstance("X.509").generateCertificate(caDer.inputStream()) as X509Certificate
        require(ca.basicConstraints >= 0 && ca.encoded.contentEquals(caDer))
        ca.checkValidity()
        val trust = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setCertificateEntry("fixture", ca)
        }
        val managers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(trust) }
        val tls = SSLContext.getInstance("TLS").apply { init(emptyArray(), managers.trustManagers, null) }
        return HttpClient.newBuilder()
            .sslContext(tls)
            .sslParameters(SSLParameters().apply { endpointIdentificationAlgorithm = "HTTPS" })
            .version(HttpClient.Version.HTTP_1_1)
            .proxy(HttpClient.Builder.NO_PROXY)
            .followRedirects(HttpClient.Redirect.NEVER)
            .cookieHandler(cookies)
            .connectTimeout(Duration.ofSeconds(5))
            .build()
    }

    private fun endpoint(raw: String, expected: String): URI {
        require(raw.length in 1..8192 && raw.all { it.code in 33..126 } && raw.startsWith("$expected?"))
        return URI(raw).also { require(it.rawFragment == null && !it.rawQuery.isNullOrEmpty()) }
    }

    private fun query(uri: URI): Map<String, String> {
        val fields = mutableMapOf<String, String>()
        for (field in uri.rawQuery.split('&')) {
            require('=' in field && fields.size < 12)
            val key = field.substringBefore('=')
            val value = URLDecoder.decode(field.substringAfter('='), Charsets.UTF_8)
            require(value.all { it.code in 32..126 } && fields.put(key, value) == null)
        }
        return fields
    }

    private fun form(page: String, id: String, issuer: String): URI {
        val formId = Regex("\\sid=\"$id\"")
        val tag = Regex("<form\\s[^>]{1,16384}>").findAll(page).single { formId.containsMatchIn(it.value) }.value
        require(Regex("\\smethod=\"post\"", RegexOption.IGNORE_CASE).containsMatchIn(tag))
        val action = Regex("\\saction=\"([^\"]+)\"").findAll(tag).single().groupValues[1].replace("&amp;", "&")
        return endpoint(action, "$issuer/login-actions/authenticate")
    }

    private fun exchange(
        client: HttpClient, uri: URI, fields: Map<String, String>? = null, redirect: Boolean = false
    ): String {
        val request = HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(10)).header("Accept", "text/html")
        val body = fields?.let { Identity.form(it).toByteArray(Charsets.UTF_8) }
        try {
            if (body != null) {
                require(body.size <= 8192)
                request.header("Content-Type", "application/x-www-form-urlencoded")
                    .POST(HttpRequest.BodyPublishers.ofByteArray(body))
            }
            val page = ByteArrayOutputStream()
            val handler = HttpResponse.BodyHandlers.ofByteArrayConsumer { next ->
                next.ifPresent { chunk ->
                    require(chunk.size <= 262144 - page.size())
                    page.write(chunk, 0, chunk.size)
                }
            }
            val pending = client.sendAsync(request.build(), handler)
            val response = try {
                pending.get(10, TimeUnit.SECONDS)
            } finally {
                pending.cancel(true)
            }
            if (redirect) {
                require(response.statusCode() == 302 || response.statusCode() == 303)
                return response.headers().allValues("Location").single()
            }
            require(response.statusCode() == 200)
            return Policy.utf8(page.toByteArray())
        } finally {
            body?.fill(0)
        }
    }

    private fun otp(secret: String): String {
        val key = secret.toByteArray(Charsets.US_ASCII)
        val mac = Mac.getInstance("HmacSHA1")
        try {
            mac.init(SecretKeySpec(key, "HmacSHA1"))
        } finally {
            key.fill(0)
        }
        val hash = mac.doFinal(ByteBuffer.allocate(8).putLong(System.currentTimeMillis() / 30_000).array())
        try {
            val start = hash.last().toInt() and 15
            val code = (ByteBuffer.wrap(hash, start, 4).int and Int.MAX_VALUE) % 1_000_000
            return code.toString().padStart(6, '0')
        } finally {
            hash.fill(0)
        }
    }
}
