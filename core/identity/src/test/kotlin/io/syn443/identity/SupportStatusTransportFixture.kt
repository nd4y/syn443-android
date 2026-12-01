package io.syn443.identity

import io.syn443.policy.Canonical
import io.syn443.policy.VerifiedSupportStatusPermit
import kotlinx.serialization.json.*
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Base64
import java.util.Locale

/** Shared public vectors with fresh synthetic signing and device keys only. */
internal class SupportStatusTransportFixture(apiOrigin: String = "https://api.example.invalid") {
    var boot = 2
    var elapsed = 1000L
    // Read the shared test corpus before verifying its individual signed documents.
    private val vectors = Json.parseToJsonElement(checkNotNull(javaClass.getResourceAsStream("/support-status-vectors.json"))
        .use { it.readBytes().toString(Charsets.UTF_8) }).jsonObject
    private val documents = vectors.getValue("documents").jsonObject
    val now = vectors.getValue("nowMs").jsonPrimitive.long
    private val deviceKey = KeyPairGenerator.getInstance("EC").apply {
        initialize(ECGenParameterSpec("secp256r1"))
    }.generateKeyPair()
    private val signingKey = KeyPairGenerator.getInstance("EC").apply {
        initialize(ECGenParameterSpec("secp256r1"))
    }.generateKeyPair()
    val key: ProofKey = object : ProofKey {
        override val publicKey = deviceKey.public as ECPublicKey
        override fun sign(input: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
            initSign(deviceKey.private); update(input); sign()
        }
    }
    val bootstrap = Bootstrap("support-status-fixture", "https://issuer.example.invalid/realms/test", "syn443-android",
        apiOrigin, mapOf("test-root" to Base64.getEncoder().encodeToString(signingKey.public.encoded)))
    val command = JsonObject(documents.getValue("command").jsonObject +
        ("keyThumbprint" to JsonPrimitive(Identity.thumbprint(key.publicKey))))
    val claims = JsonObject(documents.getValue("permit").jsonObject + mapOf(
        "keyThumbprint" to command.getValue("keyThumbprint"),
        "requestHash" to JsonPrimitive(hash(Canonical.encode(command).toByteArray(Charsets.UTF_8)))))
    val compactPermit = sign(claims)
    val current = SessionReply(DeviceSession(command.getValue("targetDevice").jsonPrimitive.content,
        Identity.hash("synthetic-status-access".toByteArray(Charsets.US_ASCII)),
        Identity.hash("synthetic-status-refresh".toByteArray(Charsets.US_ASCII)),
        now + 600_000, now + 900_000, 7, "synthetic-status-nonce"),
        TrustedTime(boot, elapsed, now, now + 1000), Identity.bootstrapAuthority(bootstrap), Identity.thumbprint(key.publicKey))
    val offer = SupportStatusOffer(VerifiedSupportStatusPermit.verify(compactPermit, Canonical.encode(command),
        bootstrap.roots, current.session.deviceId, current.keyThumbprint, now, now + 1000), current.time, current)
    val result = SupportStatusResult.capture(offer,
        SupportStatusSnapshot(1, "off", 0, true, false, "none"), TimeWindow(now, now + 1000))

    fun protocol(exchange: IdentityExchange) = AuthProtocol(bootstrap, key, exchange, { boot }, { elapsed })

    fun sign(claims: JsonObject, protected: JsonObject = buildJsonObject {
        put("alg", "ES256"); put("kid", "test-root"); put("typ", "syn443-support-status+jws")
    }): String {
        val input = encode(Canonical.encode(protected).toByteArray(Charsets.US_ASCII)) + "." +
            encode(Canonical.encode(claims).toByteArray(Charsets.UTF_8))
        return input + "." + encode(Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initSign(signingKey.private); update(input.toByteArray(Charsets.US_ASCII)); sign()
        })
    }

    fun offerReply(): Reply = reply(Canonical.encode(buildJsonObject {
        put("command", command); put("permit", compactPermit)
    }))

    fun receiptReply(): Reply = reply(Canonical.encode(buildJsonObject {
        put("schemaVersion", 1)
        put("commandId", command.getValue("commandId"))
        put("requestHash", claims.getValue("requestHash"))
        put("state", "completed")
        put("resultHash", hash(result.body()))
        put("acceptedAtMs", now)
    }))

    private fun reply(body: String): Reply = Reply(200, mapOf(
        "content-type" to listOf("application/json; charset=utf-8"),
        "date" to listOf(DateTimeFormatter.ofPattern("EEE, dd MMM uuuu HH:mm:ss 'GMT'", Locale.US)
            .withZone(ZoneOffset.UTC).format(Instant.ofEpochMilli(now + elapsed - 1000)))), body.toByteArray(Charsets.UTF_8))

    private fun encode(value: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(value)
    private fun hash(value: ByteArray): String = encode(MessageDigest.getInstance("SHA-256").digest(value))
}
