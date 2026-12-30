package io.syn443.policy

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.interfaces.ECPublicKey
import java.security.spec.ECFieldFp
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

/** Caller-owned evidence from the current grant, device and signed ordinary baseline.
 * Never populate this from a trial response or from the trial's own signature. */
data class LocalTrialBinding(
    val trialId: String,
    val ownDevice: String,
    val keyThumbprint: String,
    val serviceAuthority: String,
    val authorizationBinding: String,
    val securityEpoch: Long,
    val revocationFloor: Long,
    val baselinePolicyRevision: Long,
    val baselineEnvelopeHash: String,
    val baselineContentHash: String,
    val candidateContentHash: String,
    val proposalHash: String,
    val trialAuthorityNotBeforeMs: Long,
    val trialAuthorityUntilMs: Long,
    val baselineNotBeforeMs: Long,
    val baselineOfflineUntilMs: Long,
    val baselineAuthorityUntilMs: Long,
) {
    override fun toString() = "LocalTrialBinding([redacted])"
}

/** Only a verified local-trial signature and scope. The owner must still establish
 * foreground consent, one-shot consumption, candidate safety and restoration.
 * This object cannot be used as an ordinary policy or a publication receipt. */
class VerifiedLocalTrialPermit private constructor(
    trial: JsonObject,
    val trialHash: String,
    val permitHash: String,
    val issuedAtMs: Long,
) {
    val trialId = digestField(trial, "trialId")
    val baselineEnvelopeHash = digestField(trial, "baselineEnvelopeHash")
    val baselineContentHash = text(trial, "baselineContentHash")
    val candidateContentHash = text(trial, "candidateContentHash")
    val baselinePolicyRevision = number(trial, "baselinePolicyRevision", 1)
    val createdAtMs = number(trial, "createdAtMs", 1)
    val trialUntilMs = number(trial, "trialUntilMs", 1)
    val restoreUntilMs = number(trial, "restoreUntilMs", 1)
    private val device = text(trial, "targetDevice")
    private val key = digestField(trial, "keyThumbprint")
    private val service = digestField(trial, "serviceAuthority")
    private val authority = digestField(trial, "authorizationBinding")
    private val proposal = digestField(trial, "proposalHash")
    private val epoch = number(trial, "securityEpoch", 0)
    private val floor = number(trial, "revocationFloor", 0)

    init {
        require(deviceId.matches(device) && baselinePolicyRevision >= floor)
        require(contentHash.matches(baselineContentHash) && contentHash.matches(candidateContentHash))
        val trialMs = trialUntilMs - createdAtMs
        val reserveMs = restoreUntilMs - trialUntilMs
        require(trialMs in 30_000L..120_000L && trialMs % 1000 == 0L)
        require(reserveMs in 10_000L..120_000L && reserveMs % 1000 == 0L)
        require(issuedAtMs >= createdAtMs && issuedAtMs < trialUntilMs)
    }

    /** Both ends of the conservative time interval come from trusted time.
     * The restore reserve cannot be used to keep the candidate running. */
    fun current(binding: LocalTrialBinding, lowerMs: Long, upperMs: Long): Boolean =
        lowerMs >= issuedAtMs && upperMs in lowerMs until trialUntilMs &&
            binding.trialId == trialId && binding.ownDevice == device && binding.keyThumbprint == key &&
            binding.serviceAuthority == service && binding.authorizationBinding == authority &&
            binding.securityEpoch == epoch && binding.revocationFloor == floor &&
            binding.baselinePolicyRevision == baselinePolicyRevision && binding.baselineEnvelopeHash == baselineEnvelopeHash &&
            binding.baselineContentHash == baselineContentHash && binding.candidateContentHash == candidateContentHash &&
            binding.proposalHash == proposal &&
            binding.trialAuthorityNotBeforeMs in 1..createdAtMs && binding.baselineNotBeforeMs in 1..createdAtMs &&
            binding.trialAuthorityUntilMs in (trialUntilMs + 1)..TrustedTime.MAX &&
            binding.baselineOfflineUntilMs in (restoreUntilMs + 1)..TrustedTime.MAX &&
            binding.baselineAuthorityUntilMs in (restoreUntilMs + 1)..TrustedTime.MAX

    /** Check exact compiled UTF-8 content. No normalization or engine parsing. */
    fun matchesCandidate(raw: ByteArray): Boolean {
        if (raw.size !in 1..262_144) return false
        val bytes = raw.copyOf()
        return try {
            val decoded = Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes))
            if (decoded.hasArray()) decoded.array().fill('\u0000')
            MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) } == candidateContentHash
        } catch (_: CharacterCodingException) {
            false
        } finally {
            bytes.fill(0)
        }
    }

    override fun toString() = "VerifiedLocalTrialPermit([redacted])"

    companion object {
        private const val ACTION = "configuration.local-trial.v1"
        private const val DOCUMENT_BYTES = 2048
        private const val SIGNED_BYTES = 4096
        private val deviceId = Regex("[A-Za-z0-9_-]{8,64}")
        private val contentHash = Regex("[0-9a-f]{64}")
        private val keyId = Regex("[A-Za-z0-9_-]{1,64}")
        private val trialFields = setOf("schemaVersion", "action", "trialId", "targetDevice", "keyThumbprint",
            "serviceAuthority", "authorizationBinding", "securityEpoch", "revocationFloor", "baselinePolicyRevision",
            "baselineEnvelopeHash", "baselineContentHash", "candidateContentHash", "proposalHash",
            "createdAtMs", "trialUntilMs", "restoreUntilMs", "completion")
        private val claimFields = setOf("schemaVersion", "audience", "scope", "trialHash", "issuedAtMs", "trial")

        private fun text(doc: JsonObject, name: String): String = doc.getValue(name).jsonPrimitive.let {
            require(it.isString)
            it.content
        }

        private fun digestField(doc: JsonObject, name: String): String = text(doc, name).also {
            require(it.length == 43 && Policy.decode64(it).size == 32)
        }

        private fun number(doc: JsonObject, name: String, minimum: Long): Long = doc.getValue(name).jsonPrimitive.let {
            require(!it.isString)
            requireNotNull(it.longOrNull).also { value -> require(value in minimum..TrustedTime.MAX) }
        }

        private fun digest(raw: String): String = Base64.getUrlEncoder().withoutPadding().encodeToString(
            MessageDigest.getInstance("SHA-256").digest(raw.toByteArray(Charsets.UTF_8)))

        // Validate even unused roots, including the public point. Some EC providers
        // accept an off-curve uncompressed point when decoding SubjectPublicKeyInfo.
        internal fun checkedRoots(roots: Map<String, String>): Map<String, String> {
            require(roots.size in 1..8)
            val expected = AlgorithmParameters.getInstance("EC").run {
                init(ECGenParameterSpec("secp256r1"))
                getParameterSpec(ECParameterSpec::class.java)
            }
            val curve = expected.curve
            val prime = (curve.field as ECFieldFp).p
            val factory = KeyFactory.getInstance("EC")
            return roots.toMap().also { pinned ->
                require(pinned.size in 1..8)
                for ((id, encoded) in pinned) {
                    require(keyId.matches(id) && encoded.length in 1..4096)
                    val der = Base64.getDecoder().decode(encoded)
                    val root = factory.generatePublic(X509EncodedKeySpec(der)) as ECPublicKey
                    require(root.encoded.contentEquals(der) && root.params.curve == curve &&
                        root.params.generator == expected.generator && root.params.order == expected.order &&
                        root.params.cofactor == expected.cofactor)
                    val x = root.w.affineX
                    val y = root.w.affineY
                    require(x.signum() >= 0 && x < prime && y.signum() >= 0 && y < prime)
                    require((y * y).mod(prime) == (x.pow(3) + curve.a * x + curve.b).mod(prime))
                }
            }
        }

        /** expectedTrial is the independently reviewed trial, not a copy extracted
         * from raw. Signature verification and current authority are both required. */
        fun verify(raw: String, expectedTrial: String, roots: Map<String, String>, binding: LocalTrialBinding,
                   lowerMs: Long, upperMs: Long): VerifiedLocalTrialPermit =
            verifyAt(raw, expectedTrial, roots, binding) { lowerMs to upperMs }

        /** Invoke the clock only after signature, purpose and independent document
         * comparison. A caller may wait for HTTP Date's sub-second uncertainty.
         * Never release a permit before its issue time, or after it expires. */
        fun verifyAt(raw: String, expectedTrial: String, roots: Map<String, String>, binding: LocalTrialBinding,
                     clock: (Long) -> Pair<Long, Long>): VerifiedLocalTrialPermit {
            val permit = authenticated(raw, expectedTrial, roots)
            val (lowerMs, upperMs) = clock(permit.issuedAtMs)
            require(permit.current(binding, lowerMs, upperMs)) { "local_trial_permit_invalid" }
            return permit
        }

        private fun authenticated(raw: String, expectedTrial: String,
                                  roots: Map<String, String>): VerifiedLocalTrialPermit = try {
            require(raw.length in 1..SIGNED_BYTES && expectedTrial.length in 1..DOCUMENT_BYTES)
            require(expectedTrial.toByteArray(Charsets.UTF_8).size <= DOCUMENT_BYTES)
            val claims = Policy.signedDocument(raw, checkedRoots(roots), "syn443-local-trial+jws", SIGNED_BYTES)
            require(Canonical.encode(claims).toByteArray(Charsets.UTF_8).size <= DOCUMENT_BYTES)
            require(claims.keys == claimFields && claims["schemaVersion"] == JsonPrimitive(1) &&
                claims["audience"] == JsonPrimitive("syn443-local-trial") && claims["scope"] == JsonPrimitive(ACTION))
            val trial = Canonical.parse(expectedTrial).jsonObject
            require(trial.keys == trialFields && trial["schemaVersion"] == JsonPrimitive(1) &&
                trial["action"] == JsonPrimitive(ACTION) && trial["completion"] == JsonPrimitive("restore_baseline"))
            require(claims["trial"] == trial)
            val hash = digest(Canonical.encode(trial))
            require(digestField(claims, "trialHash") == hash)
            VerifiedLocalTrialPermit(trial, hash, digest(raw), number(claims, "issuedAtMs", 1))
        } catch (_: Exception) {
            throw IllegalArgumentException("local_trial_permit_invalid")
        }
    }
}
