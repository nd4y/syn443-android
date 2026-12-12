package io.syn443.policy

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertThrows
import org.junit.Test
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions

class LocalTrialGoInteropTest {
    private fun specimen(): JsonObject {
        check(System.getenv("GITHUB_ACTIONS") == "true")
        val runner = Path.of(checkNotNull(System.getenv("RUNNER_TEMP")))
        val owner = Path.of(checkNotNull(System.getenv("SYN443_OPERATION_OWNED")))
        val path = Path.of(checkNotNull(System.getenv("SYN443_LOCAL_TRIAL_INTEROP_OUTPUT")))
        check(runner.isAbsolute && runner.parent != null && runner == runner.toRealPath())
        check(owner.parent == runner && owner.fileName.toString().matches(Regex("syn443-operation-wire[.][A-Za-z0-9]{8}")))
        check(Files.isDirectory(owner, LinkOption.NOFOLLOW_LINKS) && owner == owner.toRealPath())
        check(path == owner.resolve("local-trial.json") && Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS))
        check(Files.getPosixFilePermissions(path, LinkOption.NOFOLLOW_LINKS) == PosixFilePermissions.fromString("rw-------"))
        val bytes = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS).use { it.readNBytes(8193) }
        check(bytes.size in 1..8192)
        return Canonical.parse(Policy.utf8(bytes)).jsonObject.also {
            check(it.keys == setOf("schemaVersion", "approval", "permit", "permitHash", "trialHash", "configPublic", "policyPublic"))
            check(it.getValue("schemaVersion") == JsonPrimitive(1))
        }
    }

    private fun JsonObject.text(field: String) = getValue(field).jsonPrimitive.let {
        check(it.isString)
        it.content
    }

    private fun JsonObject.number(field: String) = getValue(field).jsonPrimitive.let {
        check(!it.isString)
        it.long
    }

    // The current grant and reviewed snapshot come from Android's locked
    // public vectors. Neither is derived from the signed permit under test.
    private fun binding(trial: JsonObject): LocalTrialBinding {
        val created = trial.number("createdAtMs")
        return LocalTrialBinding(
            trial.text("trialId"), trial.text("targetDevice"), trial.text("keyThumbprint"),
            trial.text("serviceAuthority"), trial.text("authorizationBinding"), trial.number("securityEpoch"),
            trial.number("revocationFloor"), trial.number("baselinePolicyRevision"), trial.text("baselineEnvelopeHash"),
            trial.text("baselineContentHash"), trial.text("candidateContentHash"), trial.text("proposalHash"),
            created - 1000, created + 300_000, created - 1000, created + 300_000, created + 300_000,
        )
    }

    @Test fun verifiesExactGoIssuedLocalTrialAndRejectsForeignAuthorityAndExpiredWindow() {
        try {
            val wire = specimen()
            val vectors = checkNotNull(javaClass.getResourceAsStream("/local-trial-vectors.json")).use {
                // The corpus also contains intentionally invalid numeric patches.
                Canonical.json.parseToJsonElement(Policy.utf8(it.readBytes())).jsonObject
            }
            val documents = vectors.getValue("documents").jsonObject
            val trial = documents.getValue("trial").jsonObject
            val current = binding(trial)
            val window = vectors.getValue("window").jsonObject
            val lower = window.number("lowerMs")
            val upper = window.number("upperMs")
            val limit = trial.number("trialUntilMs")
            val hash = vectors.getValue("hashes").jsonObject.text("trial")
            val policy = wire.text("policyPublic")
            val config = wire.text("configPublic")
            check(config != policy)
            val policyRoots = mapOf("fixture-policy" to policy)
            val configRoots = mapOf("fixture-config" to config)
            val compact = wire.text("permit")
            val approval = wire.text("approval")
            val approved = Policy.signedDocument(approval, configRoots, "syn443-local-trial-approval+jws", 4096)
            check(approved.text("trialHash") == hash && approved.number("expiresAtMs") == limit)
            // The production signer sets issuedAtMs to the trusted lower bound.
            val expected = JsonObject(documents.getValue("permit").jsonObject + ("issuedAtMs" to JsonPrimitive(lower)))
            check(Policy.signedDocument(compact, policyRoots, "syn443-local-trial+jws", 4096) == expected)

            fun verify(signed: String = compact, trust: Map<String, String> = policyRoots,
                       scope: LocalTrialBinding = current, lo: Long = lower, hi: Long = upper) =
                VerifiedLocalTrialPermit.verify(signed, Canonical.encode(trial), trust, scope, lo, hi)
            val permit = verify()
            check(permit.trialHash == hash && permit.trialHash == wire.text("trialHash") &&
                permit.permitHash == wire.text("permitHash") && permit.issuedAtMs == lower &&
                permit.trialUntilMs == limit && permit.restoreUntilMs == trial.number("restoreUntilMs"))
            val candidate = vectors.text("compiledCandidate").toByteArray(Charsets.UTF_8)
            check(permit.matchesCandidate(candidate) && !permit.matchesCandidate(candidate + byteArrayOf(10)))
            assertThrows(IllegalArgumentException::class.java) { verify(signed = approval, trust = configRoots) }
            assertThrows(IllegalArgumentException::class.java) { verify(trust = mapOf("fixture-policy" to config)) }
            assertThrows(IllegalArgumentException::class.java) {
                verify(scope = current.copy(authorizationBinding = current.serviceAuthority))
            }
            assertThrows(IllegalArgumentException::class.java) { verify(lo = lower - 1) }
            check(verify(lo = limit - 1, hi = limit - 1).trialUntilMs == limit)
            assertThrows(IllegalArgumentException::class.java) { verify(lo = limit - 1, hi = limit) }
        } catch (_: Exception) {
            throw AssertionError("Go-issued local trial specimen failed Kotlin verification")
        }
    }
}
