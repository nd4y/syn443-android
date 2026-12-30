package io.syn443.identity

import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.*
import org.junit.Test

class LocalTrialWitnessTest {
    private fun hash(text: String) = Identity.hash(text.toByteArray(Charsets.UTF_8))
    private val actor = hash("synthetic-admin")
    private val request = "r".repeat(24)
    private val trial = hash("synthetic-trial")
    private val preview = "p".repeat(128)
    private val ticket = hash("synthetic-preview-ticket")
    private val origin = "https://control.example.invalid"
    private val max = 9_007_199_254_740_991L

    private fun bootstrap(
        service: String = "test-service", revision: Long = 1, descriptor: String = hash("descriptor"),
        anchor: String = hash("anchor"), authority: String = hash("service"),
    ) = LocalTrialWitness.InstalledBootstrap(service, revision, descriptor, anchor, authority)

    private fun witness(
        device: String = "d".repeat(24), revision: Long = 1, generation: Long = 1,
        trialId: String = trial, intent: String = hash("intent"), envelope: String = hash("envelope"),
        installed: LocalTrialWitness.InstalledBootstrap = bootstrap(),
    ) = LocalTrialWitness(trialId, device, intent, revision, envelope, generation, installed)

    private fun invalid(block: () -> Unit) {
        assertThrows(IllegalArgumentException::class.java) { block() }
    }

    @Test fun matchesCanonicalControlPlaneWitnessAndKeepsBodyPrivate() {
        val vector = checkNotNull(javaClass.getResourceAsStream("/local-trial-bootstrap-witness-v2.json"))
            .bufferedReader(Charsets.UTF_8).use { Canonical.parse(it.readText()).jsonObject }
        val fields = vector.getValue("request").jsonObject
        val installed = fields.getValue("installedBootstrap").jsonObject
        val sample = LocalTrialWitness(
            fields.getValue("trialId").jsonPrimitive.content, fields.getValue("targetDevice").jsonPrimitive.content,
            fields.getValue("adminIntentHash").jsonPrimitive.content, fields.getValue("baselinePolicyRevision").jsonPrimitive.long,
            fields.getValue("baselineEnvelopeHash").jsonPrimitive.content,
            fields.getValue("baselineActivationGeneration").jsonPrimitive.long,
            LocalTrialWitness.InstalledBootstrap(
                installed.getValue("serviceId").jsonPrimitive.content, installed.getValue("descriptorRevision").jsonPrimitive.long,
                installed.getValue("descriptorHash").jsonPrimitive.content, installed.getValue("anchorHash").jsonPrimitive.content,
                installed.getValue("serviceAuthority").jsonPrimitive.content,
            ),
        )
        val expected = Canonical.encode(fields).toByteArray(Charsets.UTF_8)
        val first = sample.bytes()
        assertArrayEquals(expected, first)
        assertEquals(vector.getValue("bodyHash").jsonPrimitive.content, sample.bodyHash)
        first.fill(0)
        assertArrayEquals(expected, sample.bytes())
        assertEquals(Identity.hash(expected), sample.bodyHash)
        assertEquals("LocalTrialWitness([redacted])", sample.toString())
        assertEquals("InstalledBootstrap([redacted])", sample.installedBootstrap.toString())
    }

    @Test fun bindsExactAdminReviewAndEnrollmentGrant() {
        val canonical = """{"action":"configuration.local-trial.v1","actor":"$actor","domain":"syn443.local-trial-intent/v1","origin":"$origin","previewHash":"$ticket","previewId":"$preview","requestId":"$request","trialId":"$trial"}"""
        val h = LocalTrialWitness.adminIntentHash(origin, actor, request, trial, preview, ticket)
        assertEquals(hash(canonical), h)
        assertNotEquals(h, LocalTrialWitness.adminIntentHash(origin, actor, preview, trial, request, ticket))
        assertEquals(hash("configuration.local-trial.v1\u0000$actor\u0000$request"),
            LocalTrialWitness.admissionId(actor, request))
        val key = hash("enrolled-key")
        val grant = hash("enrolled-grant")
        assertEquals(hash("$key\u0000$grant"), LocalTrialWitness.authorizationBinding(key, grant))
        assertNotEquals(LocalTrialWitness.authorizationBinding(key, grant), LocalTrialWitness.authorizationBinding(grant, key))
        val proposal = """{"draftId":"synthetic","draftRevision":1,"targetKind":"device"}"""
        val draftHash = Policy.hash(proposal)
        assertEquals(hash(proposal), LocalTrialWitness.proposalHash(draftHash))
        assertNotEquals(hash(draftHash), LocalTrialWitness.proposalHash(draftHash))
    }

    @Test fun checksDeviceBootstrapAndSafeIntegerBounds() {
        val smallest = witness(installed = bootstrap(service = "s"))
        val largest = witness("_-".repeat(32), max, max, installed = bootstrap("S0".repeat(32), max))
        assertTrue(smallest.bytes().size in 1..1024)
        assertTrue(largest.bytes().size in 1..1024)
        assertEquals(max, largest.baselineActivationGeneration)
        assertEquals(max, largest.baselinePolicyRevision)
        assertEquals(max, largest.installedBootstrap.descriptorRevision)
        for (bad in listOf(0L, -1L, max + 1, Long.MAX_VALUE)) {
            invalid { witness(revision = bad) }
            invalid { witness(generation = bad) }
            invalid { bootstrap(revision = bad) }
        }
        for (bad in listOf("d".repeat(23), "d".repeat(65), "d".repeat(23) + "/", "d".repeat(23) + "é")) {
            invalid { witness(device = bad) }
        }
        for (bad in listOf("", "s".repeat(65), "bad.id")) invalid { bootstrap(service = bad) }
        for (bad in listOf("r".repeat(23), "r".repeat(129), "r".repeat(23) + ".")) {
            invalid { LocalTrialWitness.admissionId(actor, bad) }
            invalid { LocalTrialWitness.adminIntentHash(origin, actor, bad, trial, preview, ticket) }
            invalid { LocalTrialWitness.adminIntentHash(origin, actor, request, trial, bad, ticket) }
        }
    }

    @Test fun rejectsMalformedCommitmentsAndAmbiguousOrigins() {
        // The last value decodes to 32 bytes but has nonzero unused bits.
        for (bad in listOf("", actor + "=", actor.drop(1), "A".repeat(42) + "+", "A".repeat(42) + "B")) {
            invalid { witness(trialId = bad) }
            invalid { witness(intent = bad) }
            invalid { witness(envelope = bad) }
            invalid { bootstrap(descriptor = bad) }
            invalid { bootstrap(anchor = bad) }
            invalid { bootstrap(authority = bad) }
            invalid { LocalTrialWitness.admissionId(bad, request) }
            invalid { LocalTrialWitness.authorizationBinding(bad, actor) }
            invalid { LocalTrialWitness.authorizationBinding(actor, bad) }
            invalid { LocalTrialWitness.adminIntentHash(origin, bad, request, trial, preview, ticket) }
            invalid { LocalTrialWitness.adminIntentHash(origin, actor, request, bad, preview, ticket) }
            invalid { LocalTrialWitness.adminIntentHash(origin, actor, request, trial, preview, bad) }
        }
        for (bad in listOf("0".repeat(63), "0".repeat(65), "A".repeat(64), "0".repeat(63) + "g")) {
            invalid { LocalTrialWitness.proposalHash(bad) }
        }
        for (bad in listOf("http://control.example.invalid", "https://user@control.example.invalid",
            "$origin/", "$origin?", "$origin#fragment", "$origin:443")) {
            invalid { LocalTrialWitness.adminIntentHash(bad, actor, request, trial, preview, ticket) }
        }
    }
}
