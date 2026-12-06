package io.syn443.identity

import io.syn443.policy.Canonical
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test

class LocalTrialWitnessTest {
    @Test fun sharedV2VectorUsesExactCanonicalBodyAndClosedReceipt() {
        val vector = requireNotNull(javaClass.classLoader.getResourceAsStream("local-trial-bootstrap-witness-v2.json"))
            .use { Canonical.parse(it.readBytes().toString(Charsets.UTF_8)).jsonObject }
        val expected = vector.getValue("request").jsonObject
        val installed = expected.getValue("installedBootstrap").jsonObject
        val evidence = InstalledBootstrapEvidence(
            installed.getValue("serviceId").jsonPrimitive.content,
            installed.getValue("descriptorRevision").jsonPrimitive.long,
            installed.getValue("descriptorHash").jsonPrimitive.content,
            installed.getValue("anchorHash").jsonPrimitive.content,
            installed.getValue("serviceAuthority").jsonPrimitive.content,
            1_900_000_300_000,
        )
        fun addressedTo(device: String) = LocalTrialWitnessRequest(
            expected.getValue("trialId").jsonPrimitive.content,
            device,
            expected.getValue("adminIntentHash").jsonPrimitive.content,
            expected.getValue("baselinePolicyRevision").jsonPrimitive.long,
            expected.getValue("baselineEnvelopeHash").jsonPrimitive.content,
            expected.getValue("baselineActivationGeneration").jsonPrimitive.long,
            evidence,
        )
        val request = addressedTo(expected.getValue("targetDevice").jsonPrimitive.content)
        val body = request.body()
        assertArrayEquals(Canonical.encode(expected).toByteArray(Charsets.UTF_8), body)
        assertEquals(vector.getValue("bodyHash").jsonPrimitive.content, Identity.hash(body))
        val response = vector.getValue("response").jsonObject
        val receipt = LocalTrialWitnessReceipt.verify(response, 1_900_000_000_000, 1_900_000_300_000)
        assertEquals(response.getValue("witnessId").jsonPrimitive.content, receipt.witnessId)
        assertEquals(response.getValue("expiresAtMs").jsonPrimitive.long, receipt.expiresAtMs)
        assertFalse(receipt.toString().contains(receipt.witnessId))
        assertFalse(evidence.toString().contains(evidence.anchorHash))
        assertFalse(request.toString().contains(request.targetDevice))
        val maxTarget = "x".repeat(64)
        val bounded = Canonical.parse(addressedTo(maxTarget).body().toString(Charsets.UTF_8)).jsonObject
        assertEquals(maxTarget, bounded.getValue("targetDevice").jsonPrimitive.content)
        assertThrows(IllegalArgumentException::class.java) { addressedTo(maxTarget + "x") }
    }
}
