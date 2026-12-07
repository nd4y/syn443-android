package io.syn443.android

import io.syn443.android.vpn.AdaptivePolicyBinding
import io.syn443.android.vpn.EngineConfig
import io.syn443.identity.Identity
import io.syn443.identity.IdentityOperation
import io.syn443.policy.Policy
import java.io.File
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

/** Real signed synthetic metadata. No identity capability upgrade, socket or worker. */
class CellularDetectionBindingTest {
    private val grant = """{"control":{"address":"8.8.8.8","hostname":"control.example.invalid","port":443,"path":"/probe"},"comparisons":[{"address":"1.1.1.1","hostname":"one.example.invalid","port":443,"path":"/probe"},{"address":"9.9.9.9","hostname":"two.example.invalid","port":443,"path":"/probe","spkiSha256":"${"A".repeat(43)}"}]}"""
    private fun fixture() = AssignedPolicyContinuityFixture(ManagedAdaptiveRoutesFairnessTest().config(choices=1,groupCount=1))
    private fun candidate(f: AssignedPolicyContinuityFixture): Pair<String,String> {
        val raw = JSONObject(f.raw).put("cellular_detection", JSONObject(grant)).toString()
        val envelope = f.signedCandidate { it.copy(engineConfigB64=Identity.encode(raw.toByteArray()), contentHash=Policy.hash(raw),
            requiredCapabilities=it.requiredCapabilities+Policy.CELLULAR_DETECTION) }
        return raw to envelope
    }

    @Test fun verifiedCellularMetadataReachesPreparedBindingAndIsStrippedBeforeNative() {
        fixture().use { f ->
            val (raw,envelope)=candidate(f)
            val verified=Policy.verifyBound(envelope,f.bootstrap.roots,f.login.deviceId,f.login.thumbprint,f.policy.notBeforeMs)
            val binding=AdaptivePolicyBinding.fromVerified(verified,Policy.hash("synthetic-detector-authority"),39000,1)
            assertEquals(verified.payload.contentHash,binding.contentHash)
            assertSame(verified.cellularDetection,binding.cellularDetection)
            assertEquals("control.example.invalid",binding.cellularDetection!!.control.hostname)
            assertEquals(39000L,binding.leaseDeadlineElapsed)
            assertEquals("AdaptivePolicyBinding([redacted])",binding.toString())
            EngineConfig.validateAssigned(raw)
            val rendered=EngineConfig.render(raw,File("/synthetic/state"))
            assertFalse(rendered.contains("cellular_detection"))
            assertFalse(rendered.contains("control.example.invalid") || rendered.contains("one.example.invalid") || rendered.contains("two.example.invalid"))
            assertTrue(JSONObject(raw).has("cellular_detection"))
            assertNull(f.binding().cellularDetection)
            val noCap=verified.copy(payload=verified.payload.copy(requiredCapabilities=verified.payload.requiredCapabilities-Policy.CELLULAR_DETECTION))
            assertThrows(IllegalArgumentException::class.java) {
                AdaptivePolicyBinding.fromVerified(noCap,Policy.hash("synthetic-detector-authority"),39000,1)
            }
        }
    }

    @Test fun seventeenCapabilityAssignmentCannotActivateDetectorOrReplaceItsCurrentBinding() {
        fixture().use { f ->
            assertEquals(17,IdentityOperation.supportedCapabilities.size)
            assertFalse(Policy.CELLULAR_DETECTION in IdentityOperation.supportedCapabilities)
            val before=f.state; val login=f.login; val binding=f.binding()
            val (_,envelope)=candidate(f)
            assertNotNull(Policy.verifyBound(envelope,f.bootstrap.roots,f.login.deviceId,f.login.thumbprint,f.policy.notBeforeMs).cellularDetection)
            assertThrows(IllegalArgumentException::class.java) { f.offer(envelope) }
            assertEquals(before,f.state)
            assertEquals(login,f.login)
            assertSame(binding,f.binding())
            assertNull(f.binding().cellularDetection)
        }
    }
}
