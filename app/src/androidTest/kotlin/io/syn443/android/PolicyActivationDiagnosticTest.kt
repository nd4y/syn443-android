package io.syn443.android

import io.syn443.android.vpn.PolicyActivationDiagnostic
import io.syn443.policy.ActivationObservation
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class PolicyActivationDiagnosticTest {
    @Test fun unavailableProjectionHasOnlyItsClosedMarker() {
        val value=PolicyActivationDiagnostic.project(null)
        assertEquals(setOf("schemaVersion","availability"),value.keys().asSequence().toSet())
        assertEquals(1,value.getInt("schemaVersion"));assertEquals("unavailable",value.getString("availability"))
        assertNull(ActivationObservation.capture("synthetic-private-value",true,30,1,31_000,1,1000,true))
    }
    @Test fun finiteProjectionMatchesAllLocalStatesAndCopiesEveryResult() {
        fun observe(phase:String="applying",now:Long=1000,boot:Int=1,applyBoot:Int=1,deadline:Long=31_000,
                    clock:Boolean=true)=checkNotNull(ActivationObservation.capture(phase,true,30,applyBoot,deadline,boot,now,clock))
        val observations=listOf(observe("prepared",applyBoot = -1,deadline=0),observe(),observe(now=31_000),
            observe(boot=2,clock=false),observe("rolled_back"),observe(now=999))
        for(observation in observations) {
            val value=PolicyActivationDiagnostic.project(observation)
            val keys=setOf("schemaVersion","availability","phase","activationState")+
                listOfNotNull("timeoutMs".takeIf {observation.timeoutMs!=null},"remainingMs".takeIf {observation.remainingMs!=null})
            assertEquals(keys,value.keys().asSequence().toSet())
            assertEquals("current",value.getString("availability"))
            assertEquals(observation.phase.wire,value.getString("phase"))
            assertEquals(observation.state.wire,value.getString("activationState"))
            for(key in listOf("timeoutMs","remainingMs"))if(value.has(key)) {
                assertTrue(value.opt(key) is Long || value.opt(key) is Int)
                assertTrue(value.getLong(key) in 0L..120_000L)
            }
            value.put("activationState","synthetic-private-value").put("private","synthetic-private-value")
            val copy=PolicyActivationDiagnostic.project(observation)
            assertFalse(copy.toString().contains("synthetic-private-value"))
            assertFalse(copy.has("private"))
        }
    }
}
