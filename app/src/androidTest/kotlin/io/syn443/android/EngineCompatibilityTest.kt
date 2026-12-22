package io.syn443.android

import bridge.Bridge
import io.syn443.android.vpn.EngineCompatibility
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class EngineCompatibilityTest {
    @Test fun packagedEngineMatchesCurrentHostBeforeOpeningATunnel() {
        assertTrue(EngineCompatibility.verify { Bridge.engineCompatibility() })
    }

    @Test fun missingIdentityOrVersionSubstitutionCannotStartTheEngine() {
        val fields = Bridge.engineCompatibility().split('/')
        assertTrue(fields.size == 6)
        assertTrue(fields[1] == "3")
        assertFalse(EngineCompatibility.accepts(fields.toMutableList().apply { set(1, "2") }.joinToString("/")))
        for (index in fields.indices) {
            val changed = fields.toMutableList()
            changed[index] = if (index in 1..4) "65535" else fields[index].reversed()
            assertFalse(EngineCompatibility.accepts(changed.joinToString("/")))
        }
        assertFalse(EngineCompatibility.verify { null })
        assertFalse(EngineCompatibility.verify { throw UnsatisfiedLinkError() })
        assertFalse(EngineCompatibility.verify { error("identity unavailable") })
        assertFalse(EngineCompatibility.accepts(fields.joinToString("/") + "/extra"))
    }
}
