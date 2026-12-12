package io.syn443.android

import androidx.compose.foundation.layout.Column
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.assertTextEquals
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import io.syn443.android.vpn.SlowEngineStop
import io.syn443.android.vpn.VpnSnapshotDiagnostics
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test

class SlowEngineStopTest {
    @get:Rule val compose = createComposeRule()

    @Test fun onlyOneOwnedStopFrameInsideTheCaptureWindowCanReachTheSnapshot() {
        assertNull(SlowEngineStop.Window(1).release(1_000, 2_000))
        assertNull(SlowEngineStop.Window(1).release(0, 2_000))
        assertEquals(SlowEngineStop.signal(0), SlowEngineStop.signal(Int.MAX_VALUE))
        val stop = SlowEngineStop.Window(50)
        stop.accept(false, SlowEngineStop.signal(7), 1_100)
        stop.accept(true, SlowEngineStop.signal(7), 1_049)
        stop.accept(true, Int.MIN_VALUE, 1_050)
        stop.accept(true, SlowEngineStop.signal(2), 1_050)
        stop.accept(true, SlowEngineStop.signal(7), 1_051)
        val observation = checkNotNull(stop.release(1_800, 9_000))
        assertNull(stop.release(2_001, 9_001))
        val row = checkNotNull(observation.view(9_001))
        assertEquals(setOf("durationMs", "stage", "ageMs"), row.keys().asSequence().toSet())
        assertEquals(1_750L, row.getLong("durationMs"))
        assertEquals(2, row.getInt("stage"))
        assertEquals(1, row.getInt("ageMs"))
        assertNull(observation.view(8_999))
        assertNotNull(observation.view(9_000 + SlowEngineStop.TTL_MS - 1))
        assertNull(observation.view(9_000 + SlowEngineStop.TTL_MS))
    }

    @Test fun lateOrUnavailableStopSampleCannotNameAComponentOrExposeText() {
        val frozen = SlowEngineStop.Window(20)
        frozen.accept(true, SlowEngineStop.signal(7), 3_020)
        val observation = checkNotNull(frozen.release(68_000, 70_000))
        frozen.accept(true, SlowEngineStop.signal(7), 2_020)
        val row = checkNotNull(observation.view(70_000))
        assertEquals(0, row.getInt("stage"))
        assertEquals("Остановка ядра заняла не менее 60 с. При проверке - стек недоступен.", SlowEngineStop.label(row))
        for ((field, value) in listOf("stage" to 8, "stage" to "synthetic", "ageMs" to -1, "ageMs" to 600_000,
            "durationMs" to 999, "durationMs" to 60_001, "durationMs" to "1200", "extra" to "synthetic")) {
            assertNull(SlowEngineStop.label(JSONObject(row.toString()).put(field, value)))
        }
    }

    @Test fun onlyOpenedDiagnosticsRenderTheBoundedStageAndNeverDispatchActions() {
        val shown = mutableStateOf(false)
        val row = JSONObject().put("durationMs", 1_250).put("stage", 7).put("ageMs", 0)
        val status = mutableStateOf(JSONObject().put("slowEngineStop", row))
        compose.setContent {
            MaterialTheme {
                Column {
                    VpnSnapshotDiagnostics(status.value, true, showRouteHistory = shown.value) { _, _ ->
                        error("Unexpected command")
                    }
                }
            }
        }
        val label = compose.onNodeWithTag("slow-engine-stop")
        label.assertDoesNotExist()
        compose.runOnIdle { shown.value = true }
        label.assertTextEquals("Остановка ядра заняла 1250 мс. При проверке - закрытие соединения gRPC.")
        compose.runOnIdle { status.value = JSONObject() }
        label.assertDoesNotExist()
    }
}
