package io.syn443.android

import android.app.Activity
import android.net.Uri
import androidx.activity.compose.LocalActivityResultRegistryOwner
import androidx.activity.result.ActivityResultRegistry
import androidx.activity.result.ActivityResultRegistryOwner
import androidx.activity.result.contract.ActivityResultContract
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.core.app.ActivityOptionsCompat
import io.syn443.android.vpn.LocalRoutePicker
import io.syn443.android.vpn.LocalRouteReceiver
import io.syn443.android.vpn.LocalRouteTransfer
import io.syn443.android.vpn.canRetryLocalRouteState
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test

class LocalRouteReceiverTest {
    @get:Rule val ui = createComposeRule()

    @Test fun statusRetryKeepsRecipientAndOriginalDeadline() {
        fun failed(reason: String) = JSONObject().put("ok", false).put("error", reason)
        val error = failed("unavailable")
        val writable = JSONObject().put("ok", true).put("writable", true)
        val state = mutableStateOf<JSONObject?>(writable)
        assertTrue(canRetryLocalRouteState(failed("operation_failed"), current = true, desiredOn = false, busy = false))
        assertFalse(canRetryLocalRouteState(error, current = false, desiredOn = false, busy = false))
        assertFalse(canRetryLocalRouteState(error, current = true, desiredOn = true, busy = false))
        assertFalse(canRetryLocalRouteState(error, current = true, desiredOn = false, busy = true))
        var elapsed = 0L
        val transfer = LocalRouteTransfer { elapsed }
        val finished = mutableStateOf<String?>(null)
        var reads = 0
        ui.setContent {
            Syn443Theme {
                val snapshot = state.value
                if (finished.value == null) {
                    LocalRouteReceiver(transfer, Uri.EMPTY, writable = snapshot?.opt("writable") == true,
                        installed = false, owns = { finished.value == null },
                        retryState = if (canRetryLocalRouteState(snapshot, true, false, false)) {
                            { reads++; state.value = null }
                        } else null) { finished.value = it }
                }
            }
        }
        ui.waitUntil(20_000) {
            ui.onAllNodesWithTag("local-routes-key-digest").fetchSemanticsNodes().size == 1
        }
        val fingerprint = ui.onNodeWithTag("local-routes-key-digest")
            .fetchSemanticsNode().config[SemanticsProperties.Text].single().text
        val retry = ui.onNodeWithTag("local-routes-retry-state")
        val pick = ui.onNodeWithTag("local-routes-pick")
        for (blocked in listOf(failed("managed"), JSONObject().put("ok", true).put("writable", false))) {
            ui.runOnIdle { state.value = blocked }
            retry.assertDoesNotExist()
            pick.assertIsNotEnabled()
        }
        ui.runOnIdle { elapsed = 599_999L; state.value = error }
        retry.assertIsEnabled().performClick()
        retry.assertDoesNotExist()
        pick.assertIsNotEnabled()
        ui.runOnIdle {
            assertEquals(1, reads)
            assertEquals(1L, transfer.remainingMs())
            state.value = writable
        }
        pick.assertIsEnabled()
        ui.onNodeWithTag("local-routes-key-digest").assertTextEquals(fingerprint)
        ui.runOnIdle { state.value = failed("stale"); elapsed++ }
        retry.assertIsEnabled().performClick()
        ui.runOnIdle {
            assertEquals(1, reads)
            assertTrue(finished.value.orEmpty().contains("Время переноса истекло"))
        }
        pick.assertDoesNotExist()
    }

    @Test fun pickerCancellationPreservesRecipientAndRetiredResultsStayWithTheirOwner() {
        val launches = mutableListOf<Int>()
        val registry = object : ActivityResultRegistry() {
            override fun <I, O> onLaunch(requestCode: Int, contract: ActivityResultContract<I, O>,
                input: I, options: ActivityOptionsCompat?) {
                assertSame(LocalRoutePicker, contract)
                launches.add(requestCode)
            }
        }
        val host = object : ActivityResultRegistryOwner {
            override val activityResultRegistry = registry
        }
        val original = LocalRouteTransfer()
        val active = mutableStateOf<LocalRouteTransfer?>(original)
        val finished = mutableListOf<String>()
        ui.setContent {
            CompositionLocalProvider(LocalActivityResultRegistryOwner provides host) {
                Syn443Theme {
                    val transfer = active.value
                    if (transfer != null) key(transfer) {
                        LocalRouteReceiver(transfer, Uri.EMPTY, writable = true, installed = false,
                            owns = { active.value === transfer }) {
                            finished.add(it)
                            active.value = null
                        }
                    }
                }
            }
        }
        val choose = ui.onNodeWithTag("local-routes-pick")
        fun fingerprint(): String {
            ui.waitUntil(20_000) {
                ui.onAllNodesWithTag("local-routes-key-digest").fetchSemanticsNodes().size == 1
            }
            return ui.onNodeWithTag("local-routes-key-digest")
                .fetchSemanticsNode().config[SemanticsProperties.Text].single().text
        }
        val first = fingerprint()
        choose.assertIsEnabled().performClick()
        choose.assertIsNotEnabled()
        ui.runOnIdle {
            assertEquals(1, launches.size)
            assertTrue(registry.dispatchResult(launches.single(), Activity.RESULT_CANCELED, null))
        }
        ui.onNodeWithText("Выбор отменён.", substring = true).assertExists()
        assertTrue(first == fingerprint())
        choose.assertIsEnabled().performClick()
        ui.runOnIdle {
            assertEquals(2, launches.size)
            assertTrue(finished.isEmpty())
            active.value = LocalRouteTransfer()
        }
        val second = fingerprint()
        assertTrue(first != second)
        assertEquals(0L, original.remainingMs())
        choose.assertIsEnabled().performClick()
        choose.assertIsNotEnabled()
        ui.runOnIdle {
            assertEquals(3, launches.size)
            assertNotEquals(launches[1], launches[2])
            // The late result must not release the second owner's picker.
            registry.dispatchResult(launches[1], Activity.RESULT_CANCELED, null)
            Unit
        }
        choose.assertIsNotEnabled()
        ui.onNodeWithText("Выбор отменён.", substring = true).assertDoesNotExist()
        ui.runOnIdle { assertTrue(registry.dispatchResult(launches[2], Activity.RESULT_CANCELED, null)) }
        assertTrue(second == fingerprint())
        choose.assertIsEnabled()
        ui.onNodeWithTag("local-routes-install").assertDoesNotExist()
        ui.onNodeWithTag("local-routes-cancel").performClick()
        ui.runOnIdle {
            assertNull(active.value)
            assertEquals(listOf(""), finished)
        }
    }
}
