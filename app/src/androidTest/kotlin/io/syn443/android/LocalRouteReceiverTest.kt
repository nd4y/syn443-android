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
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.core.app.ActivityOptionsCompat
import io.syn443.android.vpn.LocalRoutePicker
import io.syn443.android.vpn.LocalRouteReceiver
import io.syn443.android.vpn.LocalRouteTransfer
import io.syn443.android.vpn.canRetryLocalRouteState
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.RuleChain
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.util.Base64
import java.util.Locale

class LocalRouteReceiverTest {
    private val ui = createComposeRule()
    private val probe = UiOwnerEvidence("pickerCancellationPreservesRecipientAndRetiredResultsStayWithTheirOwner")
    @get:Rule val recorded = RuleChain.outerRule(probe).around(ui)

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
        probe.stage = UiOwnerEvidence.Stage.FIRST_RECIPIENT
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
        val digestTag = hasTestTag("local-routes-key-digest")
        val pickTag = hasTestTag("local-routes-pick")
        val cancelTag = hasTestTag("local-routes-cancel")
        fun fingerprint(owner: LocalRouteTransfer, retiredDigest: String? = null): String {
            var observed: String? = null
            ui.waitUntil(20_000) {
                // Both dialogs can briefly exist while the next recipient is being generated.
                val node = ui.onAllNodes(digestTag).fetchSemanticsNodes(atLeastOneRootRequired = false).singleOrNull()
                    ?: return@waitUntil false
                val text = node.config[SemanticsProperties.Text].singleOrNull()?.text
                    ?: return@waitUntil false
                if (active.value !== owner || text == retiredDigest ||
                    (retiredDigest != null && original.remainingMs() != 0L)) return@waitUntil false
                observed = text
                true
            }
            // Verify the exact owner without opening a document or reading the UI again.
            val key = ByteArrayOutputStream()
            owner.writePublicKey(Uri.parse("content://documents.example.invalid/item")) { key }
            val expected = MessageDigest.getInstance("SHA-256").digest(Base64.getUrlDecoder().decode(key.toByteArray()))
                .joinToString("") { "%02x".format(Locale.ROOT, it) }
            assertTrue(expected == observed)
            return expected
        }
        fun control(tag: SemanticsMatcher, digest: String): SemanticsNodeInteraction {
            val fingerprint = digestTag and SemanticsMatcher("current recipient fingerprint") {
                it.config[SemanticsProperties.Text].singleOrNull()?.text == digest
            }
            return ui.onNode(tag and hasAnyAncestor(isRoot() and hasAnyDescendant(fingerprint)))
        }
        val first = fingerprint(original)
        probe.stage = UiOwnerEvidence.Stage.FIRST_PICK
        val firstPick = control(pickTag, first)
        firstPick.assertIsEnabled().performClick()
        probe.stage = UiOwnerEvidence.Stage.PICK_CANCELLED
        firstPick.assertIsNotEnabled()
        ui.runOnIdle {
            assertEquals(1, launches.size)
            assertTrue(registry.dispatchResult(launches.single(), Activity.RESULT_CANCELED, null))
        }
        ui.onNodeWithText("Выбор отменён.", substring = true).assertExists()
        assertTrue(first == fingerprint(original))
        firstPick.assertIsEnabled().performClick()
        probe.stage = UiOwnerEvidence.Stage.REPLACE_RECIPIENT
        val replacement = ui.runOnIdle {
            assertEquals(2, launches.size)
            assertTrue(finished.isEmpty())
            LocalRouteTransfer().also { active.value = it }
        }
        val second = fingerprint(replacement, retiredDigest = first)
        assertTrue(first != second)
        assertEquals(0L, original.remainingMs())
        probe.stage = UiOwnerEvidence.Stage.SECOND_PICK
        val secondPick = control(pickTag, second)
        secondPick.assertIsEnabled().performClick()
        secondPick.assertIsNotEnabled()
        ui.runOnIdle {
            probe.stage = UiOwnerEvidence.Stage.LATE_PICK
            assertEquals(3, launches.size)
            assertNotEquals(launches[1], launches[2])
            // The late result must not release the second owner's picker.
            registry.dispatchResult(launches[1], Activity.RESULT_CANCELED, null)
            Unit
        }
        secondPick.assertIsNotEnabled()
        ui.onNodeWithText("Выбор отменён.", substring = true).assertDoesNotExist()
        probe.stage = UiOwnerEvidence.Stage.CURRENT_PICK
        ui.runOnIdle { assertTrue(registry.dispatchResult(launches[2], Activity.RESULT_CANCELED, null)) }
        assertTrue(second == fingerprint(replacement))
        secondPick.assertIsEnabled()
        ui.onNodeWithTag("local-routes-install").assertDoesNotExist()
        probe.stage = UiOwnerEvidence.Stage.CLOSE_RECIPIENT
        control(cancelTag, second).performClick()
        ui.waitUntil(20_000) {
            ui.onAllNodes(digestTag or pickTag or cancelTag).fetchSemanticsNodes().isEmpty() &&
                replacement.remainingMs() == 0L
        }
        ui.runOnIdle {
            assertNull(active.value)
            assertEquals(0L, replacement.remainingMs())
            assertEquals(listOf(""), finished)
        }
        probe.stage = UiOwnerEvidence.Stage.DISPOSE
    }
}
