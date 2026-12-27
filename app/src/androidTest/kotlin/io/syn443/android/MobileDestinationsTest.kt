package io.syn443.android

import androidx.activity.OnBackPressedDispatcher
import androidx.activity.compose.LocalOnBackPressedDispatcherOwner
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Text
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.StateRestorationTester
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import io.syn443.android.admin.*
import io.syn443.android.chat.*
import io.syn443.android.support.DiagnosticsRoute
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test

/** Only local presentation callbacks. No VPN, account, file or server mutation. */
class MobileDestinationsTest {
    @get:Rule val compose = createComposeRule()
    private val session = AdminUiStatus(5, AdminUiPhase.AUTHENTICATED)

    private fun reveal(tag: String) {
        compose.onNodeWithTag("admin-content").performScrollToNode(hasTestTag(tag))
    }

    @Test fun selectedDeviceIsInViewAndBackReturnsToTheInventory() {
        val rows = List(32) { AdminDeviceRow("device-$it", 1, 2, "Отчёт получен") }
        val model = mutableStateOf(AdminUiModel(status = session, page = AdminDevicesPage(rows, "", 1000)))
        var closed = 0
        compose.setContent {
            Syn443Theme {
                AdminScreen(model.value, AdminUiActions(
                    select = { model.value = model.value.copy(selected = it) },
                    closeSelection = { closed++; model.value = model.value.copy(selected = "") },
                ))
            }
        }
        reveal("admin-device-device-31")
        compose.onNodeWithTag("admin-device-device-31").performClick()
        compose.onNodeWithTag("admin-selected").assertIsDisplayed().assertTextEquals("Устройство: device-31")
        compose.onNodeWithTag("admin-back").assertIsDisplayed().performClick()
        compose.onNodeWithTag("admin-selected").assertDoesNotExist()
        reveal("admin-device-device-31")
        compose.runOnIdle { assertEquals(1, closed) }
    }

    @Test fun invalidSearchExplainsWhySubmissionIsDisabled() {
        val model = mutableStateOf(AdminUiModel(status = session, searchText = "bad prefix"))
        val requests = mutableListOf<String>()
        compose.setContent {
            Syn443Theme { AdminScreen(model.value, AdminUiActions(search = { requests.add(it) })) }
        }
        // The text field merges its label and supporting text for accessibility.
        compose.onNodeWithTag("admin-content", useUnmergedTree = true)
            .performScrollToNode(hasTestTag("admin-prefix-error"))
        compose.onNodeWithTag("admin-prefix-error", useUnmergedTree = true)
            .assertIsDisplayed().assertTextEquals("Проверьте начало ID устройства.")
        reveal("admin-search")
        compose.onNodeWithTag("admin-search").assertIsNotEnabled()
        compose.runOnIdle { model.value = model.value.copy(searchText = "device-1") }
        reveal("admin-search")
        compose.onNodeWithTag("admin-prefix-error", useUnmergedTree = true).assertDoesNotExist()
        compose.onNodeWithTag("admin-search").assertIsEnabled().performClick()
        compose.runOnIdle { assertEquals(listOf("device-1"), requests) }
    }

    @Test fun chatBackProtectsTextAndReturnsToTheInbox() {
        val enabled = mutableStateOf(true)
        val unsent = mutableStateOf(true)
        var leaves = 0
        lateinit var dispatcher: OnBackPressedDispatcher
        compose.setContent {
            dispatcher = checkNotNull(LocalOnBackPressedDispatcherOwner.current).onBackPressedDispatcher
            Syn443Theme {
                ChatNavigation("Диалог", true, unsent.value, enabled.value) { leaves++ }
            }
        }
        compose.onNodeWithTag("chat-back").performClick()
        compose.onNodeWithTag("chat-leave-cancel").performClick()
        compose.runOnIdle { assertEquals(0, leaves); dispatcher.onBackPressed() }
        compose.onNodeWithTag("chat-leave-confirm").assertIsDisplayed()
        compose.runOnIdle { enabled.value = false }
        compose.onNodeWithTag("chat-leave-confirm").assertIsNotEnabled()
        compose.runOnIdle { enabled.value = true }
        compose.onNodeWithTag("chat-leave-confirm").performClick()
        compose.runOnIdle { assertEquals(1, leaves); unsent.value = false }
        compose.waitForIdle()
        compose.runOnIdle { dispatcher.onBackPressed() }
        compose.onNodeWithTag("chat-leave-confirm").assertDoesNotExist()
        compose.runOnIdle { assertEquals(2, leaves) }
    }

    @Test fun compactChatKeepsHistoryAndSendReachable() {
        val sent = mutableListOf<String>()
        compose.setContent {
            val density = Density(LocalDensity.current.density, fontScale = 1.8f)
            CompositionLocalProvider(LocalDensity provides density) {
                Syn443Theme {
                    Box(Modifier.size(300.dp, 320.dp)) {
                        ChatWorkspace(header = {
                            repeat(8) { Text("Строка состояния") }
                        }, history = {
                            Box(Modifier.fillMaxSize().testTag("visible-history"))
                        }, composer = {
                            repeat(4) { Text("Вложение с длинным именем файла") }
                            ChatComposer(TextFieldValue("test"), {}, false, 4, {}, {}, { sent += it })
                        })
                    }
                }
            }
        }
        compose.onNodeWithTag("visible-history").assertIsDisplayed()
        compose.onNodeWithTag("chat-send").performScrollTo().assertIsDisplayed().assertIsEnabled().performClick()
        compose.onNodeWithTag("visible-history").assertIsDisplayed()
        compose.runOnIdle { assertEquals(listOf("test"), sent) }
    }

    @Test fun queuedMessageRemovalRequiresCurrentConfirmation() {
        fun message() = JSONObject().put("text", "synthetic").put("files", JSONArray())
            .put(LOCAL, JSONObject().put("state", Delivery.PAUSED.name))
        val draft = mutableStateOf(message())
        var removed = 0
        compose.setContent {
            Syn443Theme { ChatQueuedMessage(draft.value, true, {}, { removed++ }) }
        }
        compose.onNodeWithText("Удалить попытку").performClick()
        compose.onNodeWithTag("chat-discard-cancel").performClick()
        compose.onNodeWithText("Удалить попытку").performClick()
        compose.runOnIdle { draft.value = message() }
        compose.onNodeWithTag("chat-discard-confirm").assertDoesNotExist()
        compose.runOnIdle { assertEquals(0, removed) }
        compose.onNodeWithText("Удалить попытку").performClick()
        compose.onNodeWithTag("chat-discard-confirm").performClick()
        compose.runOnIdle { assertEquals(1, removed) }
    }

    @Test fun restoredArchiveCanRetryWithoutCollectingOrExporting() {
        val calls = mutableListOf<String>()
        val id = "c".repeat(32)
        val restoration = StateRestorationTester(compose)
        restoration.setContent {
            Syn443Theme {
                DiagnosticsRoute(rpc = { method, argument ->
                    calls += method
                    when (method) {
                        "bundle-collect" -> JSONObject().put("state", "collecting").put("id", id)
                        "bundle-status" -> {
                            assertEquals(id, argument)
                            if (calls.size == 3) error("synthetic transport outage")
                            JSONObject().put("state", "failed").put("id", id)
                        }
                        else -> error("unexpected command")
                    }
                })
            }
        }
        compose.onNodeWithTag("bundle-collect").performScrollTo().performClick()
        compose.onNodeWithTag("bundle-state").assertTextEquals("Не удалось собрать архив")
        restoration.emulateSavedInstanceStateRestore()
        compose.onNodeWithTag("bundle-state").assertTextEquals("Состояние архива недоступно")
        compose.onNodeWithTag("bundle-export").assertIsNotEnabled()
        compose.onNodeWithTag("bundle-refresh").performScrollTo().assertIsEnabled().performClick()
        compose.onNodeWithTag("bundle-state").assertTextEquals("Не удалось собрать архив")
        compose.runOnIdle {
            assertEquals(listOf("bundle-collect", "bundle-status", "bundle-status", "bundle-status"), calls)
        }
    }
}
