package io.syn443.android

import androidx.compose.foundation.layout.Column
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createComposeRule
import io.syn443.android.chat.*
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test

class ChatPauseUiTest {
    @get:Rule val compose = createComposeRule()

    @Test fun onlyLiveUploadsOfferPauseAndOnlyPausedDraftsOfferContinue() {
        val stage = mutableStateOf(ChatSend.Stage.UPLOADING)
        val state = mutableStateOf(Delivery.PAUSED)
        var pauses = 0
        var retries = 0
        compose.setContent {
            MaterialTheme { Column {
                ChatPauseAction(stage.value) { pauses++; stage.value = ChatSend.Stage.PAUSING }
                if (stage.value == ChatSend.Stage.FINISHED) {
                    val body = JSONObject().put("text", "synthetic").put("files", JSONArray())
                        .put(LOCAL, JSONObject().put("state", state.value.name))
                    ChatQueuedMessage(body, true, { retries++ }, { error("unexpected discard") })
                }
            } }
        }
        compose.onNodeWithTag("chat-pause").assertTextEquals("Приостановить").performClick()
        compose.onNodeWithTag("chat-pause").assertDoesNotExist()
        compose.runOnIdle { assertEquals(1, pauses); stage.value = ChatSend.Stage.COMMITTING }
        compose.onNodeWithTag("chat-pause").assertDoesNotExist()
        compose.runOnIdle { stage.value = ChatSend.Stage.FINISHED }
        compose.onNodeWithTag("chat-retry-draft").assertTextEquals("Продолжить").performClick()
        compose.runOnIdle { assertEquals(1, retries); state.value = Delivery.CHECK_RECEIPT }
        compose.onNodeWithText("Продолжить").assertDoesNotExist()
        compose.onNodeWithText("Отправка не подтверждена. Удаление попытки не отзывает сообщение.").assertExists()
        compose.onNodeWithTag("chat-pause").assertDoesNotExist()
    }
}
