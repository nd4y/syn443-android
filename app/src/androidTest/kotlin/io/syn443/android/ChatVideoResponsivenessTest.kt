@file:androidx.annotation.OptIn(androidx.media3.common.util.UnstableApi::class)
package io.syn443.android

import android.content.Context
import android.os.Looper
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.text.input.TextFieldValue
import androidx.core.content.FileProvider
import androidx.test.core.app.ApplicationProvider
import io.syn443.android.chat.ChatCancelOperation
import io.syn443.android.chat.ChatComposer
import io.syn443.android.chat.ChatMedia
import io.syn443.android.chat.ChatOperationOwner
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.job
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

class ChatVideoResponsivenessTest {
    @get:Rule val compose = createComposeRule()

    @Test fun composerCancelsVideoWhileEncoderStartupIsBlocked() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val input = chatVideoFixture(context, "chat-rotated.mp4")
        val original = input.readBytes()
        val before = chatMediaScratch(context)
        val started = CountDownLatch(1)
        val release = CountDownLatch(1)
        val attempt = AtomicReference<Job>()
        var sent = false
        var prepared by mutableIntStateOf(0)
        try {
            val uri = FileProvider.getUriForFile(context, "io.syn443.chat.fixture", input)
            compose.setContent {
                val scope = rememberCoroutineScope()
                val owner = remember(scope) { ChatOperationOwner(scope) }
                DisposableEffect(owner) { onDispose { owner.close() } }
                var status by remember { mutableStateOf("") }
                MaterialTheme {
                    Column {
                        Text(status)
                        ChatComposer(TextFieldValue("Текст"), {}, owner.busy, prepared,
                            pickMedia = {
                                owner.launch {
                                    attempt.set(currentCoroutineContext().job)
                                    ChatMedia.prepare(context, uri, true, {
                                        assertSame(Looper.getMainLooper(), Looper.myLooper())
                                        status = it
                                    }) { transformer, item, output ->
                                        assertNotSame(Looper.getMainLooper(), Looper.myLooper())
                                        transformer.start(item, output.path)
                                        // Keep startup pending until the UI actually cancels. No sleep
                                        // or race against the speed of the device's video encoder.
                                        started.countDown()
                                        check(release.await(60, TimeUnit.SECONDS))
                                    }.use { prepared++ }
                                }
                            }, pickDocument = {}, send = { sent = true })
                        if (owner.busy) ChatCancelOperation(owner::cancel)
                    }
                }
            }
            compose.onNodeWithText("Фото / видео").performClick()
            compose.waitUntil(30_000) { started.count == 0L }
            compose.onNodeWithText("Сжатие видео на устройстве").assertIsDisplayed()
            compose.onNodeWithTag("chat-send").assertIsNotEnabled()
            compose.onNodeWithText("Отменить операцию").performClick()
            val job = requireNotNull(attempt.get())
            assertTrue(job.isCancelled)
            assertFalse(job.isCompleted)
            compose.onNodeWithText("Фото / видео").assertIsNotEnabled()
            release.countDown()
            compose.waitUntil(30_000) { job.isCompleted }
            compose.onNodeWithText("Отменить операцию").assertDoesNotExist()
            compose.onNodeWithText("Фото / видео").assertIsEnabled()
            compose.onNodeWithTag("chat-send").assertIsEnabled()
            compose.runOnIdle {
                assertEquals(0, prepared)
                assertFalse(sent)
            }
            assertEquals(before, chatMediaScratch(context))
            assertArrayEquals(original, input.readBytes())
        } finally {
            release.countDown()
            input.delete()
        }
    }
}
