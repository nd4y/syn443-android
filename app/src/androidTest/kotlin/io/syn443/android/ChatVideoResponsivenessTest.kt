@file:androidx.annotation.OptIn(androidx.media3.common.util.UnstableApi::class)
package io.syn443.android

import android.content.Context
import android.os.Handler
import android.os.Looper
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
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
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.job
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicReference

class ChatVideoResponsivenessTest {
    @get:Rule val compose = createAndroidComposeRule<androidx.activity.ComponentActivity>()

    @Test fun composerCancelsVideoWhileEncoderStartupIsBlocked() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val input = chatVideoFixture(context, "chat-rotated.mp4")
        val original = input.readBytes()
        val before = chatMediaScratch(context)
        val started = CountDownLatch(1)
        val looperAdvanced = CountDownLatch(1)
        val release = CompletableDeferred<Unit>()
        val attempt = AtomicReference<Job>()
        val current = AtomicReference<ChatOperationOwner>()
        val progressLooper = AtomicReference<Looper>()
        val encoderLooper = AtomicReference<Looper>()
        var sent = false
        var stage = "setup"
        var prepared by mutableIntStateOf(0)
        try {
            val uri = FileProvider.getUriForFile(context, "io.syn443.chat.fixture", input)
            compose.setContent {
                val scope = rememberCoroutineScope()
                val owner = remember(scope) { ChatOperationOwner(scope) }
                DisposableEffect(owner) {
                    current.set(owner)
                    onDispose { owner.close() }
                }
                var status by remember { mutableStateOf("") }
                MaterialTheme {
                    Column {
                        Text(status)
                        ChatComposer(TextFieldValue("Текст"), {}, owner.busy, prepared,
                            pickMedia = {
                                owner.launch {
                                    attempt.set(currentCoroutineContext().job)
                                    ChatMedia.prepare(context, uri, true, {
                                        progressLooper.set(Looper.myLooper())
                                        status = it
                                    }) { transformer, item, output ->
                                        encoderLooper.set(Looper.myLooper())
                                        assertNotSame(Looper.getMainLooper(), Looper.myLooper())
                                        transformer.start(item, output.path)
                                        // Hold the export call open, never Media3's application looper.
                                        // Only suspend the caller so the encoder can still post callbacks.
                                        val handler = Handler(requireNotNull(Looper.myLooper()))
                                        check(handler.post { looperAdvanced.countDown() })
                                        started.countDown()
                                        withContext(NonCancellable) {
                                            withTimeout(60_000) { release.await() }
                                        }
                                    }.use { prepared++ }
                                }
                            }, pickDocument = {}, send = { sent = true })
                        if (owner.busy) ChatCancelOperation(owner::cancel)
                    }
                }
            }
            stage = "pick"
            compose.onNodeWithText("Фото / видео").performClick()
            stage = "startup"
            compose.waitUntil(30_000) { started.count == 0L && looperAdvanced.count == 0L }
            stage = "threads"
            assertSame(Looper.getMainLooper(), progressLooper.get())
            assertNotNull(encoderLooper.get())
            assertNotSame(Looper.getMainLooper(), encoderLooper.get())
            stage = "progress"
            compose.onNodeWithText("Сжатие видео на устройстве").assertIsDisplayed()
            compose.onNodeWithTag("chat-send").assertIsNotEnabled()
            stage = "cancel"
            compose.onNodeWithText("Отменить операцию").performClick()
            val job = requireNotNull(attempt.get())
            compose.waitUntil(2_000) { job.isCancelled }
            assertTrue(job.isCancelled)
            stage = "blocked"
            assertFalse(job.isCompleted)
            compose.onNodeWithText("Фото / видео").assertIsNotEnabled()
            release.complete(Unit)
            stage = "release"
            compose.waitUntil(30_000) { job.isCompleted && current.get()?.busy == false }
            stage = "enabled"
            compose.onNodeWithText("Отменить операцию").assertDoesNotExist()
            compose.onNodeWithText("Фото / видео").assertIsEnabled()
            compose.onNodeWithTag("chat-send").assertIsEnabled()
            compose.runOnIdle {
                assertEquals(0, prepared)
                assertFalse(sent)
            }
            stage = "cleanup"
            assertEquals(before, chatMediaScratch(context))
            assertArrayEquals(original, input.readBytes())
        } catch (problem: AssertionError) {
            throw AssertionError("SYN443_VIDEO_STAGE $stage", problem)
        } finally {
            release.complete(Unit)
            input.delete()
        }
    }
}
