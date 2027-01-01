package io.syn443.android

import io.syn443.android.chat.ChatMedia
import kotlinx.coroutines.*
import org.junit.Assert.*
import org.junit.Test

class ChatCodecShutdownTest {
    @Test fun terminalCompletionOrErrorIsNeverCancelledAgain() = runBlocking {
        for (error in listOf(false,true)) {
            val done=CompletableDeferred<Unit>()
            if(error)done.completeExceptionally(IllegalStateException()) else done.complete(Unit)
            ChatMedia.closeExport(done, true, durationMs = 4_000, elapsedMs = 0) {
                fail("terminal export was cancelled")
            }
            assertEquals(error,done.isCancelled)
        }
    }

    @Test fun startupCancellationYieldsToTerminalCallbackWithoutChangingTheJobResult() = runBlocking {
        for (error in listOf(false, true)) {
            val done = CompletableDeferred<Unit>()
            val draining = CompletableDeferred<Unit>()
            var calls = 0
            val owner = launch(start = CoroutineStart.UNDISPATCHED) {
                try {
                    awaitCancellation()
                } finally {
                    draining.complete(Unit)
                    ChatMedia.closeExport(done, true, durationMs = 5_000, elapsedMs = 400) { calls++ }
                }
            }
            try {
                owner.cancel()
                withTimeout(5_000) { draining.await() }
                assertTrue(owner.isCancelled)
                assertFalse(owner.isCompleted)
                // The old 1,500 ms deadline would force cancellation before this callback.
                assertNull(withTimeoutOrNull(2_000) { owner.join(); true })
                if (error) assertTrue(done.completeExceptionally(IllegalStateException()))
                else assertTrue(done.complete(Unit))
                withTimeout(5_000) { owner.join() }
                assertTrue(owner.isCancelled)
                assertEquals(error, done.isCancelled)
                assertEquals(0, calls)
            } finally {
                done.cancel()
                owner.cancelAndJoin()
            }
        }
    }

    @Test fun stalledStartupAndActiveExportAreEachCancelledOnce() = runBlocking {
        assertEquals(12_000L, ChatMedia.startupDrainMillis(1, 0))
        assertEquals(12_000L, ChatMedia.startupDrainMillis(5_000, -1))
        assertEquals(9_000L, ChatMedia.startupDrainMillis(5_000, 3_000))
        assertEquals(1_500L, ChatMedia.startupDrainMillis(5_001, 0))
        assertEquals(1_500L, ChatMedia.startupDrainMillis(4_000, 11_000))
        assertEquals(1_500L, ChatMedia.startupDrainMillis(4_000, 300_000))
        for (starting in listOf(true, false)) {
            val done = CompletableDeferred<Unit>()
            var calls = 0
            val closer = launch(start = CoroutineStart.UNDISPATCHED) {
                repeat(2) {
                    ChatMedia.closeExport(done, starting, durationMs = 4_000, elapsedMs = 11_000) { calls++ }
                }
            }
            try {
                assertEquals(!starting, closer.isCompleted)
                withTimeout(5_000) { closer.join() }
                assertTrue(done.isCancelled)
                assertEquals(1, calls)
            } finally {
                done.cancel()
                closer.cancelAndJoin()
            }
        }
    }
}
