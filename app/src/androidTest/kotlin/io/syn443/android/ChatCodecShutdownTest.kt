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
            ChatMedia.closeExport(done,true) { fail("terminal export was cancelled") }
            assertEquals(error,done.isCancelled)
        }
    }

    @Test fun startupCancellationYieldsToTerminalCallbackWithoutChangingTheJobResult() = runBlocking {
        val done=CompletableDeferred<Unit>()
        var calls=0
        val owner=launch(start=CoroutineStart.UNDISPATCHED) {
            try { awaitCancellation() } finally { ChatMedia.closeExport(done,true) { calls++ } }
        }
        owner.cancel()
        yield()
        assertTrue(owner.isCancelled)
        assertFalse(owner.isCompleted)
        done.complete(Unit)
        owner.join()
        assertTrue(owner.isCancelled)
        assertEquals(0,calls)
    }

    @Test fun stalledStartupAndActiveExportAreEachCancelledOnce() = runBlocking {
        for(starting in listOf(true,false)) {
            val done=CompletableDeferred<Unit>()
            var calls=0
            repeat(2) { ChatMedia.closeExport(done,starting) { calls++ } }
            assertTrue(done.isCancelled)
            assertEquals(1,calls)
        }
    }
}
