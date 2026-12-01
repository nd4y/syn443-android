package io.syn443.android

import io.syn443.android.chat.AttachmentProblem
import io.syn443.android.chat.ChatFailure
import io.syn443.android.chat.withVideoPreparationTimeout
import kotlinx.coroutines.*
import org.junit.Assert.*
import org.junit.Test

/** Synthetic suspended exports only: no codecs, files, accounts or network. */
class ChatVideoTimeoutTest {
    @Test fun ownVideoTimeoutWaitsForOwnedCleanupAndBecomesActionableFailure() = runBlocking<Unit> {
        val cleaning = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        val bodyCleaned = CompletableDeferred<Unit>()
        val operation = async {
            runCatching {
                withVideoPreparationTimeout(25) {
                    launch(start = CoroutineStart.UNDISPATCHED) {
                        try { awaitCancellation() }
                        finally { withContext(NonCancellable) { cleaning.complete(Unit); release.await() } }
                    }
                    try { awaitCancellation() }
                    finally { bodyCleaned.complete(Unit) }
                }
            }
        }
        try {
            withTimeout(5_000) { cleaning.await() }
            withTimeout(5_000) { bodyCleaned.await() }
            assertFalse(operation.isCompleted)
            release.complete(Unit)
            val failure = withTimeout(5_000) { operation.await() }.exceptionOrNull()
            assertTrue(failure is ChatFailure)
            assertEquals("MEDIA_TIMEOUT", (failure as ChatFailure).code)
            assertEquals(AttachmentProblem.VIDEO_TIMEOUT, AttachmentProblem.from(failure))
            currentCoroutineContext().ensureActive()
        } finally {
            release.complete(Unit)
            operation.cancel()
            withTimeout(5_000) { operation.join() }
        }
    }

    @Test fun explicitVideoCancellationRemainsCancellationAfterCleanup() = runBlocking<Unit> {
        val entered = CompletableDeferred<Unit>()
        val failure = CompletableDeferred<CancellationException>()
        var cleaned = false
        val operation = launch(start = CoroutineStart.UNDISPATCHED) {
            try {
                withVideoPreparationTimeout(5_000) {
                    try { entered.complete(Unit); awaitCancellation() }
                    finally { cleaned = true }
                }
            } catch (cancelled: CancellationException) { failure.complete(cancelled); throw cancelled }
        }
        try {
            withTimeout(5_000) { entered.await() }
            operation.cancel()
            withTimeout(5_000) { operation.join() }
            assertTrue(cleaned)
            assertNull(AttachmentProblem.from(withTimeout(5_000) { failure.await() }))
            currentCoroutineContext().ensureActive()
        } finally { operation.cancel(); withTimeout(5_000) { operation.join() } }
    }

    @Test fun cancellationDuringOwnedTimeoutCleanupStillRemainsCancellation() = runBlocking<Unit> {
        val cleaning = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        val failure = CompletableDeferred<Throwable>()
        val operation = launch(start = CoroutineStart.UNDISPATCHED) {
            runCatching {
                withVideoPreparationTimeout(25) {
                    try { awaitCancellation() }
                    finally { withContext(NonCancellable) { cleaning.complete(Unit); release.await() } }
                }
            }.exceptionOrNull()?.let { failure.complete(it) }
        }
        try {
            withTimeout(5_000) { cleaning.await() }
            assertFalse(operation.isCompleted)
            operation.cancel()
            release.complete(Unit)
            withTimeout(5_000) { operation.join() }
            val cancelled = withTimeout(5_000) { failure.await() }
            assertTrue(cancelled is CancellationException)
            assertNull(AttachmentProblem.from(cancelled))
            currentCoroutineContext().ensureActive()
        } finally {
            release.complete(Unit)
            operation.cancel()
            withTimeout(5_000) { operation.join() }
        }
    }

    @Test fun enclosingVideoTimeoutRemainsCancellationAfterCleanup() = runBlocking<Unit> {
        var cleaned = false
        val failure = runCatching {
            withTimeout(25) {
                withVideoPreparationTimeout(5_000) {
                    try { awaitCancellation() }
                    finally { cleaned = true }
                }
            }
        }.exceptionOrNull()
        assertTrue(cleaned)
        assertTrue(failure is TimeoutCancellationException)
        assertNull(AttachmentProblem.from(requireNotNull(failure)))
        currentCoroutineContext().ensureActive()
    }

    @Test fun successfulVideoBudgetKeepsChildrenAndUnrelatedFailures() = runBlocking<Unit> {
        var completed = false
        withVideoPreparationTimeout(5_000) { launch { completed = true } }
        assertTrue(completed)
        val unsupported = ChatFailure("MEDIA_UNSUPPORTED")
        val failure = runCatching { withVideoPreparationTimeout(5_000) { throw unsupported } }.exceptionOrNull()
        assertSame(unsupported, failure)
        assertEquals(AttachmentProblem.UNSUPPORTED_MEDIA, AttachmentProblem.from(requireNotNull(failure)))
        assertNull(AttachmentProblem.from(IllegalStateException("MEDIA_TIMEOUT")))
    }
}
