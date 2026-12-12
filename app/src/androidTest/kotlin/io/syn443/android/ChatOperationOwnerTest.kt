package io.syn443.android

import androidx.compose.foundation.text.BasicText
import androidx.compose.runtime.*
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import io.syn443.android.chat.ChatOperationOwner
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.first
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test

/** Synthetic jobs only: no account, media, provider, network or device settings. */
class ChatOperationOwnerTest {
    @get:Rule val compose = createComposeRule()
    private lateinit var owner: ChatOperationOwner

    @Test fun committedDraftConsumesComposerButDoesNotSendAfterLifecycleCancellation() = runBlocking {
        var queued = 0
        var consumed = 0
        var sent = false
        val attempt = launch {
            val parent = currentCoroutineContext().job
            io.syn443.android.chat.persistChatDraft({
                queued++
                parent.cancel()
            }) { consumed++ }
            sent = true
        }
        attempt.join()
        assertTrue(attempt.isCancelled)
        assertEquals(1, queued)
        assertEquals(1, consumed)
        assertFalse(sent)
        try {
            io.syn443.android.chat.persistChatDraft({ error("storage unavailable") }) { consumed++ }
            fail("write failure lost")
        } catch (_: IllegalStateException) {
            assertEquals(1, consumed)
        }
    }

    private fun content(shown: MutableState<Boolean> = mutableStateOf(true)) {
        compose.setContent {
            val scope = rememberCoroutineScope()
            if (shown.value) {
                val slot = remember(scope) { ChatOperationOwner(scope) }
                SideEffect { owner = slot }
                DisposableEffect(slot) { onDispose { slot.close() } }
                BasicText(if (slot.busy) "Busy" else "Idle")
            } else BasicText("Closed")
        }
        compose.runOnIdle { check(::owner.isInitialized) }
    }

    private suspend fun released(slot: ChatOperationOwner) {
        withTimeout(5_000) {
            withContext(Dispatchers.Main.immediate) { snapshotFlow { slot.busy }.first { !it } }
        }
    }

    @Test fun cancelledOperationKeepsAdmissionUntilOwnedChildrenActuallyComplete() = runBlocking<Unit> {
        content()
        val captured = CompletableDeferred<Job>()
        val entered = CompletableDeferred<Unit>()
        val cleaning = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        val replacement = CompletableDeferred<Job>()
        val replacementEntered = CompletableDeferred<Unit>()
        val replacementCancelled = CompletableDeferred<Unit>()
        var rejectedRuns = 0
        var firstJob: Job? = null
        var nextJob: Job? = null
        try {
            compose.runOnIdle {
                assertTrue(owner.launch {
                    captured.complete(currentCoroutineContext().job)
                    launch(Dispatchers.Default) {
                        try { entered.complete(Unit); awaitCancellation() }
                        finally { withContext(NonCancellable) { cleaning.complete(Unit); release.await() } }
                    }
                    // The body returns, but its owned child is still running.
                })
            }
            val first = withTimeout(5_000) { captured.await() }; firstJob = first
            withTimeout(5_000) { entered.await() }
            compose.runOnIdle {
                assertTrue(owner.busy)
                owner.cancel()
                assertTrue(owner.busy)
                assertFalse(owner.launch { rejectedRuns++ })
            }
            withTimeout(5_000) { cleaning.await() }
            assertFalse(first.isCompleted)
            compose.runOnIdle { assertTrue(owner.busy); assertEquals(0, rejectedRuns) }
            release.complete(Unit)
            withTimeout(5_000) { first.join() }
            released(owner)
            compose.runOnIdle {
                assertTrue(owner.launch {
                    replacement.complete(currentCoroutineContext().job)
                    try { replacementEntered.complete(Unit); awaitCancellation() }
                    finally { replacementCancelled.complete(Unit) }
                })
            }
            val next = withTimeout(5_000) { replacement.await() }; nextJob = next
            withTimeout(5_000) { replacementEntered.await() }
            compose.runOnIdle { assertTrue(owner.busy); owner.cancel() }
            withTimeout(5_000) { replacementCancelled.await(); next.join() }
            released(owner)
        } finally {
            release.complete(Unit)
            compose.runOnIdle { owner.close() }
            withTimeout(5_000) { firstJob?.join(); nextJob?.join() }
        }
    }

    @Test fun immediateCompletionReleasesTheInstalledOwnerWithoutStickingBusy() = runBlocking<Unit> {
        content()
        var executions = 0
        try {
            repeat(3) { index ->
                compose.runOnIdle { assertFalse(owner.busy); assertTrue(owner.launch { executions++ }) }
                released(owner)
                compose.runOnIdle { assertFalse(owner.busy); assertEquals(index + 1, executions) }
            }
        } finally { compose.runOnIdle { owner.close() } }
    }

    @Test fun disposedOwnerCannotClearOrCancelItsReplacementInTheSameScope() = runBlocking<Unit> {
        val shown = mutableStateOf(true)
        content(shown)
        val old = owner
        val captured = CompletableDeferred<Job>()
        val entered = CompletableDeferred<Unit>()
        val cleaning = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        val replacement = CompletableDeferred<Job>()
        val replacementEntered = CompletableDeferred<Unit>()
        val replacementCancelled = CompletableDeferred<Unit>()
        var oldJob: Job? = null
        var newJob: Job? = null
        var staleRuns = 0
        try {
            compose.runOnIdle {
                assertTrue(old.launch {
                    captured.complete(currentCoroutineContext().job)
                    launch(Dispatchers.Default) {
                        try { entered.complete(Unit); awaitCancellation() }
                        finally { withContext(NonCancellable) { cleaning.complete(Unit); release.await() } }
                    }
                })
            }
            val previous = withTimeout(5_000) { captured.await() }; oldJob = previous
            withTimeout(5_000) { entered.await() }
            compose.runOnIdle { shown.value = false }
            compose.onNodeWithText("Closed").assertExists()
            withTimeout(5_000) { cleaning.await() }
            compose.runOnIdle { assertTrue(old.busy); assertFalse(old.launch { staleRuns++ }); shown.value = true }
            compose.onNodeWithText("Idle").assertExists()
            compose.runOnIdle {
                assertNotSame(old, owner)
                assertTrue(owner.launch {
                    replacement.complete(currentCoroutineContext().job)
                    try { replacementEntered.complete(Unit); awaitCancellation() }
                    finally { replacementCancelled.complete(Unit) }
                })
            }
            val next = withTimeout(5_000) { replacement.await() }; newJob = next
            withTimeout(5_000) { replacementEntered.await() }
            release.complete(Unit)
            withTimeout(5_000) { previous.join() }
            released(old)
            compose.runOnIdle {
                assertFalse(old.launch { staleRuns++ })
                old.cancel()
                assertTrue(owner.busy)
                assertEquals(0, staleRuns)
                owner.cancel()
            }
            withTimeout(5_000) { replacementCancelled.await(); next.join() }
            released(owner)
        } finally {
            release.complete(Unit)
            compose.runOnIdle { old.close(); owner.close() }
            withTimeout(5_000) { oldJob?.join(); newJob?.join() }
        }
    }
}
