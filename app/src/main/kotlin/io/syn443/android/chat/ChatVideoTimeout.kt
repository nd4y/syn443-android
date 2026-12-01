package io.syn443.android.chat

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withTimeoutOrNull

/** Only this local export deadline becomes an attachment failure; caller cancellation propagates. */
internal suspend fun withVideoPreparationTimeout(
    timeoutMillis: Long = 300_000,
    block: suspend CoroutineScope.() -> Unit,
) {
    val completed = withTimeoutOrNull(timeoutMillis) {
        block()
        true
    }
    currentCoroutineContext().ensureActive()
    if (completed == null) throw ChatFailure("MEDIA_TIMEOUT")
}
