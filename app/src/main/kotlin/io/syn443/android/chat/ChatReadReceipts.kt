package io.syn443.android.chat

import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.platform.LocalView
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.findViewTreeLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import java.text.DateFormat
import java.util.Date
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.flow.conflate
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONObject

@Composable
internal fun ChatMessageStamp(message: JSONObject, selfOwner: String, peerRead: Long) {
    val time = DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT)
        .format(Date(message.getLong("createdAt") * 1000))
    val status = when {
        selfOwner.isBlank() || message.opt("sender") != selfOwner -> ""
        message.getLong("sequence") <= peerRead -> " - прочитано"
        else -> " - отправлено"
    }
    Text(time + status, style = MaterialTheme.typography.labelSmall)
}

internal fun chatMessageKey(message: JSONObject) = "message-" + message.getString("id")

/** List indices also include navigation controls and drafts. Use only message
 * keys from this page. A card taller than the viewport counts at its end. */
internal fun ChatMessageWindow.visibleSequence(list: LazyListState): Long {
    if (historical || list.isScrollInProgress) return 0L
    val layout = list.layoutInfo
    val top = layout.viewportStartOffset
    val bottom = layout.viewportEndOffset
    if (bottom <= top) return 0L
    val visible = layout.visibleItemsInfo.filter { item ->
        val end = item.offset + item.size
        item.size > 0 && end > top && end <= bottom &&
            (item.offset >= top || item.size > bottom - top)
    }.mapTo(mutableSetOf()) { it.key }
    return rows.lastOrNull { chatMessageKey(it) in visible }?.getLong("sequence") ?: 0L
}

/** Bound to one visit, including its generation. Only a server-confirmed
 * advance suppresses a future attempt. Calls are serialized by the chat queue. */
internal class ChatReadCursor(initial: Long) {
    var confirmed = initial.coerceAtLeast(0L)
        private set

    fun observe(readSeq: Long) { confirmed = maxOf(confirmed, readSeq) }

    suspend fun advance(
        owner: ChatDialogOwner, page: ChatMessageWindow, sequence: Long,
        visible: () -> Long, session: suspend () -> Long, read: suspend (JSONObject) -> Unit,
    ) {
        if (owner.reads !== this || page.historical || sequence <= confirmed ||
            page.rows.none { it.opt("conversation") == owner.conversation && it.getLong("sequence") == sequence }) return
        if (visible() != sequence || session() != owner.generation || visible() != sequence) return
        currentCoroutineContext().ensureActive()
        read(JSONObject().put("conversation", owner.conversation).put("sequence", sequence))
        observe(sequence)
    }
}

@Composable
internal fun ChatReadObserver(
    owner: ChatDialogOwner, page: ChatMessageWindow, list: LazyListState, refresh: Long,
    queue: Mutex, current: () -> Boolean, session: suspend () -> Long,
    read: suspend (JSONObject) -> Unit,
) {
    if (page.historical || page.rows.isEmpty()) return
    val lifecycle = LocalView.current.findViewTreeLifecycleOwner()?.lifecycle ?: return
    LaunchedEffect(owner, page, list, refresh, lifecycle) {
        fun visible() = if (current()) page.visibleSequence(list) else 0L
        lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            try {
                snapshotFlow { visible() }.conflate().collect { sequence ->
                    if (sequence <= owner.reads.confirmed) return@collect
                    // Coalesce transient layouts and recheck after waiting behind a poll or send.
                    delay(250)
                    queue.withLock { owner.reads.advance(owner, page, sequence, ::visible, session, read) }
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                // The next successful history refresh re-arms the observer. No extra retry loop.
            }
        }
    }
}
