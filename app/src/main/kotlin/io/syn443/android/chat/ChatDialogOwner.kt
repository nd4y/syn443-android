package io.syn443.android.chat

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import org.json.JSONObject

/** Treat the display name as untrusted even for an authenticated message. */
internal fun attachmentDisplayName(file: JSONObject): String {
    val fallback = "attachment.bin"
    val name = file.opt("name") as? String ?: return fallback
    if (name.length > 255 || name.isBlank() || name == "." || name == ".." ||
        '/' in name || '\\' in name || name.toByteArray().size > 255 ||
        name.codePointCount(0, name.length) > 160) return fallback
    var index = 0
    while (index < name.length) {
        val point = name.codePointAt(index)
        if (Character.isISOControl(point) || Character.getType(point) == Character.FORMAT.toInt() ||
            Character.getType(point) == Character.SURROGATE.toInt()) return fallback
        index += Character.charCount(point)
    }
    return name
}

/** One visit to one dialog. Neither a visit nor its picker request survives recreation. */
internal class ChatDialogOwner(val generation: Long, val conversation: String, readSeq: Long = 0L) {
    init { require(generation >= 0 && conversation.isNotEmpty()) }

    val reads = ChatReadCursor(readSeq)

    class Picker(val compress: Boolean, val download: JSONObject?)
    var picker by mutableStateOf<Picker?>(null)
        private set

    fun open(compress: Boolean = false, download: JSONObject? = null) {
        if (picker == null) picker = Picker(compress, download)
    }

    // Main-thread compare-and-clear. A late result cannot consume a later launch.
    fun take(request: Picker): Boolean {
        if (picker !== request) return false
        picker = null
        return true
    }

    suspend fun current(selected: () -> ChatDialogOwner?, session: suspend () -> Long): Boolean =
        selected() === this && session() == generation && selected() === this

    /** A committed delete must retire its own chip even if ON_STOP cancels
     * the return from SQLite. Never touch a replacement composer. */
    suspend fun removePickedFile(
        file: JSONObject, selected: () -> ChatDialogOwner?, discard: (String) -> Unit, forget: () -> Unit,
    ) {
        if (selected() !== this) return
        persistChatDraft(save = { discard(file.getString("localId")) }) {
            if (selected() === this) forget()
        }
    }

    /** A commit only consumes its own composer. Dispatch needs fresh authority
     * even if the old generation's non-cancellable SQLite write succeeded. */
    suspend fun queue(
        selected: () -> ChatDialogOwner?,
        session: suspend () -> Long,
        unchanged: () -> Boolean,
        save: () -> Unit,
        consume: suspend () -> Unit,
    ): Boolean {
        if (!current(selected, session) || !unchanged()) return false
        persistChatDraft(save) {
            if (selected() === this && unchanged()) consume()
        }
        return current(selected, session)
    }
}

/** Check again after media preparation and SQLite commit. Capture the row on the
 * I/O thread so even cancellation on the way back can reclaim this one file. */
internal suspend fun stagePickedChatFile(
    current: suspend () -> Boolean,
    stage: (checkActive: () -> Unit) -> JSONObject,
    discard: (String) -> Unit,
    publish: (JSONObject) -> Unit,
) {
    if (!current()) return
    var staged: JSONObject? = null
    try {
        val file = withContext(Dispatchers.IO) {
            val context = currentCoroutineContext()
            stage { context.ensureActive() }.also { staged = it }
        }
        if (!current()) return
        currentCoroutineContext().ensureActive()
        publish(file)
        staged = null
    } finally {
        staged?.let { file ->
            withContext(NonCancellable + Dispatchers.IO) { discard(file.getString("localId")) }
        }
    }
}
