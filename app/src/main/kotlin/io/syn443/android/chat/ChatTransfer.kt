package io.syn443.android.chat

import android.util.Base64
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest

/** One main-confined owner per send. Only an explicit upload click requests a durable pause. */
internal class ChatSend(
    val key: DraftSelection,
    private val store: ChatOutbox,
    private val request: suspend (String, JSONObject) -> Any,
) {
    enum class Stage { STARTING, UPLOADING, PAUSING, COMMITTING, FINISHED }
    var stage by mutableStateOf(Stage.STARTING)
        private set
    private var worker: Job? = null

    fun pause(): Boolean {
        val active = worker ?: return false
        if (stage != Stage.UPLOADING || !active.isActive) return false
        stage = Stage.PAUSING
        active.cancel()
        return true
    }

    suspend fun send(manual: Boolean, progress: (String) -> Unit): JSONObject? {
        check(stage == Stage.STARTING)
        val attempt = withContext(Dispatchers.IO) { store.acquire(key, manual) }
        val draft = attempt.draft
        val files = draft.getJSONArray("files")
        var transferring: Int? = null
        try {
            return coroutineScope {
                if (!delivery(draft).dispatched && files.length() > 0) {
                    worker = checkNotNull(currentCoroutineContext()[Job])
                    stage = Stage.UPLOADING
                    for (i in 0 until files.length()) {
                        transferring = i
                        upload(attempt, i, files, progress)
                    }
                    transferring = null
                    ensureActive()
                    check(stage == Stage.UPLOADING)
                }
                // Main-thread barrier. No suspension between the last cancellation
                // check and hiding Pause. Replays can only use these exact IDs.
                stage = Stage.COMMITTING
                val ids = withContext(Dispatchers.IO) { store.seal(attempt) }
                ensureActive()
                progress("Отправка сообщения")
                val body = JSONObject().put("conversation", key.conversation).put("clientId", key.id)
                    .put("text", draft.getString("text")).put("attachments", JSONArray(ids))
                val result = try {
                    request("send", body) as? JSONObject ?: throw ChatFailure("INVALID_REPLY")
                } catch (failure: ChatFailure) {
                    if (failure.code == "CHAT_UPLOAD_INCOMPLETE") {
                        if (ids.isEmpty()) throw ChatFailure("INVALID_REPLY")
                        withContext(NonCancellable + Dispatchers.IO) { store.retryUnpublished(attempt, ids) }
                    }
                    throw failure
                }
                withContext(NonCancellable + Dispatchers.IO) { store.confirm(attempt, ids, result) }
                result
            }
        } catch (error: Exception) {
            if (stage == Stage.PAUSING) {
                withContext(NonCancellable + Dispatchers.IO) { store.pause(attempt) }
                return null
            }
            // A missing/expired upload and a malformed response must not spin
            // in the poller. Only an explicit retry can reacquire the file.
            if (error is ChatFailure && error.code in setOf("CONFLICT", "INVALID_REPLY", "ACCESS_DENIED")) {
                // Expired reservations and denied uploads share HTTP 403. Forget
                // only this pre-dispatch handle and require explicit review.
                // Reacquisition uses the original client ID with a fresh ACL check.
                withContext(NonCancellable + Dispatchers.IO) { store.requireReview(attempt, transferring) }
            }
            throw error
        } finally {
            worker = null
            stage = Stage.FINISHED
        }
    }

    private suspend fun upload(attempt: ChatAttempt, index: Int, files: JSONArray, progress: (String) -> Unit) {
        val info = files.getJSONObject(index)
        val existing = attempt.draft.getJSONObject(LOCAL).getJSONArray("uploads").optString(index, "")
        val answer = if (existing.isNotEmpty()) request("uploads/status", JSONObject().put("upload", existing))
        else {
            val begin = JSONObject()
            for (field in listOf("clientId", "name", "mime", "kind", "size", "sha256")) begin.put(field, info.get(field))
            request("uploads/begin", begin.put("conversation", key.conversation))
        }
        val status = answer as? JSONObject ?: throw ChatFailure("INVALID_REPLY")
        val attachment = status.optJSONObject("attachment") ?: throw ChatFailure("INVALID_REPLY")
        val remote = attachment.opt("id") as? String ?: throw ChatFailure("INVALID_REPLY")
        if (!remote.matches(Regex("[0-9a-f]{32}")) || existing.isNotEmpty() && existing != remote ||
            listOf("name", "mime", "kind", "sha256").any { attachment.opt(it) != info.getString(it) } ||
            (attachment.opt("size") !is Int && attachment.opt("size") !is Long) ||
            attachment.optLong("size") != info.getLong("size") ||
            status.opt("complete") !is Boolean) throw ChatFailure("INVALID_REPLY")
        if (existing.isEmpty()) withContext(NonCancellable + Dispatchers.IO) {
            store.recordUpload(attempt, index, remote)
        }
        currentCoroutineContext().ensureActive()
        if (status.getBoolean("complete")) return
        val count = ((info.getLong("size") + ChatLimits.chunk - 1) / ChatLimits.chunk).toInt()
        val parts = status.optJSONArray("parts") ?: throw ChatFailure("INVALID_REPLY")
        val present = mutableSetOf<Int>()
        if (parts.length() > count) throw ChatFailure("INVALID_REPLY")
        for (i in 0 until parts.length()) {
            val part = parts.opt(i) as? Int ?: throw ChatFailure("INVALID_REPLY")
            if (part !in 0 until count || !present.add(part)) throw ChatFailure("INVALID_REPLY")
        }
        for (part in 0 until count) {
            currentCoroutineContext().ensureActive()
            if (part !in present) {
                val bytes = withContext(Dispatchers.IO) { store.chunk(info.getString("localId"), part) }
                request("uploads/part", JSONObject().put("upload", remote).put("part", part)
                    .put("data", Base64.encodeToString(bytes, Base64.NO_WRAP)).put("sha256", ChatLimits.hash(bytes)))
            }
            progress("Файл ${index + 1} из ${files.length()} - ${(part + 1) * 100 / count}%")
        }
        currentCoroutineContext().ensureActive()
        request("uploads/complete", JSONObject().put("upload", remote))
    }
}

object ChatTransfer {
    suspend fun download(client:ChatClient,attachment:JSONObject,target:File,progress:(String)->Unit) {
        val size=attachment.getLong("size");require(size in 1..ChatLimits.file.toLong())
        val hash=MessageDigest.getInstance("SHA-256")
        try {withContext(Dispatchers.IO) {
            target.outputStream().use {out->
                val count=((size+ChatLimits.chunk-1)/ChatLimits.chunk).toInt()
                for(part in 0 until count) {
                    ensureActive()
                    val result=client.objectCall("download",JSONObject().put("attachment",attachment.getString("id")).put("part",part))
                    val data=Base64.decode(result.getString("data"),Base64.NO_WRAP)
                    require(data.size==minOf(ChatLimits.chunk.toLong(),size-part.toLong()*ChatLimits.chunk).toInt() && ChatLimits.hash(data)==result.getString("sha256"))
                    hash.update(data);out.write(data);withContext(Dispatchers.Main) {progress("Скачивание: ${(part+1)*100/count}%")}
                }
            }
            require(hash.digest().joinToString("") {"%02x".format(it)}==attachment.getString("sha256"))
        }} catch(e:Exception) {target.delete();throw e}
    }
}
