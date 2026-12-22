package io.syn443.android.chat

import android.os.Bundle
import io.syn443.policy.Policy
import kotlinx.coroutines.*
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.json.JSONArray
import org.json.JSONObject
import org.json.JSONTokener

/** The private Binder mailbox transports each JSON body once, as bounded UTF-8.
 * Keep the server's existing limits and avoid a second layer of JSON escaping. */
internal object ChatIpc {
    private const val MAX_REPLY = 524_288
    private const val MAX_BASE64 = ((ChatLimits.chunk + 2) / 3) * 4
    fun requestLimit(action: String) = if (action == "uploads/part") 360_448 else 32_768

    private fun encodePart(body: JSONObject): String {
        // Android JSONObject escapes each slash. Even a valid full part of 0xff
        // would grow beyond both the request budget and the Binder transaction.
        require(body.length() == 4)
        val data = body.get("data") as String
        require(data.length in 4..MAX_BASE64 && (data.length < MAX_BASE64 || data.endsWith("==")))
        return buildJsonObject {
            put("upload", body.get("upload") as String)
            put("part", body.get("part") as Int)
            put("data", data)
            put("sha256", body.get("sha256") as String)
        }.toString()
    }

    fun start(generation: Long, action: String, body: JSONObject): Bundle {
        require(generation >= 0 && action.length in 1..32)
        val json = if (action == "uploads/part") encodePart(body) else body.toString()
        val bytes = json.toByteArray(Charsets.UTF_8)
        require(bytes.size in 1..requestLimit(action))
        return Bundle().apply {
            putLong("generation", generation)
            putString("action", action)
            putByteArray("body", bytes)
        }
    }

    class Request(val generation: Long, val action: String, val body: String)

    fun readStart(args: Bundle): Request {
        val generation = args.getLong("generation", -1)
        val action = requireNotNull(args.getString("action"))
        val bytes = requireNotNull(args.getByteArray("body"))
        require(generation >= 0 && action.length in 1..32 && bytes.size in 1..requestLimit(action))
        return Request(generation, action, Policy.utf8(bytes))
    }

    fun result(reply: JSONObject) = Bundle().apply {
        val state = reply.getString("state")
        putString("state", state)
        when (state) {
            "done" -> {
                val bytes = reply.getString("body").toByteArray(Charsets.UTF_8)
                require(bytes.size in 1..MAX_REPLY)
                putByteArray("body", bytes)
            }
            "failed" -> putString("reason", reply.getString("reason"))
            "gone", "pending" -> Unit
            else -> error("invalid chat state")
        }
    }

    fun readResult(reply: Bundle): Any? = when (reply.getString("state")) {
        "pending" -> null
        "gone" -> throw ChatFailure("ACCOUNT_CHANGED")
        "failed" -> throw ChatFailure(reply.getString("reason") ?: "INVALID_REPLY")
        "done" -> {
            val bytes = reply.getByteArray("body")?.takeIf { it.size in 1..MAX_REPLY }
                ?: throw ChatFailure("INVALID_REPLY")
            // The controller has already authenticated and parsed this document.
            val value = try { JSONTokener(Policy.utf8(bytes)).nextValue() }
                catch (_: Exception) { throw ChatFailure("INVALID_REPLY") }
            if (value !is JSONObject && value !is JSONArray) throw ChatFailure("INVALID_REPLY")
            value
        }
        else -> throw ChatFailure("INVALID_REPLY")
    }

    suspend fun exchange(
        generation: Long, action: String, body: JSONObject, timeoutMillis: Long = 55_000,
        call: (method: String, id: String, args: Bundle?) -> Bundle?,
    ): Any = withContext(Dispatchers.IO) {
        val id = ChatLimits.id()
        val start = start(generation, action, body)
        val poll = Bundle().apply { putLong("generation", generation) }
        ensureActive()
        try {
            val response = withTimeoutOrNull(timeoutMillis) {
                if (call("chat-start", id, start)?.getBoolean("ok") != true) throw ChatFailure("BUSY")
                var value: Any? = null
                while (value == null) {
                    ensureActive()
                    val result = call("chat-result", id, poll) ?: throw ChatFailure("UNAVAILABLE")
                    ensureActive()
                    value = readResult(result)
                    if (value == null) delay(80)
                }
                value
            }
            // Only our deadline is a transport error. Caller cancellation must
            // still stop the operation and must never disable the refresh loop.
            ensureActive()
            response ?: throw ChatFailure("TRANSPORT")
        } finally {
            withContext(NonCancellable) { runCatching { call("chat-cancel", id, null) } }
        }
    }
}
