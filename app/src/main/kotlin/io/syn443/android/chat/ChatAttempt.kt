package io.syn443.android.chat

import org.json.JSONObject

// All these fields live inside the already encrypted draft, never on the wire.
internal const val LOCAL = "_transfer"
internal enum class Delivery(val manual: Boolean, val dispatched: Boolean) {
    QUEUED(false, false), PAUSED(true, false), RETRY(true, false),
    DISPATCHED(false, true), CHECK_RECEIPT(true, true)
}

internal fun delivery(body: JSONObject): Delivery {
    if (!body.has(LOCAL)) return Delivery.QUEUED
    return Delivery.valueOf(body.getJSONObject(LOCAL).getString("state"))
}

internal fun nextAutomatic(drafts: List<Pair<String, JSONObject>>, conversation: String, own: String) =
    drafts.firstOrNull { (_, body) ->
        val target = body.getString("conversation")
        val selected = if (body.opt("incident") == true) own else conversation
        target.isNotEmpty() && target == selected && !delivery(body).manual
    }

/** Frozen click/selection. The snapshot never follows a switched admin dialog. */
internal class DraftSelection(val generation: Long, val conversation: String, val id: String, body: JSONObject) {
    private val snapshot = body.toString()
    fun matches(current: JSONObject) = conversation.isNotEmpty() &&
        conversation == current.opt("conversation") && snapshot == current.toString()
}

/** Each acquisition rotates a private nonce, including retries in the same generation. */
internal class ChatAttempt(val key: DraftSelection, val nonce: String, val draft: JSONObject)
