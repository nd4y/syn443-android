package io.syn443.android.admin

import io.syn443.identity.AdminRevocationStatus
import io.syn443.identity.Identity
import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import kotlinx.serialization.json.*

/** Same-UID envelopes only. The server request IDs never leave the controller. */
internal object AdminRevocationIpc {
    const val REVIEW_BYTES = 1536
    const val RECEIPT_BYTES = 128
    const val MAX_AGE_MS = 180_000L

    fun review(status: AdminRevocationStatus, handle: String, until: Long): String {
        val raw = status.wireJson().toByteArray(Charsets.UTF_8)
        return try {
            require(raw.size in 1..AdminReadAction.REVOCATION.maxBytes)
            Canonical.encode(buildJsonObject {
                put("status", Identity.encode(raw))
                put("reviewHandle", handle)
                put("reviewUntilElapsedMs", until)
            })
        } finally { raw.fill(0) }
    }

    private fun JsonObject.string(key: String) = getValue(key).jsonPrimitive.also { require(it.isString) }.content
    private fun JsonObject.integer(key: String) = getValue(key).jsonPrimitive.let {
        it.long.also { number -> require(it == JsonPrimitive(number)) }
    }

    fun view(raw: ByteArray, device: String, now: Long): AdminAccessView {
        require(raw.size in 1..REVIEW_BYTES && now >= 0)
        val body = Canonical.parse(Policy.utf8(raw)).jsonObject
        require(body.keys == setOf("status", "reviewHandle", "reviewUntilElapsedMs"))
        val status = Policy.decode64(body.string("status"))
        val view = try { accessView(status, device) } finally { status.fill(0) }
        val handle = body.string("reviewHandle")
        val until = body.integer("reviewUntilElapsedMs")
        if (handle.isEmpty()) {
            require(until == 0L)
            return view
        }
        require(view.controlAccess == "active" && editorDigest(handle) && until > 0 && until - now <= MAX_AGE_MS)
        if (now >= until) return view
        return view.copy(reviewHandle = handle, reviewUntilElapsedMs = until)
    }

    fun receipt(device: String, recordedAtMs: Long): ByteArray = Canonical.encode(buildJsonObject {
        require(AdminWire.id.matches(device) && recordedAtMs in 1..9_007_199_254_740_991L)
        put("device", device)
        put("recordedAtMs", recordedAtMs)
    }).toByteArray(Charsets.UTF_8).also { require(it.size in 1..RECEIPT_BYTES) }

    fun recorded(raw: ByteArray, device: String): Long {
        require(raw.size in 1..RECEIPT_BYTES && AdminWire.id.matches(device))
        val body = Canonical.parse(Policy.utf8(raw)).jsonObject
        require(body.keys == setOf("device", "recordedAtMs") && body["device"] == JsonPrimitive(device))
        return body.integer("recordedAtMs").also { require(it in 1..9_007_199_254_740_991L) }
    }
}
