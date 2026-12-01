package io.syn443.identity

import io.syn443.policy.VerifiedSupportArchivePermit
import java.net.URI

object SupportArchiveDelivery {
    const val OFFER_PATH = "/v1/device/support-archive/offer"
    const val UPLOAD_PATH = "/v1/device/support-archive/upload"
    const val MAX_OFFER_BYTES = 4096
    const val UPLOAD_MEDIA_TYPE = "application/vnd.syn443.support-archive.v1"
    private const val minimumFrame = SupportArchiveUploadWire.HEADER_BYTES + 1 + 1 + 22

    fun limit(path: String): Int? = when (path) {
        OFFER_PATH -> 2
        UPLOAD_PATH -> SupportArchiveUploadWire.MAX_UPLOAD_BYTES
        else -> null
    }

    internal fun mediaType(path: String) = if (path == UPLOAD_PATH) UPLOAD_MEDIA_TYPE else "application/json"

    internal fun requireRequest(method: String, uri: URI, body: ByteArray?): Int? {
        val path = uri.path ?: return null
        val limit = limit(path) ?: return null
        require(uri.rawPath == uri.path && uri.rawQuery == null && uri.rawFragment == null && method == "POST")
        val bytes = requireNotNull(body)
        if (uri.path == OFFER_PATH) require(bytes.contentEquals(byteArrayOf(123, 125)))
        else require(bytes.size in minimumFrame..limit)
        return limit
    }
}

class SupportArchiveOffer internal constructor(
    val permit: VerifiedSupportArchivePermit,
    val time: TrustedTime,
    private val session: SessionReply,
) {
    internal fun matches(current: SessionReply): Boolean =
        current == session && permit.matchesSession(current.session.deviceId, current.keyThumbprint)

    override fun toString() = "SupportArchiveOffer([redacted])"
}
