package io.syn443.identity

import io.syn443.policy.Canonical
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/**
 * Pure framing after allowlist verification. This object confers no authority.
 * A caller must hold the current foreground approval, signed permit and device
 * session both before handing bytes to transport and before accepting a receipt.
 */
internal class RemoteArchiveUpload(
    private val archive: RemoteSupportArchive,
    private val commandId: String,
    private val requestHash: String,
    private val permitHash: String,
    private val issuedAtMs: Long,
    private val expiresAtMs: Long
) {
    init {
        require(listOf(commandId, requestHash, permitHash).all { DIGEST.matches(it) })
        require(issuedAtMs in 1 until expiresAtMs && expiresAtMs <= MAX_TIME)
        require(expiresAtMs - issuedAtMs <= 900_000L)
    }

    private fun checkWindow(nowMs: Long) = require(nowMs in issuedAtMs until expiresAtMs)

    // The declaration binds the exact bytes but is not itself a record of consent.
    fun declaration(nowMs: Long): ByteArray {
        checkWindow(nowMs)
        return Canonical.encode(buildJsonObject {
            put("action", ACTION)
            put("archiveBytes", archive.size)
            put("commandId", commandId)
            put("decision", "approved")
            put("manifestSha256", archive.manifestSha256)
            put("permitHash", permitHash)
            put("requestHash", requestHash)
            put("schemaVersion", 1)
            put("zipSha256", archive.sha256)
        }).toByteArray(Charsets.US_ASCII)
    }

    // Only return a fresh copy. Never borrow the mutable confirmation for I/O.
    fun body(confirmation: ByteArray, nowMs: Long): ByteArray {
        val expected = declaration(nowMs)
        require(expected.contentEquals(confirmation))
        val manifest = archive.manifestBytes()
        val zip = archive.archiveBytes()
        try {
            val prefix = header(expected.size, manifest.size, zip.size)
            return ByteBuffer.allocate(prefix.size + expected.size + manifest.size + zip.size)
                .put(prefix).put(expected).put(manifest).put(zip).array()
        } finally {
            expected.fill(0)
            manifest.fill(0)
            zip.fill(0)
        }
    }

    /** Return the original server acceptance time only for an exact canonical receipt. */
    fun acceptedAt(confirmation: ByteArray, reply: ByteArray, nowMs: Long): Long {
        checkWindow(nowMs)
        require(reply.size in 1..1024)
        val raw = reply.copyOf()
        val prefix = "{\"acceptedAtMs\":"
        val comma = raw.indexOf(','.code.toByte())
        require(comma in (prefix.length + 1)..(prefix.length + 16))
        val stamp = String(raw, prefix.length, comma - prefix.length, Charsets.US_ASCII)
        val accepted = requireNotNull(stamp.toLongOrNull())
        require(accepted in issuedAtMs..nowMs)
        val sent = body(confirmation, nowMs)
        val uploadHash = try { Identity.hash(sent) } finally { sent.fill(0) }
        // Byte equality also rejects duplicate or extra keys, wrong types,
        // non-ASCII data, alternate numbers, changed order and trailing data.
        val expected = Canonical.encode(buildJsonObject {
            put("acceptedAtMs", accepted)
            put("action", ACTION)
            put("commandId", commandId)
            put("requestHash", requestHash)
            put("schemaVersion", 1)
            put("state", "stored")
            put("uploadHash", uploadHash)
        }).toByteArray(Charsets.US_ASCII)
        require(raw.contentEquals(expected))
        return accepted
    }

    override fun toString() = "RemoteArchiveUpload([redacted])"

    companion object {
        const val CONTENT_TYPE = "application/vnd.syn443.support-archive.v1"
        const val MAX_BYTES = 541_720
        private const val ACTION = "diagnostic.archive.upload.v1"
        private const val MAX_TIME = 9_007_199_254_740_991L
        private val DIGEST = Regex("[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]")

        internal fun header(confirmation: Int, manifest: Int, zip: Int): ByteArray {
            require(confirmation in 1..1024 && manifest in 1..16_384 && zip in 22..524_288)
            return ByteBuffer.allocate(24).order(ByteOrder.BIG_ENDIAN)
                .put("SYN443UP".toByteArray(Charsets.US_ASCII))
                .putShort(1).putShort(0).putInt(confirmation).putInt(manifest).putInt(zip).array()
        }
    }
}
