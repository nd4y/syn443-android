package io.syn443.identity

import io.syn443.policy.Canonical
import io.syn443.policy.VerifiedSupportArchivePermit
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest

/**
 * Unverified framing only, not permission, a content-valid ZIP or server authentication.
 * The caller supplies the independently verified original permit interval once.
 * Full remote archive checks, current session, authority and foreground fencing remain required.
 */
class SupportArchiveUploadWire private constructor(
    body: ByteArray,
    private val commandId: String,
    private val requestHash: String,
    private val permitHash: String,
    private val issuedAtMs: Long,
    private val expiresAtMs: Long,
) : AutoCloseable {
    private val lifetime = Any()
    private var wire: ByteArray? = body
    private var closed = false
    private var writing = false
    private val digest = Identity.hash(body)

    val byteSize: Int get() = synchronized(lifetime) { checkOpen(); requireNotNull(wire).size }
    val uploadHash: String get() = synchronized(lifetime) { checkOpen(); digest }

    private fun checkOpen() = check(!closed) { "support_archive_upload_closed" }

    internal fun matches(permit: VerifiedSupportArchivePermit): Boolean = synchronized(lifetime) {
        !closed && commandId == permit.commandId && requestHash == permit.requestHash && permitHash == permit.permitHash &&
            issuedAtMs == permit.issuedAtMs && expiresAtMs == permit.expiresAtMs
    }

    /** The enrolled transport owns and clears this temporary copy. The frame remains revocable. */
    internal fun transportBody(permit: VerifiedSupportArchivePermit): ByteArray = synchronized(lifetime) {
        require(matches(permit))
        requireNotNull(wire).copyOf()
    }

    /**
     * The sink is caller-owned, bounded and synchronous; it must not retain or mutate its input.
     * No stream is closed here. Only one writer may borrow the buffer at a time.
     * Close revokes new access without waiting for the sink, deferring zero until this finally.
     * A failed write grants no receipt and leaves an open body available for an exact retry.
     */
    fun writeTo(sink: OutputStream) {
        val bytes = synchronized(lifetime) {
            checkOpen()
            check(!writing) { "support_archive_upload_busy" }
            writing = true
            requireNotNull(wire)
        }
        try {
            sink.write(bytes)
            synchronized(lifetime) { checkOpen() }
        } finally {
            synchronized(lifetime) {
                writing = false
                if (closed) erase()
            }
        }
    }

    /** Input receipt bytes stay caller-owned; the original interval cannot be replaced by a retry. */
    fun validateReceipt(raw: ByteArray, current: TimeWindow): SupportArchiveUploadReceipt {
        synchronized(lifetime) { checkOpen() }
        val receipt = try {
            require(raw.size in 1..MAX_RECEIPT_BYTES)
            require(current.lowerMs in 1..MAX_INTEGER && current.upperMs in current.lowerMs..MAX_INTEGER)
            require(current.upperMs - current.lowerMs <= 50_000)
            require(current.lowerMs >= issuedAtMs && current.upperMs < expiresAtMs)
            val value = document(raw, 0, raw.size, receiptFields)
            require(integer(value, "schemaVersion") == 1L && text(value, "action") == ACTION && text(value, "state") == "stored")
            require(text(value, "commandId") == commandId && text(value, "requestHash") == requestHash)
            require(text(value, "uploadHash") == digest)
            val accepted = integer(value, "acceptedAtMs")
            require(accepted in issuedAtMs until expiresAtMs && accepted <= current.upperMs)
            SupportArchiveUploadReceipt(commandId, requestHash, digest, accepted)
        } catch (_: Exception) {
            throw IllegalArgumentException("support_archive_upload_receipt_invalid")
        }
        synchronized(lifetime) { checkOpen() }
        return receipt
    }

    override fun close() {
        synchronized(lifetime) {
            closed = true
            if (!writing) erase()
        }
    }

    private fun erase() {
        wire?.fill(0)
        wire = null
    }

    override fun toString() = "SupportArchiveUploadWire([unverified,redacted])"

    companion object {
        const val HEADER_BYTES = 24
        const val MAX_CONFIRMATION_BYTES = 1024
        const val MAX_MANIFEST_BYTES = 16_384
        const val MAX_ARCHIVE_BYTES = 524_288
        const val MAX_UPLOAD_BYTES = 541_720
        const val MAX_RECEIPT_BYTES = 1024
        private const val MAX_INTEGER = 9_007_199_254_740_991L
        private const val ACTION = "diagnostic.archive.upload.v1"
        private val magic = "SYN443UP".toByteArray(Charsets.US_ASCII)
        private val identifier = Regex("[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]")
        private val hexDigest = Regex("[0-9a-f]{64}")
        private val confirmationFields = setOf("schemaVersion", "action", "commandId", "requestHash", "permitHash",
            "decision", "zipSha256", "manifestSha256", "archiveBytes")
        private val receiptFields = setOf("schemaVersion", "action", "commandId", "requestHash", "state", "uploadHash", "acceptedAtMs")

        /** Copies each caller-owned segment once. The caller prevents mutation during this call and clears its own inputs. */
        fun prepare(confirmation: ByteArray, manifest: ByteArray, archive: ByteArray,
                    issuedAtMs: Long, expiresAtMs: Long): SupportArchiveUploadWire {
            require(confirmation.size in 1..MAX_CONFIRMATION_BYTES && manifest.size in 1..MAX_MANIFEST_BYTES &&
                archive.size in 22..MAX_ARCHIVE_BYTES) { "support_archive_upload_invalid" }
            val length = HEADER_BYTES.toLong() + confirmation.size + manifest.size + archive.size
            require(length <= MAX_UPLOAD_BYTES) { "support_archive_upload_invalid" }
            val body = ByteArray(length.toInt())
            ByteBuffer.wrap(body).order(ByteOrder.BIG_ENDIAN).put(magic).putShort(1.toShort()).putShort(0.toShort())
                .putInt(confirmation.size).putInt(manifest.size).putInt(archive.size)
            confirmation.copyInto(body, HEADER_BYTES)
            manifest.copyInto(body, HEADER_BYTES + confirmation.size)
            archive.copyInto(body, HEADER_BYTES + confirmation.size + manifest.size)
            return takeOwnership(body, issuedAtMs, expiresAtMs)
        }

        /**
         * No full-body copy. Oversized arrays are rejected before adoption and remain caller-owned.
         * Every bounded array transfers on entry, including all validation exceptions, which zero it.
         * After transfer the caller must neither retain/mutate/read the array nor share its aliases.
         */
        internal fun takeOwnership(raw: ByteArray, issuedAtMs: Long, expiresAtMs: Long): SupportArchiveUploadWire {
            require(raw.size <= MAX_UPLOAD_BYTES) { "support_archive_upload_invalid" }
            var retained = false
            try {
                require(issuedAtMs in 1..MAX_INTEGER && expiresAtMs in 1..MAX_INTEGER && issuedAtMs < expiresAtMs)
                require(raw.size >= HEADER_BYTES && magic.indices.all { raw[it] == magic[it] })
                val header = ByteBuffer.wrap(raw, 8, 16).order(ByteOrder.BIG_ENDIAN)
                require(header.short.toInt() == 1 && header.short.toInt() == 0)
                val c = header.int.toLong() and 0xffff_ffffL
                val m = header.int.toLong() and 0xffff_ffffL
                val z = header.int.toLong() and 0xffff_ffffL
                require(c in 1..MAX_CONFIRMATION_BYTES.toLong() && m in 1..MAX_MANIFEST_BYTES.toLong() && z in 22..MAX_ARCHIVE_BYTES.toLong())
                require(HEADER_BYTES + c + m + z == raw.size.toLong())
                val endConfirmation = HEADER_BYTES + c.toInt()
                val endManifest = endConfirmation + m.toInt()
                val value = document(raw, HEADER_BYTES, c.toInt(), confirmationFields)
                require(integer(value, "schemaVersion") == 1L && text(value, "action") == ACTION && text(value, "decision") == "approved")
                val id = text(value, "commandId").also { require(identifier.matches(it)) }
                val request = text(value, "requestHash").also { require(identifier.matches(it)) }
                val permit = text(value, "permitHash").also { require(identifier.matches(it)) }
                require(integer(value, "archiveBytes") == z)
                val manifestHash = text(value, "manifestSha256").also { require(hexDigest.matches(it)) }
                val zipHash = text(value, "zipSha256").also { require(hexDigest.matches(it)) }
                require(manifestHash == hashHex(raw, endConfirmation, m.toInt()) && zipHash == hashHex(raw, endManifest, z.toInt()))
                return SupportArchiveUploadWire(raw, id, request, permit, issuedAtMs, expiresAtMs).also { retained = true }
            } catch (_: Exception) {
                throw IllegalArgumentException("support_archive_upload_invalid")
            } finally {
                if (!retained) raw.fill(0)
            }
        }

        private fun document(raw: ByteArray, start: Int, length: Int, fields: Set<String>): JsonObject {
            val value = Canonical.parse(String(raw, start, length, Charsets.UTF_8)).jsonObject
            require(value.keys == fields)
            val exact = Canonical.encode(value).toByteArray(Charsets.UTF_8)
            require(exact.size == length && exact.indices.all { exact[it] == raw[start + it] })
            return value
        }

        private fun text(value: JsonObject, name: String): String = value.getValue(name).jsonPrimitive.let {
            require(it.isString)
            it.content
        }

        private fun integer(value: JsonObject, name: String): Long = value.getValue(name).jsonPrimitive.let {
            require(!it.isString)
            requireNotNull(it.longOrNull).also { number -> require(number in 1..MAX_INTEGER) }
        }

        private fun hashHex(raw: ByteArray, start: Int, length: Int): String {
            val hash = MessageDigest.getInstance("SHA-256").run { update(raw, start, length); digest() }
            val alphabet = "0123456789abcdef"
            return String(CharArray(hash.size * 2) { index ->
                val octet = hash[index / 2].toInt() and 255
                alphabet[if (index % 2 == 0) octet ushr 4 else octet and 15]
            })
        }
    }
}

class SupportArchiveUploadReceipt internal constructor(val commandId: String, val requestHash: String,
                                                      val uploadHash: String, val acceptedAtMs: Long) {
    override fun toString() = "SupportArchiveUploadReceipt([unverified,redacted])"
}
