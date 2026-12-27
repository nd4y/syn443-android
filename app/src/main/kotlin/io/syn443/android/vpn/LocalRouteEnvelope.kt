package io.syn443.android.vpn

import android.os.SystemClock
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.spec.MGF1ParameterSpec
import java.security.spec.RSAKeyGenParameterSpec
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import javax.crypto.spec.SecretKeySpec

/**
 * One in-memory recipient per explicit import. Construct and open on a worker.
 * The envelope binds bytes to this recipient. It does not identify the sender
 * or authorize a route. The caller must review, validate and erase the result.
 */
internal class LocalRouteEnvelope(
    private val elapsedMs: () -> Long = SystemClock::elapsedRealtime,
) : AutoCloseable {
    companion object {
        const val MAX_RAW_BYTES = 262_144
        private const val RSA_BYTES = 384
        private const val NONCE_BYTES = 12
        private const val TAG_BYTES = 16
        private const val HEADER_BYTES = 8 + RSA_BYTES + NONCE_BYTES
        const val MAX_BLOB_BYTES = HEADER_BYTES + MAX_RAW_BYTES + TAG_BYTES
        private const val LIFETIME_MS = 600_000L
        private val magic = "SYN443R1".toByteArray(Charsets.US_ASCII)

        private fun invalid(): Nothing = throw IllegalArgumentException("invalid_local_route_envelope")

        private fun release(key: PrivateKey) {
            // Some software providers implement Destroyable only as a throwing default.
            try { key.destroy() } catch (_: Exception) { /* Drop the final application reference. */ }
        }
    }

    private val spki: ByteArray
    val publicKey: String
    private var pending: PrivateKey?
    private var closed = false
    private val created: Long

    init {
        val pair = KeyPairGenerator.getInstance("RSA").apply {
            initialize(RSAKeyGenParameterSpec(RSA_BYTES * 8, RSAKeyGenParameterSpec.F4))
        }.generateKeyPair()
        spki = pair.public.encoded
        publicKey = Base64.getUrlEncoder().withoutPadding().encodeToString(spki)
        pending = pair.private
        created = elapsedMs()
    }

    private fun live(): Boolean {
        val now = elapsedMs()
        return created >= 0 && now >= created && now - created < LIFETIME_MS
    }

    /** Every attempt spends the key, including a parse error or failed authentication. */
    fun open(blob: ByteArray): ByteArray {
        val key = synchronized(this) { pending.also { pending = null } } ?: invalid()
        try {
            require(live() && blob.size in (HEADER_BYTES + TAG_BYTES + 1)..MAX_BLOB_BYTES)
            val frame = blob.copyOf()
            require(frame.copyOfRange(0, magic.size).contentEquals(magic))
            val material = Cipher.getInstance("RSA/ECB/OAEPPadding").run {
                init(Cipher.DECRYPT_MODE, key, OAEPParameterSpec("SHA-256", "MGF1",
                    MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT))
                doFinal(frame, magic.size, RSA_BYTES)
            }
            val plaintext = try {
                require(material.size == 32)
                Cipher.getInstance("AES/GCM/NoPadding").run {
                    init(Cipher.DECRYPT_MODE, SecretKeySpec(material, "AES"),
                        GCMParameterSpec(TAG_BYTES * 8, frame, HEADER_BYTES - NONCE_BYTES, NONCE_BYTES))
                    updateAAD(frame, 0, HEADER_BYTES)
                    updateAAD(spki)
                    doFinal(frame, HEADER_BYTES, frame.size - HEADER_BYTES)
                }
            } finally {
                material.fill(0)
            }
            try {
                synchronized(this) {
                    require(!closed && live() && plaintext.size in 1..MAX_RAW_BYTES)
                    return plaintext
                }
            } catch (failure: Exception) {
                plaintext.fill(0)
                throw failure
            }
        } catch (_: Exception) {
            // Never propagate provider details, input bytes or exceptions with a cause.
            invalid()
        } finally {
            release(key)
        }
    }

    override fun close() {
        val key = synchronized(this) {
            closed = true
            pending.also { pending = null }
        }
        if (key != null) release(key)
    }
}
