package io.syn443.android.vpn

import java.security.MessageDigest

/** Owns one verified copy. Only the borrowing worker may touch it during the callback. */
internal class LocalTrialBytes private constructor(candidate: ByteArray, expectedSha256: String) : AutoCloseable {
    private val lock = Any()
    private var held = checkedCopy(candidate, expectedSha256)
    private var closed = false

    /** Do not retain the array. Closing during use cancels the result, never the wipe. */
    fun <T : Any> borrow(block: (ByteArray) -> T): T? {
        val bytes = synchronized(lock) {
            val value = held ?: return null
            held = null
            value
        }
        val result = try {
            block(bytes)
        } finally {
            bytes.fill(0)
        }
        return synchronized(lock) { if (closed) null else result }
    }

    override fun close() {
        val bytes = synchronized(lock) {
            closed = true
            val value = held
            held = null
            value
        }
        bytes?.fill(0)
    }

    override fun toString() = "LocalTrialBytes([redacted])"

    companion object {
        fun copyOf(candidate: ByteArray, expectedSha256: String): LocalTrialBytes? =
            LocalTrialBytes(candidate, expectedSha256).takeIf { it.held != null }

        private fun checkedCopy(candidate: ByteArray, expectedSha256: String): ByteArray? {
            if (candidate.size !in 1..262_144 || expectedSha256.length != 64) return null
            val copy = candidate.copyOf()
            var verified = false
            try {
                val hash = MessageDigest.getInstance("SHA-256").digest(copy).joinToString("") {
                    (it.toInt() and 255).toString(16).padStart(2, '0')
                }
                verified = hash == expectedSha256
                return if (verified) copy else null
            } finally {
                if (!verified) copy.fill(0)
            }
        }
    }
}
