package io.syn443.host

import java.nio.ByteBuffer

/**
 * Durable evidence that the controller verified this process and was about to
 * send a TUN descriptor. Never a permit to start or an indication of exit.
 * No session token, configuration, application data or network identifiers.
 */
class NativeOwnerReceipt(
    val uid: Int, val boot: Int, val pid: Int, val startTicks: Long, val generation: Long,
) {
    init { require(uid > 0 && boot >= 0 && pid > 0 && startTicks > 0 && generation > 0) }

    fun matches(currentUid: Int, currentBoot: Int, process: Int, ticks: Long, currentGeneration: Long): Boolean =
        uid == currentUid && boot == currentBoot && pid == process && startTicks == ticks &&
            generation <= currentGeneration

    fun encode(): ByteArray = ByteBuffer.allocate(SIZE).putInt(FORMAT).putInt(uid).putInt(boot)
        .putInt(pid).putLong(startTicks).putLong(generation).array()

    override fun toString() = "NativeOwnerReceipt([redacted])"

    companion object {
        const val SIZE = 32
        private const val FORMAT = 1

        fun decode(bytes: ByteArray): NativeOwnerReceipt? {
            if (bytes.size != SIZE) return null
            val buffer = ByteBuffer.wrap(bytes)
            if (buffer.int != FORMAT) return null
            return try {
                NativeOwnerReceipt(buffer.int, buffer.int, buffer.int, buffer.long, buffer.long)
            } catch (_: IllegalArgumentException) { null }
        }
    }
}
