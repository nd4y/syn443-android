package io.syn443.android.vpn

import io.syn443.policy.TrustedTime
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Review display only. Neither a successful check nor the two cutoffs authorize a launch. */
internal class AdminTrialReply private constructor(
    val verified: Boolean, val untilElapsedMs: Long, val restoreUntilElapsedMs: Long,
) {
    fun encode(): ByteArray {
        if (untilElapsedMs == 0L) return if (verified) byteArrayOf(1) else byteArrayOf(0)
        return ByteBuffer.allocate(MAX_BYTES).order(ByteOrder.BIG_ENDIAN)
            .put(OFFER).putLong(untilElapsedMs).putLong(restoreUntilElapsedMs).array()
    }

    override fun toString() = "AdminTrialReply([redacted])"

    companion object {
        const val MAX_BYTES = 17
        private const val OFFER: Byte = 2
        private const val MAX_INTERVAL_MS = 120_000L

        fun checked(passed: Boolean) = AdminTrialReply(passed, 0, 0)

        fun offer(now: Long, untilElapsedMs: Long, restoreUntilElapsedMs: Long): AdminTrialReply {
            // Both bounds are absolute on the same elapsed clock. Transit consumes time.
            require(now >= 0 && untilElapsedMs > now && restoreUntilElapsedMs > untilElapsedMs &&
                restoreUntilElapsedMs <= TrustedTime.MAX && untilElapsedMs - now <= MAX_INTERVAL_MS &&
                restoreUntilElapsedMs - untilElapsedMs <= MAX_INTERVAL_MS)
            return AdminTrialReply(true, untilElapsedMs, restoreUntilElapsedMs)
        }

        fun decode(bytes: ByteArray, now: Long): AdminTrialReply = try {
            when (bytes.size) {
                1 -> when (bytes[0].toInt()) {
                    0 -> checked(false)
                    1 -> checked(true)
                    else -> throw IllegalArgumentException()
                }
                MAX_BYTES -> {
                    val input = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN)
                    require(input.get() == OFFER)
                    val until = input.long
                    val restore = input.long
                    offer(now, until, restore)
                }
                else -> throw IllegalArgumentException()
            }
        } finally {
            bytes.fill(0)
        }
    }
}
