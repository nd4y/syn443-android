package io.syn443.android.vpn

import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import io.syn443.android.support.DiagnosticWindowSendFence

/** One foreground veto. The duplicate neither owns the UI writer nor grants authority. */
internal class LocalTrialLaunchSignal private constructor(
    private val reader: ParcelFileDescriptor,
    private val window: Window,
) : AutoCloseable {
    private val lock = Any()
    private var checking = 0
    @Volatile private var revoked = false

    /** Serialize clock samples, but never hold the lock over a descriptor operation.
     * The last poller releases the duplicate if a concurrent close revoked it. */
    fun current(): Boolean {
        val inTime = synchronized(lock) {
            if (revoked) return false
            checking++
            window.observe(SystemClock.elapsedRealtime())
        }
        var open = false
        try {
            if (inTime) {
                val descriptor = reader.fileDescriptor
                val poll = StructPollfd().apply { fd = descriptor; events = OsConstants.POLLIN.toShort() }
                open = descriptor.valid() && Os.poll(arrayOf(poll), 0) == 0
            }
        } catch (_: Exception) {
            open = false
        } finally {
            val release = synchronized(lock) {
                checking--
                if (!open || !window.observe(SystemClock.elapsedRealtime())) revoked = true
                revoked && checking == 0
            }
            if (release) releaseReader()
        }
        return !revoked
    }

    override fun close() {
        val release = synchronized(lock) {
            if (revoked) return
            revoked = true
            checking == 0
        }
        if (release) releaseReader()
    }

    private fun releaseReader() {
        runCatching { reader.close() }
    }

    override fun toString() = "LocalTrialLaunchSignal([redacted])"

    /** The original absolute deadline never moves. A rejected observation is terminal. */
    internal class Window(private var previous: Long, private val untilElapsedMs: Long) {
        fun observe(now: Long): Boolean {
            val valid = previous >= 0L && now >= previous && now < untilElapsedMs &&
                untilElapsedMs - previous <= 120_000L
            previous = if (valid) now else -1L
            return valid
        }
    }

    companion object {
        /** Capture on a worker. The caller retains its original reader on every outcome. */
        fun capture(input: ParcelFileDescriptor, untilElapsedMs: Long): LocalTrialLaunchSignal? {
            val now = SystemClock.elapsedRealtime()
            val window = Window(now, untilElapsedMs)
            if (!window.observe(now)) return null
            val copy = try {
                LocalTrialPreflight.worker()
                ParcelFileDescriptor.dup(input.fileDescriptor)
            } catch (_: Exception) { return null }
            val signal = LocalTrialLaunchSignal(copy, window)
            var accepted = false
            try {
                accepted = readEnd(copy) && signal.current()
                return if (accepted) signal else null
            } catch (_: Exception) {
                return null
            } finally {
                if (!accepted) signal.close()
            }
        }

        private fun readEnd(input: ParcelFileDescriptor): Boolean {
            if (!DiagnosticWindowSendFence(input).open()) return false
            val descriptor = input.fileDescriptor
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val mode = Os.fcntlInt(descriptor, OsConstants.F_GETFL, 0) and OsConstants.O_ACCMODE
                return mode == OsConstants.O_RDONLY
            }
            // API 29 has no public fcntlInt. Match AdminTrialRequest without consuming a byte.
            val writable = StructPollfd().apply { fd = descriptor; events = OsConstants.POLLOUT.toShort() }
            return Os.poll(arrayOf(writable), 0) == 0 && Os.read(descriptor, ByteArray(1), 0, 0) == 0
        }
    }
}
