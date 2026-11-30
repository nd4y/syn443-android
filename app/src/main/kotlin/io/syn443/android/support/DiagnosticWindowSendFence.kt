package io.syn443.android.support

import android.os.Looper
import android.os.MessageQueue
import android.os.ParcelFileDescriptor
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd

/**
 * The UI closes the only writer when leaving the foreground. The controller can
 * check the read end without waiting on the UI process or its revoke RPC.
 */
internal class DiagnosticWindowSendFence(private val input: ParcelFileDescriptor) : AutoCloseable {
    private val fd = input.fileDescriptor
    private val queue = Looper.getMainLooper().queue

    fun open(): Boolean = runCatching {
        fd.valid() && OsConstants.S_ISFIFO(Os.fstat(fd).st_mode) && Os.poll(arrayOf(
            StructPollfd().apply { this.fd = this@DiagnosticWindowSendFence.fd; events = OsConstants.POLLIN.toShort() },
        ), 0) == 0
    }.getOrDefault(false)

    /** Receipt, clock and session checks may block. Check the pipe after them on the effect's own turn. */
    fun applyIfOpenAfter(authorize: () -> Boolean, effect: () -> Boolean): Boolean =
        authorize() && open() && effect()

    fun watch(onClosed: () -> Unit) {
        val events = MessageQueue.OnFileDescriptorEventListener.EVENT_INPUT or MessageQueue.OnFileDescriptorEventListener.EVENT_ERROR
        queue.addOnFileDescriptorEventListener(fd, events) { _, _ ->
            onClosed()
            0
        }
    }

    override fun close() {
        queue.removeOnFileDescriptorEventListener(fd)
        runCatching { input.close() }
    }
}
