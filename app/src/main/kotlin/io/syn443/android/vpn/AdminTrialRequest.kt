package io.syn443.android.vpn

import android.os.Build
import android.os.Bundle
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import androidx.core.os.BundleCompat
import io.syn443.android.admin.AdminEditorModel
import io.syn443.android.admin.editorDigest
import io.syn443.android.support.DiagnosticWindowSendFence

/** The controller independently reopens the exact live review. No trial
 * material, editor contents, capability flag or consent crosses this boundary. */
internal class AdminTrialRequest private constructor(
    val generation: Long,
    val document: String,
    val revision: Long,
    val review: String,
    val deadline: Long,
) {
    init {
        require(generation in 0L..MAX && revision in 1L..MAX)
        require(editorDigest(document) && editorDigest(review))
        require(deadline in 1L..MAX && SystemClock.elapsedRealtime() < deadline)
    }

    override fun toString() = "AdminTrialRequest([redacted])"

    companion object {
        private const val MAX = 9_007_199_254_740_991L
        private val operation = Regex("[a-f0-9]{32}")
        private val fields = setOf("generation", "documentBinding", "localRevision", "reviewBinding",
            "reviewDeadline", "owner", "foreground")

        private fun open(input: ParcelFileDescriptor): Boolean = try {
            val descriptor = input.fileDescriptor
            if (!DiagnosticWindowSendFence(input).open()) false
            else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val mode = Os.fcntlInt(descriptor, OsConstants.F_GETFL, 0) and OsConstants.O_ACCMODE
                mode == OsConstants.O_RDONLY
            } else {
                // API 29 has no public fcntlInt. Reject writable pipes and verify read access
                // without waiting for or consuming data, even when the pipe is full.
                val writable = StructPollfd().apply { fd = descriptor; events = OsConstants.POLLOUT.toShort() }
                Os.poll(arrayOf(writable), 0) == 0 && Os.read(descriptor, ByteArray(1), 0, 0) == 0
            }
        } catch (_: Exception) { false }

        /** The caller owns its reader through the resolver call. */
        fun bundle(generation: Long, model: AdminEditorModel, owner: IBinder, reader: ParcelFileDescriptor): Bundle {
            require(model.canCheckLocalTrial && owner.isBinderAlive && open(reader))
            val request = AdminTrialRequest(generation, model.documentBinding, model.localRevision,
                model.reviewBinding, model.reviewDeadlineElapsed)
            return Bundle().apply {
                putLong("generation", request.generation)
                putString("documentBinding", request.document)
                putLong("localRevision", request.revision)
                putString("reviewBinding", request.review)
                putLong("reviewDeadline", request.deadline)
                putBinder("owner", owner)
                putParcelable("foreground", reader)
            }
        }

        /** Consume the provider's reader even on a malformed request. The
         * controller takes the duplicate on either normal return from start. */
        @Suppress("DEPRECATION")
        fun submit(
            id: String?, input: Bundle,
            start: (String, AdminTrialRequest, IBinder, ParcelFileDescriptor) -> Boolean,
        ): Boolean {
            var pending: ParcelFileDescriptor? = null
            return try {
                val reader = BundleCompat.getParcelable(input, "foreground", ParcelFileDescriptor::class.java)
                    ?: return false
                val (request, owner) = reader.use {
                    require(id != null && operation.matches(id) && input.keySet() == fields)
                    val owner = requireNotNull(input.get("owner") as? IBinder)
                    val request = AdminTrialRequest(
                        requireNotNull(input.get("generation") as? Long),
                        requireNotNull(input.get("documentBinding") as? String),
                        requireNotNull(input.get("localRevision") as? Long),
                        requireNotNull(input.get("reviewBinding") as? String),
                        requireNotNull(input.get("reviewDeadline") as? Long),
                    )
                    pending = ParcelFileDescriptor.dup(it.fileDescriptor)
                    request to owner
                }
                val transferred = checkNotNull(pending)
                if (!owner.isBinderAlive || !open(transferred) || SystemClock.elapsedRealtime() >= request.deadline)
                    return false
                val accepted = start(requireNotNull(id), request, owner, transferred)
                pending = null
                accepted
            } catch (_: Exception) {
                false
            } finally {
                runCatching { pending?.close() }
            }
        }

        fun result(passed: Boolean): ByteArray = if (passed) byteArrayOf(1) else byteArrayOf(0)

        fun decode(bytes: ByteArray): Boolean = try {
            when (bytes.singleOrNull()?.toInt()) {
                0 -> false
                1 -> true
                else -> throw IllegalArgumentException()
            }
        } finally {
            bytes.fill(0)
        }
    }
}
