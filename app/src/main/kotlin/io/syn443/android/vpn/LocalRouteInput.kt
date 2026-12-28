package io.syn443.android.vpn

import android.content.ContentResolver
import android.content.res.AssetFileDescriptor
import android.net.Uri
import android.os.CancellationSignal
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import java.io.FilterInputStream
import java.io.InputStream
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext

internal fun ContentResolver.openLocalRouteInput(uri: Uri, signal: CancellationSignal): InputStream {
    require(uri.scheme == ContentResolver.SCHEME_CONTENT && !uri.authority.isNullOrBlank())
    return openLocalRouteAsset(checkNotNull(openAssetFileDescriptor(uri, "r", signal)), signal)
}

internal fun openLocalRouteAsset(asset: AssetFileDescriptor, signal: CancellationSignal): InputStream {
    try {
        signal.throwIfCanceled()
        val declared = asset.declaredLength
        require(declared <= LocalRouteEnvelope.MAX_BLOB_BYTES)
        // createInputStream respects asset offsets and owns the descriptor on success.
        val mode = Os.fstat(asset.fileDescriptor).st_mode
        val input = asset.createInputStream()
        if (!OsConstants.S_ISFIFO(mode) && !OsConstants.S_ISSOCK(mode)) return input
        // A provider can leave the write end open without producing any bytes.
        // Closing the read end on another thread need not wake a blocking pipe read.
        return object : FilterInputStream(input) {
            private var remaining = declared
            private val poll = arrayOf(StructPollfd().apply {
                this.fd = asset.fileDescriptor
                events = OsConstants.POLLIN.toShort()
            })

            override fun read(bytes: ByteArray, offset: Int, length: Int): Int {
                if (length == 0) return 0
                if (remaining == 0L) return -1
                do {
                    signal.throwIfCanceled()
                } while (Os.poll(poll, 500) == 0)
                signal.throwIfCanceled()
                val count = super.read(bytes, offset, length)
                if (remaining > 0 && count > 0) remaining -= count
                return count
            }
        }
    } catch (failure: Throwable) {
        asset.close()
        throw failure
    }
}

internal fun readLocalRouteFile(input: InputStream): ByteArray = readLocalRouteFile(input) {}

private inline fun readLocalRouteFile(input: InputStream, checkActive: () -> Unit): ByteArray {
    val limit = LocalRouteEnvelope.MAX_BLOB_BYTES
    val buffer = ByteArray(limit + 1)
    try {
        var size = 0
        while (size <= limit) {
            checkActive()
            val count = input.read(buffer, size, buffer.size - size)
            if (count < 0) break
            require(count in 1..(buffer.size - size))
            size += count
        }
        require(size in 1..limit)
        return buffer.copyOf(size)
    } finally {
        buffer.fill(0)
    }
}

/** Keep both the reader and its cancellation inside the receiver's composition scope. */
internal suspend fun <T> readLocalRouteInput(
    open: (CancellationSignal) -> InputStream?,
    consume: (ByteArray) -> T,
): T = coroutineScope {
    val signal = CancellationSignal()
    val active = AtomicReference<InputStream?>()
    val reader = async(Dispatchers.IO) {
        try {
            val input = checkNotNull(open(signal))
            active.set(input)
            try {
                // Open or any partial read can return after cancellation.
                val blob = readLocalRouteFile(input) { ensureActive() }
                try {
                    active.getAndSet(null)?.close()
                    ensureActive()
                    consume(blob)
                } finally {
                    blob.fill(0)
                }
            } finally {
                active.getAndSet(null)?.close()
            }
        } catch (failure: Exception) {
            // Closing a descriptor during a read can deliver an I/O error instead of EOF.
            ensureActive()
            throw failure
        }
    }
    try {
        reader.await()
    } finally {
        if (!reader.isCompleted) withContext(NonCancellable + Dispatchers.IO) {
            // Both the remote cancellation listener and close() may block.
            runCatching { signal.cancel() }
            runCatching { active.getAndSet(null)?.close() }
        }
    }
}
