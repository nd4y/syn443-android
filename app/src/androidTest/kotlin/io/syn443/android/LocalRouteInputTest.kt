package io.syn443.android

import android.content.res.AssetFileDescriptor
import android.os.CancellationSignal
import android.os.OperationCanceledException
import android.os.ParcelFileDescriptor
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.vpn.openLocalRouteAsset
import io.syn443.android.vpn.readLocalRouteFile
import java.io.File
import java.io.FilterInputStream
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.*
import org.junit.Test

class LocalRouteInputTest {
    private fun withPipe(
        exercise: suspend CoroutineScope.(AssetFileDescriptor, ParcelFileDescriptor, CancellationSignal) -> Unit,
    ) = runBlocking {
        val (reader, writer) = ParcelFileDescriptor.createPipe()
        val input = reader.fileDescriptor
        val output = writer.fileDescriptor
        val signal = CancellationSignal()
        reader.use {
            writer.use {
                try {
                    exercise(AssetFileDescriptor(reader, 0L, AssetFileDescriptor.UNKNOWN_LENGTH), writer, signal)
                    // The stream itself must have closed the FD before the fallback cleanup.
                    assertFalse(input.valid())
                } finally {
                    signal.cancel()
                }
            }
        }
        assertFalse(output.valid())
    }

    @Test fun unknownLengthPipeDeliversWholeDocumentAndClosesDescriptors() = withPipe { asset, writer, signal ->
        val expected = ByteArray(16 * 1024 + 97) { (it * 31 + it / 257).toByte() }
        val received = async(Dispatchers.IO) {
            openLocalRouteAsset(asset, signal).use { input ->
                // Force multiple reads even on kernels with a larger pipe capacity.
                readLocalRouteFile(object : FilterInputStream(input) {
                    override fun read(bytes: ByteArray, offset: Int, length: Int): Int =
                        super.read(bytes, offset, minOf(length, 4096))
                })
            }
        }
        val sent = async(Dispatchers.IO) {
            ParcelFileDescriptor.AutoCloseOutputStream(writer).use { it.write(expected) }
        }
        withTimeout(5_000) {
            sent.await()
            assertArrayEquals(expected, received.await())
        }
    }

    @Test fun idlePipeCancelsBeforeWriterCloses() = withPipe { asset, writer, signal ->
        val started = CompletableDeferred<Unit>()
        val pending = async(Dispatchers.IO) {
            openLocalRouteAsset(asset, signal).use { input ->
                started.complete(Unit)
                try {
                    input.read(ByteArray(1), 0, 1)
                    false
                } catch (_: OperationCanceledException) {
                    true
                }
            }
        }
        withTimeout(5_000) { started.await() }
        delay(100)
        assertFalse(pending.isCompleted)
        signal.cancel()
        // Time out only the await so withPipe can close the writer to unblock a broken reader.
        assertTrue(withTimeout(5_000) { pending.await() })
        assertTrue(writer.fileDescriptor.valid())
    }

    @Test fun fileAssetReadsOnlyDeclaredSliceAndClosesDescriptor() {
        val testContext = InstrumentationRegistry.getInstrumentation().targetContext
        val file = File.createTempFile("route-asset-", ".bin", testContext.cacheDir)
        try {
            val expected = byteArrayOf(1, 2, 3, 4, 5)
            file.writeBytes(byteArrayOf(91, 92) + expected + byteArrayOf(93, 94))
            ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY).use { reader ->
                val descriptor = reader.fileDescriptor
                val asset = AssetFileDescriptor(reader, 2L, expected.size.toLong())
                openLocalRouteAsset(asset, CancellationSignal()).use { input ->
                    assertArrayEquals(expected, readLocalRouteFile(input))
                }
                assertFalse(descriptor.valid())
            }
        } finally {
            assertTrue(file.delete() || !file.exists())
        }
    }
}
