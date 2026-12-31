package io.syn443.android

import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import androidx.test.ext.junit.runners.AndroidJUnit4
import io.syn443.android.admin.AdvisoryScreen
import io.syn443.android.support.DiagnosticWindowSendFence
import io.syn443.android.vpn.LocalTrialLaunchSignal
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.io.IOException
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

@RunWith(AndroidJUnit4::class)
class AdminTrialScreenPipeTest {
    private fun refused(open: () -> ParcelFileDescriptor) {
        try {
            open().use { fail("Unexpected foreground pipe") }
        } catch (_: IllegalStateException) {
            // The screen rejected this use before issuing a reader.
        }
    }

    private fun disconnected(reader: ParcelFileDescriptor) {
        val poll = StructPollfd().apply { fd = reader.fileDescriptor; events = OsConstants.POLLIN.toShort() }
        assertTrue(reader.fileDescriptor.valid())
        assertEquals(1, Os.poll(arrayOf(poll), 0))
        assertTrue(poll.revents.toInt() and OsConstants.POLLHUP != 0)
    }

    @Test fun confirmationRequiresAnOpenScreenAndPriorPipe() {
        AdvisoryScreen().use { owner ->
            refused(owner::confirmationPipe)
            owner.pipe().use { first ->
                assertTrue(DiagnosticWindowSendFence(first).open())
                refused(owner::pipe)
                owner.close()
                disconnected(first)
                refused(owner::confirmationPipe)
                refused(owner::pipe)
            }
        }
        AdvisoryScreen().use { owner ->
            owner.close()
            refused(owner::pipe)
            refused(owner::confirmationPipe)
        }
    }

    @Test fun screenKeepsTwoIndependentReadersLiveUntilClose() {
        AdvisoryScreen().use { owner ->
            // The IPC caller closes each original reader as soon as the receiver takes its copy.
            val copy = owner.pipe().use { ParcelFileDescriptor.dup(it.fileDescriptor) }
            DiagnosticWindowSendFence(copy).use { review ->
                val signal = owner.confirmationPipe().use { reader ->
                    assertNotEquals(Os.fstat(copy.fileDescriptor).st_ino, Os.fstat(reader.fileDescriptor).st_ino)
                    checkNotNull(LocalTrialLaunchSignal.capture(reader, SystemClock.elapsedRealtime() + 120_000L))
                }
                signal.use {
                    refused(owner::pipe)
                    refused(owner::confirmationPipe)
                    assertTrue(review.open())
                    assertTrue(signal.current())
                    owner.close()
                    owner.close()
                    assertFalse(owner.active)
                    assertFalse(review.open())
                    assertFalse(signal.current())
                    refused(owner::pipe)
                    refused(owner::confirmationPipe)
                }
            }
        }
    }

    @Test fun failedConfirmationDispatchCannotReopenEitherPipe() {
        AdvisoryScreen().use { owner ->
            owner.pipe().use { first ->
                val failure = IOException("synthetic transport failure")
                val result = runCatching {
                    owner.confirmationPipe().use { reader ->
                        assertTrue(DiagnosticWindowSendFence(reader).open())
                        throw failure
                    }
                }
                assertSame(failure, result.exceptionOrNull())
                refused(owner::confirmationPipe)
                refused(owner::pipe)
                assertTrue(owner.active && DiagnosticWindowSendFence(first).open())
                owner.close()
                disconnected(first)
            }
        }
    }

    private fun race(owner: AdvisoryScreen, closing: Boolean, checkReaders: (List<ParcelFileDescriptor>) -> Unit) {
        val gate = CyclicBarrier(2)
        val readers = ConcurrentLinkedQueue<ParcelFileDescriptor>()
        val pool = Executors.newFixedThreadPool(2)
        try {
            val attempts = List(2) { index ->
                pool.submit(Runnable {
                    gate.await(10, TimeUnit.SECONDS)
                    if (closing && index == 0) owner.close()
                    else {
                        val reader = try { owner.confirmationPipe() } catch (_: IllegalStateException) { null }
                        if (reader != null) readers.add(reader)
                    }
                })
            }
            attempts.forEach { it.get(10, TimeUnit.SECONDS) }
            checkReaders(readers.toList())
        } finally {
            pool.shutdownNow()
            readers.forEach { it.close() }
        }
    }

    @Test fun concurrentConfirmationsYieldExactlyOneReader() {
        AdvisoryScreen().use { owner ->
            owner.pipe().use { first ->
                race(owner, closing = false) { readers ->
                    val winner = readers.single()
                    assertTrue(DiagnosticWindowSendFence(winner).open())
                    refused(owner::confirmationPipe)
                    owner.close()
                    disconnected(first)
                    disconnected(winner)
                }
            }
        }
    }

    @Test fun closingDuringConfirmationNeverLeavesALiveReader() {
        AdvisoryScreen().use { owner ->
            owner.pipe().use { first ->
                race(owner, closing = true) { readers ->
                    assertFalse(owner.active)
                    disconnected(first)
                    readers.forEach(::disconnected)
                    refused(owner::pipe)
                    refused(owner::confirmationPipe)
                }
            }
        }
    }
}
