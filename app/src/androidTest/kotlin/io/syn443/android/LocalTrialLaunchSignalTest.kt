package io.syn443.android

import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.support.DiagnosticWindowSendFence
import io.syn443.android.vpn.LocalTrialLaunchSignal
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.CountDownLatch
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

@RunWith(AndroidJUnit4::class)
class LocalTrialLaunchSignalTest {
    private fun pipe(work: (ParcelFileDescriptor, ParcelFileDescriptor) -> Unit) {
        val (reader, writer) = ParcelFileDescriptor.createPipe()
        reader.use { writer.use { work(reader, writer) } }
    }

    private fun deadline() = SystemClock.elapsedRealtime() + 120_000L

    private fun capture(reader: ParcelFileDescriptor) =
        checkNotNull(LocalTrialLaunchSignal.capture(reader, deadline()))

    // POLLERR on a live pipe writer proves the last read descriptor was released.
    private fun assertNoReaders(writer: ParcelFileDescriptor) {
        val poll = StructPollfd().apply { fd = writer.fileDescriptor; events = OsConstants.POLLOUT.toShort() }
        assertEquals(1, Os.poll(arrayOf(poll), 0))
        assertTrue(poll.revents.toInt() and OsConstants.POLLERR != 0)
    }

    @Test fun launchSignalOwnsOnlyItsDuplicate() {
        pipe { reader, writer ->
            capture(reader).use { first ->
                assertEquals("LocalTrialLaunchSignal([redacted])", first.toString())
                assertTrue(first.current())
                first.close()
                assertFalse(first.current())
                assertTrue(DiagnosticWindowSendFence(reader).open())
                capture(reader).use { second ->
                    reader.close()
                    assertTrue(second.current())
                    assertFalse(first.current())
                    second.close()
                    second.close()
                    assertFalse(second.current())
                    assertNoReaders(writer)
                }
            }
        }
    }

    @Test fun launchSignalRejectsInvalidOrWrongEndWithoutTakingOwnership() {
        pipe { reader, writer ->
            assertNull(LocalTrialLaunchSignal.capture(writer, deadline()))
            assertTrue(writer.fileDescriptor.valid())
            var onMain: LocalTrialLaunchSignal? = null
            InstrumentationRegistry.getInstrumentation().runOnMainSync {
                onMain = LocalTrialLaunchSignal.capture(reader, deadline())
            }
            onMain?.close()
            assertNull(onMain)
            assertTrue(DiagnosticWindowSendFence(reader).open())
            reader.close()
            assertNull(LocalTrialLaunchSignal.capture(reader, deadline()))
            assertNoReaders(writer)
        }
        val (socket, peer) = ParcelFileDescriptor.createSocketPair()
        socket.use {
            peer.use {
                assertNull(LocalTrialLaunchSignal.capture(socket, deadline()))
                assertTrue(socket.fileDescriptor.valid())
            }
        }
    }

    @Test fun launchSignalRevokesOnEofOrDataWithoutConsumingIt() {
        pipe { reader, writer ->
            capture(reader).use { signal ->
                writer.close()
                assertFalse(signal.current())
                assertNull(LocalTrialLaunchSignal.capture(reader, deadline()))
                assertFalse(signal.current())
            }
        }
        pipe { reader, writer ->
            capture(reader).use { signal ->
                assertEquals(1, Os.write(writer.fileDescriptor, byteArrayOf(42), 0, 1))
                assertFalse(signal.current())
                assertNull(LocalTrialLaunchSignal.capture(reader, deadline()))
                val poll = StructPollfd().apply { fd = reader.fileDescriptor; events = OsConstants.POLLIN.toShort() }
                assertEquals(1, Os.poll(arrayOf(poll), 0))
                assertTrue(poll.revents.toInt() and OsConstants.POLLIN != 0)
                val byte = ByteArray(1)
                assertEquals(1, Os.read(reader.fileDescriptor, byte, 0, 1))
                assertEquals(42, byte.single().toInt())
                assertTrue(DiagnosticWindowSendFence(reader).open())
                assertFalse(signal.current())
                reader.close()
                assertNoReaders(writer)
            }
        }
    }

    @Test fun launchSignalEnforcesAbsoluteDeadlineAndRejectsClockRollback() {
        val now = SystemClock.elapsedRealtime()
        val end = now + 120_000L
        val window = LocalTrialLaunchSignal.Window(now, end)
        assertTrue(window.observe(now))
        assertTrue(window.observe(end - 1))
        assertFalse(window.observe(end))
        assertFalse(window.observe(end - 1))
        val rollback = LocalTrialLaunchSignal.Window(now, end)
        assertTrue(rollback.observe(now + 2))
        assertFalse(rollback.observe(now + 1))
        assertFalse(rollback.observe(now + 3))
        assertFalse(LocalTrialLaunchSignal.Window(now, end + 1).observe(now))
        pipe { reader, writer ->
            for (bad in listOf(Long.MIN_VALUE, -1L, 0L, now, now - 1, Long.MAX_VALUE)) {
                assertNull(LocalTrialLaunchSignal.capture(reader, bad))
            }
            capture(reader).use { assertTrue(it.current()) }
            reader.close()
            assertNoReaders(writer)
        }
    }

    @Test fun launchSignalRetiresConcurrentReadersWithoutReopening() {
        val pool = Executors.newFixedThreadPool(3)
        try {
            repeat(8) {
                pipe { reader, writer ->
                    capture(reader).use { signal ->
                        reader.close()
                        val race = CyclicBarrier(3)
                        val closed = CountDownLatch(1)
                        val readers = List(2) {
                            pool.submit<Boolean> {
                                val before = signal.current()
                                race.await(10, TimeUnit.SECONDS)
                                signal.current() // Either result can precede the concurrent close.
                                val retired = closed.await(10, TimeUnit.SECONDS)
                                before && retired && !signal.current()
                            }
                        }
                        val closer = pool.submit {
                            race.await(10, TimeUnit.SECONDS)
                            signal.close()
                            closed.countDown()
                        }
                        closer.get(10, TimeUnit.SECONDS)
                        readers.forEach { assertTrue(it.get(10, TimeUnit.SECONDS)) }
                        assertFalse(signal.current())
                        assertNoReaders(writer)
                    }
                }
            }
        } finally {
            pool.shutdownNow()
            assertTrue(pool.awaitTermination(10, TimeUnit.SECONDS))
        }
    }
}
