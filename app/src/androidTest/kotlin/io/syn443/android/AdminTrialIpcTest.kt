package io.syn443.android

import android.os.Binder
import android.os.Bundle
import android.os.Parcel
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.system.Os
import androidx.core.os.BundleCompat
import androidx.test.ext.junit.runners.AndroidJUnit4
import io.syn443.android.admin.AdminEditorModel
import io.syn443.android.admin.AdminEditorPhase
import io.syn443.android.support.DiagnosticWindowSendFence
import io.syn443.android.vpn.AdminTrialRequest
import io.syn443.identity.Identity
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.io.FileDescriptor

@RunWith(AndroidJUnit4::class)
class AdminTrialIpcTest {
    private val id = "a0b1c2d3".repeat(4)
    private val owner = Binder()
    private val document = Identity.hash("synthetic-document".toByteArray())
    private val review = Identity.hash("synthetic-review".toByteArray())
    private val max = 9_007_199_254_740_991L
    private val fields = setOf("generation", "documentBinding", "localRevision", "reviewBinding",
        "reviewDeadline", "owner", "foreground")

    private fun model(
        eligible: Boolean = true, binding: String = document, ticket: String = review,
        deadline: Long = SystemClock.elapsedRealtime() + 60_000, revision: Long = 2,
    ) = AdminEditorModel(
        device = "synthetic-device", privateDraftRevision = 1, desiredHeadRevision = 4,
        localRevision = revision, documentBinding = binding, phase = AdminEditorPhase.REVIEW,
        pages = listOf("{}"), reviewBinding = ticket, reviewDeadlineElapsed = deadline,
        recipients = listOf("synthetic-device"), canCheckLocalTrial = eligible,
    )

    private fun pipe(work: (ParcelFileDescriptor, ParcelFileDescriptor) -> Unit) {
        val (reader, writer) = ParcelFileDescriptor.createPipe()
        reader.use { writer.use { work(reader, writer) } }
    }

    private fun refuse(input: Bundle, operation: String? = id) {
        assertFalse(AdminTrialRequest.submit(operation, input) { _, _, _, copy ->
            copy.close()
            throw AssertionError("Unexpected trial admission")
        })
    }

    @Test fun trialIpcCarriesOnlyCurrentReviewAndTransfersAnIndependentReader() {
        pipe { reader, writer ->
            val extras = AdminTrialRequest.bundle(max, model(deadline = max, revision = max), owner, reader)
            assertEquals(fields, extras.keySet())
            val parcel = Parcel.obtain()
            val received = try {
                parcel.writeBundle(extras)
                parcel.setDataPosition(0)
                checkNotNull(parcel.readBundle(AdminTrialRequest::class.java.classLoader))
            } finally { parcel.recycle() }
            val provider = checkNotNull(BundleCompat.getParcelable(received, "foreground", ParcelFileDescriptor::class.java))
            val providerFd = provider.fileDescriptor
            var held: ParcelFileDescriptor? = null
            try {
                assertTrue(AdminTrialRequest.submit(id, received) { operation, request, token, copy ->
                    assertFalse(providerFd.valid())
                    assertNotSame(provider, copy)
                    assertTrue(copy.fileDescriptor.valid())
                    assertSame(owner, token)
                    assertEquals(id, operation)
                    assertEquals(max, request.generation)
                    assertEquals(max, request.revision)
                    assertEquals(max, request.deadline)
                    assertTrue(request.document == document && request.review == review)
                    assertEquals("AdminTrialRequest([redacted])", request.toString())
                    held = copy
                    true
                })
                reader.close()
                DiagnosticWindowSendFence(checkNotNull(held)).use { foreground ->
                    assertTrue(foreground.open())
                    writer.close()
                    assertFalse(foreground.open())
                }
            } finally {
                held?.close()
                provider.close()
            }
        }
    }

    @Test fun trialIpcRejectsIneligibleAndMalformedRequestsBeforeStart() {
        pipe { reader, _ ->
            for (bad in listOf(model(eligible = false), model(binding = "short"),
                model(ticket = "A".repeat(42) + "B"), model(deadline = SystemClock.elapsedRealtime()),
                model(deadline = max + 1))) {
                assertThrows(IllegalArgumentException::class.java) { AdminTrialRequest.bundle(1, bad, owner, reader) }
            }
            assertTrue(reader.fileDescriptor.valid())
            val missing = AdminTrialRequest.bundle(0, model(), owner, reader)
            missing.remove("foreground")
            refuse(missing)
            missing.putString("foreground", "not-a-reader")
            refuse(missing)
        }
        fun invalid(operation: String? = id, change: (Bundle) -> Unit = {}) = pipe { reader, _ ->
            val input = AdminTrialRequest.bundle(0, model(), owner, reader)
            val fd = reader.fileDescriptor
            change(input)
            refuse(input, operation)
            assertFalse(fd.valid())
        }
        for (operation in listOf(null, "", id.dropLast(1), id + "a", id.uppercase(), "g".repeat(32)))
            invalid(operation)
        for (key in fields - "foreground") invalid { it.remove(key) }
        invalid { it.putBoolean("canCheckLocalTrial", true) }
        invalid { it.putBoolean("consent", true) }
        invalid { it.putLong("generation", -1) }
        invalid { it.putLong("generation", max + 1) }
        invalid { it.putInt("generation", 0) }
        invalid { it.putLong("localRevision", 0) }
        invalid { it.putLong("localRevision", max + 1) }
        invalid { it.putString("localRevision", "2") }
        invalid { it.putString("documentBinding", "A".repeat(42) + "B") }
        invalid { it.putString("reviewBinding", "short") }
        invalid { it.putLong("reviewDeadline", SystemClock.elapsedRealtime()) }
        invalid { it.putLong("reviewDeadline", max + 1) }
        invalid { it.putBinder("owner", null) }
        invalid { it.putString("owner", "not-a-binder") }
    }

    @Test fun trialIpcRequiresLiveReadEndAndClosesRejectedTransfers() {
        for (mode in 0..3) pipe { reader, writer ->
            val input = AdminTrialRequest.bundle(0, model(), owner, reader)
            val fd = if (mode == 3) writer.fileDescriptor else reader.fileDescriptor
            when (mode) {
                0 -> writer.close()
                1 -> reader.close()
                2 -> assertEquals(1, Os.write(writer.fileDescriptor, byteArrayOf(1), 0, 1))
                else -> input.putParcelable("foreground", writer)
            }
            refuse(input)
            assertFalse(fd.valid())
        }
        pipe { reader, _ ->
            val input = AdminTrialRequest.bundle(0, model(), owner, reader)
            val (socket, peer) = ParcelFileDescriptor.createSocketPair()
            socket.use {
                peer.use {
                    val fd = socket.fileDescriptor
                    input.putParcelable("foreground", socket)
                    refuse(input)
                    assertFalse(fd.valid())
                }
            }
        }
        for (failure in listOf(false, true)) pipe { reader, _ ->
            val input = AdminTrialRequest.bundle(0, model(), owner, reader)
            val provider = reader.fileDescriptor
            var transferred: FileDescriptor? = null
            assertFalse(AdminTrialRequest.submit(id, input) { _, request, _, copy ->
                assertEquals(0L, request.generation)
                assertFalse(provider.valid())
                transferred = copy.fileDescriptor
                if (failure) throw IllegalStateException()
                copy.close()
                false
            })
            assertFalse(checkNotNull(transferred).valid())
        }
    }

    @Test fun trialIpcOnlyCanonicalResultPassesAndAllBytesAreCleared() {
        for (passed in listOf(false, true)) {
            val result = AdminTrialRequest.result(passed)
            assertArrayEquals(if (passed) byteArrayOf(1) else byteArrayOf(0), result)
            assertEquals(passed, AdminTrialRequest.decode(result))
            assertArrayEquals(byteArrayOf(0), result)
        }
        fun invalid(raw: ByteArray) {
            assertThrows(IllegalArgumentException::class.java) { AdminTrialRequest.decode(raw) }
            assertTrue(raw.all { it == 0.toByte() })
        }
        for (value in 2..255) invalid(byteArrayOf(value.toByte()))
        invalid(byteArrayOf())
        invalid(byteArrayOf(1, 0))
        invalid(byteArrayOf(0, 1))
        invalid("true".toByteArray())
    }
}
