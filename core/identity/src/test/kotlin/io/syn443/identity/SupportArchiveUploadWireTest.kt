package io.syn443.identity

import io.syn443.policy.Canonical
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread

class SupportArchiveUploadWireTest {
    private val vector = javaClass.classLoader.getResourceAsStream("support-archive-upload-vectors.json")!!.use {
        Canonical.parse(it.bufferedReader(Charsets.UTF_8).readText()).jsonObject
    }
    private val issued = number("issuedAtMs")
    private val expires = number("expiresAtMs")
    private val now = number("nowMs")
    private val current = TimeWindow(now, now + 1000)
    private fun number(name: String) = vector.getValue(name).jsonPrimitive.longOrNull!!
    private fun text(name: String) = vector.getValue(name).jsonPrimitive.content
    private fun hex(value: String) = value.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    private fun frame() = hex(text("frameHex"))
    private fun manifest() = hex(text("manifestHex"))
    private fun archive() = hex(text("zipHex"))
    private fun confirmation() = text("confirmationUtf8").toByteArray()
    private fun receipt() = text("receiptUtf8").toByteArray()
    private fun canonical(value: JsonObject) = Canonical.encode(value).toByteArray()
    private fun changed(value: JsonObject, name: String, replacement: JsonElement) =
        JsonObject(value.toMutableMap().apply { put(name, replacement) })
    private fun wire() = SupportArchiveUploadWire.prepare(confirmation(), manifest(), archive(), issued, expires)
    private fun SupportArchiveUploadWire.read(): ByteArray = ByteArrayOutputStream().use { writeTo(it); it.toByteArray() }
    private fun same(expected: ByteArray, actual: ByteArray) = assertTrue("exact synthetic bytes differ", expected.contentEquals(actual))
    private fun sha256(value: ByteArray) = MessageDigest.getInstance("SHA-256").digest(value)
        .joinToString("") { "%02x".format(it.toInt() and 255) }
    private fun confirmationFor(manifest: ByteArray, archive: ByteArray): ByteArray = canonical(
        JsonObject(vector.getValue("confirmation").jsonObject.toMutableMap().apply {
            put("archiveBytes", JsonPrimitive(archive.size))
            put("manifestSha256", JsonPrimitive(sha256(manifest)))
            put("zipSha256", JsonPrimitive(sha256(archive)))
        }))
    private fun invalidFrame(raw: ByteArray) {
        val failure = assertThrows(IllegalArgumentException::class.java) {
            SupportArchiveUploadWire.takeOwnership(raw, issued, expires)
        }
        assertEquals("support_archive_upload_invalid", failure.message)
        assertTrue("rejected owned bytes were not zeroed", raw.all { it == 0.toByte() })
    }
    private fun invalidReceipt(owner: SupportArchiveUploadWire, raw: ByteArray, time: TimeWindow = current) {
        val failure = assertThrows(IllegalArgumentException::class.java) { owner.validateReceipt(raw, time) }
        assertEquals("support_archive_upload_receipt_invalid", failure.message)
    }

    @Test fun sharedGoVectorProducesExactFrameHashAndCanonicalReceipt() {
        assertEquals("synthetic-framing-only-not-a-valid-remote-archive", text("purpose"))
        wire().use { owner ->
            same(frame(), owner.read())
            same(hex(text("headerHex")), owner.read().copyOfRange(0, 24))
            assertEquals(frame().size, owner.byteSize)
            assertEquals(text("uploadHash"), owner.uploadHash)
            assertEquals(Identity.hash(frame()), owner.uploadHash)
            assertNotEquals(Identity.hash(confirmation()), owner.uploadHash)
            val result = owner.validateReceipt(receipt(), current)
            val expected = vector.getValue("receipt").jsonObject
            assertEquals(expected.getValue("commandId").jsonPrimitive.content, result.commandId)
            assertEquals(expected.getValue("requestHash").jsonPrimitive.content, result.requestHash)
            assertEquals(owner.uploadHash, result.uploadHash)
            assertEquals(now, result.acceptedAtMs)
            assertEquals("SupportArchiveUploadWire([unverified,redacted])", owner.toString())
            assertEquals("SupportArchiveUploadReceipt([unverified,redacted])", result.toString())
        }
        val owned = frame()
        SupportArchiveUploadWire.takeOwnership(owned, issued, expires).use { same(frame(), it.read()) }
        assertTrue(owned.all { it == 0.toByte() })
    }

    @Test fun framingRejectsUnsignedOverflowEndianTruncationPaddingAndMutation() {
        for (size in 0 until 24) invalidFrame(ByteArray(size) { 7 })
        val bad = mutableListOf<ByteArray>()
        for (offset in listOf(0, 7, 9, 10, 11)) bad += frame().apply { this[offset] = (this[offset].toInt() xor 1).toByte() }
        bad += frame().apply { this[8] = 1; this[9] = 0 }
        for ((offset, values) in listOf(12 to listOf(0, 1025, -1), 16 to listOf(0, 16385, Int.MIN_VALUE),
            20 to listOf(0, 21, 524289, -1))) {
            for (value in values) bad += frame().apply { ByteBuffer.wrap(this).order(ByteOrder.BIG_ENDIAN).putInt(offset, value) }
        }
        bad += frame().copyOf(frame().size - 1)
        bad += frame() + byteArrayOf(0)
        bad += byteArrayOf(0) + frame()
        bad += frame().apply { this[this.size - 1] = 1 }
        bad += frame().apply { this[24 + confirmation().size] = 0 }
        for (raw in bad) invalidFrame(raw)
        val oversized = ByteArray(SupportArchiveUploadWire.MAX_UPLOAD_BYTES + 1) { 7 }
        assertThrows(IllegalArgumentException::class.java) { SupportArchiveUploadWire.takeOwnership(oversized, issued, expires) }
        assertTrue("oversized input was adopted", oversized.all { it == 7.toByte() })
        oversized.fill(0) // Rejected before transfer: the caller still owns it.
    }

    @Test fun segmentBoundariesAndConfirmationHashesStayExactAndCallerOwned() {
        for ((m, z) in listOf(1 to 22, 16_384 to 524_288)) {
            val manifest = ByteArray(m) { 13 }
            val archive = ByteArray(z) { 19 }
            val confirmation = confirmationFor(manifest, archive)
            SupportArchiveUploadWire.prepare(confirmation, manifest, archive, issued, expires).use { owner ->
                assertEquals(24 + confirmation.size + m + z, owner.byteSize)
                assertTrue(owner.byteSize <= 541720)
                assertEquals(Identity.hash(owner.read()), owner.uploadHash)
                assertTrue(manifest.all { it == 13.toByte() } && archive.all { it == 19.toByte() })
            }
        }
        val confirmation = confirmation()
        val manifest = manifest()
        val archive = archive()
        SupportArchiveUploadWire.prepare(confirmation, manifest, archive, issued, expires).use { owner ->
            confirmation.fill(0); manifest.fill(0); archive.fill(0)
            same(frame(), owner.read())
        }
        for ((c, m, z) in listOf(Triple(0, 2, 22), Triple(1025, 2, 22), Triple(439, 0, 22),
            Triple(439, 16385, 22), Triple(439, 2, 21), Triple(439, 2, 524289))) {
            val cBytes = ByteArray(c) { 11 }; val mBytes = ByteArray(m) { 12 }; val zBytes = ByteArray(z) { 13 }
            assertThrows(IllegalArgumentException::class.java) { SupportArchiveUploadWire.prepare(cBytes, mBytes, zBytes, issued, expires) }
            assertTrue(cBytes.all { it == 11.toByte() } && mBytes.all { it == 12.toByte() } && zBytes.all { it == 13.toByte() })
        }
        for ((start, end) in listOf(0L to expires, issued to issued, issued to Long.MAX_VALUE)) {
            val raw = frame()
            assertThrows(IllegalArgumentException::class.java) { SupportArchiveUploadWire.takeOwnership(raw, start, end) }
            assertTrue(raw.all { it == 0.toByte() })
        }
    }

    @Test fun ownedPayloadRevokesImmediatelyAndDefersZeroUntilBoundedWriterExits() {
        val raw = frame()
        val owner = SupportArchiveUploadWire.takeOwnership(raw, issued, expires)
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val finished = CountDownLatch(1)
        val observed = AtomicReference<ByteArray>()
        val failure = AtomicReference<Throwable>()
        thread(isDaemon = true, name = "synthetic-archive-writer") {
            try {
                owner.writeTo(object : OutputStream() {
                    override fun write(value: Int) = error("unexpected_single_byte_write")
                    override fun write(bytes: ByteArray, start: Int, length: Int) {
                        entered.countDown()
                        check(release.await(10, TimeUnit.SECONDS)) { "synthetic_writer_release_missing" }
                        observed.set(bytes.copyOfRange(start, start + length))
                    }
                })
            } catch (problem: Throwable) {
                failure.set(problem)
            } finally {
                finished.countDown()
            }
        }
        try {
            assertTrue("synthetic writer did not enter", entered.await(10, TimeUnit.SECONDS))
            assertThrows(IllegalStateException::class.java) { owner.writeTo(ByteArrayOutputStream()) }
            owner.close()
            owner.close()
            assertEquals(1L, finished.count)
            same(frame(), raw) // The active writer still sees the exact approved bytes.
            assertThrows(IllegalStateException::class.java) { owner.byteSize }
            assertThrows(IllegalStateException::class.java) { owner.uploadHash }
            assertThrows(IllegalStateException::class.java) { owner.writeTo(ByteArrayOutputStream()) }
            assertThrows(IllegalStateException::class.java) { owner.validateReceipt(receipt(), current) }
        } finally {
            release.countDown()
            assertTrue("synthetic writer did not finish", finished.await(10, TimeUnit.SECONDS))
            owner.close()
        }
        assertTrue("writer reported a different outcome", failure.get() is IllegalStateException)
        same(frame(), requireNotNull(observed.get()))
        assertTrue("retired writer bytes survived", raw.all { it == 0.toByte() })
        wire().use { retry ->
            assertThrows(IOException::class.java) { retry.writeTo(object : OutputStream() {
                override fun write(value: Int) { throw IOException("synthetic_sink_failure") }
            }) }
            same(frame(), retry.read())
        }
    }

    @Test fun confirmationRejectsNoncanonicalUnknownNullAndUnboundFields() {
        val original = vector.getValue("confirmation").jsonObject
        val bad = mutableListOf(" ".toByteArray() + confirmation(), confirmation() + byteArrayOf(10),
            confirmation().toString(Charsets.UTF_8).replace("\"schemaVersion\":1", "\"schemaVersion\":1,\"schemaVersion\":1").toByteArray())
        for ((name, value) in listOf("extra" to JsonPrimitive("fixture"), "schemaVersion" to JsonPrimitive("1"),
            "action" to JsonPrimitive("runtime.status.v1"), "decision" to JsonPrimitive("dismissed"),
            "commandId" to JsonNull, "requestHash" to JsonPrimitive("x".repeat(43)),
            "permitHash" to JsonPrimitive("A".repeat(42) + "B"), "archiveBytes" to JsonPrimitive(23),
            "manifestSha256" to JsonPrimitive("A".repeat(64)), "zipSha256" to JsonPrimitive("0".repeat(64)))) {
            bad += canonical(changed(original, name, value))
        }
        bad += canonical(changed(original, "archiveBytes", JsonPrimitive(22))).toString(Charsets.UTF_8)
            .replace("\"archiveBytes\":22", "\"archiveBytes\":22.0").toByteArray()
        for (bytes in bad) {
            val failure = assertThrows(IllegalArgumentException::class.java) {
                SupportArchiveUploadWire.prepare(bytes, manifest(), archive(), issued, expires)
            }
            assertEquals("support_archive_upload_invalid", failure.message)
        }
    }

    @Test fun receiptRequiresCanonicalClosedCorrelationAndFullFrameHash() {
        val original = vector.getValue("receipt").jsonObject
        wire().use { owner ->
            val bad = mutableListOf(byteArrayOf(), receipt() + byteArrayOf(10), " ".toByteArray() + receipt(), ByteArray(1025) { 32 })
            for ((name, value) in listOf("extra" to JsonPrimitive("fixture"), "schemaVersion" to JsonPrimitive(2),
                "action" to JsonPrimitive("runtime.status.v1"), "state" to JsonPrimitive("completed"),
                "commandId" to JsonPrimitive("A".repeat(43)), "requestHash" to JsonPrimitive("A".repeat(43)),
                "uploadHash" to JsonPrimitive(Identity.hash(confirmation())), "acceptedAtMs" to JsonNull,
                "acceptedAtMs" to JsonPrimitive(now.toString()))) bad += canonical(changed(original, name, value))
            bad += text("receiptUtf8").replace("\"state\":\"stored\"", "\"state\":\"stored\",\"state\":\"stored\"").toByteArray()
            bad += text("receiptUtf8").replace("\"state\":\"stored\"", "\"state\":\"\\u0073tored\"").toByteArray()
            for (bytes in bad) invalidReceipt(owner, bytes)
            val callerOwned = receipt()
            owner.validateReceipt(callerOwned, current)
            owner.close()
            same(receipt(), callerOwned) // Closing the frame does not clear caller-owned receipt bytes.
        }
    }

    @Test fun receiptUsesTrustedUpperWithoutReplacingOriginalExpiry() {
        val original = vector.getValue("receipt").jsonObject
        wire().use { owner ->
            val uncertain = TimeWindow(now, now + 2000)
            for (accepted in listOf(issued, uncertain.lowerMs + 1, uncertain.upperMs)) {
                assertEquals(accepted, owner.validateReceipt(canonical(changed(original, "acceptedAtMs", JsonPrimitive(accepted))), uncertain).acceptedAtMs)
            }
            for (accepted in listOf(0L, issued - 1, uncertain.upperMs + 1, expires, 9_007_199_254_740_992L)) {
                invalidReceipt(owner, canonical(changed(original, "acceptedAtMs", JsonPrimitive(accepted))), uncertain)
            }
            for (time in listOf(TimeWindow(0, now), TimeWindow(issued - 1, now), TimeWindow(now + 1, now),
                TimeWindow(now, now + 50_001), TimeWindow(now, expires), TimeWindow(expires, expires),
                TimeWindow(now, Long.MAX_VALUE))) invalidReceipt(owner, receipt(), time)
            assertEquals(now, owner.validateReceipt(receipt(), TimeWindow(expires - 1, expires - 1)).acceptedAtMs)
            invalidReceipt(owner, receipt(), TimeWindow(expires, expires))
        }
    }
}
