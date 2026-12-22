package io.syn443.identity

import io.syn443.policy.Canonical
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Base64
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test

class RemoteArchiveUploadTest {
    private fun load(file: String) = Identity.objectJSON(
        requireNotNull(javaClass.getResourceAsStream("/" + file)).bufferedReader().use { it.readText() })
    private val input = load("support-archive-upload-vectors.json")
    private val command = input.getValue("confirmation").jsonObject
    private val id = command.getValue("commandId").jsonPrimitive.content
    private val request = command.getValue("requestHash").jsonPrimitive.content
    private val permit = command.getValue("permitHash").jsonPrimitive.content
    private val start = input.getValue("issuedAtMs").jsonPrimitive.long
    private val end = input.getValue("expiresAtMs").jsonPrimitive.long
    private val now = input.getValue("nowMs").jsonPrimitive.long
    private val fixture = load("support-archive-android-vector.json")
    private val health = fixture.getValue("healthUtf8").jsonPrimitive.content.encodeToByteArray()
    private val archive = RemoteSupportArchive.create(mapOf("health.json" to health))
    private val upload = RemoteArchiveUpload(archive, id, request, permit, start, end)
    private val approval = upload.declaration(now)
    private val submitted = upload.body(approval, now)
    private fun hex(key: String) = input.getValue(key).jsonPrimitive.content.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    private fun reject(block: () -> Unit) {
        try { block(); fail("accepted invalid upload") } catch (_: IllegalArgumentException) { }
    }
    private fun receipt(at: Long, hash: String = Identity.hash(submitted)): String =
        Canonical.encode(JsonObject(input.getValue("receipt").jsonObject + mapOf(
            "acceptedAtMs" to JsonPrimitive(at), "uploadHash" to JsonPrimitive(hash))))

    @Test fun sharedFrameIsExactButEmptyWireExampleIsNotAnApprovedArchive() {
        val confirmation = input.getValue("confirmationUtf8").jsonPrimitive.content.encodeToByteArray()
        val manifest = hex("manifestHex")
        val zip = hex("zipHex")
        val header = RemoteArchiveUpload.header(confirmation.size, manifest.size, zip.size)
        val frame = header + confirmation + manifest + zip
        assertArrayEquals(hex("headerHex"), header)
        assertArrayEquals(hex("frameHex"), frame)
        assertEquals(input.getValue("uploadHash").jsonPrimitive.content, Identity.hash(frame))
        assertEquals(input.getValue("receiptUtf8").jsonPrimitive.content, receipt(now, Identity.hash(frame)))
        reject { RemoteSupportArchive.verify(zip, manifest, command.getValue("zipSha256").jsonPrimitive.content) }
        reject { upload.body(confirmation, now) }
        assertEquals("application/vnd.syn443.support-archive.v1", RemoteArchiveUpload.CONTENT_TYPE)
        assertEquals(24 + 1024 + 16_384 + 524_288, RemoteArchiveUpload.MAX_BYTES)
        assertEquals(24, RemoteArchiveUpload.header(1024, 16_384, 524_288).size)
        for (bad in listOf(-1, 0, 1025, Int.MAX_VALUE)) reject { RemoteArchiveUpload.header(bad, 1, 22) }
        for (bad in listOf(-1, 0, 16385, Int.MAX_VALUE)) reject { RemoteArchiveUpload.header(1, bad, 22) }
        for (bad in listOf(-1, 21, 524289, Int.MAX_VALUE)) reject { RemoteArchiveUpload.header(1, 1, bad) }
    }

    @Test fun androidArchiveIsByteExactAndReusesOnlyTheReviewedDeclaration() {
        assertArrayEquals(Base64.getDecoder().decode(fixture.getValue("archiveBase64").jsonPrimitive.content), archive.archiveBytes())
        assertEquals(fixture.getValue("zipSha256").jsonPrimitive.content, archive.sha256)
        assertEquals(fixture.getValue("manifestSha256").jsonPrimitive.content, archive.manifestSha256)
        val expected = JsonObject(command + mapOf("archiveBytes" to JsonPrimitive(archive.size),
            "zipSha256" to JsonPrimitive(archive.sha256), "manifestSha256" to JsonPrimitive(archive.manifestSha256)))
        assertEquals(Canonical.encode(expected), approval.decodeToString())
        val header = ByteBuffer.wrap(submitted).order(ByteOrder.BIG_ENDIAN)
        assertEquals("SYN443UP", ByteArray(8).also { header.get(it) }.decodeToString())
        assertEquals(1, header.short.toInt())
        assertEquals(0, header.short.toInt())
        assertEquals(approval.size, header.int)
        assertEquals(archive.manifestBytes().size, header.int)
        assertEquals(archive.size, header.int)
        assertArrayEquals(approval + archive.manifestBytes() + archive.archiveBytes(), submitted.copyOfRange(24, submitted.size))
        val copy = upload.body(approval, now + 1)
        copy.fill(0)
        assertArrayEquals(submitted, upload.body(approval, end - 1))
        val changed = RemoteArchiveUpload(archive, id, request, id, start, end)
        reject { changed.body(approval, now) }
        reject { upload.body(approval + 0.toByte(), now) }
        reject { upload.body(approval.reversedArray(), now) }
        assertFalse(upload.toString().contains(id))
    }

    @Test fun receiptIsBoundToBodyAndOriginalTrustedWindowOnEveryRetry() {
        val stored = receipt(now)
        val first = stored.encodeToByteArray()
        assertEquals(now, upload.acceptedAt(approval, first, now))
        assertEquals(now, upload.acceptedAt(approval, first, end - 1))
        assertEquals(start, upload.acceptedAt(approval, receipt(start).encodeToByteArray(), start))
        for (bad in listOf(start - 1, end, Long.MAX_VALUE)) {
            reject { upload.body(approval, bad) }
            reject { upload.acceptedAt(approval, first, bad) }
        }
        val hash = Identity.hash(submitted)
        for (bad in listOf("", "x".repeat(1025), "{}", stored + "\n", stored.replace(id, request),
            stored.replace(request, permit), stored.replace(hash, Identity.hash(archive.archiveBytes())),
            stored.replace("stored", "queued"), stored.replace(now.toString(), "\"$now\""),
            stored.replace(now.toString(), "0$now"), stored.replaceFirst("{", "{\"extra\":0,"),
            stored.replaceFirst("{", "{\"acceptedAtMs\":$now,"), receipt(start - 1), receipt(now + 1))) {
            reject { upload.acceptedAt(approval, bad.encodeToByteArray(), now) }
        }
        reject { upload.acceptedAt(ByteArray(0), first, now) }
        for (bad in listOf("", id + "x", id.dropLast(1) + "B", "!" + id.drop(1))) {
            reject { RemoteArchiveUpload(archive, bad, request, permit, start, end) }
            reject { RemoteArchiveUpload(archive, id, bad, permit, start, end) }
            reject { RemoteArchiveUpload(archive, id, request, bad, start, end) }
        }
        for ((from, until) in listOf(0L to end, start to start, end to start, start to (start + 900001), start to Long.MAX_VALUE)) {
            reject { RemoteArchiveUpload(archive, id, request, permit, from, until) }
        }
    }
}
