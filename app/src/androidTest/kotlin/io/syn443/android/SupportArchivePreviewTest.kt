package io.syn443.android

import io.syn443.android.support.DiagnosticArchive
import io.syn443.android.support.SupportArchivePreview
import io.syn443.android.support.SupportBundleSources
import io.syn443.identity.Identity
import io.syn443.policy.Canonical
import io.syn443.policy.VerifiedSupportArchivePermit
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayInputStream
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.zip.ZipInputStream

/** Synthetic local inputs only: no Context, filesystem, accounts, native calls or source probing. */
class SupportArchivePreviewTest {
    private class Fixture {
        val now = 1_800_000_003_000L
        val device = "syntheticArchive01"
        val thumb = Identity.hash("synthetic-archive-key".toByteArray())
        private val key = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val command = buildJsonObject {
            put("schemaVersion", 1); put("action", "diagnostic.archive.upload.v1")
            put("commandId", Identity.hash("synthetic-archive-command".toByteArray()))
            put("targetDevice", device); put("keyThumbprint", thumb)
            put("authorizationBinding", Identity.hash("synthetic-archive-authority".toByteArray()))
            put("securityEpoch", 12); put("revocationFloor", 6)
            put("requestedAtMs", now-3000); put("expiresAtMs", now+57_000)
        }
        val raw: String
        val permit: VerifiedSupportArchivePermit
        init {
            val claims = buildJsonObject {
                for ((name, value) in command) if (name != "action" && name != "expiresAtMs") put(name, value)
                put("audience", "syn443-support-archive"); put("scope", "diagnostic.archive.upload.v1")
                put("requestHash", Identity.hash(Canonical.encode(command).toByteArray()))
                put("issuedAtMs", now-1000); put("expiresAtMs", now+55_000)
            }
            val header = buildJsonObject { put("alg", "ES256"); put("kid", "test-root"); put("typ", "syn443-support-archive+jws") }
            val input = Identity.encode(Canonical.encode(header).toByteArray())+"."+Identity.encode(Canonical.encode(claims).toByteArray())
            val signature = Signature.getInstance("SHA256withECDSA").run {
                initSign(key.private); update(input.toByteArray(Charsets.US_ASCII)); sign()
            }
            raw = input+"."+Identity.encode(Identity.derToRaw(signature))
            permit = VerifiedSupportArchivePermit.verify(raw, Canonical.encode(command),
                mapOf("test-root" to Base64.getEncoder().encodeToString(key.public.encoded)), device, thumb, now, now)
        }
        fun result(): DiagnosticArchive.Result = DiagnosticArchive.create(SupportBundleSources.capture(
            state = { JSONObject().put("generation", 7).put("networkEpoch", 4).put("phase", "Online") },
            overlay = { JSONObject().put("active", true).put("mode", "direct") },
            checks = { error("forbidden local checks") }, exits = { null },
            versionName = "0.9.69-support-bundles", versionCode = 97, sdk = 29,
            journal = { error("forbidden local journal") }, readyConfig = { error("forbidden local config") },
            includeLocalDetails = false,
        ))
        fun prepare(result: DiagnosticArchive.Result = result()) =
            SupportArchivePreview.prepare(permit, result, device, thumb, now, now)
        fun confirm(preview: SupportArchivePreview) = preview.confirm(device, thumb, now, now)
    }

    private fun hash(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)
        .joinToString("") { "%02x".format(it.toInt() and 255) }

    private fun zipManifest(bytes: ByteArray): ByteArray = ZipInputStream(ByteArrayInputStream(bytes)).use { input ->
        var entry = input.nextEntry
        while (entry != null) {
            if (entry.name == "manifest.json") return@use input.readBytes()
            entry = input.nextEntry
        }
        error("manifest missing")
    }

    @Test fun confirmationBindsExactEmittedArchiveManifestAndOriginalPermit() {
        val f = Fixture()
        val result = f.result()
        val zip = result.bytes
        val manifest = result.manifestBytes
        assertArrayEquals(zipManifest(zip), manifest)
        f.prepare(result).use { preview ->
            assertThrows(IllegalStateException::class.java) { result.bytes }
            assertArrayEquals(manifest, preview.manifestBytes())
            assertEquals(zip.size, preview.archiveBytes())
            f.confirm(preview).use { confirmation ->
                assertArrayEquals(zip, confirmation.archiveBytes())
                assertArrayEquals(manifest, confirmation.manifestBytes())
                val body = confirmation.body().toString(Charsets.UTF_8)
                assertEquals(Canonical.encode(Canonical.parse(body)), body)
                val document = JSONObject(body)
                assertEquals(setOf("schemaVersion", "action", "commandId", "requestHash", "permitHash", "decision",
                    "zipSha256", "manifestSha256", "archiveBytes"), document.keys().asSequence().toSet())
                assertEquals(1, document.getInt("schemaVersion"))
                assertEquals("diagnostic.archive.upload.v1", document.getString("action"))
                assertEquals("approved", document.getString("decision"))
                assertEquals(f.permit.commandId, document.getString("commandId"))
                assertEquals(Identity.hash(Canonical.encode(f.command).toByteArray()), document.getString("requestHash"))
                assertEquals(Identity.hash(f.raw.toByteArray()), document.getString("permitHash"))
                assertEquals(hash(zip), document.getString("zipSha256"))
                assertEquals(hash(manifest), document.getString("manifestSha256"))
                assertEquals(zip.size, document.getInt("archiveBytes"))
                assertEquals("SupportArchiveConfirmation([redacted])", confirmation.toString())
            }
        }
    }

    @Test fun previewOwnsCopiesAndConfirmationIsOneShot() {
        val f = Fixture()
        val result = f.result()
        val expected = result.bytes
        result.bytes.fill(0)
        result.manifestBytes.fill(0)
        result.manifest.put("unexpected", "synthetic mutation")
        f.prepare(result).use { preview ->
            preview.manifestBytes().fill(0)
            val confirmation = f.confirm(preview)
            val body = confirmation.body()
            confirmation.body().fill(0)
            confirmation.archiveBytes().fill(0)
            confirmation.manifestBytes().fill(0)
            assertArrayEquals(expected, confirmation.archiveBytes())
            assertArrayEquals(zipManifest(expected), confirmation.manifestBytes())
            assertArrayEquals(body, confirmation.body())
            assertThrows(IllegalStateException::class.java) { f.confirm(preview) }
            assertArrayEquals(body, confirmation.body())
            assertEquals("SupportArchivePreview([redacted])", preview.toString())
        }
    }

    @Test fun closingEitherHandleRevokesAllReadsWithoutResurrection() {
        val f = Fixture()
        val preview = f.prepare()
        val confirmation = f.confirm(preview)
        preview.close(); preview.close()
        assertThrows(IllegalStateException::class.java) { preview.manifestBytes() }
        assertThrows(IllegalStateException::class.java) { preview.archiveBytes() }
        assertThrows(IllegalStateException::class.java) { f.confirm(preview) }
        assertThrows(IllegalStateException::class.java) { confirmation.body() }
        assertThrows(IllegalStateException::class.java) { confirmation.archiveBytes() }
        assertThrows(IllegalStateException::class.java) { confirmation.manifestBytes() }
        val other = f.prepare()
        f.confirm(other).close()
        assertThrows(IllegalStateException::class.java) { other.manifestBytes() }
        val beforeChoice = f.prepare()
        beforeChoice.close()
        assertThrows(IllegalStateException::class.java) { f.confirm(beforeChoice) }
        val result = f.result()
        result.close(); result.close()
        assertThrows(IllegalStateException::class.java) { result.manifest }
        assertThrows(IllegalArgumentException::class.java) { f.prepare(result) }
    }

    @Test fun expiredOrReplacedSubjectCannotPrepareOrConfirmAndClosesOwnedBytes() {
        val f = Fixture()
        data class Subject(val device: String, val thumb: String, val lower: Long, val upper: Long)
        for ((device, thumb, lower, upper) in listOf(
            Subject("another-device", f.thumb, f.now, f.now),
            Subject(f.device, Identity.hash("another-key".toByteArray()), f.now, f.now),
            Subject(f.device, f.thumb, f.now, f.permit.expiresAtMs),
            Subject(f.device, f.thumb, f.permit.issuedAtMs-1, f.now),
        )) {
            val result = f.result()
            assertThrows(IllegalArgumentException::class.java) {
                SupportArchivePreview.prepare(f.permit, result, device, thumb, lower, upper)
            }
            assertThrows(IllegalStateException::class.java) { result.bytes }
            val preview = f.prepare()
            assertThrows(IllegalStateException::class.java) {
                preview.confirm(device, thumb, lower, upper)
            }
            assertThrows(IllegalStateException::class.java) { preview.manifestBytes() }
            assertThrows(IllegalStateException::class.java) { f.confirm(preview) }
        }
        f.prepare().use { preview ->
            preview.confirm(f.device, f.thumb, f.permit.expiresAtMs-1, f.permit.expiresAtMs-1).close()
        }
    }

    @Test fun localOnlyArchiveAndInvalidRemoteStatesNeverProduceConfirmation() {
        val f = Fixture()
        for (name in listOf(DiagnosticArchive.Name.EFFECTIVE_CONFIG, DiagnosticArchive.Name.EVENTS,
            DiagnosticArchive.Name.CHECKS, DiagnosticArchive.Name.NATIVE_STACKS)) {
            val result = DiagnosticArchive.create(listOf(DiagnosticArchive.Component(name, "{}".toByteArray(),
                DiagnosticArchive.State.AVAILABLE, DiagnosticArchive.Reason.PROJECTION_ONLY)))
            assertThrows(IllegalArgumentException::class.java) { f.prepare(result) }
            assertThrows(IllegalStateException::class.java) { result.manifestBytes }
        }
        for (part in listOf(
            DiagnosticArchive.Component(DiagnosticArchive.Name.HEALTH, "{}".toByteArray(), DiagnosticArchive.State.AVAILABLE, DiagnosticArchive.Reason.NONE),
            DiagnosticArchive.Component(DiagnosticArchive.Name.HEALTH, null, DiagnosticArchive.State.ERROR, DiagnosticArchive.Reason.IO_ERROR),
            DiagnosticArchive.Component(DiagnosticArchive.Name.CHECKS, null, DiagnosticArchive.State.ERROR, DiagnosticArchive.Reason.INVALID_SOURCE),
        )) assertThrows(IllegalArgumentException::class.java) { f.prepare(DiagnosticArchive.create(listOf(part))) }
        // An unavailable passive source is an explicit omission, never a request to collect more.
        f.prepare(DiagnosticArchive.create(emptyList())).use { preview ->
            f.confirm(preview).close()
        }
    }
}
