package io.syn443.android.support

import io.syn443.policy.Canonical
import io.syn443.policy.VerifiedSupportArchivePermit
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.json.JSONObject
import java.security.MessageDigest

/**
 * Owned local preview, with no collection, clock, UI or transport side effects.
 * The future coordinator must enforce exact session/boot/foreground ownership before
 * preparation and confirmation, and again at dispatch. A declaration is not consent proof.
 * Closing revokes all handles; already returned copies belong to their caller and cannot be revoked.
 */
internal class SupportArchivePreview private constructor(
    private val permit: VerifiedSupportArchivePermit,
    private val archive: ByteArray,
    private val manifest: ByteArray,
) : AutoCloseable {
    private var closed = false
    private var confirmation: ByteArray? = null

    @Synchronized fun manifestBytes(): ByteArray {
        check(!closed) { UNAVAILABLE }
        return manifest.copyOf()
    }

    @Synchronized fun archiveBytes(): Int {
        check(!closed) { UNAVAILABLE }
        return archive.size
    }

    /** One explicit choice about these exact bytes; the caller supplies fresh TrustedTime bounds. */
    @Synchronized fun confirm(device: String, thumbprint: String, lowerMs: Long, upperMs: Long): Confirmation {
        check(!closed && confirmation == null) { UNAVAILABLE }
        if (!permit.matchesSession(device, thumbprint) || !permit.current(lowerMs, upperMs)) {
            close()
            error(UNAVAILABLE)
        }
        confirmation = Canonical.encode(buildJsonObject {
            put("schemaVersion", 1)
            put("action", "diagnostic.archive.upload.v1")
            put("commandId", permit.commandId)
            put("requestHash", permit.requestHash)
            put("permitHash", permit.permitHash)
            put("decision", "approved")
            put("zipSha256", digest(archive))
            put("manifestSha256", digest(manifest))
            put("archiveBytes", archive.size)
        }).toByteArray(Charsets.UTF_8)
        return Confirmation(this)
    }

    @Synchronized private fun confirmedBytes(kind: Int): ByteArray {
        check(!closed && confirmation != null) { UNAVAILABLE }
        return when (kind) {
            0 -> checkNotNull(confirmation).copyOf()
            1 -> archive.copyOf()
            else -> manifest.copyOf()
        }
    }

    @Synchronized override fun close() {
        closed = true
        archive.fill(0)
        manifest.fill(0)
        confirmation?.fill(0)
        confirmation = null
    }

    override fun toString() = "SupportArchivePreview([redacted])"

    /** Shares the preview lifetime. This is only a declaration, never permission to start an upload. */
    class Confirmation internal constructor(private val owner: SupportArchivePreview) : AutoCloseable {
        fun body(): ByteArray = owner.confirmedBytes(0)
        fun archiveBytes(): ByteArray = owner.confirmedBytes(1)
        fun manifestBytes(): ByteArray = owner.confirmedBytes(2)
        override fun close() = owner.close()
        override fun toString() = "SupportArchiveConfirmation([redacted])"
    }

    companion object {
        private const val UNAVAILABLE = "support_archive_preview_unavailable"
        private val remoteNames = setOf(DiagnosticArchive.Name.VERSIONS, DiagnosticArchive.Name.CAPABILITIES,
            DiagnosticArchive.Name.HEALTH, DiagnosticArchive.Name.OVERLAY, DiagnosticArchive.Name.CRASHES)

        private fun digest(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it.toInt() and 255) }

        /** Consume a locally emitted remoteArchive result, including on rejection. Never accepts arbitrary ZIP input. */
        fun prepare(permit: VerifiedSupportArchivePermit, result: DiagnosticArchive.Result, device: String,
                    thumbprint: String, lowerMs: Long, upperMs: Long): SupportArchivePreview {
            var archive: ByteArray? = null
            var manifest: ByteArray? = null
            try {
                result.use {
                    require(permit.matchesSession(device, thumbprint) && permit.current(lowerMs, upperMs))
                    archive = it.bytes
                    manifest = it.manifestBytes
                }
                val zip = checkNotNull(archive)
                val rawManifest = checkNotNull(manifest)
                require(zip.size in 22..DiagnosticArchive.MAX_ARCHIVE)
                require(rawManifest.size in 1..DiagnosticArchive.MAX_MANIFEST)
                requireRemoteManifest(JSONObject(rawManifest.toString(Charsets.UTF_8)))
                return SupportArchivePreview(permit, zip, rawManifest)
            } catch (_: Exception) {
                archive?.fill(0)
                manifest?.fill(0)
                throw IllegalArgumentException(UNAVAILABLE)
            }
        }

        // Reject local-only components even if a future caller passes the wrong local generator.
        // Exact content validation remains VerifyRemoteFrame on the server; this is not a ZIP parser.
        private fun requireRemoteManifest(manifest: JSONObject) {
            require(manifest.getInt("schemaVersion") == 1 && manifest.getString("product") == "SYN443" &&
                manifest.get("complete") == false)
            val rows = manifest.getJSONArray("components")
            require(rows.length() == DiagnosticArchive.Name.entries.size)
            for ((index, name) in DiagnosticArchive.Name.entries.withIndex()) {
                val row = rows.getJSONObject(index)
                require(row.getString("name") == name.path)
                val state = row.getString("state")
                val reason = row.getString("reason")
                if (!row.isNull("sha256")) {
                    require(name in remoteNames && state == "available" && reason == "projection_only")
                } else if (name !in remoteNames) {
                    require(state == "missing" && reason in setOf("unavailable", "unsupported"))
                } else {
                    require(state == "missing" && reason == "unavailable" ||
                        state == "error" && reason in setOf("invalid_source", "over_limit"))
                }
            }
        }
    }
}
