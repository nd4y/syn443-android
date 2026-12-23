package io.syn443.identity

import io.syn443.policy.Canonical
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.util.Calendar
import java.util.GregorianCalendar
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlinx.serialization.json.*

/** Byte-exact, in-memory remote projection. Possession confers no permission
 * to collect or transmit it. Only the reviewed format generated here is accepted. */
class RemoteSupportArchive private constructor(private val archive: ByteArray, private val manifest: ByteArray) {
    val size: Int get() = archive.size
    val sha256: String = digest(archive)
    val manifestSha256: String = digest(manifest)
    fun archiveBytes(): ByteArray = archive.copyOf()
    fun manifestBytes(): ByteArray = manifest.copyOf()
    override fun toString() = "RemoteSupportArchive([redacted])"

    companion object {
        private const val MAX_ARCHIVE = 524_288
        private const val MAX_MANIFEST = 16_384
        private const val MAX_COMPONENT = 65_536
        private const val MAX_TOTAL = 262_144
        private val names = listOf("versions.json", "capabilities.json", "effective-config.json", "health.json",
            "events.jsonl", "checks.json", "overlay.json", "crashes.json", "native-stacks.json")
        private val allowed = setOf("versions.json", "capabilities.json", "health.json", "overlay.json", "crashes.json")

        private fun digest(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { (it.toInt() and 255).toString(16).padStart(2, '0') }

        private inline fun checked(block: () -> RemoteSupportArchive): RemoteSupportArchive = try {
            block()
        } catch (_: Exception) {
            // Parser exceptions can quote a member, field name or malformed bytes.
            throw IllegalArgumentException("invalid_support_archive")
        }

        fun create(components: Map<String, ByteArray>): RemoteSupportArchive = checked {
            require(components.size in 1..allowed.size)
            val bodies = mutableMapOf<String, ByteArray>()
            var total = 0
            for ((name, source) in components) {
                require(name in allowed && name !in bodies)
                require(source.size in 1..MAX_COMPONENT && source.size <= MAX_TOTAL - total)
                total += source.size
                bodies[name] = RemoteArchiveProjection.encode(name, source.copyOf())
            }
            require(bodies.isNotEmpty() && bodies.size == components.size)
            val entries = linkedMapOf<String, ByteArray>()
            val rows = buildJsonArray {
                for (name in names) {
                    val body = bodies[name]
                    if (body != null) entries[name] = body
                    add(buildJsonObject {
                        put("name", name)
                        put("state", if (body != null) "available" else "missing")
                        put("reason", when {
                            body != null -> "projection_only"
                            name in allowed -> "unavailable"
                            else -> "unsupported"
                        })
                        put("bytes", body?.size ?: 0)
                        put("sha256", if (body == null) JsonNull else JsonPrimitive(digest(body)))
                    })
                }
            }
            val manifest = Canonical.encode(buildJsonObject {
                put("schemaVersion", 1)
                put("product", "SYN443")
                put("complete", false)
                put("components", rows)
            }).encodeToByteArray()
            require(manifest.size <= MAX_MANIFEST)
            entries["manifest.json"] = manifest
            RemoteSupportArchive(stored(entries), manifest)
        }

        /** The preview supplies bounded length hints only. Rebuild and compare
         * the whole ZIP, including local headers, directory, CRCs and final
         * manifest. No decompression or path handling on untrusted input. */
        fun verify(archive: ByteArray, manifest: ByteArray, sha256: String): RemoteSupportArchive = checked {
            require(archive.size in 22..MAX_ARCHIVE && manifest.size in 1..MAX_MANIFEST && sha256.length == 64)
            val zip = archive.copyOf()
            val preview = manifest.copyOf()
            require(digest(zip) == sha256)
            val rows = Canonical.parse(preview.decodeToString(throwOnInvalidSequence = true))
                .jsonObject.getValue("components").jsonArray
            require(rows.size == names.size)
            var offset = 0
            var remaining = MAX_TOTAL
            val bodies = mutableMapOf<String, ByteArray>()
            for ((index, name) in names.withIndex()) {
                val length = rows[index].jsonObject.getValue("bytes").jsonPrimitive.int
                if (length == 0) continue
                require(name in allowed && length in 1..MAX_COMPONENT && length <= remaining)
                remaining -= length
                val start = offset + 30 + name.length
                offset = start + length
                require(offset <= zip.size)
                bodies[name] = zip.copyOfRange(start, offset)
            }
            val result = create(bodies)
            require(result.manifest.contentEquals(preview) && result.archive.contentEquals(zip))
            result
        }

        private fun stored(entries: Map<String, ByteArray>): ByteArray {
            // Constant local DOS date, no timestamp extensions. Names are fixed ASCII.
            val timestamp = GregorianCalendar(1980, Calendar.JANUARY, 2, 0, 0, 0).timeInMillis
            val size = 22 + entries.entries.sumOf { (name, bytes) -> 30 + 46 + 2 * name.length + bytes.size }
            require(size <= MAX_ARCHIVE)
            val stream = ByteArrayOutputStream(size)
            ZipOutputStream(stream, Charsets.UTF_8).use { zip ->
                for ((name, data) in entries) {
                    val entry = ZipEntry(name)
                    entry.method = ZipEntry.STORED
                    entry.size = data.size.toLong()
                    entry.compressedSize = entry.size
                    entry.crc = CRC32().apply { update(data) }.value
                    entry.time = timestamp
                    zip.putNextEntry(entry)
                    zip.write(data)
                    zip.closeEntry()
                }
            }
            require(stream.size() == size)
            return stream.toByteArray()
        }
    }
}
