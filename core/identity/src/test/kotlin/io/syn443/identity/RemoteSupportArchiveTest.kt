package io.syn443.identity

import io.syn443.policy.Canonical
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.time.LocalDateTime
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test

class RemoteSupportArchiveTest {
    private val names = listOf("versions.json", "capabilities.json", "effective-config.json", "health.json",
        "events.jsonl", "checks.json", "overlay.json", "crashes.json", "native-stacks.json")
    private val values = linkedMapOf(
        "versions.json" to """{"schemaVersion":1,"versionName":"0.9.131-wifi-recovery","versionCode":159,"sdk":35,
            "engineBuilds":{"schemaVersion":1,"singBoxRevision":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "netBirdRevision":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}""",
        "capabilities.json" to """{"schemaVersion":1,"collection":"offline_allowlist_projection","maxEvents":64,
            "effectiveConfig":"ready_engine_projection","nativeStacks":"unsupported"}""",
        "health.json" to """{"schemaVersion":1,"phase":"Online","reason":"required_https_ok","desiredOn":true,
            "generation":9007199254740991,"engineActive":true,"physicalLink":{"transport":"WIFI","ipv4Default":true,"homeProof":"verified"},
            "policy":{"activationGeneration":0},"routeHealth":{"running":true,"requiredReady":false,
            "counts":{"reported":70,"inspected":64,"unknown":2,"states":{"working":62}}}}""",
        "overlay.json" to """{"schemaVersion":1,"active":false,"mode":"vless","snapshotAgeMs":42,"sampled_at_ms":1234,
            "peer_state":{"connection_unknown":false,"management_connected":true,"metadata_unknown":true},
            "diagnostics":{"stale":true,"state":"partial","counts":{"reported":2,"inspected":2,"unknown":0,"states":{"no_reply":1,"reply":1}}}}""",
        "crashes.json" to """{"schemaVersion":1,"state":"available","exits":[{"kind":"signal","at":1,"status":255},{"kind":"anr","at":3}]}"""
    )

    private fun digest(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)
        .joinToString("") { "%02x".format(it) }

    private fun invalid(block: () -> Unit) {
        val error = assertThrows(IllegalArgumentException::class.java) { block() }
        assertEquals("invalid_support_archive", error.message)
        assertNull(error.cause)
    }

    private fun readStored(bytes: ByteArray): Map<String, ByteArray> {
        val entries = linkedMapOf<String, ByteArray>()
        ZipInputStream(bytes.inputStream()).use { zip ->
            while (true) {
                val entry = zip.nextEntry ?: break
                assertEquals(ZipEntry.STORED, entry.method)
                assertNull(entry.extra)
                val body = zip.readBytes()
                assertEquals(body.size.toLong(), entry.size)
                assertEquals(CRC32().apply { update(body) }.value, entry.crc)
                assertNull(entries.put(entry.name, body))
            }
        }
        return entries
    }

    @Test fun allFiveProjectionsRoundTripWithExactManifestAndOwnedBytes() {
        val input = values.mapValues { it.value.encodeToByteArray() }
        val prepared = RemoteSupportArchive.create(input)
        val zip = prepared.archiveBytes()
        val manifest = prepared.manifestBytes()
        assertEquals(zip.size, prepared.size)
        assertEquals(digest(zip), prepared.sha256)
        assertEquals(digest(manifest), prepared.manifestSha256)
        assertEquals("RemoteSupportArchive([redacted])", prepared.toString())
        val entries = readStored(zip)
        assertEquals(values.keys.toList() + "manifest.json", entries.keys.toList())
        assertArrayEquals(manifest, entries.getValue("manifest.json"))
        val doc = Canonical.parse(manifest.decodeToString()).jsonObject
        assertEquals(setOf("schemaVersion", "product", "complete", "components"), doc.keys)
        assertEquals(JsonPrimitive(1), doc["schemaVersion"])
        assertEquals(JsonPrimitive("SYN443"), doc["product"])
        assertEquals(JsonPrimitive(false), doc["complete"])
        val rows = doc.getValue("components").jsonArray.map { it.jsonObject }
        assertEquals(names, rows.map { it.getValue("name").jsonPrimitive.content })
        for ((name, row) in names.zip(rows)) {
            assertEquals(setOf("name", "state", "reason", "bytes", "sha256"), row.keys)
            if (name in values) {
                val body = entries.getValue(name)
                assertEquals(Canonical.parse(values.getValue(name)), Canonical.parse(body.decodeToString()))
                assertEquals(JsonPrimitive("available"), row["state"])
                assertEquals(JsonPrimitive("projection_only"), row["reason"])
                assertEquals(JsonPrimitive(body.size), row["bytes"])
                assertEquals(JsonPrimitive(digest(body)), row["sha256"])
            } else {
                assertEquals(JsonPrimitive("missing"), row["state"])
                assertEquals(JsonPrimitive("unsupported"), row["reason"])
                assertEquals(JsonPrimitive(0), row["bytes"])
                assertEquals(JsonNull, row["sha256"])
            }
        }
        val verified = RemoteSupportArchive.verify(zip, manifest, prepared.sha256)
        assertArrayEquals(zip, RemoteSupportArchive.create(input.toList().reversed().toMap()).archiveBytes())
        input.values.forEach { it.fill(0) }
        zip.fill(0)
        manifest.fill(0)
        verified.archiveBytes().fill(0)
        verified.manifestBytes().fill(0)
        assertEquals(verified.sha256, digest(prepared.archiveBytes()))
        assertEquals(verified.manifestSha256, digest(prepared.manifestBytes()))
        assertArrayEquals(prepared.archiveBytes(), verified.archiveBytes())
        assertArrayEquals(prepared.manifestBytes(), verified.manifestBytes())
    }

    // Use the same visible projection but independently seal each variant,
    // including the changed component length, hashes and both ZIP checksums.
    private fun healthFrame(health: ByteArray, preview: ByteArray): Pair<ByteArray, ByteArray> {
        val document = Canonical.parse(preview.decodeToString()).jsonObject
        val rows = document.getValue("components").jsonArray.map { item ->
            val row = item.jsonObject
            if (row["name"] != JsonPrimitive("health.json")) row else
                JsonObject(row + mapOf("bytes" to JsonPrimitive(health.size), "sha256" to JsonPrimitive(digest(health))))
        }
        val manifest = Canonical.encode(JsonObject(document + ("components" to JsonArray(rows)))).encodeToByteArray()
        val stream = ByteArrayOutputStream()
        ZipOutputStream(stream).use { zip ->
            for ((name, body) in listOf("health.json" to health, "manifest.json" to manifest)) {
                val entry = ZipEntry(name)
                entry.timeLocal = LocalDateTime.of(1980, 1, 2, 0, 0)
                entry.method = ZipEntry.STORED
                entry.size = body.size.toLong()
                entry.compressedSize = entry.size
                entry.crc = CRC32().apply { update(body) }.value
                zip.putNextEntry(entry)
                zip.write(body)
                zip.closeEntry()
            }
        }
        return stream.toByteArray() to manifest
    }

    @Test fun hiddenNestedFieldFailsWithFreshCrcManifestAndArchiveHashes() {
        val clean = """{"desiredOn":true,"phase":"Online","physicalLink":{"transport":"WIFI"},"reason":"required_https_ok","schemaVersion":1}"""
        val approved = RemoteSupportArchive.create(mapOf("health.json" to clean.encodeToByteArray()))
        val (good, preview) = healthFrame(clean.encodeToByteArray(), approved.manifestBytes())
        assertArrayEquals(approved.archiveBytes(), good)
        assertEquals(approved.sha256, RemoteSupportArchive.verify(good, preview, digest(good)).sha256)
        val rows = Canonical.parse(preview.decodeToString()).jsonObject.getValue("components").jsonArray
        for (row in rows.map { it.jsonObject }) {
            val name = row.getValue("name").jsonPrimitive.content
            if (name == "health.json") continue
            assertEquals(JsonPrimitive("missing"), row["state"])
            assertEquals(JsonPrimitive(if (name in values) "unavailable" else "unsupported"), row["reason"])
            assertEquals(JsonPrimitive(0), row["bytes"])
            assertEquals(JsonNull, row["sha256"])
        }
        val hidden = clean.replace("\"transport\"", "\"note\":\"synthetic-private-diagnostic-canary\",\"transport\"").encodeToByteArray()
        assertEquals(hidden.decodeToString(), Canonical.encode(Canonical.parse(hidden.decodeToString())))
        val (changed, manifest) = healthFrame(hidden, preview)
        val entries = readStored(changed)
        assertArrayEquals(hidden, entries.getValue("health.json"))
        assertArrayEquals(manifest, entries.getValue("manifest.json"))
        assertNotEquals(approved.manifestSha256, digest(manifest))
        assertNotEquals(approved.sha256, digest(changed))
        invalid { RemoteSupportArchive.create(mapOf("health.json" to hidden)) }
        invalid { RemoteSupportArchive.verify(changed, manifest, digest(changed)) }
    }

    @Test fun unsupportedMembersAndAlteredZipStructureFailClosed() {
        val health = mapOf("health.json" to values.getValue("health.json").encodeToByteArray())
        val valid = RemoteSupportArchive.create(health)
        for (name in (names - values.keys) + listOf("../health.json", "manifest.json", "Health.json", "private.txt")) {
            invalid { RemoteSupportArchive.create(health + (name to "{}".encodeToByteArray())) }
        }
        val raw = valid.archiveBytes()
        val preview = valid.manifestBytes()
        val directory = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN).getInt(raw.size - 6)
        for (offset in listOf(0, 8, 14, 28, 30, directory, directory + 16, directory + 42, raw.lastIndex)) {
            val changed = raw.copyOf()
            changed[offset] = (changed[offset].toInt() xor 1).toByte()
            invalid { RemoteSupportArchive.verify(changed, preview, digest(changed)) }
        }
        for (changed in listOf(raw + raw, raw.copyOf(raw.size - 1), ByteArray(524_289))) {
            invalid { RemoteSupportArchive.verify(changed, preview, digest(changed)) }
        }
        invalid { RemoteSupportArchive.verify(raw, preview, "0".repeat(64)) }
        invalid { RemoteSupportArchive.verify(raw, preview + 32.toByte(), valid.sha256) }
        invalid { RemoteSupportArchive.verify(raw, ByteArray(16_385), valid.sha256) }
        invalid { RemoteSupportArchive.verify(raw, "{}".encodeToByteArray(), valid.sha256) }
    }

    @Test fun closedProjectionRejectsUnexpectedTypesAndContradictoryCounts() {
        fun reject(name: String, old: String, changed: String) {
            val source = values.getValue(name)
            require(old in source)
            invalid { RemoteSupportArchive.create(mapOf(name to source.replace(old, changed).encodeToByteArray())) }
        }
        reject("versions.json", "0.9.131-wifi-recovery", "private")
        reject("versions.json", "159", "2147483648")
        reject("versions.json", "singBoxRevision", "privateBuild")
        reject("capabilities.json", "unsupported", "available")
        reject("health.json", "\"phase\"", "\"Phase\"")
        reject("health.json", "required_https_ok", "unlisted_reason")
        reject("health.json", "WIFI", "CELLULAR")
        reject("health.json", "\"desiredOn\":true", "\"desiredOn\":false")
        reject("health.json", "\"engineActive\":true", "\"engineActive\":\"true\"")
        reject("health.json", "9007199254740991", "9007199254740992")
        reject("health.json", "9007199254740991", "1.0")
        reject("health.json", "9007199254740991", "-0")
        reject("health.json", "working", "unlisted")
        reject("health.json", "62", "63")
        reject("health.json", "\"inspected\":64", "\"inspected\":63")
        reject("overlay.json", "\"connection_unknown\":false", "\"connection_unknown\":true")
        reject("overlay.json", "\"stale\":true", "\"metadata_unknown\":true")
        reject("overlay.json", "\"no_reply\":1", "\"no_reply\":0")
        reject("overlay.json", "\"mode\":\"vless\"", "\"mode\":null")
        reject("crashes.json", "available", "unknown")
        reject("crashes.json", "signal", "java_crash")
        reject("crashes.json", "255", "256")
        reject("crashes.json", "\"status\":255", "\"stack\":\"synthetic\"")
        val peer = """{"schemaVersion":1,"peer_state":{"counts":{"reported":1,"inspected":1,"unknown":0,"states":{"connected":1}}}}"""
        RemoteSupportArchive.create(mapOf("overlay.json" to peer.encodeToByteArray()))
        invalid { RemoteSupportArchive.create(mapOf("overlay.json" to peer.replace("connected", "reply").encodeToByteArray())) }
    }

    @Test fun boundedInputsRejectAmbiguousJsonAndPreserveNoFailureDetails() {
        val normal = """{"schemaVersion":1,"phase":"Off","reason":"user_stop"}"""
        val padded = values.mapValues { it.value.padEnd(65_536).encodeToByteArray() }
        RemoteSupportArchive.create(padded - "crashes.json")
        invalid { RemoteSupportArchive.create(padded) }
        invalid { RemoteSupportArchive.create(emptyMap()) }
        invalid { RemoteSupportArchive.create(mapOf("health.json" to normal.padEnd(65_537).encodeToByteArray())) }
        for (bad in listOf(
            byteArrayOf(), normal.encodeToByteArray() + 0x80.toByte(),
            normal.replace("\"phase\"", "\"phase\":\"Off\",\"ph\\u0061se\"").encodeToByteArray(),
            normal.replace("\"Off\"", "\"synthetic-private-diagnostic-canary\"").encodeToByteArray(),
            (normal + """{"extra":"synthetic-private-diagnostic-canary"}""").encodeToByteArray()
        )) invalid { RemoteSupportArchive.create(mapOf("health.json" to bad)) }
    }
}
