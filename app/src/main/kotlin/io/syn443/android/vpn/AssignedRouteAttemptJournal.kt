package io.syn443.android.vpn

import android.app.Application
import android.content.Context
import android.os.Binder
import android.os.Looper
import android.os.Process
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import io.syn443.identity.SessionReply
import io.syn443.identity.TimeWindow
import io.syn443.identity.Identity
import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import io.syn443.policy.VerifiedAssignedRouteDiagnosticPermit
import kotlinx.serialization.json.*
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Tombstones only. Nothing here is a pending operation, native result or retry queue. */
internal class AssignedRouteAttemptJournal(private val storage: Storage) {
    internal data class Entry(val subject: String, val command: String, val request: String,
                              val permit: String, val retainUntilMs: Long) {
        override fun toString() = "AssignedRouteAttempt([redacted])"
    }
    internal data class Record(val floorMs: Long = 0, val entries: List<Entry> = emptyList())
    internal interface Storage { fun read(): Record; fun write(record: Record) }

    /** Returns only after durable write and exact readback. Cancellation never rolls it back.
     * current must be a bounded memory-only owner gate, not a journal or engine call. */
    fun claim(session: SessionReply, permit: VerifiedAssignedRouteDiagnosticPermit, window: TimeWindow,
              current: () -> Boolean): Boolean = runCatching {
        worker()
        require(current() && permit.matchesSession(session.session.deviceId, session.keyThumbprint) &&
            permit.current(window.lowerMs, window.upperMs))
        val subject = Identity.hash((session.authority + "\n" + session.session.deviceId + "\n" + session.keyThumbprint)
            .toByteArray(Charsets.US_ASCII))
        // A later compact may shorten its own expiry. Retain through the maximum
        // original command TTL, so re-signing cannot revive this first attempt.
        val entry = Entry(subject, permit.commandId, permit.requestHash, permit.permitHash,
            Math.addExact(permit.issuedAtMs, 900_000).coerceAtMost(MAX_INTEGER))
        synchronized(lock) {
            val before = storage.read().also(::validate)
            require(window.lowerMs >= before.floorMs && current())
            val retained = before.entries.filter { it.retainUntilMs > window.lowerMs }
            require(retained.none { it.subject == entry.subject && it.command == entry.command } && retained.size < MAX_ROWS)
            val after = Record(window.lowerMs, retained + entry).also(::validate)
            require(current())
            storage.write(after)
            require(storage.read() == after)
            current()
        }
    }.getOrDefault(false)

    companion object {
        const val MAX_ROWS = 32
        private const val MAX_INTEGER = 9_007_199_254_740_991L
        private const val PLAIN_LIMIT = 16_384
        private const val KEY_ALIAS = "syn443-assigned-route-attempts-v1"
        private val lock = Any()
        private fun worker() {
            require(Looper.myLooper() != Looper.getMainLooper() && !Thread.currentThread().name.startsWith("Binder:") &&
                Binder.getCallingPid() == Process.myPid())
        }
        private fun digest(value: String) = value.length == 43 && runCatching { Policy.decode64(value).size == 32 }.getOrDefault(false)
        private fun validate(record: Record) {
            require(record.floorMs in 0..MAX_INTEGER && record.entries.size <= MAX_ROWS)
            require(record.floorMs > 0 || record.entries.isEmpty())
            require(record.entries.map { it.subject to it.command }.distinct().size == record.entries.size)
            require(record.entries.all { digest(it.subject) && digest(it.command) && digest(it.request) &&
                digest(it.permit) && it.retainUntilMs in 1..MAX_INTEGER })
        }
        fun production(context: Context): AssignedRouteAttemptJournal {
            worker()
            require(Application.getProcessName() == context.applicationInfo.processName)
            val directory = File(context.noBackupFilesDir, "assigned-route-attempts-v1")
            return AssignedRouteAttemptJournal(CipherStorage(directory) { create ->
                val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
                (store.getKey(KEY_ALIAS, null) as? SecretKey) ?: run {
                    check(create)
                    KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
                        init(KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                            .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                            .setUserAuthenticationRequired(false).build())
                    }.generateKey()
                }
            })
        }
    }

    /** Same versioned AES-GCM + AtomicFile/readback pattern as AdminKeyJournal.
     * An existing empty/interrupted/corrupt namespace is never a fresh journal. */
    internal class CipherStorage(private val directory: File, private val key: (Boolean) -> SecretKey) : Storage {
        private val file = AtomicFile(File(directory, "attempts.bin"))
        private fun aad() = "SYN443-ASSIGNED-ROUTE-ATTEMPTS-1".toByteArray(Charsets.US_ASCII)
        override fun read(): Record {
            worker()
            if (!directory.exists()) return Record()
            require(directory.isDirectory && (file.baseFile.exists() || File(file.baseFile.path + ".bak").exists()))
            val frame = file.openRead().use { input ->
                val size = input.channel.size()
                require(size in 30L..PLAIN_LIMIT + 29L)
                val bytes = ByteArray(size.toInt())
                try {
                    var offset = 0
                    while (offset < bytes.size) { val count = input.read(bytes, offset, bytes.size - offset); require(count > 0); offset += count }
                    require(input.read() == -1)
                    bytes
                } catch (error: Exception) { bytes.fill(0); throw error }
            }
            val plain = try {
                require(frame[0] == 1.toByte())
                Cipher.getInstance("AES/GCM/NoPadding").run {
                    init(Cipher.DECRYPT_MODE, key(false), GCMParameterSpec(128, frame, 1, 12))
                    updateAAD(aad()); doFinal(frame, 13, frame.size - 13)
                }
            } finally { frame.fill(0) }
            return try {
                val root = Identity.objectJSON(Policy.utf8(plain))
                require(root.keys == setOf("version", "floorMs", "entries") && root["version"] == JsonPrimitive(1))
                fun integer(value: JsonElement) = value.jsonPrimitive.let { require(!it.isString); requireNotNull(it.longOrNull) }
                fun text(row: JsonObject, name: String) = row.getValue(name).jsonPrimitive.let { require(it.isString); it.content }
                Record(integer(root.getValue("floorMs")), root.getValue("entries").jsonArray.map {
                    val row = it.jsonObject
                    require(row.keys == setOf("subject", "command", "request", "permit", "retainUntilMs"))
                    Entry(text(row, "subject"), text(row, "command"), text(row, "request"), text(row, "permit"), integer(row.getValue("retainUntilMs")))
                }).also(::validate)
            } finally { plain.fill(0) }
        }
        override fun write(record: Record) {
            worker(); validate(record); require(record.floorMs > 0)
            val plain = Canonical.encode(buildJsonObject {
                put("version", 1); put("floorMs", record.floorMs)
                put("entries", JsonArray(record.entries.map { entry -> buildJsonObject {
                    put("subject", entry.subject); put("command", entry.command); put("request", entry.request)
                    put("permit", entry.permit); put("retainUntilMs", entry.retainUntilMs)
                } }))
            }).toByteArray(Charsets.UTF_8)
            val frame = try {
                require(plain.size in 1..PLAIN_LIMIT)
                Cipher.getInstance("AES/GCM/NoPadding").run {
                    init(Cipher.ENCRYPT_MODE, key(true)); updateAAD(aad()); require(iv.size == 12)
                    byteArrayOf(1) + iv + doFinal(plain)
                }
            } finally { plain.fill(0) }
            try {
                check(directory.isDirectory || directory.mkdirs())
                val output = file.startWrite()
                try { output.write(frame); file.finishWrite(output) }
                catch (error: Exception) { file.failWrite(output); throw error }
                check(read() == record)
            } finally { frame.fill(0) }
        }
    }
}
