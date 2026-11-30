package io.syn443.android.vpn

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import java.io.File
import java.nio.ByteBuffer
import java.security.KeyStore
import java.util.concurrent.Executor
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** History is advisory. Its data never enters the route evaluator or the login journal. */
internal class RouteFailureHistory(private val storage: Storage, private val worker: Executor) {
    data class Scope(val fingerprint: String, val boot: Int) {
        init { require(fingerprint.matches(Regex("[a-f0-9]{64}")) && boot >= 0) }
        override fun toString() = "RouteFailureHistory.Scope([redacted])"
    }

    data class Record(val scope: Scope, val observedAt: Long, val failures: List<Long>) {
        init {
            require(observedAt >= 0 && failures.size <= MAX_RECORDS)
            require(failures.all { it in 0..observedAt && observedAt - it < TTL_MS })
            require(failures.zipWithNext().all { (previous, next) -> previous <= next })
        }

        override fun toString() = "RouteFailureHistory.Record([redacted])"
    }

    interface Storage {
        fun read(): Record?
        fun write(record: Record)
        fun erase()
    }
    class CorruptRecord : Exception()

    companion object {
        const val MAX_RECORDS = 5000
        const val TTL_MS = 7 * 24 * 60 * 60_000L
        private const val MAX_PENDING = 64

        fun open(context: Context, namespace: String) = RouteFailureHistory(
            CipherHistoryStorage(context, namespace),
            ThreadPoolExecutor(0, 1, 10, TimeUnit.SECONDS, ArrayBlockingQueue(1),
                { task -> Thread(task, "route-failure-history").apply { isDaemon = true } },
                ThreadPoolExecutor.AbortPolicy()),
        )
    }

    private class Owner(val scope: Scope)
    private data class Work(val owner: Owner?, val now: Long, val loaded: Boolean, val previous: Record?,
                            val timestamps: List<Long>, val clear: Boolean)

    private val lock = Any()
    private val pending = ArrayDeque<Long>()
    private var owner: Owner? = null
    private var latest = 0L
    private var published: Record? = null
    private var loaded = false
    private var dirty = false
    private var clearRequired = false
    private var draining = false

    /** These admission methods only touch bounded memory and enqueue the sole worker. */
    fun count(scope: Scope, now: Long): Int? = synchronized(lock) {
        if (!admit(scope, now)) return@synchronized null
        val record = published?.takeIf { now >= it.observedAt } ?: return@synchronized null
        var start = 0
        var end = record.failures.size
        while (start < end) {
            val middle = (start + end) / 2
            if (now - record.failures[middle] >= TTL_MS) start = middle + 1
            else end = middle
        }
        if (start > 0 && !draining) {
            dirty = true
            schedule()
        }
        record.failures.size - start
    }

    fun append(scope: Scope, now: Long, sampledAt: Long, admitted: () -> Boolean = { true }) = synchronized(lock) {
        if (!admitted() || sampledAt !in 0..now || now - sampledAt > 30_000 || !admit(scope, now)) return@synchronized
        if (pending.size == MAX_PENDING) pending.removeFirst()
        pending.addLast(sampledAt)
        dirty = true
        schedule()
    }

    fun clear() = synchronized(lock) {
        owner = null
        latest = 0
        published = null
        loaded = false
        pending.clear()
        clearRequired = true
        dirty = true
        schedule()
    }

    private fun admit(scope: Scope, now: Long): Boolean {
        if (now < 0) return false
        if (owner?.scope != scope) {
            owner = Owner(scope)
            latest = now
            loaded = false
            published = null
            pending.clear()
            dirty = true
            schedule()
        } else if (now < latest) {
            return false
        } else {
            latest = now
        }
        return true
    }

    private fun schedule() {
        if (draining) return
        draining = true
        try { worker.execute(::drain) }
        catch (_: RuntimeException) { draining = false }
    }

    private fun drain() {
        while (true) {
            val work = synchronized(lock) {
                if (!dirty) {
                    draining = false
                    return
                }
                dirty = false
                Work(owner, latest, loaded, published, pending.toList(), clearRequired).also {
                    pending.clear()
                    clearRequired = false
                }
            }
            val result = runCatching { apply(work) }
            synchronized(lock) {
                if (result.isFailure && work.clear) clearRequired = true
                if (owner === work.owner) {
                    published = result.getOrNull()
                    loaded = published != null
                }
            }
        }
    }

    private fun apply(work: Work): Record? {
        if (work.clear) storage.erase()
        val current = work.owner ?: return null
        val saved = if (work.loaded && !work.clear) work.previous else try {
            storage.read()
        } catch (_: CorruptRecord) {
            storage.erase()
            null
        }
        if (saved != null && (saved.scope != current.scope || work.now < saved.observedAt)) {
            // A different authenticated owner may be erased. Clock uncertainty for
            // the exact same owner preserves its witness and hides the count.
            if (saved.scope == current.scope) return null
            storage.erase()
        }
        val baseline = saved?.takeIf { it.scope == current.scope }?.failures.orEmpty()
        val next = (baseline + work.timestamps).filter { work.now - it < TTL_MS }.sorted().takeLast(MAX_RECORDS)
        val result = Record(current.scope, work.now, next)
        if (next != baseline) {
            if (next.isEmpty()) storage.erase()
            else if (synchronized(lock) { owner === current && !clearRequired }) storage.write(result)
        }
        return result
    }
}

internal class CipherHistoryStorage(context: Context, namespace: String) : RouteFailureHistory.Storage {
    companion object {
        private const val ALIAS = "syn443-route-failure-history-v1"
        private const val HEADER = 64 + 4 + 8 + 4
        private const val MAX_CIPHERTEXT = HEADER + 8 * RouteFailureHistory.MAX_RECORDS + 29
        private val keyLock = Any()
    }

    private val directory by lazy { File(context.noBackupFilesDir, "route-failure-history/$namespace") }
    private val target by lazy { AtomicFile(File(directory, "failures.bin")) }
    private val associatedData = "SYN443-ROUTE-FAILURE-HISTORY-1\n$namespace".toByteArray(Charsets.US_ASCII)

    init { require(namespace.matches(Regex("[a-z0-9-]{1,48}"))) }

    private fun exists() = target.baseFile.exists() || File(directory, "failures.bin.bak").exists() ||
        File(directory, "failures.bin.new").exists()

    private fun key(create: Boolean): SecretKey = synchronized(keyLock) {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(ALIAS, null) as? SecretKey)?.let { return@synchronized it }
        check(create)
        KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
            init(KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setUserAuthenticationRequired(false).build())
        }.generateKey()
    }

    override fun read(): RouteFailureHistory.Record? {
        if (!exists()) return null
        val bytes = ByteArray(MAX_CIPHERTEXT + 1)
        var size = 0
        try {
            target.openRead().use { input ->
                while (size < bytes.size) {
                    val count = input.read(bytes, size, bytes.size - size)
                    if (count < 0) break
                    check(count > 0)
                    size += count
                }
            }
            if (size !in HEADER + 29..MAX_CIPHERTEXT || bytes[0] != 1.toByte()) throw RouteFailureHistory.CorruptRecord()
            val plain = Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.DECRYPT_MODE, key(false), GCMParameterSpec(128, bytes, 1, 12))
                updateAAD(associatedData)
                try { doFinal(bytes, 13, size - 13) } catch (_: AEADBadTagException) { throw RouteFailureHistory.CorruptRecord() }
            }
            try {
                val buffer = ByteBuffer.wrap(plain)
                val fingerprint = ByteArray(64).also { buffer.get(it) }.toString(Charsets.US_ASCII)
                val scope = RouteFailureHistory.Scope(fingerprint, buffer.int)
                val observedAt = buffer.long
                val count = buffer.int
                require(count in 0..RouteFailureHistory.MAX_RECORDS && buffer.remaining() == count * 8)
                return RouteFailureHistory.Record(scope, observedAt, List(count) { buffer.long })
            } catch (_: IllegalArgumentException) {
                throw RouteFailureHistory.CorruptRecord()
            } finally { plain.fill(0) }
        } finally { bytes.fill(0) }
    }

    override fun write(record: RouteFailureHistory.Record) {
        val buffer = ByteBuffer.allocate(HEADER + record.failures.size * 8)
        buffer.put(record.scope.fingerprint.toByteArray(Charsets.US_ASCII))
            .putInt(record.scope.boot).putLong(record.observedAt).putInt(record.failures.size)
        record.failures.forEach { buffer.putLong(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val encrypted = try {
            cipher.init(Cipher.ENCRYPT_MODE, key(true))
            cipher.updateAAD(associatedData)
            check(cipher.iv.size == 12)
            cipher.doFinal(buffer.array())
        } finally { buffer.array().fill(0) }
        try {
            check(directory.isDirectory || directory.mkdirs())
            val output = target.startWrite()
            try {
                output.write(1)
                output.write(cipher.iv)
                output.write(encrypted)
                target.finishWrite(output)
            } catch (failure: Exception) {
                target.failWrite(output)
                throw failure
            }
            check(read() == record)
        } finally { encrypted.fill(0) }
    }

    override fun erase() {
        target.delete()
        check(!exists())
    }
}
