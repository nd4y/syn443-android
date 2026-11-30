package io.syn443.android.vpn

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import io.syn443.identity.TimeWindow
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

    data class Observation(val boot: Int, val elapsed: Long, val time: TimeWindow? = null) {
        init { require(boot >= 0 && elapsed >= 0 && (time == null || validWindow(time))) }
        override fun toString() = "RouteFailureHistory.Observation([redacted])"
    }

    data class Record(val scope: Scope, val observedAt: Long, val failures: List<Observation>, val floorUpper: Long? = null) {
        init {
            require(observedAt >= 0 && failures.size <= MAX_RECORDS)
            require(floorUpper == null || floorUpper > 0)
            require(failures.all {
                it.boot <= scope.boot && (if (it.boot == scope.boot) it.elapsed in 0..observedAt && observedAt - it.elapsed < TTL_MS
                    else it.time != null) && (it.time == null || floorUpper != null && it.time.upperMs <= floorUpper)
            })
            require(failures.zipWithNext().all { (previous, next) -> chronological.compare(previous, next) <= 0 })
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
        // 51 seconds of initial uncertainty plus two 200-ppm drift bounds over one day.
        private const val MAX_WINDOW_MS = 85_560L
        private val chronological = compareBy<Observation> { it.boot }.thenBy { it.elapsed }
        private fun validWindow(time: TimeWindow) =
            time.lowerMs > 0 && time.upperMs >= time.lowerMs && time.upperMs - time.lowerMs <= MAX_WINDOW_MS

        fun open(context: Context, namespace: String) = RouteFailureHistory(
            CipherHistoryStorage(context, namespace),
            ThreadPoolExecutor(0, 1, 10, TimeUnit.SECONDS, ArrayBlockingQueue(1),
                { task -> Thread(task, "route-failure-history").apply { isDaemon = true } },
                ThreadPoolExecutor.AbortPolicy()),
        )
    }

    private class Owner(val scope: Scope)
    private data class Work(val owner: Owner?, val now: Long, val time: TimeWindow?, val previous: Record?,
                            val events: List<Observation>, val clear: Boolean)
    private class View(val record: Record) {
        val elapsed = record.failures.filter { it.boot == record.scope.boot }.map { it.elapsed }
        val previousLower = record.failures.filter { it.boot < record.scope.boot }.map { checkNotNull(it.time).lowerMs }.sorted()
    }
    private data class Outcome(val view: View? = null, val waitUntilLower: Long? = null)

    private val lock = Any()
    private val pending = ArrayDeque<Observation>()
    private var owner: Owner? = null
    private var latest = 0L
    private var latestTime: TimeWindow? = null
    private var lastTrustedTime: TimeWindow? = null
    private var published: View? = null
    private var waitUntilLower: Long? = null
    private var loadFailed = false
    private var dirty = false
    private var clearRequired = false
    private var draining = false

    /** These admission methods only touch bounded memory and enqueue the sole worker. */
    fun count(scope: Scope, now: Long, time: TimeWindow? = null, retry: Boolean = false): Int? = synchronized(lock) {
        if (!admit(scope, now, time)) return@synchronized null
        if (retry && loadFailed && !draining) {
            dirty = true
            schedule()
        }
        val view = published?.takeIf { now >= it.record.observedAt } ?: return@synchronized null
        val local = remaining(view.elapsed, now)
        val carried = if (view.previousLower.isEmpty()) 0 else {
            val upper = latestTime?.upperMs ?: return@synchronized null
            remaining(view.previousLower, maxOf(upper, checkNotNull(view.record.floorUpper)))
        }
        val count = local + carried
        if (count < view.record.failures.size && !draining) {
            dirty = true
            schedule()
        }
        count
    }

    private fun remaining(times: List<Long>, upper: Long): Int {
        var start = 0
        var end = times.size
        while (start < end) {
            val middle = (start + end) / 2
            if (upper - times[middle] >= TTL_MS) start = middle + 1 else end = middle
        }
        return times.size - start
    }

    fun append(scope: Scope, now: Long, sampledAt: Long, time: TimeWindow? = null,
               sampledTime: TimeWindow? = null, admitted: () -> Boolean = { true }) = synchronized(lock) {
        if (!admitted() || sampledAt !in 0..now || now - sampledAt > 30_000 || !admit(scope, now, time)) return@synchronized
        if (pending.size == MAX_PENDING) pending.removeFirst()
        val witness = sampledTime?.takeIf { validWindow(it) && latestTime?.let { current -> it.upperMs <= current.upperMs } == true }
        pending.addLast(Observation(scope.boot, sampledAt, witness))
        dirty = true
        schedule()
    }

    fun clear() = synchronized(lock) {
        owner = null
        latest = 0
        published = null
        latestTime = null
        lastTrustedTime = null
        waitUntilLower = null
        loadFailed = false
        pending.clear()
        clearRequired = true
        dirty = true
        schedule()
    }

    private fun admit(scope: Scope, now: Long, time: TimeWindow?): Boolean {
        if (now < 0) return false
        if (owner?.scope != scope) {
            owner = Owner(scope)
            latest = now
            published = null
            lastTrustedTime = null
            waitUntilLower = null
            loadFailed = false
            pending.clear()
            dirty = true
        } else if (now < latest) {
            return false
        } else {
            latest = now
        }
        val previousTime = lastTrustedTime
        latestTime = time?.takeIf { validWindow(it) && (previousTime == null || it.upperMs >= previousTime.lowerMs) }
            ?.let { observed ->
                if (previousTime == null) observed else TimeWindow(
                    maxOf(previousTime.lowerMs, observed.lowerMs), maxOf(previousTime.upperMs, observed.upperMs))
            }
        if (latestTime != null) lastTrustedTime = latestTime
        if (waitUntilLower?.let { minimum -> latestTime?.let { it.lowerMs >= minimum } == true } == true) {
            waitUntilLower = null
            dirty = true
        }
        if (dirty) schedule()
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
                Work(owner, latest, latestTime, published?.record, pending.toList(), clearRequired).also {
                    pending.clear()
                    clearRequired = false
                }
            }
            val result = runCatching { apply(work) }
            synchronized(lock) {
                if (result.isFailure && work.clear) clearRequired = true
                if (owner === work.owner) {
                    val outcome = result.getOrNull()
                    published = outcome?.view
                    waitUntilLower = outcome?.waitUntilLower
                    loadFailed = result.isFailure
                }
            }
        }
    }

    private fun apply(work: Work): Outcome {
        if (work.clear) storage.erase()
        val current = work.owner ?: return Outcome()
        var saved = work.previous?.takeUnless { work.clear } ?: try {
            storage.read()
        } catch (_: CorruptRecord) {
            storage.erase()
            null
        }
        if (saved != null && saved.scope.fingerprint != current.scope.fingerprint) {
            storage.erase()
            saved = null
        }
        if (saved != null && (saved.scope.boot > current.scope.boot || saved.scope == current.scope && work.now < saved.observedAt))
            return Outcome()
        val olderBoot = saved != null && saved.scope.boot < current.scope.boot
        val timedHistory = saved?.failures?.any { it.time != null && it.boot < current.scope.boot } == true
        val priorFloor = saved?.floorUpper
        if (olderBoot && timedHistory) {
            val minimum = checkNotNull(priorFloor)
            if (work.time?.let { it.lowerMs >= minimum } != true) return Outcome(waitUntilLower = minimum)
        }
        if (timedHistory && work.time?.let { it.upperMs >= checkNotNull(priorFloor) } != true)
            return Outcome(waitUntilLower = checkNotNull(priorFloor))
        val sampleUpper = work.events.maxOfOrNull { it.time?.upperMs ?: 0 } ?: 0
        val upper = maxOf(work.time?.upperMs ?: 0, priorFloor ?: 0, sampleUpper)
        val baseline = saved?.failures.orEmpty()
        val next = (baseline + work.events).filter {
            if (it.boot == current.scope.boot) work.now - it.elapsed < TTL_MS
            else it.time?.let { sample -> upper - sample.lowerMs in 0 until TTL_MS } == true
        }.sortedWith(chronological).takeLast(MAX_RECORDS)
        val durableChange = next != baseline || olderBoot && timedHistory
        val floor = if (durableChange && (timedHistory || next.any { it.time != null })) upper else priorFloor
        val result = Record(current.scope, work.now, next, floor)
        if (durableChange) {
            if (next.isEmpty()) storage.erase()
            else if (synchronized(lock) { owner === current && !clearRequired }) storage.write(result)
        }
        return Outcome(View(result))
    }
}

internal class CipherHistoryStorage(context: Context, namespace: String) : RouteFailureHistory.Storage {
    companion object {
        private const val ALIAS = "syn443-route-failure-history-v1"
        private const val V1_HEADER = 64 + 4 + 8 + 4
        private const val V2_HEADER = V1_HEADER + 8
        private const val V2_ENTRY = 4 + 8 + 8 + 8
        private const val MAX_CIPHERTEXT = V2_HEADER + V2_ENTRY * RouteFailureHistory.MAX_RECORDS + 29
        private val keyLock = Any()
    }

    private val directory by lazy { File(context.noBackupFilesDir, "route-failure-history/$namespace") }
    private val target by lazy { AtomicFile(File(directory, "failures.bin")) }
    private val v1Data = "SYN443-ROUTE-FAILURE-HISTORY-1\n$namespace".toByteArray(Charsets.US_ASCII)
    private val v2Data = "SYN443-ROUTE-FAILURE-HISTORY-2\n$namespace".toByteArray(Charsets.US_ASCII)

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
            if (size == 0) throw RouteFailureHistory.CorruptRecord()
            val version = bytes[0].toInt() and 0xff
            val associatedData = when (version) {
                0 -> throw RouteFailureHistory.CorruptRecord()
                1 -> v1Data
                2 -> v2Data
                else -> throw UnsupportedOperationException("Unsupported route failure history version")
            }
            val header = if (version == 1) V1_HEADER else V2_HEADER
            val entry = if (version == 1) 8 else V2_ENTRY
            if (size !in header + 29..header + entry * RouteFailureHistory.MAX_RECORDS + 29)
                throw RouteFailureHistory.CorruptRecord()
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
                val floor = if (version == 2) buffer.long.takeUnless { it == 0L } else null
                val count = buffer.int
                require(count in 0..RouteFailureHistory.MAX_RECORDS && buffer.remaining() == count * entry)
                val failures = List(count) {
                    if (version == 1) RouteFailureHistory.Observation(scope.boot, buffer.long)
                    else {
                        val boot = buffer.int
                        val elapsed = buffer.long
                        val lower = buffer.long
                        val upper = buffer.long
                        val time = if (lower == 0L && upper == 0L) null else TimeWindow(lower, upper)
                        RouteFailureHistory.Observation(boot, elapsed, time)
                    }
                }
                return RouteFailureHistory.Record(scope, observedAt, failures, floor)
            } catch (_: IllegalArgumentException) {
                throw RouteFailureHistory.CorruptRecord()
            } finally { plain.fill(0) }
        } finally { bytes.fill(0) }
    }

    override fun write(record: RouteFailureHistory.Record) {
        val buffer = ByteBuffer.allocate(V2_HEADER + record.failures.size * V2_ENTRY)
        buffer.put(record.scope.fingerprint.toByteArray(Charsets.US_ASCII))
            .putInt(record.scope.boot).putLong(record.observedAt).putLong(record.floorUpper ?: 0L).putInt(record.failures.size)
        record.failures.forEach { sample ->
            buffer.putInt(sample.boot).putLong(sample.elapsed)
                .putLong(sample.time?.lowerMs ?: 0L).putLong(sample.time?.upperMs ?: 0L)
        }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val encrypted = try {
            cipher.init(Cipher.ENCRYPT_MODE, key(true))
            cipher.updateAAD(v2Data)
            check(cipher.iv.size == 12)
            cipher.doFinal(buffer.array())
        } finally { buffer.array().fill(0) }
        try {
            check(directory.isDirectory || directory.mkdirs())
            val output = target.startWrite()
            try {
                output.write(2)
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
