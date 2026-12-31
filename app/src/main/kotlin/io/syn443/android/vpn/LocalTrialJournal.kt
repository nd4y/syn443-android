package io.syn443.android.vpn

import android.app.Application
import android.content.Context
import android.os.Binder
import android.os.Build
import android.os.Looper
import android.os.Process
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.system.Os
import android.system.OsConstants
import android.util.AtomicFile
import io.syn443.android.BuildConfig
import io.syn443.policy.Policy
import io.syn443.policy.TrustedTime
import io.syn443.recovery.LocalTrialLifecycle.Record
import io.syn443.recovery.LocalTrialLifecycle.VerifiedWindow
import java.io.DataInputStream
import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

internal enum class LocalTrialJournalFailure { WRONG_THREAD, INVALID, CORRUPT, UNAVAILABLE }
internal class LocalTrialJournalException(val reason: LocalTrialJournalFailure) : Exception(reason.name)

/**
 * Worker-only, single-entry journal. A claim consumes an effect BEFORE its native
 * handoff. Only the caller receiving true may continue after a fresh authority,
 * intent and deadline check. A readback, exception or lost reply never grants it.
 * The adapter supplies already verified signed times, exact hashes and a digest
 * of the current local authorization and user intent. No config or key is stored.
 *
 * On startup compare lastElapsedMs with the current elapsed clock and revalidate
 * the original boot, baseline and intent independently. Only CANDIDATE_CLAIMED
 * can enter interrupted recovery. RESTORE_CLAIMED means a handoff may already
 * have happened. Stop must fence effects and persist CLOSED before acknowledging
 * it. Keep the tombstone until a fresh non-overlapping signed window replaces it.
 *
 * Each transition uses a new Keystore key and retires the previous one only
 * after authenticated readback. An interrupted rotation blocks both effects.
 * This cannot protect against resetting all app data and Keystore together.
 */
internal class LocalTrialJournal private constructor(
    private val application: Application, private val namespace: String,
) {

    data class Binding(
        val trialHash: String, val permitHash: String, val baselineEnvelopeHash: String,
        val baselineContentHash: String, val baselinePolicyRevision: Long, val intentHash: String,
        val verifiedWindow: VerifiedWindow, val createdAtMs: Long, val trialUntilMs: Long, val restoreUntilMs: Long,
    ) {
        init {
            try {
                for (digest in listOf(trialHash, permitHash, baselineEnvelopeHash, intentHash))
                    require(digest.length == 43 && Policy.decode64(digest).size == 32)
                require(baselineContentHash.length == 64 && baselineContentHash.matches(Regex("[0-9a-f]{64}")))
                require(baselinePolicyRevision in 1..TrustedTime.MAX)
                require(createdAtMs in 1..TrustedTime.MAX && trialUntilMs in 1..TrustedTime.MAX &&
                    restoreUntilMs in 1..TrustedTime.MAX)
                val duration = trialUntilMs - createdAtMs
                val reserve = restoreUntilMs - trialUntilMs
                require(duration in 30_000L..120_000L && duration % 1000 == 0L)
                require(reserve in 10_000L..120_000L && reserve % 1000 == 0L)
                with(verifiedWindow) {
                    require(trialDeadlineMs - observedElapsedMs <= duration)
                    require(restoreDeadlineMs - observedElapsedMs <= duration + reserve)
                }
            } catch (_: Exception) {
                throw LocalTrialJournalException(LocalTrialJournalFailure.INVALID)
            }
        }

        // VerifiedWindow is deliberately a reference type in the lifecycle.
        // Disk CAS must match every scalar, including both original cutoffs.
        override fun equals(other: Any?): Boolean = other is Binding &&
            trialHash == other.trialHash && permitHash == other.permitHash &&
            baselineEnvelopeHash == other.baselineEnvelopeHash && baselineContentHash == other.baselineContentHash &&
            baselinePolicyRevision == other.baselinePolicyRevision && intentHash == other.intentHash &&
            createdAtMs == other.createdAtMs && trialUntilMs == other.trialUntilMs && restoreUntilMs == other.restoreUntilMs &&
            with(verifiedWindow) {
                val next = other.verifiedWindow
                boot == next.boot && networkEpoch == next.networkEpoch && observedElapsedMs == next.observedElapsedMs &&
                    trialDeadlineMs == next.trialDeadlineMs && restoreDeadlineMs == next.restoreDeadlineMs &&
                    baselineRequiredCount == next.baselineRequiredCount
            }

        override fun hashCode() = trialHash.hashCode()
        override fun toString() = "LocalTrialJournal.Binding([redacted])"
    }

    data class Entry(val binding: Binding, val record: Record, val lastElapsedMs: Long) {
        override fun toString() = "LocalTrialJournal.Entry($record, [redacted])"
    }

    companion object {
        private val lock = Any()
        private const val MAGIC = 0x4C544A31 // LTJ1
        private const val PLAIN = 4 + 1 + 8 + 4 * 43 + 64 + 8 + 4 + 4 * 8 + 4 + 3 * 8
        private const val FRAME = 1 + 12 + PLAIN + 16

        // Keep the original marker, AAD and Keystore slots across upgrades.
        private const val PRODUCTION = "local-trial-v1"

        /** Open a handle on the controller worker without claiming or resetting
         * anything. A null handle is a refusal. Only read() on a valid handle
         * can establish that there is no previous trial. */
        internal fun open(context: Context): LocalTrialJournal? = try {
            if (Application.getProcessName() != BuildConfig.APPLICATION_ID + ":controller") null
            else LocalTrialJournal(owner(context), PRODUCTION)
        } catch (_: Exception) {
            null
        }

        private fun worker() {
            if (Looper.myLooper() == Looper.getMainLooper() || Thread.currentThread().name.startsWith("Binder:") ||
                Binder.getCallingPid() != Process.myPid() || Binder.getCallingUid() != Process.myUid())
                throw LocalTrialJournalException(LocalTrialJournalFailure.WRONG_THREAD)
        }

        private fun owner(context: Context): Application {
            worker()
            require(!context.isDeviceProtectedStorage && context.packageName == BuildConfig.APPLICATION_ID &&
                context.applicationInfo.uid == Process.myUid())
            val app = requireNotNull(context.applicationContext as? Application)
            require(app.packageName == BuildConfig.APPLICATION_ID && app.applicationInfo.uid == Process.myUid())
            return app
        }

        private fun storage(app: Application): File {
            check(!app.isDeviceProtectedStorage && LifecycleAccess.unlocked(app))
            // A caller's ContextWrapper must never select a different root
            // while using the same two application-scoped Keystore aliases.
            val root = app.noBackupFilesDir
            check(root.isAbsolute && root.parentFile == app.dataDir &&
                Files.isDirectory(root.toPath(), NOFOLLOW_LINKS) && root.canRead() && root.canWrite())
            return root
        }

        internal fun isolatedForTest(context: Context, namespace: String): LocalTrialJournal {
            require(BuildConfig.DEBUG && Build.HARDWARE in setOf("ranchu", "goldfish") &&
                namespace.matches(Regex("local-trial-test-[0-9a-f]{32}")))
            return LocalTrialJournal(owner(context), namespace)
        }

        private fun syncDirectory(directory: File) {
            val descriptor = Os.open(directory.path, OsConstants.O_RDONLY, 0)
            try { Os.fsync(descriptor) } finally { Os.close(descriptor) }
        }
    }

    private val root = storage(application)
    private val directory = File(root, namespace)
    private val marker = File(root, "$namespace.lock")
    private val file = AtomicFile(File(directory, "claim.bin"))
    private val slots = listOf("syn443-$namespace-a", "syn443-$namespace-b")
    private fun aad() = "SYN443-LOCAL-TRIAL-JOURNAL-1\n$namespace".toByteArray(Charsets.US_ASCII)
    private fun store() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun encode(entry: Entry): ByteArray {
        val out = ByteBuffer.allocate(PLAIN)
        out.putInt(MAGIC)
        val status = when (entry.record) {
            Record.CANDIDATE_CLAIMED -> 1
            Record.RESTORE_CLAIMED -> 2
            Record.CLOSED -> 3
        }
        out.put(status.toByte()).putLong(entry.lastElapsedMs)
        with(entry.binding) {
            for (value in listOf(trialHash, permitHash, baselineEnvelopeHash, intentHash, baselineContentHash))
                out.put(value.toByteArray(Charsets.US_ASCII))
            out.putLong(baselinePolicyRevision)
            with(verifiedWindow) {
                out.putInt(boot).putLong(networkEpoch).putLong(observedElapsedMs)
                out.putLong(trialDeadlineMs).putLong(restoreDeadlineMs).putInt(baselineRequiredCount)
            }
            out.putLong(createdAtMs).putLong(trialUntilMs).putLong(restoreUntilMs)
        }
        check(!out.hasRemaining())
        return out.array()
    }

    private fun decode(bytes: ByteArray): Entry {
        require(bytes.size == PLAIN)
        val input = ByteBuffer.wrap(bytes)
        require(input.int == MAGIC)
        val record = when (input.get().toInt()) {
            1 -> Record.CANDIDATE_CLAIMED
            2 -> Record.RESTORE_CLAIMED
            3 -> Record.CLOSED
            else -> error("invalid_trial_record")
        }
        val elapsed = input.long
        fun text(length: Int) = String(bytes, input.position(), length, Charsets.US_ASCII).also {
            input.position(input.position() + length)
        }
        val trial = text(43)
        val permit = text(43)
        val envelope = text(43)
        val intent = text(43)
        val content = text(64)
        val revision = input.long
        val window = VerifiedWindow(input.int, input.long, input.long, input.long, input.long, input.int)
        val binding = Binding(trial, permit, envelope, content, revision, intent, window, input.long, input.long, input.long)
        require(!input.hasRemaining() && elapsed in window.observedElapsedMs until window.restoreDeadlineMs)
        if (record == Record.CANDIDATE_CLAIMED) require(elapsed < window.trialDeadlineMs)
        return Entry(binding, record, elapsed)
    }

    private fun readFrame(alias: String): Entry {
        require(Files.isDirectory(directory.toPath(), NOFOLLOW_LINKS))
        // Do not let AtomicFile silently discard partial writes or restore old claims.
        Files.newDirectoryStream(directory.toPath()).use { entries ->
            val iterator = entries.iterator()
            require(iterator.hasNext() && iterator.next() == file.baseFile.toPath() && !iterator.hasNext())
        }
        require(Files.isRegularFile(file.baseFile.toPath(), NOFOLLOW_LINKS))
        val frame = ByteArray(FRAME)
        try {
            DataInputStream(file.openRead()).use { input ->
                input.readFully(frame)
                require(input.read() == -1 && frame[0] == 1.toByte())
            }
            val plain = Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.DECRYPT_MODE, store().getKey(alias, null) as SecretKey, GCMParameterSpec(128, frame, 1, 12))
                updateAAD(aad())
                doFinal(frame, 13, frame.size - 13)
            }
            return try { decode(plain) } finally { plain.fill(0) }
        } finally {
            frame.fill(0)
        }
    }

    private class Snapshot(val alias: String, val entry: Entry)

    private fun loadLocked(guard: RandomAccessFile): Snapshot? {
        try {
            val keys = store()
            val active = slots.filter { keys.containsAlias(it) }
            if (guard.length() == 0L) {
                require(active.isEmpty() && Files.notExists(directory.toPath(), NOFOLLOW_LINKS))
                return null
            }
            guard.seek(0)
            require(guard.length() == 1L && guard.read() == 1)
            val alias = active.single()
            return Snapshot(alias, readFrame(alias))
        } catch (_: Exception) {
            throw LocalTrialJournalException(LocalTrialJournalFailure.CORRUPT)
        }
    }

    private fun writeLocked(guard: RandomAccessFile, current: Snapshot?, next: Entry) {
        if (current == null) {
            guard.seek(0)
            guard.write(1)
            guard.fd.sync()
            check(directory.mkdir())
            syncDirectory(root)
        }
        val alias = if (current?.alias == slots.first()) slots.last() else slots.first()
        check(!store().containsAlias(alias))
        val key = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
            init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build())
        }.generateKey()
        val plain = encode(next)
        val encrypted = try {
            Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.ENCRYPT_MODE, key)
                updateAAD(aad())
                check(iv.size == 12)
                byteArrayOf(1) + iv + doFinal(plain)
            }
        } finally {
            plain.fill(0)
        }
        try {
            check(encrypted.size == FRAME)
            val stream = file.startWrite()
            try {
                stream.write(encrypted)
                stream.fd.sync()
                file.finishWrite(stream)
            } catch (error: Exception) {
                file.failWrite(stream)
                throw error
            }
            syncDirectory(directory)
            check(readFrame(alias) == next)
            if (current != null) store().deleteEntry(current.alias)
            check(loadLocked(guard)?.entry == next)
        } finally {
            encrypted.fill(0)
        }
    }

    private fun <T> locked(action: (RandomAccessFile, Snapshot?) -> T): T {
        worker()
        return synchronized(lock) {
            try {
                check(storage(application) == root)
                require(Files.notExists(marker.toPath(), NOFOLLOW_LINKS) ||
                    Files.isRegularFile(marker.toPath(), NOFOLLOW_LINKS))
                RandomAccessFile(marker, "rw").use { guard ->
                    checkNotNull(guard.channel.tryLock()).use { action(guard, loadLocked(guard)) }
                }
            } catch (error: LocalTrialJournalException) {
                throw error
            } catch (_: Exception) {
                throw LocalTrialJournalException(LocalTrialJournalFailure.UNAVAILABLE)
            }
        }
    }

    /** Null is reserved for pristine storage. A damaged journal always throws. */
    fun read(): Entry? = locked { _, current -> current?.entry }

    fun claimCandidate(binding: Binding, boot: Int, elapsedMs: Long): Boolean = locked { guard, current ->
        val window = binding.verifiedWindow
        if (boot != window.boot || elapsedMs !in window.observedElapsedMs until window.trialDeadlineMs)
            return@locked false
        if (current != null) {
            val old = current.entry.binding
            val previous = old.verifiedWindow
            if (current.entry.record != Record.CLOSED || binding.trialHash == old.trialHash ||
                binding.permitHash == old.permitHash || binding.createdAtMs < old.restoreUntilMs ||
                boot < previous.boot || boot == previous.boot && window.observedElapsedMs < previous.restoreDeadlineMs)
                return@locked false
        }
        writeLocked(guard, current, Entry(binding, Record.CANDIDATE_CLAIMED, elapsedMs))
        true
    }

    fun claimRestore(binding: Binding, boot: Int, elapsedMs: Long): Boolean = locked { guard, current ->
        val entry = current?.entry ?: return@locked false
        if (entry.record != Record.CANDIDATE_CLAIMED || entry.binding != binding ||
            boot != binding.verifiedWindow.boot || elapsedMs !in entry.lastElapsedMs until binding.verifiedWindow.restoreDeadlineMs)
            return@locked false
        writeLocked(guard, current, Entry(binding, Record.RESTORE_CLAIMED, elapsedMs))
        true
    }

    /** Closing never starts work and remains possible after expiry or reboot. */
    fun close(binding: Binding, expected: Record? = null): Boolean = locked { guard, current ->
        val entry = current?.entry ?: return@locked false
        if (entry.record == Record.CLOSED || entry.binding != binding ||
            expected != null && entry.record != expected) return@locked false
        writeLocked(guard, current, entry.copy(record = Record.CLOSED))
        true
    }
}
