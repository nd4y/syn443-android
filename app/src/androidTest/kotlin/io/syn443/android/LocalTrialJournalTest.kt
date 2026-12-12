package io.syn443.android

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.test.core.app.ApplicationProvider
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.vpn.LocalTrialJournal
import io.syn443.android.vpn.LocalTrialJournal.Binding
import io.syn443.android.vpn.LocalTrialJournalException
import io.syn443.android.vpn.LocalTrialJournalFailure
import io.syn443.identity.Identity
import io.syn443.recovery.LocalTrialLifecycle
import io.syn443.recovery.LocalTrialLifecycle.Record
import io.syn443.recovery.LocalTrialLifecycle.VerifiedWindow
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.Closeable
import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.security.KeyStore
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec

/** Emulator-only. All paths and both AES aliases belong to one random test namespace. */
class LocalTrialJournalTest {
    private class Fixture : Closeable {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val namespace = "local-trial-test-" + UUID.randomUUID().toString().replace("-", "")
        val aliases = listOf("syn443-$namespace-a", "syn443-$namespace-b")
        val directory = File(context.noBackupFilesDir, namespace)
        val file = File(directory, "claim.bin")
        val marker = File(context.noBackupFilesDir, "$namespace.lock")
        val binding = bindingFor()

        init {
            assumeTrue(BuildConfig.DEBUG && Build.HARDWARE in setOf("ranchu", "goldfish"))
            check(!directory.exists() && !marker.exists() && aliases.none { store().containsAlias(it) })
        }

        fun journal() = LocalTrialJournal.isolatedForTest(context, namespace)

        fun active() = aliases.single { store().containsAlias(it) }

        fun reserve() {
            assertTrue(journal().claimCandidate(binding, 3, 300))
        }

        fun rejected() {
            expect(LocalTrialJournalFailure.CORRUPT) { journal().read() }
            expect(LocalTrialJournalFailure.CORRUPT) { journal().claimCandidate(binding, 3, 300) }
            expect(LocalTrialJournalFailure.CORRUPT) { journal().claimRestore(binding, 3, 400) }
        }

        private fun aad() = "SYN443-LOCAL-TRIAL-JOURNAL-1\n$namespace".toByteArray(Charsets.US_ASCII)

        fun decrypt(frame: ByteArray): ByteArray = Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.DECRYPT_MODE, store().getKey(active(), null), GCMParameterSpec(128, frame, 1, 12))
            updateAAD(aad())
            doFinal(frame, 13, frame.size - 13)
        }

        fun encrypt(plain: ByteArray): ByteArray = Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.ENCRYPT_MODE, store().getKey(active(), null))
            updateAAD(aad())
            byteArrayOf(1) + iv + doFinal(plain)
        }

        override fun close() {
            check(namespace.matches(Regex("local-trial-test-[0-9a-f]{32}")))
            for (alias in aliases) {
                check(alias == "syn443-$namespace-a" || alias == "syn443-$namespace-b")
                store().deleteEntry(alias)
            }
            directory.listFiles()?.forEach {
                check(it.name in setOf("claim.bin", "claim.bin.bak", "claim.bin.new", "foreign"))
                check(it.isFile && it.delete())
            }
            check(!directory.exists() || directory.delete())
            check(!marker.exists() || marker.delete())
        }
    }

    companion object {
        private fun store() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

        private fun bindingFor(boot: Int = 3, observed: Long = 100, created: Long = 1_000): Binding =
            Binding(Identity.random(), Identity.random(), Identity.random(), "ab".repeat(32), 7, Identity.random(),
                VerifiedWindow(boot, 4, observed, observed + 30_000, observed + 40_000, 2),
                created, created + 30_000, created + 40_000)

        private fun expect(reason: LocalTrialJournalFailure, action: () -> Unit) {
            val failure = assertThrows(LocalTrialJournalException::class.java) { action() }
            assertEquals(reason, failure.reason)
            assertEquals(reason.name, failure.message)
            assertNull(failure.cause)
        }
    }

    @Test fun durableClaimsSurviveRestartWithoutReplayingEitherEffect() {
        Fixture().use { f ->
            assertNull(f.journal().read())
            assertFalse(f.journal().claimRestore(f.binding, 3, 300))
            assertFalse(f.journal().close(f.binding))
            f.reserve()
            val first = checkNotNull(f.journal().read())
            assertEquals(f.binding, first.binding)
            assertNotSame(f.binding.verifiedWindow, first.binding.verifiedWindow)
            assertEquals(Record.CANDIDATE_CLAIMED, first.record)
            assertEquals(300L, first.lastElapsedMs)
            val ciphertext = f.file.readBytes()
            assertEquals(350, ciphertext.size)
            for (digest in listOf(f.binding.trialHash, f.binding.permitHash, f.binding.baselineEnvelopeHash,
                f.binding.baselineContentHash, f.binding.intentHash)) {
                assertFalse(ciphertext.toString(Charsets.ISO_8859_1).contains(digest))
                assertFalse(first.toString().contains(digest))
                assertFalse(first.binding.toString().contains(digest))
            }
            assertFalse(f.journal().claimCandidate(first.binding, 3, 400))
            val base = LocalTrialLifecycle.BaselineBinding()
            val now = LocalTrialLifecycle.Current<Any>(3, 4, 31_000, true, base, null, null)
            val recovery = LocalTrialLifecycle.interrupted(first.binding.verifiedWindow, base, first.record, now)
            assertNull(recovery.confirm(now, true, true))
            assertTrue(recovery.released(null, now, true, true, true))
            val ticket = checkNotNull(recovery.requestRestore(now))
            assertTrue(recovery.recorded(ticket, now, f.journal().claimRestore(first.binding, 3, now.elapsedMs)))
            val second = checkNotNull(f.journal().read())
            assertEquals(Record.RESTORE_CLAIMED, second.record)
            assertEquals(31_000L, second.lastElapsedMs)
            assertFalse(f.journal().close(first.binding, Record.CANDIDATE_CLAIMED))
            assertEquals(second, f.journal().read())
            assertFalse(f.journal().claimRestore(second.binding, 3, 31_001))
            assertNull(LocalTrialLifecycle.interrupted(second.binding.verifiedWindow, base, second.record, now)
                .requestRestore(now))
            assertTrue(f.journal().close(second.binding))
            assertEquals(Record.CLOSED, f.journal().read()?.record)
            assertFalse(f.journal().claimRestore(f.binding, 3, 31_002))
        }
    }

    @Test fun stopConsumesTheWindowAndFencesOldRequests() {
        Fixture().use { f ->
            f.reserve()
            val next = bindingFor(observed = 40_100, created = 41_000)
            assertFalse(f.journal().claimCandidate(bindingFor(), 3, 301))
            assertFalse(f.journal().claimCandidate(next, 3, 40_100))
            assertFalse(f.journal().close(f.binding.copy(intentHash = Identity.random())))
            assertTrue(f.journal().close(f.binding))
            assertFalse(f.journal().close(f.binding))
            assertFalse(f.journal().claimRestore(f.binding, 3, 301))
            assertFalse(f.journal().claimCandidate(f.binding, 3, 301))
            assertFalse(f.journal().claimCandidate(bindingFor(observed = 40_099, created = 41_000), 3, 40_100))
            assertFalse(f.journal().claimCandidate(bindingFor(observed = 40_100, created = 40_999), 3, 40_100))
            assertFalse(f.journal().claimCandidate(next.copy(trialHash = f.binding.trialHash), 3, 40_100))
            assertFalse(f.journal().claimCandidate(next.copy(permitHash = f.binding.permitHash), 3, 40_100))
            assertTrue(f.journal().claimCandidate(next, 3, 40_100))
            assertFalse(f.journal().close(f.binding))
            assertTrue(f.journal().close(next))
            assertFalse(f.journal().claimCandidate(f.binding, 3, 301))
            assertEquals(next, f.journal().read()?.binding)
        }
    }

    @Test fun freshBootNeverReopensAPreviousClaim() {
        Fixture().use { f ->
            f.reserve()
            assertFalse(f.journal().claimRestore(f.binding, 4, 300))
            val independent = bindingFor(boot = 4, observed = 20, created = 41_000)
            assertFalse(f.journal().claimCandidate(independent, 4, 20))
            assertTrue(f.journal().close(f.binding))
            assertFalse(f.journal().claimCandidate(bindingFor(boot = 2, created = 41_000), 2, 100))
            assertFalse(f.journal().claimCandidate(bindingFor(boot = 4, created = 40_999), 4, 100))
            assertTrue(f.journal().claimCandidate(independent, 4, 20))
            assertFalse(f.journal().claimRestore(f.binding, 3, 400))
            assertEquals(independent, f.journal().read()?.binding)
        }
    }

    @Test fun elapsedCutoffsAndExactBindingsAreEnforced() {
        Fixture().use { f ->
            val b = f.binding
            assertFalse(f.journal().claimCandidate(b, 3, 99))
            assertFalse(f.journal().claimCandidate(b, 2, 100))
            assertFalse(f.journal().claimCandidate(b, 3, 30_100))
            assertNull(f.journal().read())
            f.reserve()
            val before = f.file.readBytes()
            for (wrong in listOf(b.copy(trialHash = Identity.random()), b.copy(permitHash = Identity.random()),
                b.copy(baselineContentHash = "00".repeat(32)), b.copy(intentHash = Identity.random()),
                b.copy(baselinePolicyRevision = 2), b.copy(baselineEnvelopeHash = Identity.random()),
                b.copy(verifiedWindow = VerifiedWindow(3, 5, 100, 30_100, 40_100, 2)),
                b.copy(verifiedWindow = VerifiedWindow(3, 4, 100, 30_100, 40_100, 1)),
                b.copy(verifiedWindow = VerifiedWindow(3, 4, 100, 30_099, 40_100, 2)),
                b.copy(verifiedWindow = VerifiedWindow(3, 4, 100, 30_100, 40_099, 2)),
                b.copy(createdAtMs = 2_000, trialUntilMs = 32_000, restoreUntilMs = 42_000))) {
                assertFalse(f.journal().claimRestore(wrong, 3, 400))
                assertFalse(f.journal().close(wrong))
            }
            assertFalse(f.journal().claimRestore(b, 3, 299))
            assertFalse(f.journal().claimRestore(b, 3, 40_100))
            assertArrayEquals(before, f.file.readBytes())
            assertTrue(f.journal().claimRestore(b, 3, 40_099))
            expect(LocalTrialJournalFailure.INVALID) { b.copy(intentHash = "A".repeat(42) + "B") }
            expect(LocalTrialJournalFailure.INVALID) { b.copy(baselineContentHash = "AB".repeat(32)) }
            expect(LocalTrialJournalFailure.INVALID) { b.copy(baselinePolicyRevision = 0) }
            expect(LocalTrialJournalFailure.INVALID) { b.copy(trialUntilMs = 30_999) }
            expect(LocalTrialJournalFailure.INVALID) { b.copy(restoreUntilMs = Long.MAX_VALUE) }
            expect(LocalTrialJournalFailure.INVALID) {
                b.copy(verifiedWindow = VerifiedWindow(3, 4, 100, 30_101, 40_100, 2))
            }
        }
    }

    @Test fun corruptPartialAndMissingFilesNeverBecomePristine() {
        Fixture().use { f ->
            f.reserve()
            val frame = f.file.readBytes()
            for (name in listOf("claim.bin.bak", "claim.bin.new", "foreign")) {
                val sidecar = File(f.directory, name)
                sidecar.writeBytes(frame)
                f.rejected()
                assertArrayEquals(frame, sidecar.readBytes())
                check(sidecar.delete())
            }
            for (broken in listOf(byteArrayOf(), frame.copyOf(349), frame + byteArrayOf(1), ByteArray(64_000),
                frame.clone().also { it[0] = 2 }, frame.clone().also { it[180] = (it[180].toInt() xor 1).toByte() })) {
                f.file.writeBytes(broken)
                f.rejected()
                assertArrayEquals(broken, f.file.readBytes())
            }
            check(f.file.delete())
            f.rejected()
            check(f.directory.delete())
            f.rejected()
            store().deleteEntry(f.active())
            f.rejected() // Marker alone still prevents a reset.
        }
        Fixture().use { f ->
            f.reserve()
            check(f.marker.delete())
            f.rejected()
            check(f.file.delete() && f.directory.delete())
            f.rejected() // The Keystore slot remains an independent marker.
        }
    }

    @Test fun staleFramesAndAmbiguousKeyRotationFailClosed() {
        Fixture().use { f ->
            f.reserve()
            val first = f.file.readBytes()
            val oldAlias = f.active()
            assertTrue(f.journal().claimRestore(f.binding, 3, 301))
            assertNotEquals(oldAlias, f.active())
            assertFalse(store().containsAlias(oldAlias))
            val second = f.file.readBytes()
            f.file.writeBytes(first)
            f.rejected()
            f.file.writeBytes(second)
            assertTrue(f.journal().close(f.binding))
            assertEquals(oldAlias, f.active())
            f.file.writeBytes(first)
            f.rejected() // Even reuse of the alias cannot resurrect the old key.
        }
        Fixture().use { f ->
            f.reserve()
            val previous = f.active()
            val pending = f.aliases.single { it != previous }
            KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
                init(KeyGenParameterSpec.Builder(pending, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build())
            }.generateKey()
            f.rejected()
            assertTrue(f.aliases.all { store().containsAlias(it) })
            f.aliases.forEach { store().deleteEntry(it) }
            f.rejected()
        }
    }

    @Test fun authenticatedMalformedRecordsCannotAuthorizeWork() {
        Fixture().use { f ->
            f.reserve()
            val frame = f.file.readBytes()
            val plain = f.decrypt(frame)
            try {
                // Magic, state, clock, hash, boot, signed window, then completeness.
                for (bad in listOf(plain.clone().also { it[0] = 0 }, plain.clone().also { it[4] = 9 },
                    plain.clone().also { ByteBuffer.wrap(it).putLong(5, 30_100L) },
                    plain.clone().also { it[13] = 0 }, plain.clone().also { ByteBuffer.wrap(it).putInt(257, -1) },
                    plain.clone().also { ByteBuffer.wrap(it).putLong(it.size - 8, 0L) },
                    plain.copyOf(plain.size - 1), plain + byteArrayOf(0))) {
                    f.file.writeBytes(f.encrypt(bad))
                    bad.fill(0)
                    f.rejected()
                }
            } finally {
                plain.fill(0)
            }
            f.file.writeBytes(frame)
            assertEquals(Record.CANDIDATE_CLAIMED, f.journal().read()?.record)
        }
    }

    @Test fun concurrentConsumersCanWinEachClaimOnlyOnce() {
        Fixture().use { f ->
            val pool = Executors.newFixedThreadPool(3)
            try {
                fun compete(action: (LocalTrialJournal) -> Boolean) {
                    val gate = CountDownLatch(1)
                    val jobs = List(3) {
                        pool.submit<Boolean> {
                            check(gate.await(10, TimeUnit.SECONDS))
                            action(f.journal())
                        }
                    }
                    gate.countDown()
                    assertEquals(1, jobs.count { it.get(30, TimeUnit.SECONDS) })
                }
                compete { it.claimCandidate(f.binding, 3, 300) }
                compete { it.claimRestore(f.binding, 3, 301) }
                compete { it.close(f.binding) }
                assertEquals(Record.CLOSED, f.journal().read()?.record)
            } finally {
                pool.shutdownNow()
                check(pool.awaitTermination(10, TimeUnit.SECONDS))
            }
        }
    }

    @Test fun namespaceAndWorkerGuardsProtectLiveKeys() {
        Fixture().use { f ->
            val journal = f.journal()
            for (other in listOf("local-trial-v1", "../" + f.namespace, f.namespace + "/other", ""))
                assertThrows(IllegalArgumentException::class.java) { LocalTrialJournal.isolatedForTest(f.context, other) }
            InstrumentationRegistry.getInstrumentation().runOnMainSync {
                expect(LocalTrialJournalFailure.WRONG_THREAD) { journal.read() }
                expect(LocalTrialJournalFailure.WRONG_THREAD) { journal.claimCandidate(f.binding, 3, 300) }
            }
            val thread = Thread.currentThread()
            val name = thread.name
            try {
                thread.name = "Binder:local-trial-test"
                expect(LocalTrialJournalFailure.WRONG_THREAD) { journal.close(f.binding) }
            } finally {
                thread.name = name
            }
            assertFalse(f.marker.exists())
            f.reserve()
            val before = f.file.readBytes()
            RandomAccessFile(f.marker, "rw").use { guard ->
                guard.channel.lock().use {
                    expect(LocalTrialJournalFailure.UNAVAILABLE) { journal.claimRestore(f.binding, 3, 301) }
                }
            }
            assertArrayEquals(before, f.file.readBytes())
            Fixture().use { other ->
                other.reserve()
                other.file.writeBytes(before)
                other.rejected()
            }
            assertEquals(Record.CANDIDATE_CLAIMED, journal.read()?.record)
        }
    }
}
