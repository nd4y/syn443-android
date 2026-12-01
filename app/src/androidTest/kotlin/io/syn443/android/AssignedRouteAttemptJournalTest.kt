package io.syn443.android

import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.vpn.AssignedRouteAttemptJournal
import io.syn443.identity.Identity
import io.syn443.identity.TimeWindow
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import javax.crypto.KeyGenerator

class AssignedRouteAttemptJournalTest {
    @Test fun shortenedPermitAndReopenedJournalCannotReviveTheOriginalCommand(): Unit = AssignedRouteRequestFixture().use { f ->
        val original = f.verifiedOffer(f.utc + 10_000)
        assertTrue(f.journal.claim(f.session, original.permit, f.capture.window()) { true })
        val entry = f.storage.record.entries.single()
        assertEquals(f.utc + 900_000, entry.retainUntilMs)
        f.now = 12_000
        val replacement = f.verifiedOffer()
        assertNotEquals(original.permit.permitHash, replacement.permit.permitHash)
        assertFalse(AssignedRouteAttemptJournal(f.storage).claim(f.session, replacement.permit, f.capture.window()) { true })
        assertEquals(1, f.storage.writes)
    }

    @Test fun encryptedAtomicReadbackRejectsTamperingLostKeyAndInterruptedNamespace(): Unit = AssignedRouteRequestFixture().use { f ->
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val directory = File(context.noBackupFilesDir, "synthetic-assigned-journal-${Identity.random()}")
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val storage = AssignedRouteAttemptJournal.CipherStorage(directory) { key }
        try {
            assertTrue(AssignedRouteAttemptJournal(storage).claim(f.session, f.verifiedOffer().permit, f.capture.window()) { true })
            val record = storage.read()
            val encrypted = File(directory, "attempts.bin").readBytes()
            try { assertFalse(encrypted.toString(Charsets.ISO_8859_1).contains(f.commandID)) }
            finally { encrypted.fill(0) }
            assertEquals(record, AssignedRouteAttemptJournal.CipherStorage(directory) { key }.read())
            assertFalse(AssignedRouteAttemptJournal(storage).claim(f.session, f.verifiedOffer().permit, f.capture.window()) { true })
            val lostKey = AssignedRouteAttemptJournal.CipherStorage(directory) { error("synthetic-key-unavailable") }
            assertThrows(Exception::class.java) { lostKey.read() }
            val corrupt = File(directory, "attempts.bin").readBytes()
            try { corrupt[corrupt.lastIndex] = (corrupt.last().toInt() xor 1).toByte(); File(directory, "attempts.bin").writeBytes(corrupt) }
            finally { corrupt.fill(0) }
            assertFalse(AssignedRouteAttemptJournal(storage).claim(f.session, f.verifiedOffer().permit, f.capture.window()) { true })
            check(File(directory, "attempts.bin").delete())
            File(directory, "attempts.bin.new").writeBytes(byteArrayOf(1))
            assertThrows(Exception::class.java) { storage.read() }
        } finally { check(directory.deleteRecursively()) }
    }

    @Test fun uncertainWriteOrRevokedReadbackKeepsTheAttemptConsumed(): Unit = AssignedRouteRequestFixture().use { f ->
        val permit = f.verifiedOffer().permit
        f.storage.afterWrite = { error("synthetic-write-ack-lost") }
        assertFalse(f.journal.claim(f.session, permit, f.capture.window()) { true })
        assertEquals(1, f.storage.record.entries.size)
        f.storage.afterWrite = {}
        assertFalse(AssignedRouteAttemptJournal(f.storage).claim(f.session, permit, f.capture.window()) { true })
        val revoked = AssignedRouteRequestFixture.Storage()
        var current = true
        revoked.afterWrite = { current = false }
        assertFalse(AssignedRouteAttemptJournal(revoked).claim(f.session, permit, f.capture.window()) { current })
        assertEquals(1, revoked.record.entries.size)
        assertFalse(AssignedRouteAttemptJournal(revoked).claim(f.session, permit, f.capture.window()) { true })
    }

    @Test fun capacityNeverEvictsAnAttemptAndTrustedLowerTimeCannotRollBack(): Unit = AssignedRouteRequestFixture().use { f ->
        val permit = f.verifiedOffer().permit
        fun seed(expired: Boolean) = (0 until AssignedRouteAttemptJournal.MAX_ROWS).map { index ->
            val digest = Identity.hash("synthetic-$index".toByteArray())
            AssignedRouteAttemptJournal.Entry(digest, digest, digest, digest, if (expired && index == 0) f.utc else f.utc + 900_000)
        }
        f.storage.record = AssignedRouteAttemptJournal.Record(f.utc, seed(false))
        assertFalse(f.journal.claim(f.session, permit, f.capture.window()) { true }); assertEquals(0, f.storage.writes)
        f.storage.record = AssignedRouteAttemptJournal.Record(f.utc + 1, seed(true))
        assertFalse(f.journal.claim(f.session, permit, f.capture.window()) { true }); assertEquals(0, f.storage.writes)
        f.storage.record = AssignedRouteAttemptJournal.Record(f.utc, seed(true))
        assertTrue(f.journal.claim(f.session, permit, TimeWindow(f.utc, f.utc + 1000)) { true })
        assertEquals(AssignedRouteAttemptJournal.MAX_ROWS, f.storage.record.entries.size)
        assertEquals(permit.commandId, f.storage.record.entries.last().command)
    }

    @Test fun concurrentOwnersCommitExactlyOnceAndMainThreadCannotClaim(): Unit = AssignedRouteRequestFixture().use { f ->
        val permit = f.verifiedOffer().permit
        val window = f.capture.window()
        InstrumentationRegistry.getInstrumentation().runOnMainSync {
            assertFalse(f.journal.claim(f.session, permit, window) { true })
        }
        assertEquals(0, f.storage.writes)
        val ready = CountDownLatch(2); val release = CountDownLatch(1)
        val tasks = (0..1).map { index -> FutureTask {
            ready.countDown(); check(release.await(5, TimeUnit.SECONDS))
            AssignedRouteAttemptJournal(f.storage).claim(f.session, permit, window) { true }
        }.also { Thread(it, "synthetic-journal-owner-$index").start() } }
        try { assertTrue(ready.await(5, TimeUnit.SECONDS)) }
        finally { release.countDown() }
        assertEquals(1, tasks.count { it.get(5, TimeUnit.SECONDS) })
        assertEquals(1, f.storage.writes); assertEquals(1, f.storage.record.entries.size)
    }
}
