package io.syn443.android

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import io.syn443.android.vpn.AssignedPolicyRuntime
import io.syn443.android.vpn.CipherHistoryStorage
import io.syn443.android.vpn.RouteFailureHistory
import io.syn443.identity.TimeWindow
import io.syn443.identity.TrustedTime
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.nio.ByteBuffer
import java.security.KeyStore
import java.util.UUID
import java.util.concurrent.Executor
import javax.crypto.Cipher
import javax.crypto.SecretKey

class RouteFailureHistoryTest {
    private val first = RouteFailureHistory.Scope("a".repeat(64), 13)
    private val replacement = RouteFailureHistory.Scope("b".repeat(64), 13)

    private class Queue : Executor {
        private val pending = ArrayDeque<Runnable>()
        override fun execute(command: Runnable) {
            check(pending.isEmpty())
            pending.addLast(command)
        }
        fun run() = pending.removeFirst().run()
        fun scheduled() = pending.isNotEmpty()
    }

    private class Storage : RouteFailureHistory.Storage {
        var record: RouteFailureHistory.Record? = null
        var writes = 0
        var onRead: (() -> Unit)? = null
        var onWrite: (() -> Unit)? = null
        var onErase: (() -> Unit)? = null
        override fun read(): RouteFailureHistory.Record? {
            onRead?.also { onRead = null }?.invoke()
            return record
        }
        override fun write(record: RouteFailureHistory.Record) {
            onWrite?.also { onWrite = null }?.invoke()
            this.record = record
            writes++
        }
        override fun erase() {
            onErase?.also { onErase = null }?.invoke()
            record = null
        }
    }

    @Test fun oldWriteCannotPublishAfterClearOrOverwriteANewOwner() {
        val queue = Queue()
        val storage = Storage()
        val history = RouteFailureHistory(storage, queue)
        history.append(first, 600, 599)
        assertNull(history.count(first, 600))
        storage.onWrite = {
            history.clear()
            assertNull(history.count(replacement, 601))
            history.append(replacement, 601, 600)
        }
        queue.run()
        assertEquals(1, history.count(replacement, 601))
        assertEquals(RouteFailureHistory.Record(replacement, 601, listOf(RouteFailureHistory.Observation(13, 600))), storage.record)
        history.clear()
        queue.run()
        assertNull(storage.record)
    }

    @Test fun expiredRevokedOrReversedSamplesNeverEnterTheHistoryQueue() {
        val queue = Queue()
        val storage = Storage()
        val history = RouteFailureHistory(storage, queue)
        val grant = AssignedPolicyRuntime.HistoryAdmission(first, AssignedPolicyRuntime.Ticket(1, "synthetic", 2, 0),
            "c".repeat(64), 500, 601)
        assertFalse(grant.current(499))
        assertFalse(grant.current(601))
        history.append(first, 601, 600) { grant.current(601) }
        history.append(first, 600, 601) { grant.current(600) }
        assertNull(storage.record)
        history.append(first, 600, 599) { grant.current(600) }
        grant.invalidate()
        history.append(first, 600, 598) { grant.current(600) }
        history.append(first, 599, 598)
        queue.run()
        assertEquals(listOf(599L), storage.record!!.failures.map { it.elapsed })
    }

    @Test fun sameBootCiphertextRecoversAndExpiresWithoutAffectingOtherOwners() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val namespace = "test-${UUID.randomUUID()}"
        val path = File(context.noBackupFilesDir, "route-failure-history/$namespace/failures.bin")
        val storage = CipherHistoryStorage(context, namespace)
        val queue = Queue()
        try {
            val history = RouteFailureHistory(storage, queue)
            history.append(first, 100, 99)
            assertNull(history.count(first, 100))
            queue.run()
            assertEquals(1, history.count(first, 100))
            assertTrue(path.isFile)
            assertFalse(path.readBytes().toString(Charsets.ISO_8859_1).contains(first.fingerprint))

            val restored = RouteFailureHistory(storage, queue)
            assertNull(restored.count(first, 101))
            queue.run()
            assertEquals(1, restored.count(first, 101))
            assertEquals(0, restored.count(first, 99 + RouteFailureHistory.TTL_MS))
            queue.run()
            assertFalse(path.exists())

            val current = 101 + RouteFailureHistory.TTL_MS
            restored.append(first, current, current)
            queue.run()
            val afterBoot = first.copy(boot = first.boot + 1)
            val rebooted = RouteFailureHistory(storage, queue)
            assertNull(rebooted.count(afterBoot, 100))
            queue.run()
            assertEquals(0, rebooted.count(afterBoot, 100))
            assertFalse(path.exists())

            rebooted.append(afterBoot, 101, 101)
            queue.run()
            path.writeBytes(byteArrayOf(1, 2, 3))
            val repaired = RouteFailureHistory(storage, queue)
            assertNull(repaired.count(afterBoot, 102))
            queue.run()
            assertEquals(0, repaired.count(afterBoot, 102))
            assertFalse(path.exists())
            repaired.append(afterBoot, 103, 103)
            queue.run()
            assertEquals(1, repaired.count(afterBoot, 103))
        } finally {
            storage.erase()
            path.parentFile?.delete()
        }
    }

    @Test fun countIsCappedAndCorruptOrRolledBackRecordsStayUnavailable() {
        val queue = Queue()
        val storage = Storage()
        val history = RouteFailureHistory(storage, queue)
        storage.record = RouteFailureHistory.Record(first, 5000, (1L..5000L).map { RouteFailureHistory.Observation(first.boot, it) })
        assertNull(history.count(first, 4999))
        queue.run()
        assertNull(history.count(first, 4999))
        assertEquals(5000, storage.record!!.failures.size)
        history.append(first, 5001, 5001)
        queue.run()
        assertEquals(5000, history.count(first, 5001))
        assertEquals(2L, storage.record!!.failures.first().elapsed)
        assertEquals(5001L, storage.record!!.failures.last().elapsed)

        val unreadable = object : RouteFailureHistory.Storage {
            override fun read(): RouteFailureHistory.Record? = error("unreadable test record")
            override fun write(record: RouteFailureHistory.Record) = error("must not replace corrupt history")
            override fun erase() = error("must not erase corrupt history")
        }
        val rejected = RouteFailureHistory(unreadable, queue)
        rejected.append(first, 40, 39)
        queue.run()
        assertNull(rejected.count(first, 40))
    }

    @Test fun clockAnchorsTheSampleRatherThanTheConfirmationAndHonorsTheSignedWindow() {
        val anchor = TrustedTime(first.boot, 1_000, 300_000, 301_000)
        val grant = AssignedPolicyRuntime.HistoryAdmission(first, AssignedPolicyRuntime.Ticket(1, "synthetic", 2, 0),
            "c".repeat(64), 2_000, 10_000, anchor, 300_000, 305_000)
        assertNull(grant.windowAt(999))
        assertEquals(TimeWindow(300_499, 301_501), grant.windowAt(1_500))
        assertEquals(TimeWindow(300_999, 302_001), grant.windowAt(2_000))
        assertEquals(TimeWindow(301_999, 303_001), grant.windowAt(3_000))
        assertNull(grant.windowAt(5_000))
        assertFalse(grant.current(10_000))
    }

    @Test fun crossBootRequiresNonOverlappingTrustAndNeverRestampsTheObservation() {
        val queue = Queue()
        val storage = Storage()
        val firstHistory = RouteFailureHistory(storage, queue)
        val observed = TimeWindow(1_000_000, 1_001_000)
        firstHistory.append(first, 300, 290, TimeWindow(1_001_100, 1_002_100), observed)
        queue.run()
        val source = checkNotNull(storage.record)
        assertEquals(observed, source.failures.single().time)

        val second = first.copy(boot = first.boot + 1)
        val restored = RouteFailureHistory(storage, queue)
        assertNull(restored.count(second, 40))
        queue.run()
        assertNull(restored.count(second, 41, TimeWindow(1_001_500, 1_002_500)))
        assertFalse(queue.scheduled())
        assertEquals(source, storage.record)
        assertNull(restored.count(second, 42, TimeWindow(1_003_000, 1_004_000)))
        queue.run()
        assertEquals(1, restored.count(second, 42, TimeWindow(1_003_000, 1_004_000)))
        val bridge = checkNotNull(storage.record)
        assertEquals(second, bridge.scope)
        assertEquals(source.failures, bridge.failures)
        assertEquals(1_004_000L, bridge.floorUpper)
        assertNull(restored.count(second, 43, TimeWindow(900_000, 901_000)))
        repeat(3) { assertEquals(1, restored.count(second, 44L + it, TimeWindow(1_004_000L + it, 1_005_000L + it))) }
        assertFalse(queue.scheduled())
        assertEquals(2, storage.writes)

        val third = second.copy(boot = second.boot + 1)
        val again = RouteFailureHistory(storage, queue)
        val cutoff = observed.lowerMs + RouteFailureHistory.TTL_MS
        assertNull(again.count(third, 20, TimeWindow(cutoff - 1001, cutoff - 1)))
        queue.run()
        assertEquals(1, again.count(third, 20, TimeWindow(cutoff - 1001, cutoff - 1)))
        assertEquals(source.failures, storage.record!!.failures)
        assertEquals(0, again.count(third, 21, TimeWindow(cutoff - 1000, cutoff)))
        storage.onErase = {
            assertEquals(0, again.count(third, 22, TimeWindow(cutoff - 1001, cutoff - 1)))
            assertFalse(queue.scheduled())
        }
        queue.run()
        assertNull(storage.record)
    }

    @Test fun transientReadFailureRetriesOnlyAfterReopeningOrReceivingAnOwnedSample() {
        val queue = Queue()
        val storage = Storage().also {
            it.record = RouteFailureHistory.Record(first, 100, listOf(RouteFailureHistory.Observation(first.boot, 99)))
            it.onRead = { error("temporary storage failure") }
        }
        val reopened = RouteFailureHistory(storage, queue)
        assertNull(reopened.count(first, 101, retry = true))
        queue.run()
        assertNull(reopened.count(first, 102))
        assertFalse(queue.scheduled())
        assertNotNull(storage.record)
        assertNull(reopened.count(first, 103, retry = true))
        queue.run()
        assertEquals(1, reopened.count(first, 104))

        storage.onRead = { error("temporary storage failure") }
        val sampled = RouteFailureHistory(storage, queue)
        assertNull(sampled.count(first, 105))
        queue.run()
        assertNull(sampled.count(first, 106))
        assertFalse(queue.scheduled())
        sampled.append(first, 107, 106)
        queue.run()
        assertEquals(2, sampled.count(first, 107))
    }

    @Test fun existingV1CiphertextIsVisibleOnlyInItsOwnBootWithoutEpochInference() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val namespace = "test-${UUID.randomUUID()}"
        val path = File(context.noBackupFilesDir, "route-failure-history/$namespace/failures.bin")
        val storage = CipherHistoryStorage(context, namespace)
        val queue = Queue()
        try {
            storage.write(RouteFailureHistory.Record(first, 100, emptyList()))
            val key = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
                .getKey("syn443-route-failure-history-v1", null) as SecretKey
            val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.ENCRYPT_MODE, key)
                updateAAD("SYN443-ROUTE-FAILURE-HISTORY-1\n$namespace".toByteArray(Charsets.US_ASCII))
            }
            val payload = ByteBuffer.allocate(88).put(first.fingerprint.toByteArray(Charsets.US_ASCII))
                .putInt(first.boot).putLong(100).putInt(1).putLong(99).array()
            val v1 = byteArrayOf(1) + cipher.iv + cipher.doFinal(payload)
            path.writeBytes(v1)
            val sameBoot = RouteFailureHistory(storage, queue)
            assertNull(sameBoot.count(first, 101, TimeWindow(1_000_000, 1_001_000)))
            queue.run()
            assertEquals(1, sameBoot.count(first, 101, TimeWindow(1_000_000, 1_001_000)))
            assertNull(storage.read()!!.failures.single().time)
            assertEquals(1.toByte(), path.readBytes()[0])
            val future = v1.copyOf().apply { this[0] = 3 }
            path.writeBytes(future)
            val unavailable = RouteFailureHistory(storage, queue)
            assertNull(unavailable.count(first, 102, retry = true))
            queue.run()
            assertNull(unavailable.count(first, 103))
            assertArrayEquals(future, path.readBytes())
            path.writeBytes(v1)
            val newer = first.copy(boot = first.boot + 1)
            val afterBoot = RouteFailureHistory(storage, queue)
            assertNull(afterBoot.count(newer, 101, TimeWindow(1_002_000, 1_003_000)))
            queue.run()
            assertEquals(0, afterBoot.count(newer, 101, TimeWindow(1_002_000, 1_003_000)))
            assertFalse(path.exists())
        } finally {
            storage.erase()
            path.parentFile?.delete()
        }
    }
}
