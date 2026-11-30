package io.syn443.android

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import io.syn443.android.vpn.AssignedPolicyRuntime
import io.syn443.android.vpn.CipherHistoryStorage
import io.syn443.android.vpn.RouteFailureHistory
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.util.UUID
import java.util.concurrent.Executor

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
    }

    private class Storage : RouteFailureHistory.Storage {
        var record: RouteFailureHistory.Record? = null
        var onWrite: (() -> Unit)? = null
        override fun read() = record
        override fun write(record: RouteFailureHistory.Record) {
            onWrite?.also { onWrite = null }?.invoke()
            this.record = record
        }
        override fun erase() { record = null }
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
        assertEquals(RouteFailureHistory.Record(replacement, 601, listOf(600L)), storage.record)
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
        assertEquals(listOf(599L), storage.record!!.failures)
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
        storage.record = RouteFailureHistory.Record(first, 5000, (1L..5000L).toList())
        assertNull(history.count(first, 4999))
        queue.run()
        assertNull(history.count(first, 4999))
        assertEquals(5000, storage.record!!.failures.size)
        history.append(first, 5001, 5001)
        queue.run()
        assertEquals(5000, history.count(first, 5001))
        assertEquals(2L, storage.record!!.failures.first())
        assertEquals(5001L, storage.record!!.failures.last())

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
}
