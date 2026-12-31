package io.syn443.android

import android.os.Binder
import android.os.Bundle
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.vpn.AdminTrialPending
import io.syn443.android.vpn.AdminTrialRequest
import io.syn443.identity.Identity
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

@RunWith(AndroidJUnit4::class)
class AdminTrialPendingTest {
    private val start by lazy { SystemClock.elapsedRealtime() }
    private val until get() = start + 60_000L

    private class Owner : IBinder by Binder() {
        var alive = true
        override fun isBinderAlive() = alive
        override fun equals(other: Any?) = other is Owner
        override fun hashCode() = 1
    }

    private class Offer : AutoCloseable {
        val closes = AtomicInteger()
        override fun close() { closes.incrementAndGet() }
        override fun toString() = "synthetic-private-offer"
    }

    private fun pipe(work: (ParcelFileDescriptor, ParcelFileDescriptor) -> Unit) {
        val (reader, writer) = ParcelFileDescriptor.createPipe()
        reader.use { writer.use { work(reader, writer) } }
    }

    private fun request(
        generation: Long = 3L, document: String = "document", revision: Long = 2L,
        review: String = "review", deadline: Long = start + 90_000L,
    ): AdminTrialRequest {
        lateinit var result: AdminTrialRequest
        pipe { reader, _ ->
            val input = Bundle().apply {
                putLong("generation", generation)
                putString("documentBinding", Identity.hash(document.toByteArray()))
                putLong("localRevision", revision)
                putString("reviewBinding", Identity.hash(review.toByteArray()))
                putLong("reviewDeadline", deadline)
                putBinder("owner", Binder())
                putParcelable("foreground", reader)
            }
            assertTrue(AdminTrialRequest.submit("a0b1c2d3".repeat(4), input) { _, parsed, _, copy ->
                copy.close()
                result = parsed
                true
            })
        }
        return result
    }

    private fun assertNoReaders(writer: ParcelFileDescriptor) {
        val poll = StructPollfd().apply { fd = writer.fileDescriptor; events = OsConstants.POLLOUT.toShort() }
        assertEquals(1, Os.poll(arrayOf(poll), 0))
        assertTrue(poll.revents.toInt() and OsConstants.POLLERR != 0)
    }

    @Test fun pendingTrialTransfersOnlyOnceAndReleasesItsReader() {
        val slot = AdminTrialPending<Offer> { start }
        val owner = Owner()
        val offer = Offer()
        pipe { reader, writer ->
            assertTrue(slot.put(request(), owner, reader, until, offer))
            assertEquals("AdminTrialPending([redacted])", slot.toString())
            assertTrue(reader.fileDescriptor.valid())
            reader.close()
            val received = checkNotNull(slot.take(request(), owner))
            assertSame(offer, received)
            assertNoReaders(writer)
            assertNull(slot.take(request(), owner))
            slot.clear()
            assertEquals(0, offer.closes.get())
            received.close()
            assertEquals(1, offer.closes.get())
        }
    }

    @Test fun pendingTrialRequiresExactReviewAndBinderIdentity() {
        val original = request()
        val owner = Owner()
        val changes = listOf(request(generation = 4), request(document = "changed"), request(revision = 3),
            request(review = "other"), request(deadline = original.deadline + 1))
        val slot = AdminTrialPending<Offer> { start }
        pipe { reader, writer ->
            for ((other, token) in changes.map { it to owner } + (request() to Owner())) {
                val offer = Offer()
                assertTrue(slot.put(original, owner, reader, until, offer))
                assertNull(slot.take(other, token))
                assertNull(slot.take(original, owner))
                assertEquals(1, offer.closes.get())
            }
            reader.close()
            assertNoReaders(writer)
        }
    }

    @Test fun pendingTrialRejectsExpiredDelayedOrReversedClocks() {
        val owner = Owner()
        pipe { reader, writer ->
            for (reviewFirst in listOf(false, true)) {
                val original = request(deadline = if (reviewFirst) start + 45_000L else start + 90_000L)
                val limit = minOf(original.deadline, until)
                for (offset in listOf(-1L, 0L, 1L)) {
                    var now = limit - 2
                    val slot = AdminTrialPending<Offer> { now }
                    val offer = Offer()
                    assertTrue(slot.put(original, owner, reader, until, offer))
                    now = limit + offset
                    val taken = slot.take(original, owner)
                    if (offset < 0L) assertSame(offer, taken) else assertNull(taken)
                    taken?.close()
                    assertEquals(1, offer.closes.get())
                }
                for (later in listOf(start - 1L, limit)) {
                    var now = start
                    val slot = AdminTrialPending<Offer> { now.also { now = later } }
                    val offer = Offer()
                    assertFalse(slot.put(original, owner, reader, until, offer))
                    assertEquals(1, offer.closes.get())
                }
            }
            val original = request()
            var now = start + 10
            val slot = AdminTrialPending<Offer> { now }
            val offer = Offer()
            assertTrue(slot.put(original, owner, reader, until, offer))
            now--
            assertNull(slot.take(original, owner))
            now++
            assertNull(slot.take(original, owner))
            assertEquals(1, offer.closes.get())
            for (end in listOf(now, now - 1L, now + 120_001L)) {
                val late = Offer()
                assertFalse(slot.put(original, owner, reader, end, late))
                assertEquals(1, late.closes.get())
            }
            reader.close()
            assertNoReaders(writer)
        }
    }

    @Test fun pendingTrialLosesAuthorityWithForegroundOrOwner() {
        val original = request()
        val slot = AdminTrialPending<Offer> { start }
        for (cause in listOf("eof", "input", "owner")) pipe { reader, writer ->
            val owner = Owner()
            val offer = Offer()
            assertTrue(slot.put(original, owner, reader, until, offer))
            when (cause) {
                "eof" -> writer.close()
                "input" -> assertEquals(1, Os.write(writer.fileDescriptor, byteArrayOf(1), 0, 1))
                else -> owner.alive = false
            }
            assertNull(slot.take(original, owner))
            assertEquals(1, offer.closes.get())
            val refused = Offer()
            assertFalse(slot.put(original, owner, reader, until, refused))
            assertEquals(1, refused.closes.get())
            assertTrue(reader.fileDescriptor.valid())
            reader.close()
            if (cause != "eof") assertNoReaders(writer)
        }
        pipe { reader, writer ->
            val offer = Offer()
            assertFalse(slot.put(original, Owner(), writer, until, offer))
            assertTrue(writer.fileDescriptor.valid())
            assertEquals(1, offer.closes.get())
            reader.close()
            assertNoReaders(writer)
        }
    }

    @Test fun pendingTrialReplacesDiscardsAndRejectsDuplicateOffers() {
        val slot = AdminTrialPending<Offer> { start }
        val original = request()
        val owner = Owner()
        val other = Owner()
        pipe { reader, writer ->
            val first = Offer()
            val next = Offer()
            assertTrue(slot.put(original, owner, reader, until, first))
            assertTrue(slot.put(original, other, reader, until, next))
            assertEquals(1, first.closes.get())
            slot.discard(original, owner)
            slot.discard(request(revision = 3), other)
            assertEquals(0, next.closes.get())
            slot.discard(request(), other)
            assertEquals(1, next.closes.get())
            for (same in listOf(false, true)) {
                val offer = Offer()
                val retry = if (same) offer else Offer()
                assertTrue(slot.put(original, owner, reader, until, offer))
                assertFalse(slot.put(request(), owner, reader, until + 1, retry))
                assertNull(slot.take(original, owner))
                assertEquals(1, offer.closes.get())
                assertEquals(1, retry.closes.get())
            }
            slot.clear()
            reader.close()
            assertNoReaders(writer)
        }
    }

    @Test fun pendingTrialExpiryOnlyRetiresTheObservedOffer() {
        val owner = Owner()
        val original = request()
        pipe { reader, writer ->
            for (review in listOf(original, request(deadline = until - 1_000L))) {
                val limit = minOf(until, review.deadline)
                var now = start
                val slot = AdminTrialPending<Offer> { now }
                val offer = Offer()
                assertTrue(slot.put(review, owner, reader, until, offer))
                now = limit - 1L
                slot.discardExpired()
                assertEquals(0, offer.closes.get())
                now = limit
                slot.discardExpired()
                assertEquals(1, offer.closes.get())
                slot.discardExpired()
                assertNull(slot.take(review, owner))
                assertEquals(1, offer.closes.get())
            }

            val entered = CountDownLatch(1)
            val resume = CountDownLatch(1)
            val delayNext = AtomicBoolean()
            var now = start
            val slot = AdminTrialPending<Offer> {
                val sample = now
                if (delayNext.compareAndSet(true, false)) {
                    entered.countDown()
                    assertTrue(resume.await(10, TimeUnit.SECONDS))
                }
                sample
            }
            val first = Offer()
            val next = Offer()
            val timer = Executors.newSingleThreadExecutor()
            try {
                assertTrue(slot.put(original, owner, reader, until, first))
                now = until
                delayNext.set(true)
                val stale = timer.submit { slot.discardExpired() }
                try {
                    assertTrue(entered.await(10, TimeUnit.SECONDS))
                    slot.clear()
                    assertEquals(1, first.closes.get())
                    assertTrue(slot.put(request(), owner, reader, until + 10_000L, next))
                } finally {
                    resume.countDown()
                }
                stale.get(10, TimeUnit.SECONDS)
                assertSame(next, slot.take(original, owner))
                assertEquals(0, next.closes.get())
                next.close()
                reader.close()
                assertNoReaders(writer)
            } finally {
                slot.clear()
                timer.shutdownNow()
                assertTrue(timer.awaitTermination(10, TimeUnit.SECONDS))
            }
        }
    }

    @Test fun pendingTrialCancellationWinsDuringPutAndTake() {
        val pool = Executors.newSingleThreadExecutor()
        try {
            val original = request()
            val owner = Owner()
            for (taking in listOf(false, true)) pipe { reader, writer ->
                val entered = CountDownLatch(1)
                val resume = CountDownLatch(1)
                val samples = AtomicInteger()
                val slot = AdminTrialPending<Offer> {
                    if (samples.incrementAndGet() == 2) {
                        entered.countDown()
                        assertTrue(resume.await(10, TimeUnit.SECONDS))
                    }
                    start
                }
                val offer = Offer()
                if (taking) {
                    samples.set(2)
                    assertTrue(slot.put(original, owner, reader, until, offer))
                    samples.set(0)
                }
                val work = pool.submit<Boolean> {
                    if (taking) slot.take(original, owner) != null
                    else slot.put(original, owner, reader, until, offer)
                }
                try {
                    assertTrue(entered.await(10, TimeUnit.SECONDS))
                    if (taking) assertNull(slot.take(original, owner))
                    InstrumentationRegistry.getInstrumentation().runOnMainSync {
                        if (taking) slot.discard(original, owner) else slot.clear()
                    }
                    assertEquals(1, offer.closes.get())
                } finally {
                    resume.countDown()
                }
                assertFalse(work.get(10, TimeUnit.SECONDS))
                assertNull(slot.take(original, owner))
                assertEquals(1, offer.closes.get())
                reader.close()
                assertNoReaders(writer)
            }
        } finally {
            pool.shutdownNow()
            assertTrue(pool.awaitTermination(10, TimeUnit.SECONDS))
        }
    }
}
