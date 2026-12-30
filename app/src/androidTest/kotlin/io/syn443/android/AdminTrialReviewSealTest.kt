package io.syn443.android

import io.syn443.android.vpn.AdminTrialPreview
import org.junit.Assert.*
import org.junit.Test
import java.lang.reflect.Modifier
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

class AdminTrialReviewSealTest {
    private class Review {
        val deadline = 2_000L
        val now = AtomicLong(1_000L)
        val observed = AtomicLong(now.get())
        val spent = AtomicBoolean(false)
        val session = AtomicBoolean(true)

        fun capture(
            clock: AtomicLong = observed,
            attempt: AtomicBoolean = spent,
            cutoff: Long = deadline,
            elapsed: () -> Long = now::get,
            foreground: () -> Boolean = { true },
        ) = AdminTrialPreview.Handle(cutoff, clock, attempt, elapsed, foreground, session::get)

        fun issue(): AdminTrialPreview.Seal {
            val first = capture()
            assertTrue(first.claim())
            return checkNotNull(first.seal())
        }
    }

    @Test fun trialSealNeedsTheWinningClaimAndAnotherLiveCapture() {
        val review = Review()
        val screen = AtomicBoolean(true)
        val first = review.capture(foreground = screen::get)
        val other = review.capture()
        assertNull(first.seal())
        assertTrue(first.claim())
        assertFalse(other.claim())
        assertNull(other.seal())
        val seal = checkNotNull(first.seal())
        assertNull(first.seal())
        assertFalse(first.accepts(seal))
        assertEquals("AdminTrialPreview.Seal([redacted])", seal.toString())
        assertEquals(
            listOf(AtomicLong::class.java.name, AtomicBoolean::class.java.name, java.lang.Long.TYPE.name).sorted(),
            seal.javaClass.declaredFields.filterNot { Modifier.isStatic(it.modifiers) }.map { it.type.name }.sorted(),
        )

        screen.set(false)
        assertFalse(first.current())
        val fresh = review.capture()
        assertTrue(fresh.accepts(seal))
        review.now.incrementAndGet()
        assertTrue(fresh.accepts(seal))
        assertFalse(fresh.claim())
        assertNull(fresh.seal())
    }

    @Test fun trialSealRejectsChangedReviewMarkersAndDeadline() {
        val review = Review()
        val seal = review.issue()
        assertFalse(review.capture(clock = AtomicLong(review.observed.get())).accepts(seal))
        assertFalse(review.capture(attempt = AtomicBoolean(true)).accepts(seal))
        assertFalse(review.capture(cutoff = review.deadline + 1).accepts(seal))
        assertFalse(review.capture(cutoff = review.deadline - 1).accepts(seal))
        val next = Review()
        val replacement = next.issue()
        assertFalse(next.capture().accepts(seal))
        assertFalse(review.capture().accepts(replacement))
        assertTrue(review.capture().accepts(seal))
        review.observed.set(-1)
        assertFalse(review.capture().accepts(seal))
        assertTrue(next.capture().accepts(replacement))
    }

    @Test fun trialSealCannotReviveLostForegroundSessionOrTime() {
        val interrupted = Review()
        val lost = interrupted.capture { !interrupted.spent.get() }
        assertFalse(lost.claim())
        assertTrue(interrupted.spent.get())
        assertNull(lost.seal())
        assertFalse(interrupted.capture().claim())

        val expired = Review()
        val pending = expired.capture()
        assertTrue(pending.claim())
        expired.now.set(expired.deadline)
        assertNull(pending.seal())
        expired.now.decrementAndGet()
        assertNull(pending.seal())
        assertFalse(expired.capture().current())

        val review = Review()
        val seal = review.issue()
        val screen = AtomicBoolean(true)
        val fresh = review.capture(foreground = screen::get)
        assertTrue(fresh.accepts(seal))
        screen.set(false)
        assertFalse(fresh.accepts(seal))
        screen.set(true)
        assertFalse(fresh.accepts(seal))
        assertTrue(review.capture().accepts(seal))

        for (cause in listOf("session", "expiry", "rollback")) {
            val active = Review()
            val bound = active.issue()
            val candidate = active.capture()
            when (cause) {
                "session" -> active.session.set(false)
                "expiry" -> active.now.set(active.deadline)
                "rollback" -> active.now.decrementAndGet()
            }
            assertFalse(candidate.accepts(bound))
            active.session.set(true)
            active.now.set(1_001L)
            assertFalse(active.capture().accepts(bound))
            assertEquals(-1L, active.observed.get())
        }
    }

    @Test fun trialSealSerializesIssuanceAndHonorsConcurrentRevocation() {
        val review = Review()
        val first = review.capture()
        assertTrue(first.claim())
        val workers = Executors.newFixedThreadPool(2)
        val ready = CountDownLatch(2)
        val start = CountDownLatch(1)
        try {
            val attempts = List(2) {
                workers.submit<AdminTrialPreview.Seal?> {
                    ready.countDown()
                    assertTrue(start.await(10, TimeUnit.SECONDS))
                    first.seal()
                }
            }
            assertTrue(ready.await(10, TimeUnit.SECONDS))
            start.countDown()
            val seal = attempts.mapNotNull { it.get(10, TimeUnit.SECONDS) }.single()
            assertFalse(first.accepts(seal))

            fun duringRead(sample: Long, change: () -> Unit): Boolean {
                val reading = CountDownLatch(1)
                val resume = CountDownLatch(1)
                val next = review.capture(elapsed = {
                    reading.countDown()
                    assertTrue(resume.await(10, TimeUnit.SECONDS))
                    sample
                })
                val accepted = workers.submit<Boolean> { next.accepts(seal) }
                try {
                    assertTrue(reading.await(10, TimeUnit.SECONDS))
                    change()
                } finally {
                    resume.countDown()
                }
                return accepted.get(10, TimeUnit.SECONDS)
            }
            assertTrue(duringRead(1_200L) {
                review.now.set(1_100L)
                assertTrue(review.capture().accepts(seal))
            })
            assertEquals(1_200L, review.observed.get())
            assertFalse(duringRead(1_300L) { review.observed.set(-1) })
            assertEquals(-1L, review.observed.get())
            assertFalse(review.capture().accepts(seal))
        } finally {
            start.countDown()
            workers.shutdownNow()
            assertTrue(workers.awaitTermination(10, TimeUnit.SECONDS))
        }
    }
}
