package io.syn443.android

import io.syn443.android.vpn.AdminTrialScope
import io.syn443.android.vpn.AdminTrialScreen
import io.syn443.identity.AdminException
import io.syn443.identity.AdminFailure
import io.syn443.identity.IdentityScope
import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/** Exercise the real one-operation guard with a synthetic reviewed screen.
 * Authentication and ticket verification have their own protocol fixtures. */
class AdminTrialAccessTest {
    private class Fixture {
        val elapsed = AtomicLong(1000L)
        val visible = AtomicBoolean(true)
        val transport = IdentityScope()
        val screen = AdminTrialScreen(visible::get)
        val operation = AdminTrialScope(transport, 1000L, 1999L, elapsed::get, screen::current)
    }

    private fun cancelled(block: () -> Unit) {
        assertEquals(AdminFailure.CANCELLED, assertThrows(AdminException::class.java) { block() }.reason)
    }

    @Test fun trialScopeGrantsOneAdmissionAcrossWorkersAndClosesOnReturn() {
        val f = Fixture()
        val workers = Executors.newFixedThreadPool(2)
        val start = CountDownLatch(1)
        val ready = CountDownLatch(2)
        try {
            assertFalse(f.operation.current())
            assertFalse(f.operation.claim())
            val result = f.operation.run {
                val attempts = List(2) {
                    workers.submit<Boolean> {
                        assertTrue(f.operation.current())
                        ready.countDown()
                        assertTrue(start.await(10, TimeUnit.SECONDS))
                        f.operation.claim()
                    }
                }
                assertTrue(ready.await(10, TimeUnit.SECONDS))
                start.countDown()
                assertEquals(1, attempts.count { it.get(10, TimeUnit.SECONDS) })
                assertTrue(f.operation.current())
                assertFalse(f.operation.claim())
                cancelled { f.operation.run { error("nested work") } }
                assertFalse(f.transport.isCancelled)
                byteArrayOf(7)
            }
            assertArrayEquals(byteArrayOf(7), result)
            assertTrue(f.transport.isCancelled)
            assertTrue(f.screen.current())
            f.screen.close()
            assertFalse(f.screen.current())
            assertFalse(workers.submit<Boolean> { f.operation.current() || f.operation.claim() }.get(10, TimeUnit.SECONDS))
            cancelled { f.operation.run { error("repeated work") } }
        } finally {
            start.countDown()
            workers.shutdownNow()
            assertTrue(workers.awaitTermination(10, TimeUnit.SECONDS))
        }
    }

    @Test fun trialScopeRejectsExpiredOrDetachedResultsAndClearsBytes() {
        for (lose in listOf<(Fixture) -> Unit>({ it.elapsed.set(2000L) }, { it.elapsed.set(999L) }, { it.visible.set(false) })) {
            val f = Fixture()
            val delayed = byteArrayOf(3, 5)
            cancelled {
                f.operation.run {
                    f.elapsed.set(1999L)
                    assertTrue(f.operation.current())
                    lose(f)
                    assertFalse(f.operation.current())
                    f.elapsed.set(1000L)
                    f.visible.set(true)
                    assertFalse(f.operation.current())
                    assertFalse(f.operation.claim())
                    delayed
                }
            }
            assertArrayEquals(ByteArray(2), delayed)
            assertTrue(f.transport.isCancelled)

            val before = Fixture()
            lose(before)
            cancelled { before.operation.run { error("stale dispatch") } }
            assertTrue(before.transport.isCancelled)
        }
    }

    @Test fun trialScopeCancellationAndFailureCannotLeakIntoNextOperation() {
        lateinit var retired: AdminTrialScreen
        retired = AdminTrialScreen { retired.close(); true }
        assertFalse(retired.current())
        assertFalse(retired.current())

        val cleared = Fixture()
        val stale = byteArrayOf(2)
        cancelled {
            cleared.operation.run {
                cleared.screen.close()
                assertFalse(cleared.transport.isCancelled)
                stale
            }
        }
        assertArrayEquals(ByteArray(1), stale)

        val first = Fixture()
        val late = byteArrayOf(4)
        cancelled {
            first.operation.run {
                assertTrue(first.operation.claim())
                first.transport.cancel()
                late
            }
        }
        assertArrayEquals(ByteArray(1), late)
        assertFalse(first.operation.current())

        val second = Fixture()
        val failure = IllegalStateException()
        assertSame(failure, assertThrows(IllegalStateException::class.java) {
            second.operation.run {
                assertTrue(second.operation.current())
                assertFalse(first.operation.claim())
                throw failure
            }
        })
        assertTrue(second.transport.isCancelled)
        assertFalse(second.operation.current())

        val next = Fixture()
        assertArrayEquals(byteArrayOf(1), next.operation.run {
            assertTrue(next.operation.claim())
            assertFalse(second.operation.claim())
            byteArrayOf(1)
        })
        assertTrue(next.transport.isCancelled)
    }
}
