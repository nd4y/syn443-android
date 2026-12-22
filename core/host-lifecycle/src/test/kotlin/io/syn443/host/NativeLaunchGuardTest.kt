package io.syn443.host

import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NativeLaunchGuardTest {
    private data class Service(val name: String = "engine")

    private fun assertClosed(guard: NativeLaunchGuard, original: Service) {
        assertFalse(guard.expireUnattached())
        for (service in listOf(original, original.copy())) {
            assertFalse(guard.attach(service))
            assertFalse(guard.acceptStart(service))
            assertFalse(guard.expireBeforeStart(service))
        }
    }

    @Test fun unattachedExpiryFencesLateCreation() {
        val guard = NativeLaunchGuard()
        val service = Service()
        assertFalse(guard.acceptStart(service))
        assertFalse(guard.expireBeforeStart(service))
        assertTrue(guard.expireUnattached())
        assertClosed(guard, service)
    }

    @Test fun onlyExactServiceCanExpireBeforeStart() {
        val guard = NativeLaunchGuard()
        val service = Service()
        val foreign = service.copy()
        assertTrue(guard.attach(service))
        assertFalse(guard.attach(service))
        assertFalse(guard.attach(foreign))
        assertFalse(guard.expireUnattached())
        assertFalse(guard.expireBeforeStart(foreign))
        assertFalse(guard.acceptStart(foreign))
        assertTrue(guard.expireBeforeStart(service))
        assertClosed(guard, service)
    }

    @Test fun acceptedStartRejectsEveryLateOperation() {
        val guard = NativeLaunchGuard()
        val service = Service()
        assertTrue(guard.attach(service))
        assertFalse(guard.expireUnattached())
        assertTrue(guard.acceptStart(service))
        assertClosed(guard, service)
    }

    @Test fun attachAndUnattachedExpiryHaveOneWinner() {
        val guard = NativeLaunchGuard()
        val service = Service()
        val attached = race({ guard.attach(service) }, { guard.expireUnattached() }) == 0
        assertEquals(attached, guard.acceptStart(service))
        assertClosed(guard, service)
    }

    @Test fun concurrentStartsAndExpiryHaveOneWinner() {
        val guard = NativeLaunchGuard()
        val service = Service()
        assertTrue(guard.attach(service))
        race(
            { guard.acceptStart(service) }, { guard.acceptStart(service) },
            { guard.expireBeforeStart(service) }, { guard.expireBeforeStart(service) },
        )
        assertClosed(guard, service)
    }

    private fun race(vararg actions: () -> Boolean): Int {
        val pool = Executors.newFixedThreadPool(actions.size)
        val ready = CountDownLatch(actions.size)
        val start = CountDownLatch(1)
        try {
            val results = actions.map { action ->
                pool.submit<Boolean> {
                    ready.countDown()
                    check(start.await(5, TimeUnit.SECONDS))
                    action()
                }
            }
            assertTrue(ready.await(5, TimeUnit.SECONDS))
            start.countDown()
            val winners = results.indices.filter { results[it].get(5, TimeUnit.SECONDS) }
            assertEquals(1, winners.size)
            return winners.single()
        } finally {
            start.countDown()
            pool.shutdownNow()
        }
    }
}
