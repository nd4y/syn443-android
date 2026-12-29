package io.syn443.android.vpn

import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit

/** Match the existing two HTTP workers. A second delivery of the same
 * periodic job waits outside the pool so it cannot starve the next source. */
internal class LocalSubscriptionGate {
    private val slots = Array(LocalSubscription.MAX_SOURCES) { Mutex() }
    private val downloads = Semaphore(2)
    private val sources = mutableSetOf<String>()

    suspend fun <T> withSlot(slot: Int, block: suspend () -> T): T {
        require(slot in slots.indices)
        return slots[slot].withLock {
            downloads.withPermit {
                currentCoroutineContext().ensureActive()
                block()
            }
        }
    }

    /** A user tap never waits behind an automatic read. Claim the slot
     * before capturing a StateStore request so a tap cannot replace its owner. */
    suspend fun trySlot(slot: Int, block: suspend () -> Boolean?): Boolean? {
        val lock = slots[slot]
        if (!lock.tryLock()) return false
        try {
            if (!downloads.tryAcquire()) return false
            try {
                currentCoroutineContext().ensureActive()
                return block()
            } finally { downloads.release() }
        } finally { lock.unlock() }
    }

    /** An import may move the same source to another slot while the old
     * request is retiring. Never dispatch its replacement concurrently, even
     * when one path is direct and the other is via the panel. */
    suspend fun withSource(source: LocalSubscription, block: suspend () -> Boolean?): Boolean? {
        val provider = "provider/" + LocalRoutePlan.sha256(source.direct.url)
        val reader = "reader/" + LocalRoutePlan.sha256(source.panel.headers.getValue("Authorization"))
        synchronized(sources) {
            if (provider in sources || reader in sources) return false
            sources.add(provider)
            sources.add(reader)
        }
        try {
            currentCoroutineContext().ensureActive()
            return block()
        } finally {
            synchronized(sources) {
                sources.remove(provider)
                sources.remove(reader)
            }
        }
    }
}
