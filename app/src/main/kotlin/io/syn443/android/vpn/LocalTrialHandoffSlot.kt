package io.syn443.android.vpn

/** One transfer between workers. The producer gives up ownership on put,
 * including late delivery. The consumer closes the slot in its cancellation
 * path and owns any value it has taken. Use only idempotent resources. */
internal class LocalTrialHandoffSlot<T : AutoCloseable> : AutoCloseable {
    private val lock = Any()
    private var held: T? = null
    private var closed = false

    fun put(value: T): Boolean {
        synchronized(lock) {
            if (held === value) return false
            if (!closed && held == null) {
                held = value
                return true
            }
        }
        discard(value)
        return false
    }

    /** Even an empty take fences every later producer. */
    fun take(): T? = synchronized(lock) {
        closed = true
        val value = held
        held = null
        value
    }

    override fun close() {
        take()?.let(::discard)
    }

    private fun discard(value: T) {
        try {
            value.close()
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        } catch (_: Exception) {
            // The value is already detached. Never relay its error or retry a close.
        }
    }

    override fun toString() = "LocalTrialHandoffSlot([redacted])"
}
