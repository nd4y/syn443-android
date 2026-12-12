package io.syn443.android.vpn

import java.util.concurrent.atomic.AtomicBoolean

/**
 * One gate for the login worker's active-VPN reports. Recovery never waits for
 * an upload to finish. Only the worker's finally releases its transport slot.
 * No network, storage or cancellation callback runs under the monitor.
 */
internal class ControllerAdmission {
    class Ticket internal constructor()

    class Recovery internal constructor(private val release: () -> Unit) : AutoCloseable {
        private val closed = AtomicBoolean()

        override fun close() {
            if (closed.compareAndSet(false, true)) release()
        }
    }

    private val lock = Any()
    private var epoch = Ticket()
    private var recoveries = 0
    private var lastDeferredProbe: Long? = null
    private var deferrals = 0
    private var transport: Ticket? = null
    private var cancelTransport: (() -> Unit)? = null

    /** Fence queued work even if the entire recovery occurs before worker dispatch. */
    fun beginRecovery(): Recovery {
        val cancel = synchronized(lock) {
            recoveries++
            invalidateLocked()
        }
        cancelOutsideLock(cancel)
        return Recovery { synchronized(lock) { recoveries-- } }
    }

    fun cancelReports() {
        cancelOutsideLock(synchronized(lock) { invalidateLocked() })
    }

    private fun invalidateLocked(): (() -> Unit)? {
        epoch = Ticket()
        return cancelTransport.also { cancelTransport = null }
    }

    private fun cancelOutsideLock(cancel: (() -> Unit)?) {
        try {
            cancel?.invoke()
        } catch (_: Exception) {
            // The owner stays invalid and the occupied slot stays closed until finally.
        }
    }

    /**
     * Policy refresh runs before the periodic probe on a supervisor tick.
     * Do not spend a 60/300 s scheduling interval on an upload the probe would
     * immediately cancel. Skip only one tick per previous probe start: a check
     * that never dispatches (e.g. missing targets) cannot starve both channels.
     */
    fun <T> beforePeriodicProbe(previousStart: Long?, refresh: () -> T): T {
        val defer = synchronized(lock) {
            if (previousStart == null || previousStart == lastDeferredProbe) false
            else {
                lastDeferredProbe = previousStart
                deferrals++
                true
            }
        }
        try {
            return refresh()
        } finally {
            if (defer) synchronized(lock) { deferrals-- }
        }
    }

    fun reportTicket(): Ticket? = synchronized(lock) {
        epoch.takeIf { recoveries == 0 && deferrals == 0 && transport == null }
    }

    fun current(ticket: Ticket): Boolean = synchronized(lock) {
        ticket === epoch && recoveries == 0
    }

    /** Called before either channel records an attempt or sends bytes. */
    fun startReport(ticket: Ticket, cancel: () -> Unit): Boolean = synchronized(lock) {
        if (ticket !== epoch || recoveries != 0 || transport != null) return false
        transport = ticket
        cancelTransport = cancel
        true
    }

    fun finishReport(ticket: Ticket) {
        synchronized(lock) {
            if (transport !== ticket) return
            transport = null
            cancelTransport = null
            epoch = Ticket()
        }
    }
}
