package io.syn443.android.vpn

import io.syn443.identity.AdminLayerOwnership
import io.syn443.identity.AdminLayerPreview
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/** Ephemeral editor evidence only. The caller must independently verify its
 * own enrolled device and current assignment before using the preview. */
internal class AdminTrialPreview(
    val preview: AdminLayerPreview,
    val owner: AdminLayerOwnership,
    deadline: Long,
    observed: AtomicLong,
    spent: AtomicBoolean,
    elapsed: () -> Long,
    foreground: () -> Boolean,
) {
    /** Only the coordinator has the matching pair of private review markers.
     * Never retain a handle, account, editor document or screen here. */
    internal class Seal(
        private val observed: AtomicLong,
        private val spent: AtomicBoolean,
        private val deadline: Long,
    ) {
        internal fun matches(clock: AtomicLong, attempt: AtomicBoolean, cutoff: Long): Boolean =
            observed === clock && spent === attempt && deadline == cutoff

        override fun toString() = "AdminTrialPreview.Seal([redacted])"
    }

    /** One capture, with its own irreversible foreground and claim state. */
    internal class Handle(
        private val deadline: Long,
        private val observed: AtomicLong,
        private val spent: AtomicBoolean,
        private val elapsed: () -> Long,
        private val foreground: () -> Boolean,
        private val sessionCurrent: () -> Boolean,
    ) {
        private enum class Claim { OPEN, CLAIMED, SEALED }
        private val claim = AtomicReference(Claim.OPEN)
        private val visible = AtomicBoolean(true)

        /** Safe on transport threads. No editor, persistent storage or Binder calls. */
        fun current(): Boolean {
            val prior = observed.get()
            if (prior < 0 || !visible.get()) return false
            try {
                if (!foreground()) return retire()
                val now = elapsed()
                if (now < prior || now >= deadline || !sessionCurrent()) {
                    observed.set(-1)
                    return false
                }
                // Preserve both concurrent advances and the coordinator's terminal -1.
                var high = prior
                while (high >= 0 && now > high && !observed.compareAndSet(high, now)) {
                    high = observed.get()
                }
                if (!foreground()) return retire()
                return observed.get() >= 0 && visible.get()
            } catch (_: Exception) {
                return retire()
            }
        }

        private fun retire(): Boolean {
            visible.set(false)
            return false
        }

        // All captures spend the same attempt, even on an uncertain response.
        fun claim(): Boolean = current() && spent.compareAndSet(false, true) && current() &&
            claim.compareAndSet(Claim.OPEN, Claim.CLAIMED)

        fun seal(): Seal? {
            if (!claim.compareAndSet(Claim.CLAIMED, Claim.SEALED) || !current()) return null
            return Seal(observed, spent, deadline)
        }

        // Checking a seal never consumes the separate confirmation operation.
        fun accepts(seal: Seal): Boolean = claim.get() == Claim.OPEN && spent.get() &&
            seal.matches(observed, spent, deadline) && current()
    }

    private val handle = Handle(deadline, observed, spent, elapsed, foreground) { owner.sameLocalSession(owner) }

    fun current(): Boolean = handle.current()
    fun claim(): Boolean = handle.claim()
    fun seal(): Seal? = handle.seal()
    fun accepts(seal: Seal): Boolean = handle.accepts(seal)

    override fun toString() = "AdminTrialPreview([redacted])"
}
