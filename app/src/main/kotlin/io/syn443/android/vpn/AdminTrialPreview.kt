package io.syn443.android.vpn

import io.syn443.identity.AdminLayerOwnership
import io.syn443.identity.AdminLayerPreview
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/** Ephemeral editor evidence only. The caller must independently verify its
 * own enrolled device and current assignment before using the preview. */
internal class AdminTrialPreview(
    val preview: AdminLayerPreview,
    val owner: AdminLayerOwnership,
    private val deadline: Long,
    private val observed: AtomicLong,
    private val elapsed: () -> Long,
    private val foreground: () -> Boolean,
) {
    private val visible = AtomicBoolean(true)

    /** Safe on transport threads. No editor, persistent storage or Binder calls.
     * Each handle belongs to one screen. All handles share the review cutoff. */
    fun current(): Boolean {
        val prior = observed.get()
        if (prior < 0 || !visible.get()) return false
        try {
            if (!foreground()) {
                visible.set(false)
                return false
            }
            val now = elapsed()
            if (now < prior || now >= deadline || !owner.sameLocalSession(owner)) {
                observed.set(-1)
                return false
            }
            // A concurrent cancellation writes -1 and can never be overwritten.
            if (now > prior) observed.compareAndSet(prior, now)
            return observed.get() >= 0 && visible.get()
        } catch (_: Exception) {
            visible.set(false)
            return false
        }
    }

    override fun toString() = "AdminTrialPreview([redacted])"
}
