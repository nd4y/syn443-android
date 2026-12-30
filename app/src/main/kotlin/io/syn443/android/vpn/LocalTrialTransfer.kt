package io.syn443.android.vpn

import android.os.SystemClock
import io.syn443.identity.LocalTrialConfirmation
import io.syn443.identity.TrustedTime
import io.syn443.policy.LocalTrialBinding
import io.syn443.policy.VerifiedLocalTrialPermit
import io.syn443.recovery.LocalTrialLifecycle.VerifiedWindow
import java.util.concurrent.atomic.AtomicBoolean

/** Reproject both ends together after a blocking operation. A new review
 * must never replace a consumed interval with a fresh trial of the same size. */
internal fun LocalTrialJournal.Binding.atHandoff(time: TrustedTime): LocalTrialJournal.Binding? {
    val old = verifiedWindow
    val at = time.elapsedMs
    if (time.boot != old.boot || at !in old.observedElapsedMs until old.trialDeadlineMs ||
        time.lowerMs < createdAtMs || time.upperMs >= trialUntilMs) return null
    val remaining = trialUntilMs - time.upperMs
    val reserve = restoreUntilMs - time.upperMs
    if (remaining > old.trialDeadlineMs - at || reserve > old.restoreDeadlineMs - at ||
        old.restoreDeadlineMs - old.trialDeadlineMs != restoreUntilMs - trialUntilMs) return null
    return copy(verifiedWindow = VerifiedWindow(old.boot, old.networkEpoch, at, at + remaining,
        at + reserve, old.baselineRequiredCount))
}

/** The only information retained while the administrator decides. No candidate,
 * authentication token, admin document, Context or service callback is held. */
internal class LocalTrialOffer(
    internal val seal: AdminTrialPreview.Seal,
    val confirmation: LocalTrialConfirmation,
    val original: LocalTrialJournal.Binding,
    private val pin: LocalTrialRuntimePin,
) : AutoCloseable {
    private val started = AtomicBoolean()
    private val closed = AtomicBoolean()
    val untilElapsedMs get() = original.verifiedWindow.trialDeadlineMs
    val restoreUntilElapsedMs get() = original.verifiedWindow.restoreDeadlineMs

    init {
        require(confirmation.trialHash == original.trialHash && confirmation.permitHash == original.permitHash &&
            confirmation.trialUntilMs == original.trialUntilMs && confirmation.restoreUntilMs == original.restoreUntilMs)
    }

    private fun live(): Boolean {
        val at = SystemClock.elapsedRealtime()
        return !closed.get() && at in original.verifiedWindow.observedElapsedMs until untilElapsedMs &&
            pin.live(at) && !closed.get()
    }

    fun available() = !started.get() && live()

    fun begin(admin: AdminTrialAccess): Boolean = started.compareAndSet(false, true) &&
        admin.current() && admin.preview.accepts(seal) && live()

    // Only the login worker reads the pin during the second visit.
    fun current(admin: AdminTrialAccess, running: LocalTrialRuntime): Boolean =
        started.get() && admin.preview.accepts(seal) && live() &&
            pin.matches(running, SystemClock.elapsedRealtime()) && !closed.get()

    override fun close() {
        closed.set(true)
        confirmation.invalidate()
        pin.close()
    }

    override fun toString() = "LocalTrialOffer([redacted])"
}

/** Exists only on the controller worker's stack during the final handoff.
 * A service needs a fresh matching ordinary owner and its own preflight.
 * There is no session, journal handle or previous proof to reuse. */
internal class LocalTrialPrepared(
    private val seal: AdminTrialPreview.Seal,
    private val pin: LocalTrialRuntimePin,
    val permit: VerifiedLocalTrialPermit,
    val binding: LocalTrialBinding,
    val original: LocalTrialJournal.Binding,
    val observed: TrustedTime,
    val stamp: LocalTrialDeviceStamp,
    private val bytes: LocalTrialBytes,
) : AutoCloseable {
    private val closed = AtomicBoolean()

    fun available(admin: AdminTrialAccess): Boolean {
        val now = SystemClock.elapsedRealtime()
        return !closed.get() && now >= observed.elapsedMs && now - observed.elapsedMs < 2_500L &&
            now < original.verifiedWindow.trialDeadlineMs && pin.live(now) &&
            admin.current() && admin.preview.accepts(seal) && !closed.get()
    }

    fun <T : Any> borrow(
        admin: AdminTrialAccess, running: LocalTrialRuntime, work: (ByteArray) -> T,
    ): T? {
        LocalTrialPreflight.worker()
        try {
            if (!available(admin) || !pin.matches(running, SystemClock.elapsedRealtime()) ||
                !running.confirmed() || !available(admin)) return null
            return bytes.borrow { candidate ->
                check(permit.matchesCandidate(candidate) && pin.matches(running, SystemClock.elapsedRealtime()) &&
                    available(admin))
                work(candidate)
            }
        } finally {
            close()
        }
    }

    override fun close() {
        closed.set(true)
        pin.close()
        bytes.close()
    }

    override fun toString() = "LocalTrialPrepared([redacted])"
}
