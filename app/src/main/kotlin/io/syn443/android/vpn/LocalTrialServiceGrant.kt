package io.syn443.android.vpn

import io.syn443.identity.Identity
import io.syn443.identity.SessionReply
import io.syn443.identity.TrustedTime
import io.syn443.policy.Canonical
import io.syn443.policy.LocalTrialBinding
import io.syn443.policy.VerifiedLocalTrialPermit
import kotlinx.serialization.encodeToString

/** Equality seals only. A retired login or descriptor cannot be resurrected
 * using the preview. Neither source document is retained by this handoff. */
internal class LocalTrialDeviceStamp private constructor(
    private val sessionHash: String, private val descriptorHash: String, private val anchorHash: String,
    private val floorHash: String,
) {
    companion object {
        private fun digest(value: SessionReply): String {
            val encoded = Canonical.json.encodeToString(value).toByteArray(Charsets.UTF_8)
            return try { Identity.hash(encoded) } finally { encoded.fill(0) }
        }

        private inline fun <reified T> fingerprint(value: T): String =
            Identity.hash(Canonical.encode(Canonical.parse(Canonical.json.encodeToString(value))).toByteArray())

        fun capture(session: SessionReply, installed: BootstrapTrustStore.TrialBootstrap): LocalTrialDeviceStamp {
            require(session.authority == installed.serviceAuthority && fingerprint(installed.anchor) == installed.anchorHash)
            return LocalTrialDeviceStamp(digest(session), Identity.hash(installed.descriptor.toByteArray()),
                installed.anchorHash, fingerprint(installed.floor))
        }
    }

    fun matches(session: SessionReply, installed: BootstrapTrustStore.TrialBootstrap): Boolean =
        runCatching {
            session.authority == installed.serviceAuthority && installed.anchorHash == anchorHash &&
                fingerprint(installed.anchor) == anchorHash && fingerprint(installed.floor) == floorHash &&
                Identity.hash(installed.descriptor.toByteArray()) == descriptorHash && digest(session) == sessionHash
        }.getOrDefault(false)

    override fun toString() = "LocalTrialDeviceStamp([redacted])"
}

/** Lives only on the service worker. It has no reference to a UI operation,
 * login payload, parent runtime or candidate bytes. A cold restart can never
 * manufacture one from the restore journal. */
internal class LocalTrialServiceGrant(
    val original: LocalTrialJournal.Binding,
    val permit: VerifiedLocalTrialPermit,
    val binding: LocalTrialBinding,
    val observed: TrustedTime,
    val stamp: LocalTrialDeviceStamp,
    val ticket: AssignedPolicyRuntime.Ticket,
    val loginEpoch: Long,
    val loginFence: Any,
    private val foreground: LocalTrialLaunchSignal,
) : AutoCloseable {
    init {
        require(permit.trialHash == original.trialHash && permit.permitHash == original.permitHash &&
            permit.current(binding, observed.lowerMs, observed.upperMs) &&
            observed.boot == original.verifiedWindow.boot &&
            observed.elapsedMs == original.verifiedWindow.observedElapsedMs &&
            original.atHandoff(observed) == original &&
            ticket.receipt == original.baselineEnvelopeHash && ticket.activation > 0)
    }

    /** reviewAgain can move the observation forward and shorten both
     * cutoffs together. It cannot change any part of the authority. */
    fun covers(saved: LocalTrialJournal.Binding): Boolean {
        val first = original.verifiedWindow
        val next = saved.verifiedWindow
        return first.boot == next.boot && first.networkEpoch == next.networkEpoch &&
            first.baselineRequiredCount == next.baselineRequiredCount &&
            next.observedElapsedMs in first.observedElapsedMs until first.trialDeadlineMs &&
            next.trialDeadlineMs <= first.trialDeadlineMs &&
            next.restoreDeadlineMs <= first.restoreDeadlineMs &&
            first.trialDeadlineMs - next.trialDeadlineMs == first.restoreDeadlineMs - next.restoreDeadlineMs &&
            original.copy(verifiedWindow = next) == saved
    }

    fun current(at: Long): Boolean =
        at in observed.elapsedMs until original.verifiedWindow.trialDeadlineMs && foreground.current()

    override fun close() = foreground.close()

    override fun toString() = "LocalTrialServiceGrant([redacted])"
}
