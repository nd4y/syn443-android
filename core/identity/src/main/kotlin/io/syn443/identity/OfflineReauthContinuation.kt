package io.syn443.identity

import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import io.syn443.policy.Verified
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.decodeFromJsonElement

/** Models the original committed policy when a same-key browser attempt expires locally.
 * The Android owner must supply its checked journal and current Keystore thumbprint.
 * This value contains no session, refresh operation, browser challenge or configuration bytes. */
@Serializable class OfflineReauthContinuation private constructor(
    private val attempt: BrowserAttempt,
    private val lease: OriginalLease,
    private val expiredAt: Long? = null,
    private val offlineRevision: Long? = null,
) {
    override fun toString() = "OfflineReauthContinuation([redacted])"

    val deadlineElapsed: Long get() = lease.deadlineElapsed

    @Serializable private class BrowserAttempt(
        val identity: AssignmentIdentity, val ownerTag: String, val keyAlias: String, val serviceId: String,
        val sessionGeneration: Long, val reauthRevision: Long, val revision: Long, val protectedHash: String,
        val startedElapsed: Long,
    )

    @Serializable private class OriginalLease(
        val receipt: String, val activation: Long, val revision: Long, val epoch: Long, val floor: Long,
        val time: TrustedTime, val boot: Int, val deadlineElapsed: Long,
    )

    private fun bound(login: LoginIntent) {
        LoginRecovery.validate(login)
        require(login.method == "oidc" && login.ownerTag == attempt.ownerTag && login.keyAlias == attempt.keyAlias &&
            login.serviceId == attempt.serviceId && login.reauthRevision == attempt.reauthRevision &&
            login.protectedHash == attempt.protectedHash && login.sessionGeneration == attempt.sessionGeneration)
        require(AssignmentIdentity(login.authority, login.generation, login.deviceId, login.thumbprint) == attempt.identity &&
            login.policyHash == lease.receipt)
    }

    fun encode(): String = Canonical.encode(Canonical.parse(Canonical.json.encodeToString(this))).also {
        require(it.toByteArray(Charsets.UTF_8).size <= 4096)
    }

    /** Invoke only for the observed expired browser snapshot, before any authenticated response. */
    fun afterBrowserExpiry(
        browser: LoginIntent, pending: Pending, offline: LoginIntent, boot: Int, elapsed: Long,
    ): OfflineReauthContinuation {
        bound(browser)
        require(browser.phase == LoginPhase.BROWSER && browser.revision == attempt.revision)
        require(boot == lease.boot && elapsed in attempt.startedElapsed until lease.deadlineElapsed)
        require(pending.generation == browser.generation && pending.thumbprint == browser.thumbprint &&
            pending.bootCount == boot && pending.startedElapsedMs == attempt.startedElapsed &&
            !pending.current(browser.generation, boot, elapsed))
        require(offline == LoginRecovery.needsReauthentication(browser, browser.generation))
        if (expiredAt != null) {
            require(offline.revision == offlineRevision && elapsed >= expiredAt)
            return this
        }
        return OfflineReauthContinuation(attempt, lease, elapsed, offline.revision)
    }

    /** A positive result permits only this previously committed offline execution. */
    internal fun authorize(
        login: LoginIntent, state: AssignmentState, bootstrap: Bootstrap, keystoreThumbprint: String,
        boot: Int, elapsed: Long,
    ): Verified {
        bound(login)
        require(login.phase == LoginPhase.NEEDS_REAUTH && login.revision == offlineRevision)
        require(boot == lease.boot && elapsed in requireNotNull(expiredAt) until lease.deadlineElapsed)
        require(keystoreThumbprint == attempt.identity.keyThumbprint &&
            Identity.bootstrapAuthority(bootstrap) == attempt.identity.authority)
        val active = committedEnvelope(state)
        require(state.identity == attempt.identity && state.time == lease.time &&
            state.journal.activationGeneration == lease.activation && state.journal.maxRevision == lease.revision &&
            state.journal.epoch == lease.epoch && state.journal.floor == lease.floor &&
            Identity.hash(active.toByteArray(Charsets.UTF_8)) == lease.receipt)
        val window = lease.time.window(boot, elapsed)
        return Policy.verifyBound(active, bootstrap.roots, attempt.identity.deviceId, keystoreThumbprint, window.upperMs).also {
            val payload = it.payload
            require(payload.operation == "configure" && payload.notBeforeMs <= window.lowerMs &&
                payload.revision == lease.revision && payload.revision >= lease.floor && payload.securityEpoch == lease.epoch)
        }
    }

    fun permit(
        login: LoginIntent, state: AssignmentState, bootstrap: Bootstrap, keystoreThumbprint: String,
        boot: Int, elapsed: Long,
    ): AssignmentPermit {
        val verified = authorize(login, state, bootstrap, keystoreThumbprint, boot, elapsed)
        val remaining = verified.payload.offlineUntilMs - lease.time.window(boot, elapsed).upperMs
        val deadline = minOf(lease.deadlineElapsed, Math.addExact(elapsed, remaining))
        return AssignmentPermit(attempt.identity, lease.receipt, lease.activation, attempt.reauthRevision, false,
            boot, elapsed, deadline, verified, AssignmentPermit.OfflineCheckpoint(login.revision, login.protectedHash))
    }

    companion object {
        fun decode(raw: String): OfflineReauthContinuation {
            require(raw.toByteArray(Charsets.UTF_8).size <= 4096)
            val value = Canonical.json.decodeFromJsonElement<OfflineReauthContinuation>(Identity.objectJSON(raw))
            require(value.encode() == raw)
            return value
        }

        fun arm(
            previous: LoginIntent, state: AssignmentState, permit: AssignmentPermit,
            browser: LoginIntent, pending: Pending, boot: Int, elapsed: Long,
        ): OfflineReauthContinuation {
            require(LoginRecovery.refreshReplayExpired(previous, boot, elapsed) ||
                permit.offlineOnly && previous.phase == LoginPhase.NEEDS_REAUTH)
            val issued = permit.authorized(previous, state, boot, elapsed)
            require(committedEnvelope(state) == issued.envelope)
            val next = LoginRecovery.beginReauthentication(previous, previous.generation, boot, elapsed)
            require(browser == next.copy(protectedHash = browser.protectedHash) &&
                previous.protectedHash != browser.protectedHash)
            LoginRecovery.validate(browser)
            require(pending.startedElapsedMs >= 0 && pending.thumbprint == browser.thumbprint &&
                pending.current(browser.generation, boot, elapsed))
            val attempt = BrowserAttempt(checkNotNull(state.identity), browser.ownerTag, browser.keyAlias, browser.serviceId,
                browser.sessionGeneration, browser.reauthRevision, browser.revision, browser.protectedHash, pending.startedElapsedMs)
            val lease = OriginalLease(previous.policyHash, state.journal.activationGeneration, state.journal.maxRevision,
                state.journal.epoch, state.journal.floor, checkNotNull(state.time), boot, permit.deadlineElapsed)
            return OfflineReauthContinuation(attempt, lease)
        }

        private fun committedEnvelope(state: AssignmentState): String {
            val journal = state.journal
            require(journal.phase == "committed" && journal.active == journal.desired && journal.candidate == null &&
                state.applyBoot == -1 && state.applyDeadlineElapsed == 0L)
            return requireNotNull(journal.active)
        }
    }
}
