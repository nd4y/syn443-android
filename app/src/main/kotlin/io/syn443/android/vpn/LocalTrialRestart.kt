package io.syn443.android.vpn

import io.syn443.policy.TrustedTime
import io.syn443.recovery.LocalTrialLifecycle.End
import io.syn443.recovery.LocalTrialLifecycle.Phase
import io.syn443.recovery.LocalTrialLifecycle.Record

/** Read-only classification after controller process loss. Only the dispatcher
 * can subsequently prove exit, release the native identity and claim a restore. */
internal object LocalTrialRestart {
    sealed interface Result<out O : Any>
    data object Empty : Result<Nothing>
    data object Blocked : Result<Nothing>
    class Pending<O : Any>(val session: LocalTrialSession<O>) : Result<O> {
        override fun toString() = "LocalTrialRestart.Pending([redacted])"
    }

    fun <O : Any> inspect(
        journal: LocalTrialJournal,
        fresh: (LocalTrialJournal.Binding) -> LocalTrialSession.Frame<O>,
    ): Result<O> {
        try {
            LocalTrialPreflight.worker()
            if (Thread.currentThread().isInterrupted) return Blocked
            val before = journal.read()
            if (Thread.currentThread().isInterrupted) return Blocked
            if (before == null || before.record == Record.CLOSED) return Empty
            if (before.record != Record.CANDIDATE_CLAIMED) return Blocked

            val saved = before.binding
            var inspecting = true
            val session = LocalTrialSession.interrupted(journal) {
                // This callback stays with the session. A later baseline
                // dispatch must be allowed to present its own new receipt.
                val frame = fresh(saved)
                if (inspecting) {
                    val window = saved.verifiedWindow
                    check(frame.owner == null && window.restoreDeadlineMs <= TrustedTime.MAX &&
                        frame.elapsedMs in before.lastElapsedMs until window.restoreDeadlineMs &&
                        window.restoreDeadlineMs - window.trialDeadlineMs == saved.restoreUntilMs - saved.trialUntilMs &&
                        frame.upperMs >= saved.restoreUntilMs - (window.restoreDeadlineMs - frame.elapsedMs))
                }
                frame
            } ?: return Blocked
            inspecting = false
            // The independent baseline read can block. Fence a concurrent
            // consumer by comparing the full authenticated entry afterwards.
            // Neither tick nor stop is safe here: both may close a claim.
            if (session.journalBinding != saved || session.end != End.INTERRUPTED || session.phase != Phase.RETIRING ||
                Thread.currentThread().isInterrupted || journal.read() != before || Thread.currentThread().isInterrupted)
                return Blocked
            return Pending(session)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            return Blocked
        } catch (_: Exception) {
            return Blocked
        }
    }
}
