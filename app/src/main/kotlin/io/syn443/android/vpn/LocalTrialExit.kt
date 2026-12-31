package io.syn443.android.vpn

import io.syn443.recovery.LocalTrialLifecycle.End
import io.syn443.recovery.LocalTrialLifecycle.Phase
import io.syn443.recovery.LocalTrialLifecycle.Report

/** Run on the serial service worker only after the native exit proof. The
 * worker may have finished dispatch or observed a loss while drain ran. */
internal object LocalTrialExit {
    enum class Next { CANDIDATE, RESTORE, BLOCK }

    fun <O : Any> after(
        session: LocalTrialSession<O>, exit: O?, original: Boolean, dispatched: Boolean,
        fenced: Boolean, exited: Boolean, released: Boolean,
    ): Next {
        LocalTrialPreflight.worker()
        if (!fenced || !exited || !released ||
            original && (dispatched || session.wasTrialDispatched) ||
            !original && dispatched != session.wasTrialDispatched) return Next.BLOCK
        if (original) {
            if (session.phase != Phase.RETIRING || (exit == null) != (session.end == End.INTERRUPTED) ||
                !session.released(exit, fenced, exited, released)) return Next.BLOCK
        } else {
            if (exit == null) return Next.BLOCK
            when (session.phase) {
                Phase.TESTING -> {
                    if (!dispatched) return Next.BLOCK
                    // A READY check may never have completed. A missing owner
                    // retires the candidate before its exact receipt is freed.
                    session.report(exit, Report.CANDIDATE_FAILED)
                    if (!session.released(exit, fenced, exited, released)) return Next.BLOCK
                }
                Phase.RETIRING -> {
                    if (!dispatched || !session.released(exit, fenced, exited, released)) return Next.BLOCK
                }
                Phase.CANDIDATE_ARMED -> {
                    if (dispatched) return Next.BLOCK
                    session.cancel()
                }
                Phase.RESTORE_PENDING -> if (dispatched) return Next.BLOCK
                else -> return Next.BLOCK
            }
        }
        return when (session.tick()) {
            Phase.CANDIDATE_ARMED -> if (original && exit != null) Next.CANDIDATE else Next.BLOCK
            Phase.RESTORE_PENDING -> if (session.takeRestoreTransition()) Next.RESTORE else Next.BLOCK
            else -> Next.BLOCK
        }
    }
}
