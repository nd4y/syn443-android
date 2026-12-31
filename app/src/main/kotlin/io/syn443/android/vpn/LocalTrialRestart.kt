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

    /** Both the unlocked provider and a sticky service can be first. Only the
     * submission is serialized. No provider or login lock is held while a
     * trial worker waits for the local publication. */
    class Startup(submit: () -> Unit) {
        private val submission = lazy(LazyThreadSafetyMode.SYNCHRONIZED, submit)
        private val done = java.util.concurrent.CountDownLatch(1)
        fun begin() = submission.value
        fun settled() = done.countDown()
        fun await(durationMs: Long): Boolean {
            require(durationMs in 1L..200L)
            begin()
            return done.await(durationMs, java.util.concurrent.TimeUnit.MILLISECONDS)
        }
    }

    /** Waiting does not grant restoration. It only avoids classifying the
     * controller's empty, process-local cache before the startup login worker
     * has republished its saved assignment. Never wait beyond the original
     * authenticated deadline, including after a suspend or a lost Stop race. */
    fun awaitAssignment(
        entry: LocalTrialJournal.Entry, current: () -> Boolean,
        boot: () -> Int, elapsed: () -> Long, await: (Long) -> Boolean,
    ): Boolean {
        LocalTrialPreflight.worker()
        if (entry.record != Record.CANDIDATE_CLAIMED) return false
        val window = entry.binding.verifiedWindow
        val deadline = window.restoreDeadlineMs
        if (deadline !in 1L..TrustedTime.MAX || entry.lastElapsedMs !in window.observedElapsedMs until deadline)
            return false
        var previous = entry.lastElapsedMs
        var finished = false
        while (true) {
            if (Thread.currentThread().isInterrupted || !current() || boot() != window.boot) return false
            val now = elapsed()
            if (now !in previous until deadline) return false
            if (finished) return true
            previous = now
            finished = await(minOf(200L, deadline - now))
            if (!finished && elapsed() <= now) return false
        }
    }

    fun <O : Any> inspect(
        journal: LocalTrialJournal,
        published: (LocalTrialJournal.Entry) -> Boolean = { true },
        fresh: (LocalTrialJournal.Binding) -> LocalTrialSession.Frame<O>,
    ): Result<O> {
        try {
            LocalTrialPreflight.worker()
            if (Thread.currentThread().isInterrupted) return Blocked
            val before = journal.read()
            if (Thread.currentThread().isInterrupted) return Blocked
            if (before == null || before.record == Record.CLOSED) return Empty
            if (before.record != Record.CANDIDATE_CLAIMED || !published(before) ||
                Thread.currentThread().isInterrupted || journal.read() != before) return Blocked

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
