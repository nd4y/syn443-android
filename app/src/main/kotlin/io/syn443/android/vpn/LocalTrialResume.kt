package io.syn443.android.vpn

import io.syn443.recovery.LocalTrialLifecycle.Record

/** Retire only the claim inspected as Blocked. Success never authorizes a start.
 * The caller must retain exclusive ownership, prove native exit and keep the
 * same intent durably fenced for explicit resume throughout this operation. */
internal object LocalTrialResume {
    fun closeBlocked(
        journal: LocalTrialJournal, expected: LocalTrialJournal.Entry?, blocked: () -> Boolean,
    ): Boolean {
        if (expected == null || expected.record == Record.CLOSED) return false
        val worker = Thread.currentThread()
        fun current() = !worker.isInterrupted && blocked() && !worker.isInterrupted
        return try {
            LocalTrialPreflight.worker()
            // Verify lastElapsedMs too. A claim cannot change it without a
            // transition to a different record or a new non-overlapping binding.
            // close compares both under the journal lock and verifies readback.
            current() && journal.read() == expected && current() &&
                journal.close(expected.binding, expected.record) && current()
        } catch (_: InterruptedException) {
            worker.interrupt()
            false
        } catch (_: Exception) {
            false
        }
    }
}
