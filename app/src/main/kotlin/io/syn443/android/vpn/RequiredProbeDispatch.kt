package io.syn443.android.vpn

import java.util.concurrent.Executor
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicBoolean

/** Take admission before enqueueing, including time spent behind a retiring
 * worker. Cancelled in-flight checks retain their lease until the worker
 * returns. On destruction, shutdownNow returns only never-started tasks. */
internal class RequiredProbeDispatch private constructor(
    private val lease: ControllerAdmission.Recovery,
    private val work: () -> Unit,
) : Runnable {
    private val waiting = AtomicBoolean(true)

    override fun run() {
        if (!waiting.compareAndSet(true, false)) return
        try {
            work()
        } finally {
            lease.close()
        }
    }

    private fun abandon() {
        if (waiting.compareAndSet(true, false)) lease.close()
    }

    companion object {
        fun submit(admission: ControllerAdmission, queue: Executor, work: () -> Unit): Boolean {
            val task = RequiredProbeDispatch(admission.beginRecovery(), work)
            var submitted = false
            return try {
                queue.execute(task)
                submitted = true
                true
            } catch (_: RejectedExecutionException) {
                false
            } finally {
                if (!submitted) task.abandon()
            }
        }

        fun releaseUnstarted(dropped: List<Runnable>) {
            for (task in dropped) (task as? RequiredProbeDispatch)?.abandon()
        }
    }
}
