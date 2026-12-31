package io.syn443.android.vpn

import android.os.ParcelFileDescriptor
import android.os.SystemClock
import io.syn443.host.NativeDispatchOwner.DispatchReceipt
import io.syn443.recovery.LocalTrialLifecycle.Phase

/** A confirmed handoff owned by the service worker. It may keep an opaque
 * grant and one verified copy, never a UI callback, a login payload, an
 * engine handle, or the preflight request from the earlier review. */
internal class LocalTrialServiceRun private constructor(
    val controller: Controller,
    val original: DispatchReceipt,
    val session: LocalTrialSession<DispatchReceipt>,
    val candidate: LocalTrialCandidate<DispatchReceipt>,
    private val grant: LocalTrialServiceGrant,
) : AutoCloseable {
    /** This identity is shared with the controller only. It stays valid
     * across both native retirements. Permission to try a path is separate
     * from the independently verified authority to restore the baseline. */
    class Controller(
        val service: TunnelService,
        val generation: Long,
        val progress: LocalTrialProgress? = null,
    ) {
        fun attached() = service.trialControllerAttached(this)

        fun frame(
            saved: LocalTrialJournal.Binding, grant: LocalTrialServiceGrant?, prepaid: RunningTrialDispatch? = null,
        ) = LoginController.get(service).localTrialFrame(saved, generation, grant,
            { service.localTrialPoint(this, saved.verifiedWindow.restoreDeadlineMs, prepaid) }, ::attached)

        fun inspect(journal: LocalTrialJournal): LocalTrialRestart.Result<DispatchReceipt> =
            LocalTrialRestart.inspect(journal, { entry ->
                LoginController.get(service).awaitTrialAssignment(entry, generation, ::attached)
            }) { saved -> frame(saved, null) }
    }

    val hash: String get() = grant.permit.candidateContentHash
    fun live() = controller.attached() && grant.current(SystemClock.elapsedRealtime())

    internal fun runningFrame(transport: RunningTrialDispatch) =
        controller.frame(grant.original, grant, transport)

    /** Stop only the temporary capability. The session can still authorize
     * an ordinary restore after cancellation, expiry or network loss. */
    override fun close() {
        candidate.close()
        grant.close()
    }

    override fun toString() = "LocalTrialServiceRun([redacted])"

    companion object {
        /** Called only after the second explicit action and fresh delivery.
         * The caller owns input, and must keep the original engine running
         * until this returns a confirmed session on the controller worker. */
        fun begin(
            controller: Controller, admin: AdminTrialAccess, prepared: LocalTrialPrepared,
            input: ParcelFileDescriptor, consent: Boolean,
        ): LocalTrialServiceRun? {
            LocalTrialPreflight.worker()
            if (!consent || !controller.attached() || !prepared.available(admin)) return null
            val service = controller.service
            val signal = LocalTrialLaunchSignal.capture(input, prepared.original.verifiedWindow.trialDeadlineMs)
                ?: return null
            var accepted = false
            try {
                fun receiving() = controller.attached() && signal.current() && prepared.available(admin)
                val running = service.captureLocalTrialRuntime(::receiving) ?: return null
                if (running.generation != controller.generation) return null
                val grant = LoginController.get(service).pinLocalTrial(prepared, admin, running, signal) ?: return null
                // Do not keep the offer alive while reading the journal,
                // sending an HTTPS request or waiting for the controller.
                val copy = LocalTrialHandoffSlot<LocalTrialBytes>().use { slot ->
                    val copied = prepared.borrow(admin, running) {
                        check(running.owner.generation == controller.generation && receiving())
                        slot.put(checkNotNull(LocalTrialBytes.copyOf(it, grant.permit.candidateContentHash)))
                    }
                    if (copied != true) return null
                    slot.take() ?: return null
                }
                val result = copy.use {
                    if (!controller.attached() || !admin.current()) return null
                    confirm(controller, grant, running.owner, admin, copy)
                } ?: return null
                accepted = true
                return result
            } finally {
                if (!accepted) signal.close()
            }
        }

        // Keep the frame reader and the ongoing veto outside the scope
        // capturing the retiring runtime, the offer or admin operation.
        private fun verifier(controller: Controller, grant: LocalTrialServiceGrant) =
            { controller.frame(grant.original, grant) }

        private fun veto(controller: Controller, grant: LocalTrialServiceGrant) =
            { controller.attached() && grant.current(SystemClock.elapsedRealtime()) }

        private fun confirm(
            controller: Controller, grant: LocalTrialServiceGrant, original: DispatchReceipt,
            admin: AdminTrialAccess, copy: LocalTrialBytes,
        ): LocalTrialServiceRun? {
            val current = veto(controller, grant)
            if (!current()) return null
            val journal = LocalTrialJournal.open(controller.service) ?: return null
            val frame = verifier(controller, grant)
            if (frame().owner !== original || !current()) return null
            return copy.borrow { bytes ->
                val trial = checkNotNull(LocalTrialSession.reviewAgain(journal, grant.permit, bytes, grant.original, frame))
                var accepted = false
                var candidate: LocalTrialCandidate<DispatchReceipt>? = null
                try {
                    check(grant.covers(trial.journalBinding) && current() && admin.current())
                    fun reviewing() = current() && admin.current()
                    val proof = checkNotNull(trial.runPreflight(bytes, controller.service, ::reviewing))
                    check(reviewing() && frame().owner === original)
                    val held = checkNotNull(LocalTrialCandidate.claim(trial, proof, bytes, reviewing(), current))
                    candidate = held
                    check(trial.phase == Phase.RETIRING && trial.end == null && reviewing() &&
                        frame().owner === original && trial.tick() == Phase.RETIRING && trial.end == null)
                    LocalTrialServiceRun(controller, original, trial, held, grant).also { accepted = true }
                } finally {
                    if (!accepted) {
                        candidate?.close()
                        check(trial.stop())
                    }
                }
            }
        }
    }
}
