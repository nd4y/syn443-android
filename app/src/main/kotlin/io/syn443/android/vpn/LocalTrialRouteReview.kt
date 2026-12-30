package io.syn443.android.vpn

import android.content.Context
import android.os.SystemClock
import io.syn443.host.NativeDispatchOwner.DispatchReceipt
import io.syn443.identity.AdminLayerOwnership
import io.syn443.identity.Identity
import io.syn443.identity.LocalTrialIntent
import io.syn443.identity.LocalTrialWitness
import io.syn443.identity.TimeWindow
import io.syn443.identity.TrustedTime
import io.syn443.recovery.Checkpoint
import io.syn443.recovery.LocalTrialLifecycle.Record

/** All anchors must agree at the same instant. Keep the largest upper
 * bound so a newer observation can shorten a lease but never extend one. */
internal class LocalTrialClock(private val session: TrustedTime) {
    private var last = session.elapsedMs

    fun sample(at: Long, admin: TrustedTime, server: TrustedTime? = null): TimeWindow {
        require(at >= last)
        val a = session.window(session.boot, at)
        val b = admin.window(session.boot, at)
        val c = server?.window(session.boot, at) ?: a
        val lower = maxOf(a.lowerMs, b.lowerMs, c.lowerMs)
        require(lower <= minOf(a.upperMs, b.upperMs, c.upperMs))
        val upper = maxOf(a.upperMs, b.upperMs, c.upperMs)
        require(upper - lower <= 51_000)
        last = at
        return TimeWindow(lower, upper)
    }
}

/** An explicit, read-only path check. Only a Boolean may leave the login
 * worker. In particular there is no candidate, confirmation, publication
 * or acknowledgement in the administrative mailbox. */
internal object LocalTrialRouteReview {
    fun checkPath(context: Context, admin: AdminTrialAccess): Boolean {
        LocalTrialPreflight.worker()
        if (!admin.current()) return false
        val login = LoginController.get(context)
        return LocalTrialHandoff<LocalTrialLogin>(SystemClock::elapsedRealtime).run(
            admin::current, login::withLocalTrialLogin,
        ) { device, attached ->
            LocalTrialPreflight.worker()
            fun held() = attached() && device.current() && admin.current()
            if (!held()) return@run false
            val generation = StateStore.get(context).checkpoint().generation
            val service = LifecycleAccess.localRouteOwner(generation) ?: return@run false
            val running = service.captureLocalTrialRuntime(::held) ?: return@run false
            if (running.generation != generation || running.boot != device.boot ||
                running.journal != device.journal || !held()) return@run false
            Attempt(context, admin, device, running, service, ::held).verify()
        }
    }

    private class Attempt(
        private val context: Context,
        private val admin: AdminTrialAccess,
        private val device: LocalTrialLogin,
        private val running: LocalTrialRuntime,
        private val service: TunnelService,
        private val held: () -> Boolean,
    ) {
        private val clock = LocalTrialClock(device.session.time)
        private val session = device.session
        private val api = device.protocol
        private val journal = LocalTrialJournal(context)
        private val started = SystemClock.elapsedRealtime()

        /** No storage or Binder calls here, including at a proof retry. */
        private fun current() = held() && running.current() &&
            LifecycleAccess.localRouteOwner(running.generation) === service

        private fun fence(boot: Int, at: Long) {
            require(boot == device.boot && at in started until running.leaseDeadlineMs && current())
        }

        private fun time(owner: AdminLayerOwnership) = TrustedTime(
            owner.bootCount, owner.observedElapsedMs, owner.time.lowerMs, owner.time.upperMs)

        private class Sample(val owner: AdminLayerOwnership, val checkpoint: Checkpoint,
                           val at: Long, val time: TimeWindow)

        /** Storage, Keystore, system VPN permission and the physical underlay
         * are checked only on the worker, on both sides of each request. */
        private fun sample(server: TrustedTime? = null): Sample {
            check(current())
            val before = clock.sample(SystemClock.elapsedRealtime(), time(admin.ownership()), server)
            check(device.confirmed(before.lowerMs, before.upperMs) && running.confirmed())
            val checkpoint = checkNotNull(LocalTrialDeviceIntent.current(context, device, running.generation))
            val prior = journal.read()
            val owner = admin.ownership()
            val at = SystemClock.elapsedRealtime()
            val now = clock.sample(at, time(owner), server)
            require(prior == null || prior.record == Record.CLOSED && before.lowerMs >= prior.binding.restoreUntilMs &&
                device.boot >= prior.binding.verifiedWindow.boot &&
                (device.boot != prior.binding.verifiedWindow.boot || at >= prior.binding.verifiedWindow.restoreDeadlineMs))
            fence(device.boot, at)
            return Sample(owner, checkpoint, at, now)
        }

        fun verify(): Boolean {
            val installed = device.installed
            val trust = LocalTrialWitness.InstalledBootstrap(installed.floor.serviceId, installed.floor.revision,
                installed.floor.hash, installed.anchorHash, installed.serviceAuthority)
            val initial = sample()
            val intentHash = LocalTrialDeviceIntent.hash(device, initial.checkpoint)
            val intent = LocalTrialIntent.create(admin.preview.preview, initial.owner, Identity.random(), Identity.random(),
                session, device.bootstrap, device.journal, trust, initial.time)
            check(admin.preview.claim() && current())
            val receipt = api.witnessLocalTrial(session, device.scope, intent.witness, ::fence)
            sample(receipt.time)
            val admission = admin.admit(intent, receipt) { owner, window ->
                owner.bootCount == device.boot && owner.time == window && owner.observedElapsedMs >= started &&
                    owner.observedElapsedMs < running.leaseDeadlineMs && current()
            }
            // One fresh proof for each operation. A missing or pending
            // server result does not authorize another admission or delivery.
            val beforeReview = sample(receipt.time)
            val inspection = api.inspectLocalTrial(session, device.scope, admission,
                { check(current()); beforeReview.owner }, { check(current()); device.journal }, ::fence)
            val beforeDelivery = sample(receipt.time)
            var deliveryTime: TrustedTime? = null
            val checked = api.readReviewedLocalTrial(session, device.scope, inspection,
                { check(current()); beforeDelivery.owner }, { check(current()); device.journal }, ::fence
            ) { permit, binding, bytes, observed ->
                deliveryTime = observed
                fun frame(): LocalTrialSession.Frame<DispatchReceipt> {
                    val live = sample(observed)
                    require(LocalTrialDeviceIntent.hash(device, live.checkpoint) == intentHash)
                    val evidence = LocalTrialPreflight.Evidence(device.bootstrap, installed.anchor, installed.floor,
                        installed.descriptor, device.journal, live.checkpoint, running.generation,
                        System.currentTimeMillis(), running.leaseDeadlineMs, running.baselineHash)
                    val baseline = LocalTrialSession.Baseline(permit.baselineEnvelopeHash, running.baselineHash,
                        device.journal.maxRevision, running.requiredCount, intentHash)
                    return LocalTrialSession.Frame(device.boot, running.networkEpoch, live.at, true,
                        running.owner, baseline, binding, live.time.lowerMs, live.time.upperMs, evidence)
                }
                val trial = checkNotNull(LocalTrialSession.review(journal, permit, bytes, ::frame))
                try {
                    trial.runPreflight(bytes, service, ::current) != null && current()
                } finally {
                    // REVIEW has no transition claim. Never persist the candidate.
                    check(trial.stop())
                }
            }
            if (!checked) return false
            val last = sample(checkNotNull(deliveryTime))
            return last.time.upperMs < inspection.trialUntilMs &&
                LocalTrialDeviceIntent.hash(device, last.checkpoint) == intentHash && current()
        }
    }
}
