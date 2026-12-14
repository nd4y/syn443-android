package io.syn443.android

import io.syn443.android.vpn.AdaptiveHandoff
import io.syn443.android.vpn.AdaptiveStartAdmission
import io.syn443.android.vpn.ControllerAdmission
import io.syn443.android.vpn.ManagedAdaptiveRoutes
import io.syn443.android.vpn.OverlaySnapshot
import io.syn443.android.vpn.PeerStartGate
import io.syn443.android.vpn.RequiredProbeDispatch
import io.syn443.android.vpn.RouteSnapshot
import io.syn443.decision.AdaptiveProbeBudget
import io.syn443.decision.NetworkMode
import io.syn443.policy.Policy
import io.syn443.recovery.RouteScope
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.Executor

/** Virtual time and synthetic host reports. No controller singleton, live
 * device storage, native worker, SDK, network or radio is used. */
class HandoverContentionTest {
    /** Only persistence and delivery are simulated. Reopen the same checkpoint
     * for each operation and leave all spacing, quotas and prepayment to the
     * production budget. A callback may cross a handover after its charge. */
    private class Journal : AdaptiveStartAdmission {
        var now = 1_000L
        var saved = AdaptiveProbeBudget().checkpoint()
            private set
        private var callback: (() -> Unit)? = null
        val waiting get() = callback != null
        private fun reopen(at: Long) = AdaptiveProbeBudget.restore(saved, at, sameBoot = true)
        override fun currentTimeMs() = now
        override fun invalidated() = saved.clockSealed
        override fun routineCadence(groupCount: Int) = reopen(now).routineCadence(groupCount)
        override fun canStart(nowMs: Long, routine: Boolean) = !waiting && reopen(nowMs).canStart(nowMs, routine)

        override fun request(nowMs: Long, routine: Boolean, callback: (AdaptiveStartAdmission.Result) -> Unit): Boolean {
            if (waiting) return false
            assertEquals(now, nowMs)
            val budget = reopen(nowMs)
            val latest = nowMs + AdaptiveProbeBudget.MAX_HANDOFF_MS
            val allowed = budget.reserve(nowMs, routine, latest)
            saved = budget.checkpoint()
            this.callback = {
                // Every late callback in this test is still timely and paid.
                // Dropping it must follow from cancellation or owner change.
                assertTrue(allowed && now in nowMs..latest)
                callback(AdaptiveStartAdmission.Result(allowed, now, latest))
            }
            return true
        }

        fun deliver() {
            val work = checkNotNull(callback)
            callback = null
            work()
        }
    }

    @Test fun cancelledPeerAndRouteStartsKeepTheirDebtAndLeaveRecoveryCapacity() {
        val raw = ManagedAdaptiveRoutesFairnessTest().config(choices = 1)
        val journal = Journal()
        val routes = checkNotNull(ManagedAdaptiveRoutes.read(raw) { journal })
        var owner = RouteScope(1, 2, 3, "synthetic-handover", Policy.hash(raw))
        val handler = ArrayDeque<Runnable>()
        val admission = ControllerAdmission()
        val required = ArrayDeque<Runnable>()
        val worker = Executor { required.addLast(it) }
        val peers = PeerStartGate(journal, journal::currentTimeMs) { handler.addLast(it); true }
        val tickets = mutableListOf<Long>()
        val starts = mutableListOf<JSONObject>()
        val commands = mutableListOf<JSONObject>()
        val dispatch: (String) -> Unit = { commands.add(JSONObject(JSONObject(it).getString("commandJson"))) }

        fun status() = JSONObject().put("request", "").put("running", false)
            .put("nativeEpoch", owner.network).put("scope", Policy.hash("native-" + owner.network))
            .put("policyScope", JSONObject(routes.controlFrame()).getString("scope"))
            .put("ready", true).put("group", "").put("hops", JSONArray()).put("code", "idle")
            .put("elapsedMs", 0).put("probeMs", 0).put("receipt", "")
            .put("groupSelected", false).put("workAgeMs", 0)
        fun ready() = RouteSnapshot.readAt(true, true, owner, journal.now).getBoolean("requiredReady")
        fun bind() {
            RouteSnapshot.owner(owner)
            routes.bind(owner, NetworkMode.WIFI, 1)
            routes.report(status(), journal.now, dispatch)
            OverlaySnapshot.update(NetBirdReportFixture.overlay(total = 1).toString(), owner.intent, owner.network)
            assertFalse(ready())
        }
        fun changeNetwork() {
            admission.cancelReports()
            peers.invalidate()
            OverlaySnapshot.clear()
            owner = owner.copy(network = owner.network + 1)
            bind()
        }
        fun queuePeer() {
            val displayed = owner
            assertTrue(peers.request(journal.now, { owner == displayed },
                { OverlaySnapshot.acceptsPeerStart(displayed.intent, displayed.network) }) { tickets.add(it) })
            assertEquals(1, handler.size)
        }
        fun search() {
            val captured = owner
            routes.tickBudgeted(journal.now, false, false, { owner == captured }) { frame, latest ->
                val envelope = JSONObject(frame)
                assertTrue(AdaptiveHandoff.allowed(envelope, journal.now))
                assertEquals(latest, envelope.getLong(AdaptiveHandoff.DEADLINE))
                val cmd = JSONObject(envelope.getString("commandJson"))
                assertEquals("start", cmd.getString("command"))
                assertEquals(captured.network, cmd.getLong("nativeEpoch"))
                starts.add(cmd)
            }
        }
        fun completeSearch() {
            val previous = starts.size
            journal.now += 100
            journal.deliver()
            assertEquals(previous + 1, starts.size)
            assertFalse(ready())
            val start = starts.last()
            fun result(code: String) = status().put("request", start.getString("request"))
                .put("group", start.getString("group")).put("hops", start.getJSONArray("hops"))
                .put("code", code).put("probeMs", 20)
            val receipt = Policy.hash(start.getString("request"))
            journal.now += 100
            routes.report(result("verified").put("receipt", receipt), journal.now, dispatch)
            val commit = commands.single()
            assertEquals("commit", commit.getString("command"))
            assertEquals(receipt, commit.getString("receipt"))
            commands.clear()
            assertFalse(ready())
            routes.report(result("selected").put("receipt", receipt).put("groupSelected", true)
                .put("selectionToken", starts.size.toLong()), journal.now, dispatch)
            assertTrue(ready())
        }

        try {
            RouteSnapshot.configure(raw, owner.config)
            bind()
            search()
            completeSearch()

            // Queue both taps. The manual path check prepays first. Cancelling
            // it before receipt delivery cannot donate that start to a peer.
            assertTrue(routes.requestGroupCheck(owner, "managed-00", manual = true))
            val ticket = RouteSnapshot.view(JSONObject().put("desiredOn", true).put("engineActive", true)
                .put("generation", owner.intent).put("networkEpoch", owner.network)
                .put("configRevision", owner.config), includeManual = true)
                .getJSONObject("adaptiveManual").getString("ticket")
            journal.now = 7_000L
            queuePeer()
            search()
            assertTrue(journal.waiting)
            handler.removeFirst().run()
            journal.now += 100
            assertTrue(routes.cancelManual(owner, ticket, journal.now, dispatch))
            assertFalse(RouteSnapshot.canCancelAdaptiveManual(owner.intent, ticket))
            journal.deliver()
            assertTrue(commands.isEmpty() && tickets.isEmpty())
            assertEquals(1, starts.size)
            assertTrue(ready())

            // Four single-use host claims, then a peer receipt invalidated by
            // a handover. The in-memory journal survives every owner change.
            repeat(4) { step ->
                journal.now = 13_000L + 6_000L * step
                queuePeer()
                handler.removeFirst().run()
                journal.now += 100
                journal.deliver()
                assertEquals(step + 1, tickets.size)
                assertTrue(peers.claim(tickets.last()))
                assertFalse(peers.claim(tickets.last()))
            }
            journal.now = 37_000L
            val report = checkNotNull(admission.reportTicket())
            var cancellations = 0
            assertTrue(admission.startReport(report) { cancellations++ })
            queuePeer()
            handler.removeFirst().run()
            assertTrue(journal.waiting)
            val charged = journal.saved
            // A required check preempts the active upload on submission, even
            // before handover cancellation and before its worker gets a turn.
            assertTrue(RequiredProbeDispatch.submit(admission, worker) {
                assertNull(admission.reportTicket())
                assertFalse(admission.current(report))
                journal.deliver() // old peer receipt arrives during the retiring check
            })
            assertEquals(1, cancellations)
            assertFalse(admission.current(report))
            journal.now += 100
            changeNetwork()
            assertEquals(1, cancellations)
            admission.finishReport(report)
            assertNull(admission.reportTicket())
            // No actual health I/O. Deliver synthetic route callbacks while a
            // replacement health check still owns the reporting fence.
            assertTrue(RequiredProbeDispatch.submit(admission, worker) {
                assertNull(admission.reportTicket())
                completeSearch()
                assertNull(admission.reportTicket())
            })
            required.removeFirst().run()
            assertSame(charged, journal.saved)
            assertNull(admission.reportTicket())
            assertEquals(4, tickets.size)
            assertFalse(peers.claim(38_000L))
            assertEquals(6, journal.saved.entries.count { it.routine })
            journal.now = 42_999L
            search()
            assertFalse(journal.waiting)
            journal.now = 43_000L
            assertFalse(journal.canStart(journal.now, true))
            assertTrue(journal.canStart(journal.now, false))
            queuePeer()
            handler.removeFirst().run()
            assertFalse(journal.waiting)
            search()
            assertTrue(journal.waiting)
            required.removeFirst().run()
            assertTrue(required.isEmpty())
            assertEquals(8, journal.saved.entries.size)
            assertEquals(2, journal.saved.entries.count { !it.routine })
            val replacement = checkNotNull(admission.reportTicket())
            assertTrue(admission.startReport(replacement) { cancellations++ })
            admission.finishReport(report) // a late duplicate completion cannot release the successor
            assertFalse(admission.current(report))
            assertTrue(admission.current(replacement))
            assertNull(admission.reportTicket())

            // Even recovery must wait for the first prepaid start to age out.
            // Rebind again during its valid storage receipt, before handoff.
            journal.now = 49_000L
            changeNetwork()
            assertEquals(2, cancellations)
            assertFalse(admission.current(replacement))
            assertNull(admission.reportTicket())
            admission.finishReport(replacement)
            assertNotNull(admission.reportTicket())
            journal.now = 61_999L
            search()
            assertFalse(journal.waiting)
            journal.now = 62_000L
            search()
            assertTrue(journal.waiting)
            journal.now += 100
            changeNetwork()
            journal.deliver()
            assertFalse(ready())
            assertEquals(2, starts.size)
            assertTrue(commands.isEmpty())
            assertFalse(journal.canStart(journal.now, false))

            // At the next boundary both classes are eligible. The actual
            // required-route search takes the shared slot before the queued
            // peer handler runs, then completes under the replacement epoch.
            journal.now = 68_000L
            assertTrue(journal.canStart(journal.now, true))
            queuePeer()
            search()
            assertTrue(journal.waiting)
            handler.removeFirst().run()
            completeSearch()
            assertEquals(4, tickets.size)
            assertEquals(3, starts.size)
            assertFalse(routes.requiresRetirement())
            assertTrue(handler.isEmpty() && !journal.waiting && commands.isEmpty())
        } finally {
            OverlaySnapshot.clear()
            RouteSnapshot.owner(null)
            RouteSnapshot.configure(null, "")
        }
    }
}
