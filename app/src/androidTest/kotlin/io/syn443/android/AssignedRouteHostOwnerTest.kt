package io.syn443.android

import android.content.Intent
import android.os.Binder
import android.os.IBinder
import android.os.SystemClock
import io.syn443.android.vpn.AssignedRouteHostOwner
import io.syn443.android.vpn.AssignedRouteHostProjection
import io.syn443.android.vpn.AssignedRouteNativeHandle
import io.syn443.android.vpn.EngineHostService
import io.syn443.android.vpn.IAssignedRouteCheck
import io.syn443.android.vpn.IEngineHost
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/** Direct private engine capability only. Synthetic native handles and Binder
 * ownership do not establish signed-command admission or screen foreground. */
class AssignedRouteHostOwnerTest {
    private class Owner : IBinder by Binder() {
        var alive = true
        var listener: IBinder.DeathRecipient? = null
        override fun isBinderAlive() = alive
        override fun linkToDeath(recipient: IBinder.DeathRecipient, flags: Int) {
            check(alive && listener == null)
            listener = recipient
        }
        override fun unlinkToDeath(recipient: IBinder.DeathRecipient, flags: Int): Boolean {
            if (listener !== recipient) return false
            listener = null
            return true
        }
        fun die() { alive = false; listener?.binderDied() }
    }

    private class Native(private val id: String = "a".repeat(32)) : AssignedRouteNativeHandle {
        var starts = 0
        var cancels = 0
        var reads = 0
        var state = "ready"
        var onStart: () -> Unit = {}
        var onStatus: () -> Unit = {}
        var replacement: String? = null
        override fun start(): Boolean { starts++; onStart(); state = "running"; return true }
        override fun cancel() { cancels++; state = "cancelled" }
        override fun status(): String {
            reads++
            val value = replacement ?: JSONObject().put("request", id).put("state", state).also {
                if (state == "completed") it.put("sampledElapsedMs", 1100).put("checkPlan", plan())
            }.toString()
            onStatus()
            return value
        }
    }

    private class Fixture(val owner: Owner = Owner(), val native: Native = Native()) {
        var now = 1000L
        var current = true
        var sameUid = true
        var retired = 0
        val lease = AssignedRouteHostOwner(owner, "owned-profile", 7, 31_000,
            { current }, { retired++ }, { now }, { sameUid })
        fun prepare() = lease.prepare { native }
        fun capability(): IAssignedRouteCheck = IAssignedRouteCheck.Stub.asInterface(lease.asBinder())
    }

    @Test fun privateCapabilityStartsOnceAndReadsOnlyItsNativeRequest() {
        val fixture = Fixture()
        fixture.lease.use {
            assertTrue(fixture.prepare())
            assertEquals(0, fixture.native.starts)
            assertFalse(fixture.prepare())
            val capability = fixture.capability()
            assertEquals("running", JSONObject(capability.start()).getString("state"))
            capability.start()
            assertEquals(1, fixture.native.starts)
            fixture.now = 1200
            fixture.native.state = "completed"
            val status = JSONObject(capability.status())
            assertEquals(setOf("request", "state", "sampledElapsedMs", "checkPlan"), status.keys().asSequence().toSet())
            assertEquals("a".repeat(32), status.getString("request"))
            assertEquals("TRUE", status.getJSONObject("checkPlan").getString("outcome"))
            capability.cancel()
            assertEquals("cancelled", JSONObject(capability.status()).getString("state"))
            assertFalse(JSONObject(capability.status()).has("checkPlan"))
            assertEquals(1, fixture.native.cancels)
        }
    }

    @Test fun ownerDeathBeforeAndDuringPreparationCannotStartLateNativeHandle() {
        val before = Fixture()
        before.owner.die()
        var factories = 0
        assertFalse(before.lease.prepare { factories++; before.native })
        assertEquals(0, factories)
        val during = Fixture()
        assertFalse(during.lease.prepare { during.owner.die(); during.native })
        assertEquals(0, during.native.starts)
        assertEquals(1, during.native.cancels)
        assertNull(during.owner.listener)
        assertFalse(JSONObject(during.lease.status()).has("checkPlan"))
        val replaced = Fixture()
        assertFalse(replaced.lease.prepare { replaced.current = false; replaced.native })
        assertEquals(0, replaced.native.starts)
        assertEquals(1, replaced.native.cancels)
        assertNull(replaced.owner.listener)
    }

    @Test fun replayedOldOwnerDeathAndCancelCannotAffectReplacementCapability() {
        val old = Fixture()
        assertTrue(old.prepare())
        val staleDeath = requireNotNull(old.owner.listener)
        old.owner.die()
        val next = Fixture(native = Native("b".repeat(32)))
        next.lease.use {
            assertTrue(next.prepare())
            next.capability().start()
            staleDeath.binderDied()
            old.capability().cancel()
            assertEquals("running", JSONObject(next.capability().status()).getString("state"))
            assertEquals(0, next.native.cancels)
            assertEquals(1, old.retired)
        }
    }

    @Test fun foreignUidCannotStartReadOrCancelPrivateCapability() {
        val fixture = Fixture()
        fixture.lease.use {
            assertTrue(fixture.prepare())
            val reads = fixture.native.reads
            fixture.sameUid = false
            val capability = fixture.capability()
            assertEquals("unavailable", JSONObject(capability.start()).getString("state"))
            assertEquals(setOf("state"), JSONObject(capability.status()).keys().asSequence().toSet())
            capability.cancel()
            assertEquals(0, fixture.native.starts)
            assertEquals(0, fixture.native.cancels)
            assertEquals(reads, fixture.native.reads)
        }
    }

    @Test fun scopeLossBeforeStartAndAfterReadCannotPublishCurrentResult() {
        val before = Fixture()
        before.lease.use {
            assertTrue(before.prepare())
            before.current = false
            assertEquals("cancelled", JSONObject(before.capability().start()).getString("state"))
            assertEquals(0, before.native.starts)
        }
        val after = Fixture()
        after.lease.use {
            assertTrue(after.prepare())
            after.capability().start()
            after.now = 1200
            after.native.state = "completed"
            after.native.onStatus = { after.current = false }
            val status = JSONObject(after.capability().status())
            assertEquals("cancelled", status.getString("state"))
            assertFalse(status.has("checkPlan"))
            assertEquals(1, after.native.cancels)
        }
    }

    @Test fun originalBoottimeDeadlineIsBoundedAndCannotRenewOnReadback() {
        for (deadline in listOf(999L, 1000L, 31_001L, Long.MAX_VALUE)) {
            var factories = 0
            AssignedRouteHostOwner(Owner(), "owned-profile", 7, deadline, { true }, {}, { 1000 }, { true }).use {
                assertFalse(it.prepare { factories++; Native() })
                assertEquals(0, factories)
            }
        }
        assertTrue(AssignedRouteHostOwner.boundedDeadline(1000, 31_000))
        val fixture = Fixture()
        fixture.lease.use {
            assertTrue(fixture.prepare())
            fixture.now = 30_999
            assertEquals("ready", JSONObject(fixture.capability().status()).getString("state"))
            fixture.now = 31_000
            assertEquals("cancelled", JSONObject(fixture.capability().start()).getString("state"))
            assertEquals(0, fixture.native.starts)
            assertEquals(1, fixture.native.cancels)
        }
    }

    @Test fun closedProjectionRejectsForeignScopeMalformedAndExtraNativeData() {
        val valid = JSONObject().put("request", "a".repeat(32)).put("state", "completed")
            .put("sampledElapsedMs", 1100).put("checkPlan", plan()).toString()
        fun decode(raw: String) = AssignedRouteHostProjection.decode(raw, "a".repeat(32), "owned-profile", 7, 1000, 1200)
        assertEquals("completed", decode(valid).getString("state"))
        assertEquals(setOf("request", "state"), decode(valid.replace("completed", "running")).keys().asSequence().toSet())
        val invalid = listOf(
            valid.replace("a".repeat(32), "b".repeat(32)),
            valid.replace("owned-profile", "foreign-profile"),
            valid.replace("\"revision\":7", "\"revision\":8"),
            valid.replace("\"revision\":7", "\"revision\":7.0"),
            valid.replace("\"sampledElapsedMs\":1100", "\"sampledElapsedMs\":1201"),
            valid.replace("\"ok\"", "\"arbitrary_native_text\""),
            valid.dropLast(1) + ",\"target\":\"private.example.invalid\"}",
            valid.dropLast(1) + ",\"request\":\"${"a".repeat(32)}\"}",
            " ".repeat(4097),
        )
        for (raw in invalid) assertTrue(runCatching { decode(raw) }.isFailure)
        val duplicated = JSONObject(valid)
        duplicated.getJSONObject("checkPlan").getJSONArray("leaves").put(leaf())
        assertTrue(runCatching { decode(duplicated.toString()) }.isFailure)
    }

    @Test fun nativeFailureRetiresOnlyItsHandleWithoutAnEngineRestartCallback() {
        val fixture = Fixture()
        fixture.lease.use {
            assertTrue(fixture.prepare())
            fixture.native.onStart = { error("synthetic native refusal") }
            assertEquals("unavailable", JSONObject(fixture.capability().start()).getString("state"))
            assertEquals(1, fixture.native.cancels)
            assertEquals(1, fixture.retired)
        }
        val malformed = Fixture()
        malformed.lease.use {
            assertTrue(malformed.prepare())
            malformed.native.replacement = "{\"state\":\"completed\"}"
            assertEquals("unavailable", JSONObject(malformed.capability().status()).getString("state"))
            assertEquals(1, malformed.native.cancels)
        }
    }

    @Test fun actualPrivateHostStubRefusesWithoutAReadyEngineAndStartsNoService() {
        // Direct stub only: no service start/bind, TUN, provider, network or Go.
        val service = EngineHostService()
        val host = IEngineHost.Stub.asInterface(service.onBind(Intent()))
        assertNull(host.prepareAssignedRouteCheck("synthetic-session", Binder(), "owned", "owned-profile", 7,
            SystemClock.elapsedRealtime() + 1000))
    }

    @Test fun cancellationDoesNotWaitForABlockedNativeStartOrPublishItsLateResult() {
        val fixture = Fixture()
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val returned = AtomicReference<String?>()
        assertTrue(fixture.prepare())
        fixture.native.onStart = { entered.countDown(); check(release.await(5, TimeUnit.SECONDS)) }
        val worker = Thread { returned.set(fixture.capability().start()) }
        worker.start()
        try {
            assertTrue(entered.await(2, TimeUnit.SECONDS))
            fixture.current = false
            fixture.lease.close()
            assertEquals(1, fixture.native.cancels)
            assertTrue(worker.isAlive)
        } finally {
            release.countDown()
            worker.join(2000)
            fixture.lease.close()
        }
        assertFalse(worker.isAlive)
        assertEquals("cancelled", JSONObject(requireNotNull(returned.get())).getString("state"))
    }

    companion object {
        private fun leaf() = JSONObject().put("id", "a").put("outcome", "TRUE").put("code", "ok")
        private fun plan() = JSONObject().put("id", "owned-profile").put("revision", 7).put("outcome", "TRUE")
            .put("leaves", JSONArray().put(leaf()))
    }
}
