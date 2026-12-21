package io.syn443.android

import io.syn443.android.vpn.RoutePollTask
import io.syn443.host.RouteReportWindow
import java.util.UUID
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RoutePollTaskTest {
    private val owner = Any()
    private val key = UUID.randomUUID().toString()
    private fun command(id: String) = JSONObject().put("cancelStaticRouteRequest", id).toString()
    private fun status(id: String = key, running: Any = true) =
        JSONObject().put("request", id).put("running", running)

    private fun poll(id: String = key, epoch: Long? = 7L) =
        object : RoutePollTask<Any>(owner, "session", epoch, id, 100L) {
            override fun run() = Unit
        }

    @Test fun addressedCancellationOnlyExaminesTheExactActiveStaticOwner() {
        val task = poll()
        val other = UUID.randomUUID().toString()
        var reads = 0
        fun accepts(
            raw: String, active: RoutePollTask<Any> = task, session: String = "session",
            runtime: Any = owner, epoch: Long = 7L,
        ) = active.canCancel(raw, runtime, session, epoch, { reads++; status().toString() }, { 105L })

        assertFalse(accepts(command(other)))
        assertFalse(accepts(command(key), poll(other)))
        assertFalse(accepts(command(key), session = "replacement"))
        assertFalse(accepts(command(key), runtime = Any()))
        assertFalse(accepts(command(key), epoch = 8L))
        assertFalse(accepts(command(key), poll(epoch = null))) // mixed-static
        assertFalse(accepts(command("route-1"), poll("route-1")))
        assertFalse(accepts(JSONObject(command(key)).put("kind", "adaptive").toString()))
        assertFalse(accepts(command(other).dropLast(1) + "," + command(key).drop(1)))
        assertEquals(0, reads)
        assertTrue(accepts(command(key)))
        assertEquals(1, reads)
    }

    @Test fun lateCancellationPreservesTerminalReportAndRejectsExpiredOrUnknownState() {
        val task = poll()
        fun accepts(raw: String?, now: Long = 150L) =
            task.canCancel(command(key), owner, "session", 7L, { raw }, { now })
        assertEquals(RouteReportWindow.Decision.PUBLISH_AND_POLL, task.observe(status(), 120L))
        assertFalse(accepts(null))
        assertFalse(accepts("{"))
        assertFalse(accepts(status(running = "true").toString()))
        assertFalse(accepts(status(UUID.randomUUID().toString()).toString()))
        val terminal = status(running = false)
        assertFalse(accepts(terminal.toString()))
        assertEquals(RouteReportWindow.Decision.PUBLISH_FINAL, task.observe(terminal, 160L))
        assertFalse(accepts(status().toString(), 170L))
        assertFalse(poll().canCancel(command(key), owner, "session", 7L, { status().toString() },
            { 100L + RouteReportWindow.MAX_AGE_MS }))
    }
}
