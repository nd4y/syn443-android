package io.syn443.android

import io.syn443.android.vpn.AdaptiveHandoff
import io.syn443.android.vpn.AddressedStaticHandoff
import java.util.UUID
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AddressedStaticHandoffTest {
    private fun route() = JSONObject().put("id", "route-1").put("outbound", "exit")
        .put("checks", JSONArray().put(JSONObject().put("method", "tcp").put("target", "192.0.2.1:443")))

    private fun envelope(deadline: Any = 2_000L): JSONObject {
        val check = JSONObject().put("request", UUID.randomUUID().toString()).put("routes", JSONArray().put(route()))
        return JSONObject().put("kind", "addressed-static").put("check", check).put(AdaptiveHandoff.DEADLINE, deadline)
    }

    private fun payload(frame: JSONObject, now: Long = 1_000L): String? {
        val raw = frame.toString()
        return AddressedStaticHandoff.payload(raw, JSONObject(raw), now)
    }

    @Test fun addressedStaticStartRequiresABoundedHandoffAndALiveLeaseAtDispatch() {
        val frame = envelope()
        assertEquals(frame.getJSONObject("check").toString(), payload(frame))
        assertEquals(frame.getJSONObject("check").toString(), payload(frame, 2_000L))
        assertNull(payload(frame, 999L))
        assertNull(payload(frame, 2_001L))
        assertNull(payload(frame, -1L))
        assertTrue(AddressedStaticHandoff.allowed(frame, 1_000L, 2_000L, 2_001L))
        assertTrue(AddressedStaticHandoff.allowed(frame, 1_000L, 2_000L, 0L))
        assertFalse(AddressedStaticHandoff.allowed(frame, 1_000L, 2_000L, 2_000L))
        assertFalse(AddressedStaticHandoff.allowed(frame, 1_000L, 2_001L, 0L))
        assertFalse(AddressedStaticHandoff.allowed(frame, 1_500L, 1_499L, 0L))
        val lateBoot = envelope(4_000_000_000L)
        assertEquals(lateBoot.getJSONObject("check").toString(), payload(lateBoot, 3_999_999_000L))
        for (value in listOf("2000", 2_000.5, JSONObject.NULL, true, Long.MAX_VALUE)) {
            assertNull(payload(envelope(value)))
        }
    }

    @Test fun addressedStaticStartUnwrapsExactlyOneCanonicalOrdinaryRoute() {
        assertNull(payload(envelope().put("kind", "mixed-static")))
        assertNull(payload(envelope().put("cancelStaticRouteRequest", UUID.randomUUID().toString())))
        assertNull(payload(envelope().apply { remove(AdaptiveHandoff.DEADLINE) }))
        assertNull(payload(envelope().put("check", "opaque")))
        assertNull(payload(envelope().apply { getJSONObject("check").put("request", "route-1") }))
        assertNull(payload(envelope().apply { getJSONObject("check").put("unexpected", false) }))
        assertNull(payload(envelope().apply { getJSONObject("check").put("routes", JSONArray()) }))
        assertNull(payload(envelope().apply { getJSONObject("check").getJSONArray("routes").put(route()) }))
        val frame = envelope()
        val check = frame.getJSONObject("check")
        val route = check.getJSONArray("routes").getJSONObject(0)
        route.put("profile", JSONObject().put("id", "primary"))
        assertNull(payload(frame)) // Profiles and legacy checks cannot be combined.
        route.remove("checks")
        assertEquals(check.toString(), payload(frame))
        val duplicate = frame.toString().dropLast(1) + ",\"kind\":\"addressed-static\"}"
        assertNull(AddressedStaticHandoff.payload(duplicate, frame, 1_000L))
    }

    @Test fun addressedStaticBudgetAppliesToTheUtf8BodyWithoutEnvelopeOverhead() {
        val frame = envelope()
        val check = frame.getJSONObject("check")
        val probe = check.getJSONArray("routes").getJSONObject(0).getJSONArray("checks").getJSONObject(0)
        probe.put("target", "é")
        val room = AddressedStaticHandoff.MAX_BODY - check.toString().toByteArray(Charsets.UTF_8).size
        // Isolate byte accounting. The native runner still validates probe semantics.
        probe.put("target", "é" + "x".repeat(room))
        assertTrue(frame.toString().length <= AddressedStaticHandoff.MAX_FRAME)
        assertEquals(check.toString(), payload(frame))
        probe.put("target", probe.getString("target") + "x")
        assertNull(payload(frame))
    }
}
