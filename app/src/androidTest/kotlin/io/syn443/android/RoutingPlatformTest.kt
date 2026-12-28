package io.syn443.android

import android.system.OsConstants
import bridge.Bridge
import bridge.Protector
import bridge.RoutingPlatform
import io.syn443.android.vpn.EngineHostService
import io.syn443.android.vpn.IEngineHost
import io.syn443.android.vpn.RouteOwnerLookup
import io.syn443.android.vpn.RouteWifiSample
import org.json.JSONArray
import org.junit.Assert.*
import org.junit.Test

class RoutingPlatformTest {
    @Test fun connectionOwnerUsesOriginalTupleAndNeverResolvesNames() {
        var calls = 0
        for (ip in listOf(OsConstants.IPPROTO_TCP, OsConstants.IPPROTO_UDP)) {
            val result = RouteOwnerLookup.find(ip, "192.0.2.1", 1, "192.0.2.2", 65535) { actual, local, remote ->
                calls++
                assertEquals(ip, actual)
                assertEquals("192.0.2.1", local.address.hostAddress)
                assertEquals(1, local.port)
                assertEquals("192.0.2.2", remote.address.hostAddress)
                assertEquals(65535, remote.port)
                12017
            }
            assertEquals(12017, result)
        }
        assertEquals(2, calls)
        fun denied(protocol: Int, address: String, port: Int) =
            RouteOwnerLookup.find(protocol, "192.0.2.1", 10, address, port) { _, _, _ -> throw AssertionError("invalid tuple dispatched") }
        assertEquals(-1, denied(1, "192.0.2.2", 53))
        assertEquals(-1, denied(6, "resolver.example", 53))
        assertEquals(-1, denied(17, "192.0.2.2", 65536))
        assertEquals(-1, denied(17, "192.0.2.2", 0))
        assertEquals(-1, RouteOwnerLookup.find(6, "2001:db8::1", 1, "2001:db8::2", 2) { _, _, _ ->
            throw SecurityException()
        })
    }

    @Test fun onlySelectedWifiCanRefreshOrClearAnExactMatch() {
        val sample = RouteWifiSample(7)
        assertFalse(sample.update(8, "Other"))
        assertEquals("", sample.current(0))
        assertTrue(sample.update(7, "\" Lab, A \""))
        assertEquals(" Lab, A ", sample.current(0))
        assertFalse(sample.toString().contains("Lab"))
        assertFalse(sample.update(7, " Lab, A "))
        assertTrue(sample.update(7, " lab, A "))
        assertTrue(sample.update(7, "<unknown ssid>"))
        assertEquals("", sample.current(0))
        assertTrue(sample.update(7, "Second"))
        assertFalse(sample.update(8, null))
        assertEquals("Second", sample.current(0))
        assertTrue(sample.update(7, null))
        sample.retire()
        assertFalse(sample.update(7, "late"))
        assertEquals("", sample.current(0))
    }

    @Test fun packagedBridgeRequestsNetworkIdentityOnStartupAndHandover() {
        val snapshots = mutableListOf<String>()
        val source = object : RoutingPlatform {
            override fun ownerUid(protocol: Int, source: String, sourcePort: Int, destination: String, destinationPort: Int) = -1
            override fun networkState(name: String, index: Int, includeWifi: Boolean): String {
                assertTrue(includeWifi)
                snapshots.add(name + index)
                return if (index == 1) "wifi\nLab" else "cellular"
            }
        }
        val protector = object : Protector {
            override fun protect(socket: Int) { fail("unexpected network operation") }
            override fun exchangeDNS(query: ByteArray): ByteArray = error("unexpected DNS")
            override fun physicalInterfaces(): String = ""
        }
        val config = """{"log":{"disabled":true},"outbounds":[{"type":"direct","tag":"out"},
            {"type":"direct","tag":"alternate"},{"type":"selector","tag":"private-group","outbounds":["out","alternate"]}],
            "route":{"auto_detect_interface":true,"final":"out","rules":[
                {"network_type":"wifi","wifi_ssid":["Lab"],"user_id":[10023],"outbound":"out"}]},
            "dns":{"servers":[{"type":"local","tag":"physical"}],"final":"physical"}}"""
        val runtime = Bridge.newRoutedRuntime(config, "", 0, protector, source, "first", 1, 0L, true)
        try {
            runtime.start()
            val initial = runtime.localGroups()
            assertFalse(initial.contains("private-group"))
            assertEquals(2, JSONArray(initial).getJSONObject(0).getInt("index"))
            assertEquals(0, JSONArray(initial).getJSONObject(0).getInt("selected"))
            assertFalse(runtime.selectLocalGroup(2, 2))
            assertTrue(runtime.selectLocalGroup(2, 1))
            assertEquals(1, JSONArray(runtime.localGroups()).getJSONObject(0).getInt("selected"))
            runtime.refreshRouteIdentity()
            runtime.updateNetwork("second", 2)
            assertEquals(listOf("first1", "first1", "second2"), snapshots)
            assertEquals(1, JSONArray(runtime.localGroups()).getJSONObject(0).getInt("udp"))
            runtime.cancel()
            assertEquals("[]", runtime.localGroups())
            assertFalse(runtime.selectLocalGroup(2, 0))
        } finally {
            runtime.close()
        }
    }

    @Test fun inactiveBinderDoesNotGrantLocalGroupControl() {
        val host = IEngineHost.Stub.asInterface(EngineHostService().onBind(android.content.Intent()))
        assertEquals("[]", host.localGroups("inactive"))
        assertEquals("", host.localActivity("inactive"))
        assertFalse(host.selectLocalGroup("inactive", 0, 0))
    }
}
