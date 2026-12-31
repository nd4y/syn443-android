package io.syn443.android

import android.net.InetAddresses
import android.os.ParcelFileDescriptor
import android.util.AtomicFile
import androidx.test.platform.app.InstrumentationRegistry
import bridge.Bridge
import bridge.Protector
import bridge.RoutingPlatform
import io.syn443.android.vpn.openRouteRecord
import io.syn443.android.vpn.LocalRoutePlan
import io.syn443.android.vpn.LocalGroupCommit
import io.syn443.android.vpn.LocalRouteReadback
import io.syn443.android.vpn.LocalMeshMaterial
import io.syn443.android.vpn.LocalSelectorState
import io.syn443.android.vpn.NetBirdWifiRoutes
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec
import org.junit.Rule
import org.junit.rules.TemporaryFolder
import io.syn443.android.vpn.RouteSnapshot
import java.io.File
import java.util.Base64
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

// Do not include an unexpected controller payload or a peer identifier in failure logs.
internal fun checkMeshPreview(value: JSONObject?, cellular: String, registration: String) {
    val summary = checkNotNull(value)
    check(summary.keys().asSequence().toSet() == setOf("wifi", "cellular", "registration"))
    check(summary.opt("wifi") == "direct" && summary.opt("cellular") == cellular)
    check(summary.opt("registration") == registration)
}

class LocalRoutePlanTest {
    private val root = File("/test-app/private")
    private fun array(vararg values: Any) = JSONArray(values.toList())
    private fun key(seed: Int) = Base64.getEncoder().encodeToString(ByteArray(32) { (it + seed).toByte() })
    private fun local(last: Int) = listOf(10, 250, 0, last).joinToString(".")
    private fun node(type: String, tag: String) = JSONObject().put("type", type).put("tag", tag)

    internal fun document(cellularExit: String = "pool"): JSONObject {
        val wifi = JSONObject().put("network_type", array("wifi")).put("protocol", array("netbird")).put("outbound", "lan")
        val mobile = JSONObject().put("network_type", array("cellular")).put("protocol", array("netbird")).put("outbound", cellularExit)
        val overlay = node("netbird", "mesh").put("hostname", "test-device").put("connection_mode", "routing")
            .put("setup_key", UUID(1, 2).toString()).put("management_url", "https://management.example.invalid")
            .put("routing_rules", array(wifi, mobile))
        fun hop(id: Int) = node("vless", "hop$id").put("server", "192.0.2.$id").put("server_port", 443)
            .put("tls", JSONObject().put("enabled", true).put("server_name", "proxy.example.invalid"))
            .put("uuid", UUID(2, id.toLong()).toString()).put("packet_encoding", "")
        val outer = hop(1).put("detour", "pool").put("transport", JSONObject().put("type", "ws")
            .put("path", "/example").put("headers", JSONObject().put("Host", "ws.example.invalid")))
        val pool = node("urltest", "pool").put("outbounds", array("hop2", "hop3"))
            .put("url", "https://probe.example.invalid/ok").put("udp_url", "udp://192.0.2.53:53?name=probe.example.invalid")
            .put("interval", "3m").put("idle_timeout", "3m").put("tolerance", 100)
        val selector = node("selector", "pick").put("outbounds", array("pool", "lan")).put("default", "pool")
        val peer = JSONObject().put("address", "192.0.2.98").put("port", 51820)
            .put("public_key", key(2)).put("pre_shared_key", key(3)).put("persistent_keepalive_interval", 25)
            .put("allowed_ips", array("0.0.0.0/0", "::/0"))
        val tunnel = node("wireguard", "home").put("detour", "pool").put("private_key", key(1)).put("mtu", 1420)
            .put("address", array("198.51.100.1/24")).put("peers", array(peer))
        val tun = node("tun", "tun-in").put("auto_route", true).put("strict_route", true)
            .put("address", array(local(1) + "/28")).put("stack", "gvisor").put("mtu", 1500)
            .put("endpoint_independent_nat", true)
        val pin = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32) { it.toByte() })
        val proof = JSONObject().put("hostname", "home.example.invalid").put("address", local(10))
            .put("spkiSha256", pin).put("port", 443)
        val options = JSONObject().put("version", 1).put("source_sha256", "a".repeat(64)).put("tun", tun)
            .put("metered", false).put("block_inbound", true).put("home_mode", "ssid").put("proof", proof)
            .put("applications", array(JSONObject().put("index", 6).put("packages", array("example.one", "example.two"))))
        fun host() = JSONObject().put("domain", array("device.example.invalid"))
        fun lan() = host().put("wifi_ssid", array("Example")).put("network_type", array("wifi"))
        val rules = array(JSONObject().put("action", "sniff").put("inbound", array("tun-in")),
            JSONObject().put("action", "hijack-dns").put("port", array(53)), wifi, mobile,
            lan().put("outbound", "lan"), host().put("outbound", "home"),
            JSONObject().put("user_id", array(12001)).put("outbound", "pick"),
            JSONObject().put("rule_set", array("list")).put("outbound", "pick"))
        val remote = node("remote", "list").put("format", "binary").put("download_detour", "hop1")
            .put("url", "https://rules.example.invalid/example.srs").put("update_interval", "24h")
        val route = JSONObject().put("rules", rules).put("rule_set", array(remote)).put("auto_detect_interface", true)
            .put("concurrent_dial", false).put("override_android_vpn", true)
        val servers = array(JSONObject().put("tag", "physical").put("address", "local").put("detour", "lan"),
            node("udp", "inner").put("server", "198.51.100.53").put("server_port", 53).put("detour", "home"),
            node("netbird", "overlay").put("outbound", "mesh"))
        val dns = JSONObject().put("servers", servers).put("final", "physical").put("independent_cache", true)
            .put("reverse_mapping", true).put("rules", array(lan().put("server", "physical"), host().put("server", "inner"),
                JSONObject().put("domain_suffix", array("mesh.example.invalid")).put("server", "overlay")))
        return JSONObject().put("outbounds", array(outer, pool, hop(2), hop(3), overlay, node("direct", "lan"), selector))
            .put("local_routes", options).put("endpoints", array(tunnel)).put("route", route).put("dns", dns)
    }

    private fun plan() = LocalRoutePlan.parse(document().toString())
    private fun LocalRoutePlan.view(cellular: Boolean = false, verified: Boolean = false) =
        render(root, cellular, verified, resolve({ 12001 }))

    @Test fun liveActivityMapsRenderedRulesToTheOriginalDocument() {
        val p = plan().home("tls")
        var origins = intArrayOf()
        p.render(root, false, false, p.resolve({ null })) { origins = it }
        assertEquals(listOf(0, 1, 2, 3, 5, 7), origins.toList())
        fun row(rule: Int, outbound: Int, tcp: Int, udp: Int) = JSONObject()
            .put("rule", rule).put("outbound", outbound).put("tcp", tcp).put("udp", udp)
        fun snapshot(vararg rows: JSONObject) =
            JSONObject().put("rules", origins.size).put("flows", JSONArray(rows.toList())).toString()
        val empty = requireNotNull(p.activity(origins, snapshot()))
        assertEquals(0, empty.length())
        assertTrue(LocalRouteReadback(JSONArray(), empty).active)
        assertFalse(LocalRouteReadback(JSONArray(), null).active)
        val wire = snapshot(row(-1, 0, 1, 0), row(4, 7, 0, 2), row(5, 6, 3, Int.MAX_VALUE))
        val view = requireNotNull(p.activity(origins, wire))
        assertEquals(3, view.length())
        val expected = listOf(Triple(-1, "default", "vless"), Triple(5, "domain", "wireguard"),
            Triple(7, "set", "selector"))
        expected.forEachIndexed { index, (id, match, kind) ->
            val item = view.getJSONObject(index)
            assertEquals(setOf("rule", "match", "kind", "tcp", "udp", "outbound"), item.keys().asSequence().toSet())
            assertEquals(id, item.getInt("rule"))
            assertEquals(match, item.getString("match"))
            assertEquals(kind, item.getString("kind"))
        }
        assertEquals(Int.MAX_VALUE, view.getJSONObject(2).getInt("udp"))
        assertEquals(7, view.getJSONObject(1).getInt("outbound"))
        p.render(root, false, true, p.resolve({ 12001 })) { origins = it }
        assertEquals((0..7).toList(), origins.toList())
        assertEquals(null, p.activity(origins, wire))
        val restored = requireNotNull(p.activity(origins, snapshot(row(4, 5, 1, 0), row(6, 6, 1, 0), row(7, 6, 2, 1))))
        assertEquals("wifi", restored.getJSONObject(0).getString("match"))
        assertEquals("app", restored.getJSONObject(1).getString("match"))
        assertFalse(restored.toString().contains("12001"))
        assertFalse(restored.toString().contains("Example"))
        assertFalse(restored.toString().contains("pick"))
        assertFalse(p.describe().has("activity"))
    }

    @Test fun liveActivityRejectsMismatchedOrUnboundedNativeReads() {
        val plan = plan()
        val mapping = (0..7).toList().toIntArray()
        val row = """{"rule":6,"outbound":6,"tcp":1,"udp":0}"""
        fun wire(value: String) = """{"rules":8,"flows":[$value]}"""
        val valid = wire(row)
        assertEquals(1, plan.activity(mapping, valid)?.length())
        val bad = listOf(row.replace("6,", "3,"), row.replace(":6,", ":-2,"),
            row.replace("outbound\":6", "outbound\":5"), row.replace("outbound\":6", "outbound\":8"),
            row.replace("rule\":6", "rule\":0"), row.replace("rule\":6", "rule\":8"),
            row.replace(":1,", ":0,"), row.replace(":1,", ":2147483648,"),
            row.replace(":1,", ":-1,"), row.replace(":1,", ":\"1\","),
            row.replace(":1,", ":1,\"tcp\":2,"), row.replace(":1,", ":1,\"label\":\"forbidden\","),
            "$row,$row", row.replace(":1,", ":1.0,"))
        for (invalid in bad) assertEquals(null, plan.activity(mapping, wire(invalid)))
        for (invalid in listOf("", "[]", " ".repeat(65_537), valid + valid,
            valid.replace("8,", "7,"), valid.replace("8,", "8,\"raw\":1,"))) {
            assertEquals(null, plan.activity(mapping, invalid))
        }
        assertEquals(null, plan.activity(intArrayOf(0, 1, 2, 3, 4, 5, 7, 6), valid))
        assertEquals(null, plan.activity(intArrayOf(0, 1, 2, 3, 4, 5, 6, 6), valid))
        assertThrows(IllegalArgumentException::class.java) {
            io.syn443.android.vpn.LocalRouteDocument.decode("""{"rule":-1}""")
        }
    }

    @Test fun localSnapshotIncludesTunnelAndHidesPrivateLabels() {
        val source = document()
        val endpoint = "Тестовый туннель 🛰"
        val selector = "Тестовый выбор"
        source.getJSONArray("endpoints").getJSONObject(0).put("tag", endpoint)
        source.getJSONArray("outbounds").getJSONObject(6).put("tag", selector)
        val route = source.getJSONObject("route")
        val rules = route.getJSONArray("rules")
        rules.getJSONObject(5).put("outbound", endpoint)
        for (i in 6..7) rules.getJSONObject(i).put("outbound", selector)
        source.getJSONObject("dns").getJSONArray("servers").getJSONObject(1).put("detour", endpoint)
        val status = JSONObject().put("desiredOn", false).put("engineActive", false)
        fun configure() {
            val checked = LocalRoutePlan.parse(source.toString())
            RouteSnapshot.configure(checked.raw, checked.digest)
            status.put("configRevision", checked.digest)
        }
        RouteSnapshot.owner(null)
        try {
            configure()
            for (ownStatus in listOf(false, true)) {
                val report = RouteSnapshot.view(status, includeManual = ownStatus,
                    includeIngressDependencies = ownStatus, includeStability = ownStatus)
                assertFalse(report.toString().contains(endpoint) || report.toString().contains(selector))
                val rows = report.getJSONArray("routes")
                assertEquals(8, rows.length())
                for (i in 0 until rows.length()) {
                    val row = rows.getJSONObject(i)
                    assertEquals("route-" + (i + 1), row.getString("id"))
                    assertEquals(row.getString("id"), row.getString("label"))
                    assertFalse(row.getBoolean("configured"))
                }
                assertEquals(1, rows.getJSONObject(0).getInt("routingRules"))
                assertEquals(2, rows.getJSONObject(6).getInt("routingRules"))
                val tunnel = rows.getJSONObject(7)
                assertEquals("wireguard", tunnel.getString("type"))
                assertEquals(1, tunnel.getInt("routingRules"))
                assertEquals(array("route-8", "route-2").toString(), tunnel.getJSONArray("chain").toString())
            }
            route.put("final", endpoint)
            configure()
            val changed = RouteSnapshot.view(status).getJSONArray("routes")
            assertEquals(0, changed.getJSONObject(0).getInt("routingRules"))
            assertEquals(2, changed.getJSONObject(7).getInt("routingRules"))

            val ordinary = JSONObject().put("outbounds", array(node("direct", "standard"))).toString()
            RouteSnapshot.configure(ordinary, LocalRoutePlan.sha256(ordinary))
            val original = RouteSnapshot.view(status).getJSONArray("routes")
            assertEquals(1, original.length())
            assertEquals("standard", original.getJSONObject(0).getString("label"))
            assertEquals(0, original.getJSONObject(0).getInt("routingRules"))
        } finally {
            RouteSnapshot.owner(null)
            RouteSnapshot.configure(null, "")
        }
    }

    @Test fun preparedTransferReachesPackagedEngineOnBothNetworks() {
        val args = InstrumentationRegistry.getArguments()
        val encoded = requireNotNull(args.getString("syn443PreparedRoute"))
        val digest = requireNotNull(args.getString("syn443PreparedRouteDigest"))
        require(encoded.length in 2..10923)
        val bytes = Base64.getUrlDecoder().decode(encoded)
        require(bytes.size in 1..8192 && Base64.getUrlEncoder().withoutPadding().encodeToString(bytes) == encoded)
        val raw = bytes.decodeToString(throwOnInvalidSequence = true)
        val imported = LocalRoutePlan.parse(raw)
        assertTrue(imported.digest == digest)
        imported.requireExternalRegistration()
        assertTrue(imported.hasHome && imported.homeMode == "ssid" && imported.proof == null)
        assertEquals(local(1), imported.tun.address)
        assertEquals(local(2), imported.tun.dns)
        assertEquals(1500, imported.tun.mtu)
        val owners = mapOf("example.app" to 12000, "example.game" to 12001)
        val queried = mutableListOf<String>()
        val ids = imported.resolve({ queried.add(it); owners[it] }, importing = true)
        assertEquals(listOf("example.app", "example.game", "example.absent"), queried)
        assertEquals(mapOf(6 to setOf(12000, 12001)), ids)
        assertThrows(LocalRoutePlan.PackageMismatch::class.java) {
            imported.resolve({ if (it == "example.game") 12002 else owners[it] }, importing = true)
        }

        val source = JSONObject(raw)
        val registration = source.mesh().getString("setup_key")
        val material = LocalMeshMaterial.fromStorage(LocalMeshMaterial.prepare(imported, null).encoded())
        assertTrue(material.hasMesh && !material.enrolled)
        assertFalse(material.document.contains(registration))
        val stored = LocalRoutePlan.parse(material.document)
        assertThrows(IllegalArgumentException::class.java) { stored.requireExternalRegistration() }
        val plan = material.effective(stored) { error("unexpected legacy selection") }
        val preview = plan.describe().toString()
        assertFalse(listOf(registration, "new-peer", "example.app", "example.invalid").any { it in preview })
        val positions = plan.positions()
        assertEquals(2, positions.length())
        assertEquals(1, positions.getInt("6"))
        assertEquals(1, positions.getInt("7"))

        val calls = AtomicInteger()
        val protector = object : Protector {
            override fun protect(socket: Int) { calls.incrementAndGet(); error("unexpected socket") }
            override fun exchangeDNS(query: ByteArray): ByteArray { calls.incrementAndGet(); error("unexpected DNS") }
            override fun physicalInterfaces(): String { calls.incrementAndGet(); return "" }
        }
        for (mobile in listOf(false, true)) {
            val directory = folder.newFolder()
            var order = intArrayOf()
            val rendered = plan.render(directory, mobile, false, plan.resolve(owners::get)) { order = it }
            assertTrue(order.contentEquals(IntArray(8) { it }))
            assertFalse(rendered.has("local_routes") || rendered.has("experimental"))
            val route = rendered.getJSONObject("route")
            assertEquals("exit", route.getString("final"))
            val rules = route.getJSONArray("rules")
            assertEquals(8, rules.length())
            assertTrue(rules.toString() == source.getJSONObject("route").getJSONArray("rules").toString())
            assertEquals("[12000,12001]", rules.getJSONObject(6).getJSONArray("user_id").toString())
            assertEquals("pick", rules.getJSONObject(6).getString("outbound"))
            assertEquals("mesh", rules.getJSONObject(7).getString("outbound"))
            assertEquals("mesh.example.invalid", rules.getJSONObject(7).getJSONArray("domain_suffix").getString(0))
            val outputs = rendered.getJSONArray("outbounds")
            assertEquals(listOf("hop1", "pool", "hop2", "hop3", "mesh", "lan", "pick", "exit"),
                (0 until outputs.length()).map { outputs.getJSONObject(it).getString("tag") })
            assertEquals("lan", outputs.getJSONObject(6).getString("default"))
            assertEquals("pick", outputs.getJSONObject(7).getString("default"))
            val dns = rendered.getJSONObject("dns")
            assertEquals("physical", dns.getString("final"))
            assertEquals(listOf("physical", "inner", "overlay"), dns.getJSONArray("rules").let { rows ->
                (0 until rows.length()).map { rows.getJSONObject(it).getString("server") }
            })
            assertTrue(dns.getJSONArray("rules").toString() == source.getJSONObject("dns").getJSONArray("rules").toString())
            val servers = dns.getJSONArray("servers")
            assertFalse(servers.getJSONObject(0).has("detour"))
            assertEquals("home", servers.getJSONObject(1).getString("detour"))
            assertEquals("mesh", servers.getJSONObject(2).getString("outbound"))
            val tunnel = rendered.getJSONArray("endpoints").getJSONObject(0)
            assertEquals("home", tunnel.getString("tag"))
            assertEquals("pool", tunnel.getString("detour"))
            val mesh = rendered.mesh()
            assertEquals("new-peer", mesh.getString("hostname"))
            assertEquals(if (mobile) "vless" else "direct", mesh.getString("connection_mode"))
            assertEquals(if (mobile) "pool" else "", mesh.optString("detour"))
            assertFalse(mesh.has("setup_key") || mesh.has("routing_rules") || mesh.has("local_registration"))
            material.attach(rendered)
            assertTrue(mesh.getString("setup_key") == registration)

            // Construct the packaged engine only. No TUN, peer enrollment or URLTest probe may start.
            val routing = object : RoutingPlatform {
                override fun ownerUid(protocol: Int, source: String, sourcePort: Int, destination: String, destinationPort: Int): Int {
                    calls.incrementAndGet()
                    return -1
                }
                override fun networkState(name: String, index: Int, includeWifi: Boolean) =
                    if (mobile) "cellular" else if (includeWifi) "wifi\nExample" else "wifi"
            }
            ParcelFileDescriptor.open(File("/dev/null"), ParcelFileDescriptor.MODE_READ_WRITE).use { fd ->
                val runtime = Bridge.newRoutedRuntime(
                    rendered.toString(), "", fd.fd, protector, routing, "fixture", 1, 0L, true,
                )
                try {
                    assertTrue(runtime.localGroups() == "[]")
                    assertTrue(runtime.localActivity().isEmpty())
                    assertFalse(runtime.selectLocalGroup(6, 0))
                } finally {
                    runtime.close()
                }
            }
            assertEquals(0, calls.get())
        }
    }

    @Test fun preservesOrderAndBothPaths() {
        val timeout = "direct_ice_timeout_seconds"
        val source = document()
        val p = LocalRoutePlan.parse(source.toString())
        assertEquals(local(1), p.tun.address)
        assertEquals(local(2), p.tun.dns)
        assertEquals(1500, p.tun.mtu)
        assertFalse(p.tun.metered)
        for (mobile in listOf(false, true)) {
            val value = p.view(cellular = mobile)
            assertFalse(value.has("local_routes"))
            assertEquals(source.getJSONObject("route").toString(), value.getJSONObject("route").toString())
            assertEquals("hop1", value.getJSONArray("outbounds").getJSONObject(0).getString("tag"))
            val mesh = value.getJSONArray("outbounds").getJSONObject(4)
            assertEquals(if (mobile) "vless" else "direct", mesh.getString("connection_mode"))
            assertEquals(if (mobile) "pool" else "", mesh.optString("detour"))
            assertFalse(mesh.has("routing_rules"))
            assertFalse(mesh.has(timeout)) // Omission leaves the SDK default in effect.
            assertTrue(mesh.getString("state_directory").startsWith(root.path + "/netbird/"))
            assertFalse(value.getJSONObject("experimental").has("clash_api"))
            assertFalse(value.getJSONObject("dns").getJSONArray("servers").getJSONObject(0).has("detour"))
        }
        assertFalse(p.describe().toString().contains("example.invalid"))
        assertEquals(source.toString(), p.raw)

        val namespace = p.view().mesh().getString("local_namespace")
        val receipt = proof(namespace, false)
        val spent = source.mesh().getString("setup_key")
        var saved = LocalMeshMaterial.prepare(p, null).confirmed(receipt.toString())
        for (seconds in listOf(2, 8, 30)) {
            // Neither the old setup key nor a different one may replace an enrolled identity.
            val offered = if (seconds == 2) spent else UUID(3, seconds.toLong()).toString()
            val updated = document().also { it.mesh().put(timeout, seconds).put("setup_key", offered) }
            val plan = LocalRoutePlan.parse(updated.toString())
            val stored = LocalMeshMaterial.prepare(plan, saved).encoded()
            assertFalse(stored.contains(spent) || stored.contains(offered))
            saved = LocalMeshMaterial.fromStorage(stored)
            assertTrue(saved.enrolled)
            val restored = LocalRoutePlan.parse(saved.document)
            for (mobile in listOf(false, true, false)) {
                val config = restored.view(cellular = mobile)
                saved.attach(config)
                val mesh = config.mesh()
                if (mobile) assertFalse(mesh.has(timeout)) else assertEquals(seconds, mesh.get(timeout))
                assertEquals(if (mobile) "vless" else "direct", mesh.getString("connection_mode"))
                assertEquals(if (mobile) "pool" else "", mesh.optString("detour"))
                assertEquals(namespace, mesh.getString("local_namespace"))
                assertFalse(mesh.has("setup_key"))
                assertTrue(mesh.opt("local_identity_evidence") == receipt.getString("identityEvidence"))
            }
        }

        // Test the original JSON tokens before JSONObject can coerce 8.0 to an integer.
        val template = document().also { it.mesh().put(timeout, "ice-value") }.toString()
        for (invalid in listOf("0", "1", "31", "8.0", "8e0", "2.5", "\"8\"", "true", "null", "[]", "{}")) {
            assertThrows(IllegalArgumentException::class.java) {
                LocalRoutePlan.parse(template.replace("\"ice-value\"", invalid))
            }
        }
    }

    private fun meshSelectorDocument() = document().also {
        it.getJSONArray("outbounds").getJSONObject(6).put("outbounds", array("lan", "mesh")).put("default", "mesh")
    }

    private fun JSONObject.appendPrefix(prefix: String, outbound: String) {
        getJSONObject("route").getJSONArray("rules")
            .put(JSONObject().put("ip_cidr", array(prefix)).put("outbound", outbound))
    }

    private fun wifiSubnet(host: String) =
        NetBirdWifiRoutes.onLink(listOf(InetAddresses.parseNumericAddress(host) to 25))

    @Test fun importedMeshSelectorWarnsAcrossManualSelections() {
        val source = meshSelectorDocument()
        source.appendPrefix("192.0.2.0/24", "pick")
        val original = LocalRoutePlan.parse(source.toString())
        // A manual selection changes the default, but the other branch remains available.
        for ((plan, selected) in listOf(original to "mesh", original.select(6, 0) to "lan")) {
            assertEquals(setOf("mesh", "pick"), plan.overlayTags)
            val rendered = plan.view()
            assertEquals(selected, rendered.getJSONArray("outbounds").getJSONObject(6).getString("default"))
            assertEquals(source.getJSONObject("route").toString(), rendered.getJSONObject("route").toString())
            val routes = checkNotNull(NetBirdWifiRoutes.configured(rendered, plan.overlayTags))
            assertTrue(routes.overlaps(wifiSubnet("192.0.2.9")))
            assertFalse(routes.overlaps(wifiSubnet("198.51.100.9")))
        }
    }

    @Test fun nestedMeshSelectorPreservesFirstMatchForLaterMesh() {
        val source = meshSelectorDocument()
        source.getJSONArray("outbounds").put(node("selector", "outer")
            .put("outbounds", array("lan", "pick")).put("default", "pick"))
        source.appendPrefix("192.0.2.0/25", "lan")
        source.appendPrefix("192.0.2.0/24", "outer")
        source.appendPrefix("192.0.2.0/24", "mesh")
        val plan = LocalRoutePlan.parse(source.toString())
        assertEquals(setOf("mesh", "pick", "outer"), plan.overlayTags)
        val routes = checkNotNull(NetBirdWifiRoutes.configured(plan.view(), plan.overlayTags))
        assertFalse(routes.overlaps(wifiSubnet("192.0.2.9")))
        assertTrue(routes.overlaps(wifiSubnet("192.0.2.129")))
    }

    @Test fun nonMeshSelectorOnlyShieldsItsDeclaredPrefix() {
        val source = document()
        source.appendPrefix("192.0.2.0/25", "pick")
        val before = LocalRoutePlan.parse(source.toString())
        assertEquals(setOf("mesh"), before.overlayTags)
        assertNull(NetBirdWifiRoutes.configured(before.view(), before.overlayTags))
        source.appendPrefix("192.0.2.0/24", "mesh")
        val after = LocalRoutePlan.parse(source.toString())
        val routes = checkNotNull(NetBirdWifiRoutes.configured(after.view(), after.overlayTags))
        assertFalse(routes.overlaps(wifiSubnet("192.0.2.9")))
        assertTrue(routes.overlaps(wifiSubnet("192.0.2.129")))
    }

    @Test fun remoteRuleSetCacheTracksEachUrlButSurvivesExitAddressRotation() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val directory = context.noBackupFilesDir
        val source = document()
        val route = source.getJSONObject("route")
        val sets = route.getJSONArray("rule_set")
        sets.put(JSONObject(sets.getJSONObject(0).toString()).put("tag", "second")
            .put("url", "https://rules.example.invalid/second.srs").put("download_detour", "hop2"))
        route.getJSONArray("rules").put(JSONObject().put("rule_set", array("second")).put("outbound", "pick"))
        val base = LocalScheduleFixture(context).document(LocalRoutePlan.parse(source.toString()))

        fun LocalRoutePlan.cacheId(): String {
            val cache = render(directory, false, false, resolve({ 12001 }))
                .getJSONObject("experimental").getJSONObject("cache_file")
            assertTrue(cache.getBoolean("enabled"))
            assertEquals(File(directory, "local-rule-sets.db").absolutePath, cache.getString("path"))
            val id = cache.getString("cache_id")
            assertTrue(Regex("[0-9a-f]{64}").matches(id))
            return id
        }

        val original = base.cacheId()
        for (index in 0 until sets.length()) {
            // Hold the source fingerprint and both tags fixed. Only one URL changes.
            val changed = JSONObject(base.raw)
            changed.getJSONObject("route").getJSONArray("rule_set").getJSONObject(index)
                .put("url", "https://rules.example.invalid/replacement.srs")
            assertNotEquals(original, LocalRoutePlan.parse(changed.toString()).cacheId())
        }

        val address = List(4) { 8 }.joinToString(".")
        val feed = base.subscriptions.first()
        val rotated = base.withAddresses(mapOf(feed.index to mapOf(feed.expected.single() to address)))
        assertEquals(address, rotated.view().getJSONArray("outbounds").getJSONObject(2).getString("server"))
        assertEquals(original, rotated.cacheId())
    }

    private fun JSONObject.mesh() = getJSONArray("outbounds").getJSONObject(4)

    private fun proof(namespace: String, keyless: Boolean, seed: Int = 0): JSONObject = JSONObject()
        .put("localNamespace", namespace)
        .put("identityEvidence", Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32) { (it + seed).toByte() }))
        .put("keyless", keyless)

    @Test fun localPeerServiceRendersOnlyOnNetBirdAcrossBothPaths() {
        val source = document()
        val base = LocalRoutePlan.parse(source.toString())
        val baseline = base.describe()
        assertFalse(baseline.has("peerService"))
        baseline.remove("digest")
        val receipt = proof(base.view().mesh().getString("local_namespace"), false)
        val enrolled = LocalMeshMaterial.prepare(base, null).confirmed(receipt.toString())
        for (service in listOf("1.0.2.1:1", "223.255.255.255:65535", "192.0.2.0:8443", "192.0.2.255:443")) {
            source.getJSONObject("local_routes").put("peer_service", service)
            val plan = LocalRoutePlan.parse(source.toString())
            assertFalse(JSONObject(plan.raw).mesh().has("local_peer_service"))
            val description = plan.describe()
            assertTrue(description.remove("peerService") == true)
            description.remove("digest")
            assertTrue(description.toString() == baseline.toString())
            assertFalse(plan.toString().contains(service.substringBefore(':')))
            for (mobile in listOf(false, true)) {
                val config = plan.view(cellular = mobile)
                assertEquals(if (mobile) "vless" else "direct", config.mesh().getString("connection_mode"))
                assertTrue(config.mesh().remove("local_peer_service") == service)
                // No changes to routes, DNS, other outbounds or the peer's identity directory.
                assertTrue(config.toString() == base.view(cellular = mobile).toString())
            }
            val saved = LocalMeshMaterial.prepare(plan, enrolled)
            assertTrue(saved.enrolled)
            val keyless = LocalRoutePlan.parse(saved.document).view(cellular = true)
            saved.attach(keyless)
            assertFalse(keyless.mesh().has("setup_key"))
            assertTrue(keyless.mesh().opt("local_peer_service") == service)
            assertTrue(keyless.mesh().opt("local_identity_evidence") == receipt.opt("identityEvidence"))
        }
    }

    @Test fun localPeerServiceRejectsMalformedTargetsAndWrongOwners() {
        fun reject(source: JSONObject) {
            val error = assertThrows(IllegalArgumentException::class.java) { LocalRoutePlan.parse(source.toString()) }
            assertEquals("invalid_local_route_document", error.message)
            assertEquals(null, error.cause)
        }
        val service = "192.0.2.10:8443"
        val source = document()
        val options = source.getJSONObject("local_routes")
        val invalid = listOf(JSONObject.NULL, false, 443, JSONObject(), array(service),
            "", " ", " $service", "$service ", "$service\n", "$service:1", "tcp://$service", "peer.example.invalid:443",
            "[2001:db8::1]:443", "[::ffff:192.0.2.1]:443", "192.0.2.1", "192.0.2.1:", "192.0.2.1:0",
            "192.0.2.1:65536", "192.0.2.1:0443", "192.0.2.1:+443", "192.0.2.1:-1", "192.0.2.1:４４３",
            "192.0.2.1:99999999999", "192.0.2:443", "192.0.2.1.1:443", "192..2.1:443", "192.0.02.1:443",
            "192.0.2.256:443", "+192.0.2.1:443", "192.0.2.1/32:443", "127.0.0.1:443", "224.0.0.1:443",
            "0.0.0.0:443", listOf(0, 0, 0, 1).joinToString(".") + ":443",
            listOf(169, 254, 0, 1).joinToString(".") + ":443", List(4) { 255 }.joinToString(".") + ":443")
        for (value in invalid) {
            options.put("peer_service", value)
            reject(source)
        }
        reject(withoutMesh().apply { getJSONObject("local_routes").put("peer_service", service) })
        reject(document().apply { getJSONObject("local_routes").put("local_peer_service", service) })
        for (field in listOf("peer_service", "local_peer_service")) {
            reject(document().apply { mesh().put(field, service) })
        }
        options.put("peer_service", service)
        source.getJSONArray("outbounds").put(JSONObject(source.mesh().toString()).put("tag", "second"))
        reject(source)
    }

    @Test fun localMeshErasesEnrollmentAndPreservesSelectionsThroughKeylessRecovery() {
        val imported = plan().also { it.requireExternalRegistration() }
        val spent = JSONObject(imported.raw).mesh().getString("setup_key")
        val pending = LocalMeshMaterial.prepare(imported, null)
        val base = LocalRoutePlan.parse(pending.document)
        assertFalse(pending.document.contains(spent))
        assertFalse(pending.enrolled)
        assertThrows(IllegalArgumentException::class.java) { base.requireExternalRegistration() }
        assertThrows(IllegalArgumentException::class.java) { LocalMeshMaterial.prepare(base, null) }

        val selected = base.select(6, 1)
        val chosen = pending.withSelections(base, selected.positions())
        val initial = chosen.effective(base) { error("legacy") }.view()
        LocalMeshMaterial.fromStorage(chosen.encoded()).attach(initial)
        assertEquals(spent, initial.mesh().getString("setup_key"))
        assertFalse(initial.mesh().has("local_registration"))
        val namespace = initial.mesh().getString("local_namespace")
        val receipt = proof(namespace, false)
        val enrolled = chosen.confirmed(receipt.toString())
        assertEquals(pending.document, enrolled.document)
        assertFalse(enrolled.encoded().contains(spent))
        assertEquals(enrolled.encoded(), chosen.confirmed(proof(namespace, true).toString()).encoded())

        val restart = LocalMeshMaterial.fromStorage(enrolled.encoded())
        assertTrue(restart.enrolled)
        val restored = restart.effective(LocalRoutePlan.parse(restart.document)) { error("legacy") }
        assertEquals(selected.digest, restored.digest)
        assertEquals(1, restored.positions().getInt("6"))
        val cellular = restored.view(cellular = true)
        restart.attach(cellular)
        assertEquals(initial.mesh().getString("state_directory"), cellular.mesh().getString("state_directory"))
        assertFalse(cellular.mesh().has("setup_key"))
        assertEquals(receipt.getString("identityEvidence"), cellular.mesh().getString("local_identity_evidence"))
        val again = restart.confirmed(proof(namespace, true).toString())
        assertTrue(again === restart)
        assertFalse(LocalMeshMaterial.prepare(imported, restart).encoded().contains(spent))
        val changed = LocalMeshMaterial.prepare(base.home("tls"), restart)
        assertTrue(changed.enrolled)
        assertFalse(changed.encoded().contains(spent))
        assertFalse(changed.toString().contains(receipt.getString("identityEvidence")))
    }

    @Test fun localMeshNeverTrustsAnUnboundOrReplayedReceipt() {
        val pending = LocalMeshMaterial.prepare(plan(), null)
        val scope = LocalRoutePlan.parse(pending.document).view().mesh().getString("local_namespace")
        val valid = proof(scope, false)
        val enrolled = pending.confirmed(valid.toString())
        for (invalid in listOf(
            proof("netbird/" + "f".repeat(64), true),
            proof(scope, true).put("identityEvidence", "invalid"),
            proof(scope, true).put("keyless", 1),
            proof(scope, true).put("managedNamespace", scope),
        )) assertThrows(IllegalArgumentException::class.java) { pending.confirmed(invalid.toString()) }
        assertThrows(IllegalArgumentException::class.java) { enrolled.confirmed(valid.toString()) }
        assertThrows(IllegalArgumentException::class.java) { enrolled.confirmed(proof(scope, true, 1).toString()) }
        val other = document().also { it.mesh().put("hostname", "another-device") }
        val replacement = LocalMeshMaterial.prepare(LocalRoutePlan.parse(other.toString()), enrolled)
        assertFalse(replacement.enrolled)
        assertThrows(IllegalArgumentException::class.java) { replacement.confirmed(valid.toString()) }
        val otherView = LocalRoutePlan.parse(replacement.document).view()
        assertThrows(IllegalArgumentException::class.java) { enrolled.attach(otherView) }
        val mixed = document().also { it.mesh().put("local_registration", true) }
        assertThrows(IllegalArgumentException::class.java) { LocalRoutePlan.parse(mixed.toString()) }
    }

    @Test fun equivalentOriginsCannotAccidentallyEnrollASecondPeer() {
        val existing = plan()
        val previous = LocalMeshMaterial.prepare(existing, null).document
        fun profile(url: String, host: String? = null): LocalRoutePlan {
            val value = document()
            value.mesh().put("management_url", url)
            if (host != null) value.mesh().put("hostname", host)
            return LocalRoutePlan.parse(value.toString())
        }
        val url = "https://management.example.invalid"
        assertFalse(LocalMeshMaterial.conflictsWithSavedPeer(existing, previous))
        assertFalse(LocalMeshMaterial.conflictsWithSavedPeer(existing, null))
        assertFalse(LocalMeshMaterial.conflictsWithSavedPeer(profile("$url:8443"), previous))
        assertFalse(LocalMeshMaterial.conflictsWithSavedPeer(profile("$url:443", "another-device"), previous))
        for (alias in listOf("$url:443", "https://Management.example.invalid", "$url.")) {
            val candidate = profile(alias)
            assertTrue(LocalMeshMaterial.conflictsWithSavedPeer(candidate, previous))
            assertTrue(LocalMeshMaterial.conflictsWithSavedPeer(existing,
                LocalMeshMaterial.prepare(candidate, null).document))
        }
    }

    @Test fun bindsOnlyConfiguredPackages() {
        val p = plan()
        val seen = mutableSetOf<String>()
        val shared = p.resolve({ seen.add(it); 12001 }, importing = true)
        assertEquals(setOf("example.one", "example.two"), seen)
        assertEquals(setOf(12001), shared[6])
        assertThrows(LocalRoutePlan.PackageMismatch::class.java) { p.resolve({ 12003 }, importing = true) }
        val value = p.render(root, false, false, p.resolve({ if (it == "example.two") 12005 else null }))
        assertEquals(12005, value.getJSONObject("route").getJSONArray("rules").getJSONObject(6).getJSONArray("user_id").getInt(0))
        val removed = p.render(root, false, false, p.resolve({ null })).getJSONObject("route").getJSONArray("rules")
        assertEquals(7, removed.length())
        assertTrue(removed.getJSONObject(6).has("rule_set"))
    }

    @Test fun protectsHomeAndKeepsWireGuardFallback() {
        val p = plan()
        assertTrue(p.matches("Example"))
        assertFalse(p.matches("example"))
        assertFalse(p.matches(null))
        val strict = p.home("tls")
        val denied = strict.view()
        assertEquals("home", denied.getJSONObject("route").getJSONArray("rules").getJSONObject(4).getString("outbound"))
        assertEquals("inner", denied.getJSONObject("dns").getJSONArray("rules").getJSONObject(0).getString("server"))
        for (enabled in listOf(strict.view(verified = true), strict.home("ssid").view(), p.view())) {
            assertEquals("lan", enabled.getJSONObject("route").getJSONArray("rules").getJSONObject(4).getString("outbound"))
            assertEquals("physical", enabled.getJSONObject("dns").getJSONArray("rules").getJSONObject(0).getString("server"))
        }
    }

    private fun scopedMeshDns(finalServer: String = "physical") = document().also { source ->
        source.getJSONArray("outbounds").getJSONObject(6).put("default", "lan")
        val dns = source.getJSONObject("dns").put("final", finalServer)
        dns.getJSONArray("rules").getJSONObject(2)
            .put("network_type", array("wifi")).put("wifi_ssid", array("Example"))
    }

    private fun assertMeshDnsProjection(
        source: JSONObject, plan: LocalRoutePlan, verified: Boolean, vararg positions: Int,
    ) {
        val original = source.getJSONObject("dns")
        val rules = original.getJSONArray("rules")
        val expected = JSONArray()
        for (index in positions) expected.put(rules.getJSONObject(index))
        val routes = if (plan.homeMode == "tls" && !verified) listOf(0, 1, 2, 3, 5, 6, 7) else (0..7).toList()
        assertEquals(1, plan.positions().getInt("6"))
        for (cellular in listOf(false, true)) {
            var origins = intArrayOf()
            val rendered = plan.render(root, cellular, verified, plan.resolve({ 12001 })) { origins = it }
            assertEquals(routes, origins.toList())
            val dns = rendered.getJSONObject("dns")
            assertTrue(dns.getString("final") == original.getString("final"))
            assertTrue(dns.getJSONArray("rules").toString() == expected.toString())
        }
    }

    private fun assertMeshDnsConflict(source: JSONObject): LocalRoutePlan {
        val raw = source.toString()
        val plan = LocalRoutePlan.parse(raw)
        assertTrue(plan.matches("Example") && plan.proof != null && plan.homeMode == "ssid")
        val summary = plan.describe()
        assertTrue(summary.opt("tlsAvailable") == false && summary.opt("tlsDnsConflict") == true)
        val strict = JSONObject(raw)
        strict.getJSONObject("local_routes").put("home_mode", "tls")
        val switched = assertThrows(IllegalArgumentException::class.java) { plan.home("tls") }
        val imported = assertThrows(IllegalArgumentException::class.java) { LocalRoutePlan.parse(strict.toString()) }
        for (error in listOf(switched, imported)) {
            assertTrue(error.message == "invalid_local_route_document")
            assertNull(error.cause)
        }
        assertTrue(plan.raw == raw && plan.homeMode == "ssid")
        return plan
    }

    @Test fun ssidOnlyMeshZoneKeepsOriginalOrderAndRejectsTls() {
        val source = scopedMeshDns()
        val plan = assertMeshDnsConflict(source)
        assertMeshDnsProjection(source, plan, false, 0, 1, 2)
        assertMeshDnsProjection(source, plan, true, 0, 1, 2)
        // A leading dot protects children but leaves the private apex uncovered.
        source.getJSONObject("dns").getJSONArray("rules").put(JSONObject()
            .put("domain_suffix", array(".mesh.example.invalid")).put("server", "overlay"))
        assertMeshDnsProjection(source, assertMeshDnsConflict(source), false, 0, 1, 2, 3)
    }

    @Test fun meshFinalCannotHideInterceptionAfterWifiRulesDrop() {
        val source = scopedMeshDns("overlay")
        // The Wi-Fi suffix wins on the source network. Removing it exposes a
        // specific child to the physical resolver before dns.final is reached.
        source.getJSONObject("dns").getJSONArray("rules").put(JSONObject()
            .put("domain", array("nas.mesh.example.invalid")).put("server", "physical"))
        assertMeshDnsProjection(source, assertMeshDnsConflict(source), false, 0, 1, 2, 3)
    }

    @Test fun unconditionalMeshSuffixProtectsTlsBeforeAndAfterProof() {
        val source = scopedMeshDns()
        val rules = source.getJSONObject("dns").getJSONArray("rules")
        rules.getJSONObject(2).put("domain_suffix", array("lab.mesh.example.invalid"))
        rules.put(JSONObject().put("domain_suffix", array("mesh.example.invalid")).put("server", "overlay"))
        val plan = LocalRoutePlan.parse(source.toString())
        val summary = plan.describe()
        assertTrue(summary.opt("tlsAvailable") == true && !summary.optBoolean("tlsDnsConflict"))
        val strict = plan.home("tls")
        assertEquals("tls", strict.homeMode)
        assertMeshDnsProjection(source, strict, false, 1, 3)
        assertMeshDnsProjection(source, strict, true, 0, 1, 2, 3)
        assertMeshDnsProjection(source, strict.home("ssid"), false, 0, 1, 2, 3)
    }

    @Test fun meshFinalProtectsTlsWithoutMatchingFallbackRules() {
        val source = scopedMeshDns("overlay")
        source.getJSONObject("local_routes").put("home_mode", "tls")
        val strict = LocalRoutePlan.parse(source.toString())
        val summary = strict.describe()
        assertTrue(summary.opt("tlsAvailable") == true && !summary.optBoolean("tlsDnsConflict"))
        assertEquals("tls", strict.homeMode)
        assertMeshDnsProjection(source, strict, false, 1)
        assertMeshDnsProjection(source, strict, true, 0, 1, 2)
        assertMeshDnsProjection(source, strict, false, 1)
    }

    @get:Rule val folder = TemporaryFolder()

    private fun legacySelections(root: File, base: LocalRoutePlan, selected: LocalRoutePlan) {
        val data = JSONObject().put("base", base.digest).put("positions", selected.positions()).toString()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(ByteArray(32) { it.toByte() }, "AES"))
            updateAAD("syn443/selector-state/v1".toByteArray())
        }
        File(root, "vpn-local-selectors.enc").writeBytes(cipher.iv + cipher.doFinal(data.toByteArray()))
    }

    @Test fun damagedLegacySelectionAllowsOnlyAReviewedReplacement() {
        val imported = plan()
        val prepared = LocalMeshMaterial.prepare(imported, null)
        val base = LocalRoutePlan.parse(prepared.document)
        val root = folder.newFolder()
        val legacy = LocalSelectorState(root) { SecretKeySpec(ByteArray(32) { it.toByte() }, "AES") }
        val prior = LocalMeshMaterial.fromStorage(prepared.encoded().substringAfter("\n-\n"))
        assertTrue(prior.hasMesh)
        assertEquals(base.raw, prior.document)
        legacySelections(root, base, base.select(6, 1))
        assertEquals(1, prior.effective(base, legacy::apply).positions().getInt("6"))
        val migrated = prior.withSelections(base, prior.effective(base, legacy::apply).positions())
        val path = requireNotNull(root.listFiles()).single()
        for (size in listOf(0, 29, 4097)) {
            path.writeBytes(ByteArray(size))
            assertThrows(LocalMeshMaterial.SelectionUnavailable::class.java) { prior.effective(base, legacy::apply) }
            val restart = LocalMeshMaterial.fromStorage(migrated.encoded())
            assertEquals(1, restart.effective(base, legacy::apply).positions().getInt("6"))
            val replacement = LocalMeshMaterial.prepare(imported, prior)
            assertEquals(0, replacement.effective(base, legacy::apply).positions().getInt("6"))
        }
    }

    @Test fun atomicSelectionIsBoundToOneDocumentAndSurvivesEnrollment() {
        val prepared = LocalMeshMaterial.prepare(plan(), null)
        val base = LocalRoutePlan.parse(prepared.document)
        val namespace = base.view().mesh().getString("local_namespace")
        val proof = proof(namespace, false).toString()
        val positions = base.select(6, 1).positions()
        val chosen = prepared.withSelections(base, positions)
        val after = chosen.confirmed(proof)
        assertEquals(after.encoded(), prepared.confirmed(proof).withSelections(base, positions).encoded())
        assertThrows(IllegalArgumentException::class.java) { after.withSelections(base.home("tls"), positions) }
        assertThrows(IllegalArgumentException::class.java) { after.withSelections(base, JSONObject()) }
        assertThrows(IllegalArgumentException::class.java) { after.effective(base.home("tls")) { it } }
        assertThrows(IllegalArgumentException::class.java) { LocalMeshMaterial.fromStorage("\u0000SYN443-local-routes-v2\n" + after.encoded()) }
        val reset = after.withSelections(base, base.positions())
        val restored = LocalMeshMaterial.fromStorage(reset.encoded())
        assertTrue(restored.enrolled)
        assertEquals(base.digest, restored.effective(base) { error("legacy") }.digest)
        assertEquals(prepared.document, restored.document)
        assertFalse(restored.encoded().contains(JSONObject(plan().raw).mesh().getString("setup_key")))
        val reimport = LocalMeshMaterial.prepare(plan(), after)
        assertEquals(restored.encoded(), reimport.encoded())
    }

    internal fun withoutMesh() = document().also {
        it.getJSONArray("outbounds").remove(4)
        repeat(2) { _ -> it.getJSONObject("route").getJSONArray("rules").remove(2) }
        it.getJSONObject("local_routes").getJSONArray("applications").getJSONObject(0).put("index", 4)
        it.getJSONObject("dns").getJSONArray("servers").remove(2)
        it.getJSONObject("dns").getJSONArray("rules").remove(2)
    }

    private fun otherPeer() = LocalRoutePlan.parse(document().also {
        it.mesh().put("hostname", "second-device").put("setup_key", UUID(3, 4).toString())
    }.toString())

    @Test fun meshPreviewTracksPreparedPeerAndRejectsChangedRegistration() {
        val candidate = LocalRoutePlan.parse(document(cellularExit = "hop2").toString())
        val pending = LocalMeshMaterial.prepare(candidate, null)
        checkMeshPreview(candidate.meshPreview(pending.registration), "vless", "required")
        val reopened = LocalMeshMaterial.fromStorage(pending.encoded())
        val retry = LocalMeshMaterial.prepare(candidate, reopened, reviewed = pending.registration)
        checkMeshPreview(candidate.meshPreview(retry.registration), "vless", "required")

        val namespace = LocalRoutePlan.namespace(JSONObject(candidate.raw).mesh())
        val saved = LocalMeshMaterial.fromStorage(reopened.confirmed(proof(namespace, false).toString()).encoded())
        assertThrows(LocalMeshMaterial.StaleReview::class.java) {
            LocalMeshMaterial.prepare(candidate, saved, reviewed = pending.registration)
        }
        val reused = LocalMeshMaterial.prepare(candidate, saved)
        checkMeshPreview(candidate.meshPreview(reused.registration), "vless", "existing")
        assertTrue(LocalMeshMaterial.prepare(candidate, saved, reviewed = reused.registration).enrolled)
        assertThrows(LocalMeshMaterial.StaleReview::class.java) {
            LocalMeshMaterial.prepare(candidate, reopened, reviewed = reused.registration)
        }

        val alias = LocalRoutePlan.parse(document().also {
            it.mesh().put("management_url", "https://management.example.invalid:443")
        }.toString())
        assertThrows(LocalMeshMaterial.IdentityConflict::class.java) { LocalMeshMaterial.prepare(alias, saved) }
        assertThrows(LocalMeshMaterial.StaleReview::class.java) {
            LocalMeshMaterial.prepare(alias, saved, reviewed = reused.registration)
        }
        val plain = LocalRoutePlan.parse(withoutMesh().toString())
        val retired = LocalMeshMaterial.prepare(plain, saved)
        assertNull(plain.meshPreview(retired.registration))
        assertThrows(IllegalArgumentException::class.java) { plain.meshPreview(reused.registration) }
        assertThrows(IllegalArgumentException::class.java) { candidate.meshPreview(retired.registration) }
        assertFalse(candidate.describe().has("meshPreview") || plain.describe().has("meshPreview"))
    }

    private fun recoveryRead(
        namespace: String, observed: String?, expectRegistered: Boolean = false,
    ): (String, Boolean) -> String? = { scope, requireRegistered ->
        assertTrue(scope == namespace)
        assertEquals(expectRegistered, requireRegistered)
        observed
    }

    // document() uses bytes 0..31 for the home TLS pin. Keep the recovery evidence distinct.
    private fun recoveryProof(namespace: String, keyless: Boolean = true) = proof(namespace, keyless, seed = 64)

    private fun LocalMeshMaterial.assertRecoveryOnly(namespace: String, pin: String, vararg discarded: String) {
        assertTrue(hasMesh && !enrolled && registration == LocalMeshMaterial.Registration.RECOVERY)
        assertFalse(document.contains(pin) || toString().contains(pin) || review().toString().contains(pin))
        val stored = encoded()
        for (grant in discarded) assertFalse(stored.contains(grant))
        val base = LocalRoutePlan.parse(document)
        for (mobile in listOf(false, true)) {
            val view = base.view(cellular = mobile)
            attach(view)
            val mesh = view.mesh()
            assertTrue(mesh.opt("local_namespace") == namespace && mesh.opt("local_recovery_evidence") == pin)
            assertFalse(mesh.has("setup_key") || mesh.has("local_identity_evidence"))
        }
    }

    @Test fun importRequiresNewReviewIfSetupWasAttemptedAfterPreview() {
        val candidate = LocalRoutePlan.parse(document(cellularExit = "hop2").toString())
        val node = JSONObject(candidate.raw).mesh()
        val namespace = LocalRoutePlan.namespace(node)
        val grant = node.getString("setup_key")
        val evidence = recoveryProof(namespace).getString("identityEvidence")
        val first = LocalMeshMaterial.prepareImport(candidate, null, recovery = recoveryRead(namespace, null))
        val pending = LocalMeshMaterial.prepareImport(candidate, null, first.review(), recoveryRead(namespace, null))
        val legacy = "\u0000SYN443-local-mesh-v1\n" + grant + "\n" + pending.document
        for (saved in listOf(legacy, pending.encoded())) {
            val prior = LocalMeshMaterial.fromStorage(saved)
            var marker: String? = null
            var reads = 0
            fun observe(scope: String, requireRegistered: Boolean): String? {
                assertFalse(requireRegistered)
                assertTrue(scope == namespace)
                reads++
                return marker
            }
            val reviewed = LocalMeshMaterial.prepareImport(candidate, prior, recovery = ::observe).review()
            checkMeshPreview(candidate.meshPreview(reviewed.registration), "vless", "required")
            marker = evidence
            assertThrows(LocalMeshMaterial.StaleReview::class.java) {
                LocalMeshMaterial.prepareImport(candidate, prior, reviewed, ::observe)
            }
            assertTrue(prior.encoded() == saved)
            val fresh = LocalMeshMaterial.prepareImport(candidate, prior, recovery = ::observe).review()
            checkMeshPreview(candidate.meshPreview(fresh.registration), "vless", "recovery")
            val installed = LocalMeshMaterial.prepareImport(candidate, prior, fresh, ::observe)
            assertEquals(4, reads)
            LocalMeshMaterial.fromStorage(installed.encoded()).assertRecoveryOnly(namespace, evidence, grant)
        }
    }

    @Test fun importRejectsChangedOrMissingRecoveryEvidence() {
        val candidate = plan()
        val namespace = LocalRoutePlan.namespace(JSONObject(candidate.raw).mesh())
        val original = proof(namespace, true).getString("identityEvidence")
        val changed = proof(namespace, true, 1).getString("identityEvidence")
        val preview = LocalMeshMaterial.prepareImport(candidate, null, recovery = recoveryRead(namespace, original))
        val review = preview.review()
        val installed = LocalMeshMaterial.prepareImport(candidate, null, review, recoveryRead(namespace, original))
        val saved = LocalMeshMaterial.fromStorage(installed.encoded())
        // A different pin has exactly the same public preview and route digest.
        val other = LocalMeshMaterial.prepareImport(candidate, null, recovery = recoveryRead(namespace, changed))
        assertTrue(preview.document == other.document && preview.registration == other.registration)
        assertFalse(review.matches(other))
        for (observed in listOf(changed, null)) {
            assertThrows(LocalMeshMaterial.StaleReview::class.java) {
                LocalMeshMaterial.prepareImport(candidate, null, review, recoveryRead(namespace, observed))
            }
            assertThrows(LocalMeshMaterial.IdentityUnavailable::class.java) {
                LocalMeshMaterial.prepareImport(candidate, saved, recovery = recoveryRead(namespace, observed))
            }
            assertThrows(LocalMeshMaterial.StaleReview::class.java) {
                LocalMeshMaterial.prepareImport(candidate, saved, saved.review(), recoveryRead(namespace, observed))
            }
        }
        assertTrue(review.matches(saved))
        val alias = LocalRoutePlan.parse(document().also {
            it.mesh().put("management_url", "https://management.example.invalid:443")
        }.toString())
        assertThrows(LocalMeshMaterial.IdentityConflict::class.java) {
            LocalMeshMaterial.prepareImport(alias, saved) { _, _ -> throw AssertionError("unexpected marker read") }
        }
    }

    @Test fun recoveryPinSurvivesSelectionRemovalAndReturn() {
        val candidate = plan()
        val node = JSONObject(candidate.raw).mesh()
        val namespace = LocalRoutePlan.namespace(node)
        val original = node.getString("setup_key")
        val pin = recoveryProof(namespace).getString("identityEvidence")
        val pending = LocalMeshMaterial.prepareImport(candidate, null, recovery = recoveryRead(namespace, pin))
        val selected = pending.selectAndReopen(6)
        selected.assertRecoveryOnly(namespace, pin, original)
        val edited = LocalMeshMaterial.prepare(LocalRoutePlan.parse(selected.document).home("tls"), selected)
        val saved = LocalMeshMaterial.fromStorage(edited.encoded())
        saved.assertRecoveryOnly(namespace, pin, original)
        val replacement = UUID(7, 8).toString()
        val returning = LocalRoutePlan.parse(document().also { it.mesh().put("setup_key", replacement) }.toString())
        for (next in listOf(LocalRoutePlan.parse(withoutMesh().toString()), otherPeer())) {
            val hasPeer = next.overlayTags.isNotEmpty()
            val other = if (hasPeer) LocalRoutePlan.namespace(JSONObject(next.raw).mesh()) else null
            val retired = LocalMeshMaterial.prepareImport(next, saved) { scope, requireRegistered ->
                assertFalse(requireRegistered)
                assertTrue(other != null && scope == other && scope != namespace)
                proof(scope, true, 9).getString("identityEvidence")
            }.selectAndReopen(if (hasPeer) 6 else 5)
            assertFalse(retired.encoded().contains(original))
            assertFalse(retired.enrolled)
            if (other != null) {
                retired.assertRecoveryOnly(other, proof(other, true, 9).getString("identityEvidence"),
                    JSONObject(next.raw).mesh().getString("setup_key"))
            } else assertFalse(retired.hasMesh)
            assertThrows(LocalMeshMaterial.IdentityUnavailable::class.java) {
                LocalMeshMaterial.prepareImport(returning, retired, recovery = recoveryRead(namespace, null))
            }
            val review = LocalMeshMaterial.prepareImport(returning, retired) { scope, requireRegistered ->
                assertFalse(requireRegistered)
                assertTrue(scope == namespace)
                pin
            }.review()
            checkMeshPreview(returning.meshPreview(review.registration), "urltest", "recovery")
            val restored = LocalMeshMaterial.prepareImport(returning, retired, review, recoveryRead(namespace, pin))
            restored.selectAndReopen(6).assertRecoveryOnly(namespace, pin, original, replacement)
        }
    }

    @Test fun recoveryRequiresExactKeylessLiveProof() {
        val candidate = plan()
        val node = JSONObject(candidate.raw).mesh()
        val namespace = LocalRoutePlan.namespace(node)
        val receipt = recoveryProof(namespace)
        val pin = receipt.getString("identityEvidence")
        val saved = LocalMeshMaterial.prepareImport(candidate, null, recovery = recoveryRead(namespace, pin))
            .selectAndReopen(6)
        for (bad in listOf(recoveryProof(namespace, keyless = false), proof(namespace, true, 5),
                recoveryProof("netbird/" + "f".repeat(64)), recoveryProof(namespace).put("keyless", "true"))) {
            assertThrows(IllegalArgumentException::class.java) { saved.confirmed(bad.toString()) }
        }
        saved.assertRecoveryOnly(namespace, pin, node.getString("setup_key"))
        val confirmed = LocalMeshMaterial.fromStorage(saved.confirmed(receipt.toString()).encoded())
        assertTrue(confirmed.enrolled && confirmed.document == saved.document)
        assertThrows(LocalMeshMaterial.StaleReview::class.java) {
            LocalMeshMaterial.prepareImport(candidate, confirmed, saved.review(),
                recoveryRead(namespace, pin, expectRegistered = true))
        }
        val active = confirmed.effective(LocalRoutePlan.parse(confirmed.document)) { error("legacy") }
        assertEquals(1, active.positions().getInt("6"))
        val view = active.view()
        confirmed.attach(view)
        assertTrue(view.mesh().opt("local_identity_evidence") == pin)
        assertFalse(view.mesh().has("local_recovery_evidence") || view.mesh().has("setup_key"))
        checkMeshPreview(candidate.meshPreview(confirmed.registration), "urltest", "existing")
    }

    @Test fun importRejectsDamagedRecoveryWithoutLeakingTheCause() {
        val candidate = plan()
        val namespace = LocalRoutePlan.namespace(JSONObject(candidate.raw).mesh())
        val pin = proof(namespace, true).getString("identityEvidence")
        val saved = LocalMeshMaterial.prepareImport(candidate, null, recovery = recoveryRead(namespace, pin))
        val broken = listOf<(String, Boolean) -> String?>(
            { scope, requireRegistered ->
                assertFalse(requireRegistered)
                throw IllegalStateException(scope)
            },
            recoveryRead(namespace, ""), recoveryRead(namespace, pin + "="),
            recoveryRead(namespace, "A".repeat(42) + "B"),
        )
        for (read in broken) {
            val refused = assertThrows(LocalMeshMaterial.IdentityUnavailable::class.java) {
                LocalMeshMaterial.prepareImport(candidate, null, recovery = read)
            }
            val stale = assertThrows(LocalMeshMaterial.StaleReview::class.java) {
                LocalMeshMaterial.prepareImport(candidate, null, saved.review(), read)
            }
            for (error in listOf(refused, stale)) {
                assertNull(error.message)
                assertNull(error.cause)
            }
        }
        val history = LocalMeshMaterial.prepareImport(LocalRoutePlan.parse(withoutMesh().toString()), saved) { _, _ ->
            throw AssertionError("unexpected marker read")
        }
        for (record in listOf(saved, history)) {
            val text = record.encoded()
            assertTrue(text.contains(pin))
            assertThrows(IllegalArgumentException::class.java) {
                LocalMeshMaterial.fromStorage(text.replace(pin, "A".repeat(42) + "B"))
            }
        }
    }

    @Test fun importPreservesConfirmedProofAcrossNewGrants() {
        val candidate = plan()
        val namespace = LocalRoutePlan.namespace(JSONObject(candidate.raw).mesh())
        val receipt = proof(namespace, false)
        val pin = receipt.getString("identityEvidence")
        val established = LocalMeshMaterial.prepare(candidate, null).confirmed(receipt.toString())
        val legacy = "\u0000SYN443-local-mesh-v1\n" + pin + "\n" + established.document
        val grant = UUID(9, 10).toString()
        val next = LocalRoutePlan.parse(document().also { it.mesh().put("setup_key", grant) }.toString())
        for (text in listOf(legacy, established.encoded())) {
            val prior = LocalMeshMaterial.fromStorage(text)
            val exact = recoveryRead(namespace, pin, expectRegistered = true)
            val missing = recoveryRead(namespace, null, expectRegistered = true)
            assertThrows(LocalMeshMaterial.IdentityUnavailable::class.java) {
                LocalMeshMaterial.prepareImport(next, prior, recovery = missing)
            }
            val preview = LocalMeshMaterial.prepareImport(next, prior, recovery = exact)
            checkMeshPreview(next.meshPreview(preview.registration), "urltest", "existing")
            assertThrows(LocalMeshMaterial.StaleReview::class.java) {
                LocalMeshMaterial.prepareImport(next, prior, preview.review(), missing)
            }
            val changed = proof(namespace, false, 17)
            val another = LocalMeshMaterial.prepare(candidate, null).confirmed(changed.toString())
            assertThrows(LocalMeshMaterial.StaleReview::class.java) {
                LocalMeshMaterial.prepareImport(next, another, preview.review(),
                    recoveryRead(namespace, changed.getString("identityEvidence"), expectRegistered = true))
            }
            val installed = LocalMeshMaterial.prepareImport(next, prior, preview.review(), exact)
            assertFalse(installed.encoded().contains(grant))
            val restored = LocalMeshMaterial.fromStorage(installed.encoded())
            val view = LocalRoutePlan.parse(restored.document).view(cellular = true)
            restored.attach(view)
            assertTrue(restored.enrolled && view.mesh().opt("local_identity_evidence") == pin)
            assertFalse(view.mesh().has("setup_key") || view.mesh().has("local_recovery_evidence"))
        }
    }

    private fun LocalMeshMaterial.selectAndReopen(group: Int): LocalMeshMaterial {
        val base = LocalRoutePlan.parse(document)
        val chosen = withSelections(base, base.select(group, 1).positions())
        val restored = LocalMeshMaterial.fromStorage(chosen.encoded())
        assertEquals(1, restored.effective(base) { error("legacy") }.positions().getInt(group.toString()))
        return restored
    }

    private fun checkPeerReturn(intermediate: LocalRoutePlan) {
        val original = document()
        val namespace = LocalRoutePlan.namespace(original.mesh())
        val firstProof = proof(namespace, false, 11)
        val first = LocalMeshMaterial.prepare(LocalRoutePlan.parse(original.toString()), null)
            .confirmed(firstProof.toString())
        val next = LocalMeshMaterial.prepare(intermediate, first)
        assertFalse(next.enrolled)
        val prior = if (intermediate.overlayTags.isEmpty()) {
            next.selectAndReopen(5).also { assertFalse(it.hasMesh) }
        } else {
            val second = proof(LocalRoutePlan.namespace(JSONObject(next.document).mesh()), false, 22)
            next.confirmed(second.toString()).selectAndReopen(6).also {
                val rendered = LocalRoutePlan.parse(it.document).view()
                it.attach(rendered)
                assertEquals(second.getString("identityEvidence"), rendered.mesh().getString("local_identity_evidence"))
            }
        }
        assertFalse(prior.encoded().contains(original.mesh().getString("setup_key")))
        assertFalse(prior.document.contains(firstProof.getString("identityEvidence")))
        assertThrows(IllegalArgumentException::class.java) { prior.confirmed(firstProof.toString()) }
        val aliases = listOf<(JSONObject) -> Unit>(
            { it.mesh().put("management_url", "https://management.example.invalid:443") },
            { it.mesh().put("management_url", "https://Management.example.invalid") },
            { it.mesh().put("hostname", "TEST-DEVICE") },
            {
                it.mesh().put("tag", "renamed")
                it.getJSONObject("dns").getJSONArray("servers").getJSONObject(2).put("outbound", "renamed")
            },
        )
        for (alias in aliases) {
            val candidate = LocalRoutePlan.parse(document().also(alias).toString())
            assertTrue(prior.conflicts(candidate))
            assertThrows(IllegalArgumentException::class.java) { LocalMeshMaterial.prepare(candidate, prior) }
        }

        val newGrant = UUID(5, 6).toString()
        original.mesh().put("setup_key", newGrant)
        val returning = LocalRoutePlan.parse(original.toString()).also { it.requireExternalRegistration() }
        assertFalse(prior.conflicts(returning))
        val restored = LocalMeshMaterial.prepare(returning, prior).selectAndReopen(6)
        assertTrue(restored.enrolled)
        checkMeshPreview(returning.meshPreview(restored.registration), "urltest", "existing")
        assertFalse(restored.encoded().contains(newGrant))
        val rendered = restored.effective(LocalRoutePlan.parse(restored.document)) { error("legacy") }.view(cellular = true)
        restored.attach(rendered)
        assertEquals(namespace, rendered.mesh().getString("local_namespace"))
        assertEquals(firstProof.getString("identityEvidence"), rendered.mesh().getString("local_identity_evidence"))
        assertFalse(rendered.mesh().has("setup_key"))
        assertTrue(restored.confirmed(proof(namespace, true, 11).toString()).enrolled)
    }

    @Test fun localMeshReceiptSurvivesAProfileWithoutNetBird() {
        checkPeerReturn(LocalRoutePlan.parse(withoutMesh().toString()))
    }

    @Test fun localMeshReceiptSurvivesAnotherEnrolledPeer() {
        checkPeerReturn(otherPeer())
    }

    @Test fun removedPendingMeshNeverRestoresItsSetupKey() {
        val original = document()
        val oldGrant = original.mesh().getString("setup_key")
        val pending = LocalMeshMaterial.prepare(LocalRoutePlan.parse(original.toString()), null)
        val replacement = UUID(7, 8).toString()
        original.mesh().put("setup_key", replacement)
        val returning = LocalRoutePlan.parse(original.toString())
        for (other in listOf(otherPeer(), LocalRoutePlan.parse(withoutMesh().toString()))) {
            val next = LocalMeshMaterial.prepare(other, pending)
            assertFalse(next.encoded().contains(oldGrant))
            val prior = LocalMeshMaterial.fromStorage(next.encoded())
            assertThrows(IllegalArgumentException::class.java) {
                LocalMeshMaterial.prepare(LocalRoutePlan.parse(pending.document), prior)
            }
            val restored = LocalMeshMaterial.prepare(returning, prior)
            assertFalse(restored.enrolled)
            checkMeshPreview(returning.meshPreview(restored.registration), "urltest", "required")
            assertFalse(restored.encoded().contains(oldGrant))
            val rendered = LocalRoutePlan.parse(restored.document).view()
            restored.attach(rendered)
            assertEquals(replacement, rendered.mesh().getString("setup_key"))
            assertFalse(rendered.mesh().has("local_identity_evidence"))
        }
    }

    @Test fun peerHistoryRejectsReplayedScopeOrPendingCredential() {
        val first = LocalMeshMaterial.prepare(plan(), null)
        val second = LocalMeshMaterial.prepare(otherPeer(), first)
        val record = second.encoded()
        val start = record.indexOf('\n') + 1
        val end = record.indexOf('\n', start)
        val header = record.substring(0, start)
        val entry = record.substring(start, end)
        val parts = entry.split(':')
        assertEquals(3, parts.size)
        assertEquals("-", parts.last())
        val changedKey = (if (parts.first().startsWith("0")) "1" else "0") + parts.first().drop(1)
        val active = LocalRoutePlan.namespace(JSONObject(second.document).mesh()).substringAfter('/')
        val pending = document().mesh().getString("setup_key")
        val invalid = listOf("", "$entry,$entry", "$entry,$changedKey:" + parts[1] + ":-",
            parts[0] + ":" + active + ":-", entry.dropLast(1) + pending, "$entry:", entry.drop(1))
        for (bad in invalid) {
            assertThrows(IllegalArgumentException::class.java) {
                LocalMeshMaterial.fromStorage(header + bad + record.substring(end))
            }
        }
        assertEquals(record, LocalMeshMaterial.fromStorage(record).encoded())
    }

    @Test fun oneSelectionRecordWithoutMeshDoesNotChangeTheDocumentOrImportOldChoices() {
        val plain = withoutMesh()
        val base = LocalRoutePlan.parse(plain.toString())
        val fresh = LocalMeshMaterial.prepare(base, null)
        assertFalse(fresh.hasMesh)
        assertEquals(plain.toString(), fresh.document)
        val chosen = fresh.withSelections(base, base.select(5, 1).positions())
        val restart = LocalMeshMaterial.fromStorage(chosen.encoded())
        assertFalse(restart.hasMesh)
        assertEquals(fresh.document, restart.document)
        assertEquals(1, restart.effective(base) { error("legacy") }.positions().getInt("5"))
        val replacement = LocalMeshMaterial.prepare(base, restart)
        assertEquals(0, replacement.effective(base) { error("legacy") }.positions().getInt("5"))
        assertEquals(plain.toString(), LocalMeshMaterial.fromStorage(plain.toString()).encoded())
        for (invalid in listOf("", "-".repeat(4097), "[]", "\n")) {
            assertThrows(IllegalArgumentException::class.java) {
                LocalMeshMaterial.fromStorage("\u0000SYN443-local-routes-v2\n" + invalid + "\n" + plain)
            }
        }
    }

    @Test fun interruptedAtomicWritesRecoverOnlyCommittedRouteState() {
        val root = folder.newFolder()
        fun record(name: String) = File(root, name)
        val file = AtomicFile(record("record"))
        assertEquals(null, file.openRouteRecord())
        record("record.new").writeText("incomplete")
        assertEquals(null, file.openRouteRecord())
        record("record.bak").writeText("approved")
        assertEquals("approved", file.openRouteRecord()?.bufferedReader()?.use { it.readText() })
        assertFalse(record("record.bak").exists())
        record("record.bak").writeText("confirmed")
        assertEquals("confirmed", file.openRouteRecord()?.bufferedReader()?.use { it.readText() })

        val base = plan()
        val state = LocalSelectorState(root) { SecretKeySpec(ByteArray(32) { it.toByte() }, "AES") }
        val selected = base.select(6, 1)
        legacySelections(root, base, selected)
        val saved = record("vpn-local-selectors.enc")
        val backup = record(saved.name + ".bak")
        assertTrue(saved.renameTo(backup))
        assertEquals(selected.digest, state.apply(base).digest)
        assertTrue(saved.renameTo(backup))
        backup.writeBytes(ByteArray(40))
        assertThrows(Exception::class.java) { state.apply(base) }
    }

    @Test fun selectionsAreRevisionScopedAndEncrypted() {
        val p = plan()
        val root = folder.newFolder()
        val state = LocalSelectorState(root) { SecretKeySpec(ByteArray(32) { it.toByte() }, "AES") }
        val selection = p.select(6, 1)
        assertEquals(p.digest, state.apply(p).digest)
        legacySelections(root, p, selection)
        assertEquals(selection.digest, state.apply(p).digest)
        assertEquals(p.home("tls").digest, state.apply(p.home("tls")).digest)
        val file = requireNotNull(root.listFiles()).single()
        val bytes = file.readBytes()
        assertFalse(bytes.decodeToString().contains(p.digest))
        bytes[bytes.lastIndex] = (bytes.last().toInt() xor 1).toByte()
        file.writeBytes(bytes)
        assertThrows(Exception::class.java) { state.apply(p) }
    }

    @Test fun lostSelectorRepliesRestoreOnlyTheOwningSession() {
        var selected = 0
        var live = true
        var writes = 0
        var reloads = 0
        fun apply(change: (Int) -> Boolean) = LocalGroupCommit.apply(
            0, 1, { live }, { selected }, change, { ++writes }, { reloads++ }
        )
        // A failed Binder reply is not proof that the engine rejected the request.
        assertEquals(null, apply { selected = it; it == 0 })
        assertEquals(0, selected)
        assertEquals(0, writes)
        assertEquals(0, reloads)
        assertEquals(null, apply { selected = it; if (it == 1) error("reply lost") else true })
        assertEquals(0, selected)
        assertEquals(0, reloads)
        assertEquals(null, apply { selected = it; live = false; true })
        assertEquals(1, selected) // No compensating mutation on the new network epoch.
        assertEquals(1, reloads)
        assertEquals(0, writes)
        selected = 0
        live = true
        assertEquals(null, LocalGroupCommit.apply<Int>(0, 1, { live }, { selected },
            { selected = it; true }, { error("disk write") }, { reloads++ }))
        assertEquals(2, reloads)
        selected = 0
        assertEquals(1, apply { selected = it; true })
        assertEquals(1, selected)
        assertEquals(1, writes)
        assertEquals(2, reloads)
    }

    @Test fun onlySelectorsAcceptChanges() {
        val p = plan()
        val next = p.select(6, 1)
        assertNotEquals(p.digest, next.digest)
        assertEquals(0, p.describe().getJSONArray("groups").getJSONObject(1).getInt("selected"))
        assertEquals(1, next.describe().getJSONArray("groups").getJSONObject(1).getInt("selected"))
        val report = array(JSONObject().put("index", 1).put("manual", false).put("size", 2)
            .put("selected", 1).put("udp", 0))
        val live = next.describe(report).getJSONArray("groups").getJSONObject(0)
        assertEquals(1, live.getInt("selected"))
        assertEquals(0, live.getInt("udp"))
        assertThrows(IllegalArgumentException::class.java) { p.select(1, 0) }
        assertThrows(IndexOutOfBoundsException::class.java) { p.select(6, 2) }
    }

    @Test fun refusesUntrustedOptionsAndMalformedInput() {
        val input = document()
        val raw = input.toString()
        val bad = listOf(raw.replaceFirst("{", "{\"route\":{},"),
            raw.replaceFirst("{", "{\"LOCAL_ROUTES\":{},"),
            raw.replace("\"version\":1", "\"version\":\"1\""), raw + " {}",
            raw.replace("\"block_inbound\":true", "\"block_inbound\":false"),
            JSONObject(raw).put("experimental", JSONObject()).toString(),
            JSONObject(raw).put("inbounds", JSONArray()).toString(),
            JSONObject(raw).apply { getJSONArray("outbounds").getJSONObject(4).put("state_directory", "/test") }.toString(),
            JSONObject(raw).apply { getJSONObject("route").getJSONArray("rule_set").getJSONObject(0).put("url", "file:///test") }.toString())
        for (text in bad) {
            val failure = assertThrows(IllegalArgumentException::class.java) { LocalRoutePlan.parse(text) }
            assertEquals("invalid_local_route_document", failure.message)
            assertEquals(null, failure.cause)
        }
    }
}
