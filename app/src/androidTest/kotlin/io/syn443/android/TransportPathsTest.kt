package io.syn443.android

import io.syn443.android.vpn.EngineConfig
import io.syn443.android.vpn.OverlayRuntimeMaterial
import io.syn443.android.vpn.TransportPaths
import io.syn443.identity.Identity
import io.syn443.identity.OverlayAddress
import io.syn443.identity.OverlayCredentialBinding
import io.syn443.identity.TimeWindow
import io.syn443.policy.Policy
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class TransportPathsTest {
    private fun hop(tag: String, type: String, via: String = "") =
        JSONObject().put("type", type).put("tag", tag).also {
            if (via.isNotEmpty()) it.put("detour", via)
            if (type == "ssh") it.put("host_key", "ssh-ed25519 fixture")
        }

    private fun group(tag: String, vararg members: String) =
        hop(tag, "selector").put("outbounds", JSONArray(members.toList()))

    private fun logical(mode: String, vararg children: JSONObject) =
        JSONObject().put("type", "logical").put("mode", mode).put("rules", JSONArray(children.toList()))

    private fun config(vararg nodes: JSONObject) = JSONObject().put("outbounds", JSONArray(nodes.toList()))

    private fun valid(root: JSONObject) = EngineConfig.validate(root.toString())

    private fun denied(root: JSONObject, reason: String) {
        val failure = runCatching { valid(root) }.exceptionOrNull()
        assertTrue(failure is IllegalArgumentException)
        assertEquals(reason, failure?.message)
    }

    @Test fun engineRejectsManagementListenersAndRendersOnlyTun() {
        val state = java.io.File("/synthetic/state")
        val base = config(hop("local", "direct")).put("route", JSONObject().put("final", "local")).toString()
        EngineConfig.validateAssigned(base)
        for (profile in listOf(null, base)) {
            val rendered = JSONObject(EngineConfig.render(profile, state))
            val inputs = rendered.getJSONArray("inbounds")
            assertEquals(1, inputs.length())
            val tun = inputs.getJSONObject(0)
            assertEquals("tun", tun.getString("type"))
            assertTrue(listOf("listen", "listen_port").none { tun.has(it) })
            assertTrue(listOf("experimental", "services").none { rendered.has(it) })
        }
        for (host in listOf("0.0.0.0", "::")) {
            val address = if (host == "::") "[::]:9090" else "$host:9090"
            val listener = JSONObject().put("type", "mixed").put("listen", host).put("listen_port", 9090)
            for (candidate in listOf(
                JSONObject(base).put("inbounds", JSONArray().put(listener)),
                JSONObject(base).put("experimental", JSONObject().put("clash_api",
                    JSONObject().put("external_controller", address))),
                JSONObject(base).put("experimental", JSONObject().put("v2ray_api",
                    JSONObject().put("listen", address))),
            )) {
                denied(candidate, "unsupported root field")
                val raw = candidate.toString()
                assertThrows(IllegalArgumentException::class.java) { EngineConfig.validateAssigned(raw) }
                assertThrows(IllegalArgumentException::class.java) { EngineConfig.render(raw, state) }
            }
        }
    }

    @Test fun allBranchesRespectFourHopLimitIncludingSharedSuffixes() {
        val pool = group("group", "one", "three")
        val exit = hop("four", "vless", "group")
        val root = config(hop("one", "http"), hop("two", "socks", "one"), hop("three", "ssh", "two"), pool, exit)
        valid(root)
        root.getJSONArray("outbounds").put(hop("five", "http", "four"))
        denied(root, "transport_hop_limit")
        pool.put("outbounds", JSONArray().put("one").put("four"))
        denied(root, "transport_cycle")
        pool.put("outbounds", JSONArray().put("absent"))
        denied(root, "missing_transport")
        exit.put("Detour", "one")
        pool.put("outbounds", JSONArray().put("one"))
        denied(root, "ambiguous_transport_field")

        // Two independent three-hop prefixes plus the VLESS exit fit exactly.
        val download = JSONObject().put("server", "download.example.invalid").put("server_port", 443)
            .put("detour", "receive")
        val split = hop("split", "vless", "up3").put("transport", JSONObject()
            .put("type", "xhttp").put("mode", "stream-up").put("download", download))
        val receive = group("receive", "down1", "down3")
        val parallel = config(hop("up1", "http"), hop("up2", "socks", "up1"), hop("up3", "ssh", "up2"),
            hop("down1", "http"), hop("down2", "socks", "down1"), hop("down3", "http", "down2"),
            hop("down4", "socks", "down3"), receive, split)
        valid(parallel)
        receive.put("outbounds", JSONArray().put("down1").put("down4"))
        denied(parallel, "transport_hop_limit")
        receive.put("outbounds", JSONArray().put("split"))
        denied(parallel, "transport_cycle")
        receive.put("outbounds", JSONArray().put("down1").put("down3"))
        download.put("detour", "absent")
        denied(parallel, "missing_transport")
        // A later outbound must see the cached download depth even with no upload detour.
        download.put("detour", "receive")
        split.remove("detour")
        parallel.getJSONArray("outbounds").put(hop("after", "http", "split"))
        denied(parallel, "transport_hop_limit")
    }

    private fun xhttpConfig(transport: JSONObject) = config(hop("exit", "vless")
        .put("server", "192.0.2.1").put("server_port", 443).put("uuid", "00000000-0000-4000-8000-000000000001")
        .put("transport", transport))

    @Test fun xhttpModesUseNativeWhitespaceAndKeepOriginalValues() {
        fun checkTransport(transport: JSONObject) {
            val raw = xhttpConfig(transport).toString()
            EngineConfig.validate(raw)
            EngineConfig.validateAssigned(raw)
            val rendered = JSONObject(EngineConfig.render(raw, java.io.File("/synthetic/state")))
            assertEquals(transport.toString(), rendered.getJSONArray("outbounds").getJSONObject(0)
                .getJSONObject("transport").toString())
        }
        val upload = JSONObject().put("type", "xhttp")
        checkTransport(upload)
        val modes = listOf("", "  ", "auto", "stream-one", "packet-up", "stream-up", "\u0085\tstream-up\r\n")
        for (mode in modes) checkTransport(upload.put("mode", mode))
        // A nil download in a serialized native profile is not a separate leg.
        checkTransport(upload.put("mode", " stream-one ").put("download", JSONObject.NULL))
        val download = JSONObject().put("server", "192.0.2.2").put("server_port", 443)
        upload.put("mode", " packet-up ").put("download", download)
        checkTransport(upload)
        for (mode in modes) {
            download.put("mode", mode)
            checkTransport(upload)
        }
    }

    @Test fun xhttpRejectsInvalidUploadAndDownloadModesBeforeImport() {
        val upload = JSONObject().put("type", "xhttp")
        val root = xhttpConfig(upload)
        val download = JSONObject().put("server", "192.0.2.2").put("server_port", 443)
        for (bad in listOf("unsupported", "AUTO", "stream up", "\u001cauto", 1, false, JSONObject.NULL, JSONArray(), JSONObject())) {
            upload.remove("download")
            upload.put("mode", bad)
            denied(root, "invalid_xhttp_mode")
            upload.put("mode", "packet-up").put("download", download.put("mode", bad))
            denied(root, "invalid_xhttp_mode")
        }
        download.remove("mode")
        download.put("Mode", "auto")
        denied(root, "ambiguous_transport_field")
        download.remove("Mode")
        upload.put("mode", "\u0085stream-one\u00a0")
        denied(root, "xhttp_download_ignored")
        upload.put("mode", "auto").put("download", false)
        denied(root, "invalid_xhttp_download")
        upload.remove("download")
        upload.put("Mode", "auto")
        denied(root, "ambiguous_transport_field")
    }

    @Test fun dnsAndPayloadUseCarrierCapabilitiesWithoutDirectFallback() {
        val entry = hop("entry", "http")
        val exit = hop("exit", "vless", "entry").put("transport", JSONObject().put("type", "xhttp"))
        val resolver = JSONObject().put("detour", "exit").put("server", "2001:db8::1")
        val root = config(entry, exit).put("dns", JSONObject().put("servers", JSONArray().put(resolver)))
        for (kind in listOf("udp", "quic", "h3", "tcp", "https", "tls")) {
            resolver.put("type", kind).put("detour", "exit")
            valid(root)
            resolver.put("detour", "entry")
            if (kind in setOf("udp", "quic", "h3")) denied(root, "dns_udp_unavailable") else valid(root)
        }
        resolver.put("detour", "exit")
        exit.put("tls", JSONObject().put("enabled", true).put("alpn", JSONArray().put("h3")))
        denied(root, "vless_carrier_unavailable")
        entry.put("type", "socks").put("version", "5")
        valid(root)
        // The resolver can be UDP over the exit while the H3 carrier
        // independently requires UDP ASSOCIATE on the SOCKS entry.
        resolver.put("type", "udp")
        valid(root)
        resolver.put("type", "tls")
        entry.put("version", "4a")
        denied(root, "vless_carrier_unavailable")
        exit.remove("tls")
        resolver.put("detour", "entry")
        denied(root, "dns_ipv6_unavailable")

        val tls = JSONObject().put("enabled", true).put("alpn", JSONArray().put("h3").put("h2"))
        val download = JSONObject().put("server", "download.example.invalid").put("server_port", 443).put("tls", tls)
        val transport = JSONObject().put("type", "xhttp").put("mode", "packet-up").put("download", download)
        val separate = hop("down", "socks").put("version", "5")
        val split = config(hop("up", "http"), separate, hop("split", "vless", "up").put("transport", transport))
        // No download detour inherits the TCP-only HTTP entry. No TLS is inherited.
        denied(split, "vless_carrier_unavailable")
        download.put("detour", "")
        denied(split, "vless_carrier_unavailable")
        download.put("detour", "down")
        valid(split)
        download.put("detour", "up")
        tls.put("alpn", JSONArray().put("h2").put("h3"))
        valid(split)
        tls.put("alpn", "h3").put("reality", JSONObject().put("enabled", true))
        valid(split)
        tls.getJSONObject("reality").put("Enabled", false)
        denied(split, "ambiguous_transport_field")
        tls.remove("reality")
        download.put("detour", "down")
        separate.put("version", "4a")
        denied(split, "vless_carrier_unavailable")
        download.remove("tls")
        download.put("server", "2001:db8::1")
        denied(split, "ipv6_entry_unavailable")
        separate.put("version", "5")
        valid(split)
        for (field in listOf("Detour", "Server", "Server_Port", "TLS")) {
            download.put(field, "ambiguous")
            denied(split, "ambiguous_transport_field")
            download.remove(field)
        }
        transport.put("Download", JSONObject())
        denied(split, "ambiguous_transport_field")
        transport.remove("Download")
        download.put("server_port", 0)
        denied(split, "invalid_xhttp_download")
        download.put("server_port", 443)
        transport.put("mode", " stream-one ")
        denied(split, "xhttp_download_ignored")
    }

    private fun managedMesh(tag: String, network: String) = hop(tag, "netbird")
        .put("management_url", "https://control.example.invalid")
        .put("managed", JSONObject().put("overlayId", tag).put("resourceId", "fixture")
            .put("networkId", network).put("identityEpoch", 1)
            .put("setupReference", Identity.hash(network.toByteArray())).put("setupVersion", 1))

    private fun restrictedMesh(via: String) = managedMesh("Mesh", "tenant")
        .put("connection_mode", "direct").put("restricted_detour", via)

    private fun graphDenied(root: JSONObject, reason: String? = null) {
        val failure = assertThrows(IllegalArgumentException::class.java) { TransportPaths.validate(root) }
        if (reason != null) assertEquals(reason, failure.message)
    }

    @Test fun restrictedNetBirdChecksEveryVlessExitAndKeepsDirectPolicyIntact() {
        val mesh = restrictedMesh("Choice").put("direct_ice_timeout_seconds", 8).put("hostname", "fixture")
        val pool = group("pool", "first", "second").put("type", "urltest")
        val second = hop("second", "vless").put("network", "tcp")
        val root = config(mesh, group("Choice", "pool"), pool, hop("first", "vless"), second)
        val original = root.toString()
        val paths = TransportPaths.validate(root)
        assertEquals(setOf("Mesh"), paths.overlayTags)
        assertTrue("Mesh" in paths.tcpTags && "Mesh" !in paths.ipv6Tags)
        assertEquals(original, root.toString())
        second.put("network", "udp")
        graphDenied(root, "unsafe_overlay_path")
        second.remove("network")
        for (type in listOf("http", "direct", "socks")) {
            second.put("type", type)
            graphDenied(root, "unsafe_overlay_path")
        }
        second.put("type", "vless")
        mesh.put("restricted_detour", "missing")
        graphDenied(root, "missing_transport")
        mesh.put("restricted_detour", "Choice")
        second.put("detour", "Mesh")
        graphDenied(root, "transport_cycle")
    }

    @Test fun directReturnPermissionCannotEnterLocalConfigOrAnUnrelatedTransport() {
        val target = "8.8.4.4"
        val field = "direct_return_ipv4"
        val mesh = restrictedMesh("Exit").put(field, target)
        val valid = config(mesh, hop("Exit", "vless"))
        TransportPaths.validate(valid)
        denied(valid, "restricted_overlay_unavailable")
        for (alias in listOf(field, "DIRECT_RETURN_IPV4", "directReturnIPv4", "direct-return-ipv4", "d\u0131rect_return_ipv4")) {
            val ordinary = config(hop("Exit", "vless").put(alias, target))
            graphDenied(ordinary, "ambiguous_transport_field")
            denied(ordinary, "restricted_overlay_unavailable")
            val direct = managedMesh("Mesh", "network").put("connection_mode", "direct").put(alias, target)
            graphDenied(config(direct))
            denied(config(direct), "restricted_overlay_unavailable")
            denied(config(hop("Exit", "vless").put("extra", JSONObject().put(alias, target))),
                "restricted_overlay_unavailable")
            if (alias != field) graphDenied(config(restrictedMesh("Exit").put(alias, target), hop("Exit", "vless")))
        }
    }

    @Test fun restrictedNetBirdRejectsLocalMixedAndAliasedAssignments() {
        val exit = hop("Exit", "vless")
        val mesh = restrictedMesh("Exit")
        TransportPaths.validate(config(mesh, exit))
        for (field in listOf("managed", "connection_mode", "management_url")) {
            graphDenied(config(restrictedMesh("Exit").also { it.remove(field) }, exit))
        }
        for ((field, value) in listOf("type" to "vless", "connection_mode" to "vless", "detour" to "",
            "detour" to "Exit", "Managed" to mesh.getJSONObject("managed"), "Connection_Mode" to "direct",
            "Type" to "netbird", "restricted_Detour" to "Exit", "managed" to JSONObject.NULL,
            "managed" to JSONObject(), "restricted_detour" to 1, "restricted_detour" to JSONObject.NULL)) {
            graphDenied(config(restrictedMesh("Exit").put(field, value), exit))
        }
        for (tag in listOf("", " ", "direct", "syn443_owned", "x".repeat(65))) {
            graphDenied(config(restrictedMesh(tag), hop(tag, "vless")))
            graphDenied(config(restrictedMesh("Exit").put("tag", tag), exit))
        }
        val bound = "V".repeat(64)
        TransportPaths.validate(config(restrictedMesh(bound), hop(bound, "vless")))
        val alias = restrictedMesh("Exit").also { it.remove("restricted_detour") }.put("Restricted_Detour", "Exit")
        graphDenied(config(alias, exit), "ambiguous_transport_field")
        denied(config(alias, exit), "restricted_overlay_unavailable")
        graphDenied(config(mesh, exit, hop("Exit", "direct")), "duplicate_transport")
        graphDenied(config(mesh, exit, managedMesh("other", "tenant")), "one NetBird identity per native process")
    }

    @Test fun restrictedNetBirdCountsCachedDepthAndFourHopBudgetIncludingDownload() {
        val mesh = restrictedMesh("Exit")
        val down = JSONObject().put("server", "download.example.invalid").put("server_port", 443).put("detour", "two")
        val exit = hop("Exit", "vless").put("transport", JSONObject().put("type", "xhttp")
            .put("mode", "stream-up").put("download", down))
        val root = config(hop("one", "http"), hop("two", "socks", "one"), hop("three", "http", "two"), exit, mesh)
        TransportPaths.validate(root)
        down.put("detour", "three")
        graphDenied(root, "transport_hop_limit")
        down.put("detour", "Mesh")
        graphDenied(root, "transport_cycle")
        down.put("detour", "two")
        root.getJSONArray("outbounds").put(hop("extra", "http", "Mesh"))
        graphDenied(root, "transport_hop_limit")

        val levels = config(hop("level0", "vless"))
        val nodes = levels.getJSONArray("outbounds")
        for (i in 1..16) nodes.put(group("level$i", "level${i - 1}"))
        nodes.put(mesh.put("restricted_detour", "level15"))
        TransportPaths.validate(levels)
        mesh.put("restricted_detour", "level16")
        graphDenied(levels, "transport_graph_depth")
    }

    @Test fun restrictedNetBirdRejectsAdaptivePrefixesIncludingSplitDownload() {
        val root = JSONObject(ManagedAdaptiveRoutesFairnessTest().config(choices = 1))
        val down = JSONObject().put("server", "download.example.invalid").put("server_port", 443)
        val exit = hop("Exit", "vless").put("transport", JSONObject().put("type", "xhttp")
            .put("mode", "stream-up").put("download", down))
        val mesh = restrictedMesh("Exit")
        root.getJSONArray("outbounds").put(hop("fixed", "http"))
            .put(group("pool", "fixed", "managed-00")).put(exit).put(mesh)
        TransportPaths.validate(root)
        exit.put("detour", "pool")
        graphDenied(root, "unsafe_overlay_path")
        exit.remove("detour")
        down.put("detour", "pool")
        graphDenied(root, "unsafe_overlay_path")
        down.remove("detour")
        mesh.put("restricted_detour", "managed-00")
        graphDenied(root, "unsafe_overlay_path")
    }

    @Test fun restrictedNetBirdCannotImportOrLaunchAsDirectEvenWithCurrentMaterial() {
        val mesh = restrictedMesh("Exit")
        val root = config(mesh, hop("Exit", "vless"))
        val state = java.io.File("/synthetic/state")
        val digest = Identity.hash("tenant".toByteArray())
        val address = OverlayAddress("fixture", digest, "device-12345", "Mesh", "netbird", "fixture",
            "tenant", 1, mesh.getString("management_url"))
        val binding = OverlayCredentialBinding(address, digest, digest, 1, 0, 10_000)
        fun material(raw: String) = OverlayRuntimeMaterial(binding, Policy.hash(raw), 4, digest, null,
            { true }, { TimeWindow(1_000, 1_000) })
        val raw = root.toString()
        TransportPaths.validate(root)
        denied(root, "restricted_overlay_unavailable")
        assertThrows(IllegalArgumentException::class.java) { EngineConfig.render(raw, state) }
        val local = hop("local", "netbird").put("management_url", mesh.getString("management_url"))
            .put("restricted_detour", "Exit")
        denied(config(local, hop("Exit", "vless")), "restricted_overlay_unavailable")
        local.remove("restricted_detour")
        local.put("unexpected", JSONObject().put("restricted_detour", "Exit"))
        denied(config(local, hop("Exit", "vless")), "restricted_overlay_unavailable")
        material(raw).use {
            assertTrue(it.available())
            assertThrows(IllegalArgumentException::class.java) { EngineConfig.validateAssigned(raw, it) }
            assertThrows(IllegalArgumentException::class.java) { EngineConfig.renderManaged(raw, state, it) }
        }
        // A separately authorized direct-only policy still renders with the same identity.
        mesh.remove("restricted_detour")
        val direct = root.toString()
        material(direct).use {
            EngineConfig.validateAssigned(direct, it)
            val rendered = JSONObject(EngineConfig.renderManaged(direct, state, it)).getJSONArray("outbounds")
            assertEquals("direct", rendered.getJSONObject(0).getString("connection_mode"))
        }
    }

    @Test fun engineRejectsASecondNetBirdNetworkEvenBehindASelector() {
        val a = managedMesh("mesh-a", "tenant-a")
        val b = managedMesh("mesh-b", "tenant-b")
        val local = hop("local", "direct")
        for ((first, second) in listOf(a to b, b to a)) {
            val tag = first.getString("tag")
            valid(config(first))
            valid(config(group("pool", "local", tag), local, first))
            // Selecting the local route cannot defer validation of another identity.
            val pool = group("pool", "local", tag, second.getString("tag")).put("default", "local")
            denied(config(first, second), "one NetBird identity per native process")
            denied(config(pool, local, first, second), "one NetBird identity per native process")
        }
    }

    @Test fun engineRejectsPlannedOverlayProvidersWithOrWithoutManagedMetadata() {
        val local = hop("local", "direct")
        val pool = group("pool", "local", "mesh").put("default", "local")
        for (managed in listOf(false, true)) {
            val mesh = managedMesh("mesh", "tenant")
            if (!managed) mesh.remove("managed")
            valid(config(mesh))
            valid(config(pool, local, mesh))
            for (provider in listOf("tailscale", "zerotier", "overlay.tailscale", "overlay.zerotier")) {
                val planned = JSONObject(mesh.toString()).put("type", provider)
                assertThrows(IllegalArgumentException::class.java) { valid(config(planned)) }
                assertThrows(IllegalArgumentException::class.java) { valid(config(pool, local, planned)) }
            }
        }
    }

    @Test fun relayAndPhysicalUnderlayAreNotInterchangeable() {
        groupMembersRequireArrays()
        val mesh = hop("mesh", "netbird").put("management_url", "https://control.example.invalid")
        val pool = group("pool", "first", "second").put("type", "urltest")
        val second = hop("second", "vless")
        val root = config(mesh, group("nested", "pool"), pool, hop("first", "vless"), second)
        valid(root)
        val cidrs = JSONArray().put("2001:db8::1/128")
        val guard = JSONObject().put("outbound", "mesh").put("ip_cidr", cidrs)
        root.put("route", JSONObject().put("rules", JSONArray().put(guard)))
        denied(root, "route_ipv6_unavailable")
        cidrs.put("192.0.2.1/32")
        valid(root)
        guard.put("ip_version", 6)
        denied(root, "route_ipv6_unavailable")
        root.remove("route")
        for (value in listOf(2, 8, 30)) valid(root.also { mesh.put("direct_ice_timeout_seconds", value) })
        for (value in listOf(0, 1, 31, 8.5, "8")) {
            mesh.put("direct_ice_timeout_seconds", value)
            denied(root, "invalid_direct_ice_timeout")
        }
        mesh.remove("direct_ice_timeout_seconds")
        mesh.put("connection_mode", "vless")
        denied(root, "unsafe_overlay_path")
        mesh.put("detour", "nested")
        valid(root)
        second.put("network", "udp")
        denied(root, "unsafe_overlay_path")
        second.remove("network")
        second.put("type", "direct")
        denied(root, "unsafe_overlay_path")
        mesh.put("connection_mode", "direct")
        denied(root, "unsafe_overlay_path")
    }

    private fun groupMembersRequireArrays() {
        for (type in listOf("selector", "urltest")) {
            val pool = group("pool", "exit").put("type", type)
            val exit = hop("exit", "vless").put("network", "tcp")
            val ordinary = config(pool, exit).put("route", JSONObject().put("final", "pool"))
            val mesh = hop("mesh", "netbird", "nested").put("connection_mode", "vless")
                .put("management_url", "https://control.example.invalid")
            val overlay = config(mesh, group("nested", "pool"), pool, exit)
            for (root in listOf(ordinary, overlay)) {
                pool.put("outbounds", JSONArray().put("exit"))
                valid(root)
                for (invalid in listOf("exit", JSONObject.NULL, JSONArray(), JSONArray().put("exit").put("exit"))) {
                    pool.put("outbounds", invalid)
                    denied(root, "invalid_group_members")
                }
                pool.remove("outbounds")
                denied(root, "invalid_group_members")
            }
        }
    }

    @Test fun explicitRoutesBlockUnsupportedPacketsAndLocalKeyFiles() {
        val ssh = hop("endpoint", "ssh")
        val rule = JSONObject().put("outbound", "pool").put("network", "tcp")
        val root = config(group("pool", "endpoint", "ok"), ssh, hop("ok", "vless"))
            .put("route", JSONObject().put("rules", JSONArray().put(rule)))
        valid(root)
        rule.put("network", JSONArray().put("tcp").put("udp"))
        denied(root, "route_udp_unavailable")
        rule.put("network", "tcp")
        ssh.put("private_key_path", "/synthetic/unavailable")
        denied(root, "ssh_inline_key_required")
        ssh.remove("private_key_path")
        ssh.put("type", "socks").put("version", "4")
        rule.put("ip_version", 6)
        denied(root, "route_ipv6_unavailable")
        ssh.put("version", "5")
        valid(root)
        ssh.put("network", "udp")
        denied(root, "route_tcp_unavailable")
        rule.remove("ip_version")
        rule.put("invert", true)
        valid(root)
        rule.put("Invert", false)
        denied(root, "ambiguous_transport_field")
        rule.remove("Invert")
        rule.put("invert", false)
        denied(root, "route_tcp_unavailable")
        rule.remove("network")
        valid(root)
        root.getJSONObject("route").put("Rules", JSONArray())
        denied(root, "ambiguous_transport_field")

        invertedNetworkRoutes()
        probeTargetsUseTheExitAddressFamily()
        probesNeedTcpPayloadAtEveryExit()
    }

    @Test fun logicalRulesCheckExplicitTrafficOnTheParentExit() {
        val tcp = JSONObject().put("network", "tcp")
        val udp = JSONObject().put("network", JSONArray().put("udp"))
        val v4 = JSONObject().put("ip_version", 4)
        val v6 = JSONObject().put("ip_version", 6)
        val domain = JSONObject().put("domain", "service.example.invalid")
        val root = config(
            hop("entry", "ssh"), hop("both", "vless"), group("pool", "entry", "both"),
            hop("datagrams", "vless", "entry").put("network", "udp")
                .put("transport", JSONObject().put("type", "xhttp").put("mode", "stream-one")),
            hop("v4", "socks").put("version", "4a"), group("mixed", "both", "v4").put("type", "urltest"),
        )
        fun routed(tag: String, rule: JSONObject): JSONObject {
            val row = JSONObject(rule.toString()).put("outbound", tag)
            return root.put("route", JSONObject().put("rules", JSONArray().put(row)))
        }
        val either = logical("or", tcp, udp)
        denied(routed("pool", either), "route_udp_unavailable")
        assertEquals("route_udp_unavailable", assertThrows(IllegalArgumentException::class.java) {
            EngineConfig.validateAssigned(root.toString())
        }.message)
        valid(routed("both", either))
        valid(routed("pool", logical("and", either, tcp)))
        valid(routed("datagrams", logical("and", either, udp)))
        denied(routed("datagrams", logical("or", tcp, domain)), "route_tcp_unavailable")
        valid(routed("pool", logical("or", tcp, domain)))
        denied(routed("pool", logical("or", udp, domain)), "route_udp_unavailable")
        valid(routed("pool", logical("or", udp).put("action", "reject")))

        // An AND can eliminate one entire branch, including its explicit
        // requirements. Evaluating protocol and IP family independently fails here.
        val split = logical("or", logical("and", tcp, v4), logical("and", udp, v6))
        denied(routed("mixed", split), "route_udp_unavailable")
        valid(routed("mixed", logical("and", split, tcp)))
        valid(routed("pool", logical("and", split, v4)))
        denied(routed("pool", logical("and", split, v6)), "route_udp_unavailable")
        denied(routed("mixed", logical("or", v4, JSONObject().put("ip_cidr", "2001:db8::/32"))),
            "route_ipv6_unavailable")
    }

    @Test fun logicalInversionAndOverlayGuardsKeepTheirScope() {
        val root = config(hop("tcp", "http"), hop("v4", "socks").put("version", "4"),
            hop("mesh", "netbird").put("management_url", "https://control.example.invalid"))
        fun routed(tag: String, rule: JSONObject): JSONObject =
            root.put("route", JSONObject().put("rules", JSONArray().put(rule.put("outbound", tag))))
        val tcp = JSONObject().put("network", "tcp")
        val v4 = JSONObject().put("ip_version", 4)
        val v6 = JSONObject().put("ip_version", 6)
        val inverted = logical("or", tcp, v4).put("invert", true)
        denied(routed("tcp", inverted), "route_udp_unavailable")
        denied(routed("v4", logical("or", JSONObject().put("network", "udp"), v4).put("invert", true)),
            "route_ipv6_unavailable")
        valid(routed("tcp", logical("or", JSONObject().put("network", "udp").put("invert", true))))
        valid(routed("v4", logical("and", v6).put("invert", true)))
        denied(routed("v4", logical("and", JSONObject().put("ip_version", 4).put("invert", true))),
            "route_ipv6_unavailable")
        val prefix4 = JSONObject().put("ip_cidr", "192.0.2.0/24")
        val prefix6 = JSONObject().put("ip_cidr", "2001:db8::/32")
        valid(routed("v4", logical("or", prefix6).put("invert", true)))
        valid(routed("mesh", logical("or", prefix4, prefix6)))
        valid(routed("mesh", logical("or", JSONObject().put("ip_cidr",
            JSONArray().put("192.0.2.0/24").put("2001:db8::/32")))))
        denied(routed("mesh", logical("or", prefix6)), "route_ipv6_unavailable")
        denied(routed("mesh", logical("or", prefix4, v6)), "route_ipv6_unavailable")
        denied(routed("v4", logical("or", prefix4, prefix6)), "route_ipv6_unavailable")
        denied(routed("tcp", logical("or", JSONObject().put("Network", "udp"))), "ambiguous_transport_field")
        denied(routed("tcp", logical("or", logical("and", tcp).put("invert", "false"))), "invalid_route_invert")
        denied(routed("tcp", logical("or", logical("and"))), "invalid_logical_route")
        denied(routed("tcp", logical("xor", tcp, v4)), "invalid_logical_route")
    }

    @Test fun automaticGroupProbesUseAllEffectiveExitsWithoutRouteChecks() {
        val legacy = hop("legacy", "socks").put("version", "4a")
        val pool = group("pool", "alias", "dual")
        val auto = group("auto", "dual", "pool").put("type", "urltest")
        val root = config(legacy, hop("alias", "direct", "legacy"), hop("dual", "http", "legacy"), pool, auto)
        valid(root)
        for (target in listOf("https://[2001:db8::1]/", "https://[::ffff:192.0.2.5]:8443/ok")) {
            auto.put("url", target)
            denied(root, "urltest_ipv6_unavailable")
            pool.put("outbounds", JSONArray().put("dual"))
            valid(root)
            pool.put("outbounds", JSONArray().put("alias").put("dual"))
        }
        for (target in listOf("https://probe.example.invalid/path/::1?q=::2", "https://192.0.2.7/")) {
            auto.put("url", target)
            valid(root)
        }
        auto.put("URL", "https://[2001:db8::1]/")
        denied(root, "ambiguous_transport_field")
        auto.remove("URL")
        for (target in listOf("https:///no-host", "ftp://probe.example.invalid/", "//probe.example.invalid/",
            "https://name@probe.example.invalid/", "https://[2001:db8::5]:0/", "https://probe.example.invalid:65536/",
            "https://probe.example.invalid:/", "https://probe.example.invalid/#")) {
            auto.put("url", target)
            denied(root, "invalid_urltest_target")
        }
        for (target in listOf("http://192.0.2.5:1/", "https://probe.example.invalid:65535/")) {
            auto.put("url", target)
            valid(root)
        }
        auto.remove("url")
        root.put("route", JSONObject().put("Final", "legacy"))
        graphDenied(root, "ambiguous_transport_field")
    }

    @Test fun automaticUdpProbeRequiresCompatibleEffectiveExit() {
        val target = "udp://[2001:db8::53]:53?name=probe.example.invalid."
        val auto = group("auto", "entry", "ssh").put("type", "urltest")
        val legacy = hop("legacy", "socks").put("version", "4a")
        val exit = hop("exit", "vless", "entry")
        val pool = group("pool", "entry", "exit").put("default", "exit")
        val root = config(auto, hop("entry", "http"), hop("ssh", "ssh"), legacy, exit, pool,
            hop("bad-alias", "direct", "entry"), hop("alias", "direct", "exit"),
            hop("socks", "socks", "entry"), hop("dual", "socks"), hop("mesh", "netbird"))
        fun members(vararg tags: String) { auto.put("outbounds", JSONArray(tags.toList())) }
        valid(root)
        auto.put("udp_url", "")
        valid(root)
        auto.put("udp_url", target)
        denied(root, "urltest_udp_unavailable")
        val ordinary = root.toString()
        assertEquals("urltest_udp_unavailable", assertThrows(IllegalArgumentException::class.java) {
            EngineConfig.validateAssigned(ordinary)
        }.message)
        assertEquals("urltest_udp_unavailable", assertThrows(IllegalArgumentException::class.java) {
            EngineConfig.render(ordinary, java.io.File("/synthetic/state"))
        }.message)

        // Native URLTest skips explicitly TCP-only members. VLESS still
        // carries UDP over HTTP CONNECT, including via a direct alias.
        members("entry", "ssh", "exit")
        valid(root)
        exit.put("network", "tcp")
        denied(root, "urltest_udp_unavailable")
        members("dual", "exit")
        valid(root)
        exit.put("network", JSONArray().put("udp").put("tcp"))
        members("alias")
        valid(root)

        // These advertise UDP but cannot carry the datagram. An additional
        // healthy member cannot make those scheduled checks compatible.
        for (bad in listOf("legacy", "bad-alias", "socks")) {
            members("exit", bad)
            denied(root, "urltest_udp_unavailable")
        }
        legacy.put("network", "tcp")
        members("legacy", "exit")
        valid(root)
        members("mesh", "exit")
        denied(root, "urltest_ipv6_unavailable")
        auto.put("udp_url", "udp://[::ffff:192.0.2.53]")
        denied(root, "urltest_ipv6_unavailable")
        auto.put("udp_url", "udp://192.0.2.53")
        valid(root)

        // A mutable group cannot rely on its default or borrow a different
        // group's UDP choice. Check every possible current member.
        auto.put("udp_url", target)
        for (type in listOf("selector", "urltest")) {
            if (type == "urltest") pool.remove("default")
            pool.put("type", type).put("outbounds", JSONArray().put("entry").put("exit"))
            members("pool")
            denied(root, "urltest_udp_unavailable")
            members("pool", "dual")
            valid(root)
            pool.put("outbounds", JSONArray().put("mesh").put("exit"))
            denied(root, "urltest_ipv6_unavailable")
            pool.put("outbounds", JSONArray().put("alias").put("exit"))
            members("pool")
            valid(root)
        }
    }

    @Test fun automaticUdpProbeValidatesLiteralServerPortAndQuestion() {
        val auto = group("auto", "exit").put("type", "urltest")
        val root = config(hop("exit", "direct"), auto)
        val label = "a".repeat(63)
        val maxName = "$label.$label.$label." + "b".repeat(61)
        for (target in listOf("udp://192.0.2.53", "udp://192.0.2.53:1/", "udp://[::1]:65535",
            "udp://[::ffff:192.0.2.53]/?name=probe.example.invalid.", "udp://[2001:db8::53]?name=probe",
            "udp://192.0.2.53?name=$maxName", "udp://192.0.2.53?name=test%2Einvalid")) {
            auto.put("udp_url", target)
            valid(root)
        }
        for (target in listOf("tcp://192.0.2.53", "udp://resolver.example.invalid", "udp:///192.0.2.53",
            "udp://user@192.0.2.53", "udp://192.0.2.53/#", "udp://192.0.2.53/dns", "udp://[::1]:",
            "udp://192.0.2.053", "udp://[192.0.2.53]", "udp://192.0.2.53?name=test%00invalid",
            "udp://192.0.2.53:0", "udp://[::1]:65536", "udp://[fe80::1%25test]", "udp://2001:db8::1",
            "udp://0.0.0.0", "udp://[::]", "udp://224.0.0.1", "udp://[ff02::1]", "udp://192.0.2.53?name=",
            "udp://192.0.2.53?name=$maxName.", "udp://192.0.2.53?name=${label}x.invalid",
            "udp://192.0.2.53?name=test..invalid", "udp://192.0.2.53?name=.invalid",
            "udp://192.0.2.53?name=one&name=two", "udp://192.0.2.53?other=two",
            "udp://192.0.2.53?name=test%2Finvalid", 53, JSONObject.NULL)) {
            auto.put("udp_url", target)
            denied(root, "invalid_urltest_udp_target")
        }
        auto.remove("udp_url")
        auto.put("UDP_URL", "udp://192.0.2.53")
        denied(root, "ambiguous_transport_field")
    }

    private fun probesNeedTcpPayloadAtEveryExit() {
        // A disabled DNS probe still leaves the group's HTTP check in place.
        val relay = hop("relay", "socks").put("version", "5")
        val chooser = group("auto", "local", "relay").put("type", "urltest")
        val scalar = config(hop("local", "direct"), relay, chooser)
        for (target in listOf<String?>(null, "")) {
            if (target == null) chooser.remove("udp_url") else chooser.put("udp_url", target)
            relay.put("network", "udp")
            denied(scalar, "urltest_tcp_unavailable")
            relay.put("network", "tcp")
            valid(scalar)
            relay.remove("network")
            valid(scalar)
        }
        val vless = hop("packets", "vless").put("network", "udp")
            .put("transport", JSONObject().put("type", "xhttp").put("mode", "stream-one"))
        val socks = hop("socks", "socks").put("version", "5").put("network", JSONArray().put("udp"))
        val probe = JSONObject().put("method", "tcp").put("target", "192.0.2.9:443")
        val row = JSONObject().put("checks", JSONArray().put(probe))
        val auto = group("auto", "local", "pool").put("type", "urltest")
        val root = config(vless, socks, hop("local", "direct"), hop("wrap", "direct", "socks"),
            group("pool", "local", "packets").put("default", "local"), auto)
        denied(root, "urltest_tcp_unavailable")
        // An ordinary selector has no implicit HTTP check.
        auto.put("type", "selector")
        valid(root)
        root.put("route_checks", JSONArray().put(row))
        for ((method, target) in listOf("tcp" to "192.0.2.9:443", "ssh_banner" to "host.example.invalid:22",
            "https_204" to "https://probe.example.invalid/")) {
            probe.put("method", method).put("target", target)
            for (tag in listOf("packets", "socks", "wrap", "pool", "auto")) {
                row.put("outbound", tag).put("required", tag != "socks")
                denied(root, "check_tcp_unavailable")
            }
            valid(root.also { row.put("outbound", "local") })
        }
        // HTTP/3 uses UDP on its carrier, but the final VLESS payload can be TCP.
        val exit = hop("over-h3", "vless", "packets").put("network", "tcp")
            .put("transport", JSONObject().put("type", "xhttp"))
            .put("tls", JSONObject().put("enabled", true).put("alpn", "h3"))
        root.getJSONArray("outbounds").put(exit)
        row.put("outbound", "over-h3")
        valid(root)
        vless.put("network", JSONArray().put("udp").put("tcp"))
        row.put("outbound", "auto")
        auto.put("type", "urltest")
        valid(root)
        socks.put("network", JSONArray())
        row.put("outbound", "wrap")
        valid(root)
        for (bad in listOf("", "tcp,udp", JSONArray().put("tcp").put("other"))) {
            socks.put("network", bad)
            denied(root, "invalid_payload_network")
        }
    }

    private fun probeTargetsUseTheExitAddressFamily() {
        val entry = hop("entry", "socks").put("version", "4a")
        val exit = hop("exit", "vless", "entry").put("server", "192.0.2.2")
        val check = JSONObject().put("method", "tcp").put("target", "[2001:db8::1]:443")
        val checks = JSONArray().put(JSONObject().put("method", "tcp").put("target", "a.example.invalid:443")).put(check)
        val plan = JSONObject().put("outbound", "entry").put("checks", checks)
        val root = config(entry, exit, hop("mesh", "netbird"), hop("http", "http"), hop("ssh", "ssh"),
            hop("local", "direct"), group("mixed", "exit", "entry").put("default", "exit"),
            group("outer", "exit", "mixed").put("type", "urltest"))
            .put("route_checks", JSONArray().put(plan))
        denied(root, "check_ipv6_unavailable")
        for (required in listOf(true, false)) {
            plan.put("required", required)
            for (tag in listOf("entry", "mesh", "mixed", "outer")) {
                plan.put("outbound", tag)
                denied(root, "check_ipv6_unavailable")
            }
        }
        for (tag in listOf("exit", "local", "http", "ssh")) valid(root.also { plan.put("outbound", tag) })
        plan.put("outbound", "entry")
        entry.put("version", "4")
        for ((method, target) in listOf(
            "ssh_banner" to "[::ffff:192.0.2.1]:22", "tls" to "https://[2001:db8::1]:8443/",
            "https_204" to "https://[::1]/check",
        )) {
            check.put("method", method).put("target", target)
            denied(root, "check_ipv6_unavailable")
        }
        check.put("method", "https_exit_ip").put("expected_ip", "2001:db8::2")
            .put("target", "https://address.example.invalid:443/ip:6?q=2001:db8::1")
        valid(root)
        check.put("target", "https://192.0.2.1:443/")
        valid(root)
        check.put("target", "https://[2001:db8::1]/")
        denied(root, "check_ipv6_unavailable")
        entry.put("version", "5")
        valid(root)
        plan.put("outbound", "outer")
        valid(root)
    }

    @Test fun invertedIpVersionChecksTheOppositeFamilyWithoutGuessingCidrScope() {
        val rule = JSONObject().put("action", "route").put("invert", true)
        val root = config(
            hop("v4", "socks").put("version", "4a"), hop("dual", "socks").put("version", "5"),
            hop("via", "direct", "v4"), group("inner", "dual", "via"),
            group("outer", "dual", "inner").put("type", "urltest"),
        ).put("route", JSONObject().put("rules", JSONArray().put(rule)))
        for (tag in listOf("v4", "via", "outer")) {
            rule.put("outbound", tag).put("ip_version", 4)
            denied(root, "route_ipv6_unavailable")
            rule.put("ip_version", 6)
            valid(root)
        }
        rule.put("outbound", "dual").put("ip_version", 4)
        valid(root)
        rule.remove("ip_version")
        rule.put("outbound", "v4").put("ip_cidr", "192.0.2.0/24")
        valid(root)
        rule.put("ip_cidr", "2001:db8::/32")
        valid(root)
        rule.put("invert", false)
        denied(root, "route_ipv6_unavailable")
    }

    private fun invertedNetworkRoutes() {
        val ssh = hop("entry", "ssh")
        val exit = hop("exit", "vless", "entry").put("network", "udp")
            .put("transport", JSONObject().put("type", "xhttp").put("mode", "stream-one"))
        val rule = JSONObject().put("action", "route").put("invert", true)
        val root = config(ssh, exit, hop("both", "vless"), group("pool", "entry", "both"))
            .put("route", JSONObject().put("rules", JSONArray().put(rule)))

        for (value in listOf("tcp", JSONArray().put("tcp"), JSONArray().put("tcp").put("tcp"))) {
            rule.put("network", value).put("outbound", "entry")
            denied(root, "route_udp_unavailable")
            rule.put("outbound", "pool")
            denied(root, "route_udp_unavailable")
            rule.put("outbound", "exit")
            valid(root)
        }
        for (value in listOf("udp", JSONArray().put("udp"), JSONArray().put("udp").put("udp"))) {
            rule.put("network", value).put("outbound", "exit")
            denied(root, "route_tcp_unavailable")
            rule.put("outbound", "pool")
            valid(root)
        }
        for (value in listOf(JSONArray(), JSONArray().put("tcp").put("udp"), JSONArray().put("udp").put("tcp"))) {
            rule.put("network", value).put("outbound", "entry")
            valid(root)
            rule.put("outbound", "exit")
            valid(root)
        }

        rule.remove("network")
        rule.put("ip_version", 6).put("outbound", "entry")
        valid(root)
        rule.put("network", "tcp")
        denied(root, "route_udp_unavailable")
        rule.put("invert", "true")
        denied(root, "invalid_route_invert")
        rule.put("invert", 1)
        denied(root, "invalid_route_invert")
    }
}
