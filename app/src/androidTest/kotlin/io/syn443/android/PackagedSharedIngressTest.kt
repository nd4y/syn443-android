package io.syn443.android

import android.os.ParcelFileDescriptor
import android.os.SystemClock
import bridge.Bridge
import bridge.Protector
import io.syn443.android.vpn.EngineConfig
import io.syn443.android.vpn.ManagedAdaptiveRoutes
import io.syn443.android.vpn.RouteSnapshot
import io.syn443.decision.NetworkMode
import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import io.syn443.recovery.RouteScope
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.Base64
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

/** AC47 on the installed JNI engine. No user profile, VPN permission or external server. */
class PackagedSharedIngressTest {
    private fun now() = SystemClock.elapsedRealtime()

    private fun config(ports: List<Int>): String {
        fun encode(value: String) = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(Canonical.encode(Canonical.parse(value)).toByteArray())
        val catalogue = (0..4).joinToString(",", "{", "}") { i ->
            """"hop-0$i":{"server":"127.0.0.1","server_port":${ports[i]},"tag":"hop-0$i","type":"http"}"""
        }
        val modes = JSONArray(NetworkMode.policyModes.map { it.name })
        val hops = (0..4).joinToString(",") { i ->
            """{"id":"hop-0$i","entryModes":$modes,"exitClass":"INTERNAL","features":["TCP","IPV4"]}"""
        }
        // Two different exits behind the same entry. Both groups also have
        // an independent path. A sibling behind the failed root is ineligible.
        val graph = """{"schemaVersion":1,"hops":[$hops],"edges":[
            {"from":"hop-00","to":"hop-01","features":["TCP","IPV4"]},
            {"from":"hop-00","to":"hop-02","features":["TCP","IPV4"]},
            {"from":"hop-03","to":"hop-04","features":["TCP","IPV4"]}],
            "templates":[
            {"id":"a","slots":[["hop-00"],["hop-01","hop-02"]]},
            {"id":"alt","slots":[["hop-00"],["hop-02"]]},
            {"id":"b","slots":[["hop-03"],["hop-04"]]}],
            "groups":[
            {"id":"group-00","intent":"INTERNAL","features":["TCP","IPV4"],"templates":["a","b"]},
            {"id":"group-01","intent":"INTERNAL","features":["TCP","IPV4"],"templates":["alt","b"]}]}"""
        val check = """{"method":"ssh_banner","target":"127.0.0.1:${ports[5]}"}"""
        return """{"outbounds":[
            {"type":"syn443-adaptive","tag":"managed-00","group":"group-00"},
            {"type":"syn443-adaptive","tag":"managed-01","group":"group-01"}],
            "route":{"final":"managed-01"},
            "route_checks":[
            {"outbound":"managed-00","required":true,"checks":[$check]},
            {"outbound":"managed-01","required":true,"checks":[$check]}],
            "adaptive_routes":{"schemaVersion":1,"graphB64":"${encode(graph)}","catalogueB64":"${encode(catalogue)}",
            "groups":{"group-00":"managed-00","group-01":"managed-01"}}}"""
    }

    /** One bounded request per hop. All listeners are bound before JNI starts.
     * Only this fixture's ports can be dialled, regardless of the CONNECT text. */
    private class Wire : Closeable {
        private val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        private val listeners = mutableListOf<ServerSocket>()
        private val pool = Executors.newFixedThreadPool(3)

        fun bind(): List<Int> = List(6) {
            ServerSocket(0, 2, loopback).also { listeners.add(it) }.localPort
        }

        private fun headers(client: Socket, next: Int): ByteArray {
            val input = client.getInputStream()
            val data = ByteArrayOutputStream()
            var last = 0
            repeat(4096) {
                val octet = input.read()
                check(octet >= 0) { "truncated CONNECT" }
                data.write(octet)
                last = (last shl 8) or octet
                if (last == 0x0d0a0d0a) {
                    val bytes = data.toByteArray()
                    assertEquals("CONNECT 127.0.0.1:${listeners[next].localPort} HTTP/1.1",
                        bytes.toString(Charsets.US_ASCII).substringBefore("\r\n"))
                    return bytes
                }
            }
            error("oversized CONNECT")
        }

        private fun serve(index: Int, handle: (Socket) -> Unit) = pool.submit {
            listeners[index].apply { soTimeout = 8_000 }.accept().use { client ->
                client.soTimeout = 4_000
                handle(client)
            }
        }

        private fun forward(client: Socket, next: Int) {
            headers(client, next)
            Socket().use { upstream ->
                upstream.connect(InetSocketAddress(loopback, listeners[next].localPort), 2_000)
                upstream.soTimeout = 4_000
                val output = client.getOutputStream()
                output.write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray())
                // Only the entry has a second CONNECT to forward. The final
                // server speaks first, so no second pump or half-close is needed.
                if (next != 5) upstream.getOutputStream().write(headers(client, 5))
                val response = upstream.getInputStream()
                val buffer = ByteArray(256)
                var total = 0
                while (true) {
                    val n = response.read(buffer)
                    if (n < 0) break
                    total += n
                    check(total <= 512) { "unexpected proxy response size" }
                    output.write(buffer, 0, n)
                }
            }
        }

        fun deliver(entry: Int, exit: Int, valid: Boolean = true, checkRoute: () -> Unit) {
            val banner = if (valid) "SSH-2.0-SYN443-Fixture" else "service unavailable"
            val tasks = listOf(
                serve(5) { it.getOutputStream().write("$banner\r\n".toByteArray()) },
                serve(exit) { forward(it, 5) },
                serve(entry) { forward(it, exit) }
            )
            checkRoute()
            tasks.forEach { it.get(5, TimeUnit.SECONDS) }
        }

        fun refuseSharedEntry() = listeners.first().close()

        fun assertQuiet() {
            for (server in listeners.filterNot { it.isClosed }) {
                server.soTimeout = 50
                try {
                    server.accept().use { fail("duplicate or unexpected downstream socket") }
                } catch (_: SocketTimeoutException) { /* No queued request. */ }
            }
        }

        override fun close() {
            listeners.forEach { it.close() }
            pool.shutdownNow()
            check(pool.awaitTermination(10, TimeUnit.SECONDS)) { "loopback worker did not retire" }
        }
    }

    @Test fun packagedSharedIngressRefusalRecoversBothGroupsWithoutExitPenalty() = runScenario(false)

    @Test fun packagedSharedSshResponseRecoversWithoutExitPenalty() = runScenario(true)

    private fun runScenario(sharedResponse: Boolean) {
        Wire().use { wire ->
            val raw = config(wire.bind())
            EngineConfig.validateAssigned(raw)
            val scope = RouteScope(1, 2, 3, "packaged-ingress", Policy.hash(raw))
            val routes = checkNotNull(ManagedAdaptiveRoutes.read(raw))
            val dns = AtomicBoolean()
            val protector = object : Protector {
                override fun protect(socket: Int) { check(socket >= 0) }
                override fun physicalInterfaces() = "[]"
                override fun exchangeDNS(query: ByteArray): ByteArray {
                    dns.set(true)
                    return byteArrayOf()
                }
            }
            try {
                RouteSnapshot.configure(raw, scope.config)
                RouteSnapshot.owner(scope)
                routes.bind(scope, NetworkMode.WIFI, 1)
                ParcelFileDescriptor.open(File("/dev/null"), ParcelFileDescriptor.MODE_READ_WRITE).use { fd ->
                    val local = JSONObject(raw).put("log", JSONObject().put("disabled", true)).put("inbounds", JSONArray())
                    val core = Bridge.newRuntime(local.toString(), routes.controlFrame(), fd.fd, protector, "lo", 1, now() + 90_000)
                    try {
                        core.start()
                        exercise(wire, scope, routes, core, sharedResponse)
                    } finally {
                        core.close()
                    }
                }
                wire.assertQuiet()
                assertFalse(dns.get())
            } finally {
                RouteSnapshot.owner(null)
                RouteSnapshot.configure(null, "")
            }
        }
    }

    private fun exercise(wire: Wire, scope: RouteScope, routes: ManagedAdaptiveRoutes, core: bridge.Runtime, sharedResponse: Boolean) {
        val deadline = now() + 55_000
        val commands = ArrayDeque<String>()
        val failures = mutableListOf<Long>()
        val dispatch: (String) -> Unit = {
            val envelope = JSONObject(it)
            assertEquals("adaptive", envelope.getString("kind"))
            commands.addLast(envelope.getString("commandJson"))
        }
        fun consume(report: JSONObject) {
            assertTrue(report.getBoolean("ready"))
            assertTrue(JSONObject(routes.controlFrame()).getString("scope") == report.getString("policyScope"))
            routes.report(report, now(), dispatch, onConfirmedFailure = { failures += it }) { _, _ -> }
        }
        fun issue(kind: String): JSONObject {
            assertEquals(1, commands.size)
            val command = commands.removeFirst()
            val parsed = JSONObject(command)
            assertEquals(kind, parsed.getString("command"))
            assertTrue("JNI rejected $kind", core.adaptiveCommand(command))
            return parsed
        }
        fun completed(start: JSONObject): JSONObject {
            val until = minOf(deadline, now() + 12_000)
            while (now() < until) {
                val report = JSONObject(core.adaptiveStatus())
                if (!report.getBoolean("running") && report.getString("request") == start.getString("request")) {
                    assertEquals(start.getString("group"), report.getString("group"))
                    assertEquals(start.getJSONArray("hops").toString(), report.getJSONArray("hops").toString())
                    assertEquals(start.getLong("nativeEpoch"), report.getLong("nativeEpoch"))
                    assertTrue(start.getString("scope") == report.getString("scope"))
                    return report
                }
                SystemClock.sleep(25)
            }
            error("JNI did not complete the current check")
        }
        fun start(group: String, entry: Int, exit: Int): JSONObject {
            // Use real elapsed time for both the admission budget and native
            // CLOCK_BOOTTIME receipts, including CPU-only frontier advances.
            val until = minOf(deadline, now() + 12_000)
            assertTrue(commands.isEmpty())
            while (commands.isEmpty() && now() < until) {
                routes.tick(now(), true, true, dispatch)
                if (commands.isEmpty()) SystemClock.sleep(100)
            }
            assertEquals("missing start for $group", 1, commands.size)
            val offered = JSONObject(commands.first())
            assertEquals(group, offered.getString("group"))
            assertEquals(JSONArray(listOf("hop-0$entry", "hop-0$exit")).toString(), offered.getJSONArray("hops").toString())
            return offered
        }
        fun select(group: String, entry: Int, exit: Int) {
            val offered = start(group, entry, exit)
            wire.deliver(entry, exit) {
                val started = issue("start")
                val proof = completed(started)
                assertEquals("verified", proof.getString("code"))
                assertTrue(proof.getString("receipt").isNotEmpty())
                consume(proof)
                val commit = issue("commit")
                assertEquals(offered.getString("request"), commit.getString("request"))
                assertTrue(proof.getString("receipt") == commit.getString("receipt"))
                val ack = completed(started)
                assertEquals("selected", ack.getString("code"))
                assertTrue(ack.getBoolean("groupSelected"))
                assertTrue(ack.getLong("selectionToken") > 0)
                assertTrue(proof.getString("receipt") == ack.getString("receipt"))
                consume(ack)
                assertTrue(commands.isEmpty())
            }
        }
        fun view(dependencies: Boolean = false) =
            RouteSnapshot.readAt(true, true, scope, now(), includeIngressDependencies = dependencies)

        consume(JSONObject(core.adaptiveStatus()))
        select("group-01", 0, 2)
        select("group-00", 0, 1)
        assertTrue(view().getBoolean("requiredReady"))
        wire.assertQuiet()
        assertTrue(routes.requestGroupCheck(scope, "managed-00"))
        if (sharedResponse) {
            // Preserve both CONNECT hops. Only the final server changes
            // its answer during the incumbent and first alternative checks.
            val failedAt = now()
            for (exit in listOf(1, 2)) {
                start("group-00", 0, exit)
                wire.deliver(0, exit, valid = false) {
                    val failed = completed(issue("start"))
                    assertEquals("check_failed", failed.getString("code"))
                    assertEquals("ssh_banner_mismatch", failed.getString("checkCode"))
                    assertTrue(failed.getBoolean("groupSelected"))
                    assertEquals("", failed.getString("receipt"))
                    assertFalse(failed.has("ingressFailure"))
                    assertFalse(failed.toString().contains("service unavailable"))
                    consume(failed)
                    assertTrue(commands.isEmpty())
                }
                assertFalse(view().getBoolean("requiredReady"))
                assertFalse(view(true).toString().contains("ingressDependency"))
                assertTrue(failures.isEmpty())
            }
            select("group-00", 3, 4)
            assertTrue(now() - failedAt in 0L until 30_000L)
            assertTrue(failures.isEmpty())
            assertTrue(view().getBoolean("requiredReady"))
            val rows = view().getJSONArray("routes")
            assertEquals(2, rows.length())
            val measured = (0..1).associate {
                val row = rows.getJSONObject(it)
                assertEquals("working", row.getString("state"))
                row.getString("label") to row.getJSONArray("measuredPath").toString()
            }
            assertEquals(JSONArray(listOf("hop-03", "hop-04")).toString(), measured["managed-00"])
            assertEquals(JSONArray(listOf("hop-00", "hop-02")).toString(), measured["managed-01"])
            return
        }
        start("group-00", 0, 1)
        // Let the five-second start budget elapse before releasing this port.
        // Nothing creates a new listener between the close and the JNI dial.
        wire.refuseSharedEntry()
        val refused = completed(issue("start"))
        assertEquals("check_failed", refused.getString("code"))
        assertEquals("dial_failed", refused.getString("checkCode"))
        assertTrue(refused.getBoolean("groupSelected"))
        assertEquals("", refused.getString("receipt"))
        assertFalse(refused.toString().contains("127.0.0.1"))
        val failure = refused.getJSONObject("ingressFailure")
        assertEquals(1, failure.getInt("schemaVersion"))
        assertEquals(0, failure.getInt("hopIndex"))
        assertEquals("tcp_refused", failure.getString("kind"))
        consume(refused)
        assertTrue(commands.isEmpty())
        wire.assertQuiet()
        assertFalse(view().getBoolean("requiredReady"))
        assertFalse(view().toString().contains("ingressDependency"))
        val pending = view(true).getJSONArray("routes")
        assertEquals(2, pending.length())
        repeat(2) {
            val dependency = pending.getJSONObject(it).getJSONObject("ingressDependency")
            assertEquals("ingress_tcp_refused", dependency.getString("reason"))
            assertTrue(dependency.getLong("retryInMs") in 1L..30_000L)
        }

        // Force cannot make the rejected shared entry eligible for either
        // group. Both must independently verify and commit the healthy path.
        routes.force()
        select("group-01", 3, 4)
        select("group-00", 3, 4)
        assertTrue(now() - refused.getLong("checkCompletedBootMs") in 0L until 30_000L)
        assertTrue(failures.isEmpty())
        val result = view()
        assertTrue(result.getBoolean("requiredReady"))
        val rows = result.getJSONArray("routes")
        assertEquals(2, rows.length())
        assertEquals(setOf("managed-00", "managed-01"), (0..1).map { rows.getJSONObject(it).getString("label") }.toSet())
        repeat(2) {
            val row = rows.getJSONObject(it)
            assertEquals("working", row.getString("state"))
            assertEquals(JSONArray(listOf("hop-03", "hop-04")).toString(), row.getJSONArray("measuredPath").toString())
        }
    }
}
