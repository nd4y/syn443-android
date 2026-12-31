package io.syn443.android

import android.app.ActivityManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.net.ConnectivityManager
import android.net.InetAddresses
import android.net.NetworkCapabilities
import android.net.wifi.WifiConfiguration
import android.net.wifi.WifiManager
import androidx.core.net.toUri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.DeadObjectException
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.os.Process as AndroidProcess
import android.os.SystemClock
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import android.util.Base64
import androidx.test.core.app.ActivityScenario
import androidx.test.platform.app.InstrumentationRegistry
import io.syn443.android.acceptance.TunnelTrafficProvider
import io.syn443.android.vpn.withControllerReader
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TestName
import java.io.IOException
import java.io.FileInputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

// Never return the provider's shell output. Only a single, delimited token
// from the finite fixture vocabulary can enter an assertion.
internal fun udpTrace(reply: String, size: Int, overlay: Boolean = false): String {
    val key = if (overlay) "udpOverlay" else "udpSockets"
    val alphabet = if (overlay) "dtx" else "nrx"
    return Regex("""(?:^|[\[{, ])$key=([$alphabet]{$size})(?=[,\]} ]|$)""")
        .findAll(reply).singleOrNull()?.groupValues?.get(1) ?: "unknown"
}

private fun udpOwner(reply: String): String =
    Regex("""(?:^|[\[{, ])udpOwner=(stable|changed|no_vpn|no_dns|no_routes|unknown)(?=[,\]} ]|$)""")
        .findAll(reply).singleOrNull()?.groupValues?.get(1) ?: "unknown"

// A selection request is never evidence of a usable physical network.
@Suppress("DEPRECATION")
internal fun selectApi29FixtureWiFi(
    instrumentation: android.app.Instrumentation,
    optIn: String?,
    awaitEnabled: (WifiManager) -> Boolean = { it.isWifiEnabled }
): String {
    // The host supplies this opt-in only after verifying GitHub Actions,
    // emulator serial and the exact disposable syn443-ci AVD name.
    require(BuildConfig.DEBUG && Build.VERSION.SDK_INT == 29 &&
        Build.HARDWARE in setOf("ranchu", "goldfish") && optIn == "api29-open") {
        "Saved fixture selection requires the disposable API29 CI emulator"
    }
    val automation = instrumentation.uiAutomation
    val airplane = automation.executeShellCommand("cmd connectivity airplane-mode")
    require(ParcelFileDescriptor.AutoCloseInputStream(airplane).use {
        it.readBytes().toString(Charsets.UTF_8).trim() == "enabled"
    })
    // Android10's public enableNetwork API admits NETWORK_SETTINGS callers.
    // No manifest grant, hidden API, new network or real-device path.
    automation.adoptShellPermissionIdentity("android.permission.NETWORK_SETTINGS",
        "android.permission.ACCESS_WIFI_STATE")
    try {
        val wifi = instrumentation.targetContext.applicationContext.getSystemService(WifiManager::class.java)
        if (!awaitEnabled(wifi)) return "radio_unavailable"
        val fixture = wifi.configuredNetworks.orEmpty().filter { config ->
            config.SSID == "\"AndroidWifi\"" && config.networkId >= 0 &&
                config.allowedKeyManagement.cardinality() == 1 &&
                config.allowedKeyManagement.get(WifiConfiguration.KeyMgmt.NONE) &&
                config.preSharedKey == null && config.wepKeys?.all { it == null } != false
        }.singleOrNull() ?: return "no_match"
        return if (wifi.enableNetwork(fixture.networkId, true)) "requested" else "rejected"
    } finally {
        automation.dropShellPermissionIdentity()
    }
}

/** Hermetic real TUN -> Go TCP/IP stack -> HTTP CONNECT proxy -> synthetic HTTP response. */
class VpnLifecycleTest {
    @get:Rule val testName = TestName()

    @Test fun intentSentinelIsNonWakeupAndCancelledByStop() {
        connect()
        val alarm = shell("dumpsys alarm").toString(Charsets.UTF_8)
        val action = alarm.indexOf("io.syn443.USER_INTENT_MARKER")
        assertTrue("OS must retain the Force stop marker", action >= 0)
        val start = alarm.lastIndexOf("Alarm{", action).coerceAtLeast(0)
        val end = alarm.indexOf("Alarm{", action).takeIf { it >= 0 } ?: alarm.length
        assertTrue("Sentinel must not wake the device", Regex("type[= ]3\\b").containsMatchIn(alarm.substring(start, end)))
        call("disconnect")
        await { pid() == null }
        val marker = android.app.PendingIntent.getBroadcast(context, 4431,
            android.content.Intent(context, io.syn443.android.vpn.BootReceiver::class.java).setAction("io.syn443.USER_INTENT_MARKER"),
            android.app.PendingIntent.FLAG_NO_CREATE or android.app.PendingIntent.FLAG_IMMUTABLE)
        assertNull("Stop must cancel both marker and ownership sentinel", marker)
    }
    @Test fun physicalIdentitySocketBypassesTheRunningVpnProxy() {
        connect()
        // The ordinary process socket reaches the hermetic VPN proxy first.
        runCatching {Socket().use {it.connect(java.net.InetSocketAddress("198.51.100.11",80),1500);it.outputStream.write(1)}}
        await {controlProbes.get()==1}
        // Android may publish a new private-DNS validation/link snapshot while the
        // emulator settles. Such an in-flight request must fail its original fence.
        // Start a fresh request rather than silently rebinding the invalidated one.
        val end=android.os.SystemClock.elapsedRealtime()+10_000
        var completed=false
        while(!completed && android.os.SystemClock.elapsedRealtime()<end) {
            try {
                val route=io.syn443.android.vpn.PhysicalIdentityRoute.capture(context)
                assertTrue(route.resolve("localhost").isNotEmpty())
                // No HTTP or credentials: an unanswered documentation address is enough
                // to prove every attempt bypasses the active VPN's CONNECT proxy.
                Socket().use {socket->route.bind(socket);runCatching {socket.connect(java.net.InetSocketAddress("198.51.100.11",80),1500)}}
                route.check();completed=true
            } catch(e:io.syn443.identity.DeliveryException) {
                assertEquals(io.syn443.identity.DeliveryFailure.TRANSPORT,e.reason)
            }
            assertEquals(1,controlProbes.get())
            if(!completed)Thread.sleep(200)
        }
        assertTrue("No stable physical request completed within the bounded fixture window",completed)
        Thread.sleep(250)
        assertEquals(1,controlProbes.get());assertTrue(status().getBoolean("desiredOn"))
    }
    @Test fun externalConnectExtraCannotTurnVpnOn() {
        scenario.close()
        scenario = ActivityScenario.launch(android.content.Intent(context, MainActivity::class.java)
            .addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK).putExtra("syn443.connect", true)
            .putExtra("syn443.consentGeneration", status().optLong("generation")))
        Thread.sleep(1500)
        assertFalse(status().getBoolean("desiredOn"))
        assertNull(pid())
    }
    @Test fun duplicateEngineFieldsCannotReplaceConfiguration() {
        val before = status().getString("configRevision")
        val invalid = """{"outbounds":[{"type":"direct","tag":"direct","tag":"other"}]}"""
        val result = context.contentResolver.call(uri, "import", Base64.encodeToString(invalid.toByteArray(), Base64.NO_WRAP), null)
        assertFalse(result!!.getBoolean("ok"))
        assertEquals(before, status().getString("configRevision"))
    }
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val uri = "content://io.syn443.control".toUri()
    private lateinit var scenario: ActivityScenario<MainActivity>
    private lateinit var server: ServerSocket
    private val workers = Executors.newFixedThreadPool(4)
    private val tunnels = AtomicInteger()
    private val controlProbes = AtomicInteger()
    private val ipv4ApplicationRequests = AtomicInteger()
    private val ipv6ApplicationRequests = AtomicInteger()
    private val ipv6Receipts = ConcurrentHashMap.newKeySet<String>()
    @Volatile private var serving = true
    private val peerSockets = ConcurrentHashMap.newKeySet<Socket>()
    private val fixtureFailure = AtomicReference<Throwable?>()
    private var fixtureReady = false
    private var firstDeadline: AssertionError? = null
    @Volatile private var idleTimeoutMs = 10_000
    private fun shell(command: String) = instrumentation.uiAutomation.executeShellCommand(command).use { fd ->
        FileInputStream(fd.fileDescriptor).use { it.readBytes() }
    }
    private fun call(method: String, arg: String? = null) {
        assertTrue("Control command failed: $method", context.contentResolver.call(uri, method, arg, null)?.getBoolean("ok") == true)
    }
    private fun status() = JSONObject(checkNotNull(context.contentResolver.call(uri, "status", null, null)?.getString("json")))
    private fun resetReady():Boolean {
        val reply=context.contentResolver.call(uri,"test-reset-ready",null,null)
        assertTrue("Read-only fixture readiness command rejected",reply?.getBoolean("ok")==true)
        return reply!!.getBoolean("ready")
    }
    private fun stoppedForFixture(observed: JSONObject = status()):Boolean {
        return !observed.optBoolean("desiredOn") && observed.optString("phase")=="Off" &&
            observed.optBoolean("engineStateKnown") && observed.opt("engineActive")==false && pid()==null && resetReady()
    }
    private fun pid() = context.getSystemService(ActivityManager::class.java).runningAppProcesses
        ?.firstOrNull { it.uid == AndroidProcess.myUid() && it.processName == "${context.packageName}:engine" }?.pid
    private fun wifiPresent(requireValidated: Boolean = false): Boolean {
        val connectivity = context.getSystemService(ConnectivityManager::class.java)
        return connectivity.allNetworks.any {
            connectivity.getNetworkCapabilities(it)?.let { caps ->
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
                    !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                    (!requireValidated || caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                        caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                        caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED) &&
                        caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED))
            } == true
        }
    }

    private fun prepareFixtureWiFi() {
        assertEquals("enabled", shell("cmd connectivity airplane-mode").toString(Charsets.UTF_8).trim())
        if (wifiPresent(requireValidated = true)) return
        val started = android.os.SystemClock.elapsedRealtime()
        enableFixtureWiFi()
        // API30+ selection is only preparation for the next independent test.
        // API29 explicitly selects the saved synthetic AP when enabling its
        // radio; those cases prove VPN recovery, not automatic AP association.
        if (Build.VERSION.SDK_INT >= 30 && !waitUntil(started + 12_000) { wifiPresent() }) {
            shell("cmd wifi connect-network AndroidWifi open")
        }
        if (!waitUntil(started + 35_000) { wifiPresent(requireValidated = true) }) {
            failDeadline("unavailable_before_test")
        }
    }

    private fun enableFixtureWiFi() {
        shell("svc wifi enable")
        if (Build.VERSION.SDK_INT == 29) {
            val result = selectApi29FixtureWiFi(instrumentation,
                InstrumentationRegistry.getArguments().getString("syn443CiFixtureWifi")) { wifi ->
                waitUntil(SystemClock.elapsedRealtime() + 8_000) { wifi.isWifiEnabled }
            }
            if (result != "requested") failDeadline("association_unavailable")
        }
    }

    private fun awaitFixtureRecovery(predicate: () -> Boolean) {
        val deadline = android.os.SystemClock.elapsedRealtime() + 60_000
        if (!waitUntil(deadline) { wifiPresent(requireValidated = true) && predicate() }) {
            val fixtureStage = if (wifiPresent(requireValidated = true)) null else "unavailable_after_enable"
            failDeadline(fixtureStage)
        }
    }

    private fun await(timeout: Long = 35_000, stage: String = "scenario", predicate: () -> Boolean) {
        val end = android.os.SystemClock.elapsedRealtime() + timeout
        // A failed responder must not prevent Stop from draining its owner.
        if (!waitUntil(end, checkResponder = stage != "teardown_stop", predicate = predicate)) failDeadline(stage = stage)
    }

    private fun waitUntil(deadline: Long, checkResponder: Boolean = true, predicate: () -> Boolean): Boolean {
        while (android.os.SystemClock.elapsedRealtime() < deadline) {
            if (checkResponder) fixtureFailure.get()?.let { throw AssertionError("Unexpected loopback fixture failure",it) }
            if (predicate()) return true
            Thread.sleep(200)
        }
        return false
    }

    private fun failDeadline(fixtureWifiStage: String? = null, stage: String = "wifi"): Nothing {
        val s = runCatching { status() }.getOrNull()
        fun flag(key: String) = (s?.opt(key) as? Boolean)?.toString() ?: "unknown"
        val phase = s?.optString("phase")?.takeIf { it in setOf("Off", "NoNetwork", "Online", "Starting",
            "Connecting", "Recovering", "Degraded", "NeedsAction", "NeedsPermission", "NeedsLogin", "NeedsUnlock",
            "BlockedByPolicy") } ?: "unknown"
        val reason = s?.optString("reason")?.takeIf { it in setOf("network_unavailable", "network_changed",
            "network_capabilities_changed", "captive_portal", "dns_resolution_failed", "tls_failed",
            "transport_failed", "transport_eof", "required_https_ok", "native_start_failed", "native_release_timeout",
            "policy_gate_pending", "health_check_timeout", "awaiting_identity_release", "native_bind_failed",
            "native_binding_died", "native_binding_timeout", "native_died", "native_disconnected",
            "native_handshake_failed", "native_ipc_failed", "native_late_start", "native_null_binding",
            "native_progress_timeout", "native_restart_budget", "native_start", "retry_scheduled", "user_stop") } ?: "other"
        val wifi = runCatching { wifiPresent() }.getOrNull()?.toString() ?: "unknown"
        val engine = runCatching {
            context.getSystemService(ActivityManager::class.java).runningAppProcesses
                ?.any { it.uid == AndroidProcess.myUid() && it.processName == "${context.packageName}:engine" }
        }.getOrNull()?.toString() ?: "unknown"
        val reset = runCatching { resetReady() }.getOrNull()?.toString() ?: "unknown"
        val fixture = fixtureWifiStage?.let { ", fixtureWifi=$it" }.orEmpty()
        val failure = AssertionError("VPN lifecycle deadline exceeded: phase=$phase, reason=$reason, wifi=$wifi, " +
            "stage=$stage, desiredOn=${flag("desiredOn")}, engineStateKnown=${flag("engineStateKnown")}, " +
            "engineActive=${flag("engineActive")}, processPresent=$engine, resetReady=$reset, tunnelSeen=${tunnels.get() > 0}$fixture")
        if (firstDeadline == null) firstDeadline = failure
        throw failure
    }
    @Before fun setup() {
        val emulator = Build.HARDWARE in setOf("ranchu", "goldfish")
        require(emulator) { "Hermetic tests may overwrite synthetic config; physical acceptance uses a separate operator driver" }
        scenario = ActivityScenario.launch(MainActivity::class.java)
        assertNull("Emulator harness must grant VPN permission before instrumentation starts", VpnService.prepare(context))
        call("disconnect")
        await(stage = "setup_stop") { stoppedForFixture() }
        if (testName.methodName !in setOf(
                "externalConnectExtraCannotTurnVpnOn",
                "duplicateEngineFieldsCannotReplaceConfiguration",
                "idleFaultClientClosesWithoutFalseHealthOrEscapingItsWorker",
                "debugShellReadsUnavailableModeAndCannotSelectAStaleNetwork",
            )) prepareFixtureWiFi()
        // Each scenario starts with an independent synthetic budget. No reset
        // occurs inside a scenario; real-device and release calls are rejected.
        call("test-reset")
        server = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        workers.execute {
            while (serving) {
                val socket = try { server.accept() } catch(e:IOException) {
                    if(serving)fixtureFailure.compareAndSet(null,e)
                    break
                }
                peerSockets.add(socket)
                try {
                    workers.execute {
                        try { respond(socket) }
                        catch(e:IOException) {
                            // Faulted/frozen clients may leave an idle TCP stream or reset it.
                            // Closing that stream is not positive VPN/HTTP health evidence.
                            if(e !is SocketTimeoutException && e !is SocketException)fixtureFailure.compareAndSet(null,e)
                        } catch(e:Throwable) {fixtureFailure.compareAndSet(null,e)}
                        finally {closeFixtureSocket(socket)}
                    }
                } catch(e:RejectedExecutionException) {
                    closeFixtureSocket(socket)
                    if(serving)fixtureFailure.compareAndSet(null,e)
                }
            }
        }
        importProxyPolicy(blockIpv6 = false)
        call("test-health", "synthetic-http")
        fixtureReady = true
    }
    private fun importProxyPolicy(blockIpv6: Boolean, dnsPort: Int? = null) {
        val route = JSONObject().put("final", "test-proxy")
        if (blockIpv6) {
            val rule = JSONObject().put("ip_cidr", JSONArray().put("::/0"))
                .put("action", "reject").put("method", "drop")
            route.put("rules", JSONArray().put(rule))
        }
        val proxy = JSONObject().put("type", "http").put("tag", "test-proxy")
            .put("server", "127.0.0.1").put("server_port", server.localPort)
        val config = JSONObject().put("outbounds", JSONArray().put(proxy)).put("route", route)
        if (dnsPort != null) {
            val resolver = JSONObject().put("type", "udp").put("tag", "fixture-dns")
                .put("server", "127.0.0.1").put("server_port", dnsPort)
            config.put("dns", JSONObject().put("servers", JSONArray().put(resolver)).put("final", "fixture-dns"))
        }
        call("import", Base64.encodeToString(config.toString().toByteArray(), Base64.NO_WRAP))
    }
    private fun closeFixtureSocket(socket:Socket) {
        try {socket.close();peerSockets.remove(socket)}
        catch(e:IOException) {fixtureFailure.compareAndSet(null,e)}
    }
    private fun respond(socket: Socket) {
        socket.use {
            socket.soTimeout = idleTimeoutMs
            val reader = socket.getInputStream().bufferedReader()
            val first = reader.readLine() ?: return
            while (!reader.readLine().isNullOrEmpty()) { /* bounded by socket timeout */ }
            if (first.startsWith("CONNECT 198.51.100.11:80 ")) {controlProbes.incrementAndGet();return}
            if (!first.startsWith("CONNECT ")) return
            val target = first.substringBeforeLast(' ').removePrefix("CONNECT ")
            val requestCounter = when {
                target == "203.0.113.10:80" -> tunnels
                target == "203.0.113.43:80" -> ipv4ApplicationRequests
                target.startsWith("[") && target.endsWith("]:80") &&
                    InetAddresses.parseNumericAddress(target.substring(1, target.length - 4)) ==
                    InetAddresses.parseNumericAddress("2001:db8::443") -> ipv6ApplicationRequests
                else -> return
            }
            requestCounter.incrementAndGet()
            socket.getOutputStream().write("HTTP/1.1 200 Connection established\r\n\r\n".toByteArray())
            socket.getOutputStream().flush()
            val get = reader.readLine() ?: return
            if (!get.startsWith("GET /generate_204 ")) {
                if (requestCounter !== ipv6ApplicationRequests) return
                val challenge = Regex("GET /ac21/([0-9a-f]{16}) HTTP/1[.]1").matchEntire(get) ?: return
                ipv6Receipts.add(challenge.groupValues[1])
            }
            while (!reader.readLine().isNullOrEmpty()) { }
            socket.getOutputStream().write("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".toByteArray())
            socket.getOutputStream().flush()
        }
    }
    private fun connect() {
        call("connect")
        await(stage = "connect") { status().optString("phase") == "Online" }
        assertTrue(tunnels.get() > 0)
    }
    @After fun cleanup() {
        // Keep the first deadline visible to the runner even if teardown also fails.
        val previous = firstDeadline
        var failure: Throwable? = previous
        fun step(action: () -> Unit) {
            try { action() } catch (error: Throwable) {
                val primary = failure
                if (primary == null) failure = error else if (primary !== error) primary.addSuppressed(error)
            }
        }
        // A setup failure cannot have started a scenario. Do not spend another
        // Stop deadline for an owner that the setup barrier could not retire.
        if (fixtureReady) {
            step { call("disconnect") }
            step { await(stage = "teardown_stop") { stoppedForFixture() } }
        }
        serving = false
        if (::server.isInitialized) step { server.close() }
        step { workers.shutdownNow() }
        step { peerSockets.toList().forEach(::closeFixtureSocket) }
        step { assertTrue("Loopback fixture workers did not retire", workers.awaitTermination(2, TimeUnit.SECONDS)) }
        if (::server.isInitialized) step { call("test-health", "production-https") }
        if (::scenario.isInitialized) step { scenario.close() }
        step { assertTrue("Loopback fixture left owned sockets", peerSockets.isEmpty()) }
        step { fixtureFailure.get()?.let { throw AssertionError("Unexpected loopback fixture failure", it) } }
        if (previous == null) failure?.let { throw it }
    }
    private fun verifyEarlyEngineRetiresWithoutHost() {
        assertNull(pid())
        val component = ComponentName(context, "io.syn443.android.EarlyEngineProbeService")
        val connected = AtomicReference<IBinder?>()
        val connection = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName, service: IBinder) {
                if (name == component) connected.compareAndSet(null, service)
            }
            override fun onServiceDisconnected(name: ComponentName) = Unit
        }
        val died = AtomicBoolean(false)
        val death = IBinder.DeathRecipient { died.set(true) }
        assertTrue(context.bindService(Intent().setComponent(component), connection, Context.BIND_AUTO_CREATE))
        val remote = try {
            await(10_000) { connected.get()?.isBinderAlive == true && pid() != null }
            val enginePid = checkNotNull(pid())
            assertTrue(enginePid > 0 && enginePid != AndroidProcess.myPid())
            checkNotNull(connected.get()).also {
                it.linkToDeath(death, 0)
                assertTrue(it.isBinderAlive)
            }
        } finally {
            // Keeping BIND_AUTO_CREATE would let Android restart the process after death.
            context.unbindService(connection)
        }
        try {
            await(10_000) { died.get() && !remote.isBinderAlive && stoppedForFixture() }
        } finally {
            if (remote.isBinderAlive) remote.unlinkToDeath(death, 0)
        }
    }

    @Test fun resetReadinessIsReadOnlyAndCannotAuthorizeAnActiveOwner() {
        // Stop may already be durable when a queued service reconciliation
        // briefly attaches to the controller. Observe its retirement without
        // repeating Stop, resetting state or admitting a generation change.
        val generation = status().getLong("generation")
        await(stage = "setup_stop") {
            val observed = status()
            assertEquals(generation, observed.getLong("generation"))
            stoppedForFixture(observed)
        }
        assertEquals(generation, status().getLong("generation"))
        verifyEarlyEngineRetiresWithoutHost()
        assertEquals(generation, status().getLong("generation"))
        connect();val active=status();assertFalse(resetReady())
        assertFalse(context.contentResolver.call(uri,"test-reset",null,null)!!.getBoolean("ok"))
        val unchanged=status();assertEquals(active.getLong("generation"),unchanged.getLong("generation"))
        assertTrue(unchanged.getBoolean("desiredOn"));assertTrue(unchanged.getBoolean("engineActive"))
        call("disconnect");await {stoppedForFixture()}
        assertTrue(resetReady());assertEquals(active.getLong("generation")+1,status().getLong("generation"))
    }
    @Test fun idleFaultClientClosesWithoutFalseHealthOrEscapingItsWorker() {
        idleTimeoutMs = 100
        Socket(InetAddress.getByName("127.0.0.1"),server.localPort).use {client ->
            client.soTimeout = 2_000
            assertEquals("An idle fault client must be closed without a response",-1,client.getInputStream().read())
        }
        assertEquals(0,tunnels.get())
        assertEquals(0,controlProbes.get())
        assertNull(fixtureFailure.get())
    }
    @Test fun realTunTrafficAndExplicitStop() {
        connect()
        val on = status()
        assertTrue(on.getBoolean("desiredOn"))
        assertNotNull(pid())
        fun render(): JSONObject {
            val reply = shell("content call --uri content://io.syn443.operator.read --method config-render").toString(Charsets.UTF_8)
            assertTrue(reply.contains("ok=true"))
            return org.json.JSONTokener(reply.substringAfter("json=", "")).nextValue() as JSONObject
        }
        call("operator-read-access", "grant")
        try {
            val active = render()
            assertEquals("active", active.getString("availability"))
            assertEquals(on.getLong("generation"), active.getLong("generation"))
            val config = active.getJSONObject("configuration")
            assertEquals(1, config.getJSONObject("outboundTypes").getInt("http"))
            assertFalse(config.toString().contains("127.0.0.1") || config.toString().contains("test-proxy"))
            assertEquals(on.getLong("generation"), status().getLong("generation"))
            call("disconnect")
            await { !status().optBoolean("desiredOn") && pid() == null }
            val stopped = render()
            assertEquals("unavailable", stopped.getString("availability"))
            assertFalse(stopped.has("configuration"))
            Thread.sleep(1_500)
            assertFalse(status().getBoolean("desiredOn"))
        } finally { call("operator-read-access", "revoke") }
    }
    private fun awaitOwnedDefaultRoutes() = await { ownsDefaultRoutes() }

    private fun ownsDefaultRoutes(): Boolean {
        val connectivity = context.getSystemService(ConnectivityManager::class.java)
        val tunnelAddress = InetAddresses.parseNumericAddress("fd00:443::1")
        val active = connectivity.activeNetwork ?: return false
        val caps = connectivity.getNetworkCapabilities(active) ?: return false
        val link = connectivity.getLinkProperties(active) ?: return false
        return caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
            link.linkAddresses.any { it.address == tunnelAddress } &&
            link.routes.any { it.isDefaultRoute && it.destination.address is Inet4Address } &&
            link.routes.any { it.isDefaultRoute && it.destination.address is Inet6Address }
    }

    private fun requestFixture(address: String): String? = Socket().use { socket ->
        socket.soTimeout = 3_000
        socket.connect(InetSocketAddress(InetAddresses.parseNumericAddress(address), 80), 3_000)
        socket.getOutputStream().write("GET /generate_204 HTTP/1.1\r\nHost: fixture.invalid\r\nConnection: close\r\n\r\n".toByteArray())
        socket.getInputStream().bufferedReader().readLine()
    }

    @Test fun retainedTunStopsAndRestoresDnsAndIpv6ForAnotherUid() {
        val arguments = InstrumentationRegistry.getArguments()
        val requireLockdown = arguments.containsKey("syn443RequireLockdown")
        if (requireLockdown) require(arguments.getString("syn443RequireLockdown") == "true") {
            "Omit syn443RequireLockdown for the ordinary run or pass exactly true"
        }
        await { wifiPresent(requireValidated = true) }
        val resolver = DatagramSocket(0, InetAddresses.parseNumericAddress("127.0.0.1"))
        // Only presence bits leave the fixture: unrelated datagram, earlier
        // challenge. The boundary is the sample IPC, not a TUN timestamp.
        class DnsWindow(val token: String?, val earlier: List<String>, val sampling: Boolean) {
            val unrelated = AtomicBoolean()
            val late = AtomicBoolean()
            fun bits() = (if (unrelated.get()) "1" else "0") + (if (late.get()) "1" else "0")
        }
        val window = AtomicReference(DnsWindow(null, emptyList(), false))
        // Absent means no matching question. False records a match before send()
        // returns, so even an unfinished reply fails the stopped-phase check.
        val dnsReceipts = ConcurrentHashMap<String, Boolean>()
        val arrivals = ConcurrentHashMap.newKeySet<String>()
        val listening = java.util.concurrent.CountDownLatch(1)
        val worker = workers.submit {
            try {
                listening.countDown()
                while (!resolver.isClosed) {
                    val packet = DatagramPacket(ByteArray(1500), 1500)
                    resolver.receive(packet)
                    val current = window.get()
                    val token = current.token
                    val observed = if (token == null) 0 else TunnelTrafficProvider.fixtureQuestion(packet, token)
                    if (!current.sampling || observed == 0) {
                        if (observed != 0 || current.earlier.any { TunnelTrafficProvider.fixtureQuestion(packet, it) != 0 }) {
                            current.late.set(true)
                        } else current.unrelated.set(true)
                    }
                    // Keep the previous challenge answerable until the next dispatch.
                    if (token == null) continue
                    if (observed != 0) arrivals.add("$token-$observed")
                    val type = TunnelTrafficProvider.prepareReply(packet, token)
                    if (type != 0) {
                        val key = "$token-$type"
                        dnsReceipts.putIfAbsent(key, false)
                        resolver.send(packet)
                        dnsReceipts[key] = true
                    }
                }
            } catch (error: SocketException) {
                if (!resolver.isClosed) throw error
            }
        }
        try {
            assertTrue(listening.await(2, TimeUnit.SECONDS))
            call("operator-read-access", "grant")
            importProxyPolicy(blockIpv6 = false, dnsPort = resolver.localPort)
            connect()
            awaitOwnedDefaultRoutes()
            val connectivity = context.getSystemService(ConnectivityManager::class.java)
            val tunnel = checkNotNull(connectivity.activeNetwork)
            val generation = status().getLong("generation")
            val original = checkNotNull(pid())
            fun assertWindow(expectedPid: Int?): Long {
                val current = status()
                assertEquals(generation, current.getLong("generation"))
                assertTrue(current.getBoolean("desiredOn"))
                val policy = current.getJSONObject("osPolicy")
                // Read the live service on both sides of every cross-UID sample,
                // including the interval when only the controller owns the TUN.
                assertTrue(policy.opt("known") == true)
                assertTrue(policy.opt("lockdown") == requireLockdown)
                if (requireLockdown) assertTrue(policy.opt("alwaysOn") == true)
                assertEquals(tunnel, connectivity.activeNetwork)
                assertTrue(wifiPresent(requireValidated = true))
                assertEquals(expectedPid, pid())
                assertTrue(current.getBoolean("engineStateKnown"))
                assertEquals(expectedPid != null, current.getBoolean("engineActive"))
                if (expectedPid == null) {
                    assertTrue(current.getBoolean("testMissingNativeUnderlayObserved"))
                    assertEquals("NoNetwork", current.getString("phase"))
                } else {
                    assertEquals("Online", current.getString("phase"))
                    assertTrue(current.getJSONObject("internetChecks").getBoolean("current"))
                }
                return current.getLong("networkEpoch")
            }
            data class Applied(val sent: Long, val completed: Long)
            val unavailable = Applied(-1, -1)
            fun applied(epoch: Long): Applied? {
                val timing = networkApplyTiming()
                // A newly started owner may not have received an interface update.
                // Its absence must remain stable, just like a completed update.
                return when (timing.getString("availability")) {
                    "unavailable" -> unavailable
                    "current" -> {
                        val sent = timing.optLong("sentElapsedMs", -1)
                        val completed = timing.optLong("appliedElapsedMs", -1)
                        if (timing.optLong("generation", -1) != generation ||
                            timing.optLong("networkEpoch", -1) != epoch ||
                            sent < 0 || completed < sent) null else Applied(sent, completed)
                    }
                    else -> error("Unknown interface timing state")
                }
            }
            fun sample(phase: String, expectedPid: Int?) {
                val expected = expectedPid != null
                val token = java.util.UUID.randomUUID().toString().replace("-", "").take(16)
                val before = window.get()
                val during = DnsWindow(token, before.earlier + listOfNotNull(before.token), true)
                val command = "content call --uri content://io.syn443.android.test.traffic --method"
                var readyEpoch = -1L
                var readyApply = unavailable
                if (expected) {
                    // The first Online can precede an asynchronous native interface reset.
                    // Both ordinary batches must see the test UID ready on the same applied
                    // network. Only inspect the link here. Never prime DNS or retry a packet.
                    var firstHealth = -1L
                    var checkedEpoch = -1L
                    var checkedHealth = -1L
                    await {
                        val current = status()
                        val health = current.getJSONObject("internetChecks")
                        val epoch = current.getLong("networkEpoch")
                        if (current.getLong("generation") != generation || !current.getBoolean("desiredOn") ||
                            current.getString("phase") != "Online" || current.opt("engineActive") != true ||
                            health.opt("current") != true || pid() != expectedPid || connectivity.activeNetwork != tunnel ||
                            !wifiPresent(requireValidated = true)) {
                            readyEpoch = -1L
                            return@await false
                        }
                        val sampled = health.getJSONObject("lastBatch").getLong("sampledElapsedMs")
                        if (epoch == checkedEpoch && sampled <= checkedHealth) return@await false
                        checkedEpoch = epoch
                        checkedHealth = sampled
                        val observed = applied(epoch)
                        if (sampled < 0 || observed == null || observed.completed > sampled) {
                            readyEpoch = -1L
                            return@await false
                        }
                        val link = shell("$command ready --arg $token").toString(Charsets.UTF_8)
                        if ("result=${token}_ready" !in link) {
                            readyEpoch = -1L
                            return@await false
                        }
                        if (readyEpoch != epoch || readyApply != observed || firstHealth < observed.completed) {
                            readyEpoch = epoch
                            readyApply = observed
                            firstHealth = sampled
                            return@await false
                        }
                        if (sampled <= firstHealth) return@await false
                        // Recheck after the cross-UID link observation. A new
                        // update invalidates both batches before any send.
                        if (applied(epoch) != observed) {
                            readyEpoch = -1L
                            return@await false
                        }
                        true
                    }
                }
                var step = "window_before"
                var result = "none"
                var sockets = "unknown"
                var sender = "unknown"
                var boundary = if (expected) "unchecked" else "no_reader"
                try {
                    val epoch = assertWindow(expectedPid)
                    fun inspectBoundary(): String {
                        val observed = applied(epoch)
                        return when {
                            observed == null -> "incomplete"
                            observed != readyApply -> "changed"
                            observed == unavailable -> "unavailable"
                            else -> "stable"
                        }
                    }
                    if (expected) {
                        assertEquals(readyEpoch, epoch)
                        boundary = inspectBoundary()
                        assertTrue(boundary == "stable" || boundary == "unavailable")
                    }
                    step = "provider"
                    window.set(during)
                    val reply = shell("$command sample --arg $token").toString(Charsets.UTF_8)
                    window.set(DnsWindow(token, during.earlier, false))
                    // One provider invocation contains all three probes. Observe the
                    // boundary immediately on return, even when the first probe timed out.
                    if (expected) boundary = inspectBoundary()
                    sockets = udpTrace(reply, 2)
                    sender = udpOwner(reply)
                    val invalid = Regex("""result=invalid_(uid|before|dns_aaaa|dns_a|ipv6|after)\b""")
                    val outcomes = Regex("""result=${token}_((?:ok|timeout)_(?:ok|timeout)_(?:ok|timeout))\b""")
                    result = invalid.find(reply)?.groupValues?.get(1)
                        ?: outcomes.find(reply)?.groupValues?.get(1) ?: "unknown"
                    step = "window_after"
                    assertEquals(epoch, assertWindow(expectedPid))
                    if (expected) assertTrue(boundary == "stable" || boundary == "unavailable")
                    step = "provider"
                    assertEquals(if (expected) "ok_ok_ok" else "timeout_timeout_timeout", result)
                    step = "receipts"
                    val requiredReceipt: Boolean? = if (expected) true else null
                    assertEquals(requiredReceipt, dnsReceipts["$token-1"])
                    assertEquals(requiredReceipt, dnsReceipts["$token-28"])
                    assertEquals(expected, token in ipv6Receipts)
                } catch (_: AssertionError) {
                    fun state(receipt: Boolean?) = when (receipt) {
                        null -> "missing"
                        false -> "pending"
                        true -> "sent"
                    }
                    val a = dnsReceipts["$token-1"]
                    val aaaa = dnsReceipts["$token-28"]
                    val receipts = listOf(a != null, aaaa != null, token in ipv6Receipts)
                        .joinToString("") { if (it) "1" else "0" }
                    val named = listOf("$token-1", "$token-28").joinToString("") { if (it in arrivals) "1" else "0" }
                    throw AssertionError("SYN443_AC21_V4 phase=$phase step=$step result=$result receipts=$receipts " +
                        "apply=$boundary a=${state(a)} aaaa=${state(aaaa)} named=$named sockets=$sockets " +
                        "sender=$sender bgBefore=${before.bits()} bgAfter=${during.bits()}")
                }
            }
            sample("baseline", original)
            // Hold only the next native interface lookup. The real Wi-Fi and controller-owned
            // TUN remain available throughout the test, including the no-reader interval.
            call("test-native-start", "missing-underlay")
            try {
                assertTrue("Owner termination was rejected",
                    "ok=true" in shell("content call --uri content://io.syn443.control --method fault-crash")
                        .toString(Charsets.UTF_8))
                await {
                    val current = status()
                    pid() == null && current.opt("engineActive") == false &&
                        current.optBoolean("testMissingNativeUnderlayObserved") && current.optString("phase") == "NoNetwork"
                }
                sample("no_reader", null)
            } finally {
                call("test-native-start", "release")
            }
            await { pid()?.let { it != original } == true && status().optString("phase") == "Online" }
            sample("restored", checkNotNull(pid()))
        } finally {
            resolver.close()
            try { worker.get(2, TimeUnit.SECONDS) }
            finally { call("operator-read-access", "revoke") }
        }
    }

    @Test fun defaultVpnRoutesCaptureBothFamiliesAndExplicitIpv6DenialPreservesIpv4() {
        importProxyPolicy(blockIpv6 = true)
        connect()
        awaitOwnedDefaultRoutes()
        val blockedResponse = try { requestFixture("2001:db8::443") } catch (_: IOException) { null }
        assertNull("Blocked IPv6 produced an application response", blockedResponse)
        assertEquals("HTTP/1.1 204 No Content", requestFixture("203.0.113.43"))
        assertEquals(0, ipv6ApplicationRequests.get())
        assertEquals(1, ipv4ApplicationRequests.get())

        call("disconnect")
        await { stoppedForFixture() }
        importProxyPolicy(blockIpv6 = false)
        connect()
        awaitOwnedDefaultRoutes()
        assertEquals("HTTP/1.1 204 No Content", requestFixture("2001:db8::443"))
        assertEquals("HTTP/1.1 204 No Content", requestFixture("203.0.113.43"))
        assertEquals(1, ipv6ApplicationRequests.get())
        assertEquals(2, ipv4ApplicationRequests.get())
    }
    @Test fun unavailableNetBirdKeepsSplitDnsPrivateAndAssignedHttpReachableForAnotherUid() {
        // Three independent zones. Only the unavailable one uses the NetBird SDK.
        val token = java.util.UUID.randomUUID().toString().replace("-", "").take(16)
        val loopback = InetAddresses.parseNumericAddress("127.0.0.1")
        val publicDns = DatagramSocket(0, loopback)
        val insideDns = DatagramSocket(0, loopback)
        val assigned = ServerSocket(0, 1, loopback)
        val receipts = ConcurrentHashMap.newKeySet<String>()
        val arrivals = ConcurrentHashMap.newKeySet<String>()
        val replies = ConcurrentHashMap.newKeySet<String>()
        val received = AtomicBoolean()
        val splitStarted = AtomicBoolean()
        val background = ConcurrentHashMap.newKeySet<String>()
        val fixtures = Executors.newFixedThreadPool(3)
        fun listen(socket: DatagramSocket, zone: String) = fixtures.submit {
            try {
                while (!socket.isClosed) {
                    val packet = DatagramPacket(ByteArray(1500), 1500)
                    socket.receive(packet)
                    val afterDispatch = splitStarted.get()
                    received.set(true)
                    val observed = TunnelTrafficProvider.fixtureQuestion(packet, "$token.$zone")
                    if (observed != 0) arrivals.add("$zone-$observed")
                    val type = TunnelTrafficProvider.prepareReply(packet, "$token.$zone")
                    if (type != 0) {
                        receipts.add("$zone-$type")
                        socket.send(packet)
                        replies.add("$zone-$type")
                    } else if (String(packet.data, 0, packet.length, Charsets.ISO_8859_1).contains(token, ignoreCase = true)) {
                        // Count a leak even if the unexpected packet is malformed or has another QTYPE.
                        receipts.add("misrouted-$zone")
                        // A leaked overlay question would also receive a usable answer.
                        if (TunnelTrafficProvider.prepareReply(packet, "$token.overlay") != 0) socket.send(packet)
                    } else if (observed == 0) {
                        // Only note unrelated traffic, never the question or the sender.
                        background.add("$zone-$afterDispatch")
                    }
                }
            } catch (failure: SocketException) {
                if (!socket.isClosed) throw failure
            }
        }
        val publicWorker = listen(publicDns, "outside")
        val insideWorker = listen(insideDns, "inside")
        val httpWorker = fixtures.submit {
            assigned.accept().use { socket ->
                socket.soTimeout = 3_000
                val reader = socket.getInputStream().bufferedReader(Charsets.US_ASCII)
                assertTrue(reader.readLine()?.startsWith("CONNECT 192.0.2.19:80 HTTP/1.") == true)
                while (!reader.readLine().isNullOrEmpty()) { }
                val output = socket.getOutputStream()
                output.write("HTTP/1.1 200 Connection established\r\n\r\n".toByteArray())
                output.flush()
                assertEquals("GET /ac15/$token HTTP/1.1", reader.readLine())
                assertEquals("Host: $token.inside.example.invalid", reader.readLine())
                assertEquals("Connection: close", reader.readLine())
                assertEquals("", reader.readLine())
                receipts.add("assigned-http")
                output.write("HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\n$token".toByteArray())
                output.flush()
            }
        }
        try {
            val config = """{"outbounds":[
                {"type":"http","tag":"test-proxy","server":"127.0.0.1","server_port":${server.localPort}},
                {"type":"http","tag":"assigned-proxy","server":"127.0.0.1","server_port":${assigned.localPort}},
                {"type":"netbird","tag":"overlay","management_url":"https://127.0.0.1","setup_key":"","state_directory":"/rejected-import-path"}],
                "dns":{"servers":[
                    {"type":"udp","tag":"public","server":"127.0.0.1","server_port":${publicDns.localPort}},
                    {"type":"udp","tag":"private","server":"127.0.0.1","server_port":${insideDns.localPort}},
                    {"type":"netbird","tag":"overlay-dns","outbound":"overlay"}],
                    "rules":[{"domain_suffix":["overlay.example.invalid"],"action":"route","server":"overlay-dns"},
                             {"domain_suffix":["inside.example.invalid"],"action":"route","server":"private"}],
                    "final":"public"},
                "route":{"rules":[{"ip_cidr":["192.0.2.19/32"],"outbound":"assigned-proxy"}],"final":"test-proxy"}}"""
            call("import", Base64.encodeToString(config.toByteArray(), Base64.NO_WRAP))
            connect()
            await { status().optJSONObject("netbird")?.optString("reason") == "enrollment_required" }
            awaitOwnedDefaultRoutes()
            val native = checkNotNull(pid())
            val generation = status().getLong("generation")
            val connectivity = context.getSystemService(ConnectivityManager::class.java)
            val tunnel = checkNotNull(connectivity.activeNetwork)
            val epoch = awaitHandoverBaseline(native, generation, token)
            val command = "content call --uri content://io.syn443.android.test.traffic --method"
            splitStarted.set(true)
            val result = try {
                shell("$command splitDns --arg $token").toString(Charsets.UTF_8)
            } catch (_: Exception) {
                "" // A failed shell call is terminal. Do not log the command or retry.
            }
            if ("result=${token}_split_ok" !in result) {
                // Only closed outcomes and presence bits leave the fixture. Do not send more traffic.
                val stage = Regex("result=invalid_(uid|before|dns_a|dns_a_timeout|overlay_a|inside_http|" +
                    "inside_dns_timeout|inside_http_timeout|overlay_aaaa|public_aaaa|public_aaaa_timeout|after)\\b")
                    .find(result)?.groupValues?.get(1) ?: "unknown"
                // Read completion before match before arrival. Late replies cannot
                // manufacture a sent-without-match diagnostic across these reads.
                val questions = listOf("outside-1", "inside-1", "outside-28")
                val sent = questions.joinToString("") { if (it in replies) "1" else "0" }
                val matched = listOf("outside-1" in receipts, "inside-1" in receipts,
                    "assigned-http" in receipts, "outside-28" in receipts, receipts.any { it.startsWith("misrouted-") })
                val named = questions.joinToString("") { if (it in arrivals) "1" else "0" }
                // Public, private. The boundary is dispatch of the provider call, not arrival at the TUN.
                fun unrelated(after: Boolean) = listOf("outside", "inside").joinToString("") {
                    if ("$it-$after" in background) "1" else "0"
                }
                val bgBefore = unrelated(false)
                val bgAfter = unrelated(true)
                val bits = (listOf(received.get()) + matched + (publicWorker.isDone || insideWorker.isDone))
                    .joinToString("") { if (it) "1" else "0" }
                val sockets = udpTrace(result, 5)
                val overlay = udpTrace(result, 2, overlay = true)
                val sender = udpOwner(result)
                val same = runCatching {
                    val current = status()
                    listOf(native == pid(), generation == current.getLong("generation"),
                        epoch == current.getLong("networkEpoch"), tunnel == connectivity.activeNetwork,
                        current.optString("phase") == "Online").joinToString("") { if (it) "1" else "0" }
                }.getOrDefault("unknown")
                fail("SYN443_AC15_V3 stage=$stage receipts=$bits same=$same " +
                    "named=$named sent=$sent sockets=$sockets overlay=$overlay " +
                    "sender=$sender bgBefore=$bgBefore bgAfter=$bgAfter")
            }
            httpWorker.get(2, TimeUnit.SECONDS)
            val after = status()
            assertEquals(generation, after.getLong("generation"))
            assertEquals(epoch, after.getLong("networkEpoch"))
            assertEquals("Online", after.getString("phase"))
            assertEquals("enrollment_required", after.getJSONObject("netbird").getString("reason"))
            assertEquals(native, pid())
            // Keep both resolvers listening until this owner can send no more packets.
            call("disconnect")
            await { stoppedForFixture() }
        } finally {
            assigned.close()
            publicDns.close()
            insideDns.close()
            fixtures.shutdownNow()
            assertTrue("Split fixture workers did not retire", fixtures.awaitTermination(4, TimeUnit.SECONDS))
        }
        publicWorker.get(1, TimeUnit.SECONDS)
        insideWorker.get(1, TimeUnit.SECONDS)
        assertEquals(setOf("outside-1", "outside-28", "inside-1", "assigned-http"), receipts)
    }

    @Test fun unavailableOptionalOverlayDoesNotBlockVpnOrLeakPrivateRoute() {
        // Prove the default proxy would serve both exact destinations if a rule fell through.
        connect()
        awaitOwnedDefaultRoutes()
        assertEquals("HTTP/1.1 204 No Content", requestFixture("203.0.113.43"))
        assertEquals("HTTP/1.1 204 No Content", requestFixture("2001:db8::443"))
        assertEquals(1, ipv4ApplicationRequests.get())
        assertEquals(1, ipv6ApplicationRequests.get())
        call("disconnect")
        await { stoppedForFixture() }
        val config = """{"outbounds":[
            {"type":"http","tag":"test-proxy","server":"127.0.0.1","server_port":${server.localPort}},
            {"type":"netbird","tag":"overlay","management_url":"https://example.invalid","setup_key":"","state_directory":"/rejected-import-path"}],
            "route":{"rules":[{"ip_cidr":["203.0.113.43/32","2001:db8::443/128"],"outbound":"overlay"}],"final":"test-proxy"}}"""
        val rendered = JSONObject(io.syn443.android.vpn.EngineConfig.render(config, context.noBackupFilesDir))
            .getJSONArray("outbounds").getJSONObject(1)
        assertTrue(rendered.getString("state_directory").startsWith(context.noBackupFilesDir.absolutePath + "/netbird/"))
        assertEquals("direct", rendered.getString("connection_mode"))
        call("import", Base64.encodeToString(config.toByteArray(), Base64.NO_WRAP))
        connect()
        val native = pid()
        await { status().optJSONObject("netbird")?.optString("reason") == "enrollment_required" }
        awaitOwnedDefaultRoutes()
        for (target in listOf("203.0.113.43", "2001:db8::443")) {
            val began = android.os.SystemClock.elapsedRealtime()
            val response = try { requestFixture(target) } catch (_: IOException) { null }
            assertNull("Unavailable overlay returned an application response", response)
            assertTrue(android.os.SystemClock.elapsedRealtime() - began < 5_000)
        }
        assertEquals("HTTP/1.1 204 No Content", requestFixture("203.0.113.10"))
        Thread.sleep(11_000)
        assertEquals("Private IPv4 reached the default proxy", 1, ipv4ApplicationRequests.get())
        assertEquals("Private IPv6 reached the default proxy", 1, ipv6ApplicationRequests.get())
        assertEquals(native, pid())
        assertEquals("Online", status().optString("phase"))
        assertTrue(tunnels.get() >= 2)
        val logs = JSONObject(checkNotNull(context.contentResolver.call(uri, "logs", null, null)?.getString("json")))
        assertTrue(logs.keys().asSequence().all { it in setOf("generation", "networkEpoch", "activationGeneration", "eventSequence", "events") })
        assertTrue(logs.getJSONArray("events").length() in 1..64)
        assertEquals(status().getLong("generation"), logs.getLong("generation"))
    }
    @Test fun nativeCrashRecoversButNewerStopWins() {
        connect()
        val old = pid()
        shell("content call --uri content://io.syn443.control --method fault-crash")
        await { pid() != null && pid() != old && status().optString("phase") == "Online" }
        shell("content call --uri content://io.syn443.control --method fault-crash")
        call("disconnect")
        await { pid() == null && !status().optBoolean("desiredOn") }
        Thread.sleep(4_000)
        assertNull(pid())
        assertFalse(status().getBoolean("desiredOn"))
    }
    @Test fun fullyFrozenNativeProcessIsKilledOutsideItsControlLoop() {
        connect()
        val old = checkNotNull(pid())
        val supervisor = checkNotNull(controller())
        val generation = status().getLong("generation")
        val attached = java.util.concurrent.ArrayBlockingQueue<android.os.IBinder>(1)
        val connection = object : android.content.ServiceConnection {
            override fun onServiceConnected(name: android.content.ComponentName, service: android.os.IBinder) {
                attached.offer(service)
            }
            override fun onServiceDisconnected(name: android.content.ComponentName) = Unit
        }
        fun frozen() = pid() == old && runCatching {
            java.io.File("/proc/$old/stat").readText().substringAfterLast(") ").startsWith("T ")
        }.getOrDefault(false)
        val intent = android.content.Intent(context, io.syn443.android.vpn.EngineHostService::class.java)
        // Observe the existing service only. A test binding must not create a new owner.
        assertTrue("Live engine bind rejected", context.bindService(intent, connection, 0))
        val died = java.util.concurrent.CountDownLatch(1)
        val returned = AtomicBoolean()
        // Capacity for a second task makes accidental concurrency observable.
        val pool = Executors.newFixedThreadPool(2)
        try {
            val binder = checkNotNull(attached.poll(5, TimeUnit.SECONDS))
            assertTrue("Expected a live remote engine", binder !is android.os.Binder && binder.isBinderAlive)
            val service = checkNotNull(io.syn443.android.vpn.IEngineHost.Stub.asInterface(binder))
            assertEquals(old, pool.submit<Int> { service.pid() }.get(5, TimeUnit.SECONDS).toInt())
            binder.linkToDeath({ died.countDown() }, 0)
            val submissions = AtomicInteger()
            val executor = java.util.concurrent.Executor { work ->
                submissions.incrementAndGet()
                pool.execute(work)
            }
            val fence = io.syn443.host.NativeRevocationFence(executor, android.os.SystemClock::elapsedRealtime)
            shell("content call --uri content://io.syn443.control --method fault-hang")
            await { frozen() }
            val entered = AtomicBoolean()
            val started = android.os.SystemClock.elapsedRealtime()
            val result = fence.revoke(peerFence = {
                entered.set(true)
                try { service.fencePeerStarts("invalid-test-session") } finally { returned.set(true) }
            }, invalidate = null)
            val elapsed = android.os.SystemClock.elapsedRealtime() - started
            assertEquals(-1L, result)
            assertTrue("Frozen Binder did not observe the revocation deadline", elapsed in 500L..5_000L)
            assertTrue("Missing blocked remote call", entered.get() && !returned.get() && frozen())
            assertEquals(-1L, fence.revoke(peerFence = { true }, invalidate = null))
            assertEquals("Timed-out Binder released its worker slot", 1, submissions.get())
            val observed = pool.submit<JSONObject> { status() }.get(5, TimeUnit.SECONDS)
            assertEquals(generation, observed.getLong("generation"))
            assertTrue(observed.getBoolean("desiredOn"))
            assertTrue("Controller changed or engine thawed", controller() == supervisor && frozen() && !returned.get())
        } finally {
            // Leave actual retirement to the VPN supervisor. A timeout alone
            // cannot release the blocked call or prove the original host died.
            pool.shutdown()
            context.unbindService(connection)
        }
        await(90_000) { pid() != null && pid() != old && status().optString("phase") == "Online" }
        assertTrue("Original engine Binder survived replacement", died.await(5, TimeUnit.SECONDS))
        assertFalse("Original engine process survived replacement", java.io.File("/proc/$old").exists())
        assertTrue("Old Binder worker did not exit", pool.awaitTermination(5, TimeUnit.SECONDS) && returned.get())
        assertTrue("Controller restarted during host recovery", controller() == supervisor)
        assertTrue(status().getBoolean("desiredOn"))
        assertTrue(tunnels.get() >= 2)
    }
    private fun controller() = context.getSystemService(ActivityManager::class.java).runningAppProcesses
        ?.firstOrNull { it.uid == android.os.Process.myUid() && it.processName == "${context.packageName}:controller" }?.pid

    private class FrozenTunOwner(
        val generation: Long, val original: Int, val frozen: Int, val marker: java.io.File, val pending: JSONObject,
    )

    private fun readControllerStatus() = checkNotNull(context.contentResolver.withControllerReader { it.status() })

    private fun withFrozenTunOwner(exercise: FrozenTunOwner.() -> Unit) {
        fun stopped(id: Int) = runCatching {
            java.io.File("/proc/$id/stat").readText().substringAfterLast(") ").startsWith("T ")
        }.getOrDefault(false)
        val generation = readControllerStatus().getLong("generation") + 1
        val original = checkNotNull(controller())
        val marker = java.io.File(context.cacheDir, "test-prelock-tun-$generation")
        check(marker.createNewFile())
        try {
            call("connect")
            // Observe the original frozen owner and both routes under one deadline.
            // An automatic replacement while waiting must never become the test subject.
            var originalEngine: Int? = null
            await {
                val stage = marker.length()
                assertTrue("Engine already replaced before controller fault", stage <= 1L)
                if (stage != 1L) return@await false
                val observed = pid() ?: return@await false
                if (originalEngine != null) {
                    assertTrue("Frozen owner changed during setup", observed == originalEngine)
                }
                if (!stopped(observed)) return@await false
                originalEngine = observed
                ownsDefaultRoutes()
            }
            val frozen = checkNotNull(originalEngine)
            java.io.RandomAccessFile(marker, "r").use {
                assertNull("Frozen owner must hold the independent TUN receipt lock",
                    it.channel.tryLock(0L, Long.MAX_VALUE, true))
            }
            java.io.RandomAccessFile(java.io.File(context.noBackupFilesDir, "engine-owner.lock"), "rw").use {
                checkNotNull(it.channel.tryLock()).release()
            }
            val pending = readControllerStatus()
            assertEquals(generation, pending.getLong("generation"))
            assertTrue(pending.getBoolean("desiredOn"))
            assertEquals(1L, marker.length())
            assertTrue("Controller changed before fault", controller() == original)
            assertTrue("Expected the original frozen owner", pid() == frozen && stopped(frozen))
            assertTrue("Original TUN routes disappeared before fault", ownsDefaultRoutes())
            assertEquals(0, tunnels.get())
            FrozenTunOwner(generation, original, frozen, marker, pending).exercise()
        } finally {
            check(marker.delete() || !marker.exists())
        }
    }

    @Test fun controllerDeathBeforeIdentityLockRetiresFrozenTunOwnerBeforeRestart() {
        withFrozenTunOwner {
            shell("content call --uri content://io.syn443.control --method fault-controller")
            await {
                controller()?.let { it != original } == true && pid()?.let { it != frozen } == true &&
                    status().optString("phase") == "Online"
            }
            // The replacement must have acquired the old process's independent lock
            // at TUN receipt. PID changes or a later successful request alone cannot prove this.
            assertEquals(2L, marker.length())
            val recovered = status()
            assertTrue(recovered.getBoolean("desiredOn"))
            assertEquals(generation, recovered.getLong("generation"))
            assertEquals(pending.getJSONArray("heavyWallMs").length() + 1, recovered.getJSONArray("heavyWallMs").length())
            awaitOwnedDefaultRoutes()
            assertEquals("HTTP/1.1 204 No Content", requestFixture("203.0.113.43"))
            assertEquals(1, ipv4ApplicationRequests.get())
        }
    }

    @Test fun repeatedStopAfterControllerDeathRetiresFrozenTunOwnerWithoutRestart() {
        withFrozenTunOwner {
            val fault = java.io.File(context.cacheDir, "test-stop-death-$generation")
            val connectivity = context.getSystemService(ConnectivityManager::class.java)
            fun noReplacement() {
                assertEquals("Another TUN delivery after Stop", 1L, marker.length())
                assertTrue("Another engine after Stop", pid()?.let { it == frozen } != false)
                assertEquals(0, tunnels.get())
            }
            fun persistedOff(expected: Long): JSONObject = readControllerStatus().also {
                assertEquals(expected, it.getLong("generation"))
                assertFalse(it.getBoolean("desiredOn"))
                assertEquals("Off", it.getString("phase"))
                assertEquals(pending.getJSONArray("heavyWallMs").length(), it.getJSONArray("heavyWallMs").length())
            }
            check(fault.createNewFile())
            try {
                // Hold the same reader as the visible UI across the fault, even
                // if neither of its periodic polls happens to overlap Stop.
                checkNotNull(context.contentResolver.withControllerReader { reader ->
                    val account = checkNotNull(reader.accountStatus())
                    assertTrue(account.getBoolean("ok"))
                    assertTrue(JSONObject(checkNotNull(account.getString("json"))).has("phase"))
                    val before = checkNotNull(reader.status())
                    assertEquals(generation, before.getLong("generation"))
                    assertTrue(before.getBoolean("desiredOn"))
                    assertEquals(original, controller())
                    // The provider dies after committing Stop. Its reply is disposable.
                    shell("content call --uri content://io.syn443.control --method disconnect")
                    await {
                        noReplacement()
                        fault.length() == 1L && controller() != original && !java.io.File("/proc/$original").exists()
                    }
                    assertThrows(DeadObjectException::class.java) { reader.status() }
                })
                // Read before repeating Stop so a second command cannot hide a lost write.
                persistedOff(generation + 1)
                val replacement = checkNotNull(controller())
                assertTrue("The original controller survived the fault", replacement != original)
                noReplacement()
                // Explicitly exercise a repeated Stop on the cold controller.
                // The first generation proves persistence, not autonomous cleanup.
                call("disconnect")
                await {
                    noReplacement()
                    val observed = persistedOff(generation + 2)
                    val active = connectivity.activeNetwork ?: return@await false
                    val caps = connectivity.getNetworkCapabilities(active) ?: return@await false
                    stoppedForFixture(observed) && !java.io.File("/proc/$frozen").exists() &&
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
                        !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                        connectivity.allNetworks.none {
                            connectivity.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
                        }
                }
                java.io.RandomAccessFile(marker, "rw").use { file ->
                    val guard = checkNotNull(file.channel.tryLock()) { "Old TUN receipt still held after Stop" }
                    guard.use { assertEquals(1L, file.length()) }
                }
                java.io.RandomAccessFile(java.io.File(context.noBackupFilesDir, "engine-owner.lock"), "rw").use {
                    checkNotNull(it.channel.tryLock()).release()
                }
                assertEquals(1L, fault.length())
                assertTrue("Stop replaced the new controller", controller() == replacement)
                assertTrue(stoppedForFixture(persistedOff(generation + 2)))
                assertFalse(ownsDefaultRoutes())
                noReplacement()
            } finally {
                check(fault.delete() || !fault.exists())
            }
        }
    }
    @Test fun closingActivityDoesNotStopVpn() {
        connect()
        scenario.close()
        Thread.sleep(1_000)
        assertTrue(status().getBoolean("desiredOn"))
        assertNotNull(pid())
        call("disconnect")
        await { pid() == null }
    }
    @Test fun debugShellReadsUnavailableModeAndCannotSelectAStaleNetwork() {
        val content = "content://io.syn443.control"
        val get = shell("content call --uri $content --method operator-mode-get").toString(Charsets.UTF_8)
        assertTrue(get.contains("ok=true") && get.contains("\"state\":\"unavailable\""))
        val set = shell("content call --uri $content --method operator-mode-set --arg 00000000-0000-0000-0000-000000000000:WIFI:1").toString(Charsets.UTF_8)
        assertTrue(set.contains("ok=false"))
        assertFalse(status().getBoolean("desiredOn"))
    }

    @Test fun lostNetworkCannotRemainSelectedFromAStaleSystemSnapshot() {
        connect()
        val old = pid()
        val epoch = status().optLong("networkEpoch")
        assertEquals("enabled", shell("cmd connectivity airplane-mode").toString(Charsets.UTF_8).trim())
        try {
            shell("svc wifi disable")
            await { !wifiPresent() && status().optString("phase") == "NoNetwork" }
            assertTrue(status().getBoolean("desiredOn"))
            assertEquals(old, pid())
            Thread.sleep(2_000)
            assertEquals("NoNetwork", status().optString("phase"))
        } finally {
            enableFixtureWiFi()
        }
        awaitFixtureRecovery { status().optString("phase") == "Online" }
        assertEquals(old, pid())
        assertTrue(status().optLong("networkEpoch") > epoch)
    }

    @Test fun unreadableNativeHandshakeUnbindsAndRetiresBeforeReplacement() {
        call("test-native-start", "identity-unavailable")
        try {
            call("connect")
            await { status().optBoolean("testNativeIdentityUnavailable") }
            assertEquals(0, tunnels.get())
            // Newer Stop wins while the bound host has no native start token.
            // /proc identity is unavailable, so verified-PID kill cannot finish
            // retirement. Actual unbind must let the host's fallback exit run.
            call("disconnect")
            await { stoppedForFixture() }
            assertEquals(0, tunnels.get())
            call("test-native-start", "release")
            connect()
            assertTrue(status().getBoolean("desiredOn"))
        } finally {
            call("test-native-start", "release")
        }
    }

    private fun heldBindStatus(generation: Long): JSONObject = status().also { current ->
        assertEquals(generation, current.getLong("generation"))
        assertNotEquals("Native bind hold expired", "expired", current.optString("testNativeHoldState"))
    }

    private fun awaitHeldBind(generation: Long) = await {
        val current = heldBindStatus(generation)
        current.optLong("testNativeHoldGeneration", -1L) == generation &&
            current.optString("testNativeHoldState") == "held" &&
            current.optString("phase") == "Connecting" && pid() != null
    }

    private fun releaseHeldBind(generation: Long, action: String) {
        val extras = android.os.Bundle().apply { putLong("holdGeneration", generation) }
        val reply = context.contentResolver.call(uri, "test-native-start", action, extras)
        assertTrue("Native bind release rejected", reply?.getBoolean("ok") == true)
    }

    private fun waitingWithoutEngine(current: JSONObject, held: Boolean): Boolean =
        (!held || current.optLong("testNativeHoldGeneration", -1L) == current.getLong("generation") &&
            current.optString("testNativeHoldState") == "released") &&
            current.optBoolean("engineStateKnown") && current.opt("engineActive") == false &&
            current.optString("phase") == "NoNetwork" && pid() == null

    @Test fun networkLossDuringNativeBindWaitsWithoutSpendingRestartBudget() {
        assertEquals("enabled", shell("cmd connectivity airplane-mode").toString(Charsets.UTF_8).trim())
        val before = status()
        val generation = before.getLong("generation") + 1
        call("test-native-start", "hold")
        try {
            call("connect")
            awaitHeldBind(generation)
            assertEquals(0, tunnels.get())
            shell("svc wifi disable")
            await {
                val current = heldBindStatus(generation)
                current.optString("testNativeHoldState") == "held" &&
                    !wifiPresent() && current.optString("phase") == "NoNetwork"
            }
            assertNotNull("Loss must be observed while the native startup is held", pid())
            releaseHeldBind(generation, "release")
            await { waitingWithoutEngine(heldBindStatus(generation), held = true) }
            val waiting = heldBindStatus(generation)
            assertTrue(waiting.getBoolean("desiredOn"))
            assertEquals("network_unavailable", waiting.getString("reason"))
            assertEquals(before.getInt("attempt"), waiting.getInt("attempt"))
            assertEquals(before.getLong("nextWallMs"), waiting.getLong("nextWallMs"))
            assertEquals(0, tunnels.get())
        } finally {
            try {
                call("test-native-start", "release")
            } finally {
                enableFixtureWiFi()
            }
        }
        awaitFixtureRecovery { status().optString("phase") == "Online" }
        assertTrue(tunnels.get() > 0)
    }

    @Test fun staleSelectedUnderlayWaitsForNetworkObservationBeforeAndAfterBind() {
        assertEquals("enabled", shell("cmd connectivity airplane-mode").toString(Charsets.UTF_8).trim())
        for (duringBind in listOf(false, true)) {
            if (!duringBind) await { wifiPresent(requireValidated = true) }
            call("test-reset")
            val before = status()
            val generation = before.getLong("generation") + 1
            val requestCount = tunnels.get()
            call("test-native-start", if (duringBind) "hold" else "missing-underlay")
            try {
                call("connect")
                if (duringBind) {
                    awaitHeldBind(generation)
                    releaseHeldBind(generation, "missing-underlay")
                }
                await {
                    val current = heldBindStatus(generation)
                    current.optBoolean("testMissingNativeUnderlayObserved") && waitingWithoutEngine(current, held = duringBind)
                }
                assertTrue("Platform Wi-Fi observation must still exist", wifiPresent())
                val waiting = heldBindStatus(generation)
                assertEquals("network_unavailable", waiting.getString("reason"))
                assertEquals(before.getInt("attempt"), waiting.getInt("attempt"))
                assertEquals(before.getLong("nextWallMs"), waiting.getLong("nextWallMs"))
                assertEquals(requestCount, tunnels.get())
                if (duringBind) {
                    shell("svc wifi disable")
                    await { !wifiPresent() }
                } else {
                    // Three failed reads span 1 + 2 + 4 seconds. Release only
                    // the getter fault and keep the same Android network.
                    await(20_000) { status().optInt("testNativeUnderlayChecks") >= 3 }
                    assertEquals(waiting.getInt("attempt"), status().getInt("attempt"))
                    assertEquals(waiting.getLong("nextWallMs"), status().getLong("nextWallMs"))
                    assertEquals(waiting.getJSONArray("heavyWallMs").length(), status().getJSONArray("heavyWallMs").length())
                    call("test-native-start", "release")
                    await(30_000) { status().optBoolean("testNativeUnderlayRechecked") }
                    assertEquals(waiting.getLong("networkEpoch"), status().getLong("networkEpoch"))
                }
            } finally {
                try {
                    call("test-native-start", "release")
                } finally {
                    if (duringBind) enableFixtureWiFi()
                }
            }
            if (duringBind) awaitFixtureRecovery { status().optString("phase") == "Online" }
            else await(60_000) { status().optString("phase") == "Online" }
            assertTrue(tunnels.get() > requestCount)
            call("disconnect")
            await { stoppedForFixture() }
        }
    }
    @Test fun policyExpiryDuringUnderlayWaitReturnsToPolicySupervisor() {
        await { wifiPresent(requireValidated = true) }
        call("test-reset")
        call("test-native-start", "missing-underlay")
        val requestCount = tunnels.get()
        try {
            call("connect")
            await {
                val current = status()
                current.optString("phase") == "NoNetwork" && current.optInt("testNativeUnderlayChecks") >= 1
            }
            val waiting = status()
            call("test-native-start", "expired-policy")
            // This fixture changes only the gate result. It sends no reconcile
            // command, updates no policy record and makes no network change.
            await {
                val current = status()
                current.optString("phase") == "BlockedByPolicy" && current.optBoolean("testNativeUnderlayPolicyTick")
            }
            val blocked = status()
            assertEquals(waiting.getLong("networkEpoch"), blocked.getLong("networkEpoch"))
            assertEquals(waiting.getInt("attempt"), blocked.getInt("attempt"))
            assertEquals(waiting.getLong("nextWallMs"), blocked.getLong("nextWallMs"))
            assertEquals(waiting.getJSONArray("heavyWallMs").length(), blocked.getJSONArray("heavyWallMs").length())
            assertTrue(blocked.getBoolean("desiredOn"))
            assertFalse(blocked.getBoolean("engineActive"))
            assertNull(pid())
            assertEquals(requestCount, tunnels.get())
        } finally {
            call("disconnect")
            call("test-native-start", "release")
            await { stoppedForFixture() }
        }
    }

    private fun overlayPageAdmission(applied: Boolean) {
        // Only dispatch is under test. The loopback fixture has no NetBird
        // peers and requesting a cached page never launches a diagnostic.
        val command = """{"kind":"overlay-view","section":"peers","page":0,"request":"same-window"}"""
        val shown = status()
        fun request(owner: Bundle?) =
            checkNotNull(context.contentResolver.call(uri, "netbird-view", command, owner))
        val generation = shown.getLong("generation")
        val epoch = shown.getLong("networkEpoch")
        fun owner(g: Long, e: Long) = Bundle().apply {
            putLong("generation", g)
            putLong("networkEpoch", e)
        }
        if (applied) {
            // Same-UID UI calls must identify the actual displayed owner. A
            // previously shown page cannot be forwarded on a replacement link.
            for (stale in listOf(null, Bundle(), owner(generation + 1, epoch), owner(generation, epoch + 1))) {
                val denied = request(stale)
                assertFalse(denied.getBoolean("ok"))
                assertEquals("command_rejected", denied.getString("error"))
            }
        }
        val response = request(owner(generation, epoch))
        assertEquals(applied, response.getBoolean("ok"))
        if (applied) {
            val receipt = JSONObject(checkNotNull(response.getString("json")))
            assertTrue(receipt.getBoolean("pending"))
            assertEquals("same-window", receipt.getString("request"))
        } else {
            assertEquals("command_rejected", response.getString("error"))
            val snapshot = status().getJSONObject("netbird")
            for (field in listOf("snapshotAgeMs", "peer_state", "diagnostics", "mode"))
                assertFalse(field, snapshot.has(field))
        }
    }

    private fun reconnectWithReadyNetworkLookupFault(): JSONObject {
        val previousEpoch = status().getLong("networkEpoch")
        try {
            shell("svc wifi disable")
            await { !wifiPresent() && status().optString("phase") == "NoNetwork" }
            overlayPageAdmission(false)
        } finally {
            enableFixtureWiFi()
        }
        awaitFixtureRecovery {
            val current = status()
            val selectedEpoch = current.optLong("networkEpoch")
            selectedEpoch > previousEpoch && current.optLong("testReadyNetworkBlockedEpoch", -1) == selectedEpoch &&
                current.optString("phase") == "Recovering"
        }
        overlayPageAdmission(false)
        return status()
    }

    private fun releaseReadyNetworkOnTimer(generation: Long, minimumEpoch: Long): Long {
        var armedEpoch = -1L
        await(45_000) {
            val current = status()
            val epoch = current.getLong("networkEpoch")
            assertEquals(generation, current.getLong("generation"))
            val delivered = current.optLong("testReadyNetworkDeliveredEpoch", -1)
            if (epoch == armedEpoch && delivered == epoch && current.optBoolean("testReadyNetworkDeliveredByTimer"))
                return@await true
            if (epoch >= minimumEpoch && epoch != armedEpoch &&
                current.optLong("testReadyNetworkFailedRetryEpoch", -1) == epoch) {
                // Control only releases the exact observed failed lookup. It
                // does not send a network event or a reconcile command.
                call("test-native-start", "ready-release:$epoch")
                armedEpoch = epoch
            }
            false
        }
        assertEquals(1, status().optInt("testReadyNetworkDeliveryCount"))
        return armedEpoch
    }

    private fun networkApplyTiming(): JSONObject {
        val report = shell("content call --uri content://io.syn443.operator.read --method network-apply-status")
            .toString(Charsets.UTF_8)
        check("ok=true" in report && "json=" in report) { "Network apply timing was not available to the active diagnostic grant" }
        return JSONObject(report.substringAfter("json=").substringBefore('}') + "}")
    }

    @Test fun runningOwnerReceivesRecoveredInterfaceWithoutAnotherCallback() {
        assertEquals("enabled", shell("cmd connectivity airplane-mode").toString(Charsets.UTF_8).trim())
        connect()
        val owner = checkNotNull(pid())
        for (fixture in listOf("ready-missing", "ready-lookup-error")) {
            val before = status()
            call("test-native-start", fixture)
            try {
                call("operator-read-access", "grant")
                var waiting = reconnectWithReadyNetworkLookupFault()
                if (fixture == "ready-lookup-error") {
                    val obsoleteEpoch = waiting.getLong("networkEpoch")
                    waiting = reconnectWithReadyNetworkLookupFault()
                    assertTrue(waiting.getLong("networkEpoch") > obsoleteEpoch)
                    call("test-native-start", "ready-release:$obsoleteEpoch")
                    await {
                        val current = status()
                        current.optLong("testReadyNetworkRejectedReleaseEpoch", -1) == obsoleteEpoch &&
                            current.optLong("testReadyNetworkDeliveredEpoch", -1) < 0
                    }
                }
                assertEquals(owner, pid())
                assertEquals(before.getLong("generation"), waiting.getLong("generation"))
                assertEquals(before.getInt("attempt"), waiting.getInt("attempt"))
                assertEquals(before.getLong("nextWallMs"), waiting.getLong("nextWallMs"))
                assertEquals(before.getJSONArray("heavyWallMs").length(), waiting.getJSONArray("heavyWallMs").length())
                val requests = tunnels.get()
                val generation = waiting.getLong("generation")
                val deliveredEpoch = releaseReadyNetworkOnTimer(generation, waiting.getLong("networkEpoch"))
                await(20_000) {
                    val timing = networkApplyTiming()
                    timing.optString("availability") == "current" && timing.optLong("generation", -1) == generation &&
                        timing.optLong("networkEpoch", -1) == deliveredEpoch && timing.optLong("sentElapsedMs", -1) >= 0 &&
                        timing.optLong("appliedElapsedMs", -1) >= timing.optLong("sentElapsedMs", -1)
                }
                call("test-native-start", "release")
                await(60_000) { status().optString("phase") == "Online" && tunnels.get() > requests }
                assertEquals(owner, pid())
                assertEquals(1, status().optInt("testReadyNetworkDeliveryCount"))
                overlayPageAdmission(true)
            } finally {
                try { call("test-native-start", "release") } finally { call("operator-read-access", "revoke") }
            }
        }
    }

    private fun handoverTraffic(method: String, token: String, trace: ((String) -> Unit)? = null): String {
        require(method in setOf("ready", "handoverInitialPair", "handoverChanged"))
        require(token.matches(Regex("[a-f0-9]{16}")))
        val output = shell("content call --uri content://io.syn443.android.test.traffic --method $method --arg $token")
            .toString(Charsets.UTF_8)
        trace?.invoke(udpTrace(output, if (method == "handoverInitialPair") 2 else 1))
        return Regex("result=${token}_(ready|ok|timeout|repeat_timeout|stale)\\b").find(output)?.groupValues?.get(1)
            ?: Regex("result=(invalid_(?:uid|before|dns_a|between|repeat|after))\\b").find(output)?.groupValues?.get(1) ?: "invalid"
    }

    private data class HandoverSample(val epoch: Long, val sampled: Long)

    private class HandoverBaseline {
        private var firstEpoch: Long? = null
        private var lastChecked = -1L

        fun confirm(before: HandoverSample?, afterReady: () -> HandoverSample?): Long? {
            if (before == null) {
                firstEpoch = null
                return null
            }
            if (before.sampled <= lastChecked) return null
            lastChecked = before.sampled
            // A network change during the other UID's link check invalidates
            // the pair. Neither side of that check proves the new epoch ready.
            val after = afterReady()
            if (after == null || after.epoch != before.epoch || after.sampled < before.sampled) {
                firstEpoch = null
                return null
            }
            if (firstEpoch == before.epoch) return before.epoch
            firstEpoch = before.epoch
            return null
        }
    }

    private fun verifyHandoverEpochChangeDuringReady() {
        val baseline = HandoverBaseline()
        val first = HandoverSample(7L, 10L)
        val second = HandoverSample(7L, 20L)
        val changed = HandoverSample(8L, 30L)
        val next = HandoverSample(8L, 40L)
        assertNull(baseline.confirm(first) { first })
        assertNull(baseline.confirm(second) { changed })
        assertNull(baseline.confirm(changed) { changed })
        assertNull(baseline.confirm(changed) { error("Repeated sample must not poll the traffic UID") })
        assertEquals(8L, checkNotNull(baseline.confirm(next) { next }))
    }

    // Online can precede the initial native interface reset. Require the actual
    // traffic UID to see the tunnel in two separate batches. No DNS warm-up.
    private fun awaitHandoverBaseline(owner: Int, generation: Long, token: String): Long {
        val connectivity = context.getSystemService(ConnectivityManager::class.java)
        val tunnel = checkNotNull(connectivity.activeNetwork)
        val endpoint = InetAddresses.parseNumericAddress("192.0.2.2")
        fun sample(): HandoverSample? {
            assertEquals(owner, pid())
            val caps = connectivity.getNetworkCapabilities(tunnel)
            val link = connectivity.getLinkProperties(tunnel)
            val wifi = wifiPresent(requireValidated = true)
            val current = status()
            assertEquals(generation, current.getLong("generation"))
            assertTrue(current.getBoolean("desiredOn"))
            val health = current.getJSONObject("internetChecks")
            if (current.optString("phase") != "Online" || current.opt("engineActive") != true ||
                health.opt("current") != true || connectivity.activeNetwork != tunnel ||
                caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) != true ||
                link?.dnsServers?.contains(endpoint) != true || !wifi) return null
            return HandoverSample(current.getLong("networkEpoch"), health.getJSONObject("lastBatch").getLong("sampledElapsedMs"))
        }
        val baseline = HandoverBaseline()
        var confirmed: Long? = null
        await {
            confirmed = baseline.confirm(sample()) {
                if (handoverTraffic("ready", token) == "ready") sample() else null
            }
            confirmed != null
        }
        return checkNotNull(confirmed)
    }

    // The provider has its own socket deadline. Also bound the command's
    // output pipe, including a writer that never closes after a valid line.
    private fun readXhttpReceipt(
        pipe: ParcelFileDescriptor, nonce: String, deadline: Long, dns: Boolean = false, sshDenied: Boolean = false,
    ): String {
        val poll = arrayOf(StructPollfd().apply {
            fd = pipe.fileDescriptor
            events = OsConstants.POLLIN.toShort()
        })
        val bytes = ByteArray(512)
        var used = 0
        while (true) {
            val remaining = deadline - SystemClock.elapsedRealtime()
            if (remaining <= 0 || Os.poll(poll, remaining.toInt()) == 0 ||
                SystemClock.elapsedRealtime() >= deadline) return "deadline"
            val flags = poll[0].revents.toInt()
            if (flags and (OsConstants.POLLERR or OsConstants.POLLNVAL) != 0) return "read_error"
            // POLLIN and POLLHUP can arrive together. Drain all buffered
            // bytes before accepting EOF, even after an apparent success.
            if (flags and OsConstants.POLLIN == 0) {
                if (flags and OsConstants.POLLHUP == 0) return "read_error"
                break
            }
            if (used == bytes.size) return "oversize"
            val count = Os.read(pipe.fileDescriptor, bytes, used, bytes.size - used)
            if (count == 0) break
            if (count < 0) return "read_error"
            used += count
        }
        if (SystemClock.elapsedRealtime() >= deadline) return "deadline"
        val output = String(bytes, 0, used, Charsets.US_ASCII)
        val line = if (output.endsWith("\r\n")) output.dropLast(2) else output.removeSuffix("\n")
        if (dns) {
            if (line == "Result: Bundle[{result=${nonce}_aaaa_ok}]") return "ok"
            if (line == "Result: Bundle[{result=${nonce}_aaaa_timeout}]") return "dns_timeout"
            if (sshDenied && line == "Result: Bundle[{result=${nonce}_aaaa_denied}]") return "dns_denied"
        } else if (line == "Result: Bundle[{result=${nonce}_v6_ok}]") return "ok"
        val failure = Regex("""Result: Bundle\[\{result=(invalid_(?:uid|before|connect|write|read|reply|eof|after|dns_aaaa|timeout(?:_(?:before|connect|write|read|eof|after))?))\}\]""")
        return failure.matchEntire(line)?.groupValues?.get(1) ?: "malformed"
    }

    private fun xhttpProbe(nonce: String, dns: Boolean = false, trial: PackagedSshFixture.Trial? = null): String {
        require(trial == null || dns)
        require(nonce.matches(if (dns) Regex("[a-f0-9]{16}") else Regex("[a-f0-9]{32}")))
        val method = when (trial) {
            PackagedSshFixture.Trial.ALLOWED -> "ssh-dns6"
            PackagedSshFixture.Trial.DENIED -> "ssh-denied-dns6"
            else -> if (dns) "xhttp-dns6" else "signed-probe-v6"
        }
        val deadline = SystemClock.elapsedRealtime() + 15_000
        val pipe = try {
            instrumentation.uiAutomation.executeShellCommand(
                "content call --uri content://io.syn443.android.test.traffic --method $method --arg $nonce")
        } catch (_: Exception) {
            return "command"
        }
        return try {
            pipe.use { readXhttpReceipt(it, nonce, deadline, dns, trial == PackagedSshFixture.Trial.DENIED) }
        } catch (_: Exception) {
            "read_error"
        }
    }

    private fun verifyXhttpReader() {
        val token = "0".repeat(32)
        val valid = "Result: Bundle[{result=${token}_v6_ok}]"
        fun receipt(text: String, keepOpen: Boolean = false, dns: Boolean = false, sshDenied: Boolean = false): String {
            val (reader, writer) = ParcelFileDescriptor.createPipe()
            reader.use {
                writer.use {
                    val bytes = text.toByteArray(Charsets.US_ASCII)
                    assertEquals(bytes.size, Os.write(writer.fileDescriptor, bytes, 0, bytes.size))
                    if (keepOpen) return readXhttpReceipt(reader, token, SystemClock.elapsedRealtime() + 40)
                }
                return readXhttpReceipt(reader, token, SystemClock.elapsedRealtime() + 2_000, dns, sshDenied)
            }
        }
        assertEquals("ok", receipt("$valid\r\n"))
        assertEquals("deadline", receipt("$valid\n", keepOpen = true))
        assertEquals("oversize", receipt(valid.padEnd(513)))
        assertEquals("malformed", receipt(valid.padEnd(512)))
        assertEquals("malformed", receipt("$valid\n$valid\n"))
        assertEquals("malformed", receipt(valid.replace(token, "1".repeat(32))))
        assertEquals("malformed", receipt("Result: Bundle[{result=invalid_other}]"))
        val dns = valid.replace("_v6_ok", "_aaaa_ok")
        assertEquals("ok", receipt(dns, dns = true))
        assertEquals("dns_timeout", receipt(dns.replace("_ok", "_timeout"), dns = true))
        val denied = dns.replace("_ok", "_denied")
        assertEquals("malformed", receipt(denied, dns = true))
        assertEquals("dns_denied", receipt(denied, dns = true, sshDenied = true))
        assertEquals("malformed", receipt(denied.replace(token, "1".repeat(32)), dns = true, sshDenied = true))
        assertEquals("malformed", receipt("$denied\n$denied", dns = true, sshDenied = true))
        assertEquals("malformed", receipt(valid, dns = true))
        assertEquals("malformed", receipt(dns))
        assertEquals("invalid_timeout_read", receipt("Result: Bundle[{result=invalid_timeout_read}]\n"))
    }

    private fun secondUid(): Int {
        @Suppress("DEPRECATION")
        val testUid = context.packageManager.getApplicationInfo("io.syn443.android.test", 0).uid
        assertTrue(testUid >= AndroidProcess.FIRST_APPLICATION_UID && testUid != AndroidProcess.myUid())
        assertEquals(context.applicationInfo.uid, AndroidProcess.myUid())
        return testUid
    }

    private fun startXhttpSession(config: String): () -> Unit {
        call("import", Base64.encodeToString(config.toByteArray(), Base64.NO_WRAP))
        connect()
        awaitOwnedDefaultRoutes()
        val owner = checkNotNull(pid())
        val generation = status().getLong("generation")
        val connectivity = context.getSystemService(ConnectivityManager::class.java)
        val tunnel = checkNotNull(connectivity.activeNetwork)
        val ready = java.util.UUID.randomUUID().toString().replace("-", "").take(16)
        val epoch = awaitHandoverBaseline(owner, generation, ready)
        return {
            val current = status()
            assertEquals(owner, pid())
            assertEquals(generation, current.getLong("generation"))
            assertEquals(epoch, current.getLong("networkEpoch"))
            assertEquals(tunnel, connectivity.activeNetwork)
            assertTrue(ownsDefaultRoutes())
        }
    }

    @Test fun packagedSshCarriesXhttpDnsFromSecondUidAndRejectsWrongPin() {
        secondUid()
        lateinit var sameSession: () -> Unit
        PackagedSshFixture().verifyTunDns(
            InstrumentationRegistry.getArguments(), server.localPort,
            start = { config -> sameSession = startXhttpSession(config) },
            question = { token, trial ->
                sameSession()
                val receipt = xhttpProbe(token, dns = true, trial = trial)
                val passed = when (trial) {
                    PackagedSshFixture.Trial.DENIED -> receipt == "dns_timeout" || receipt == "dns_denied"
                    else -> receipt == "ok"
                }
                assertTrue("SSH DNS trial=$trial receipt=$receipt", passed)
                sameSession()
            },
            stop = {
                call("disconnect")
                await { stoppedForFixture() }
            },
        )
    }

    @Test fun packagedXhttpCarriesSecondUidIpv6ThroughTun() {
        verifyXhttpReader()
        val testUid = secondUid()
        PackagedProxyChainTest().withIpv6XhttpProbe(server.localPort, testUid) { config, nonce, dns, stage ->
            val sameSession = startXhttpSession(config)
            // Bracket the single probe with the same destination and port from
            // our own UID. Only these controls may hit the HTTP CONNECT proxy.
            fun control(expected: Int) {
                assertEquals("HTTP/1.1 204 No Content", requestFixture("2001:db8::443"))
                assertEquals(expected, ipv6ApplicationRequests.get())
                sameSession()
            }
            assertEquals(0, ipv6ApplicationRequests.get())
            control(1)
            // The provider requires a VPN IPv6 source, exact response and EOF.
            // Neither its shell output nor its challenge belongs in a failure.
            val result = xhttpProbe(nonce)
            assertTrue("XHTTP IPv6 receipt=$result stream=${stage()}", result == "ok")
            assertEquals(1, ipv6ApplicationRequests.get())
            sameSession()
            fun question(token: String, expected: String) {
                val outcome = xhttpProbe(token, dns = true)
                assertTrue("XHTTP DNS receipt=$outcome stream=${dns.stage()}", outcome == expected)
                sameSession()
            }
            question(dns.before, "ok")
            question(dns.allowed, "ok")
            question(dns.rejected, "dns_timeout")
            dns.finishRejection()
            question(dns.after, "ok")
            control(2)
            // Keep the fallback listener alive through service teardown.
            call("disconnect")
            await { stoppedForFixture() }
        }
    }

    @Test fun secondUidAccountsConcurrentTcpUdpAcrossBothSwitches() {
        @Suppress("DEPRECATION")
        val testUid = context.packageManager.getApplicationInfo("io.syn443.android.test", 0).uid
        val appUid = AndroidProcess.myUid()
        assertTrue(testUid >= AndroidProcess.FIRST_APPLICATION_UID && testUid != appUid)
        assertTrue(appUid == context.applicationInfo.uid)
        SecondUidSwitchFixture().use { fixture ->
            val config = fixture.config(server.localPort, testUid, appUid)
            call("import", Base64.encodeToString(config.toByteArray(), Base64.NO_WRAP))
            connect()
            awaitOwnedDefaultRoutes()
            val owner = checkNotNull(pid())
            val generation = status().getLong("generation")
            val connectivity = context.getSystemService(ConnectivityManager::class.java)
            val tunnel = checkNotNull(connectivity.activeNetwork)
            val epoch = awaitHandoverBaseline(owner, generation, fixture.token(0))
            for (leg in 0..2) {
                val token = fixture.token(leg)
                val method = if (leg < 2) "switchCut" else "switchRecovered"
                val expected = if (leg < 2) "cut" else "recovered_udp6"
                val output = shell("content call --uri content://io.syn443.android.test.traffic --method $method --arg $token")
                    .toString(Charsets.UTF_8)
                val failure = Regex("""\bresult=invalid_(uid|before|switch|udp6_(?:source|first|deny|last)|after)\b""")
                    .find(output)?.groupValues?.get(1)
                val receipt = Regex("""\bresult=""" + token + "_" + expected + """\b""")
                assertTrue(
                    "Unexpected second UID result on leg $leg at ${failure ?: "receipt"}",
                    failure == null && receipt.findAll(output).count() == 1,
                )
                fixture.verify(leg)
                assertEquals(owner, pid())
                assertEquals(tunnel, connectivity.activeNetwork)
                val observed = status()
                assertEquals(generation, observed.getLong("generation"))
                assertEquals(epoch, observed.getLong("networkEpoch"))
                assertTrue(ownsDefaultRoutes())
            }
        }
    }

    @Test fun nativeNetworkAcknowledgementRestoresTrafficWithoutDiagnosticConsent() {
        verifyHandoverEpochChangeDuringReady()
        assertEquals("enabled", shell("cmd connectivity airplane-mode").toString(Charsets.UTF_8).trim())
        call("operator-read-access", "revoke")
        val resolver = DatagramSocket(0, InetAddresses.parseNumericAddress("127.0.0.1"))
        val token = java.util.UUID.randomUUID().toString().replace("-", "").take(16)
        val changed = AtomicBoolean()
        val listening = java.util.concurrent.CountDownLatch(1)
        val received = AtomicInteger()
        val named = AtomicInteger()
        val receipts = AtomicInteger()
        val sent = AtomicInteger()
        val worker = workers.submit {
            try {
                listening.countDown()
                while (!resolver.isClosed) {
                    val packet = DatagramPacket(ByteArray(1500), 1500)
                    resolver.receive(packet)
                    received.incrementAndGet()
                    if (TunnelTrafficProvider.fixtureQuestion(packet, token) == 1) named.incrementAndGet()
                    if (TunnelTrafficProvider.prepareHandoverReply(packet, token, changed.get())) {
                        receipts.incrementAndGet()
                        resolver.send(packet)
                        sent.incrementAndGet()
                    }
                }
            } catch (error: SocketException) {
                if (!resolver.isClosed) throw error
            }
        }
        try {
            assertTrue(listening.await(2, TimeUnit.SECONDS))
            importProxyPolicy(blockIpv6 = false, dnsPort = resolver.localPort)
            connect()
            awaitOwnedDefaultRoutes()
            val owner = checkNotNull(pid())
            val generation = status().getLong("generation")
            val connectivity = context.getSystemService(ConnectivityManager::class.java)
            val tunnel = checkNotNull(connectivity.activeNetwork)
            val baselineEpoch = awaitHandoverBaseline(owner, generation, token)
            // Exercise unbound UDP sockets in a separate app UID. Keep failures
            // distinguishable by line in sanitized CI without logging DNS data.
            val started = android.os.SystemClock.elapsedRealtime()
            var initialSockets = "unknown"
            val baselineAnswer = handoverTraffic("handoverInitialPair", token) { initialSockets = it }
            try {
                assertFalse(worker.isDone)
                assertNotEquals("invalid_uid", baselineAnswer)
                assertNotEquals("invalid_before", baselineAnswer)
                assertNotEquals("invalid_dns_a", baselineAnswer)
                assertNotEquals("invalid_between", baselineAnswer)
                assertNotEquals("invalid_repeat", baselineAnswer)
                assertNotEquals("invalid_after", baselineAnswer)
                assertNotEquals("invalid", baselineAnswer)
                assertTrue("No datagram received", received.get() > 0)
                assertTrue("No matching A question", receipts.get() > 0)
                assertNotEquals("timeout", baselineAnswer)
                assertNotEquals("repeat_timeout", baselineAnswer)
                assertEquals("ok", baselineAnswer)
                await(2_000) { sent.get() > 0 }
                assertEquals("Only the first lookup may reach the upstream", 1, receipts.get())
                assertEquals(1, sent.get())
                assertEquals(tunnel, connectivity.activeNetwork)
                assertEquals(owner, pid())
                val afterPair = status()
                assertEquals(generation, afterPair.getLong("generation"))
                assertEquals(baselineEpoch, afterPair.getLong("networkEpoch"))
            } catch (failure: AssertionError) {
                // Observe only after failure. Each digit is 0, 1 or at least 2.
                val sentCount = sent.get()
                val matches = receipts.get()
                val namedCount = named.get().coerceAtMost(2)
                val udp = listOf(received.get(), matches, sentCount).joinToString("") { it.coerceAtMost(2).toString() }
                val same = runCatching {
                    val current = status()
                    listOf(owner == pid(), generation == current.getLong("generation"),
                        baselineEpoch == current.getLong("networkEpoch"), tunnel == connectivity.activeNetwork,
                        current.optString("phase") == "Online").joinToString("") { if (it) "1" else "0" }
                }.getOrDefault("unknown")
                // Keep the original assertion line for the CI parser. No DNS data or identifiers.
                throw AssertionError("SYN443_HANDOVER_V2 phase=baseline result=$baselineAnswer udp=$udp same=$same " +
                    "named=$namedCount sockets=$initialSockets", failure)
                    .apply { stackTrace = failure.stackTrace }
            }
            call("test-native-start", "ready-missing")
            val waiting = reconnectWithReadyNetworkLookupFault()
            changed.set(true)
            val requests = tunnels.get()
            val delivered = releaseReadyNetworkOnTimer(generation, waiting.getLong("networkEpoch"))
            call("test-native-start", "release")
            // The engine acknowledgement precedes propagation of the default
            // route to the traffic UID. Check that UID without warming DNS.
            // A capability-only update may advance the epoch after delivery.
            var sampleEpoch = -1L
            await(60_000) {
                val current = status()
                val epoch = current.getLong("networkEpoch")
                assertEquals(generation, current.getLong("generation"))
                val routes = connectivity.getLinkProperties(tunnel) ?: return@await false
                val physical = current.optJSONObject("physicalLink") ?: return@await false
                if (physical.opt("transport") != "WIFI" || physical.opt("androidValidated") != true ||
                    physical.opt("ipv4Default") != true || physical.opt("ipv4Address") != true ||
                    epoch < delivered || current.optString("phase") != "Online" ||
                    current.opt("engineActive") != true || tunnels.get() <= requests ||
                    current.optJSONObject("internetChecks")?.opt("current") != true ||
                    connectivity.activeNetwork != tunnel || !wifiPresent(requireValidated = true) ||
                    connectivity.getNetworkCapabilities(tunnel)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) != true ||
                    routes.linkAddresses.none { it.address == InetAddresses.parseNumericAddress("fd00:443::1") } ||
                    routes.routes.none { it.isDefaultRoute && it.destination.address is Inet4Address } ||
                    routes.routes.none { it.isDefaultRoute && it.destination.address is Inet6Address } ||
                    handoverTraffic("ready", token) != "ready") return@await false
                val afterReady = status()
                if (afterReady.optLong("networkEpoch") != epoch || afterReady.optString("phase") != "Online")
                    return@await false
                assertEquals(1, afterReady.optInt("testReadyNetworkDeliveryCount"))
                sampleEpoch = epoch
                true
            }
            assertEquals(owner, pid())
            assertTrue(android.os.SystemClock.elapsedRealtime() - started < TunnelTrafficProvider.HANDOVER_TTL_SECONDS * 1000L)
            val before = receipts.get()
            val packetsBefore = received.get()
            val sentBefore = sent.get()
            val namedBefore = named.get()
            var changedSockets = "unknown"
            val answer = handoverTraffic("handoverChanged", token) { changedSockets = it }
            try {
                assertFalse(worker.isDone)
                assertNotEquals("invalid_uid", answer)
                assertNotEquals("invalid_before", answer)
                assertNotEquals("invalid_after", answer)
                assertNotEquals("invalid", answer)
                assertNotEquals("stale", answer)
                assertTrue("No new datagram", received.get() > packetsBefore)
                assertTrue("New path must reach the resolver", receipts.get() > before)
                assertNotEquals("invalid_dns_a", answer)
                assertNotEquals("timeout", answer)
                assertEquals("ok", answer)
                assertEquals(tunnel, connectivity.activeNetwork)
                assertEquals(sampleEpoch, status().getLong("networkEpoch"))
                assertTrue("Original DNS TTL must not expire during the handover",
                    android.os.SystemClock.elapsedRealtime() - started < TunnelTrafficProvider.HANDOVER_TTL_SECONDS * 1000L)
                assertEquals(owner, pid())
                assertEquals(generation, status().getLong("generation"))
                // UDP delivery can precede the fixture thread incrementing its counter.
                await(2_000) { sent.get() > sentBefore }
            } catch (failure: AssertionError) {
                val sentCount = sent.get() - sentBefore
                val matches = receipts.get() - before
                val namedCount = (named.get() - namedBefore).coerceIn(0, 2)
                val udp = listOf(received.get() - packetsBefore, matches, sentCount)
                    .joinToString("") { it.coerceIn(0, 2).toString() }
                val same = runCatching {
                    val observed = status()
                    listOf(owner == pid(), generation == observed.getLong("generation"),
                        sampleEpoch == observed.getLong("networkEpoch"), tunnel == connectivity.activeNetwork,
                        observed.optString("phase") == "Online").joinToString("") { if (it) "1" else "0" }
                }.getOrDefault("unknown")
                throw AssertionError("SYN443_HANDOVER_CHANGED_V2 result=$answer udp=$udp same=$same " +
                    "named=$namedCount sockets=$changedSockets", failure)
                    .apply { stackTrace = failure.stackTrace }
            }
            val denied = shell("content call --uri content://io.syn443.operator.read --method network-apply-status")
            assertTrue(denied.toString(Charsets.UTF_8).contains("local_consent_required"))
        } finally {
            resolver.close()
            try { worker.get(2, TimeUnit.SECONDS) }
            finally { call("test-native-start", "release") }
        }
    }

    @Test fun stopDiscardsPendingInterfaceUpdateBeforeNewNativeOwner() {
        assertEquals("enabled", shell("cmd connectivity airplane-mode").toString(Charsets.UTF_8).trim())
        connect()
        val owner = checkNotNull(pid())
        call("test-native-start", "ready-missing")
        try {
            val waiting = reconnectWithReadyNetworkLookupFault()
            assertEquals(owner, pid())
            call("disconnect")
            await { stoppedForFixture() }
            assertEquals(0, status().optInt("testReadyNetworkDeliveryCount"))
            call("test-native-start", "release")
            connect()
            assertTrue(status().getLong("generation") > waiting.getLong("generation"))
            assertNotNull(pid())
            assertTrue(owner != pid())
            assertEquals(0, status().optInt("testReadyNetworkDeliveryCount"))
        } finally {
            call("test-native-start", "release")
        }
    }

    @Test fun stopDuringForegroundServiceStartupNeverCrashesController() {
        fun controllerPid() = context.getSystemService(ActivityManager::class.java).runningAppProcesses
            ?.firstOrNull { it.processName == context.packageName + ":controller" }?.pid
        val initialController = checkNotNull(controllerPid())
        // Separate source lines identify the failed command in sanitized CI reports.
        call("connect")
        call("disconnect")
        call("connect")
        call("disconnect")
        call("connect")
        call("disconnect")
        await { !status().optBoolean("desiredOn") && pid() == null }
        Thread.sleep(8_000)
        assertFalse(status().getBoolean("desiredOn"))
        assertNull(pid())
        assertTrue("VPN controller restarted", initialController == controllerPid())
    }
    @Test fun notificationStopRetiresAFullyFrozenNativeHost() {
        connect()
        val owned = checkNotNull(pid())
        val notifications = context.getSystemService(android.app.NotificationManager::class.java)
        // The controller records Online just before Android publishes the updated notification.
        await {
            notifications.activeNotifications.firstOrNull { it.id == 443 }?.notification?.extras
                ?.getCharSequence(android.app.Notification.EXTRA_TEXT)?.toString() == "Работает"
        }
        val icon = checkNotNull(notifications.activeNotifications.first { it.id == 443 }.notification.smallIcon)
        assertEquals(android.graphics.drawable.Icon.TYPE_RESOURCE, icon.type)
        assertEquals(R.drawable.ic_vpn_status, icon.resId)
        @Suppress("DEPRECATION")
        val tile = context.packageManager.getServiceInfo(
            ComponentName(context, io.syn443.android.vpn.VpnTileService::class.java), 0,
        )
        assertEquals(icon.resId, tile.icon)
        // Android tints the whole alpha mask. Both an empty glyph and a solid launcher square fail.
        val glyph = checkNotNull(icon.loadDrawable(context)).mutate()
        val mask = android.graphics.Bitmap.createBitmap(24, 24, android.graphics.Bitmap.Config.ARGB_8888)
        glyph.setBounds(0, 0, mask.width, mask.height)
        glyph.draw(android.graphics.Canvas(mask))
        val pixels = IntArray(mask.width * mask.height)
        mask.getPixels(pixels, 0, mask.width, 0, 0, mask.width, mask.height)
        assertTrue(pixels.count { android.graphics.Color.alpha(it) > 0 } in 20..(pixels.size / 2))
        shell("content call --uri content://io.syn443.control --method fault-hang")
        await {
            pid() == owned && runCatching {
                java.io.File("/proc/$owned/stat").readText().substringAfterLast(") ").startsWith("T ")
            }.getOrDefault(false)
        }
        val started = android.os.SystemClock.elapsedRealtime()
        val notification = notifications.activeNotifications.first { it.id == 443 }.notification
        assertEquals("SYN443", notification.extras.getCharSequence(android.app.Notification.EXTRA_TITLE)?.toString())
        val stop = notification.actions.single()
        assertEquals("Отключить", stop.title.toString())
        checkNotNull(stop.actionIntent).send()
        await { !status().optBoolean("desiredOn") && pid() == null && !status().optBoolean("engineActive") }
        Thread.sleep(4_000)
        assertFalse(status().getBoolean("desiredOn"))
        assertNull(pid())
        assertFalse(status().has("slowEngineStop"))
        val extras = android.os.Bundle().apply { putBoolean("includeSlowEngineStop", true) }
        val reply = checkNotNull(context.contentResolver.call(uri, "status", null, extras))
        val row = JSONObject(checkNotNull(reply.getString("json"))).getJSONObject("slowEngineStop")
        assertEquals(0, row.getInt("stage")) // SIGSTOP freezes the entire process.
        assertTrue(row.getLong("durationMs") in 3_000L..60_000L)
        assertTrue(row.getLong("ageMs") in 0L..(android.os.SystemClock.elapsedRealtime() - started))
    }
}
