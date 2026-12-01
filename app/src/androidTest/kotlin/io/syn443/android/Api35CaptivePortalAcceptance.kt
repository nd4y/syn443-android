package io.syn443.android

import android.app.Instrumentation
import android.accessibilityservice.AccessibilityService
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.SystemClock
import android.os.Bundle
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import android.view.accessibility.AccessibilityNodeInfo
import androidx.test.platform.app.InstrumentationRegistry
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.io.FileInputStream
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/** Runs separately from the unchanged ordinary matrix, on the guarded API35 AVD only. */
@Target(AnnotationTarget.FUNCTION)
@Retention(AnnotationRetention.RUNTIME)
annotation class Api35CaptivePortalAcceptance

internal enum class CaptivePortalStage {
    SETUP, CONNECT, INITIAL_PAYLOAD, SETTINGS_SNAPSHOT, REQUEST_NETWORK, INITIAL_WIFI,
    INSTALL_OVERRIDE, WIFI_LOSS, CAPTIVE, WAIT_STATE, QUIET, NOTIFICATION, PAGE, LOGIN,
    VALIDATION, VPN_RECOVERY, PAYLOAD, STOP, STOP_HINT, RESTORE_SETTINGS, RESTORE_WIFI, TEARDOWN,
}

internal fun captivePortalCheckpoint(stage: CaptivePortalStage) {
    // Diagnostics must never prevent restoration if the reporter has gone away.
    try {
        InstrumentationRegistry.getInstrumentation().sendStatus(2, Bundle().apply {
            putString("class", "io.syn443.android.VpnLifecycleTest")
            putString("test", "actualAndroidCaptivePortalWaitsForLoginThenRecoversTheOwnedTun")
            putString("syn443CaptiveStage", stage.name.lowercase(java.util.Locale.ROOT))
        })
    } catch (_: Exception) { }
}

/** Android15 CTS localhost overrides: no production Network, TLS or permission seam. */
internal class Api35CaptivePortalFixture(
    private val instrumentation: Instrumentation,
    private val deadline: Long,
) : AutoCloseable {
    companion object {
        const val LOGIN = "SYN443 test sign-in"
        private const val NAMESPACE = "connectivity"
        private const val HTTP = "test_captive_portal_http_url"
        private const val HTTPS = "test_captive_portal_https_url"
        private const val EXPIRY = "test_url_expiration_time"
        private val KEYS = listOf(HTTP, HTTPS, EXPIRY)
    }

    init {
        check(Build.VERSION.SDK_INT == 35 && Build.HARDWARE in setOf("ranchu", "goldfish") &&
            InstrumentationRegistry.getArguments().getString("syn443CiAvd") == "syn443-ci") {
            "captive_portal_requires_disposable_api35"
        }
    }

    private val cm = instrumentation.targetContext.getSystemService(ConnectivityManager::class.java)
    private var restoreDeadline: Long? = null
    private fun <T> asShell(vararg permissions: String, block: () -> T): T {
        instrumentation.uiAutomation.adoptShellPermissionIdentity(*permissions)
        return try { block() } finally { instrumentation.uiAutomation.dropShellPermissionIdentity() }
    }
    private fun shell(vararg parts: String): String = try {
        val command = parts.joinToString(" ") { "'" + it.replace("'", "'\\''") + "'" }
        val until = minOf(restoreDeadline ?: deadline, SystemClock.elapsedRealtime() + 5_000)
        instrumentation.uiAutomation.executeShellCommand(command).use { descriptor ->
            FileInputStream(descriptor.fileDescriptor).use { input ->
                val bytes = java.io.ByteArrayOutputStream()
                val buffer = ByteArray(2048)
                val poll = StructPollfd().apply {
                    fd = descriptor.fileDescriptor
                    events = (OsConstants.POLLIN or OsConstants.POLLHUP).toShort()
                }
                while (true) {
                    val remaining = until - SystemClock.elapsedRealtime()
                    check(remaining > 0 && Os.poll(arrayOf(poll), remaining.toInt()) > 0) {
                        "captive_portal_shell_timeout"
                    }
                    check((poll.revents.toInt() and (OsConstants.POLLERR or OsConstants.POLLNVAL)) == 0)
                    val read = input.read(buffer)
                    if (read < 0) break
                    check(bytes.size() + read <= 65536)
                    bytes.write(buffer, 0, read)
                }
                Charsets.UTF_8.newDecoder().onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                    .decode(java.nio.ByteBuffer.wrap(bytes.toByteArray())).toString().replace("\r\n", "\n")
            }
        }
    } catch (_: Exception) { throw IllegalStateException("captive_portal_settings_unavailable") }
    private fun settings(): Map<String, String?> {
        val values = KEYS.associateWith<String, String?> { null }.toMutableMap()
        val seen = mutableSetOf<String>()
        for (line in shell("device_config", "list", NAMESPACE).lineSequence()) {
            val separator = line.indexOf('=')
            if (separator < 0) continue
            val key = line.substring(0, separator)
            if (key !in KEYS) continue
            val value = line.substring(separator + 1)
            check(seen.add(key) && value.toByteArray().size <= 2048 && value.none { it in "\u0000\r\n" }) {
                "captive_portal_original_invalid"
            }
            values[key] = value
        }
        for ((key, value) in values) if (value != null) {
            val raw = shell("device_config", "get", NAMESPACE, key)
            check(raw.endsWith('\n') && raw.dropLast(1) == value) { "captive_portal_original_invalid" }
        }
        return values
    }
    private val original = run {
        captivePortalCheckpoint(CaptivePortalStage.SETTINGS_SNAPSHOT)
        settings()
    }
    private val observation = AtomicReference<Pair<Network, NetworkCapabilities>?>(null)
    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
            observation.set(network to NetworkCapabilities(capabilities))
        }
        override fun onLost(network: Network) {
            observation.get()?.takeIf { it.first == network }?.let { observation.compareAndSet(it, null) }
        }
    }
    private val listener = ServerSocket(0, 16, InetAddress.getByName("localhost"))
    private val closed = AtomicBoolean()
    private val validated = AtomicBoolean()
    private val workers = Executors.newFixedThreadPool(2)
    private val sockets = ConcurrentHashMap.newKeySet<Socket>()
    private val failure = AtomicReference<String?>()
    private val requests = AtomicInteger()
    val httpProbes = AtomicInteger()
    val httpsProbes = AtomicInteger()
    val portalPages = AtomicInteger()
    val loginChoices = AtomicInteger()
    private var registered = false
    private var shadeOpened = false
    private val acceptor = Thread({
        while (!closed.get()) {
            try {
                val socket = listener.accept()
                if (requests.incrementAndGet() > 128) {
                    socket.close(); failure.compareAndSet(null, "captive_portal_server_limit"); break
                }
                sockets.add(socket)
                workers.execute {
                    try { respond(socket) }
                    catch (_: Exception) { if (!closed.get()) failure.compareAndSet(null, "captive_portal_server_io") }
                    finally { sockets.remove(socket); runCatching { socket.close() } }
                }
            } catch (_: Exception) {
                if (!closed.get()) failure.compareAndSet(null, "captive_portal_server_io")
                break
            }
        }
    }, "synthetic-portal").apply { isDaemon = true }

    init {
        try {
            captivePortalCheckpoint(CaptivePortalStage.REQUEST_NETWORK)
            // Like CTS, keep the actual portal Wi-Fi requested while it is not
            // validated. The permission is held only by this guarded test call.
            asShell("android.permission.CHANGE_NETWORK_STATE") {
                cm.requestNetwork(NetworkRequest.Builder()
                    .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build(), callback, 120_000)
            }
            registered = true
            acceptor.start()
        } catch (error: Exception) {
            close()
            throw error
        }
    }

    fun install() {
        val values = mapOf(HTTP to url("/probe-http"), HTTPS to url("/probe-https"),
            EXPIRY to (System.currentTimeMillis() + 180_000).toString())
        for (key in KEYS) shell("device_config", "put", NAMESPACE, key, values.getValue(key))
        check(settings() == values) { "captive_portal_override_unavailable" }
    }

    fun isAbsent() = observation.get() == null
    fun captiveNetwork(): Network? = observation.get()?.takeIf {
        it.second.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL) &&
            !it.second.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
    }?.first
    fun validatedNetwork(): Network? = observation.get()?.takeIf {
        it.second.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) &&
            !it.second.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)
    }?.first

    fun await(code: String, timeoutMs: Long = 40_000, condition: () -> Boolean) {
        val until = minOf(deadline, SystemClock.elapsedRealtime() + timeoutMs)
        while (SystemClock.elapsedRealtime() < until) {
            check(failure.get() == null) { failure.get() ?: "captive_portal_server_io" }
            if (condition()) return
            Thread.sleep(100)
        }
        throw AssertionError(code)
    }

    fun showSignInNotifications() {
        check(instrumentation.uiAutomation.performGlobalAction(AccessibilityService.GLOBAL_ACTION_NOTIFICATIONS)) {
            "captive_portal_notification_shade_unavailable"
        }
        shadeOpened = true
    }
    fun reevaluate(network: Network) = cm.reportNetworkConnectivity(network, false)

    fun clickSignInNotification(): Boolean = clickOwnedText { node ->
        node.packageName?.toString() == "com.android.systemui" &&
            node.text?.toString()?.let { it.startsWith("Sign in to") } == true
    }.also { if (it) shadeOpened = false }

    /** Only the system sign-in notification or our synthetic form is actionable. */
    fun clickLogin(): Boolean = clickOwnedText { it.text?.toString() == LOGIN }
    private fun clickOwnedText(matches: (AccessibilityNodeInfo) -> Boolean): Boolean {
        val root = instrumentation.uiAutomation.rootInActiveWindow ?: return false
        var visited = 0
        fun click(node: AccessibilityNodeInfo): Boolean {
            if (node.isVisibleToUser && node.performAction(AccessibilityNodeInfo.ACTION_CLICK)) return true
            var parent = node.parent
            repeat(6) {
                val current = parent ?: return false
                val next = current.parent
                val clicked = current.isVisibleToUser && current.isClickable &&
                    current.performAction(AccessibilityNodeInfo.ACTION_CLICK)
                current.recycle()
                if (clicked) { next?.recycle(); return true }
                parent = next
            }
            parent?.recycle()
            return false
        }
        fun visit(node: AccessibilityNodeInfo, depth: Int): Boolean {
            if (++visited > 256 || depth > 16) return false
            if (matches(node) && click(node)) return true
            for (index in 0 until minOf(node.childCount, 64)) {
                val child = node.getChild(index) ?: continue
                try { if (visit(child, depth + 1)) return true } finally { child.recycle() }
            }
            return false
        }
        return try { visit(root, 0) } finally { root.recycle() }
    }

    private fun url(path: String) = "http://localhost:${listener.localPort}$path"
    private fun respond(socket: Socket) {
        socket.soTimeout = 3000
        val input = socket.getInputStream()
        val header = java.io.ByteArrayOutputStream()
        var end = 0
        while (header.size() < 8192 && end != 4) {
            val value = input.read(); if (value < 0) return
            header.write(value)
            end = when {
                end == 0 && value == 13 -> 1
                end == 1 && value == 10 -> 2
                end == 2 && value == 13 -> 3
                end == 3 && value == 10 -> 4
                value == 13 -> 1
                else -> 0
            }
        }
        check(end == 4) { "captive_portal_server_request" }
        val request = header.toString("US-ASCII").substringBefore("\r\n").split(' ')
        check(request.size == 3 && request[0] == "GET") { "captive_portal_server_request" }
        val path = request[1].substringBefore('?')
        var location = ""
        val body: String
        val code = when (path) {
            "/probe-http" -> { httpProbes.incrementAndGet(); if (validated.get()) 204 else { location = "Location: ${url("/portal")}\r\n"; 302 } }
            "/probe-https" -> { httpsProbes.incrementAndGet(); if (validated.get()) 204 else 500 }
            "/portal" -> { portalPages.incrementAndGet(); 200 }
            "/login" -> { loginChoices.incrementAndGet(); validated.set(true); 200 }
            else -> 404
        }
        body = if (path == "/portal") "<!doctype html><meta name=viewport content='width=device-width'><form action='/login' method='get'><button type='submit'>$LOGIN</button></form>"
            else if (path == "/login") "Synthetic sign-in complete" else ""
        val bytes = body.toByteArray(Charsets.UTF_8)
        val status = when (code) { 200 -> "OK"; 204 -> "No Content"; 302 -> "Found"; 404 -> "Not Found"; else -> "Internal Server Error" }
        socket.getOutputStream().apply {
            write("HTTP/1.1 $code $status\r\n${location}Content-Type: text/html; charset=utf-8\r\nContent-Length: ${bytes.size}\r\nConnection: close\r\n\r\n".toByteArray(Charsets.US_ASCII))
            write(bytes); flush()
        }
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        captivePortalCheckpoint(CaptivePortalStage.RESTORE_SETTINGS)
        // Restoration owns a fresh finite budget even after the body expires.
        // The host also restores its independent backup after retiring this UID.
        restoreDeadline = SystemClock.elapsedRealtime() + 40_000
        var restored = true
        try {
            // Disable the override lease first; then restore every exact value.
            for (key in listOf(EXPIRY, HTTP, HTTPS)) {
                val ok = runCatching {
                    original[key]?.let { shell("device_config", "put", NAMESPACE, key, it) }
                        ?: shell("device_config", "delete", NAMESPACE, key)
                }.isSuccess
                restored = ok && restored
            }
            restored = runCatching { settings() == original }.getOrDefault(false) && restored
        } finally {
            if (shadeOpened) runCatching { instrumentation.uiAutomation.performGlobalAction(AccessibilityService.GLOBAL_ACTION_BACK) }
            if (registered) runCatching { cm.unregisterNetworkCallback(callback) }
            runCatching { listener.close() }
            sockets.forEach { runCatching { it.close() } }
            workers.shutdownNow()
            acceptor.join(2000)
            restored = workers.awaitTermination(2, TimeUnit.SECONDS) && !acceptor.isAlive && restored
        }
        check(restored) { "captive_portal_restore_failed" }
    }
}
