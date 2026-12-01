package io.syn443.android

import android.app.Instrumentation
import android.accessibilityservice.AccessibilityService
import android.graphics.Point
import android.graphics.Rect
import android.hardware.display.DisplayManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.SystemClock
import android.os.Bundle
import android.os.ParcelFileDescriptor
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import android.view.Display
import android.view.InputDevice
import android.view.MotionEvent
import android.view.accessibility.AccessibilityNodeInfo
import androidx.test.platform.app.InstrumentationRegistry
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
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
    INSTALL_OVERRIDE, WIFI_LOSS, CAPTIVE, WAIT_STATE, QUIET, NOTIFICATION,
    NOTIFICATION_SHADE, NOTIFICATION_TITLE, NOTIFICATION_VISIBLE, NOTIFICATION_CLICKABLE,
    NOTIFICATION_TAP, PAGE, LOGIN,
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
        val until = minOf(restoreDeadline ?: deadline, SystemClock.elapsedRealtime() + 5_000)
        check(parts.size in 3..5 && parts[0] == "device_config" && parts[2] == NAMESPACE)
        check(when (parts[1]) {
            "list" -> parts.size == 3
            "get", "delete" -> parts.size == 4 && parts[3] in KEYS
            "put" -> parts.size == 5 && parts[3] in KEYS
            else -> false
        })
        check(parts.all { it.toByteArray(Charsets.UTF_8).size <= 2048 && it.none { c -> c in "\u0000\r\n" } })
        val childSeconds = minOf(3L, (until - SystemClock.elapsedRealtime() - 1_000) / 1_000)
        check(childSeconds >= 1)
        val quoted = parts.joinToString(" ") { "'" + it.replace("'", "'\\''") + "'" }
        // UiAutomation uses Runtime.exec(String), which does not parse shell
        // quoting. Start one literal executable and send the script on stdin.
        // The complete compound command must be parsed before any setting can
        // change: EOF during a partial write is a syntax error, not a partial put.
        // Android15 toybox timeout kills the child's process group independently
        // of this instrumentation thread's bounded reads and writes.
        val script = ("if true; then\n/system/bin/timeout -s KILL $childSeconds $quoted\n" +
            "rc=\$?\nprintf 'SYN443_PORTAL_EXIT=%s\\n' \"\$rc\" >&2\nexit \"\$rc\"\nfi\n").toByteArray(Charsets.UTF_8)
        check(script.size <= 16384)
        var descriptors: Array<ParcelFileDescriptor>? = null
        try {
            val pipes = instrumentation.uiAutomation.executeShellCommandRwe("sh")
            descriptors = pipes
            check(pipes.size == 3)
            // API35 order: stdout, stdin, stderr. AutoClose streams own these
            // exact PFDs; the final idempotent close also covers setup failures.
            val stdout = ParcelFileDescriptor.AutoCloseInputStream(pipes[0])
            val stdin = ParcelFileDescriptor.AutoCloseOutputStream(pipes[1])
            val stderr = ParcelFileDescriptor.AutoCloseInputStream(pipes[2])
            val out = java.io.ByteArrayOutputStream()
            val err = java.io.ByteArrayOutputStream()
            val buffer = ByteArray(2048)
            fun poll(index: Int, events: Int) = StructPollfd().apply {
                fd = pipes[index].fileDescriptor
                this.events = events.toShort()
            }
            val outPoll = poll(0, OsConstants.POLLIN or OsConstants.POLLHUP)
            val inPoll = poll(1, OsConstants.POLLOUT or OsConstants.POLLHUP)
            val errPoll = poll(2, OsConstants.POLLIN or OsConstants.POLLHUP)
            var written = 0
            var inputOpen = true
            var outputOpen = true
            var errorOpen = true
            try {
                while (inputOpen || outputOpen || errorOpen) {
                    val ioUntil = if (inputOpen) until - childSeconds * 1_000 - 500 else until
                    val remaining = ioUntil - SystemClock.elapsedRealtime()
                    val polls = buildList {
                        if (inputOpen) add(inPoll)
                        if (outputOpen) add(outPoll)
                        if (errorOpen) add(errPoll)
                    }.toTypedArray()
                    check(remaining > 0 && Os.poll(polls, remaining.toInt()) > 0) { "captive_portal_shell_timeout" }
                    check(polls.none { (it.revents.toInt() and (OsConstants.POLLERR or OsConstants.POLLNVAL)) != 0 })
                    if (inputOpen && (inPoll.revents.toInt() and OsConstants.POLLOUT) != 0) {
                        check(SystemClock.elapsedRealtime() < ioUntil) { "captive_portal_shell_timeout" }
                        // Below PIPE_BUF after POLLOUT; no unbounded stream write.
                        val count = minOf(512, script.size - written)
                        stdin.write(script, written, count)
                        written += count
                        if (written == script.size) { stdin.close(); inputOpen = false }
                    }
                    if (outputOpen && (outPoll.revents.toInt() and (OsConstants.POLLIN or OsConstants.POLLHUP)) != 0) {
                        val count = stdout.read(buffer)
                        if (count < 0) { stdout.close(); outputOpen = false }
                        else { check(out.size() + count <= 65536); out.write(buffer, 0, count) }
                    }
                    if (errorOpen && (errPoll.revents.toInt() and (OsConstants.POLLIN or OsConstants.POLLHUP)) != 0) {
                        val count = stderr.read(buffer)
                        if (count < 0) { stderr.close(); errorOpen = false }
                        else { check(err.size() + count <= 8192); err.write(buffer, 0, count) }
                    }
                }
                check(err.toByteArray().contentEquals("SYN443_PORTAL_EXIT=0\n".toByteArray(Charsets.US_ASCII)))
                check(SystemClock.elapsedRealtime() < until) { "captive_portal_shell_timeout" }
                Charsets.UTF_8.newDecoder().onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                    .decode(java.nio.ByteBuffer.wrap(out.toByteArray())).toString().replace("\r\n", "\n")
            } finally {
                buffer.fill(0)
                runCatching { stdin.close() }
                runCatching { stdout.close() }
                runCatching { stderr.close() }
            }
        } finally {
            script.fill(0)
            descriptors?.forEach { runCatching { it.close() } }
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

    private var notificationStage = CaptivePortalStage.NOTIFICATION
    private fun notificationCheckpoint(stage: CaptivePortalStage) {
        // Retain the furthest closed observation across polls; no node text,
        // package values, tree contents or notification data leave this test.
        if (stage.ordinal > notificationStage.ordinal) {
            notificationStage = stage
            captivePortalCheckpoint(stage)
        }
    }

    fun clickSignInNotification(): Boolean = clickOwnedText(systemNotification = true) { node ->
        // Android15's system notification RemoteViews retain the originating
        // android package. The hosting window, checked separately below, must
        // still be SystemUI; an arbitrary app's sign-in title is not eligible.
        node.packageName?.toString() in setOf("android", "com.android.systemui") &&
            node.text?.toString()?.let { it.startsWith("Sign in to") } == true
    }.also { if (it) shadeOpened = false }

    /** Only the system sign-in notification or our synthetic form is actionable. */
    fun clickLogin(): Boolean = clickOwnedText { it.text?.toString() == LOGIN }
    private fun clickOwnedText(systemNotification: Boolean = false, matches: (AccessibilityNodeInfo) -> Boolean): Boolean {
        val root = instrumentation.uiAutomation.rootInActiveWindow ?: return false
        var visited = 0
        fun attempt(node: AccessibilityNodeInfo, requireClickable: Boolean): Boolean {
            if (!node.isVisibleToUser || (requireClickable && !node.isClickable)) return false
            if (systemNotification) notificationCheckpoint(CaptivePortalStage.NOTIFICATION_CLICKABLE)
            return node.performAction(AccessibilityNodeInfo.ACTION_CLICK)
        }
        fun click(node: AccessibilityNodeInfo): Boolean {
            if (attempt(node, systemNotification)) return true
            var parent = node.parent
            repeat(6) {
                val current = parent ?: return@repeat
                val next = current.parent
                val clicked = attempt(current, true)
                current.recycle()
                if (clicked) { next?.recycle(); return true }
                parent = next
            }
            parent?.recycle()
            return systemNotification && tapSystemTitle(node, matches)
        }
        fun visit(node: AccessibilityNodeInfo, depth: Int): Boolean {
            if (++visited > 256 || depth > 16) return false
            if (matches(node)) {
                if (systemNotification) notificationCheckpoint(CaptivePortalStage.NOTIFICATION_TITLE)
                if (click(node)) return true
            }
            for (index in 0 until minOf(node.childCount, 64)) {
                val child = node.getChild(index) ?: continue
                try { if (visit(child, depth + 1)) return true } finally { child.recycle() }
            }
            return false
        }
        return try {
            if (systemNotification) {
                if (root.packageName?.toString() != "com.android.systemui") return false
                notificationCheckpoint(CaptivePortalStage.NOTIFICATION_SHADE)
            }
            visit(root, 0)
        } finally { root.recycle() }
    }

    /** Public UI gesture only after the real system title was freshly observed. */
    private fun tapSystemTitle(node: AccessibilityNodeInfo, matches: (AccessibilityNodeInfo) -> Boolean): Boolean {
        if (SystemClock.elapsedRealtime() >= deadline || !node.refresh() ||
            !node.isVisibleToUser || !node.isEnabled || !matches(node)) return false
        val currentRoot = instrumentation.uiAutomation.rootInActiveWindow ?: return false
        val point = try {
            if (currentRoot.packageName?.toString() != "com.android.systemui" ||
                node.windowId != currentRoot.windowId) return false
            // Injection addresses the default display. A second/foreign display
            // is not this disposable fixture and must never receive a tap.
            val displays = instrumentation.targetContext.getSystemService(DisplayManager::class.java).displays
            if (displays.size != 1 || displays[0].displayId != Display.DEFAULT_DISPLAY || !displays[0].isValid) return false
            val size = Point()
            @Suppress("DEPRECATION")
            displays[0].getRealSize(size)
            if (size.x <= 0 || size.y <= 0) return false
            val rootBounds = Rect().also(currentRoot::getBoundsInScreen)
            val titleBounds = Rect().also(node::getBoundsInScreen)
            if (!titleBounds.intersect(rootBounds) ||
                !titleBounds.intersect(Rect(0, 0, size.x, size.y)) || titleBounds.isEmpty) return false
            notificationCheckpoint(CaptivePortalStage.NOTIFICATION_VISIBLE)
            titleBounds.exactCenterX() to titleBounds.exactCenterY()
        } finally { currentRoot.recycle() }
        val downTime = SystemClock.uptimeMillis()
        val down = MotionEvent.obtain(downTime, downTime, MotionEvent.ACTION_DOWN, point.first, point.second, 0)
        var acceptedDown = false
        var acceptedUp = false
        try {
            down.source = InputDevice.SOURCE_TOUCHSCREEN
            acceptedDown = instrumentation.uiAutomation.injectInputEvent(down, true)
        } finally {
            down.recycle()
            // Always release the owned pointer, even if DOWN is rejected or
            // throws. Both events are local and recycled; no detached worker.
            val up = MotionEvent.obtain(downTime, SystemClock.uptimeMillis(), MotionEvent.ACTION_UP, point.first, point.second, 0)
            try {
                up.source = InputDevice.SOURCE_TOUCHSCREEN
                acceptedUp = instrumentation.uiAutomation.injectInputEvent(up, true)
            } finally { up.recycle() }
        }
        return (acceptedDown && acceptedUp).also {
            if (it) notificationCheckpoint(CaptivePortalStage.NOTIFICATION_TAP)
        }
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
