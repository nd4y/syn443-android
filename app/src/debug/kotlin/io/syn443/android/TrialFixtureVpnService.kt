package io.syn443.android

import android.app.Application
import android.content.ComponentName
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Binder
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.Process
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/** Bound only by the disposable instrumentation process. Never starts an engine. */
class TrialFixtureVpnService : VpnService() {
    internal companion object {
        const val ACTION_PREFIX = "io.syn443.android.TRIAL_FIXTURE."
        const val DESTINATION = "203.0.113.43"
        const val PACKAGE = "io.syn443.android"

        fun supported() = BuildConfig.DEBUG && Build.HARDWARE in setOf("ranchu", "goldfish") &&
            Build.VERSION.SDK_INT in setOf(29, 35, 37) && Application.getProcessName() == PACKAGE
    }

    private val main = Handler(Looper.getMainLooper())
    @Volatile private var channel: Channel? = null
    @Volatile private var revoked = false

    private fun fixtureBuilder() = Builder().setSession("SYN443 trial fixture")
        .setMtu(1400).setBlocking(false)
        .addAllowedApplication(PACKAGE)
        .addAddress("192.0.2.1", 30).addAddress("fd00:443::1", 126)
        .addRoute(DESTINATION, 32)

    override fun onBind(intent: Intent?): IBinder? {
        // Android binds explicitly to the class that called Builder.establish().
        if (intent?.action == SERVICE_INTERFACE) return super.onBind(intent)
        val action = intent?.action ?: return null
        if (!supported() || packageName != PACKAGE || applicationInfo.uid != Process.myUid() ||
            revoked || channel != null || intent.component != ComponentName(this, javaClass) ||
            !action.startsWith(ACTION_PREFIX) || !action.removePrefix(ACTION_PREFIX).matches(Regex("[a-f0-9]{32}")) ||
            intent.getStringExtra("syn443CiTrialHost") != "disposable" ||
            intent.getStringExtra("syn443CiFixtureWifi") != "api29-open") return null
        return Channel(action).also { channel = it }
    }

    // No remote transactions. Only a local binder cast can use this single reservation.
    internal inner class Channel(val action: String) : Binder(), AutoCloseable {
        private val attempted = AtomicBoolean()
        private val closed = AtomicBoolean()
        private val owned = AtomicReference<ParcelFileDescriptor?>()
        private val expire = Runnable { close() }

        private fun live() = !revoked && channel === this && !closed.get() && Binder.getCallingUid() == Process.myUid()

        @Suppress("DEPRECATION")
        fun open(): ParcelFileDescriptor {
            check(attempted.compareAndSet(false, true) && live() && Binder.getCallingPid() == Process.myPid())
            val vpn = this@TrialFixtureVpnService
            val connectivity = checkNotNull(vpn.getSystemService(ConnectivityManager::class.java))
            // prepare() may switch the prepared package. Refuse an occupied or unknown slot first.
            fun vacant() = !vpn.isAlwaysOn && !vpn.isLockdownEnabled && connectivity.allNetworks.all {
                connectivity.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == false
            }
            check(vacant() && VpnService.prepare(vpn) == null)
            val builder = fixtureBuilder()
            check(vacant() && live())
            val tun = checkNotNull(builder.establish())
            owned.set(tun)
            // An unbind or revoke may have won while establish() was in the system server.
            try {
                check(current(tun) && main.postDelayed(expire, 90_000L) && current(tun))
                return tun
            } catch (failure: Throwable) {
                close()
                throw failure
            }
        }

        fun current(tun: ParcelFileDescriptor) =
            live() && owned.get() === tun && tun.fileDescriptor.valid()

        fun protectSocket(tun: ParcelFileDescriptor, fd: Int): Boolean =
            fd >= 0 && current(tun) && this@TrialFixtureVpnService.protect(fd) && current(tun)

        override fun close() {
            closed.set(true)
            main.removeCallbacks(expire)
            owned.getAndSet(null)?.close()
        }
    }

    override fun onUnbind(intent: Intent?): Boolean {
        channel?.let { if (intent?.action == it.action) it.close() }
        return super.onUnbind(intent)
    }

    override fun onRevoke() {
        revoked = true
        try { channel?.close() } finally { super.onRevoke() }
    }

    override fun onDestroy() {
        revoked = true
        try { channel?.close() } finally { super.onDestroy() }
    }
}
